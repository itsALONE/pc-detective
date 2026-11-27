# PC DETECTIVE X V7 — Single Post-Gaming Validation & Release Acceptance Sequence

> **MANDATORY STOP GATE:** Do **NOT** execute ANY stage in this document until the owner **explicitly confirms** gaming (`ROB RUN` / `EasyAntiCheat`) has ended. **NEVER** auto-start merely because a game process disappears.

---

## Verified While Gaming (Already Completed — Do Not Re-Run Before Post-Gaming Changes)
- `tests\v7_installer_acl_simulation.ps1`: **30/30 PASS** (`S01..S30`, zero builds, zero installs, zero Windows writes): AST checks, Inno `.iss` security directives (`OpenSCManagerW(0,0)`, `DLLGetLastError` fail-closed driver/SCM/Toolhelp checks, `GetCustomSetupExitCode`, `HasCompleteExistingV7Install` + `UpgradeBackupFailedAbort`), cross-binary SHA-256 pinning, path-traversal/UNC rejection, unhardened ACL detection, real NTFS directory junction & hardlink rejection, Emergency Recovery preservation on uninstall AND pre-upgrade, two-phase atomic `BackupBeforeUpgrade` + interrupted-upgrade backup preservation + atomic `RestoreUpgradeBackup` + tampered-backup rejection + `.staging` cleanup, fail-closed missing `game_safety.ps1` refusal, `v7_vm_installer_acceptance.ps1` `PlanOnly` & bare-metal refusal, PresentMon MIT notices, and repo-wide zero-mojibake check.
- `optimizer\tests\*.ps1` read-only probes: **6/6 PASS**.
- `cargo +1.94.1 fmt -- --check` across `recovery`, `optimizer`, and root: **PASS**.
- Local Inno Setup 6.7.3 verified read-only at `C:\PCDX\antigravity_dev_artifacts\scratch\inno_tool\is6\ISCC.exe` (`Languages\Arabic.isl`, `GetCustomSetupExitCode`, `DLLGetLastError`, `DWORD_PTR`, `GetSHA256OfFile` all confirmed present).

---

## Prerequisites (Verify Before Stage 1)
1. Owner has explicitly confirmed gaming ended.
2. Active repo: `C:\PCDX\pc-detective-x`, branch `feat/v7-detective-optimizer`, clean working tree (`git status -s` empty).
3. Toolchain pinned to `1.94.1-x86_64-pc-windows-msvc` (`rustc --version`).
4. Windows Defender Real-Time & Tamper Protection, Firewall, and VBS/HVCI remain intact (never weaken).
5. Standard-user PowerShell (`IsAdmin=False`) for Stages 1–4; disposable Windows 10 (`22H2`) & Windows 11 (`24H2`/`26300`) VM clone/snapshot for Stage 5 (NEVER overwrite `01_CLEAN_WIN11`).

---

## Single Ordered Post-Gaming Execution Sequence

### Stage 1 — Gaming Safety Gate & Host Security Baseline
**Command:**
```powershell
Set-Location C:\PCDX\pc-detective-x
. .\scripts\game_safety.ps1
$hits = @(Find-ActiveGamesOrAntiCheat)
Write-Output ("GAMING_GATE_CLEAR=" + ($hits.Count -eq 0) + " | HITS=" + ($hits -join ', '))
Write-Output ("IS_ADMIN=" + (Test-IsElevated))
rustc --version
```
**Exact PASS / FAIL Criteria:**
- **PASS:** `GAMING_GATE_CLEAR=True`, `HITS=` empty, `IS_ADMIN=False`, `rustc 1.94.1`, Smart App Control does not block unsigned local binaries.
- **FAIL (STOP IMMEDIATELY):** Any active game or anti-cheat process/driver detected, OR Smart App Control returns `os error 4551` (report block and stop without altering Windows security).

---

### Stage 2 — Full 3-Crate Rust Format, Clippy, 368 Release Tests, 4-EXE Rebuild & 10 DX12 Screenshots
**Command:**
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\PCDX\pc-detective-x\scripts\v7_phase5c_functional_acceptance.ps1
```
**Exact PASS / FAIL Criteria:**
- **PASS:**
  - All offline probes PASS (`30/30` in `tests\v7_installer_acl_simulation.ps1` + `6/6` in `optimizer\tests\*.ps1`).
  - `cargo +1.94.1 fmt -- --check` exits `0` across `recovery`, `optimizer`, and root.
  - `cargo +1.94.1 clippy --all-targets --locked --offline -- -D warnings` exits `0` with **0 warnings** across all 3 crates.
  - Full Release test suite (`cargo +1.94.1 test --release --locked --offline`): **368 passed, 0 failed, 2 historical ignored**:
    - `recovery`: `22` passed, `0` failed
    - `optimizer`: `48` passed, `0` failed
    - `pc-detective-x` (root): `298` passed, `0` failed, `2` ignored (includes `14/14` in `tests/v7_installer_recovery_security_test.rs` + `sanitize_suggested_filename` unit test in `src/windows/file_dialog.rs`)
  - All 4 Release executables rebuilt in dependency order (`pcdx-emergency-recovery.exe` -> `pcdx-optimizer.exe` & `pcdx-optimizer-worker.exe` -> `pc-detective-x.exe`), all embed `level="asInvoker"`, zero `VCRUNTIME140.dll`, cross-binary SHA-256 pins 100% match, fresh `dist\V7_RECOVERY_<stamp>` + synced `dist\V7_VM_ACCEPTANCE_PACKAGE` verified.
  - All 10 live DX12 screenshots (`1366x768`, `1920x1080`, `2560x1440` EN+AR) captured & visually inspected with zero clipped text, zero overlapping controls, and clean RTL shaping.
- **FAIL:** Any warning, test failure, hash/pin mismatch, or visual clipping/RTL defect (fix genuine source cause without weakening assertions, then re-run).

---

### Stage 3 — Unified Bilingual V7 Inno Setup 6.7.3 Installer Compilation
**Command:**
```powershell
$Iscc = 'C:\PCDX\antigravity_dev_artifacts\scratch\inno_tool\is6\ISCC.exe'
powershell -NoProfile -ExecutionPolicy Bypass -File C:\PCDX\pc-detective-x\scripts\package_v7_installer.ps1 `
    -ReleaseVersion '7.0.0-rc1' -IsccPath $Iscc
```
**Exact PASS / FAIL Criteria:**
- **PASS:** `ISCC.exe` exits `0` cleanly; `dist\installer_output\PCDetectiveX-7.0.0-rc1-Setup.exe` and `.sha256` exist and match; `RELEASE_MANIFEST.json` and `SHA256SUMS.txt` match 100% of staged files; all preserved v6.15.8 / v6.16 / v6.17 artifacts remain untouched.
- **FAIL:** Any Inno Setup syntax/compile error, missing file, cross-pin error, or hash mismatch.

---

### Stage 4 — Calm Idle DX12 Performance & Host Cleanliness Check
**Command:** Launch freshly built `pc-detective-x.exe --area recovery` with isolated `PCDX_DATA_DIR` in temp for 8–10s warmup + `3×5s` samples, then send clean `WM_CLOSE`.
**Exact PASS / FAIL Criteria:**
- **PASS:** Clean `ExitCode=0`, `0` leftover processes, normalized idle CPU `<= 0.25%`, Working Set within `~150–195 MB` (no runaway growth), DX12 backend logged, AND host remains 100% clean (`%LOCALAPPDATA%\PCDetectiveX = False`, `C:\ProgramData\PCDetectiveX\Recovery = False`, `C:\ProgramData\PCDetectiveX_UpgradeBackup = False`).
- **FAIL:** Non-zero exit, orphan process, memory leak, or unexpected host mutation.

---

### Stage 5 — Live Windows 10 (`22H2`) & Windows 11 (`24H2`/`26300`) Disposable VM Acceptance (`INST-01..INST-14` + `VM-01..VM-14`)
**Commands (Inside Approved Disposable VM Clone/Snapshot ONLY — Never on Physical Host):**
```powershell
$env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'

# 5A. Silent/Clean Install & Hardening Verification (INST-01..INST-04)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_vm_installer_acceptance.ps1 `
    -Mode RunSilentInstallAndVerify -ConfirmDisposableVm `
    -InstallerPath .\PCDetectiveX-7.0.0-rc1-Setup.exe -ReportPath .\inst_clean.json

# 5B. Pre-Upgrade / Pre-Uninstall Data Snapshot + Upgrade & Repair Verification (INST-05..INST-06)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_vm_installer_acceptance.ps1 `
    -Mode CaptureDataSnapshot -ConfirmDisposableVm -ReportPath .\pre_snap.json
# Re-run Setup.exe over existing install (Upgrade/Repair), then verify:
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_vm_installer_acceptance.ps1 `
    -Mode VerifyUpgradePreservation -ConfirmDisposableVm `
    -BaselineSnapshotPath .\pre_snap.json -ReportPath .\inst_upgrade.json

# 5C. Recovery & Crash Suite (VM-01..VM-14: UAC, Restore Point, 24h cooldown, visual.animation, hard power-off VM-12, Safe Mode VM-13)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_vm_acceptance_harness.ps1 `
    -Mode RunLiveVmSuite -ConfirmDisposableVm -ReportPath .\vm_suite.json
# After hypervisor hard power-off -> -Mode PostPowerCutVerify
# After Safe Mode (minimal) boot -> -Mode SafeModeVerify

# 5D. Uninstall Preservation Verification (INST-12 / INST-14)
# Uninstall PC DETECTIVE X V7 while Recovery journal exists, then verify:
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_vm_installer_acceptance.ps1 `
    -Mode VerifyUninstallPreservation -ConfirmDisposableVm `
    -BaselineSnapshotPath .\pre_snap.json -ReportPath .\inst_uninstall.json
```
Also verify interactively inside the VM: `INST-02` (standard-user `runasoriginaluser` launch + green `Protected Worker Verified (UAC Ready)` pill), `INST-07` (legacy v6.x notice), `INST-08` (gaming/anti-cheat block), `INST-10` (broken-upgrade rollback), `INST-12` (running-app Retry/Cancel without force-kill), and `INST-13` (UAC cancel -> zero writes + clear bilingual message).

**Exact PASS / FAIL Criteria:**
- **PASS:** Every automated check in `inst_clean.json`, `inst_upgrade.json`, `inst_uninstall.json`, and `vm_suite.json` reports `PASS`; `0` kernel drivers & `0` permanent services registered; `0` byte mismatches on preserved Recovery & `%LOCALAPPDATA%\PCDetectiveX` files; standalone `C:\ProgramData\PCDetectiveX\EmergencyRecovery\pcdx-emergency-recovery.exe inspect-v2` exits `0` after uninstall; `VM-12` (power-off) & `VM-13` (Safe Mode) both `PASS`.
- **FAIL:** Any ACL non-compliance, hash mismatch, data loss, broken Emergency Recovery, fail-open gaming/reparse/hardlink check, or crash-recovery failure.

---

### Stage 6 — Approved Host Read-Only UAC Verification & Narrow `visual.animation` Canary (Requires Separate Explicit Owner Approval)
**Prerequisites:** Stages 1–5 ALL `PASS`; owner grants separate explicit approval for host installation/UAC/canary; authoritative `SPP\Clients` confirms System Protection is already enabled on `C:` (NEVER auto-enable; NEVER modify `SystemRestorePointCreationFrequency`).
**Exact PASS / FAIL Criteria:**
- **PASS:**
  - Read-only UAC **"List points as administrator"** & **"Inspect protected journal"** succeed cleanly; clicking Cancel on UAC reports bilingual zero-changes message.
  - Strictly scoped `visual.animation` canary (10-step workflow: apply -> verify -> Undo Last without new restore point -> conflict detection -> independent `pcdx-emergency-recovery.exe` rollback -> exact original state restored) returns `"status": "PASS"` and `exact_original_state_restored: true`.
- **FAIL:** Any unexpected state mismatch, restore-point verification error, or failure to restore original `visual.animation` value.

---

### Stage 7 — Public Distribution Gate (Pre-GA Requirement)
- Obtain EV/OV Authenticode code-signing certificate with RFC 3161 timestamping and sign `PCDetectiveX-7.0.0-rc1-Setup.exe`, all 4 `.exe` binaries, and shipped `.ps1` scripts before any public GitHub release.

## One-command entry point (supersedes separate host commands above)

From the repository root in Windows PowerShell, invoke one mode per authorization boundary. Use the existing process-scoped script launch convention on machines with restricted local script execution. There is no watcher or automatic transition.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_release_qa.ps1 -Mode PlanOnly
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_release_qa.ps1 -Mode Safe
```

PlanOnly records the inventory. Safe parses scripts and runs only the two mock provider suites and the read-only source inventory. Reports are local under target/release-qa/<run-id>/report.json and report.html. Zero exit means the selected scope succeeded. Manual requirements remain NOT RUN. Preserve the whole evidence directory including child logs and the build package manifest's evidence directory.

After fresh owner authorization and from a clean standard-user checkout, run the host pipeline once. This includes the installer simulations, remaining probes, pinned Rust checks and builds, package validation, ISCC, captures and idle samples. Use -IsccPath if the reviewed compiler is elsewhere. Use the installer path and digest printed in this run's installer stage. Older dist packages and old test counts are insufficient.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_release_qa.ps1 -Mode Host -GamingEnded
```

For clean-install checks, transfer the exact installer and matching trusted checkout into each separately approved disposable guest. Use an administrator-controlled checkout and installer directory inside the guest. Set the guest-only approval marker from Stage 5 above. Supply the digest independently from the host report. Run the following once per clean guest, changing Win10 to Win11 in the second guest. A game-free guest cannot establish whether its host is in use; confirm the host is idle immediately before dispatch. Never run this command on the physical host.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_release_qa.ps1 -Mode VM -GamingEnded -ConfirmDisposableVm -Guest Win10 -InstallerPath C:\QA\Setup.exe -InstallerSha256 <approved-host-sha256>
```

Keep the host report in its run directory with its command logs, installer and stage directories. Copy each guest report and its sibling command logs into a separate trusted directory. Summary requires a completed schema 2 report, checks log digests and rehashes the host installer and four staged binaries. JSON and HTML redact credential-bearing diagnostics and user profile paths. Raw logs remain local diagnostic evidence and may contain private data. Join them to the host report at the same revision with one read-only aggregation command. Use only reports received through the trusted evidence transfer. This checks revision, target OS label, stage completion, installer digest and all four binary digests. Full upgrade/uninstall, negative worker launch as a standard user, UAC cancellation, power cut and Safe Mode require their own matrix evidence. Use the release matrix as the authority for scenario IDs; older installer harness IDs describe narrower checks. Public signing and the separately authorized host canary remain open.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_release_qa.ps1 -Mode Summary -HostReport C:\QA\host\report.json -Win10Report C:\QA\win10\report.json -Win11Report C:\QA\win11\report.json
```

**Antigravity visual handoff.** Wait for owner authorization and a passing host captures stage. Open that run's captures/CAPTURE_MANIFEST.json. Match its exe_sha256 to the host rust_package main binary. Open each of the ten PNGs at native scale. Check the manifest's language, view and resolution against the visible content, Arabic shaping and RTL order, clipping, overlap, support badges, simulation wording, and Recovery controls. Record filename, SHA-256, dimensions, PASS/FAIL, and defect coordinates or an annotated copy per image in visual-review.md alongside the run. A blank frame or wrong screen fails even with correct dimensions. Do not click UAC, apply or restore. Return the review and capture manifest with the run ID. Repeat affected captures and review after any source fix.
