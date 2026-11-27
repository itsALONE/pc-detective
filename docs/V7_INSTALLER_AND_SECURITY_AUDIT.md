# PC DETECTIVE X V7 — Unified Installer, Program Files ACL & Privileged Worker Security Audit

**Branch:** `feat/v7-detective-optimizer`  
**Audit Date:** 2026-11-27 (+03:00)  
**Scope:** Unified V7 Inno Setup 6 Installer (`installer/PCDetectiveX_V7.iss`), Program Files NTFS ACL Hardening (`scripts/v7_harden_install_acl.ps1`), Packaging Pipeline (`scripts/package_v7_installer.ps1`), Privileged Worker (`optimizer/src/worker.rs`, `optimizer/src/bin/support/interactive.rs`, `optimizer/src/recovery_report.rs`), DPAPI KeyStore (`recovery/src/keystore.rs`), and Recovery GUI (`src/ui/recovery_controls.rs`).

---

## 1. Unified V7 Installer Architecture (`installer/PCDetectiveX_V7.iss`)

### 1.1 Why V7 Installs to Protected `C:\Program Files\PC Detective X` While Main App Runs `asInvoker`
- `optimizer/src/worker.rs` (`verify_recovery_binary` / `validate_install_integrity`) strictly enforces that `pcdx-optimizer-worker.exe` and `pcdx-emergency-recovery.exe` reside inside `C:\Program Files\PC Detective X` (or `C:\Program Files (x86)\PC Detective X`) with hardened administrator-only write ACLs (`SE_DACL_PROTECTED` enabled, privileged owner, zero non-admin write ACEs, zero reparse points).
- Therefore, the unified V7 installer (`installer/PCDetectiveX_V7.iss`) uses:
  - `PrivilegesRequired=admin` + `PrivilegesRequiredOverridesAllowed=` (no silent downgrade to user-writable folder).
  - `DefaultDirName={commonpf64}\PC Detective X` + `DisableDirPage=yes` + `UsePreviousAppDir=no`.
  - Distinct V7 `AppId={{E9C4B812-3D71-4A95-8B2E-7F04C91A5E70}}` so per-machine HKLM registration never collides with legacy per-user v6.x HKCU entries.
- **Least-Privilege Runtime Preserved:**
  - All 4 V7 executables embed `level="asInvoker"` (NEVER `requireAdministrator`) and link `+crt-static` (zero `VCRUNTIME140.dll` dependency).
  - Post-install launch uses `Flags: nowait postinstall skipifsilent runasoriginaluser` so `pc-detective-x.exe` immediately drops back to the non-elevated interactive standard user token.
  - Zero kernel drivers and zero permanent background services are installed.

### 1.2 Install, Upgrade, Repair & Uninstall Matrix

| Lifecycle Operation | Behavior & Guarantees |
|---|---|
| **Fresh V7 Install** | Enforces gaming/anti-cheat gate -> checks ancestor chain for reparse points -> installs all 4 V7 EXEs + PresentMon 2.6.0 + docs + hardening scripts into `C:\Program Files\PC Detective X` -> verifies compile-time pinned SHA-256 of all 4 EXEs & `v7_harden_install_acl.ps1` -> applies & re-verifies hardened `SE_DACL_PROTECTED` NTFS ACLs -> pre-creates missing `C:\ProgramData\PCDetectiveX\Recovery` with Admin+SYSTEM-only ACL. |
| **In-Place V7 Upgrade / Repair** | Detects existing `C:\Program Files\PC Detective X\pc-detective-x.exe` -> verifies no games/anti-cheat or PCDX binaries are running (`CloseApplications=no`, never force-kills active sessions) -> replaces binaries cleanly -> re-verifies SHA-256 & re-applies hardened ACLs -> **strictly preserves** `%LOCALAPPDATA%\PCDetectiveX` and `C:\ProgramData\PCDetectiveX\Recovery` (`recovery-key.v1.dpapi`, `recovery-journal.v2`, `recovery-head.v2.seal`). |
| **Upgrade from Legacy v6.x** | Detects legacy per-user `%LOCALAPPDATA%\Programs\PC DETECTIVE X` -> informs the user transparently without silently deleting legacy files -> keeps `%LOCALAPPDATA%\PCDetectiveX` (`settings.json`, `telemetry.redb`, `blackbox_flight.ring`, `.pcdxs` game sessions) 100% intact and compatible. |
| **Recovery-Aware Uninstall** | Enforces gaming/anti-cheat gate (processes AND kernel drivers) and running-binary check first -> inspects `C:\ProgramData\PCDetectiveX\Recovery` and `HostCanary_VisualAnimation` -> if authenticated recovery data exists, shows an explicit bilingual warning (`MB_DEFBUTTON2`, default NO), verifies & preserves a standalone ACL-hardened copy of `pcdx-emergency-recovery.exe` + bilingual `README_EMERGENCY_RECOVERY.txt` in `C:\ProgramData\PCDetectiveX\EmergencyRecovery\` (aborting uninstall fail-closed if preservation fails!) -> **NEVER deletes** `C:\ProgramData\PCDetectiveX\Recovery` or `%LOCALAPPDATA%\PCDetectiveX`. On a clean machine with zero recovery data, uninstall removes `{app}` cleanly without leaving `EmergencyRecovery`. |

---

## 2. Program Files ACL, Hardlink, Failure-Handling & Privileged Worker Audit Findings (All Resolved)

During the multi-pass adversarial security audit of `PCDetectiveX_V7.iss`, `v7_harden_install_acl.ps1`, `package_v7_installer.ps1`, `worker.rs`, `interactive.rs`, `keystore.rs`, `recovery_report.rs`, and `recovery_controls.rs`, **11 concrete security and reliability defects** were identified and fixed:

1. **Default Windows `Program Files` Inheritance vs `SE_DACL_PROTECTED` (`worker.rs:809-824`):**
   - *Fix:* Authored `scripts/v7_harden_install_acl.ps1` invoked during `ssPostInstall` to apply `O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)` on `C:\Program Files\PC Detective X` and all contained files, and `O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` on `C:\ProgramData\PCDetectiveX\Recovery`. Verified mathematically: `0x1200A9 & 0x500D0156 == 0`.
2. **`interactive.rs` Canary Store ACL Check & Direct-Invocation Defense-in-Depth (`optimizer/src/bin/support/interactive.rs`):**
   - *Fix:* Upgraded `prepare_canary_store()` to assert `AreAccessRulesProtected`, check full `0x500D0156`, and cast `([int]$rule.FileSystemRights)` (fixing a real PowerShell 5.1 `[int64]` enum cast `ArgumentException`); added `verify_self_install_boundary()` in `optimizer/src/worker.rs` and enforced both `verify_self_install_boundary(&self_exe)` and `os.is_admin_member` in `interactive.rs`.
3. **Fail-Closed Handling of Non-Standard ACE Types & Vanished Ancestors (`worker.rs` & `keystore.rs`):**
   - *Fix:* Both modules now fail closed (`non_admin_write = true`) on any ACE type other than standard `ACCESS_ALLOWED_ACE_TYPE (0)`, `ACCESS_DENIED_ACE_TYPE (1)`, and `ACCESS_DENIED_CALLBACK_ACE_TYPE (10)`, and treat `INVALID_FILE_ATTRIBUTES` during ancestor traversal as fail-closed reparse/inaccessible.
4. **NTFS Hardlink Protection Missing (`worker.rs` & `v7_harden_install_acl.ps1`):**
   - *Finding:* `FILE_ATTRIBUTE_REPARSE_POINT` detects symlinks and directory junctions, but NTFS hardlinks (`nNumberOfLinks > 1`) do NOT set the reparse attribute.
   - *Fix:* Added `GetFileInformationByHandle` (`nNumberOfLinks > 1`) hardlink rejection in both `WindowsInstallInspector::inspect` (for the worker executable and companion dependencies) and `scripts/v7_harden_install_acl.ps1` (`Assert-NoHardlink` across `VerifyOnly`, `HardenAndVerify`, `PreserveEmergencyForUninstall`, and audit writes).
5. **Uninstall Made Standalone Emergency Recovery Inaccessible While Recovery Journals Existed (`PCDetectiveX_V7.iss`):**
   - *Finding:* Uninstalling removed `{app}\pcdx-emergency-recovery.exe` even when `C:\ProgramData\PCDetectiveX\Recovery` contained authenticated journals.
   - *Fix:* Added `PreserveEmergencyForUninstall` mode in `scripts/v7_harden_install_acl.ps1` and `PreserveEmergencyRecoveryBeforeUninstall` in `installer/PCDetectiveX_V7.iss` (runs for both interactive and `/SILENT` uninstalls whenever `HasAuthenticatedRecoveryStore()` is true), copying and ACL-hardening a SHA-256-verified `pcdx-emergency-recovery.exe` + bilingual `README_EMERGENCY_RECOVERY.txt` into `C:\ProgramData\PCDetectiveX\EmergencyRecovery\`, and aborting uninstall (`Result := False`) if preservation fails.
6. **Partial-Install Failure Containment & Gated Post-Install Launch (`PCDetectiveX_V7.iss`):**
   - *Finding:* If post-install SHA-256 or ACL hardening failed, the Finish page still offered to launch `pc-detective-x.exe` and left an unhardened `pcdx-optimizer-worker.exe` inside `Program Files`.
   - *Fix:* Added `Check: IsPostInstallVerified` on `[Run]` and `QuarantineUnverifiedWorker()` in `ssPostInstall` to immediately delete any unverified/unhardened `pcdx-optimizer-worker.exe` (and freshly extracted binaries on fresh install) while strictly preserving `C:\ProgramData\PCDetectiveX` and `%LOCALAPPDATA%\PCDetectiveX`.
7. **Elevated Audit Directory Reparse-Point / Pre-Planting Protection (`v7_harden_install_acl.ps1`):**
   - *Finding:* Elevated `HardenAndVerify` wrote `v7_install_acl_audit.json` into `$AuditDir` without checking `$AuditDir` for symlinks/junctions or verifying Admin-only ACLs.
   - *Fix:* Added `Write-HardenedAuditJson` verifying zero reparse points, hardened Admin+SYSTEM-only ACLs, and zero hardlinks before writing.
8. **Kernel Anti-Cheat Driver Detection in Installer Gaming Gate (`PCDetectiveX_V7.iss`):**
   - *Fix:* Added read-only SCM service-status inspection (`IsAnyAntiCheatDriverRunning` via `OpenSCManagerW`/`OpenServiceW`/`QueryServiceStatus`) for `EasyAntiCheat_EOSSys`, `EasyAntiCheat`, `vgk`, `BEDaisy`, `FACEIT`, `Randgrid`, and `EAAntiCheat` alongside process detection.
9. **Bilingual UAC Cancellation (`ERROR_CANCELLED = 1223 / 0x800704C7`) Handling (`src/ui/recovery_controls.rs`):**
   - *Fix:* Added `format_uac_launch_error()` translating UAC cancellation cleanly in English & Arabic (`zero system changes were made / لم يتم إجراء أي تغيير على النظام`) and added `info.hProcess.is_invalid()` guard.
10. **Oversized Recovery Report Truncation (`optimizer/src/recovery_report.rs`):**
    - *Fix:* UTF-8 char-boundary-safe truncation appending `\n...[truncated / تم اختصار التقرير]`.
11. **Stale Worker Install-Boundary Cache on Refresh (`src/ui/recovery_controls.rs`, `src/ui/screens_optimizer.rs`):**
    - *Fix:* Added `invalidate_boundary_cache()` wired into `trigger_async_recovery_probe()`, plus a bilingual portable-mode notice inside the UAC confirmation prompt.

---

## 3. Clear Distinction: Simulated / Static Checks Verified vs Real Windows Tests Deferred

| Category | Status | Scope & What It Proves |
|---|---|---|
| **Offline Gaming-Safe Installer & ACL Suite (`tests/v7_installer_acl_simulation.ps1`, `18/18` scenarios)** | **VERIFIED WHILE GAMING** | Proves PowerShell AST validity, `.iss` security directives, cross-binary SHA-256 pinning, path-traversal/UNC rejection, unhardened ACL detection, tampered SHA-256 rejection, real NTFS directory junction & real NTFS hardlink rejection, Emergency Recovery preservation on uninstall (and clean skip when no store exists), non-admin fail-closed refusal, distinct V7 AppId, and zero bit overlap (`0x1200A9 & 0x500D0156 == 0`). |
| **Rust Formatting (`cargo fmt --check`, 3 crates) & `5/5` Read-Only Probes** | **VERIFIED WHILE GAMING** | Proves formatting cleanliness and read-only probe accuracy with zero Cargo compilation or OS writes. |
| **Rust Clippy + `359` Release Tests (`tests/v7_installer_recovery_security_test.rs` `6/6` + `353` prior)** | **DEFERRED (POST-GAMING)** | Compiles and tests all Rust security fixes (incl. real `WindowsInstallInspector` NTFS hardlink test and `format_uac_launch_error` UAC cancellation test). |
| **Inno Setup 6 Compilation (`PCDetectiveX-7.0.0-rc1-Setup.exe`)** | **DEFERRED (POST-GAMING)** | Compiles the actual single-file bilingual Windows installer with compile-time SHA-256 pins. |
| **Live Install / Upgrade / Repair / Uninstall / UAC / VM Acceptance (`VM-01..VM-14`)** | **DEFERRED (POST-GAMING + EXPLICIT APPROVAL)** | Tests actual Windows `C:\Program Files\PC Detective X` installation, real `SE_DACL_PROTECTED` ACL application, `runasoriginaluser` non-elevated launch, live UAC prompts & UAC cancellation, live Emergency Recovery preservation on uninstall, and clean Win10/Win11 VM crash/Safe-Mode recovery. |
