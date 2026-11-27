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
| **Recovery-Aware Uninstall** | Enforces gaming/anti-cheat gate and running-binary check first -> inspects `C:\ProgramData\PCDetectiveX\Recovery` and `HostCanary_VisualAnimation` -> if authenticated recovery data exists, shows an explicit bilingual warning (`MB_DEFBUTTON2`, default NO) reminding the user to roll back active tweaks first -> **NEVER deletes** `C:\ProgramData\PCDetectiveX\Recovery` or `%LOCALAPPDATA%\PCDetectiveX`. |

---

## 2. Program Files ACL & Privileged Worker Security Audit Findings (All Resolved)

During the line-by-line security audit of `worker.rs`, `interactive.rs`, `keystore.rs`, `recovery_report.rs`, and `recovery_controls.rs`, **5 concrete security and failure-handling issues** were identified and fixed:

1. **Default Windows `Program Files` Inheritance vs `SE_DACL_PROTECTED` (`worker.rs:809-824`):**
   - *Finding:* Standard Inno Setup extraction into `C:\Program Files\PC Detective X` leaves inherited DACLs (`SE_DACL_PROTECTED = 0`), causing `verify_recovery_binary` to reject the worker even under `Program Files`.
   - *Fix:* Authored `scripts/v7_harden_install_acl.ps1` invoked during `ssPostInstall` to apply `O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)` on `C:\Program Files\PC Detective X` and all contained files, and `O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` on `C:\ProgramData\PCDetectiveX\Recovery`. Verified mathematically: `0x1200A9 & 0x500D0156 == 0` (zero write/modify/delete/take-ownership bits for non-admins).
2. **`interactive.rs` Canary Store ACL Check & Direct-Invocation Defense-in-Depth (`optimizer/src/bin/support/interactive.rs`):**
   - *Finding:* `prepare_canary_store()` checked bitmask `0xD0156` (missing `GENERIC_ALL 0x10000000` and `GENERIC_WRITE 0x40000000`) and did not assert `AreAccessRulesProtected` on existing directories; `execute()` checked `os.is_elevated` without checking `os.is_admin_member` or verifying the worker's own protected install boundary (`verify_self_install_boundary`).
   - *Fix:* Upgraded `prepare_canary_store()` to check `AreAccessRulesProtected` and full `0x500D0156`; added `verify_self_install_boundary()` in `optimizer/src/worker.rs` and enforced both `verify_self_install_boundary(&self_exe)` and `os.is_admin_member` in `interactive.rs`.
3. **Fail-Closed Handling of Non-Standard ACE Types & Vanished Ancestors (`worker.rs` & `keystore.rs`):**
   - *Finding:* `analyze_sd` and `win32_storage_acl::inspect` only inspected `ACCESS_ALLOWED_ACE_TYPE (0)`, silently skipping callback/object allow ACE types; `has_reparse_point_in_ancestors` treated `INVALID_FILE_ATTRIBUTES` as non-reparse.
   - *Fix:* Both modules now fail closed (`non_admin_write = true`) on any ACE type other than standard `ACCESS_ALLOWED_ACE_TYPE (0)`, `ACCESS_DENIED_ACE_TYPE (1)`, and `ACCESS_DENIED_CALLBACK_ACE_TYPE (10)`, and treat `INVALID_FILE_ATTRIBUTES` during ancestor traversal as fail-closed reparse/inaccessible.
4. **Oversized Recovery Report Failure (`optimizer/src/recovery_report.rs`):**
   - *Finding:* `ReportBuffer::write` returned an error if a large restore-point list or journal report exceeded `262,140` bytes, causing the GUI to show a missing report error instead of the output.
   - *Fix:* Implemented UTF-8 char-boundary-safe truncation appending `\n...[truncated / تم اختصار التقرير]` so large Arabic/English reports always display cleanly.
5. **Stale Worker Install-Boundary Cache on Refresh (`src/ui/recovery_controls.rs`, `src/ui/screens_optimizer.rs`):**
   - *Finding:* `Controls::worker_boundary` was cached once on first render and not cleared on "Refresh Recovery Status", and the UAC confirmation prompt did not warn portable/dev users upfront.
   - *Fix:* Added `invalidate_boundary_cache()` wired into `trigger_async_recovery_probe()`, plus a clear bilingual portable-mode notice inside the confirmation prompt.

---

## 3. Regression Coverage Added

- **Gaming-Safe Offline Installer & ACL Simulation Suite (`tests/v7_installer_acl_simulation.ps1`):** 12 automated scenarios (`S01..S12`) validating PowerShell ASTs, `.iss` security directives, cross-binary SHA-256 pinning, path-traversal/UNC rejection, unhardened ACL detection, tampered SHA-256 rejection, NTFS directory junction detection, empty & active recovery-store uninstall safety, non-admin fail-closed refusal, distinct V7 AppId, and zero bit overlap between Users RX (`0x1200A9`) and `WRITE_MASK` (`0x500D0156`).
- **Rust Installer & Recovery Security Boundary Suite (`tests/v7_installer_recovery_security_test.rs`):** 4 Rust integration tests covering Program Files ACL contract, UAC caller authorization & HMAC key separation, DPAPI KeyStore preservation (no silent regeneration), and `ReportBuffer` bilingual oversized truncation.
