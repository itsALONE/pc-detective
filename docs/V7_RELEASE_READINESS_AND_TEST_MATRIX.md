# PC DETECTIVE X V7 — Release Readiness, Test Matrix & Release-Blocker Audit

> **HONEST RELEASE STATUS: NOT PUBLIC GA READY YET.**  
> All V7 source code, security hardening, unified Inno Setup installer logic, and offline simulation suites are implemented on `feat/v7-detective-optimizer`, **but real Windows compilation, Release test execution, installer compilation (`ISCC.exe`), live `INST-01..INST-14` / `VM-01..VM-14` Windows 10 & 11 acceptance, and Authenticode code signing remain UNEXECUTED release blockers** (deferred while gaming or awaiting user approval).

---

## 1. Version & Release Metadata

| Field | Verified Target Value |
|---|---|
| **Product Name** | PC DETECTIVE X V7 |
| **Installer Release Version** | `7.0.0-rc1` (`VersionInfoVersion = 7.0.0.1`) |
| **Git Branch** | `feat/v7-detective-optimizer` (local only; zero remote pushes) |
| **Pinned Rust Toolchain** | `1.94.1-x86_64-pc-windows-msvc` (`--locked --offline`, `+crt-static`) |
| **Main App Execution Level** | `level="asInvoker"` (non-elevated standard user; zero `VCRUNTIME140.dll`) |
| **Protected Install Target** | `C:\Program Files\PC Detective X` (`SE_DACL_PROTECTED`, Admin/SYSTEM Full, Users `RX 0x1200A9`) |
| **Protected Recovery Store** | `C:\ProgramData\PCDetectiveX\Recovery` (`SE_DACL_PROTECTED`, Admin/SYSTEM ONLY) |
| **User Data Store** | `%LOCALAPPDATA%\PCDetectiveX` (strictly preserved across upgrades, repairs & uninstalls) |
| **Kernel Drivers / Services Installed** | **0 kernel drivers**, **0 permanent Windows services** |
| **Real-Write Adapter Allowlist** | Strictly `["visual.animation"]` only (`PHASE3_EXECUTABLE_ALLOWLIST`) |
| **Simulated Candidates Implemented** | **38** (1 Wave 0 + 6 Wave 1 Conditional + 30/30 Wave 2 + `features.xps`) |

---

## 2. Complete Installation, Upgrade, Repair & Uninstall Test Matrix (`INST-01..INST-14`)

> **Status:** Scenarios `S01..S30` in `tests/v7_installer_acl_simulation.ps1` validate script logic, `.iss` invariants (`OpenSCManagerW(0,0)`, `DLLGetLastError` fail-closed driver/SCM/Toolhelp checks, `GetCustomSetupExitCode`, `UpgradeBackupFailedAbort`), interrupted-upgrade crash consistency & pre-upgrade Emergency Recovery preservation, `scripts/v7_vm_installer_acceptance.ps1` (`PlanOnly` + bare-metal triple-lock), PresentMon notices, and repo-wide zero-mojibake in isolated simulation. Real Windows execution of `INST-01..INST-14` is **PENDING** post-gaming disposable VM testing.

| ID | Scenario | Target Environment | Expected Pass Criteria |
|---|---|---|---|
| **INST-01** | Fresh clean V7 install (`PCDetectiveX-7.0.0-rc1-Setup.exe`) | Clean Win10 `22H2` & Win11 `24H2`/`26300` VM (no VC++ Redist) | Installs into `C:\Program Files\PC Detective X` (`DisableDirPage=yes`); `v7_harden_install_acl.ps1 -Mode VerifyOnly` returns `ExitCode=0`, `all_compliant=true`; `SHA256SUMS.txt` `100%` MATCH. |
| **INST-02** | Standard-user post-install launch (`runasoriginaluser`) | Clean Win10/11 VM | Main GUI launches as non-elevated Standard User (`IsAdmin=False`); Recovery screen displays green **`Protected Worker Verified (UAC Ready)`** pill; zero `VCRUNTIME140.dll` errors. |
| **INST-03** | Active game / kernel anti-cheat driver block | Win11 VM (simulated process/driver gate) | Installer & uninstaller abort cleanly before extracting or deleting any file; zero partial files written. |
| **INST-04** | Reparse-point / symlink / directory junction attack | Win11 VM | Pre-planted junction at `C:\Program Files\PC Detective X` or `AuditDir` causes immediate fail-closed abort (`ReparsePointAbort`). |
| **INST-05** | NTFS hardlink attack on worker/emergency binary | Win11 VM | `v7_harden_install_acl.ps1` and `WindowsInstallInspector` both fail closed (`NumberOfLinks > 1`). |
| **INST-06** | UAC cancellation (`ERROR_CANCELLED = 1223`) | Win11 VM | Clicking No/Cancel on Recovery UAC prompt shows clean bilingual message (`zero system changes were made`) with zero side effects. |
| **INST-07** | Read-only UAC restore-point enumeration & journal inspection | Win11 VM | **"List points as administrator"** & **"Inspect protected journal"** return accurate structured JSON with zero restore points created. |
| **INST-08** | Legacy v6.x (`%LOCALAPPDATA%\Programs`) upgrade | Win11 VM with v6.17 RC3 installed | Displays bilingual legacy notice, installs V7 cleanly into `Program Files` without AppId conflict, and preserves `%LOCALAPPDATA%\PCDetectiveX` (`settings.json`, `telemetry.redb`, `.pcdxs`). |
| **INST-09** | In-place V7 upgrade & Repair | Win11 VM with V7 + Recovery store | Creates `PCDetectiveX_UpgradeBackup`, replaces binaries cleanly, re-verifies SHA-256 & ACLs, cleans up temporary backup, and keeps `Recovery\*` + `%LOCALAPPDATA%\PCDetectiveX` 100% untouched. |
| **INST-10** | Simulated broken upgrade automatic rollback | Win11 VM | Injecting hash/ACL failure during upgrade triggers `RestoreUpgradeBackup`, restoring previous working V7 binaries & hardened ACLs cleanly without breaking Recovery. |
| **INST-11** | Fresh partial-install failure quarantine | Win11 VM | Failed fresh install removes unverified `pcdx-optimizer-worker.exe`, disables Finish-page launch (`IsPostInstallVerified=False`), and leaves zero unsafe elevated targets. |
| **INST-12** | Uninstall WITH authenticated recovery journal present | Win11 VM | Displays bilingual warning (`MB_DEFBUTTON2`, default NO), preserves `C:\ProgramData\PCDetectiveX\Recovery\*` untouched, copies & hardens standalone `C:\ProgramData\PCDetectiveX\EmergencyRecovery\pcdx-emergency-recovery.exe` + `README_EMERGENCY_RECOVERY.txt`, and `inspect-v2` works standalone after uninstall. |
| **INST-13** | Clean uninstall with ZERO recovery data | Win11 VM | Removes `C:\Program Files\PC Detective X` completely with zero `EmergencyRecovery` leftovers; preserves `%LOCALAPPDATA%\PCDetectiveX`. |
| **INST-14** | Running-app safe retry / `/SILENT` fail-closed | Win11 VM | Never force-kills running `pc-detective-x.exe`; interactive prompts Retry/Cancel; `/SILENT` aborts cleanly with non-zero exit. |

---

## 3. Recovery & Emergency Recovery Validation Scenarios (`REC-01..REC-12`)

| ID | Scenario | Simulated Proof | Real Windows Proof Required |
|---|---|---|---|
| **REC-01** | Verified restore point creation + unique marker (`PCDX-V7-*`) | `recovery` unit tests PASS | Live Win10/11 VM (`VM-03`) |
| **REC-02** | Windows 24h frequency limit respected (never bypassed) | `recovery` unit tests PASS | Live Win10/11 VM (`VM-04`) |
| **REC-03** | Exact original-state snapshot & absent-value deletion rollback | Phase 5C & Stage 4 tests PASS | Live Win10/11 VM (`VM-05`) |
| **REC-04** | External modification conflict detection (incl. boolean flip-back) | `engine.rs` + Phase 5C tests PASS | Live Win10/11 VM (`VM-06`) |
| **REC-05** | `Undo Last`, `Restore Selected`, `Restore All` reviewed scope | Phase 5C tests PASS | Live Win10/11 VM (`VM-07`) |
| **REC-06** | Pending rollback (`RollingBack`) + safe retry after resource returns | Stage 4 tests PASS | Live Win10/11 VM (`VM-08`) |
| **REC-07** | Partial-failure Emergency Recovery continues to older independent TXs | `v7_installer_recovery_security_test.rs` (written, pending run) | Live Win10/11 VM |
| **REC-08** | Missing/corrupted DPAPI key or tampered journal/seal fail-closed (no silent regen) | `keystore.rs` + `v7_installer_recovery_security_test.rs` | Live Win10/11 VM (`VM-09`) |
| **REC-09** | Lagging single-frame seal crash reconciliation (`healed_lagging_seal`) | `engine.rs` crash-fault tests PASS | Live Win10/11 VM (`VM-10`) |
| **REC-10** | Separate-Admin Over-the-Shoulder UAC blocks `Scope::User` (`UserScopeProfileMismatch`) | `worker.rs` + security tests PASS | Live Win10/11 VM (`VM-11`) |
| **REC-11** | Hard power-off mid-transaction crash recovery | Simulated fault injection only | **Mandatory Live VM (`VM-12`)** |
| **REC-12** | Standalone Emergency Recovery in Windows Safe Mode (no GUI, no restore point) | CLI smoke only | **Mandatory Live VM (`VM-13`)** |

---

## 4. Windows 10 & 11 Compatibility Acceptance Plan

- **OS Targets:** Windows 10 `22H2` x64 (clean install, no VC++ Redistributable) and Windows 11 `23H2`/`24H2`/`26300` x64.
- **Graphics Backend Fallback:** Verify ordered `DX12 -> Vulkan -> GL -> WARP` startup with idle overhead near `<= 0.20%` normalized CPU and `~150–190 MB` RAM.
- **Bilingual & DPI Verification:** English LTR + Arabic RTL (`ar-reshaper` + BiDi) verified at `1366x768`, `1920x1080`, and `2560x1440` with zero clipping or overlapping controls.
- **Zero Regression Contract:** All 15 Detective tabs, PresentMon 2.6.0 sessions, `.pcdxs` storage, `telemetry.redb`, `blackbox_flight.ring`, HWiNFO64 SM2, and optional thermal broker tests remain 100% passing.

---

## 5. Software License & Third-Party Attribution Review

| Component | License | Attribution & Distribution Status |
|---|---|---|
| **PC DETECTIVE X (`pc-detective-x`, `pcdx-optimizer`, `pcdx-recovery`)** | `MIT OR Apache-2.0` (`Cargo.toml`) | First-party native Rust codebase. |
| **PresentMon 2.6.0 (`tools/PresentMon/PresentMon-2.6.0-x64.exe`)** | `MIT` (Intel Corporation) | Shipped unmodified alongside `LICENSE.txt` and `THIRD_PARTY_NOTICES.txt` in `installer/PCDetectiveX_V7.iss`. |
| **Rust Crates (`Cargo.lock`, locked offline)** | `MIT`, `Apache-2.0`, `BSD-3-Clause`, `Zlib`, `Unicode-3.0` | Permissive licenses only; zero GPL/AGPL crates; zero new crates added in V7. |
| **Kernel Drivers in V7 Unified Setup** | None (`0` bundled) | V7 unified installer bundles **ZERO** third-party kernel drivers (no PawnIO bundled in V7). |

---

## 6. Release-Blocking Issues Audit (Honest Pre-GA Checklist)

Before PC DETECTIVE X V7 can be considered **Public GA Ready**, every item below MUST be closed with recorded evidence:
1. **[BLOCKER — DEFERRED WHILE GAMING]** Execute full post-gaming `cargo +1.94.1 clippy --all-targets -- -D warnings` (`0` warnings) and `cargo +1.94.1 test --release --locked --offline` (**expected `368` passed**, including all `14` tests in `tests/v7_installer_recovery_security_test.rs` and `sanitize_suggested_filename` unit test in `src/windows/file_dialog.rs`).
2. **[BLOCKER — DEFERRED WHILE GAMING]** Rebuild all 4 Release EXEs in dependency order and compile `PCDetectiveX-7.0.0-rc1-Setup.exe` via `scripts/package_v7_installer.ps1 -IsccPath C:\PCDX\antigravity_dev_artifacts\scratch\inno_tool\is6\ISCC.exe`.
3. **[BLOCKER — REQUIRES CLEAN VM]** Execute live Windows 10 `22H2` & Windows 11 `24H2`/`26300` installer matrix (`INST-01..INST-14` via `scripts/v7_vm_installer_acceptance.ps1`) and VM crash/Safe-Mode acceptance (`VM-01..VM-14`).
4. **[BLOCKER — REQUIRES INTERACTIVE UAC APPROVAL]** Complete live read-only UAC restore-point check + narrowly authorized `visual.animation` host canary with verified restore point.
5. **[BLOCKER — PUBLIC DISTRIBUTION]** Obtain EV/OV Authenticode code-signing certificate with RFC 3161 timestamping for `Setup.exe`, all 4 `.exe` binaries, and shipped `.ps1` scripts (unsigned binaries trigger SmartScreen / Smart App Control Enforced Mode `os error 4551`).
