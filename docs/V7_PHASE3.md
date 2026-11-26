# V7 Milestone 3 — Windows Safety, Authenticated Recovery, Protected Worker & First Limited Adapter (2026-11-26)

Owner: Antigravity (building on Phase 1 `recovery/` and Phase 2 `optimizer/` verified on `feat/v7-detective-optimizer`).  
Branch: `feat/v7-detective-optimizer`. Base: `83d00168121d2d3906dacb9690c8abb41f272421`. See the newest entry in `CODEX_HANDOFF.md` Section 10 for the exact Phase 3 implementation commit hash.

> **Honest Status Notice:** Phase 3 has been implemented and verified within **offline/mocked simulation and strictly read-only Windows host probes** (zero host Windows settings modified, zero host registry writes, zero host System Restore points created, zero UAC elevations). **Phase 3 is NOT production-ready for live Windows mutations yet** — real Windows write acceptance testing inside an approved disposable Windows VM remains pending because no hypervisor or VM (`Hyper-V`, `VirtualBox`, `VMware`) is installed on this host.

---

## 1. Phase 3 Boundary & Host Safety Guarantees

- **Zero External Dependency Churn:** Root `Cargo.toml`, root `Cargo.lock`, `recovery/Cargo.lock`, `optimizer/Cargo.lock`, root diagnostic `src/`, and RC3 tag `v6.17.0-exp-rc3-nonpriv-verified` remain 100% untouched (`LOCKFILE_DIFF_LINES=0`). All cryptography (SHA-256, HMAC-SHA256, `BCryptGenRandom`) and Win32 FFI (`user32`, `kernel32`, `advapi32`, `bcrypt`) are implemented directly without adding new third-party crates.
- **Zero Host Mutations:**
  - `Win32VisualAnimationBackend::read_only()` structurally disables `SPI_SETANIMATION` writes.
  - `WindowsRestorePointBackend::read_only()` structurally disables `Checkpoint-Computer` creation while allowing strictly read-only System Protection probing.
  - Host `visual.animation` remained unchanged (`False` before and after all tests).
  - `PawnIO` (`1060`), `PcdxThermalBroker` (`1060`), `DriverStore` PawnIO (`0`), and `%LOCALAPPDATA%\PCDetectiveX` (`False`) all verified clean.
- **Preserved Phase 1 & Phase 2 Guarantees:**
  - All **11** Phase 1 `recovery/` tests (10 unit + 1 standalone CLI integration) remain untouched and pass.
  - All **145** catalog definitions (`132` reference + `13` additional) and all **21** Phase 2 tests pass (with the 2 Dry Run readiness assertions tightened to enforce the stricter Phase 3 multi-stage readiness semantics).
  - All root diagnostic release suites (**256 passed; 0 failed; 2 historical ignored**) pass with zero regressions.

---

## 2. Windows System Restore Infrastructure (`recovery/src/restore_point.rs`)

- **Availability & Protection Status Detection (`probe_protection`):** Reads `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore` (`DisableSR`, `RPSessionInterval`, read-only `SystemRestorePointCreationFrequency`) and `VSS` service state, classifying into `SystemRestoreAvailability` (`Available`, `SystemProtectionDisabled`, `ServiceUnavailable`, `AccessDenied`, `Unsupported`, `Unknown`).
- **Restore Point Enumeration & Unique Marker Verification (`create_verified_restore_point`):**
  1. Verifies System Protection is enabled (`Available` + `protection_enabled == Some(true)`).
  2. Enumerates existing points and records `previous_max_sequence`.
  3. Formats a strict ASCII transaction marker `PCDX-V7-{tx_tag}` and requests restore point creation via official Windows APIs only.
  4. **Respects Windows Frequency Restrictions:** NEVER modifies `SystemRestorePointCreationFrequency` and NEVER attempts to bypass Windows' 24-hour (1440-minute) frequency cooldown. Detects throttling (`RestorePointError::FrequencyThrottled`) and fails closed.
  5. Re-enumerates restore points and requires a **strictly newer sequence number** (`observed_max > previous_max_sequence`, rejecting stale/reused sequences with `RestorePointError::StaleOrReusedSequence`) AND an exact match on the unique `PCDX-V7-{tx_tag}` marker (rejecting unrelated points with `RestorePointError::MarkerNotFound`).
- **Bilingual Errors:** Every `RestorePointError` variant carries `BilingualError { en, ar }` explanations.
- **Emergency / Undo Independence:** `rollback_transaction`, `undo_last_optimization`, and `emergency_recover_all` NEVER invoke restore point creation and remain available even when System Restore is disabled, throttled, or broken.

---

## 3. Tamper-Resistant Recovery Architecture (`recovery/src/crypto.rs`, `recovery/src/engine.rs`)

- **Zero-Dependency Cryptography (`recovery/src/crypto.rs`):** RFC 6234 SHA-256, RFC 2104 HMAC-SHA256, constant-time byte comparison (`constant_time_eq`), hex codec, and Windows `BCryptGenRandom`.
- **Authenticated Write-Ahead Recovery Engine (`RecoveryEngine`):**
  - `recovery-journal.v2`: Every frame (`AuthFrame` v2, `#[serde(deny_unknown_fields)]`) chains `previous_mac` and computes an HMAC-SHA256 tag over `(domain, sequence, previous_mac, payload)`, defending against **malicious payload rewrites** (unlike CRC32 alone, an attacker without the key cannot forge valid frames).
  - `recovery-head.v2.seal`: Separate atomic HMAC-authenticated head seal recording `(domain, count, latest_mac, seal_mac)` written via write + `sync_all` + rename + read-back verification, defending against **trailing-suffix truncation attacks** where an attacker drops committed frames from the end of the journal.
  - **Original-State Snapshots:** Captures exact pre-tweak values via `ResourceAdapter::read` before writing `Prepare`, rejecting `PolicyControlled`, `Unsupported`, `AccessDenied`, and read failures fail-closed with zero writes.
  - **External Modification Conflict Detection:** On rollback of a verified `StepPhase::Applied` step, requires the live resource to still hold its applied `desired` value — catching external modifications even on **boolean settings** flipped back by the user or Windows — while keeping idempotent crash recovery on interrupted `StepPhase::Intent` and `StepPhase::UndoIntent` steps.
  - **Selective Rollback, Undo Last Optimization & Independent Emergency Recovery:** Reverse-dependency preflight, dependency completeness checks, newer-transaction conflict checks, `undo_last_optimization`, and `emergency_recover_all`.
- **Honest Threat Model & Residual Limitations:**
  - In Phase 3, the 32-byte HMAC key is injected programmatically into `RecoveryEngine::create`/`open`. Before production deployment in Phase 4+, key custody must be sealed per machine using Windows DPAPI (`CryptProtectData` with `CRYPTPROTECT_LOCAL_MACHINE`) inside an administrator-only ACL directory (`%ProgramData%\PCDetectiveX\Recovery`).
  - A local attacker who already holds `SYSTEM` or Administrator privileges with full disk and DPAPI access sits outside software-only tamper-resistance boundaries.

---

## 4. Protected Short-Lived Privileged Worker (`optimizer/src/worker.rs`, `optimizer/src/bin/pcdx_worker.rs`)

- **No Permanent Service & No Kernel Driver:** Main PC DETECTIVE X application remains non-elevated (`asInvoker`). `pcdx-optimizer-worker.exe` is invoked on demand and exits immediately after a single request (`short_lived_worker: true`, `permanent_service: false`, `kernel_driver: false`).
- **Protected Installation & Integrity Verification (`validate_install_integrity`):**
  - Rejects relative paths, UNC paths (`\\...`), `..` traversal, and non-protected directories (e.g. `%TEMP%`, `%LOCALAPPDATA%`). Requires protected admin install roots (`C:\Program Files\PC Detective X`, `C:\Program Files (x86)\PC Detective X`).
  - `WindowsInstallInspector` (read-only Win32 `GetFileAttributesW` + `GetNamedSecurityInfoW` + `ConvertSidToStringSidW` + SHA-256) inspects every ancestor directory for symlink/junction reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`), verifies owner is privileged (`Administrators`/`SYSTEM`/`TrustedInstaller`) with no non-admin write ACEs, and verifies constant-time SHA-256 pins for both the worker executable and pinned companion dependencies.
- **Caller & Session Boundary (`validate_caller`):**
  - Requires `is_elevated == true` AND `uac_explicitly_approved == true`.
  - Rejects Session 0 (`session_id == 0`) and cross-session mismatches (`caller.session_id != req.target_session_id`).
  - Requires valid interactive user SID (`S-1-5-21-<a1>-<a2>-<a3>-<rid>`, `rid >= 1000`, explicitly rejecting `SYSTEM` `S-1-5-18`, `LocalService`, `NetworkService`, `Everyone`, and `Guest`) matching `req.target_user_sid`.
- **Typed Allowlisted Protocol (`#[serde(deny_unknown_fields)]`):**
  - Only four operations exist: `ApplyApprovedPlan`, `RollbackTransaction`, `UndoLastOptimization`, and `EmergencyRecover`.
  - Arbitrary shell commands, scripts, executable paths, or raw registry paths are structurally unrepresentable and fail deserialization with bilingual EN/AR errors.
- **Replay Protection, Locks & Timeouts:**
  - Durable file-backed `NonceLedger` (`worker-nonces.v1.jsonl` + exclusive lock + `sync_all`) rejects replayed nonces (`WorkerError::ReplayDetected`).
  - Enforces TTL (`<= 300s`), clock skew (`<= 30s`), execution timeout (`100..=60_000 ms`), and OS-level exclusive transaction lock (`WorkerError::TransactionLocked`).
- **Independent Plan Revalidation Inside Worker:**
  - Never trusts caller-supplied Dry Run results. Re-loads compiled `catalog()`, runs a fresh `Scan`, recomputes `preview(...)`, verifies `gaming_gate_clear`, verifies `dry_run_valid && all_items_eligible`, verifies constant-time `plan_digest` match (catching state drift or tampering), enforces `PHASE3_EXECUTABLE_ALLOWLIST` (`["visual.animation"]`), creates a verified restore point (`ApplyApprovedPlan` only), checks `ExecutionReadiness::AuthorizedExecutable`, and executes via `RecoveryEngine`.

---

## 5. First Limited Windows Adapter: `visual.animation` (`optimizer/src/adapters/visual_animation.rs`)

- **Documented Win32 APIs Only:** Uses `user32!SystemParametersInfoW` (`SPI_GETANIMATION = 0x0048`, `SPI_SETANIMATION = 0x0049`, `ANIMATIONINFO { cbSize: 8, iMinAnimate }`, `SPIF_UPDATEINIFILE | SPIF_SENDCHANGE`) and strictly read-only `advapi32!RegOpenKeyExW`/`RegQueryValueExW` against `Policies\Explorer\TurnOffSPIAnimations` (`HKLM` and `HKCU`) to detect Group Policy enforcement.
- **Fail-Closed Validation:** Rejects any `ResourceId` other than `visual.animation`, rejects non-boolean or absent desired values, refuses to write when `PolicyControlled` or `Unsupported` or `AccessDenied`, and verifies the post-write state via a fresh read (catching silent OS no-ops).
- **Host Safety Gate:** `Win32VisualAnimationBackend::read_only()` passed live read-only smoke verification on this Windows 11 Pro `26300` host (matching `SystemInformation::IsMinimizeRestoreAnimationEnabled = false`) and structurally refused `write_animation(...)` with zero writes.

---

## 6. Improved Multi-Stage Readiness Semantics (`optimizer/src/lib.rs`)

The ambiguous single `ready_for_execution: bool` on `Preview` has been replaced with explicit multi-stage semantics (`ExecutionReadiness`, `dry_run_valid`, `all_items_eligible`, `recovery_checkpoint_verified`, `authorized_for_execution`, `plan_digest`, and `Preview::evaluate_authorization(...)`):

| `ExecutionReadiness` State | Meaning | Returned by Dry Run? |
|---|---|---|
| `Blocked` | Blockers, unknown/policy/unsupported state, active gaming, protected/conditional/non-adapted targets, or zero effective changes. | Yes |
| `DryRunValidOnly` | Conflict-free Dry Run plan where all items are supported, `Eligible`, and backed by an allowlisted adapter — **NO verified recovery checkpoint and NO authorization yet**. | Yes (maximum Dry Run state) |
| `CheckpointVerifiedAwaitingAuthorization` | Valid eligible plan + valid `RestorePointVerification` exist, awaiting explicit user & UAC worker authorization. | Never from Dry Run alone |
| `AuthorizedExecutable` | Valid eligible plan + verified restore point checkpoint + explicit authorization + Phase 3+ adapter allowlist satisfied. | Never from Dry Run alone |

`DryRunPrerequisites` also preserves `elevation_required` (per-tweak admin scope) while adding explicit `restore_point_elevation_required` so users see clearly that creating the mandatory Windows System Restore checkpoint requires UAC approval even for user-scoped tweaks like `visual.animation`.

---

## 7. Catalog Classification Review (`145` Definitions) & Conditional Graduation Policy

Current catalog breakdown (`optimizer/catalog.tsv`, **145** total definitions, unchanged from Phase 2):

| Class | Count | Current Phase 3 Execution Policy |
|---|---|---|
| `Eligible` (`E`) | **1** (`visual.animation`) | Allowlisted in `PHASE3_EXECUTABLE_ALLOWLIST`; mocked end-to-end verified; live writes pending disposable VM gate. |
| `Conditional` (`C`) | **40** | Blocked in Dry Run and worker until graduated in Phase 4+ after passing all 7 graduation gates below. |
| `Informational` (`I`) | **42** | Permanently read-only diagnostic/Tweak Detective observations (risky or hardware/workload-dependent overrides such as `Win32PrioritySeparation`, `TCPNoDelay`, `EnablePrefetcher`, `DiagTrack`). |
| `Protected` (`P`) | **62** | Permanently read-only security, licensing, Defender, Update, Wi-Fi/Cellular, BitLocker, and core OS integrity targets. |

### Breakdown of the `40` `Conditional` Tweaks by Adapter Family

| Source Family | Count | Catalog IDs | Primary Qualification Requirement Before Graduation |
|---|---|---|---|
| **Services** (`Service`) | **20** | `svc.appvclient`, `svc.bluetoothuserservice` (`_*`), `svc.btagservice`, `svc.bthavctpsvc`, `svc.bthserv`, `svc.cscservice`, `svc.fax`, `svc.mapsbroker`, `svc.spooler`, `svc.ssdpsrv`, `svc.ssh-agent`, `svc.tabletinputservice`, `svc.tzautoupdate`, `svc.wmpnetworksvc`, `svc.wpnuserservice` (`_*`), `svc.wsearch`, `svc.xblauthmanager`, `svc.xblgamesave`, `svc.xboxgipsvc`, `svc.xboxnetapisvc` | Typed SCM adapter capturing exact `StartType` (`Automatic` / `DelayedAuto` / `Manual` / `Disabled`), service triggers & delayed-start flags, dynamic per-user template/instance semantics (`_*`), dependency graph enforcement (`svc.btagservice`/`svc.bthavctpsvc` -> `svc.bthserv`), and hardware/usage checks (`bluetooth`, `printers`, `xbox`). |
| **Network Adapter Properties** (`Adapter`) | **7** | `nic.energy-efficient-ethernet`, `nic.advanced-eee`, `nic.green-ethernet`, `nic.interrupt-moderation`, `nic.jumbo-packet`, `nic.power-saving-mode`, `nic.gigabit-lite` | Per-interface GUID/LUID targeting (never wildcard all NICs), typed driver registry keyword & allowed value enumeration (non-binary values like Jumbo Packet sizes), Ethernet presence check, explicit network-disconnect warning, and post-change link-up verification. |
| **Scheduled Tasks** (`Task`) | **6** | `task.dmclient`, `task.dmclientonscenariodownload`, `task.mapstoasttask`, `task.mapsupdatetask`, `task.background-synchronization`, `task.logon-synchronization` | Typed Task Scheduler COM/Win32 adapter targeting exact canonical full task paths, preserving task XML/enabled state, and verifying task existence without altering triggers or security descriptors. |
| **User Registry** (`Registry`) | **3** | `reg.gamedvr-enabled`, `reg.appcaptureenabled`, `privacy.advertising` | Typed HKCU Registry adapter capturing exact value existence (`Absent` vs `Present` + `REG_DWORD`), respecting `HKLM\...\Policies\...\AllowGameDVR` cross-key `PolicyControlled` checks, and deleting absent values cleanly on rollback. |
| **Power & Optional Features** (`Fact`) | **3** | `power.balanced`, `power.performance`, `features.xps` | Power: typed `powercfg` / `PowerSetActiveScheme` GUID adapter capturing the exact previous active scheme GUID (including OEM/custom schemes like `Khorvie's PowerPlan`) so rollback restores the exact prior scheme. Optional Feature (`features.xps`): DISM/CBS optional-feature adapter handling reboot-pending state and payload verification cleanly. |
| **User Startup** (`Startup`) | **1** | `startup.pcdx` | Scoped strictly to PC Detective X's own `HKCU\...\Run\PCDetectiveX` entry with exact path/absence snapshot. |

### Mandatory 7 Graduation Gates (`Conditional` -> Executable in Phase 4+)

No `Conditional` tweak may move to `Eligible` or enter the worker's executable allowlist until ALL seven gates are satisfied:
1. **Dedicated Typed Adapter:** Implemented via official Win32/COM/CIM APIs (no raw shell command construction) with strict resource-ID allowlisting.
2. **Exact Lossless Snapshot & Restoration:** Captures exact pre-tweak representation (value type, non-binary startup mode/GUID, or exact absence) and proves round-trip restoration without guessing Windows defaults.
3. **Policy & Ownership Honesty:** Detects Group Policy / MDM / TrustedInstaller / AccessDenied control and fails closed without attempting overrides.
4. **Hardware, Dependency & Scope Verification:** Verifies required hardware capability, acyclic prerequisite/conflict rules, and explicit User vs Machine scope inside the elevated worker's fresh scan.
5. **Bilingual Risk, Impact & Reboot/Sign-Out Disclosure:** Verified accurate Arabic (RTL) and English (LTR) warnings matching actual OS impact (`admin`, `restart`, `sign_out`, `network`).
6. **Disposable Windows VM Acceptance:** Proven live apply + post-write verify + reboot/sign-out persistence (where applicable) + external-change conflict test + exact rollback & emergency recovery on clean Windows 10/11 VMs.
7. **Zero Security / Gaming Regression:** Verified against Defender/VBS/HVCI/Secure Boot preservation and the gaming/anti-cheat safety gate.

---

## 8. Verification Evidence — 2026-11-26 (Rust `1.94.1` x64 MSVC, Non-Admin Token, Gaming Gate Clear)

| Verification Command / Probe | Observed Result |
|---|---|
| `scripts/run_rc3_post_gaming_validation.ps1 -CheckGateOnly` | **PASS** (`POST_GAMING_GATE_CLEAR`, ExitCode `0`) |
| `optimizer/tests/read_only.ps1` (AST command allowlist) | **PASS** (`PASS: fixed provider command inventory and script syntax`, ExitCode `0`) |
| `cargo fmt -- --check` (root, `recovery/`, `optimizer/`) | **PASS** (all 3 ExitCode `0`) |
| `cargo clippy --offline --locked --all-targets -- -D warnings` (`CARGO_INCREMENTAL=0`, all 3 manifests) | **PASS** (all 3 ExitCode `0`, **0 warnings**) |
| `cargo test --release --offline --locked --manifest-path recovery/Cargo.toml` | **PASS** (**14 unit + 1 CLI integration = 15 passed; 0 failed; 0 ignored**) |
| `cargo test --release --offline --locked --manifest-path optimizer/Cargo.toml` | **PASS** (**21 Phase 2 + 7 Phase 3 = 28 passed; 0 failed; 0 ignored**) |
| `cargo test --release --offline --locked --no-fail-fast` (root diagnostics, isolated `PCDX_DATA_DIR`) | **PASS** (**33 suites: 256 passed; 0 failed; 2 historical ignored**) |
| `cargo build --release --offline --locked --bins` (`recovery/` & `optimizer/`) | **PASS** (`pcdx-emergency-recovery`, `pcdx-optimizer`, `pcdx-optimizer-worker` built cleanly) |
| Live read-only `pcdx-optimizer-worker.exe self-check` | **PASS** (`short_lived_worker=true`, `permanent_service=false`, `kernel_driver=false`, `live_host_writes_enabled=false`, `is_elevated=false`, `under_protected_install_root=false`, `owner_is_privileged=false`, `non_admin_write_acl_present=true`, `has_reparse_point_in_path=false`, SHA-256 `3BBE429A79A41AEC824B35C33B69A4EF8D1DA09F6ACC6A44BFAFDC60DFF3BCFA`) |
| Live read-only `pcdx-optimizer.exe preview visual.animation=on` | **PASS** (`dry_run=true`, `dry_run_valid=true`, `all_items_eligible=true`, `recovery_checkpoint_verified=false`, `authorized_for_execution=false`, `readiness="DryRunValidOnly"`, 64-hex `plan_digest`) |
| Live read-only `Win32VisualAnimationBackend::read_only()` & `WindowsRestorePointBackend::read_only()` | **PASS** (reads host state non-mutatingly; structurally refuses live writes on host) |
| Host cleanliness & lockfile check | **PASS** (`PawnIO` `1060`, `PcdxThermalBroker` `1060`, `DriverStore` PawnIO `0`, `%LOCALAPPDATA%\PCDetectiveX` `False`, host `visual.animation` unchanged `False`, `Cargo.lock` diff `0` across all 3 manifests, `git remote -v` empty) |

---

## 9. Pending Real Windows VM Acceptance Gates (Not Yet Executed)

Because no hypervisor or disposable VM (`Hyper-V`, `VirtualBox`, `VMware`) is installed on this host machine and host writes are strictly forbidden, the following real-OS acceptance gates remain **PENDING** before Phase 3/4 live execution can be cleared:

1. **Real Windows System Restore End-to-End (Disposable Win10 22H2 + Win11 VM):** Live elevated `Checkpoint-Computer` creation, real WMI `root/default:SystemRestore` enumeration matching `PCDX-V7-{tx_tag}`, real 24-hour frequency cooldown throttling test (without modifying `SystemRestorePointCreationFrequency`), and System Protection disabled fail-closed test.
2. **Real `visual.animation` Live Apply & Exact Restore (Disposable VM):** Real `SPI_SETANIMATION` write (`true -> false -> verify -> external change conflict -> exact restore to true`), real `TurnOffSPIAnimations` Group Policy test, and sign-out/reboot persistence check.
3. **Real Protected Install Path, UAC & ACL Boundary (Disposable VM):** Installing `pcdx-optimizer-worker.exe` under `C:\Program Files\PC Detective X` with admin-only ACLs, launching from non-elevated `asInvoker` parent via UAC, verifying real `WindowsInstallInspector` pass on protected path vs rejection on user-writable/junctioned copy, and verifying real DPAPI key sealing (to be finalized before production release).
4. **Real Crash / Power-Cut & Safe Mode / WinRE Emergency Recovery (Disposable VM):** Abrupt termination mid-apply, relaunch recovery, and offline Emergency Recovery verification without System Restore creation.
5. **Do NOT begin Phase 4 without explicit user authorization.**
