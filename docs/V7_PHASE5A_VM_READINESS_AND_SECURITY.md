# PC Detective X V7.0 — Phase 5A: Real Windows Acceptance Preparation, VM Readiness Audit & Security Prerequisites

- **Branch:** `feat/v7-detective-optimizer`
- **Base Commit (Phase 4C Accepted):** `3ce5a32c0a2d9b79a49dbd7cb1dcbd5b08654cb5`
- **Execution Mode:** **GAMING SAFETY MODE ACTIVE** (`ROB RUN` + `Easy Anti-Cheat` running on host during Phase 5A).
- **Host Safety Guarantee:** Zero Windows modifications, zero host virtualization/BIOS/security changes, zero installations, zero heavy compilation/tests/Clippy/benchmarks executed while gaming was active.

---

## 1. Confirmed Read-Only Host VM Readiness Audit

All checks were strictly read-only WMI/CIM/filesystem queries (zero changes, zero probing of game/anti-cheat processes):

| Check | Confirmed Value on Host | Assessment |
|---|---|---|
| OS | `Microsoft Windows 11 Pro` (Build `26300`) | Supports Hyper-V & modern Type-2 hypervisors |
| CPU | `Intel Core i9-14900KF` (24 Cores / 32 Threads) | Ample CPU headroom for Win10 + Win11 VMs |
| CPU Virtualization Extensions | `SecondLevelAddressTranslationExtensions = True`, `VMMonitorModeExtensions = True` | Hardware fully supports Intel VT-x + SLAT/EPT |
| **UEFI/BIOS VT-x Firmware Status** | **`VirtualizationFirmwareEnabled = False`** (`ASUS PRIME B760-PLUS`, BIOS `1825`) | **BLOCKER #1:** Intel VMX/VT-x is currently **disabled in UEFI/BIOS** |
| Host Hypervisor Present | `HypervisorPresent = False` | Bare-metal gaming host (zero hypervisor overhead) |
| Host VBS / HVCI | `VBS_Status = 0` (Off), `SecurityServicesConfigured = 0`, `Running = 0` | Bare-metal gaming host (VBS/HVCI disabled) |
| Memory (RAM) | `31.76 GB` total (`13.13 GB` free during active game) | Sufficient for an `8 GB` guest VM once gaming closes |
| Storage (`C:`) | `1,508.99 GB` free of `1,862 GB` (NTFS NVMe) | Ample space for disposable Win10 (`22H2`) + Win11 (`24H2`) VMs (~60–80 GB each) |
| Existing VM Software | `Hyper-V = False`, `Windows Sandbox = False`, `VirtualBox = False`, `VMware Workstation/Player = False`, `QEMU = False` (`wsl.exe` stub present, hypervisor off) | **BLOCKER #2:** No hypervisor installed or enabled yet |
| Local Windows ISO Media | `0` ISO files found in `C:\PCDX`, `Downloads`, `Desktop`, `Documents` | **BLOCKER #3:** Official Microsoft Win10 `22H2` & Win11 `24H2` ISOs not downloaded yet |

---

## 2. Gaming Performance & Anti-Cheat Impact Analysis + Recommended Disposable VM

### Recommended Option A (Best for a Gaming Host): **VMware Workstation Pro (Free for Personal Use)** + **Intel VT-x Enabled in BIOS ONLY**

- **Host Hypervisor Stays OFF (`HypervisorPresent = False`, `VBS_Status = 0`):** Enabling Intel VT-x (`Intel (VMX) Virtualization Technology`) in the ASUS UEFI/BIOS alone does **not** activate Windows Hyper-V, VBS, or HVCI.
- **Gaming Performance Impact:** **0% FPS / 0% frame-time impact** on bare-metal gaming when VMware Workstation is closed (unlike Hyper-V, which turns the host OS itself into a virtualized root partition at boot).
- **Anti-Cheat Compatibility (Easy Anti-Cheat, BattlEye, Vanguard, Ricochet):**
  - When VMware is **not running**, Intel VT-x enabled in BIOS is standard on gaming PCs and causes **zero conflicts** with Easy Anti-Cheat or other kernel anti-cheats.
  - **Operational Rule:** Never run any VM concurrently while playing anti-cheat games (stop/close VMware Workstation completely before gaming).
- **Why VMware Workstation Pro fits `VM-01..VM-14` best:**
  - Native **vTPM 2.0 + UEFI Secure Boot** for Windows 11 `24H2` without hacks.
  - Instant named snapshots (clean baseline -> pre-apply -> post-apply -> revert in seconds).
  - True **Hard Power Off** button for **`VM-12`** (real power-cut crash test at journal/seal sync boundary!).
  - Clean Safe Mode (`msconfig` / `bcdedit /set {current} safeboot minimal`) for **`VM-13`**.

### Alternative Option B (Zero Third-Party Downloads, Built Into Windows 11 Pro): **Microsoft Hyper-V**

- Already included in Windows 11 Pro (`Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All`), native vTPM 2.0, checkpoints, and `Stop-VM -TurnOff` for `VM-12`.
- **Trade-off for Gaming Host:** Enabling Hyper-V sets `HypervisorPresent = True` on every boot (which can introduce 1–5% overhead in some CPU-bound games and changes timer/virtualization visibility). Returning to pure bare-metal gaming requires toggling `bcdedit /set hypervisorlaunchtype off` + reboot before gaming, and `bcdedit /set hypervisorlaunchtype auto` + reboot when running VM tests.

### Exact Setup Requirements & Commands (FOR LATER USER APPROVAL ONLY — NOT EXECUTED!)

1. **Step 1 (BIOS — Manual User Action):** Reboot -> Enter ASUS PRIME B760-PLUS UEFI (`Del`/`F2`) -> `Advanced -> CPU Configuration -> Intel (VMX) Virtualization Technology -> Enabled` -> Save & Exit.
2. **Step 2 (Official Microsoft ISOs — User Download):**
   - Windows 10 `22H2` (x64) official ISO from Microsoft Software Download.
   - Windows 11 `24H2` (x64) official ISO from Microsoft Software Download.
3. **Step 3 (Hypervisor Setup — Choose ONE after explicit user approval):**
   - **Option A (Recommended — VMware Workstation Pro):** Download official VMware Workstation Pro installer from Broadcom (free for personal use), keep Windows `Hyper-V` / `Virtual Machine Platform` / `VBS` OFF, create two disposable VMs (`4 vCPU`, `8 GB RAM`, `60 GB` dynamic VMDK, vTPM enabled on Win11, local Standard User `pcdx_user` + separate local Admin `pcdx_admin`, System Protection enabled on `C:`).
   - **Option B (Hyper-V via Elevated PowerShell — ONLY if approved):**
     ```powershell
     Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All -NoRestart
     # Reboot, run VM-01..VM-14, then to return to bare-metal gaming:
     # bcdedit /set hypervisorlaunchtype off
     ```

---

## 3. Phase 3B / Phase 5A Security Prerequisites Implemented

All changes below were written cleanly in Rust **without adding any external crate (`Cargo.lock` unchanged)** and **strictly preserve `visual.animation` as the sole allowlisted adapter while real host writes remain disabled**:

1. **OS-Verified Parent Process & Anti-PID-Reuse Authentication (`optimizer/src/worker.rs`):**
   - Extended `OsCallerIdentity` with `parent_pid`, `parent_creation_time_100ns`, `parent_created_before_worker`, `parent_image_path`, and `parent_image_sha256`.
   - Implemented kernel-verified `win32_security::inspect_parent_process_os_verified()` using `ntdll!NtQueryInformationProcess(GetCurrentProcess(), ProcessBasicInformation=0)` (inspects **only** our own parent PID — zero system-wide process enumeration, anti-cheat friendly!), `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, `GetProcessTimes` (rejects PID-reuse attacks where parent creation timestamp >= worker creation timestamp), `QueryFullProcessImageNameW`, Windows CNG SHA-256 of the parent binary, `OpenProcessToken(TokenUser)`, and `ProcessIdToSessionId`.
   - Added `ParentProcessAuthPolicy` and `authorize_os_caller_with_parent_policy(...)` to enforce trusted parent install root, pinned parent SHA-256, and strict `parent_created_before_worker` check.
   - Enforced `parent_created_before_worker` inside `authorize_os_caller(...)` for `SeparateAdminOverTheShoulder` UAC elevation while keeping fail-closed `Scope::User` rejection (`WorkerError::UserScopeProfileMismatch`) whenever `effective_target_user_sid != worker_process_sid`.
2. **Authenticated Worker Request Envelope, HMAC Key Trust Boundary & Zero-Temp-File `--stdin` Channel (`optimizer/src/worker.rs`, `optimizer/src/bin/pcdx_worker.rs`):**
   - Added `WorkerRequestEnvelope` (`#[serde(deny_unknown_fields)]`), `seal_request_envelope(...)`, `verify_request_envelope(...)`, and `verify_authenticated_request_envelope(...)` using Windows CNG HMAC-SHA256 bound to `(envelope_version, parent_pid, parent_creation_time_100ns, canonical_request)` with constant-time verification.
   - **Enforced HMAC Key Trust Boundary:** Rejects weak all-zero channel keys, rejects any reuse of the admin-only DPAPI recovery journal `master_key` as `channel_key` (`channel_key != recovery_master_key`), and binds envelope verification atomically to `authorize_os_caller_with_parent_policy(...)` so an unauthorized caller can never self-authorize by fabricating its own channel key.
   - Upgraded `pcdx-optimizer-worker.exe validate-request` to support `--stdin` (zero temporary request file written to disk) and added anti-symlink + `MAX_REQUEST_BYTES` (`128 KiB`) validation when a file path is provided.
3. **Standalone Emergency Recovery CLI & Non-Bypassable OS Hardware VM Gate (`recovery/src/keystore.rs`, `recovery/src/main.rs`):**
   - Preserved Phase 1 `status <DIR>` and `rollback <DIR> <TX>` commands.
   - Added read-only kernel SMBIOS hardware VM verification (`detect_disposable_vm_hardware_readonly()` reading `HKLM\HARDWARE\DESCRIPTION\System\BIOS` `SystemManufacturer` / `SystemProductName` / `BIOSVendor` via Win32 `advapi32!RegOpenKeyExW`/`RegQueryValueExW`) and `WindowsDpapiProvider::for_verified_disposable_vm()`.
   - Added `inspect-v2 <DIR>` (100% read-only ACL, reparse-point, SMBIOS hardware VM evidence, and key/journal/seal inspection) and `verify-v2-dpapi <DIR> --confirm-vm-dpapi` (requires CLI flag, `PCDX_DISPOSABLE_VM_APPROVED=YES_DISPOSABLE_VM_ONLY`, **AND** OS SMBIOS hardware VM verification — caller-controlled arguments and environment variables alone can **NEVER** unlock DPAPI on a bare-metal host!).
4. **Regression Tests Added (`optimizer/tests/phase3.rs`, `recovery/src/keystore.rs`, `tests/optimizer_v7_phase4c_test.rs`):**
   - `optimizer/tests/phase3.rs::phase5a_parent_process_auth_pid_reuse_guard_and_authenticated_request_envelope`
   - `recovery/src/keystore.rs::vm_hardware_gate_tests::{hypervisor_signature_classifier_distinguishes_vms_from_bare_metal, bare_metal_host_cannot_unlock_disposable_vm_dpapi}`
   - `tests/optimizer_v7_phase4c_test.rs::phase5a_metric_specific_0_1_pct_sufficiency_single_run_unpaired_and_missing_critical_guards`

---

## 4. Benchmark Statistical Integrity Improvements (`src/diagnostics/v7_benchmark.rs`)

- **Metric-Specific Sample Sufficiency (`MetricOutcome::InsufficientSamples`):**
  - `Avg FPS` & `P50`: `>= 300` frames and `>= 15s`
  - `1% Low FPS`, `P95`, `P99`, `Stutters/min`: `>= 1,000` frames and `>= 30s`
  - `0.1% Low FPS`: `>= 5,000` frames and `>= 45s`
  - Metrics below their floor are visibly flagged `InsufficientSamples` (`عينات غير كافية`) and excluded from driving an improvement verdict.
- **Zero Single-Run or Unpaired Improvement Claims (`StatisticalConfidence`):**
  - Single-run (`1 vs 1`) -> `PreliminarySingleRunUnverified` -> **never** returns `BenchmarkVerdict::MeasurableImprovement` (downgraded to `InsufficientEvidence` with explicit bilingual explanation).
  - Unpaired multi-run (`n_a != n_b`) -> `UnpairedMultiRunUnverified` -> **never** returns `BenchmarkVerdict::MeasurableImprovement`.
- **Missing Critical Metadata Explicitly Distinguished from Verified Matching (`ConditionVerificationStatus`):**
  - Separates critical conditions (`Executable`, `CPU model`, `GPU model`, `GPU driver version`, `Resolution`, `Graphics settings`, `FPS cap`) from advisory notes (`Game version`, `Active power plan`).
  - Missing critical metadata produces `ConditionVerificationStatus::MissingCriticalMetadata` + `StatisticalConfidence::UnverifiedMissingCriticalConditions` and **blocks** `MeasurableImprovement` until critical conditions are recorded and verified matching.

---

## 5. Honest Audit of `VM-01..VM-14` Harness Coverage (`scripts/v7_vm_acceptance_harness.ps1`)

| ID | Scenario | Honest Execution Kind | Harness Support Status |
|---|---|---|---|
| `VM-01` | Standard user & separate admin baseline | `AutomatedVmCheck` | Automated in `RunLiveVmSuite` (`Get-LocalUser` + `S-1-5-32-544`) |
| `VM-02` | Hardened `Program Files` ACLs, manifest pin + `%TEMP%` rejection | `AutomatedVmCheck` | Automated in `PrepareVmAcl` + `RunLiveVmSuite` |
| `VM-03` | Interactive UAC Split-Token, Separate-Admin & Cancel zero-write | `InteractiveVmGuided` | Guided runbook step (requires real interactive desktop UAC dialog) |
| `VM-04` | Real Windows System Restore + WMI unique marker verification | `AutomatedVmCheck` | Automated in `RunLiveVmSuite` (elevated VM session) |
| `VM-05` | 24-hour Windows cooldown fail-closed check (zero bypass) | `AutomatedVmCheck` | Automated in `RunLiveVmSuite` immediately after `VM-04` |
| `VM-06` | System Protection / VSS disabled fail-closed check | `InteractiveVmGuided` | Guided runbook step (toggle SR/VSS inside VM, verify fail-closed) |
| `VM-07` | First real `visual.animation` apply & verify | `InteractiveVmGuided` | Guided runbook step (gated behind `VM-01..VM-06` PASS) |
| `VM-08` | Exact original-state rollback without new restore point | `InteractiveVmGuided` | Guided runbook step |
| `VM-09` | External modification conflict detection | `InteractiveVmGuided` | Guided runbook step |
| `VM-10` | Interrupted apply & interrupted rollback reconciliation | `InteractiveVmGuided` | Guided runbook step |
| `VM-11` | Standalone CLI emergency recovery (no GUI, no System Restore) | `AutomatedVmCheck` | Automated in `RunLiveVmSuite` (`inspect-v2` + `verify-v2-dpapi`) |
| `VM-12` | Hypervisor hard Power-Off at sync boundary & post-boot recovery | `HypervisorManualTrigger` | Manual hypervisor Power-Off + automated `PostPowerCutVerify` |
| `VM-13` | Safe Mode (Minimal) DPAPI & offline recovery feasibility | `RebootSafeModeGuided` | Manual Safe Mode reboot + automated `SafeModeVerify` |
| `VM-14` | Clean uninstallation preserving protected recovery data & DPAPI key | `AutomatedVmCheck` | Automated post-uninstall hash & presence check in `UninstallPreserveVerify` |

---

## 6. Isolated VM Acceptance Package (`dist/V7_VM_ACCEPTANCE_PACKAGE/`)

- Location: `C:\PCDX\pc-detective-x\dist\V7_VM_ACCEPTANCE_PACKAGE\`
- Contents: `bin/` (existing pre-built Phase 4C release binaries), `scripts/` (`v7_vm_acceptance_harness.ps1`, `game_safety.ps1`, `vm_scripts_guard.ps1`), `SHA256SUMS.txt`, `PACKAGE_MANIFEST.json`, and `VM_ACCEPTANCE_RUNBOOK_W10_W11.md`.
- **IMPORTANT POST-GAMING REQUIREMENT:** Because Gaming Safety Mode prohibited running `cargo build --release` while `ROB RUN` was active, `PACKAGE_MANIFEST.json` explicitly flags `"rebuild_required_after_gaming": true`. After gaming ends, run the full post-gaming verification & release rebuild to refresh `dist/V7_VM_ACCEPTANCE_PACKAGE/bin/` and `SHA256SUMS.txt` before copying the package into any disposable VM!

---

## 7. Honest Post-Gaming Validation Status & Host OS Blocker

- **Post-Gaming Safety Gate:** **PASS** (`POST_GAMING_GATE_CLEAR: Standard user verified and zero active games/anti-cheat detected.`).
- **Passed Checks (Confirmed):**
  - `cargo clippy --manifest-path recovery/Cargo.toml --offline --locked --all-targets -- -D warnings`: **PASS (0 warnings, 0 errors)** (including Win32 SMBIOS VM hardware gate & `recovery/src/main.rs` CLI).
  - `cargo clippy --manifest-path optimizer/Cargo.toml --offline --locked --all-targets -- -D warnings`: **PASS (0 warnings, 0 errors)** (including parent-process auth, HMAC trust boundary & `phase3.rs` tests).
  - `optimizer/tests/vm_scripts_guard.ps1` & `optimizer/tests/read_only.ps1`: **PASS**.
  - `git diff --check`, `git fsck --full --strict`, `Cargo.lock` diff = `0`, zero host mutations.
- **BLOCKED BY WINDOWS HOST SECURITY POLICY — Windows Smart App Control (`VerifiedAndReputablePolicyState = 1`, `os error 4551`, CodeIntegrity Event IDs `3118` / `3077` / `3033`):**
  - Between the clean Windows 11 reset (`Evaluation Mode = 2`) and post-gaming validation, Windows automatically transitioned **Smart App Control** to **Enforced Mode (`VerifiedAndReputablePolicyState = 1`)**.
  - Under Smart App Control Enforced Mode, Windows blocks execution/loading of unsigned local developer binaries and Rust proc-macro DLLs:
    - `cargo-fmt` blocked (`os error 4551`).
    - Proc-macro DLLs (`serde_derive-*.dll`, `zerofrom_derive-*.dll`, `displaydoc-*.dll`) blocked when `rustc.exe` attempts `LoadLibraryExW` (`os error 4551`), blocking root `pc-detective-x` Clippy/compilation/tests and `recovery` release test builds.
    - Freshly linked unsigned test binaries (`optimizer\target\release\deps\pcdx_optimizer_worker-*.exe`) blocked (`os error 4551`).
  - **Strict Compliance:** Per security policy and user instruction, Windows Smart App Control / Windows security settings were **NOT** modified or bypassed.
  - **Consequence:** Executing Release tests, rebuilding all 4 Release executables (`pc-detective-x.exe`, `pcdx-optimizer.exe`, `pcdx-optimizer-worker.exe`, `pcdx-emergency-recovery.exe`), and refreshing `dist/V7_VM_ACCEPTANCE_PACKAGE/bin/` remain **BLOCKED** until the user decides whether to:
    1. Turn off Smart App Control manually in Windows Security (`App & browser control -> Smart App Control`) *(note: Microsoft Windows 11 cannot re-enable Smart App Control without resetting Windows)*, **OR**
    2. Keep Smart App Control ON on the host and perform Rust compilation/testing inside a dedicated build VM / WSL2 Linux+cross or Windows Dev VM.
