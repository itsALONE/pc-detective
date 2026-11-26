# PC Detective X V7.0 — Isolated Hyper-V Windows 11 Development & Testing VM Runbook (`PCDX-WIN11-TEST`)

- **Prepared Under:** Gaming Safety Mode (`ROB RUN` + `Easy Anti-Cheat` active on host — lightweight readiness/ISO checks and script preparation ONLY; zero VM start, zero Windows installation, zero compilation).
- **Host Security Invariant:** All host protections (Microsoft Defender, Tamper Protection, Firewall, Secure Boot, VBS/HVCI, and Smart App Control `State = 1`) remain **100% untouched**. Zero personal files or credentials are ever shared with the VM.

---

## 1. Pre-Creation Readiness (Antigravity's earlier observations)

| Check | Confirmed Value | Status |
|---|---|---|
| Microsoft Hyper-V Features | All 7 `Microsoft-Hyper-V*` features `InstallState = 1`, `Hyper-V` PS module `v2.0.0.0` | **PASS** |
| Hyper-V Core Services | `vmms = Auto/Running`, `vmcompute = Running`, `hvhost = Running`, `hns = Running` | **PASS** |
| Host Virtualization | `HypervisorPresent = True` (Intel VT-x + VT-d + SLAT/EPT active) | **PASS** |
| Host Storage & Memory | `C:` **`1,496.53 GB` free** / `1,862 GB` • RAM **`31.76 GB` total** (`15.81 GB` free during gaming) | **PASS** |
| Windows 11 ISO Media | `C:\PCDX\ISO\Windows11_Client_x64_en-us_26300_9457.iso` | **PASS** |
| ISO File Size | `9,047,330,816` bytes (`8.426 GB`) | **PASS** |
| ISO Media Headers | `CD001 = True`, `UDF BEA01 = True`, `UDF NSR = True`, `Bootable El Torito = True` | **PASS** |
| **ISO SHA-256 (Pinned)** | `BD4307DF32BC8AF33B39CCECB1174AEB345386630F89A2B86C7A4E36B55EA650` | **Matches Microsoft English 64-bit reference** |
| Admin Privilege Required | Current agent shell is standard user (`IsAdmin = False`) | **Needs UAC Admin after gaming ends** |

---

## 2. Exact Post-Gaming Execution Sequence (Run ONLY After Gaming Ends!)

### Step 1 — Confirm Gaming Safety Gate Clear (Host, Standard PowerShell)
```powershell
Set-Location C:\PCDX\pc-detective-x
powershell.exe -NoProfile -File .\scripts\run_rc3_post_gaming_validation.ps1 -CheckGateOnly
```
Must print: `POST_GAMING_GATE_CLEAR`.

### Step 2 — Export the reviewed branch (host)
```powershell
powershell.exe -NoProfile -File .\scripts\v7_create_hyperv_win11_vm.ps1 -Mode ExportCleanRepoBundle
```
Review reachable Git history for private artifacts and secrets before transfer. Use a fresh transfer folder, compare the exported SHA-256 on both sides, and record the full exported HEAD separately. Creates `C:\PCDX\VMs\Transfer_CleanRepo_NoSecrets\pc-detective-x_v7_phase5a.bundle` (full verified Git history of `feat/v7-detective-optimizer` + guest scripts ONLY; untracked host data is excluded).

### Step 3 — Create & Configure `PCDX-WIN11-TEST` (Host, **Elevated Administrator PowerShell**)
```powershell
powershell.exe -NoProfile -File C:\PCDX\pc-detective-x\scripts\v7_create_hyperv_win11_vm.ps1 -Mode CreateVm
```
This configures **exact specs** without starting the VM yet:
- Name: `PCDX-WIN11-TEST`, Stored under `C:\PCDX\VMs\PCDX-WIN11-TEST`
- **Generation 2**, **8 vCPUs**, **12 GB static RAM**, **120 GB dynamically expanding VHDX**
- **Secure Boot ON** (`MicrosoftWindows`), **Virtual TPM 2.0 ON**
- **Production Checkpoints** (stored in `C:\PCDX\VMs\PCDX-WIN11-TEST\Snapshots`, automatic checkpoints disabled)
- **Network:** `Default Switch` (NAT with outbound access), `Guest Service Interface` disabled by default
- **DVD:** `C:\PCDX\ISO\Windows11_Client_x64_en-us_26300_9457.iso` verified against pinned SHA-256 and placed first in boot order.

### Step 4 — Start VM & Install Windows 11 (Interactive Manual Step)
```powershell
Start-VM -Name PCDX-WIN11-TEST
vmconnect.exe localhost PCDX-WIN11-TEST
```
1. Press any key when prompted to boot from DVD and complete Windows 11 x64 English setup inside `PCDX-WIN11-TEST` (use a local offline account — do **not** sign in with personal Microsoft accounts or sync host credentials!).
2. Once on the desktop, shut down cleanly or take **Checkpoint #1** from Elevated Host PowerShell:
   ```powershell
   Checkpoint-VM -Name PCDX-WIN11-TEST -SnapshotName '01_CLEAN_WIN11'
   ```

### Step 5 — Bootstrap Accounts, System Protection & Rust 1.94.1 Inside `PCDX-WIN11-TEST`
Copy ONLY `C:\PCDX\VMs\Transfer_CleanRepo_NoSecrets\` into `C:\PCDX_TRANSFER\` inside the VM (e.g., via read-only transfer ISO made from the reviewed files — never share host user profile folders!). Then inside an **Elevated PowerShell in `PCDX-WIN11-TEST`**:
```powershell
powershell.exe -NoProfile -File C:\PCDX_TRANSFER\v7_vm_guest_bootstrap.ps1 -Stage SetupAccountsAndRestore
powershell.exe -NoProfile -File C:\PCDX_TRANSFER\v7_vm_guest_bootstrap.ps1 -Stage InstallDevToolchain
```
Take **Checkpoint #2** on the host:
```powershell
Checkpoint-VM -Name PCDX-WIN11-TEST -SnapshotName '02_ACCOUNTS_AND_RUST_1941'
```

### Step 6 — Run Full Phase 5A Build, Clippy, Tests & `VM-01..VM-14` Inside `PCDX-WIN11-TEST`
Use a non-elevated guest developer session with a writable `C:\Dev` checkout and Rust 1.94.1 available in that user's profile. Check the guest's own application-control policy and stop on a block. Enter the full commit recorded on the host:
```powershell
powershell.exe -NoProfile -File C:\PCDX_TRANSFER\v7_vm_guest_bootstrap.ps1 -Stage RunPhase5AValidation -ExpectedCommit (Read-Host 'Full exported Git commit')
```
This validates:
- `cargo fmt -- --check` across all 3 crates (`recovery`, `optimizer`, `pc-detective-x`)
- `cargo clippy --locked --all-targets -- -D warnings` across all 3 crates
- Full Release tests (including Phase 5A parent-process auth, HMAC trust boundary, OS SMBIOS VM gate, and Before & After benchmark statistical guards!)
- Rebuilds all 4 Release executables and refreshes `C:\Dev\pc-detective-x\dist\V7_VM_ACCEPTANCE_PACKAGE\` with verified `SHA256SUMS.txt`.

Then execute the `VM-01..VM-14` acceptance harness inside `PCDX-WIN11-TEST` following `docs/V7_PHASE3B_SECURITY_AND_VM_PLAN.md` and the scenario matrix printed by `-Mode PlanAndPreflightOnly` (with `Stop-VM -Name PCDX-WIN11-TEST -TurnOff` on host for `VM-12` hard power-cut and Safe Mode Minimal for `VM-13`).

## Preparation review — 2026-11-26

The prior three-file implementation was already committed at c77efd94aaf439014c43ee242219ecf0aa23ae9a. The host ISO still measures 9,047,330,816 bytes. Microsoft's English 64-bit checksum matches the earlier local measurement above; English International is a different image. The 9 GB file was not rehashed during play. CreateVm recomputes and compares the pinned digest before provisioning. [Microsoft download verification](https://www.microsoft.com/en-us/software-download/windows11)

Wait for explicit confirmation that gaming has ended and approval to provision before using Steps 1–6. In basic VMConnect, leave host drives, enhanced-session redirection and clipboard unshared. Default Switch permits network access for setup; disconnect the guest NIC for offline acceptance. If setup requires an account, use an authorized test-only identity. Eject the installation media after setup. If provisioning fails partway, inspect the stopped VM and disk manually; the script does not delete an earlier attempt.

Validated during preparation: PowerShell AST parsed all four scripts without syntax errors. Mock-only guest identity checks rejected bare metal and a different named VM, and accepted the named Microsoft Hyper-V guest. Live Hyper-V creation, boot, installation, guest bootstrap, Rust validation and all fourteen guest acceptance scenarios remain pending.
