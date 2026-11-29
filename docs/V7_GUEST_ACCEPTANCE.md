# PC DETECTIVE X V7 — Guest-Side Disposable VM Acceptance Runbook

## 1. Architecture & Trust Boundary (Zero Privileged Host Staging)

Privileged host-side VM orchestration (`scripts/v7_run_hyperv_vm_acceptance.ps1` and `scripts/v7_stage_protected_vm_acceptance_bundle.ps1`) is **permanently retired**. No administrator-elevated script runs on the physical Windows host to drive Hyper-V or execute repository files.

Instead, Windows 10 / Windows 11 acceptance runs strictly **inside a fresh disposable Hyper-V guest** from a **read-only optical disc / ISO (`PCDX_GUEST_QA`)** assembled by a **standard-user** host command:

1. **Physical host stays 100% clean and standard-user only:**
   - Never installs PC Detective X V7 on the host.
   - Never modifies host ACLs, accounts, Defender, VBS/HVCI, Secure Boot, or System Restore policy.
   - Never modifies, starts, exports, renames, or deletes `PCDX-WIN11-TEST` or protected checkpoint `01_CLEAN_WIN11`.
2. **Fresh disposable guest from official Windows 10 (build `19045`) / Windows 11 (build `>= 26100`) media in Hyper-V Manager:**
   - Hyper-V VM name MUST match `^PCDX-QA(10|11)-([0-9a-f]{32})$` (unique 32-hex run ID per run).
   - Guest Windows computer name MUST be `PCDX-QA10` (Win10) or `PCDX-QA11` (Win11).
   - Network adapter: **Disconnected** (`0` connected NICs), workgroup only (`PartOfDomain = false`).
   - Local accounts ONLY: exactly two enabled local accounts:
     - `pcdx_admin` (member of `Administrators` `S-1-5-32-544`)
     - `pcdx_user` (standard non-admin user)
   - Zero personal profiles, zero foreign enabled accounts, zero games or anti-cheat software.
   - System Protection enabled on `C:` (never alter `SystemRestorePointCreationFrequency`).
3. **Read-only acceptance medium (`PCDX_GUEST_QA`):**
   - Built on the host as a **standard user** via `scripts/v7_prepare_guest_acceptance_media.ps1 -Mode BuildMedia` from a verified Schema-2 Host QA `report.json` (`scripts/v7_release_qa.ps1 -Mode VerifyHostOnly`).
   - Contains `media.json` (SHA-256 of every script, payload, and every expected installed file), `scripts/`, `payload/setup.exe`, `payload/setup-v6.exe` (for `INST-08`), and isolated test-only `payload/recovery-tests.exe` (for `VM-10` and `VM-12`, never installed onto the target OS).
   - Mounted as a **read-only DVD drive** (`DriveType=CDRom`, `VolumeLabel='PCDX_GUEST_QA'`) in Hyper-V Manager.

---

## 2. Standard-User Host Preparation (Zero UAC)

Run from a **standard-user** PowerShell console after Host QA (`scripts/v7_release_qa.ps1 -Mode Host -GamingEnded`) succeeds:

```powershell
# 1. Build test-only recovery-tests.exe (never installed into Program Files)
cargo +1.94.1 test --release --locked --offline --manifest-path recovery/Cargo.toml --lib --no-run

# 2. Build the read-only guest acceptance directory + mountable ISO (PCDX_GUEST_QA)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/v7_prepare_guest_acceptance_media.ps1 `
    -Mode BuildMedia `
    -HostReport "<path-to-verified-host-report.json>" `
    -EvidenceRevision "<40-hex-commit-sha>" `
    -RecoveryTestExePath "<path-to-recovery-tests.exe>"
```

Output:
- `dist\V7_GUEST_ACCEPTANCE_MEDIA\` (`media.json`, `scripts/`, `payload/`)
- `dist\PCDX_V7_GUEST_ACCEPTANCE.iso` (`PCDX_GUEST_QA`) + `.sha256`

Mount `dist\PCDX_V7_GUEST_ACCEPTANCE.iso` as the DVD drive of your fresh `PCDX-QA11-<32hex>` (or `PCDX-QA10-<32hex>`) VM in Hyper-V Manager.

---

## 2.5 Exact Minimum Hyper-V Manager Steps for a Fresh Disposable Guest

Keep `PCDX-WIN11-TEST` and `01_CLEAN_WIN11` **completely untouched**.

1. Generate a fresh 32-hex Run ID (lowercase), e.g. `New-Guid` without dashes, and choose VM name:
   - Windows 11: `PCDX-QA11-<32hex>` (guest hostname: `PCDX-QA11`)
   - Windows 10 22H2: `PCDX-QA10-<32hex>` (guest hostname: `PCDX-QA10`)
2. In **Hyper-V Manager -> New -> Virtual Machine**:
   - **Generation:** `Generation 2` (Win11 & Win10 x64 UEFI)
   - **Memory:** `8192 MB` (disable Dynamic Memory for stable timing)
   - **Networking:** **Not Connected** (strict offline isolation — `0` connected NICs!)
   - **Virtual Hard Disk:** New `80 GB` dynamically expanding VHDX under `C:\PCDX\VMs\Disposable\<VMName>\`
   - **Installation Options:** Install OS from verified ISO (`C:\PCDX\ISO\Windows11_Client_x64_en-us_26300_9457.iso` or `C:\PCDX\ISO\Windows10_22H2_x64.iso`)
3. **VM Settings BEFORE First Boot:**
   - **Processor:** `4`–`8` virtual processors
   - **Security:** Enable **Secure Boot** (`Microsoft Windows`) and **Enable Trusted Platform Module (TPM)** (required for Win11)
   - **Checkpoints:** Disable **Automatic Checkpoints** (use manual checkpoints only)
   - **Integration Services:** Keep **Data Exchange** enabled (provides `VirtualMachineName` to `v7_guest_identity.ps1`); keep **Guest Services** disabled; in VMConnect use **Basic Session** (never share host drives, printers, or clipboard).
4. **Offline Windows Setup (OOBE — Minimum Steps, Zero Personal Accounts):**
   - Boot from ISO -> select **Windows 11 Pro** (or **Windows 10 Pro**), English (US), x64.
   - Because the NIC is disconnected, use offline local setup (on Win11 OOBE press `Shift+F10` and run `oobe\bypassnro` if prompted for network).
   - **CRITICAL:** Name the very first local account **`pcdx_admin`** directly during OOBE (avoids creating any extra/foreign account or profile!).
5. **One-Time 4-Line Guest Prep (Elevated PowerShell as `pcdx_admin`):**
   ```powershell
   Rename-Computer -NewName 'PCDX-QA11' -Force   # Use 'PCDX-QA10' for Windows 10
   New-LocalUser -Name 'pcdx_user' -Password (Read-Host 'Password for pcdx_user' -AsSecureString) -PasswordNeverExpires
   Add-LocalGroupMember -SID 'S-1-5-32-545' -Member 'pcdx_user'
   Enable-ComputerRestore -Drive 'C:\'
   Restart-Computer -Force
   ```
6. After reboot, sign in once as `pcdx_user` (creates its clean profile folder `C:\Users\pcdx_user\AppData\Local`), sign out, then in **Hyper-V Manager -> VM Settings -> DVD Drive**, swap the Windows OS ISO for `C:\PCDX\pc-detective-x\dist\PCDX_V7_GUEST_ACCEPTANCE.iso` (`PCDX_GUEST_QA`).

---

## 3. Complete 28-Scenario Guest Execution Sequence (`INST-01..14`, `VM-01..14`)

### Continuing the November 29 R5 run

The R5 production revision is `af3c918d2ba24dd601560fc72d07db3975c8f926`. Keep the R5 install and all receipts. The updated guest QA scripts use an inert worker copy for the digest test and require read-back of VSS and System Protection restoration. The original R5 SecurityNegatives script can run an altered executable and can miss a cleanup failure.

Use the following in a **normal, non-administrator host PowerShell** under `C:\PCDX\pc-detective-x`. The packager independently verifies the original Host QA report, the original installed file set, and all three original payload hashes before accepting the QA-only media transition. Both output paths must be new.

```powershell
$ErrorActionPreference = 'Stop'
Set-Location 'C:\PCDX\pc-detective-x'
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File tests/v7_guest_acceptance_test.ps1
if ($LASTEXITCODE -ne 0) { throw 'Guest regression suite failed' }
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File scripts/v7_prepare_guest_acceptance_media.ps1 `
    -Mode BuildMedia -HostReport target/release-qa/fa2cd15845ca4ce3b1a92f416f3220f7/report.json `
    -EvidenceRevision af3c918d2ba24dd601560fc72d07db3975c8f926 `
    -RecoveryTestExePath dist/V7_GUEST_ACCEPTANCE_MEDIA_R5/payload/recovery-tests.exe `
    -LegacyV6InstallerPath dist/V7_GUEST_ACCEPTANCE_MEDIA_R5/payload/setup-v6.exe `
    -SupersedesMediaJsonPath dist/V7_GUEST_ACCEPTANCE_MEDIA_R5/media.json `
    -OutDir C:\PCDX\pc-detective-x\dist\V7_GUEST_ACCEPTANCE_MEDIA_R5_1 `
    -IsoPath C:\PCDX\pc-detective-x\dist\PCDX_V7_GUEST_ACCEPTANCE_R5_1.iso
if ($LASTEXITCODE -ne 0) { throw 'QA-only media build failed' }
```

Before switching DVDs, review R5 receipts in the guest and preserve the check-specific screenshots. Use the optical drive labelled `PCDX_GUEST_QA`. In the guest administrator console run `powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File D:\scripts\v7_guest_acceptance.ps1 -Mode Review -ConfirmDisposableGuest` (substitute the actual DVD letter). After attaching the verified new DVD to QA10, run the same guest command with `-Mode MigrateBinding` before launching the outstanding stages. Interactive stages need the signed-in guest desktop. A PowerShell Direct session is suitable for non-interactive review.

Product changes require a fresh tested installer. Changes to worker authorization, journal/restore-point handling or the installer require corresponding real acceptance on each OS. Recovery/Optimizer UI changes require fresh bilingual layout, GUI/UAC, responsiveness and idle measurements on the changed binaries. Reusing the R5 install receipts for a different product digest is disallowed.

> **Important Ordering Rules:**
> - Always run **safe checks before destructive checks**.
> - Always run **`SecurityNegatives` (`VM-06`) BEFORE `LiveRecovery` / `RestorePoints`**, because Windows `Disable-ComputerRestore -Drive 'C:\'` deletes existing System Restore points.
> - **`LiveRecovery` automatically verifies `VM-04` (new unique-marked restore point) AND `VM-05` (natural 24-hour cooldown fail-closed without modifying `SystemRestorePointCreationFrequency`)** right after `VM-07..09` and `VM-11`, avoiding any 24-hour cooldown deadlock! You only need standalone `RestorePoints` if testing restore points without `LiveRecovery`.

Assume the mounted read-only DVD is `D:\` (`PCDX_GUEST_QA`). Replace `D:` with the guest's actual optical drive letter.

### Step A — Clean Baseline Binding & Checkpoint (Elevated `pcdx_admin`)
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode Prepare -ConfirmDisposableGuest
```
Take a clean Hyper-V Manager checkpoint named `00_PREPARED_CLEAN` before running any destructive or pre-install test.

### Step B — Pre-Install Negative & Legacy Checks (From `00_PREPARED_CLEAN`)
1. **Reparse-point & Install Gaming Gate (`INST-04`, `INST-03:install-gate`)** — Elevated `pcdx_admin`:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode Gates -ConfirmDisposableGuest
   ```
2. **Partial-Install Worker Quarantine (`INST-11`)** — Elevated `pcdx_admin` (then revert to `00_PREPARED_CLEAN` and copy out `C:\ProgramData\PCDXGuestQA\<run>\PartialInstall` if combining into one run, or run in order after copying receipts):
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode PartialInstall -ConfirmDisposableGuest
   ```
3. **Legacy v6.17 Coexistence (`INST-08`)** — Standard `pcdx_user` (on clean checkpoint; capture screenshot of `LegacyV6Notice`):
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode LegacyInstall -ConfirmDisposableGuest
   ```
   *(Revert to `00_PREPARED_CLEAN` for the primary clean V7 install flow, preserving `Gates`/`PartialInstall`/`LegacyInstall` receipts separately or merging after verification.)*

### Step C — Clean V7 Install & Standard-User Verification (`INST-01`, `INST-02`, `VM-01`, `VM-02`, `VM-03`)
1. **Interactive Clean Install (`INST-02:original-user`)** — Standard `pcdx_user` (approve UAC as `pcdx_admin`, let Finish page launch GUI):
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode Install -ConfirmDisposableGuest
   ```
2. **Standard-User Scan, `%TEMP%` Worker Reject & GUI Worker Pill (`VM-01`, `VM-02:temp`, `INST-02:green-pill`)** — Standard `pcdx_user`:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode Standard -ConfirmDisposableGuest
   ```
3. **Separate-Admin UAC Rejection (`VM-03:separate-admin`)** — Use standard `pcdx_user`. An independent reviewer must read the bilingual account-mismatch message in `SeparateAdmin/separate-admin.png` before recording a manual PASS.
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode SeparateAdmin -ConfirmDisposableGuest
   ```
4. **Installed Payload, Hardened ACLs & Zero Services/Drivers (`INST-01`, `VM-02:protected`)** — Elevated `pcdx_admin`:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode Verify -ConfirmDisposableGuest
   ```
Take an installed Hyper-V Manager checkpoint named `01_INSTALLED_CLEAN`.

### Step D — GUI UAC Flows, Negative Security Probes & Restore Points (`INST-03..07`, `INST-14`, `VM-02..06`)
1. **GUI UAC Cancel & Read-Only Points/History (`INST-06`, `INST-07`, `VM-03:cancel`)** — Elevated `pcdx_admin` (with GUI opened in normal `pcdx_admin` desktop shell):
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode Gui -ConfirmDisposableGuest
   ```
2. **Hardlink, Running-App Block, Uninstall Gate, Isolated Store Negatives & VSS/SP Off (`INST-05`, `INST-14`, `INST-03:uninstall-gate`, `VM-02:junction/acl/tamper`, `VM-06`)** — Elevated `pcdx_admin`:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode SecurityNegatives -ConfirmDisposableGuest
   ```
3. **Windows Restore Point & Natural 24h Cooldown (`VM-04`, `VM-05`)** — Elevated `pcdx_admin` (NEVER modifies `SystemRestorePointCreationFrequency`):
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode RestorePoints -ConfirmDisposableGuest
   ```

### Step E — Controlled Live Recovery, Relogin, Faults, Power-Cut & Safe Mode (`VM-03`, `VM-07..13`)
1. **Live Controlled `visual.animation` Apply, Undo, Conflict & Offline Emergency Rollback (`VM-03:same-user`, `VM-07:apply`, `VM-08`, `VM-09`, `VM-11`)** — Elevated `pcdx_admin` (after cooldown window or on fresh `01_INSTALLED_CLEAN` checkpoint):
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode LiveRecovery -ConfirmDisposableGuest
   ```
   Sign out and sign back in as `pcdx_admin`, then run:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode Relogin -ConfirmDisposableGuest
   ```
2. **Authenticated Process-Kill Interruption & Negative Journal/Key Proofs (`VM-10`)** — Elevated `pcdx_admin`:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode Faults -ConfirmDisposableGuest
   ```
3. **Deterministic Durability-Boundary Hard Power Cut (`VM-12`)** — Elevated `pcdx_admin`:
   - Arm boundary inside guest:
     ```powershell
     powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode ArmPower -ConfirmDisposableGuest
     ```
   - When `BOUNDARY READY` appears, click **Turn Off** on THIS disposable guest in Hyper-V Manager (record hypervisor window + VM name), boot back up, then run:
     ```powershell
     powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode ResumePower -ConfirmDisposableGuest
     ```
4. **Safe Mode Minimal Recovery & Clean Return to Normal Mode (`VM-13`)** — Elevated `pcdx_admin`:
   - Enable one-time Safe Mode (`bcdedit /set {current} safeboot minimal`), reboot into Safe Mode Minimal, then run:
     ```powershell
     powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode SafeMode -ConfirmDisposableGuest
     ```
   - `SafeMode` verifies DPAPI/HMAC recovery read-only (zero writes), removes `safeboot` via `bcdedit /deletevalue {current} safeboot`, and verifies `bcdedit /enum {current}` no longer lists `safeboot`.
   - Reboot into Normal Mode and run:
     ```powershell
     powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode PostSafeMode -ConfirmDisposableGuest
     ```

### Step F — Upgrade, Repair, Automatic Rollback & Uninstall Preservation (`INST-09`, `INST-10`, `INST-12`, `INST-13`, `VM-14`)
1. **Real Post-Install Failure & Automatic Upgrade Rollback (`INST-10`)** — Elevated `pcdx_admin`:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode InstallerRollback -ConfirmDisposableGuest
   ```
2. **In-Place Upgrade & Repair Preservation (`INST-09`)** — Elevated `pcdx_admin` (with populated `C:\ProgramData\PCDetectiveX\Recovery`):
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode Upgrade -ConfirmDisposableGuest
   ```
3. **Recovery-Preserving Uninstall & Standalone Post-Uninstall CLI (`INST-12`, `VM-14`)** — Elevated `pcdx_admin`:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode Uninstall -ConfirmDisposableGuest
   ```
4. **Zero-Recovery Clean Uninstall (`INST-13`)** — Elevated `pcdx_admin` (on `01_INSTALLED_CLEAN` checkpoint where no recovery store exists):
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode CleanUninstall -ConfirmDisposableGuest
   ```

### Step G — Strict Honest Review (`Review`)
After independent human review of visual/interactive evidence screenshots (`worker.png`, `cancel.png`, `points.png`, `history.png`, etc., recorded in `C:\ProgramData\PCDXGuestQA\<run>\manual-observations.json`), run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\scripts\v7_guest_acceptance.ps1 -Mode Review -ConfirmDisposableGuest
```

`v7_guest_review.ps1` verifies every receipt's `run`/`uuid`/`media` binding and every attachment's SHA-256 + PNG dimensions, and reports the exact honest status (`PASS`, `FAIL`, `PARTIAL`, `BLOCKED`, `NOT RUN`) across all 28 scenarios without ever inflating partial evidence to `PASS`.
