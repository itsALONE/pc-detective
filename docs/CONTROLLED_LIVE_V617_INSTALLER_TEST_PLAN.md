# PC DETECTIVE X v6.17 — Exact Interactive Live Opt-In Setup & Verification Procedure

This procedure validates the **optional** interactive `Setup.exe` installation path (`Enable automatic native CPU temperature monitoring` checked) **without bypassing Windows security controls**, **without touching any games or anti-cheat**, and **with explicit user approval before any privileged step**.

---

## Mandatory Post-Gaming Gate (Execute BEFORE Any Live Installer Test)

> **DO NOT** perform Steps A–D below while `ROB RUN`, `EasyAntiCheat_EOS`, or any protected game is running.

1. Confirm all games and anti-cheat processes/drivers are completely closed (`ROB RUN.exe`, `EasyAntiCheat_EOS.exe`, `EasyAntiCheat_EOSSys`, etc.):
   ```powershell
   Get-Process | Where-Object { $_.ProcessName -match '(?i)rob run|easyanticheat|vgc|vanguard|faceit|beservice|bedaisy|battleye|ricochet|eaanticheat' }
   [System.ServiceProcess.ServiceController]::GetDevices() | Where-Object { $_.Status -eq 'Running' -and $_.ServiceName -match '(?i)easyanticheat|vgk|faceit|bedaisy|battleye|randgrid|eaanticheat' }
   ```
   Expected: **empty output (zero running matches)**.
2. After gaming finishes, rebuild Release binaries, repackage the refreshed RC installer, run the **full 28/28** transactional simulation suite, and run DX12 GUI launch/overhead verification:
   ```powershell
   cargo fmt --check
   cargo clippy --all-targets -- -D warnings
   cargo test --test thermal_broker_exp_test
   cargo test --test native_cpu_sensor_poc_test
   cargo build --release --bins
   powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\broker_install_tx_simulation.ps1
   ```
   *(Update `$ExpectedBrokerSha256` in `scripts/controlled_broker_install_tx.ps1` only if a Rust release rebuild changes `pcdx-thermal-broker.exe`'s SHA-256 hash before packaging.)*
3. Obtain explicit user approval before launching the interactive opt-in `Setup.exe` flow below.

---

## Pre-Flight Baseline Audit (Standard User PowerShell)

Run this exact check and save the baseline output before starting `Setup.exe`:

```powershell
$Repo = "C:\Users\iitsa\Downloads\pc-detective-x"
$SetupExe = Get-ChildItem "$Repo\dist\installer_output\PCDetectiveX-6.17.*-Setup.exe" | Sort-Object LastWriteTime -Descending | Select-Object -First 1

Write-Output ("Installer    : " + $SetupExe.FullName)
Write-Output ("Setup SHA256 : " + (Get-FileHash $SetupExe.FullName -Algorithm SHA256).Hash)
Get-Content ($SetupExe.FullName + ".sha256")
$ascii = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($SetupExe.FullName))
Write-Output ("asInvoker    : " + ($ascii -match 'level="asInvoker"' -and $ascii -notmatch 'level="requireAdministrator"'))

sc.exe query PawnIO
sc.exe query PcdxThermalBroker
@(Get-ChildItem "$env:SystemRoot\System32\DriverStore\FileRepository" -Directory -Filter "pawnio.inf_*" -ErrorAction SilentlyContinue).Count

$dg  = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard
$sb  = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State').UEFISecureBootEnabled
$vdb = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config').VulnerableDriverBlocklistEnable
$mp  = Get-MpComputerStatus
[pscustomobject]@{
  VBS = $dg.VirtualizationBasedSecurityStatus
  HVCI_Running = ($dg.SecurityServicesRunning -join ",")
  CI = $dg.CodeIntegrityPolicyEnforcementStatus
  SecureBoot = $sb
  VulnDrvBlocklist = $vdb
  DefenderRTP = $mp.RealTimeProtectionEnabled
  TamperProtection = $mp.IsTamperProtected
} | Format-List
```

Expected Pre-Flight Baseline:
- `sc.exe query PawnIO` -> `OpenService FAILED 1060`
- `sc.exe query PcdxThermalBroker` -> `OpenService FAILED 1060`
- `DriverStore` `pawnio.inf_*` count -> `0`
- Security Baseline -> `VBS=2`, `HVCI_Running=2`, `CI=2`, `SecureBoot=1`, `VulnDrvBlocklist=1`, `DefenderRTP=True`, `TamperProtection=True`

---

## Phase A — Interactive Opt-In Setup (`Setup.exe` Standard User)

1. Double-click or launch the verified `PCDetectiveX-6.17.*-Setup.exe` as a **standard user** (`Zero UAC` up to the Tasks page).
2. **Select Setup Language dialog:** Choose **English** or **العربية (Arabic)**. Click **OK / موافق**.
3. **Welcome screen (`WizardWelcome`):** Click **Next / التالي**.
4. **Information (`InfoBefore` screen):** Verify honest disclosure is visible without clipping:
   - App stays standard-user (`asInvoker`) by default.
   - Optional checkbox is **OFF by default**.
   - Enabling it is **NOT driver-free** (`PawnIO v2.2.0`).
   - Stopping/disabling `PcdxThermalBroker` pauses MSR reads **without unloading `PawnIO` itself**, and does **NOT** guarantee anti-cheat compatibility.
   Click **Next / التالي**.
5. **Destination Location (`wpSelectDir`):** Verify default path is `%LOCALAPPDATA%\Programs\PC DETECTIVE X`. Click **Next / التالي**.
6. **Select Additional Tasks (`wpSelectTasks`):**
   - **Check 1 (Default OFF):** Confirm **`Enable automatic native CPU temperature monitoring`** / **`تفعيل المراقبة التلقائية لحرارة المعالج الأصلية`** is **UNCHECKED** initially.
   - **Check 2 (Decline Guard):** Check the box -> click **Next** -> on the second explicit consent dialog (`BrokerConfirmBody`, default focus **No / لا**), click **No / لا** -> verify Setup **remains on the Tasks page** and **automatically unchecks** the checkbox (`BrokerConsentConfirmed = False`).
   - **Check 3 (Explicit Opt-In):** Re-check the checkbox -> click **Next** -> click **Yes / نعم** on the confirmation dialog (`BrokerConsentConfirmed = True`).
7. **Ready to Install (`wpReady`):** Click **Install / تثبيت**.
8. **File Extraction + SHA-256 + Single Normal UAC:**
   - Standard-user files extract first.
   - Installer verifies `SHA-256` of all 6 pinned install-chain files BEFORE requesting elevation and checks zero running games/anti-cheat.
   - Approve the **single normal Windows UAC prompt** (`controlled_broker_install_tx.ps1`).
   - Observe PowerShell transaction stages `[0..7]` complete cleanly, followed automatically by `pc-detective-x.exe --enable-authorized-thermal-broker` (silent exit `0`).
9. **Post-Setup Verification (Standard User PowerShell):**
   ```powershell
   Get-Content C:\ProgramData\PCDetectiveX_Audit\broker_install_receipt.json
   Get-ChildItem C:\ProgramData\PCDetectiveX_Audit\broker_install_*.log | Sort-Object LastWriteTime -Descending | Select-Object -First 1 | Get-Content | Select-Object -Last 20
   sc.exe query PawnIO
   sc.exe query PcdxThermalBroker
   sc.exe qc PcdxThermalBroker
   sc.exe qsidtype PcdxThermalBroker
   sc.exe qprivs PcdxThermalBroker
   sc.exe sdshow PcdxThermalBroker
   icacls "C:\Program Files\PC Detective X Thermal Broker"
   ```
   Expected outputs:
   - Log ends with `TRANSACTION COMMITTED SUCCESSFULLY.`
   - Receipt contains `"PawnIoInstalledByPcdx": true`, `"PawnIoPreExisting": false`, `"BrokerInstalledByPcdx": true`, `"PendingReboot": false`.
   - `PawnIO`: `STATE = 4 RUNNING` (`Manual` / Demand Start).
   - `PcdxThermalBroker`: `STATE = 1 STOPPED` (`DEMAND_START`), `BINARY_PATH_NAME = "C:\Program Files\PC Detective X Thermal Broker\pcdx-thermal-broker.exe" --service`, `SERVICE_SID_TYPE = UNRESTRICTED`, `RequiredPrivileges = SeChangeNotifyPrivilege`, SDDL includes `(A;;RPWPLC;;;IU)`, folder ACL locked strictly to `NT AUTHORITY\SYSTEM` + `BUILTIN\Administrators`.

---

## Phase B — Zero-UAC Automatic Launches, Auto-Stop & Upgrade Preservation

1. **Launch #1 (Direct from Finish screen, NO Settings visit):**
   - Keep `"Launch PC DETECTIVE X (Standard User)"` checked on Finish and click **Finish / إنهاء**.
   - **Expected:**
     - **Zero UAC prompts.**
     - Application starts as standard user (`Elevated = False`).
     - Without visiting Settings or clicking any helper button, real **Intel CPU Package temperature (°C)** renders automatically on **Overview** & **CPU Detective** (`Thermal Broker Live (Zero UAC)` / `متصل عبر الوسيط التلقائي (بدون UAC)`).
     - `sc.exe query PcdxThermalBroker` temporarily shows `STATE = 4 RUNNING`.
2. **Exit #1 & Auto-Stop Check:**
   - Close PC DETECTIVE X normally (`File -> Exit` or `X` button, ensuring not minimized to tray).
   - Within 1–2 seconds run:
     ```powershell
     sc.exe query PcdxThermalBroker
     Get-Process | Where-Object { $_.ProcessName -match 'pc-detective-x|pcdx-|PresentMon' }
     ```
   - **Expected:** `PcdxThermalBroker` reports `STATE = 1 STOPPED, WIN32_EXIT_CODE = 0`, and **zero** processes remain.
3. **Launch #2 (Re-open & Confirm Zero Repeated UAC):**
   - Launch `PC DETECTIVE X` from the Desktop or Start Menu shortcut.
   - **Expected:** **Zero UAC prompts**, real Intel CPU Package temp appears automatically again; close app and verify `PcdxThermalBroker` returns to `STATE = 1 STOPPED, WIN32_EXIT_CODE = 0`.
4. **Upgrade Preservation Test:**
   - Open `PC DETECTIVE X` -> switch language to Arabic -> change retention hours (e.g., `120`) -> exit app.
   - Re-run `PCDetectiveX-6.17.*-Setup.exe` over the existing folder (both with optional checkbox OFF, preserving existing broker authorization and settings).
   - Verify `%LOCALAPPDATA%\PCDetectiveX\data\settings.json` kept language, retention, and `"native_thermal_broker_enabled": true`.

---

## Phase C — Selective Clean Uninstallation & Final Host Cleanliness Audit

1. Open **Windows Settings -> Apps -> Installed Apps -> PC DETECTIVE X -> Uninstall** (or run `unins000.exe`).
2. Verify prompts and choices:
   - **Prompt 1 (`UninstallBrokerQuestion`):** Click **Yes / نعم** to stop and remove `PcdxThermalBroker`.
   - **Prompt 2 (`UninstallPawnIoTooQuestion`):** Because `broker_install_receipt.json` proves `PawnIoInstalledByPcdx = true` and `PawnIoPreExisting = false`, Setup asks whether to remove **BOTH** `PcdxThermalBroker` and `PawnIO`. Click **Yes / نعم**.
   - Accept the **single normal Windows UAC prompt** (`controlled_broker_uninstall_tx.ps1`).
3. **Mandatory Post-Uninstall Cleanliness Audit:**
   *(If exit code `3010` occurs, reboot Windows first before validating service/DriverStore removal.)*
   ```powershell
   sc.exe query PawnIO
   sc.exe query PcdxThermalBroker
   @(Get-ChildItem "$env:SystemRoot\System32\DriverStore\FileRepository" -Directory -Filter "pawnio.inf_*" -ErrorAction SilentlyContinue).Count
   pnputil.exe /enum-drivers | Select-String -Pattern "pawnio"
   Test-Path "C:\Program Files\PawnIO"
   Test-Path "C:\Program Files\PC Detective X Thermal Broker"
   Test-Path "$env:LOCALAPPDATA\Programs\PC DETECTIVE X"
   Test-Path "$env:LOCALAPPDATA\PCDetectiveX\data\telemetry.redb"
   ```
   Expected Final State:
   - `sc.exe query PawnIO` -> `OpenService FAILED 1060`
   - `sc.exe query PcdxThermalBroker` -> `OpenService FAILED 1060`
   - `DriverStore` `pawnio.inf_*` count = `0`, `pnputil /enum-drivers` matches = `0`
   - `C:\Program Files\PawnIO`, `C:\Program Files\PC Detective X Thermal Broker`, and `%LOCALAPPDATA%\Programs\PC DETECTIVE X` all return `False`
   - User telemetry DB (`%LOCALAPPDATA%\PCDetectiveX\data\telemetry.redb`) returns `True` (preserved safely), with `"native_thermal_broker_enabled": false` in `settings.json`
   - Re-run Security Baseline query: `VBS=2`, `HVCI_Running=2`, `CI=2`, `SecureBoot=1`, `VulnDrvBlocklist=1`, `DefenderRTP=True`, `TamperProtection=True` remain 100% unchanged!
