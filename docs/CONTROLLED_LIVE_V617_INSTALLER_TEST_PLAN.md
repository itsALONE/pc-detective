# PC DETECTIVE X v6.17 — Controlled Live Driver & Setup.exe Test Plan

This procedure validates the **optional** live `Setup.exe` installation path (`Enable automatic native CPU temperature monitoring` checked) **without bypassing Windows security controls** and **with zero automated driver installs during unattended runs**.

---

## Pre-Flight Checklist (Standard User, Before Any Live Test)

1. Confirm zero games and zero anti-cheat kernel drivers are running (close `ROB RUN`, Steam/Epic/Riot/FACEIT launchers, etc.):
   ```powershell
   Get-Service PawnIO,PcdxThermalBroker -ErrorAction SilentlyContinue
   ```
   Expected pre-test baseline: **neither service exists** (`error 1060`), `0` `pawnio.inf_*` directories under `C:\Windows\System32\DriverStore\FileRepository`.
2. Snapshot baseline Windows security settings (`VBS=2`, `HVCI_Running={2}`, `CI=2`, `SecureBoot=1`, `VulnDrvBlocklist=1`, `DefenderRTP=True`, `TamperProtection=True`).
3. Verify the installer hash matches `dist\installer_output\PCDetectiveX-6.17.0-exp-rc2-Setup.exe.sha256` and embed manifest is `level="asInvoker"`.

---

## Phase A — Interactive Opt-In Setup Verification (`Setup.exe`)

1. Launch `PCDetectiveX-6.17.0-exp-rc2-Setup.exe` as a standard user.
2. Verify language selection dialog offers **English** and **العربية (Arabic RTL)** cleanly.
3. Review the `InfoBefore` screen confirming clear disclosure:
   - Native CPU temperature without HWiNFO is **NOT** driver-free.
   - Stopping `PcdxThermalBroker` pauses MSR reads **without unloading `PawnIO` itself**, and does **NOT** guarantee anti-cheat compatibility while `PawnIO` remains installed.
4. On the **Select Additional Tasks** page:
   - Confirm **`Enable automatic native CPU temperature monitoring`** is **UNCHECKED (OFF) by default**.
   - Test clicking it and clicking **No** on the second explicit consent dialog -> confirm the checkbox automatically unchecks itself.
   - Re-check it, click **Next**, and click **Yes** on the explicit consent dialog.
5. Accept the **single normal Windows UAC prompt** for `controlled_broker_install_tx.ps1`.
6. Verify `C:\ProgramData\PCDetectiveX_Audit\broker_install_*.log` ends with `TRANSACTION COMMITTED SUCCESSFULLY.` and `broker_install_receipt.json` shows `PawnIoInstalledByPcdx = true, PawnIoPreExisting = false`.
7. Confirm post-setup service state:
   - `PawnIO`: `Running` (`Manual`)
   - `PcdxThermalBroker`: `Stopped` (`DemandStart`), `ServiceSidType = UNRESTRICTED (1)`, `RequiredPrivileges = SeChangeNotifyPrivilege`, `%ProgramFiles%\PC Detective X Thermal Broker\` ACL locked to `SYSTEM` + `Administrators` only.

---

## Phase B — Automatic Zero-UAC Launches & Auto-Stop Lifecycle

1. **First Launch (No Settings Visit):**
   - Launch PC DETECTIVE X directly at the end of Setup (or from the Start Menu / Desktop shortcut) as a **standard user**.
   - **Expected:** **Zero UAC prompts**, real Intel CPU Package DTS temperature appears automatically on Overview & CPU Detective **without opening Settings or clicking any manual helper button**.
2. **Exit Auto-Stop:**
   - Close PC DETECTIVE X normally.
   - Verify `sc.exe query PcdxThermalBroker` reports `STATE = 1 STOPPED, WIN32_EXIT_CODE = 0`, and zero background `pc-detective-x`, `pcdx-thermal-broker`, or `pcdx-sensor-helper` processes remain.
3. **Second Launch (Zero Repeated UAC):**
   - Reopen PC DETECTIVE X -> verify automatic readings return with zero UAC -> close again -> verify `PcdxThermalBroker` stops cleanly.
4. **Upgrade Preservation Test:**
   - Customize language (`Arabic`), retention hours, and other preferences in Settings -> close app -> run `PCDetectiveX-6.17.0-exp-rc2-Setup.exe` over the existing folder (both with checkbox OFF and with checkbox ON) -> verify ALL user settings and broker authorization are preserved.

---

## Phase C — Selective Clean Uninstallation & Final Cleanliness Audit

1. Run **Uninstall PC DETECTIVE X** (`unins000.exe`) interactively:
   - Verify Prompt 1 asks whether to remove `PcdxThermalBroker`.
   - Verify Prompt 2 asks whether to ALSO remove `PawnIO` (because `broker_install_receipt.json` proves `PawnIoInstalledByPcdx = true` — whereas any pre-existing external `PawnIO` would trigger protection and keep `-BrokerOnly`).
   - Accept the single UAC prompt.
2. **Mandatory Post-Uninstall Checks:**
   - If exit code `3010` occurs: reboot Windows before concluding verification.
   - Confirm `sc.exe query PawnIO` -> error `1060`.
   - Confirm `sc.exe query PcdxThermalBroker` -> error `1060`.
   - Confirm `0` `pawnio.inf_*` entries in `C:\Windows\System32\DriverStore\FileRepository` and `pnputil /enum-drivers`.
   - Confirm `%ProgramFiles%\PawnIO` and `%ProgramFiles%\PC Detective X Thermal Broker` are absent.
   - Confirm `%LOCALAPPDATA%\PCDetectiveX\data\telemetry.redb` and user preferences remain preserved (`native_thermal_broker_enabled` cleanly set back to `false`).
   - Confirm all Windows security protections (`VBS=2`, `HVCI_Running={2}`, `CI=2`, `SecureBoot=1`, `VulnDrvBlocklist=1`, `DefenderRTP=True`, `TamperProtection=True`) remain 100% unchanged.
