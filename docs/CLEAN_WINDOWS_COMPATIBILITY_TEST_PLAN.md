# PC DETECTIVE X v6.16.0 RC1 — Clean-Windows Compatibility & Release Test Plan

> **Purpose / الهدف:** Validate `PCDetectiveX-6.16.0-rc1-Setup.exe` on clean Windows 10/11 environments **without modifying the developer/gaming host PC**, and define objective Go/No-Go sign-off criteria before Public General Availability (GA).

---

## 1. Non-Destructive Test Environment Setup (Zero Changes to Main Gaming PC)

Execute these tests ONLY inside an isolated environment (never on the host while games/anti-cheat are running):
- **Option A (Recommended):** Clean Windows 11 23H2 / 24H2 x64 Virtual Machine (Hyper-V / VMware / VirtualBox) with **snapshot created before testing** (`Clean_Base_NoVCpp`).
- **Option B:** Secondary spare Windows 10/11 PC with no Rust, MSVC, Visual Studio, HWiNFO64, or VC++ 2015–2022 Redistributable installed.

### Pre-Test Baseline Checklist on Clean Machine
- [ ] Verify **no** `VCRUNTIME140.dll` in `C:\Windows\System32` (confirms static CRT `+crt-static` really works without VC++ Redistributable).
- [ ] Verify **no** Rust / Cargo / MSVC / PowerShell custom profile installed.
- [ ] Verify Windows Security defaults enabled (`VBS`, `HVCI`, `Secure Boot`, `Windows Defender RTP`, `Vulnerable Driver Blocklist`).
- [ ] Copy ONLY `PCDetectiveX-6.16.0-rc1-Setup.exe` and `SHA256SUMS.txt` onto the clean machine (simulate internet download by keeping/adding Mark-of-the-Web `Zone.Identifier` for Test Case 2).

---

## 2. Test Matrix (Pass/Fail Gate)

| ID | Test Case | Steps | Expected Result (PASS Criteria) | Requires Clean Windows? | Requires Authenticode Cert? |
|---|---|---|---|---|---|
| **CW-01** | **Package Integrity** | Verify `Get-FileHash PCDetectiveX-6.16.0-rc1-Setup.exe` matches `SHA256SUMS.txt`; check `Get-AuthenticodeSignature`. | Hash matches 100%. For unsigned RC1, `NotSigned` is documented; for Public GA, must be `Status = Valid`. | No | **Yes (for GA)** |
| **CW-02** | **SmartScreen & MotW** | Download/copy `Setup.exe` with `Zone.Identifier` (`ZoneId=3`) and double-click as standard user. | Signed GA build launches cleanly without unknown-publisher SmartScreen block. Unsigned RC1 shows expected SmartScreen warning (documented). | **Yes** | **Yes** |
| **CW-03** | **Language & Arabic RTL UI** | Launch `Setup.exe`; select **العربية (Arabic)**, verify InfoBefore disclosure & task labels; cancel; relaunch and verify **English**. | Both Arabic (RTL) and English (LTR) render cleanly with zero mojibake, zero clipped text, clear PawnIO & anti-cheat disclosure. | No | No |
| **CW-04** | **Standard-User Install (PawnIO OFF)** | Install as non-admin standard user with `PawnIO` checkbox **unchecked** (default) into `%LOCALAPPDATA%\Programs\PC DETECTIVE X`. | **Zero UAC prompt**, install succeeds cleanly, Desktop + Start Menu shortcuts created (test both ASCII & Unicode/Arabic Desktop path), `PawnIO` service remains absent. | **Yes** | No |
| **CW-05** | **Cold DX12 Launch (No VC++ / No Dev Tools)** | Launch installed `PC DETECTIVE X` from Desktop shortcut on clean OS. | Launches cleanly as standard user (`Elevated = False`), zero missing DLL errors (`VCRUNTIME140.dll` not needed), DX12 initializes (Hardware GPU or WARP fallback cleanly), Arabic & English tabs switch cleanly, `pcdx-sensor-helper.exe` does NOT auto-spawn. | **Yes** | No |
| **CW-06** | **GPU & CPU Diversity Check** | Repeat **CW-05** on: (a) Intel iGPU-only / AMD GPU PC (no NVIDIA `nvml.dll`), (b) AMD Ryzen CPU PC. | (a) No crash when `nvml.dll` is absent; honest unavailable/DXGI metrics. (b) AMD CPU cleanly shows `UnsupportedCpu` for native Intel DTS; rest of app + optional HWiNFO64 works normally. | **Yes** | No |
| **CW-07** | **Unsaved Work / Running-App Upgrade Safety** | Start a live recording or keep `PC DETECTIVE X` open, then run `Setup.exe` again to upgrade. | Installer detects running `pc-detective-x.exe`, **NEVER forcibly terminates (`Kill`) the app**, prompts user to save active work and close PC DETECTIVE X manually (Retry / Cancel). After user saves & exits, upgrade succeeds cleanly. | No (run post-gaming) | No |
| **CW-08** | **Upgrade & Automatic Rollback** | Simulate failed/cancelled upgrade over existing version. | Previous version remains intact; successful upgrade preserves `%LOCALAPPDATA%\PCDetectiveX` telemetry database byte-for-byte. | No (run post-gaming) | No |
| **CW-09** | **Clean Uninstallation & Data Preservation** | Uninstall via Windows Settings -> Installed Apps -> **PC DETECTIVE X**. | `InstallDir`, Start Menu, Desktop `.lnk`, and `HKCU` Uninstall entry are 100% removed; `%LOCALAPPDATA%\PCDetectiveX` user database is preserved untouched; zero PawnIO changes unless user explicitly opts in. | **Yes** | No |
| **CW-10** | **Optional PawnIO Opt-In + UAC + Helper + Full Rollback** | On bare-metal Intel PC (all games/anti-cheat CLOSED, VBS/HVCI ON): run `Setup.exe`, explicitly check optional `PawnIO`, confirm second anti-cheat dialog, approve UAC for `PawnIO_setup.exe`, verify real CPU Package temp inside standard-user app via `pcdx-sensor-helper.exe` (HWiNFO stopped), then uninstall app + opt in to remove PawnIO (`uninstall_pawnio_rollback.ps1 -PurgeResidualDriverStore`). | Native CPU Package temp reads accurately (`<= 2.5°C` mean vs HWiNFO), main app stays standard user, helper exits on app close, Windows security (`VBS/HVCI/Secure Boot`) remains untouched, and final `-CheckOnly` reports `CleanAndRemoved : True`, `DriverStorePackages : 0`. | Bare-metal Intel PC (post-gaming) | Recommended (blue UAC banner for helper) |

---

## 3. Public General Availability (GA) Go / No-Go Gate

Do **NOT** publish as Public GA until ALL items below are green:
1. **Authenticode Code Signing:** `pc-detective-x.exe`, `pcdx-sensor-helper.exe`, `PCDetectiveX-6.16.0-Setup.exe`, and bundled PowerShell rollback scripts are signed with a valid EV/OV Authenticode certificate + RFC 3161 timestamp (`Get-AuthenticodeSignature` -> `Status = Valid`).
2. **Clean Windows 11 VM/PC Pass:** `CW-02`, `CW-04`, `CW-05`, `CW-06`, and `CW-09` pass on a clean OS without VC++ Redistributable or dev tooling.
3. **Interactive Opt-In Driver Lifecycle Pass:** `CW-07` and `CW-10` pass on bare-metal Intel hardware with zero games/anti-cheat running.
4. **Honest Release Notes:** Release page explicitly states that Native Intel CPU temperature requires optional signed `PawnIO v2.2.0` (not driver-free) and does not guarantee compatibility with every anti-cheat engine.
