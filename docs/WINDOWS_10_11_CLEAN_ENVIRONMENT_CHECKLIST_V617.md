# PC DETECTIVE X v6.17 — Windows 10 & Windows 11 Clean-Environment Testing Checklist

> **Objective / الهدف:** Validate clean installation, standard-user operation, upgrade/uninstall safety, optional broker consent & selective removal, and release readiness across clean **Windows 10 (22H2 x64)** and **Windows 11 (23H2 / 24H2 x64)** environments **without touching any gaming/development host**.

---

## 1. Clean Environment Baseline (Windows 10 & Windows 11 VMs + Hardware Matrix)

Prepare isolated test environments with restore snapshots taken **before** installing anything:
1. **VM-A — Clean Windows 10 22H2 x64** (`Clean_Win10_22H2_NoVCpp` snapshot, standard user account + separate Admin credential for optional UAC tests).
2. **VM-B — Clean Windows 11 23H2 / 24H2 x64** (`Clean_Win11_NoVCpp` snapshot, VBS=2, HVCI Running, Secure Boot=1, Vulnerable Driver Blocklist=1, Defender RTP=True, Tamper Protection=True).
3. **Hardware Diversity Targets:**
   - **HW-Intel:** GenuineIntel CPU supporting `CPUID.06H` DTS (e.g., Core i9-14900KF) + NVIDIA/DX12 GPU (all games & anti-cheats closed).
   - **HW-AMD / No-NVML:** AMD Ryzen CPU (tests `UnsupportedCpu`) and/or Intel iGPU / AMD Radeon GPU without `nvml.dll`.

### Pre-Test Baseline Checks on Every Clean VM
- [ ] Confirm **no** `VCRUNTIME140.dll` in `C:\Windows\System32\` (proves static CRT `+crt-static` builds need zero VC++ 2015–2022 Redistributable).
- [ ] Confirm **no** Rust, Cargo, MSVC, Visual Studio, PowerShell custom profile, or HWiNFO64 installed.
- [ ] Confirm **no** `PawnIO` service, **no** `PcdxThermalBroker` service, and **0** `pawnio.inf_*` directories under `C:\Windows\System32\DriverStore\FileRepository\`.
- [ ] Record exact `Setup.exe` `SHA-256`, `.sha256` file match, and embedded manifest `level="asInvoker"`.

---

## 2. Clean Windows 10 & Windows 11 Master Checklist (Pass / Fail Gate)

| ID | Category | Test Steps | Pass Criteria | Win10 | Win11 | Hardware |
|---|---|---|---|---|---|---|
| **W10/11-01** | **Hash & Signing Check** | Run `Get-FileHash PCDetectiveX-6.17.0-*-Setup.exe` and `Get-AuthenticodeSignature`. | `SHA-256` matches `.sha256` file 100%. For internal RC, `NotSigned` is documented; for Public GA, **`Status = Valid`** (EV/OV Authenticode + RFC 3161 timestamp) on `Setup.exe`, `pc-detective-x.exe`, `pcdx-thermal-broker.exe`, `pcdx-sensor-helper.exe`, and shipped `.ps1` scripts. | [ ] | [ ] | [ ] |
| **W10/11-02** | **SmartScreen & MotW** | Simulate browser download (`Zone.Identifier` `ZoneId=3`) as standard user and double-click `Setup.exe`. | Signed GA build passes SmartScreen cleanly without unknown-publisher block. Unsigned RC triggers standard SmartScreen warning (documented). | [ ] | [ ] | — |
| **W10/11-03** | **Arabic RTL & English LTR Wizard** | Launch `Setup.exe` in **العربية (Arabic)**, verify RTL layout, `InfoBefore` text, checkbox caption alignment (`خيار «تفعيل المراقبة التلقائية...»`), cancel, relaunch in **English**. | Zero clipped text, zero mojibake, honest anti-cheat & "NOT driver-free" disclosure clear in both languages; `Enable automatic native CPU temperature monitoring` is **UNCHECKED (OFF) by default**. | [ ] | [ ] | — |
| **W10/11-04** | **Default Standard-User Install (No Driver)** | Keep checkbox **OFF**, install as **non-admin standard user** into `%LOCALAPPDATA%\Programs\PC DETECTIVE X`. Verify Unicode/Arabic username profile path (`C:\Users\اختبار\...`) as well as ASCII path. | **Zero UAC prompt**, install exits `0`, all files match `SHA256SUMS.txt` (`100%`), Start Menu + Desktop shortcuts work, `PawnIO` & `PcdxThermalBroker` remain absent (`error 1060`). | [ ] | [ ] | — |
| **W10/11-05** | **Silent Consent Bypass Guard** | Run `Setup.exe /VERYSILENT /SUPPRESSMSGBOXES /TASKS="enablebroker"` on a clean VM. | Main app installs cleanly as standard user, while **`BrokerConsentConfirmed` + `WizardSilent` strictly BLOCK silent driver/broker installation** — zero UAC prompt, zero `PawnIO`, zero `PcdxThermalBroker`. | [ ] | [ ] | — |
| **W10/11-06** | **Cold Launch (Zero VC++ / No Driver UX)** | Launch `pc-detective-x.exe` from Desktop shortcut in both English & Arabic modes. | Launches as standard user (`Elevated = False`), zero missing DLL errors, DX12 (or WARP software fallback inside VM) renders cleanly with low CPU/RAM, Overview/CPU Detective/Settings honestly display *"CPU Package temperature unavailable — optional native driver (PawnIO) not installed"*, no helper/service spawns silently. | [ ] | [ ] | [ ] |
| **W10/11-07** | **Missing NVML & Non-Intel CPU** | Run on non-NVIDIA GPU and AMD Ryzen CPU. | Absence of `nvml.dll` causes zero crash (DXGI metrics remain honest); AMD CPU reports `UnsupportedCpu` with bilingual explanation and optional HWiNFO64 note; never fakes ACPI temps. | — | — | [ ] |
| **W10/11-08** | **Optional Opt-In Consent Reject ("No")** | Launch interactive `Setup.exe`, check `enablebroker`, click **Next**, click **No** on `BrokerConfirmBody` confirmation dialog. | Checkbox automatically **unchecks itself** (`BrokerConsentConfirmed = False`), setup proceeds as standard-user zero-driver install with zero UAC prompt. | [ ] | [ ] | — |
| **W10/11-09** | **Running-App Protection on Upgrade/Uninstall** | Leave `pc-detective-x.exe` open, then start upgrade or uninstall. | Detects running app via exclusive write probe, **never calls taskkill/TerminateProcess**, displays Retry/Cancel prompt telling user to save work & close cleanly. Retry after exit succeeds cleanly. | [ ] | [ ] | — |
| **W10/11-10** | **Settings Preservation & Recovery** | Pre-seed `%LOCALAPPDATA%\PCDetectiveX\data\settings.json` with UTF-8 BOM, Arabic language, Eco mode, Advanced view, `retention_hours=120`, custom JSON keys; also test malformed JSON recovery & upgrade over existing install. | Unrelated preferences and unknown JSON keys survive upgrades & `--enable-authorized-thermal-broker` / `--disable-thermal-broker-config`; malformed JSON writes `settings.json.corrupt_backup.*` cleanly and recovers opt-in toggles. | [ ] | [ ] | — |
| **W10/11-11** | **Uninstaller Phantom-File & UAC-Cancel Safety** | (a) Uninstall clean no-driver install -> confirm no phantom `settings.json` created if none existed. (b) Cancel UAC prompt during elevated uninstall -> confirm `UninstallUacCancelled` message appears clearly and app files still uninstall safely without crashing. | Exact expected dialogs shown, zero phantom files created, telemetry DB preserved cleanly. | [ ] | [ ] | — |
| **W10/11-12** | **Pre-Existing `PawnIO` Protection** | Install standalone `PawnIO` externally first, opt in to broker during `PC DETECTIVE X Setup.exe` (`receipt.PawnIoPreExisting = true`), then run `PC DETECTIVE X` uninstaller. | Prompt shows `UninstallBrokerOnlyPrompt` + `UninstallPreExistingProtected`, removes **ONLY** `PcdxThermalBroker` (`-BrokerOnly`), leaving external `PawnIO` untouched (`Running` / intact). | — | — | [ ] |
| **W10/11-13** | **Reboot-Required (`3010`) Receipt Continuity** | Verify simulated scenarios 26 & 27 (`PawnIoExit3010` writes `PendingReboot=true` + `PawnIoInstalledByPcdx=true`; post-reboot re-run flips `PendingReboot=false`; uninstall `3010` removes stale receipt after setting `BrokerRemoved=true`). | Receipt ownership survives reboot mid-install and clears cleanly on `3010` uninstall. | [ ] | [ ] | — |
| **W10/11-14** | **Full Bare-Metal Opt-In -> Auto-Start -> Selective Uninstall** | Execute the full sequence in `CONTROLLED_LIVE_V617_INSTALLER_TEST_PLAN.md` on `HW-Intel` with zero games/anti-cheat running. | Real Intel DTS reading appears on Launch #1 & Launch #2 with **zero repeated UAC** and no manual Settings step; `PcdxThermalBroker` stops (`STATE=STOPPED`, `WIN32_EXIT_CODE=0`) on exit; selective uninstall leaves `PawnIO` & `PcdxThermalBroker` at `1060` and `DriverStore` count = `0`; `VBS/HVCI/SecureBoot/VulnDrvBlocklist/Defender` remain untouched. | — | — | [ ] |

---

## 3. Public General Availability (GA) Go / No-Go Sign-Off Gate

Do **NOT** publish PC DETECTIVE X v6.17 as Public GA until ALL items below pass:
1. **Authenticode Code Signing:** EV/OV Authenticode + RFC 3161 timestamp (`Status = Valid`) on `Setup.exe`, `pc-detective-x.exe`, `pcdx-thermal-broker.exe`, `pcdx-sensor-helper.exe`, and PowerShell lifecycle scripts (`controlled_broker_install_tx.ps1`, `controlled_broker_uninstall_tx.ps1`, `manage_thermal_broker_service.ps1`, `uninstall_pawnio_rollback.ps1`).
2. **Release Build & Refresh Check:** `cargo build --release --bins`, `package_exp_broker_installer.ps1`, `28/28` tx simulation scenarios, `12/12` `thermal_broker_exp_test`, `15/15` `native_cpu_sensor_poc_test`, `cargo clippy` (0 warnings), `cargo fmt --check`, and DX12 idle overhead verification all green.
3. **Clean VM Matrix (`Win10 22H2` + `Win11 23H2/24H2`):** `W10/11-01` through `W10/11-11` pass on fresh snapshots with zero dev tools or VC++ Redistributables installed.
4. **Bare-Metal Intel Hardware Pass:** `W10/11-12` and `W10/11-14` pass completely cleanly with post-uninstall DriverStore = `0` and security protections untouched.
5. **Honest Release Notes:** Explicitly document that native Intel CPU Package temperature without `HWiNFO64` relies on optional signed `PawnIO v2.2.0` (**NOT driver-free**), that stopping/disabling `PcdxThermalBroker` pauses MSR reads but **does NOT unload `PawnIO` itself**, and that anti-cheat compatibility with strict kernel drivers cannot be guaranteed while `PawnIO` remains installed.
