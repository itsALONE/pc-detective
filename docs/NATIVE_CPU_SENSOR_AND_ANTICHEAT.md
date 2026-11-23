# PC DETECTIVE X v6.17 — Native CPU Temperature Sensor, Thermal Broker, Permissions & Anti-Cheat Disclosure

> **Arabic Summary / ملخص عربي:**
> - **تطبيق `PC DETECTIVE X` الرئيسي يعمل دائماً كمستخدم قياسي (`asInvoker`) ولا يتطلب صلاحيات المسؤول للتشغيل.**
> - **تثبيت تعريف `PawnIO v2.2.0` وخدمة `PcdxThermalBroker` اختياري تماماً (100% Opt-In ومُعطّل افتراضياً).** بدون تفعيل هذا الخيار، يعمل كامل التطبيق (واجهة DX12، الرسوميات، الذاكرة، التخزين، الشبكة، الأحداث، الصندوق الأسود، جلسات الألعاب، وقراءة `HWiNFO64` الاختيارية) دون أي تعريف نواة ودون أي نافذة UAC.
> - **إفصاح صريح (لا يُعد المنتج خالياً من تعريفات النواة عند التفعيل):** عند تفعيل قراءة حرارة المعالج الأصلية بدون `HWiNFO64`، يعتمد التطبيق على تعريف الطرف الثالث الرسمي الموقّع من Microsoft WHQL وهو **`PawnIO v2.2.0`** مع الوحدة الموقّعة **`IntelMSR.bin v0.2.12`**، ويُدار عبر خدمة عند الطلب **`PcdxThermalBroker`** (`DemandStart`، بدون خدمة `SYSTEM` دائمة، وبموافقة UAC صريحة لمرة واحدة أثناء التثبيت فقط) أو المساعد المعزول عند الطلب **`pcdx-sensor-helper.exe`**.
> - **قيود التوافق مع مضادات الغش (Anti-Cheat):** يتوقف كل من `PcdxThermalBroker` و`pcdx-sensor-helper.exe` تلقائياً ويُغلقان مقبض `\\.\PawnIO` عند خروج التطبيق أو فور رصد أي لعبة أو مضاد غش نشط، **ومع ذلك لا نضمن التوافق مع كل أنظمة مضادات الغش، كما أن إيقاف أو تعطيل `PcdxThermalBroker` يوقف قراءات MSR فقط ولا يُلغي تحميل تعريف النواة `PawnIO` نفسه من النظام** (مثل `Riot Vanguard` أو `FACEIT AC` أو التحديثات المستقبلية لـ `Easy Anti-Cheat` / `BattlEye` / `Ricochet`). إذا كنت تلعب ألعاباً تنافسية بمضادات غش صارمة، اترك الخيار غير محدد أثناء التثبيت أو أزله بالكامل قبل اللعب.

---

## 1. Transparent Architecture & All 4 CPU Temperature Operating Modes

PC DETECTIVE X supports four transparent operating modes for CPU Package temperature:

| Mode | Kernel Driver Required? | Main App Privileges | UAC & Service Lifecycle | CPU Package Temp Source |
|---|---|---|---|---|
| **1. Standard Mode (Default)** | **No** | Standard User (`asInvoker`) | Zero UAC; zero service | Unavailable (honestly reported; never fakes ACPI values) |
| **2. Optional HWiNFO64 Mode** | None loaded by PC DETECTIVE X | Standard User (`asInvoker`) | Zero UAC; zero service | Read-only `Global\HWiNFO_SENS_SM2` (`FILE_MAP_READ`) |
| **3. Optional Demand-Start Broker Mode (`PcdxThermalBroker`)** | **Yes — Official Signed `PawnIO v2.2.0`** | Standard User (`asInvoker`) + `PcdxThermalBroker` (`LocalSystem`) | **One-time UAC at Setup opt-in only**; zero repeated UAC on launch; `DemandStart` stops cleanly on app exit or game launch | Read-only Intel DTS MSRs (`0x1A2`, `0x1B1`, `0x19C`) |
| **4. Optional Standalone Helper (`pcdx-sensor-helper.exe`)** | **Yes — Official Signed `PawnIO v2.2.0`** | Standard User (`asInvoker`) + `pcdx-sensor-helper.exe` | Explicit on-demand UAC button when `PawnIO` exists without broker; zero service | Read-only Intel DTS MSRs (`0x1A2`, `0x1B1`, `0x19C`) |

**Important:** PC DETECTIVE X is **NOT driver-free** when Optional Native Intel DTS Mode (via `PcdxThermalBroker` or `pcdx-sensor-helper.exe`) is enabled. No unprivileged Ring-3 Windows API exposes Intel Core `MSR 0x1A2` / `0x1B1` readings on Windows 10/11 with VBS/HVCI enabled; therefore a Microsoft-attested (WHQL) signed kernel driver (`PawnIO.sys v2.2.0`) is required when reading native DTS temperatures without HWiNFO64.

---

## 2. Least-Privilege Security Model

To uphold the Principle of Least Privilege:

1. **Main GUI (`pc-detective-x.exe`) & Setup (`Setup.exe`) NEVER require Administrator privileges by default:**
   - Embedded Windows manifests explicitly declare `<requestedExecutionLevel level="asInvoker" uiAccess="false"/>`.
   - Default installation targets `%LOCALAPPDATA%\Programs\PC DETECTIVE X` (standard-user install; zero UAC needed unless the user explicitly checks `Enable automatic native CPU temperature monitoring`, confirms the second anti-cheat disclosure dialog, and approves one-time Windows UAC interactively).
   - Silent/unattended Setup invocations never elevate or install `PawnIO` / `PcdxThermalBroker` without explicit interactive confirmation (`BrokerConsentConfirmed`).
   - All binaries call `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` immediately at startup to block DLL hijacking.
2. **Optional Demand-Start Service (`PcdxThermalBroker`, when opted in):**
   - Installed strictly inside an Administrator-locked directory (`%ProgramFiles%\PC Detective X Thermal Broker\`, inherited ACLs disabled, `SYSTEM` + `Administrators` only, NTFS reparse points rejected).
   - Registered strictly as `DemandStart` (`Start = 3`, NEVER automatic at boot).
   - Runs with `SERVICE_SID_TYPE_UNRESTRICTED (1)` + **`SeChangeNotifyPrivilege` only** (fail-closed token stripping/verification on startup), compatible with `\\.\PawnIO` without ever weakening `PawnIO` device permissions (`D:P(A;;GA;;;SY)(A;;GA;;;BA)`).
   - Hardened SCM SDDL (`D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;RPWPLC;;;IU)`) grants Interactive Users only `START | STOP | QUERY_STATUS` (`RPWPLC`).
   - Hardened local Named Pipe (`\\.\pipe\pcdx_thermal_broker_v1`) with `FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS`, Interactive Users RW DACL (`0x0012019B`), client PID pinning (`GetNamedPipeClientProcessId` + `GetNamedPipeServerProcessId`), Interactive Session (`SessionId != 0`), `QueryFullProcessImageNameW` allowlist (`pc-detective-x.exe`), anti-PID-recycling `CreationTime` tracking, bounded `500 ms` overlapped I/O, and fixed 32-byte/64-byte read-only wire frames (zero MSR writes exist).
   - Stops cleanly (`SERVICE_STOPPED`) when the last `pc-detective-x.exe` disconnects/exits, after `15s` idle, or when any game/anti-cheat starts.
3. **Standalone On-Demand Helper (`pcdx-sensor-helper.exe`) Fallback:**
   - Used only when `PawnIO` is already present without the optional demand-start broker and the user clicks **"Start Native Thermal Helper (UAC)"**.
   - Binds per-session pipe `\\.\pipe\PCDX_NativeThermal_<pid>_<16hex>` with parent-User-SID DACL, 128-bit CNG session token (`BCryptGenRandom`), and parent `SYNCHRONIZE` watchdog.

---

## 3. Anti-Cheat Compatibility & Limitations (Honest Disclosure)

**PC DETECTIVE X does NOT claim compatibility with every anti-cheat system.**

- **Built-in Protective Safeguards:**
  - Before connecting and continuously while running, read-only user-mode checks (`CreateToolhelp32Snapshot` and Win32 SCM query) detect active games and anti-cheat processes/drivers (`Easy Anti-Cheat / EOS`, `Riot Vanguard / vgk`, `FACEIT AC`, `BattlEye / BEDaisy`, `Call of Duty Ricochet / atvi-randgrid_sr`, `EA AntiCheat`, `XIGNCODE3`, `HoYoKProtect`, etc.).
  - When a game or anti-cheat becomes active, `PcdxThermalBroker` / `pcdx-sensor-helper.exe` closes `\\.\PawnIO` and stops without touching or terminating any game process.
- **Critical Reality Check:**
  - **Stopping or disabling `PcdxThermalBroker` pauses MSR reads cleanly, but does NOT unload `PawnIO` itself and does NOT guarantee anti-cheat compatibility while `PawnIO` remains installed.**
  - Strict kernel-level anti-cheat engines (such as **Riot Vanguard** and **FACEIT Anti-Cheat**, or future updates to **Easy Anti-Cheat / BattlEye / Ricochet**) inspect installed or loaded third-party kernel drivers system-wide.
  - Because `PawnIO.sys` is a third-party kernel driver and upstream `IntelMSR.bin` exports `ioctl_write_msr` (even though PC DETECTIVE X never calls write IOCTLs), strict anti-cheat systems may still detect, block, or object to `PawnIO` until it is uninstalled.
- **CPU Architecture Scope:**
  - Native DTS (`IntelMSR.bin`) supports **GenuineIntel** CPUs advertising `CPUID.06H` Package/Core DTS (validated on Intel Core i9-14900KF with `VBS=2`, `HVCI=2`, `Secure Boot=1`, and Microsoft Vulnerable Driver Blocklist enabled).
  - Non-Intel CPUs (AMD Ryzen, etc.) cleanly report `UnsupportedCpu` and can use optional read-only HWiNFO64 Shared Memory or standard OS telemetry.

---

## 4. Third-Party Components, Provenance & Licenses

| Component | Version | License / Redistribution Terms | Pinned `SHA-256` |
|---|---|---|---|
| **PawnIO Setup (`PawnIO_setup.exe`)** (`namazso/PawnIO.Setup`, optional) | `2.2.0` | *"All rights reserved. This installer can be redistributed unmodified."* (Signed by `CN=namazso.eu`; embedded `PawnIO.sys` & `pawnio.cat` signed by `Microsoft Windows Hardware Compatibility Publisher`) | `1F519A22E47187F70A1379A48CA604981C4FCF694F4E65B734AAA74A9FBA3032` |
| **PawnIO Module (`IntelMSR.bin`)** (`namazso/PawnIO.Modules`) | `0.2.12` | `LGPL-2.1-or-later` — unmodified signed binary loaded dynamically at runtime; source available at `https://github.com/namazso/PawnIO.Modules` | `30A5A302283DE1E080DFEE99E686ECA91D7E53E911095CB91A320FB961F1CE12` |
| **Intel PresentMon (`PresentMon-2.6.0-x64.exe`)** | `2.6.0` | `MIT` (see `tools\PresentMon\LICENSE.txt` and `THIRD_PARTY_NOTICES.txt`) | Verified at package build |

---

## 5. Clean Selective Uninstallation & Ownership Receipt Protection

- **Uninstall via Windows Settings -> Installed Apps -> PC DETECTIVE X (`unins000.exe`):**
  - Preserves `%LOCALAPPDATA%\PCDetectiveX\` telemetry and user configuration (`native_thermal_broker_enabled` is selectively cleared via `--disable-thermal-broker-config` only when an existing `settings.json` is present).
  - Checks `C:\ProgramData\PCDetectiveX_Audit\broker_install_receipt.json` before touching `PawnIO`:
    - If `PawnIoInstalledByPcdx = true` and `PawnIoPreExisting = false`, prompts whether to remove **both** `PcdxThermalBroker` and `PawnIO` (`-RespectOwnershipReceipt`) or broker only (`-BrokerOnly`).
    - If `PawnIO` was pre-existing (`PawnIoPreExisting = true`) or the receipt is missing/external, protects `PawnIO` untouched (`-BrokerOnly`) unless explicitly removed by the user with the standalone rollback script.
- **Standalone Administrator Audit & Complete Removal (with all games/anti-cheat closed):**
  ```powershell
  # Read-only inspection (safe anytime, standard user):
  & "<InstallDir>\scripts\uninstall_pawnio_rollback.ps1" -CheckOnly

  # Elevated selective broker removal ONLY:
  & "<InstallDir>\scripts\controlled_broker_uninstall_tx.ps1" -BrokerOnly

  # Elevated complete PawnIO rollback (if owned/desired):
  & "<InstallDir>\scripts\uninstall_pawnio_rollback.ps1" -PurgeResidualDriverStore
  ```
  Expected clean baseline: `sc.exe query PawnIO` -> error `1060`, `sc.exe query PcdxThermalBroker` -> error `1060`, `DriverStorePackages : 0`.
