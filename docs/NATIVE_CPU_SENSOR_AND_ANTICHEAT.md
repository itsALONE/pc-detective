# PC DETECTIVE X — Native CPU Temperature Sensor, Permissions & Anti-Cheat Disclosure

> **Arabic Summary / ملخص عربي:**
> - **تطبيق `PC DETECTIVE X` الرئيسي يعمل دائماً كمستخدم قياسي (`asInvoker`) ولا يتطلب صلاحيات المسؤول للتشغيل.**
> - **تثبيت تعريف `PawnIO v2.2.0` الموقّع اختياري تماماً (100% Opt-In).** بدون تثبيت `PawnIO` يعمل كامل التطبيق (الرسوميات، الذاكرة، التخزين، الشبكة، الأحداث، الصندوق الأسود، جلسات الألعاب، وقراءة `HWiNFO64` الاختيارية) دون أي تعريف نواة.
> - **إفصاح صريح:** عند تفعيل قراءة حرارة المعالج الأصلية بدون `HWiNFO64`، **لا يُعد المنتج خالياً من تعريفات النواة**؛ إذ يعتمد على تعريف الطرف الثالث الرسمي الموقّع من Microsoft WHQL وهو **`PawnIO v2.2.0`** مع الوحدة الموقّعة **`IntelMSR.bin v0.2.12`** عبر المساعد المعزول للقراءة فقط **`pcdx-sensor-helper.exe`** (بموافقة UAC صريحة عند الطلب، وبدون أي خدمة `SYSTEM` دائمة وبدون إضعاف صلاحيات `ACL/SDDL`).
> - **قيود التوافق مع مضادات الغش (Anti-Cheat):** يتوقف المساعد المعزول تلقائياً ويُغلق مقبض `\\.\PawnIO` فور رصد أي لعبة أو مضاد غش نشط، **ومع ذلك لا نضمن التوافق مع كل أنظمة مضادات الغش على مستوى النواة** (مثل `Riot Vanguard` أو `FACEIT AC` أو التحديثات المستقبلية لـ `Easy Anti-Cheat` / `BattlEye` / `Ricochet`). إذا كنت تلعب ألعاباً تنافسية بمضادات غش صارمة، يُنصح إما بعدم تثبيت `PawnIO` الاختياري أو إزالته بالكامل قبل اللعب باستخدام أداة الإزالة المرفقة (`uninstall_pawnio_rollback.ps1 -PurgeResidualDriverStore`).

---

## 1. Honest Architecture & Driver Disclosure

PC DETECTIVE X supports three transparent operating modes for CPU Package temperature:

| Mode | Kernel Driver Required? | Main App Privileges | HWiNFO64 Required? | CPU Package Temp Source |
|---|---|---|---|---|
| **Standard Mode (Default)** | **No** | Standard User (`asInvoker`) | No | Unavailable (honestly reported; never fakes ACPI values) |
| **Optional HWiNFO64 Mode** | None loaded by PC DETECTIVE X | Standard User (`asInvoker`) | Yes (user-installed) | Read-only `Global\HWiNFO_SENS_SM2` (`FILE_MAP_READ`) |
| **Optional Native Intel DTS Mode** | **Yes — Official Signed `PawnIO v2.2.0`** | Standard User (`asInvoker`) + on-demand `pcdx-sensor-helper.exe` via UAC | **No** | Read-only Intel architectural DTS MSRs (`0x1A2`, `0x1B1`, `0x19C`) |

**Important:** PC DETECTIVE X is **NOT driver-free** when Optional Native Intel DTS Mode is enabled. No unprivileged Ring-3 Windows API exposes Intel Core `MSR 0x1A2` / `0x1B1` readings on Windows 11 with VBS/HVCI enabled; therefore a Microsoft-attested (WHQL) signed kernel driver (`PawnIO.sys v2.2.0`) is required when reading native DTS temperatures without HWiNFO64.

---

## 2. Split-Privilege Security Model (`pcdx-sensor-helper.exe`)

To uphold the Principle of Least Privilege:

1. **Main GUI (`pc-detective-x.exe`) NEVER requires Administrator privileges:**
   - Embedded Windows manifest explicitly declares `<requestedExecutionLevel level="asInvoker" uiAccess="false"/>`.
   - Default installation targets `%LOCALAPPDATA%\Programs\PC Detective X` (standard-user install; zero UAC needed unless the user explicitly checks the optional PawnIO box).
2. **Isolated On-Demand Helper (`pcdx-sensor-helper.exe`, ~276 KB):**
   - Launched **only** when the user explicitly clicks **"Start Native Thermal Helper (UAC)" / "تشغيل مساعد الحرارة الأصلي (UAC)"** and approves normal Windows UAC.
   - **Zero permanent `SYSTEM` service and zero scheduled tasks.**
   - **Never weakens `\\.\PawnIO` device ACL/SDDL** (remains strictly `D:P(A;;GA;;;SY)(A;;GA;;;BA)` — `SYSTEM` & `Administrators` only).
   - **Strictly Read-Only MSR Allowlist:** Hardcodes `ioctl_read_msr` and allows ONLY `{0x1A2, 0x1B1, 0x19C}`. Zero MSR write functions exist in PC DETECTIVE X or `pcdx-sensor-helper.exe`.
   - **Fixed-Schema Authenticated IPC:** Accepts ONLY a fixed 32-byte authenticated request with opcode `{ReadSnapshot=1, Shutdown=2}` — zero MSR addresses, IOCTL strings, voltage, clock, or power-limit parameters can ever be sent over IPC.
   - **Defense-in-Depth Named Pipe Controls:**
     - `FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS`
     - Parent-User-SID-only DACL (`D:P(A;;GRGW;;;<USER_SID>)(A;;GA;;;BA)(A;;GA;;;SY)`)
     - Mutual kernel PID verification (`GetNamedPipeClientProcessId` + `GetNamedPipeServerProcessId` before sending the 128-bit CNG session token)
     - Parent `CreationTime` + `QueryFullProcessImageNameW` + co-located directory affinity check
     - Constant-time 128-bit session token (`BCryptGenRandom`), one-time owner-only handoff file (rejects symlinks/reparse points, zeroized & deleted immediately on read), monotonic `seq` anti-replay check, and volatile memory zeroization on drop
     - Cryptographic SHA-256 pinning of `PawnIO.sys` (official AMD64 WHQL restricted edition only), `%ProgramFiles%\PawnIO\PawnIOLib.dll`, and `IntelMSR.bin v0.2.12`
     - Parent `SYNCHRONIZE` handle watchdog: helper immediately closes `\\.\PawnIO` and exits whenever `pc-detective-x.exe` closes or crashes.

---

## 3. Anti-Cheat Compatibility & Security Limitations

**PC DETECTIVE X does NOT claim compatibility with every anti-cheat system.**

- **Built-in Protective Safeguards:**
  - Before launching `pcdx-sensor-helper.exe` and continuously while running, both processes (`CreateToolhelp32Snapshot`) and running anti-cheat kernel drivers (read-only Win32 SCM query) are checked for known games and anti-cheat software (`Easy Anti-Cheat / EOS`, `Riot Vanguard / vgk`, `FACEIT AC`, `BattlEye / BEDaisy`, `Call of Duty Ricochet / atvi-randgrid_sr`, `EA AntiCheat`, `XIGNCODE3`, etc.).
  - If an active game or anti-cheat is detected, `pcdx-sensor-helper.exe` immediately releases its `\\.\PawnIO` handle and exits cleanly without ever touching or interfering with any game process.
- **Known Limitations (Important for Competitive Gamers):**
  - Some kernel-level anti-cheat engines (notably **Riot Vanguard** and **FACEIT Anti-Cheat**, or future updates to other anti-cheat engines) inspect **installed or loaded third-party kernel drivers** system-wide even when no user-mode helper is open.
  - Because `PawnIO.sys` is a third-party kernel driver and upstream `IntelMSR.bin` includes `ioctl_write_msr` (even though PC DETECTIVE X never invokes writes), **some anti-cheat systems may flag, block, or require removal of PawnIO**.
  - **Safe Recommendation:** If you play games protected by strict kernel anti-cheat:
    1. Keep the optional PawnIO checkbox **unchecked** during installation, OR
    2. Use the included verified uninstaller (`Uninstall_PC_Detective_X.ps1 -RemovePawnIO` or `scripts\uninstall_pawnio_rollback.ps1 -PurgeResidualDriverStore`) to remove `PawnIO.sys`, its `DriverStore` package, and its Windows service completely before launching competitive games.
- **CPU Architecture Scope:**
  - Native DTS (`IntelMSR.bin`) currently supports **GenuineIntel** CPUs advertising `CPUID.06H` Package/Core DTS (validated on Intel Core i9-14900KF with `VBS=2`, `HVCI=2`, `Secure Boot=1`, and Microsoft Vulnerable Driver Blocklist enabled).
  - Non-Intel CPUs (AMD Ryzen, etc.) cleanly report `UnsupportedCpu` and can use optional read-only HWiNFO64 Shared Memory or standard OS telemetry.

---

## 4. Third-Party Components, Provenance & Licenses

| Component | Version | License / Redistribution Terms | Pinned `SHA-256` |
|---|---|---|---|
| **PawnIO Setup (`PawnIO_setup.exe`)** (`namazso/PawnIO.Setup`, optional) | `2.2.0` | *"All rights reserved. This installer can be redistributed unmodified."* (Signed by `CN=namazso.eu`; embedded `PawnIO.sys` & `pawnio.cat` signed by `Microsoft Windows Hardware Compatibility Publisher`) | `1F519A22E47187F70A1379A48CA604981C4FCF694F4E65B734AAA74A9FBA3032` |
| **PawnIO Module (`IntelMSR.bin`)** (`namazso/PawnIO.Modules`) | `0.2.12` | `LGPL-2.1-or-later` — unmodified signed binary loaded dynamically at runtime; source available at `https://github.com/namazso/PawnIO.Modules` | `30A5A302283DE1E080DFEE99E686ECA91D7E53E911095CB91A320FB961F1CE12` |
| **Intel PresentMon (`PresentMon-2.6.0-x64.exe`)** | `2.6.0` | `MIT` (see `tools\PresentMon\LICENSE.txt` and `THIRD_PARTY_NOTICES.txt`) | Verified at package build |

---

## 5. Complete Uninstall & Rollback

- **Uninstall PC DETECTIVE X (Standard User — preserves your telemetry data by default):**
  Run `Uninstall_PC_Detective_X.ps1` (or remove via Windows Settings -> Installed Apps -> **PC DETECTIVE X**).
- **Remove Optional PawnIO Driver Completely (Administrator PowerShell, with all games/anti-cheat closed):**
  ```powershell
  & "<InstallDir>\scripts\uninstall_pawnio_rollback.ps1" -PurgeResidualDriverStore
  ```
  Verify clean removal (read-only):
  ```powershell
  & "<InstallDir>\scripts\uninstall_pawnio_rollback.ps1" -CheckOnly
  ```
  Expected result: `CleanAndRemoved : True`, `DriverStorePackages : 0`, `ServiceInstalled : False`.
