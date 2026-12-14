<h1 align="center">PC Detective</h1>

<p align="center">
  <img src="assets/logo.png" alt="PC Detective" width="140" />
</p>

<p align="center">
  <strong>Safe, Transparent Windows Diagnostics, Live Game FPS Forensics &amp; Reversible System Optimization</strong>
</p>

<p align="center">
  <strong>English</strong> | <a href="README.ar.md">العربية</a>
</p>

<p align="center">
  <a href="https://github.com/itsALONE/pc-detective/releases/latest/download/PCDetectiveX-1.0.5-Setup.exe">
    <strong>⬇️ Download PC Detective 1.0.5 for Windows 10/11 (64-bit)</strong>
  </a>
</p>

<p align="center">
  <a href="#security-virustotal--smartscreen">
    <img src="https://img.shields.io/badge/SHA--256-Verified%20Release-2ea44f?style=flat-square&logo=github" alt="SHA-256 Verified Release" />
  </a>
  <a href="#security-virustotal--smartscreen">
    <img src="https://img.shields.io/badge/Zero%20Kernel%20Drivers-Verified-6f42c1?style=flat-square" alt="Zero Kernel Drivers" />
  </a>
  <a href="#building-from-source">
    <img src="https://img.shields.io/badge/Open%20Source-Native%20Rust-orange?style=flat-square&logo=rust" alt="Open Source Native Rust" />
  </a>
</p>

PC Detective (`1.0.5`) is a native Rust desktop workstation for Windows 10 and Windows 11 (64-bit) combining three integrated toolsets — **Detective**, **Optimizer**, and **Essential Apps** — in a single lightweight (`9.74 MB`) DX12 application, with full **English (LTR)** and **Arabic (RTL)** localization, **zero kernel drivers**, and **fail-closed encrypted rollback**.

---

## Security, VirusTotal & SmartScreen

Every release binary is built reproducibly from this public repository with zero kernel drivers, zero telemetry, cross-binary SHA-256 pinning, and published SHA-256 verification metadata.

- **Installer:** `PCDetectiveX-1.0.5-Setup.exe` (`9.74 MB` / `10,209,725` bytes)
- **SHA-256 Checksum (`v1.0.5`):**
  ```text
  287E2AA4C71576FA733D1F4C9C9A1D3A82EDE0DA74F09C4E20A8C8DF6E63AC5D
  ```
- **Verify locally in PowerShell before running:**
  ```powershell
  Get-FileHash .\PCDetectiveX-1.0.5-Setup.exe -Algorithm SHA256
  ```
- **Previous Release VirusTotal Baseline (`v1.0.1`):** [**View v1.0.1 VirusTotal report (66/70 Clean)**](https://www.virustotal.com/gui/file/7ac7a803428e491076c44f0cd10df0d3cadaf57024089521585952410d392bc9) — *Undetected by Kaspersky, BitDefender, ESET, Malwarebytes, CrowdStrike, SentinelOne, Google, and 59 other engines.*

> **Windows SmartScreen & False-Positive Note:**  
> PC Detective is a free, open-source indie project and does not yet have a paid EV code-signing certificate. Because the installer is currently unsigned (and packaged with Inno Setup), Windows SmartScreen or generic machine-learning scanners (`!ml`, such as Microsoft Defender's `Trojan:Win32/Wacatac.B!ml`) may show a false-positive warning. All source code, build scripts, and 559 automated tests are completely public — you can verify the published `SHA256SUMS.txt` / `RELEASE_MANIFEST.json` or [build PC Detective directly from source](#building-from-source).

---

## Why PC Detective?

Many Windows "optimizer" utilities apply opaque registry edits with no rollback path, disable critical security features silently, or invent misleading "FPS boost" claims. PC Detective is engineered around three principles:

1. **Measure Honestly First (Detective):** Diagnose live CPU, GPU, RAM, storage SMART health, crashes/BSODs, Windows Event Logs, running applications, and real PresentMon frame times / `1% Low` / stutter episodes before touching any setting.
2. **Optimize Safely & Reversibly (Optimizer):** Enforces a **Mandatory Safety Backup Gate (Red → Green)** so every change is backed up before unlocking tweaks, with a clean, jargon-free `Simple View` (`Safe` / `Caution` / `Advanced` badges) and full granular control in `Advanced View` — integrating an encrypted rollback journal with Windows System Restore.
3. **Zero Drivers, Zero Bypasses:** Runs strictly as a standard desktop app with an on-demand elevated companion worker (`pcdx-optimizer-worker.exe`) only when you explicitly apply system tweaks or complete optional one-time FPS permission setup.

---

## Key Features

### Detective — Live Hardware, Crash & Game FPS Forensics
- **Upgraded Games & FPS Forensics (PresentMon 2.6.0):** Live Avg FPS, `1% Low`, `0.1% Low`, frame-time percentiles, and adaptive stutter episode clustering that automatically filters out **uncapped menu bursts**, **loading-screen freezes**, and **Alt+Tab focus transitions**. Includes a **clickable `Stutter Episodes` KPI card** and an **inline Top Stutter Causes breakdown** right on the Games & FPS screen.
- **1-Click Native CPU Temperature Activation:** Direct in-app activation button inside `Processor (CPU)` and `Settings` (one-time UAC setup for signed PawnIO + demand-start `PcdxThermalBroker`, zero restart required), alongside read-only HWiNFO64 support (including AMD Ryzen APU & Intel Core Ultra Arc sensors) and clean Simple View guidance.
- **Read-Only Background Culprit & Download Detector During Gaming:** Lightweight background process attribution during active gameplay & correlated stutter windows (excluding the tracked game and PC Detective itself, respecting `Safe Mode`), clearly identifying background downloaders/patchers (`steam.exe`, `EpicGamesLauncher.exe`, `Battle.net.exe`, `EADesktop.exe`, `XboxPcApp.exe`, `UbisoftConnect.exe`, `TiWorker.exe`, `TrustedInstaller.exe`, etc.), high Disk I/O, high CPU/RAM apps, and concurrent GPU/recorders (OBS, overlays, browsers) in both English (LTR) and Arabic (RTL) inside `Games & FPS -> Stutters` and `Game History`.
- **Smart Out-of-the-Box Defaults & Ultra-Efficient Silent Tray:** Fresh installs automatically enable **Auto-Best-Idle** baseline tracking, **Smart Auto-Capture** (`PresentMon` live game recording), **Minimize to Tray** (`suspend_ui_when_minimized` with 75% fewer background idle wakeups at `2000 ms` and a bilingual Arabic/English tray menu), and **Auto-Check Updates** (`itsALONE/pc-detective`) while keeping existing user configs untouched and keeping Optimizer tweaks and optional kernel drivers strictly opt-in. Supports `--minimized` / `--tray` startup flags for silent boot into the tray with crisp custom multi-resolution icons (`16..256` embedded in EXE, window, tray, and Setup).
- **Hybrid Instant Live FPS Capture:**
  - **Silent Zero-UAC Automatic Recording:** Optional installer task (checked by default, easily uncheckable) adds your user account to Windows `Performance Log Users` (`S-1-5-32-559`) so games record automatically after one Windows restart.
  - **No-Restart Instant Fallback:** Don't want to restart right away? Start live FPS immediately for the current session directly inside `Games & FPS`.
- **Running Apps & Friendly Display Names:** Extracts native Windows application icons and PE `FileDescription` / `ProductName` display titles (e.g., `Brave Browser`, `Discord`, `Steam`, friendly game names) alongside subtle `.exe` filenames in `Running Apps`, `Games & FPS`, `Game History`, and `Before & After`.
- **Multi-GPU, Laptop Power & Hardware Diagnostics:** Prioritizes discrete GPUs with highest dedicated VRAM over integrated graphics/virtual render drivers and displays real GPU names & VRAM on AMD/Intel systems and Safe Mode; native Win32 power-capability detection adds **Laptop Battery/AC & Windows 11 Modern Standby (`S0`) awareness** alongside multi-disk `>= 1 TB` SSD/NVMe SMART diagnostics, kernel/driver crash & Event Log analysis, and crash-safe atomic local session storage.

### Optimizer — Safe, Reversible Windows Tuning & Before/After Benchmarking
- **Mandatory Safety Backup Gate (Red → Green):** Optimizer tweaks, presets, and profiles stay strictly locked until you run the 1-click **`Step 1: Prepare Safety Backup`** (turning the status bar from urgent Red `Not Ready` to Green `Safety Backup Ready`), ensuring every user can undo changes safely while keeping technical recovery controls collapsed under `Advanced ▾` by default.
- **Redesigned Simple View ("Essential Apps" Clarity):** Clean 3-tab layout (**`All Tweaks`** | **`Safe to Turn Off`** | **`Biggest Impact`**) paired with a tidy single-row hardware **Category** bar (`Gaming`, `CPU & Power`, `GPU & NVIDIA`, `Memory & Storage`, `Network`, `Privacy & Clutter`, `Windows & Background`, `Services & System`), logical side-by-side card grouping, transparent **`Safe` / `Caution` / `Advanced`** badges, and plain-language labels across both Optimizer and Detective.
- **Streamlined Gaming Profiles & Curated Presets:** Clean **Gaming Profiles** screen with **`+ New Profile`** and the ready-made **`Safe to Turn Off (18 settings)`** preset to safely disable Windows ads, Start/Lock suggestions, Bing web search, Widgets, Copilot button, telemetry nags, and P2P upload sharing — with **`Restore All Settings`** recovery and zero impact on games, Defender, Xbox, or Windows Updates.
- **Expanded Safe & Reversible Catalog (170 Catalog Tweaks / 163 Live Reversible Tweaks):** Covers Windows bloat/ads, gaming input responsiveness (`Mouse Acceleration`, `Sticky/Filter Keys`, `Game Bar Tips`, `Fullscreen Optimizations`, `MMCSS`), safe background/P2P tuning, and optional UI snappiness (`Transparency`, `Aero Shake`, `Menu Delay`, `Snap Assist`), hardened with **UAC-cancel safety** (preserving real recovery state without false failure badges), **crash-safe atomic write-through storage** with read-only directory memory fallback, and **559 passing automated tests + 39 ACL checks**.
- **Simple View vs. Advanced View:**
  - `Simple View` strips developer jargon (`EcoQoS`, `thread quantum`, `MMCSS`, raw registry paths) and highlights risk clearly with `Safe` / `Caution` / `Advanced` badges and explicit high-risk confirmations.
  - `Advanced View` unlocks full catalog inspection (`170` items / `163` live reversible), exact technical IDs/labels, sampling controls, `Safe Mode`, and full dry-run audit views.
- **Before & After Benchmarking (Separate & Honest):**
  - **Automatic Best Idle State Comparison (`System Resources`):** Passively records your lightest settled desktop idle state (`<10% CPU` for 30s, strictly paused while gaming) before tweaks and after reboot, highlighting key deltas (`Processes`, `RAM In Use`, `Running Services`) in local time with a **Context-Mismatch Guard** when open apps differ and a one-click **Reset Auto Baseline** option.
  - **Gameplay FPS Comparison (`Gameplay FPS`):** Auto-selects the cleanest PresentMon baseline per game and compares `Avg FPS`, `1% Low`, `0.1% Low`, frame times, and stutters with A/A noise floor honesty and clickable interactive chart legends.
  - **One-Click Shareable Summary:** Copy or export a clean Markdown Before & After summary (`Copy Benchmark Summary` / `Export Summary (.md)`) ready for GitHub, Reddit, or Discord.
- **Everyday Plain-Language Optimizer Guidance (170/170 Items):** Every service, startup mode (`Automatic`, `Auto (Delayed)`, `Manual`, `Disabled`), scheduled task, and tweak explains what it does, **When to keep ON** vs. **When safe to turn OFF**, and honest **Expected impact** in clear English and Arabic (searchable in both languages, including plain everyday terms), with a **Batch Preview** inside `Undo Last Change`.
- **Verified In-App GitHub Update Checker & Self-Updater (`itsALONE/pc-detective`):** Non-blocking startup & on-demand checks against [github.com/itsALONE/pc-detective/releases](https://github.com/itsALONE/pc-detective/releases) (supporting both full releases and pre-releases, pinned to the immutable official trust root, paused in `Safe Mode`) with a single high-contrast top-bar notification pill and a `Settings -> Software Updates` card offering both **`Open GitHub Release Page`** and explicit user-triggered **`Update`** (downloads the official `*-Setup.exe` over allowlisted GitHub HTTPS into a `BCryptGenRandom` directory, verifies the `SHA-256` digest via Windows CNG and re-checks before elevation via UTF-16LE `-EncodedCommand`, blocks during active games/anti-cheat, active recovery ops, or `Safe Mode`, passes `/LANG=arabic`/`/LANG=english`, cleanly exits even with `Minimize to Tray`, and auto-relaunches with status feedback on cancel/failure).
- **Full Bilingual UI & Streamlined Top Navigation Bar:** Native English (LTR) and Arabic (RTL) layouts with primary `Detective | Optimizer | Essential Apps` mode tabs, dedicated `Simple View | Advanced View`, Settings gear button (`⚙`), instant language toggle, keyboard shortcuts (`Ctrl+F` search focus, `Esc` modal/search close), search clear buttons (`×`), automatic scroll reset on category switches, shaped Arabic typography (`μs` units, drive letters, arrows `120 -> 45 FPS`, negative comparisons `< -5%`, NBSP units, plurals & Event Log channels), and clickable external chart legends across every plot.

### Essential Apps — Official Post-Format Winget Installer (65 Verified Apps)
- **65 Official Winget & Microsoft Store Apps Across 7 Categories:** Browsers (3), Gaming Launchers (7), AI & Dev (12), Security & Drivers (8), Comms & Media (11), Essential Utilities (21), and Gaming Runtimes (3) — **100% official sources, zero hosted binaries, zero bundled adware**.
- **Crisp Real 48×48 Embedded Icons & Clean 2-Line Cards:** Instantly recognizable app icons with spacious bold titles and concise bilingual descriptions (search, category filters, and one-click **`Gamer Pack`** / **`Fresh Format`** presets).
- **Hybrid & Multilingual Installed Detection (Windows Uninstall Registry + `winget list`):** Language-independent `winget list` column parsing (supports English, Arabic, German, French, Russian, and other Windows locales) plus single-space long-name package matching, accurately detecting apps installed from official standalone websites as well as Winget/Store (such as `NVIDIA App`, `Stremio`, `Python 3`), while filtering out orphaned/ghost registry keys whose files no longer exist on disk.
- **One-Click Batch Install & Per-App Uninstall (`Delete / حذف`):** Sequential non-blocking install queue with live progress, cancellation, strict UAC-cancel & post-action verification, `0x800401F5` standalone-installer fallback (`winget uninstall --name`), and full **Gaming Safety Gate** protection.

---

## Safety & Fail-Closed Recovery Architecture

| Protection Layer | How PC Detective Protects Your PC |
|---|---|
| **Zero Kernel Drivers** | Uses documented Windows user-mode APIs and official Intel PresentMon console binary (`SHA-256` pinned). Never installs unsigned drivers or persistent background services. |
| **Privilege Separation** | Main GUI runs unprivileged. System changes execute through a hash-verified elevated worker (`pcdx-optimizer-worker.exe`) only on explicit user confirmation. |
| **Encrypted Rollback Journal** | Every applied batch writes an authenticated pre-change snapshot under `C:\ProgramData\PCDetectiveX\Recovery` protected by strict Windows ACLs (`SYSTEM` + `Administrators` write, standard users read-only) before modifying a single setting. |
| **Fail-Closed Pre-Apply Check** | If protected Recovery storage cannot be verified or written, system mutations are blocked automatically. |
| **Windows Defender Integrity** | Never bypasses Windows Defender Tamper Protection. Defender services remain strictly read-only with a direct shortcut to Windows Security. |
| **Gaming & Anti-Cheat Safety Gate** | Automatically pauses optimizer mutations, self-updates, and idle-benchmark tracking whenever active games or active anti-cheat sessions (e.g., Easy Anti-Cheat, active Riot Vanguard `vgc.exe`/games, BattlEye) are detected — without false positives from idle always-on boot tray components (`vgtray.exe`). |
| **Read-Only Safe Mode** | Optional `--safe-mode` / `Safe Mode` toggle blocks all diagnostic capture launches and system mutations. |

---

## System Requirements

- **OS:** Windows 10 (1903+) or Windows 11 (64-bit / x64)
- **Graphics:** DirectX 12, Vulkan, or OpenGL capable GPU (DX12 default)
- **Permissions:** Standard Windows user account for daily monitoring; Administrator UAC approval only when installing, applying system tweaks, or running optional one-time FPS setup
- **Disk Space:** ~80 MB installed + local session/report storage under `%LOCALAPPDATA%\PCDetectiveX\`

---

## Installation & First-Run Guide

1. Download and run **[`PCDetectiveX-1.0.5-Setup.exe`](https://github.com/itsALONE/pc-detective/releases/latest/download/PCDetectiveX-1.0.5-Setup.exe)** (`1.0.5`, `10,209,725` bytes / `9.74 MB`, SHA-256: `287E2AA4C71576FA733D1F4C9C9A1D3A82EDE0DA74F09C4E20A8C8DF6E63AC5D`; also verify against `PCDetectiveX-1.0.5-Setup.exe.sha256`).
2. During setup (`Select Additional Tasks`), four **Recommended Setup** options are checked by default at the top (all freely uncheckable), with the optional Recovery desktop shortcut unchecked at the bottom:
   - **Create a desktop shortcut for PC Detective**
   - **Start silently in the system tray with Windows:** Registers per-user `HKCU\...\Run` (`PCDetectiveX`) with `--minimized` (removed cleanly on uninstall) for zero-popup background game monitoring.
   - **Enable automatic game FPS recording permission:** Adds your Windows user account to the built-in `Performance Log Users` group (`S-1-5-32-559`) — no driver or background service is installed.
   - **Pre-initialize Protected Recovery store:** Prepares `C:\ProgramData\PCDetectiveX\Recovery` with hardened `Admin+SYSTEM` ACLs while preserving any existing recovery store untouched.
3. On first launch after setup, PC Detective displays a one-time **Welcome & Quick Setup Guide** (always re-openable from `Settings -> Setup Readiness Checklist`) walking through automatic monitoring, `Prepare Recovery`, and smart restart guidance (with an explicit reminder to save open work and finish active downloads):
   - After a single normal Windows restart/sign-in, automatic FPS capture runs silently with zero UAC prompts.
   - Until you restart, you can continue using the app immediately and measure live FPS via **`Start Live FPS Now (No Restart)`** inside `Games & FPS`.

---

## Building from Source

Source repository: [https://github.com/itsALONE/pc-detective](https://github.com/itsALONE/pc-detective)

PC Detective is organized as three Rust crates:
- Root crate (`Cargo.toml`): Main DX12 GUI (`pc-detective-x.exe`)
- `optimizer/` (`pcdx-optimizer`): Read-only system scanner, hardware profile, tweak catalog, CLI (`pcdx-optimizer.exe`), and elevated hash-verified companion worker (`pcdx-optimizer-worker.exe`)
- `recovery/` (`pcdx-recovery`): Encrypted rollback journal, Windows CNG SHA-256/HMAC crypto, ACL hardening, real tweak adapters, and standalone CLI (`pcdx-emergency-recovery.exe`)

```powershell
# Verify formatting, lints (zero warnings), release tests, and build all 4 cross-pinned Release binaries:
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_build_recovery_package.ps1

# Run read-only Safe QA verification:
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_release_qa.ps1 -Mode Safe

# Run installer ACL & recovery security regression suite (39 assertions):
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\v7_installer_acl_simulation.ps1
```

---

## Honest Scope & Limitations

- **No Magic FPS Claims:** Reducing idle background processes or RAM usage is measured and reported separately under `System Resources`; PC Detective never claims that lowering background process counts guarantees higher in-game FPS.
- **Hardware-Dependent Tweaks:** Network adapter settings, power plans, and GPU/display behaviors vary across drivers and silicon; always validate with Before & After measurements.
- **No Defender / Anti-Cheat Bypass:** Protected OS components owned by `TrustedInstaller` or guarded by Tamper Protection are never bypassed or force-modified.
- **Unsigned Release:** Release `1.0.5` is not yet signed with an EV/OV Authenticode code-signing certificate, so Windows Defender SmartScreen or web browsers may display an unrecognized-app warning until signing is completed. Always verify binary integrity using the published `SHA256SUMS.txt`, `RELEASE_MANIFEST.json`, and [Release Notes](RELEASE_NOTES_R6_5_2.md).

---

## Documentation & Release Verification

- [Release Notes](RELEASE_NOTES_R6_5_2.md)
- [Release Readiness & Test Matrix](docs/V7_RELEASE_READINESS_AND_TEST_MATRIX.md)
- [Implementation Checklist](docs/V7_R6_5_0_IMPLEMENTATION_CHECKLIST.md)
- [Post-Gaming Validation Queue](docs/V7_POST_GAMING_VALIDATION_QUEUE.md)
- [Handoff & Verification Log](CODEX_HANDOFF.md)
