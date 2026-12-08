# PC Detective — Release Notes (`1.0.0`)

**Repository:** [https://github.com/itsALONE/pc-detective](https://github.com/itsALONE/pc-detective)  
**Version:** `1.0.0` (Smart Out-of-the-Box Defaults, Synced Zero-UAC Automatic FPS Capture, Silent Auto-Start in System Tray, Read-Only Background Culprit & Download Detector During Gaming, Reordered Installer Tasks, and Purple Shield Icon & Wizard Art)  
**Target Platform:** Windows 10 (1903+) & Windows 11 (64-bit / x64)  
**Languages:** Full English (LTR) & Arabic (RTL)  
**Architecture:** Native Rust + DirectX 12 GUI · **0 Kernel Drivers** · **0 Permanent Background Services** · **Fail-Closed Encrypted Recovery**

---

## What's New in `1.0.0` (`cd1d0e1` — FPS Auto-Capture Sync Fix, Clean `1.0.0` Versioning, Task Ordering & Purple Shield Brand Art)

1. **Fixed FPS Auto-Capture Sync (`capture not enabled` Bug):**
   - Synchronized `presentmon_live_capture_enabled = true` automatically on settings load (`AppSettings::sync_smart_auto_live_capture`) and whenever `Smart Auto Capture` is enabled outside Safe Mode so legacy `settings.json` files or Settings toggles never leave `Games & FPS` stuck on `FPS data unavailable — capture not enabled`.
   - Replaced the misleading `capture not enabled` placeholder on `Games & FPS` with a clear green **`Ready — Waiting for a Game to Launch`** / **`جاهز — بانتظار تشغيل لعبة`** state when automatic FPS monitoring is active, keeping `Start FPS Capture` ready immediately with zero hidden Advanced checkboxes required.
2. **Clean Version `1.0.0`:**
   - Updated user-facing app version (`1.0.0` via `format_app_display_version()`), SemVer update checker comparisons (`itsALONE/pc-detective`), Inno Setup (`AppVersion=1.0.0`, `VersionInfoVersion=1.0.0.0`), installer output **`PCDetectiveX-1.0.0-Setup.exe`**, `RELEASE_MANIFEST.json`, `SHA256SUMS.txt`, and documentation.
3. **Cleaner Inno Setup Task Ordering (`Recommended Setup` First, `Optional` Last):**
   - **Recommended Setup (all 4 checked by default, freely uncheckable):** (1) Desktop shortcut for PC Detective, (2) Start silently in system tray with Windows (`--minimized`), (3) Enable automatic game FPS recording permission (`Performance Log Users`), (4) Pre-initialize Protected Recovery store (`C:\ProgramData\PCDetectiveX\Recovery`).
   - **Optional (unchecked by default, at the bottom):** (5) Create a desktop shortcut for Recovery.
4. **New Purple Shield Icon & Matching Inno Setup Wizard Art:**
   - Tightly cropped the new dark rounded-square neon-purple shield + lightning-pulse emblem with clean transparent rounded corners (zero white halo) into a 6-resolution (`16..256`) `.ico` (`assets/pc_detective.ico` & `installer/pcdx.ico`, `219,832` bytes) embedded in `pc-detective-x.exe` (PE resource, window, tray, Task Manager, Taskbar, shortcuts) and `PCDetectiveX-1.0.0-Setup.exe`.
   - Generated matching dark `#120E1D` Inno Setup **`WizardImageFile`** (`installer/pcdx-wizard.bmp`, `328×628`) and **`WizardSmallImageFile`** (`installer/pcdx-wizard-small.bmp`, `110×110`) featuring the purple shield emblem.

---

## Earlier `R6.5.5` (`dfacab4` — Out-of-the-Box Defaults, Tray Auto-Start & Background Culprit Detector)

1. **Smart Out-of-the-Box Defaults & Silent Auto-Start in System Tray:**
   - Fresh installs enable **Auto-Best-Idle** (`auto_best_idle_enabled = true`, auto-paused during games & Safe Mode, with a Settings toggle), **Smart Auto-Capture** & **PresentMon Live Capture** (`smart_auto_capture_enabled = true`, `presentmon_live_capture_enabled = true`, scoped strictly to active games), **Background Tray Monitoring** (`minimize_to_tray_on_close = true`, `suspend_ui_when_minimized = true`), and **Auto-Check Updates** (`itsALONE/pc-detective`) out of the box — while strictly preserving any existing user's saved `settings.json` (`false` preferences untouched) and keeping Optimizer tweaks and optional kernel drivers (`PawnIO` / `native_thermal_broker_enabled`) strictly opt-in.
   - Added `--minimized` / `--tray` / `--start-minimized` CLI startup support so Windows boot launches PC Detective silently in the system tray with zero popup window; clicking/double-clicking the tray icon, selecting **Show**, or launching the desktop shortcut restores and focuses the window cleanly. Also prevented Smart Auto from wiping already-captured frames if an active session already has live frames.
   - Added three checked-by-default (freely user-uncheckable) Inno Setup tasks in `installer/PCDetectiveX_V7.iss`: (1) `autostart` (`HKCU\...\Run` `PCDetectiveX` with `--minimized` and `uninsdeletevalue`), (2) `perflogusers` (`S-1-5-32-559` zero-UAC FPS recording), and (3) `initrecovery` (pre-initializes `C:\ProgramData\PCDetectiveX\Recovery` with hardened Admin+SYSTEM ACLs, supporting `-SkipRecoveryInit` when unchecked without weakening Program Files hardening).
   - Added a compact green **All Core Systems Ready** summary pill in the Welcome Guide when all 3 items are active/ready.
2. **Read-Only Background Culprit & Download Detector During Gaming:**
   - Preserved top heavy Disk I/O (`>= 1 MB/s`) and high CPU (`>= 5%`) background processes through both collector truncation (`src/collectors/mod.rs`) and session compaction (`compact_session_telemetry_frame`), strictly excluding the tracked game, `pc-detective-x.exe` itself, and Windows idle pseudo-processes, and respecting `Safe Mode`.
   - Added `BackgroundCulpritKind`, `BackgroundCulpritFinding`, `detect_background_culprits_for_slice`, and `aggregate_session_background_culprits` detecting background downloaders/patchers (`steam.exe`, `EpicGamesLauncher.exe`, `Battle.net.exe`, `EADesktop.exe`, `XboxPcApp.exe`, `UbisoftConnect.exe`, `TiWorker.exe`, `TrustedInstaller.exe`, etc.), heavy Disk I/O, high CPU/RAM background apps, and concurrent GPU/recorders (`obs64.exe`, overlays, etc.).
   - Surfaced clear bilingual explanations in **Arabic (RTL)** and **English (LTR)** inside `Games & FPS -> Stutters` (summary card + per-episode inspector) and on saved session cards in `Game History` (with `#[serde(default)]` for 100% `.pcdxs` backward compatibility).
3. **Custom Multi-Resolution Application Icon (`16..256`) Everywhere:**
   - Created a crisp 6-resolution (`16×16`, `32×32`, `48×48`, `64×64`, `128×128`, `256×256`) cyan-shield PC Detective logo `.ico` (`assets/pc_detective.ico`, byte-identical to `installer/pcdx.ico`, `242,579` bytes).
   - Embedded the `.ico` directly into `pc-detective-x.exe` via a zero-dependency Win32 `.res` emitter (`RT_ICON` + `RT_GROUP_ICON`) in `build.rs` alongside `level="asInvoker"` so Task Manager, File Explorer, Taskbar, and shortcuts display the real icon.
   - Loaded the exact same embedded icon for the `eframe`/`egui` window icon (`ViewportBuilder::with_icon`), Windows System Tray icon (`tray_icon`), and Inno Setup installer/uninstaller (`SetupIconFile=pcdx.ico`, `UninstallDisplayIcon={app}\{#MyAppExeName}`).

---

## Earlier `R6.5.4` (`751ac77` — Final Audit Fixes & Improvement Ideas 1–6)

1. **Bulletproof In-App Self-Update Lifecycle & Security (`itsALONE/pc-detective`):**
   - Sets `force_exit = true` on verified update exit so `Minimize to Tray` never blocks closing; keeps `update_checker.poll()` active even when `suspend_ui_when_minimized` is enabled; cancels active downloads immediately if `Safe Mode` is toggled mid-download.
   - Enforces live `pcdx_recovery::gaming::require_clear()` and `optimizer_ui.is_recovery_busy()` checks before launching updates, pins `DEFAULT_GITHUB_UPDATES_REPO` (`itsALONE/pc-detective`) as the immutable trust root, blocks explicit URL ports and raw/percent-encoded traversal (`%2e`, `%2f`, `%5c`) prior to URL normalization, skips non-SemVer tags, and strips UTF-8/UTF-16 BOMs with exact asset-filename SHA-256 matching.
   - Downloads into a `BCryptGenRandom`-randomized directory, launches via UTF-16LE Base64 `-EncodedCommand` (zero temp `.ps1`), re-verifies installer `SHA-256` immediately before elevation (`TOCTOU` guard), passes `/LANG=arabic` or `/LANG=english`, drops `/CLOSEAPPLICATIONS`, relaunches the installed Program Files binary on exit `0`, and relaunches the previous app with `--update-notice=cancelled|failed|hash_mismatch` on UAC cancel or error so the app never silently vanishes.
2. **Rollback, Batch Undo, Native `powrprof.dll` Scan & Unified 7-NIC Path:**
   - Added `values_equivalent_for_restore_complete` so stop-mode service rollbacks (`auto:stop`/`manual:stop`) reliably restart stopped services while `:keep` startup-only rollbacks allow natural Windows runtime drift.
   - Grouped `Undo Last Change` batches strictly by `unique_marker` + sequence + user SID (with structured partial-rollback JSON reporting and a bilingual **Batch Preview** inside the `Undo Last Change` modal), returned clean structured JSON from `Restore All` parsed before substring heuristics, and fixed `restore-all-v2` exit code & counts.
   - Replaced `Add-Type` / `csc.exe` C# compilation in `inspect.ps1` (`cpu-limit`) with native Win32 `powrprof.dll` readback in Rust (`read_windows_cpu_ac_max_percent`), unified all 7 NIC properties via `nic_property_spec`, added the 4 missing policy IDs to no-op filtering, fixed missing-NIC selection reset and profile staging (`:keep` + High-Risk omission), and reset `PSModulePath` + backed up `game_safety.ps1` in `v7_harden_install_acl.ps1`.
3. **Before & After Context-Mismatch Guard, Reset Auto Baseline & Local Time:**
   - Added an amber **Context Mismatch** warning whenever `Before` and `After` idle snapshots differ in open user apps (Clean Desktop vs open apps), added a confirmed **Reset Auto Baseline** button (and cleared `auto_idle_before` on `Clear series`), formatted all timestamps in local time (`YYYY-MM-DD HH:MM:SS`), relaxed Eco Mode idle freshness tolerance (`12s`), and removed duplicate headers.
4. **Clickable Interactive Chart Legends Everywhere (`0` In-Plot `Legend::default()` Remaining):**
   - Replaced the remaining 4 in-plot `Legend::default()` boxes (`Before & After` FPS & Frame-Time charts, `Live Hardware Monitor`, and `GPU History`) and upgraded all 6 `Games & FPS` chart legends to unified, RTL-aware clickable toggle chips (`rtl::interactive_chart_legend`).
5. **Setup Readiness One-Click Actions & Structured Bilingual `StatusBanner`:**
   - Added a direct one-click **`Complete Setup (UAC)`** / **`Open Games & FPS`** action button to Item #1 (`FPS Permission`) of `Settings -> Setup Readiness Checklist`.
   - Replaced fragile string-keyword error matching with structured `StatusBanner { tone, en, ar, is_default }` so `EN <-> AR` switching updates immediately and paths containing `error`/`fail` never turn green statuses red.
6. **Arabic RTL BiDi & UX Polish:**
   - Fixed `120 -> 45 FPS` arrow splitting and `انتقال -> 60 FPS` false `>` isolation, `< -5%` negative comparisons, NBSP (`\u{00A0}`) bridging, `+` sign reversal (`+3 قفزة`, `t+14.2s`, `+2 خلفية/انتقال`), Arabic plurals (`نوبة واحدة مؤكدة`, `قفزتان أماميتان`), `PawnIO v2.2.0 و IntelMSR.bin` / `Riot Vanguard و FACEIT Anti-Cheat` spacing, `Segment t=...` localization, `3.0s` Alt+Tab note, `Security` (`الأمان`) Event Log filter pill, `Game History` empty-filter state + dismissible banner, sticky scrollable Welcome Guide footer + `Esc` dismiss before backdrop on both first-run modals, and `Safe Mode` guard on startup recovery probe.

---

## Earlier `P1–P4` Audit Remediation & `itsALONE/pc-detective` Release

### P1 — Optimizer, Services, Recovery & Rollback Reliability
- **Reliable Post-Reboot Undo/Restore for `:keep` & `Manual` Services:** Rollback conflict checks exclude transient Windows runtime state (`Running`/`Stopped`) on startup-only (`:keep`) and `Manual` services so `Undo` and `Restore All` never fail with false external-conflict errors after reboots.
- **Per-User Services (`BluetoothUserService_*`, `WpnUserService_*`) & Atomic SCM Writes:** Falls back to the base SCM template cleanly across disable+reboot and LUID rotation, protects multi-session users against stopping shared instances, verifies both `SERVICE_STOP` and `SERVICE_START` permissions upfront, checks `ChangeServiceConfig2W`, and reverts `StartType` atomically on any partial failure.
- **Combined Power Plan + `cpu.ac-maximum` & Locale-Independent Win32 Probing:** Replaced English `powercfg` output parsing with Win32 `powrprof.dll` (`PowerGetActiveScheme` + `PowerReadACValueIndex`) so Arabic and all Windows locales scan and apply accurately, and snapshotting a combined power-scheme + CPU max batch records the target scheme's true pre-change value.
- **Multi-State Tweaks Visible in `Simple View`, Entra ID SIDs, Batch Undo & Error Classification:** Fixed `Simple View` live-scan visibility for multi-state tweaks (`CPU & Power`, `Network`), added Microsoft Entra ID (`S-1-12-1-*`) interactive SID support, routed high-risk saved-profile entries through the confirmation modal, separated `adapter_error_resource` from true external `conflict_resource`, checked interrupted journals before creating a new restore point, and added full batch `Undo` across multi-tx batches sharing the same restore-point tag.

### P2 — Auto-Best-Idle, `itsALONE/pc-detective` Releases, In-App Self-Update & Settings Recovery
- **Verified In-App Self-Update & Auto-Relaunch:** Added explicit user-triggered **`Update`** / **`تحديث`** inside `Settings -> Software Updates` (in addition to `Open GitHub Release Page`), pointing by default to **`itsALONE/pc-detective`** (`/releases?per_page=10`, supporting both full releases and pre-releases). Downloads over allowlisted GitHub HTTPS redirects only, verifies the installer `SHA-256` via Windows CNG (`bcrypt.dll`) with constant-time comparison before execution, blocks when `Safe Mode` or an active game/anti-cheat is running, and safely closes, upgrades, and relaunches PC Detective.
- **Auto-Best-Idle Tolerance & Clean Series Reset:** Relaxed settled-idle window bounds (`35s` buffer, `28s` minimum span) so real ~2014 ms jittered Windows polling qualifies cleanly, added a `15s` `boot_utc` jitter guard against false `After Reboot` triggers, cleared `auto_idle_after_reboot` on `Clear series`, and localized `Before (Baseline)` / `After (Candidate)` chart labels.
- **Settings Recovery & Idle Vanguard Fix:** Preserved all 6 V7 fields (`first_launch_setup_dismissed`, `welcome_guide_completed`, `monitoring_setup_completed`, `last_verified_recovery_ready_utc`, `auto_check_updates`, `github_updates_repo`) across partial and truncated JSON recovery (auto-migrating legacy slugs to `itsALONE/pc-detective`), and stopped always-on idle Vanguard tray (`vgtray.exe`) from falsely blocking user-mode installs/updates/idle tracking while still blocking active games (`vgc.exe`, `valorant*`, `league of legends.exe`) and leaving kernel-driver checks intact.

### P3 & P4 — Arabic RTL Fidelity, Chart Legends, Modals, Branding & Packaging Hygiene
- **Arabic BiDi & Layout Precision:** Preserved `μs` / `µs` / `°C` units (`4419 μs` never reverses), Tatweel (`U+0640`) idempotence, `C:` drive letters, spaced operators (`< 10%`, `>= 0.85`), proper top-to-bottom RTL wrapping for tooltips and wrapped labels, right-aligned Arabic sidebar panels, localized Event Log channels (`System` → `النظام`, `Application` → `التطبيقات`, `Security` → `الأمان`), everyday Arabic search matching, and natural Arabic stutter/spike plural grammar.
- **Cleaner UI & Modals:** Removed the duplicate small top-bar `Update` pill (keeping one crisp corner `Update Available` badge), synced runtime `Safe Mode` immediately to the update checker, triggered background worker/recovery readiness probing on startup, moved stacked game-chart legends above each plot to eliminate overlap, added `Esc` dismissal + adaptive scrolling to the Welcome Guide modal, added a global dismissible `status_banner` with accurate error styling, and sanitized `RELEASE_MANIFEST.json` (zero local host paths).

---

## Earlier `R6.5.2` & `R6.5.3` Milestones

### 0. Top-Bar Corner Language Switcher, Everyday Optimizer Explanations, Update Checker & Welcome Guide (`R6.5.3`)
- **Clean `PC Detective` Display Branding & Directional Top Bar:** Primary navigation tabs (`Detective` / `Optimizer` / `Settings` on the leading left in EN LTR; `المحقق` / `المحسن` / `الإعدادات` on the leading right in AR RTL matching the Arabic sidebar), with the language switcher (`العربية (RTL)` / `English (LTR)`) visually isolated in the opposite corner and clear high-contrast update notifications. Internal binaries (`pc-detective-x.exe`), installer filename (`PCDetectiveX-7.0.0-rc1-Setup.exe`), and install/recovery paths remain 100% compatible.
- **Everyday Explanations Across All 145 Optimizer Cards (EN + AR):** Clear plain-language summaries and `Details +` breakdowns explaining what each service, scheduled task, startup mode, or tweak does, **When to keep ON** vs. **When safe to turn OFF**, honest **Expected impact** (zero fabricated FPS promises), and a built-in **4-Mode Service Startup Guide** (`Automatic`, `Auto (Delayed)`, `Manual`, `Disabled`, and `Startup only` vs. `Also stop running service`).
- **Built-In Read-Only GitHub Releases Update Checker:** Non-blocking update notifications in the top bar (next to `Settings` / `الإعدادات` and in the opposite corner) plus a **`Software Updates`** card inside `Settings` showing current version (`7.0.0-rc1 (R6.5.3)`), `Check for Updates`, `Auto-Check Updates on Startup`, and a verified `Open GitHub Release Page` link (`https://github.com/...` only; zero auto-download/auto-install; paused automatically in `Safe Mode`).
- **Full Arabic RTL Typography & Metric Fidelity:** Fixed RTL numeric comparisons (`<10%`), numeric ranges (`2–5`), slash fractions (`327 / 1861 GB`, `7.0.0-rc1 / R6.5.3`), signed deltas (`-32 (-16.5%)`, `-1610 MB (-21.7%)`), FPS/unit pairs (`155.0 FPS`, `678 MB`), and LTR alignment for English release notes inside Arabic views.
- **First-Time Welcome & Quick Setup Guide (EN LTR + AR RTL):** Beginner-friendly 3-step welcome modal shown once on first launch (and re-openable anytime from `Settings`) guiding automatic FPS & idle monitoring, Protected Recovery (`Prepare Recovery`), and smart restart advice (with explicit reminder to finish active downloads and save open work before restarting, plus immediate **Continue Using App Now**).
- **Post-Apply Restart Prompt & Settings Setup Readiness Checklist:** Guarded 5-second confirmed restart callout when tweaks require reboot, plus at-a-glance Settings status for **FPS Permission**, **Protected Recovery**, and **Automatic Background Monitoring**.

### 1. Cleaner `Simple View` Experience & Beginner Safety
- **Uncluttered Top Bar:** `Recovery` and `Safe Mode` are moved out of the primary `Simple View` top bar (`Recovery & Restore` remains one click away in the sidebar and Optimizer; `Safe Mode` remains accessible in `Advanced View` and `Settings`).
- **Beginner-Safe `Tweaks` (`Simple View`):** Any tweak marked `High Risk` (such as BitLocker disk encryption or critical Windows security/policy services) is hidden automatically in `Simple View` so everyday users only see safe, reversible optimizations. Power users can switch to `Advanced View` anytime to inspect and manage all tweaks with clear `High Risk` badges and confirmation modals.
- **Uncluttered `Games & FPS`:** Single-row status header (`[Game Icon + Game Name]` + 1 clear status pill + live `Avg / 1% Low`), 4 focused primary sub-tabs (`FPS`, `Stutters`, `Game History`, `Compare`), and 5 minimalist core KPI cards directly above live charts.

### 2. Accurate Gameplay FPS & `3.0s` Alt+Tab Stutter Grace Window
- **Focus-Aware Alt+Tab Filtering (`3.0s` Grace Window):** Returning from desktop or `Alt+Tab` pauses no longer creates false stutter episodes, while real in-game stutters remain detected and correlated accurately.
- **Hybrid Instant Live FPS Capture (No-Restart Fallback + Silent Zero-UAC):**
  - During installation, the optional (checked by default, freely uncheckable) task adds your Windows account to `Performance Log Users` (`S-1-5-32-559`) with zero drivers or permanent services.
  - **One-Time Smart Restart Modal:** On first launch before your initial restart, a clean modal explains how a single restart enables silent zero-UAC FPS capture (with an explicit reminder to save open work and finish active downloads first), or lets you click **Later (Run Temporarily Now)** and capture live FPS immediately inside `Games & FPS`.
  - **Zero Repeated Banners & Complete Arabic Localization:** `First-Time Permission Setup` no longer repeats across unrelated screens (`Running Apps`, `System Resources`, `Tweaks`), and all PresentMon guidance strings are fully localized in EN & AR.

### 3. Automatic Idle & Per-Game Baselines + Shareable Benchmark Summary
- **Automatic Best Idle State Comparison (`System Resources`):** Passively records your lightest settled idle Windows state (`<10% CPU` for 30s, strictly paused while gaming) before tweaks and after reboot, highlighting key deltas (**Processes**, **RAM In Use**, **Running Services**) alongside full-width readable desktop/open-apps context.
- **Automatic Best Game Session Baseline (`Gameplay FPS`):** Automatically picks the longest, highest-quality PresentMon session per game as baseline while preserving full manual override.
- **One-Click Shareable Benchmark Summary:** Click **Copy Benchmark Summary** or **Export Summary (.md)** inside `Before & After` to copy or save a clean Markdown summary of your hardware, `Before` vs. `After` system resources, and `Before` vs. `After` FPS / `1% Low` / stutter metrics (ready for GitHub, Reddit, or Discord; missing or partial baselines are disclosed honestly without fabricating numbers).

### 4. Real Friendly App & Game Names + Native Windows Icons
- Safe, read-only, LRU-cached extraction of native Windows icons and PE `FileDescription` / `ProductName` display names (e.g., `Discord`, `Brave Browser`, `Steam`, `Windows Explorer`, friendly game titles) displayed prominently with subtle `.exe` filenames underneath across `Running Apps`, `Games & FPS`, `Game History`, `Before & After`, and `System Resources`.

---

## Download & SHA-256 Verification

| File | Size | SHA-256 |
|---|---|---|
| **`PCDetectiveX-1.0.0-Setup.exe`** (`1.0.0` · `cd1d0e1`) | `9,777,057` bytes (~9.32 MB) | `F3AC758EF0878DE3FFE7FE774DF44CE590BB5395165160524F043CE0197AEEAB` |

Verify in PowerShell before running:
```powershell
(Get-FileHash .\PCDetectiveX-1.0.0-Setup.exe -Algorithm SHA256).Hash
# Expected: F3AC758EF0878DE3FFE7FE774DF44CE590BB5395165160524F043CE0197AEEAB
```

Bundled cross-pinned release binaries inside the installer (also listed in `RELEASE_MANIFEST.json` & `SHA256SUMS.txt`):
- `pc-detective-x.exe`: `69C786C370925B9DA1E351B181522B0F22CC8BE539AB1566410417C29B181044`
- `pcdx-optimizer-worker.exe`: `FD894A13B8D9104F8896F46ED7FD438440A6E5EB0AD8B9E739EB01513897FFC2`
- `pcdx-emergency-recovery.exe`: `C700B33540FADB09BA072F5F23CED4AAAABC63A10B5CEBC4F883E32BC0BFF526`
- `pcdx-optimizer.exe`: `7E652A1941B73F03CA721501EFBF87F669CDA3CF2E3D6E4377B57F21465AFCAE`
- `tools/PresentMon/PresentMon-2.6.0-x64.exe` (official Intel PresentMon): `B2A706BC6AD475749E3B7E3409263AA1E6906D45BDCF993F6DBC0F660188F1AF`

---

## Important Transparency Notice — Unsigned Release

> **Windows SmartScreen & Browser Download Warnings:**  
> PC Detective `1.0.0` is **not yet signed with an EV/OV Authenticode code-signing certificate**. Because it is an unsigned executable, **Windows Defender SmartScreen ("Windows protected your PC") or your web browser may show an "Unrecognized app" warning** until EV/OV Authenticode signing and SmartScreen reputation are completed.
>
> - Always verify the exact `SHA-256` digest above before running the installer.
> - PC Detective installs **zero kernel drivers**, **zero permanent background services**, never disables Windows Defender Tamper Protection, and protects rollback snapshots under `C:\ProgramData\PCDetectiveX\Recovery` with locked `SYSTEM`/`Administrators` ACLs.

---

## Verification Summary (`1.0.0` · `cd1d0e1`)

- **Formatting & Lints:** `cargo +1.94.1 fmt --check` (`0` diffs) & `cargo +1.94.1 clippy --all-targets --locked --offline -- -D warnings` (`0` warnings across all 3 crates).
- **Automated Release Tests:** **`494 passed, 0 failed, 3 ignored`** (`recovery 36/0/1`, `optimizer 63/0/0`, `root 395/0/2`, including `v7_r6_5_5_defaults_tray_culprits_icon_test` with legacy `settings.json` Smart Auto FPS sync, task order, `1.0.0` SemVer, and purple shield icon validation).
- **Installer Security & ACL Simulation (`tests/v7_installer_acl_simulation.ps1`):** **`39/39 PASS`** (`S01..S42`).
- **Static Safe QA (`scripts/v7_release_qa.ps1 -Mode Safe`):** **`PASS`** (`c779fbd96a6944c4af8db4c6c622c9ea`) & `v7_release_qa_test.ps1` (**`30/30 PASS`**).
- **PE Icon & Manifest Verification:** `ExtractAssociatedIcon` verified pixel-identical on both `pc-detective-x.exe` and `PCDetectiveX-1.0.0-Setup.exe` (`880` opaque / `585` dark obsidian / `127` neon purple / `20` white lightning pixels @ 32×32) alongside intact `level="asInvoker"` manifest.
- **Read-Only PowerShell AST Audit (`optimizer/tests/read_only.ps1`):** **`PASS`**.
- **Installer Package (`Inno Setup 6.7.3`):** `PCDetectiveX-7.0.0-rc1-Setup.exe` (`9,235,300` bytes, SHA-256 `A5CB79418E2564BE134823FE9706086CCC6183D1F944AAB4C52BF203E81E71D1`), sanitized `RELEASE_MANIFEST.json` (`repository: "itsALONE/pc-detective"`, `base_commit: "751ac77"`).
- **Visual Review (`EN LTR` + `AR RTL` DX12):** **`14/14` `R6.5.3` + `12/12` `R6.5.4` screenshots visually verified** (plus preserved `10/10` `r6_5_2_review_pack`).
- **Remaining Pre-GA Gates:** Live clean-builder Host QA & disposable Win10/Win11 VM acceptance, live real-GPU ETW gameplay verification, and EV/OV Authenticode code signing.
