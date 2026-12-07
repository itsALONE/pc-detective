# PC Detective V7 — Release Notes (`R6.5.2` / `R6.5.3` / Audit Remediation `P1–P4` · `7.0.0-rc1`)

**Repository:** [https://github.com/itsALONE/pc-detective](https://github.com/itsALONE/pc-detective)  
**Release Candidate:** `7.0.0-rc1` (`R6.5.3` + Full `P1–P4` Audit Remediation — Optimizer/Services/Recovery Hardening, Verified In-App Self-Update & Auto-Relaunch, Arabic RTL & Chart Polish, and `PC Detective` Branding)  
**Target Platform:** Windows 10 (1903+) & Windows 11 (64-bit / x64)  
**Languages:** Full English (LTR) & Arabic (RTL)  
**Architecture:** Native Rust + DirectX 12 GUI · **0 Kernel Drivers** · **0 Permanent Background Services** · **Fail-Closed Encrypted Recovery**

---

## What's New in Audit Remediation (`P1–P4`) & `itsALONE/pc-detective` Release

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
| **`PCDetectiveX-7.0.0-rc1-Setup.exe`** (`R6.5.3` + `P1–P4` · `5eef174`) | `9,208,246` bytes (~8.78 MB) | `0B5574D8F3F9DBF14123777CE336BBA288FE0621F79D37D4E7E1149D6AD3F6C6` |

Verify in PowerShell before running:
```powershell
(Get-FileHash .\PCDetectiveX-7.0.0-rc1-Setup.exe -Algorithm SHA256).Hash
# Expected: 0B5574D8F3F9DBF14123777CE336BBA288FE0621F79D37D4E7E1149D6AD3F6C6
```

Bundled cross-pinned release binaries inside the installer (also listed in `RELEASE_MANIFEST.json` & `SHA256SUMS.txt`):
- `pc-detective-x.exe`: `5117EB10BD660C23BA88F9366EB3D263A46E591DDCF692C41E4D0746F19F4F91`
- `pcdx-optimizer-worker.exe`: `B4D71D27A7C36AD46A3A8AC12627DBA4A5EF7F5D8DAF7DE1D4FA17D080D204E2`
- `pcdx-emergency-recovery.exe`: `CC8A7AC56ED94C9908B05844AB001651F0006ED23DAE64A5E972685FC458F718`
- `pcdx-optimizer.exe`: `E582FFE0A9318FADCABB2D98034873B9024C806C78A1D96558DCD2B1156C6E23`
- `tools/PresentMon/PresentMon-2.6.0-x64.exe` (official Intel PresentMon): `B2A706BC6AD475749E3B7E3409263AA1E6906D45BDCF993F6DBC0F660188F1AF`

---

## Important Transparency Notice — Unsigned Release Candidate (`RC`)

> **Windows SmartScreen & Browser Download Warnings:**  
> This `7.0.0-rc1` (`R6.5.3`) Release Candidate is **not yet signed with an EV/OV Authenticode code-signing certificate**. Because it is an unsigned executable, **Windows Defender SmartScreen ("Windows protected your PC") or your web browser may show an "Unrecognized app" warning** until EV/OV Authenticode signing and SmartScreen reputation are completed for General Availability (GA).
>
> - Always verify the exact `SHA-256` digest above before running the installer.
> - PC Detective installs **zero kernel drivers**, **zero permanent background services**, never disables Windows Defender Tamper Protection, and protects rollback snapshots under `C:\ProgramData\PCDetectiveX\Recovery` with locked `SYSTEM`/`Administrators` ACLs.

---

## Verification Summary (`R6.5.3` + `P1–P4` Final Release Candidate · `5eef174`)

- **Formatting & Lints:** `cargo fmt --check` (`0` diffs) & `cargo clippy --all-targets --locked --offline -- -D warnings` (`0` warnings across all 3 crates).
- **Automated Tests:** **`479 passed, 0 failed, 3 ignored`** (`recovery 36/0/1`, `optimizer 63/0/0`, `root 380/0/2`, including `v7_r6_5_4_audit_remediation_test`, `v7_r6_5_3_rtl_updates_explanations_test`, `v7_r6_5_3_welcome_restart_readiness_test`, & `v7_r6_5_2_end_user_polish_test`).
- **Installer Security & ACL Simulation (`tests/v7_installer_acl_simulation.ps1`):** **`39/39 PASS`** (`S01..S42`).
- **Static Safe QA (`scripts/v7_release_qa.ps1 -Mode Safe`):** **`PASS`** (`01b15865...`).
- **Installer Package (`Inno Setup 6.7.3`):** `PCDetectiveX-7.0.0-rc1-Setup.exe` (`9,208,246` bytes, SHA-256 `0B5574D8F3F9DBF14123777CE336BBA288FE0621F79D37D4E7E1149D6AD3F6C6`), sanitized `RELEASE_MANIFEST.json` (`repository: "itsALONE/pc-detective"`).
- **Visual Review (`EN LTR` + `AR RTL` DX12):** **`14/14` `R6.5.3` screenshots visually verified** (`r6_5_3_review_pack`, plus preserved `10/10` `r6_5_2_review_pack`).
- **Remaining Pre-GA Gates:** Live clean-builder Host QA & disposable Win10/Win11 VM acceptance, live real-GPU ETW gameplay verification, and EV/OV Authenticode code signing.
