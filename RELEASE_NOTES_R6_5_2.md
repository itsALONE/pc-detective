# PC Detective X V7 — Release Notes (`R6.5.2` / `7.0.0-rc1`)

**Release Candidate:** `7.0.0-rc1` (`R6_5_2` End-User Polish, Friendly Names, Smart Restart Prompt & GitHub Readiness)  
**Target Platform:** Windows 10 (1903+) & Windows 11 (64-bit / x64)  
**Languages:** Full English (LTR) & Arabic (RTL)  
**Architecture:** Native Rust + DirectX 12 GUI · **0 Kernel Drivers** · **0 Permanent Background Services** · **Fail-Closed Encrypted Recovery**

---

## What's New in `R6.5.2`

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
| **`PCDetectiveX-7.0.0-rc1-Setup.exe`** | `9,126,309` bytes (~8.70 MB) | `26FFDE4E9A8780E71FB39CE8901EFFC1ECE682AAA060EDA64317123E0E91F484` |

Verify in PowerShell before running:
```powershell
(Get-FileHash .\PCDetectiveX-7.0.0-rc1-Setup.exe -Algorithm SHA256).Hash
# Expected: 26FFDE4E9A8780E71FB39CE8901EFFC1ECE682AAA060EDA64317123E0E91F484
```

Bundled cross-pinned release binaries inside the installer (also listed in `RELEASE_MANIFEST.json` & `SHA256SUMS.txt`):
- `pc-detective-x.exe`: `2F893F72F0AAECE086B48D50A5814675DA8A5BA552D1268F82543343B7F1DFC4`
- `pcdx-optimizer-worker.exe`: `58872D05D7405249C41022FC4D417F9CA40DC5CF45A6EAFAAFB71D00ADBCD6D1`
- `pcdx-emergency-recovery.exe`: `BE78DFFFF42ADC19D9311F47B8D025B6037949CDA755744F2B850E1137BC74CF`
- `pcdx-optimizer.exe`: `791D64642BAA1C44B33810C0B37304C533577A936189BF929BDCDE9F035F30A8`
- `tools/PresentMon/PresentMon-2.6.0-x64.exe` (official Intel PresentMon): `B2A706BC6AD475749E3B7E3409263AA1E6906D45BDCF993F6DBC0F660188F1AF`

---

## Important Transparency Notice — Unsigned Release Candidate (`RC`)

> **Windows SmartScreen & Browser Download Warnings:**  
> This `7.0.0-rc1` (`R6.5.2`) Release Candidate is **not yet signed with an EV/OV Authenticode code-signing certificate**. Because it is an unsigned executable, **Windows Defender SmartScreen ("Windows protected your PC") or your web browser may show an "Unrecognized app" warning** until EV/OV Authenticode signing and SmartScreen reputation are completed for General Availability (GA).
>
> - Always verify the exact `SHA-256` digest above before running the installer.
> - PC Detective X installs **zero kernel drivers**, **zero permanent background services**, never disables Windows Defender Tamper Protection, and protects rollback snapshots under `C:\ProgramData\PCDetectiveX\Recovery` with locked `SYSTEM`/`Administrators` ACLs.

---

## Verification Summary (`R6.5.2` Build `ec17e61`)

- **Formatting & Lints:** `cargo fmt --check` (`0` diffs) & `cargo clippy --all-targets --locked --offline -- -D warnings` (`0` warnings across all 3 crates).
- **Automated Tests:** **`466 passed, 0 failed, 3 ignored`** (`recovery 36/0/1`, `optimizer 63/0/0`, `root 367/0/2`).
- **Installer Security & ACL Simulation (`tests/v7_installer_acl_simulation.ps1`):** **`39/39 PASS`** (`S01..S42`).
- **Static Safe QA (`scripts/v7_release_qa.ps1 -Mode Safe`):** **`PASS`**.
- **Visual Review (`EN LTR` + `AR RTL` DX12):** **`10/10` screenshots visually verified**.
- **Remaining Pre-GA Gates:** Live clean-builder Host QA & disposable Win10/Win11 VM acceptance, live real-GPU ETW gameplay verification, and EV/OV Authenticode code signing.
