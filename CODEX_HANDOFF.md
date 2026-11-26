# PC DETECTIVE X — CODEX & ANTIGRAVITY ENGINEERING HANDOFF

**V7 current state (supersedes historical RC3 next steps below):** See `docs/V7_ARCHITECTURE_AR.md`, `docs/V7_PHASE1.md`, `docs/V7_PHASE2.md`, `docs/V7_PHASE3.md`, `docs/V7_PHASE3B_SECURITY_AND_VM_PLAN.md`, `docs/V7_PHASE4A_GUI.md`, `docs/V7_PHASE4B_PROFILES.md`, `docs/V7_PHASE4C_BENCHMARK_AND_HEALTH.md`, `docs/V7_PHASE5A_VM_READINESS_AND_SECURITY.md`, `docs/V7_PHASE5A_ADAPTER_ROADMAP.md`, and the newest entry in Section 10. Phases 1–4C are verified in read-only/GUI/simulation scope on `feat/v7-detective-optimizer` (Rust `1.94.1`, zero new third-party crates). **Phase 5A post-gaming validation checkpoint (`8439fb1071074e3216cdc0e6edbc9c1c891d7ff5`):** Gaming safety gate is CLEAR; `recovery` and `optimizer` Clippy (`--all-targets -- -D warnings`) PASS with 0 warnings and `optimizer` release test binaries compiled cleanly, with HMAC key trust boundary (`channel_key != recovery_master_key`, non-zero key, bound to OS parent policy) and OS SMBIOS hardware VM gate (`HKLM\HARDWARE\DESCRIPTION\System\BIOS`) enforced. **BLOCKED BY HOST OS SECURITY POLICY:** Windows **Smart App Control** automatically transitioned from Evaluation (`2`) to **Enforced Mode (`VerifiedAndReputablePolicyState = 1`, `os error 4551`, Event IDs `3118`/`3077`)**, blocking `cargo-fmt`, unsigned Rust proc-macro DLLs (`serde_derive`, `zerofrom_derive`, `displaydoc`), and executing freshly built unsigned test/release binaries. Root `pc-detective-x` compilation/Clippy/tests, Release test execution, rebuilding all 4 Release EXEs, and refreshing `dist/V7_VM_ACCEPTANCE_PACKAGE/bin/` remain **BLOCKED** pending user decision on Smart App Control. Do **not** bypass or alter Windows security settings, install VM software, enable real host writes, or start another phase without explicit user authorization.

**RC3 baseline last updated:** 2026-11-25 (+03:00)
**Prepared By:** Antigravity (Post-Reset Recovery & RC3 Non-Elevated Validation)  
**Primary Workspace:** `C:\PCDX\pc-detective-x`  
**Active Branch:** `exp/thermal-broker-installer`  
**Verified RC3 Code Commit:** `728f0d7658325bf539095ec1febf2b30861b0f93` (`728f0d7`)  
**Verified RC3 Annotated Tag:** `v6.17.0-exp-rc3-nonpriv-verified`  
**Public Release Status:** **NOT Public GA Ready** (non-elevated RC3 validation passed 100%; privileged live opt-in installer testing, clean Windows 10/11 VMs, and Authenticode code signing remain outstanding)

> **Purpose of This File:**  
> Development alternates between **Codex** and **Antigravity**. Either agent MUST read this document before taking action and MUST update the **Handoff State Log** (Section 10) after every verified milestone so full technical, security, Git, and verification context is never lost.

---

## 1. Workspace & Backup Topology (`C:\PCDX`)

After a clean Windows 11 Pro reset (`10.0.26300` x64), the verified pre-format backup archive was restored to `C:\PCDX`:

| Path | Description & Integrity Status |
|---|---|
| `C:\PCDX\pc-detective-x` | Main Rust repository (`.git` verified via `git fsck --full --strict`, 5 local branches, 7 tags including `v6.17.0-exp-rc3-nonpriv-verified`). |
| `C:\PCDX\pc-detective-x-public` | Public GitHub mirror repository (`main` at `05165d4f56fc570f89d6681d59c10dcba773f1a6`, `git fsck --full --strict` PASS, clean). |
| `C:\PCDX\PC_DETECTIVE_X_FULL_BACKUP_V617_RC3.zip` | Verified pre-format full backup (`8,362,914,929` bytes, SHA-256 `8A5D2E5AC5851668B990EEA593051AA404D2C286DDE87B7A457DE13048215E14` MATCH). **NEVER delete or modify.** |
| `C:\PCDX\git_bundle\` | Two verified portable `--all` Git bundles (`pc-detective-x_all_refs_599c980.bundle` and `pc-detective-x-public_all_refs_05165d4.bundle`, both `git bundle verify` PASS). |
| `C:\PCDX\antigravity_dev_artifacts\` | 125 visual verification PNGs + `scratch\inno_tool\is6\ISCC.exe` (portable Inno Setup 6.7.3) + `innosetup-6.7.3.exe` + validation logs. |
| `C:\PCDX\user_settings_and_data\` | Preserved historical `AppData_Local_PCDetectiveX` (`settings.json`, `telemetry.redb`, `blackbox_flight.ring`, game sessions) and `AppData_Roaming_PC_DETECTIVE_X`. **Not yet restored** to live `%LOCALAPPDATA%`/`%APPDATA%` on the clean OS. |
| `C:\PCDX\previous_backups\` | Untouched historical backups (`V6.15.7` and `V6.15.8`). **NEVER delete or modify.** |
| `C:\PCDX\audit_logs\ProgramData_PCDetectiveX_Audit\` | 4 historical live transactional broker audit logs from 2026-11-23. |

---

## 2. Complete Project Architecture & Development History

### 2.1 Technology Stack & Footprint
- **Language & UI:** 100% native Windows Rust (`edition = "2021"`, `Cargo.toml` package `pc-detective-x v3.0.0`, product UX lineage `v6.17.0-exp-rc3`). Zero webview/Electron/browser runtime.
- **Core Crates (`Cargo.lock` locked — do NOT upgrade unnecessarily):**
  - GUI / Graphics: `eframe 0.29.1`, `egui 0.29.1`, `egui_plot 0.29.0`, `wgpu 22.1.0` (`dx12` feature enabled on Windows; ordered `DX12 -> Vulkan -> GL -> WARP` fallback).
  - Windows & Hardware: `windows 0.58.0` (Win32, DXGI, ToolHelp, EventLog, Services, Pipes, Security/Auth/Crypto, Registry, Perf, IPHelper/NDIS/WinSock), `sysinfo 0.32.0`, `nvml-wrapper 0.10.0`, `tray-icon 0.19`.
  - Storage & Serialization: `redb 2.1.4`, `memmap2 0.9` (4 MiB BlackBox flight ring), `serde 1.0.215`, `serde_json 1.0.133`, `bincode 1.3.3`, `quick-xml 0.37`.
  - Arabic RTL & BiDi: `ar-reshaper 1.5` (aliased as `arabic_reshaper`), `unicode-bidi 0.3.17`, `unicode-normalization 0.1.24`.
  - Concurrency / Logging / Optional AI: `crossbeam-channel 0.5.13`, `tracing 0.1.40`, `tracing-subscriber 0.3.18`, `chrono 0.4.38`, `directories 5.0`, `ureq 2.10`, `url 2.5`.
- **Static CRT & Manifest Build Policy:**
  - `.cargo/config.toml` sets `rustflags = ["-C", "target-feature=+crt-static"]` on `x86_64-pc-windows-msvc` so all release executables have **zero `VCRUNTIME140.dll` dependency** on clean Windows 10/11 machines.
  - `build.rs` embeds `assets/app.manifest` (`level="asInvoker" uiAccess="false"`) into all 4 binaries via `/MANIFEST:EMBED` + `/MANIFESTINPUT:...`.
- **Codebase Size (at `728f0d7`):**
  - `src/`: **44 `.rs` files, 63,448 lines**.
  - `tests/`: **32 `.rs` integration test files, 25,808 lines** + PowerShell transactional simulation suite (`tests/broker_install_tx_simulation.ps1`, 29 scenarios).

### 2.2 Complete Source Module Map (`src/`)

| Module / Binary | Lines | Responsibility |
|---|---:|---|
| `src/main.rs` | 284 | Windows subsystem entry point, DLL search-path hardening (`SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`), CLI flags (`--enable-authorized-thermal-broker`, `--disable-thermal-broker-config`, `--hist-range`), `pcdx_startup.log` & DX12 graphics init, `eframe` bootstrap. |
| `src/app.rs` | 10,092 | Main `eframe::App` state machine, 15 primary tabs, top toolbar, sidebar, Simple/Advanced view toggle, theme/RTL wiring, lifecycle shutdown, settings panel, self-check. *(Large file — do NOT add V7.0 optimizer logic directly here; isolate V7.0 in dedicated modules!)* |
| `src/collectors/mod.rs` | 1,155 | Background telemetry collector (Eco / Balanced / DeepDiagnostic cadences), logical-core-normalized CPU %, NVML/DXGI GPU, RAM/Commit, storage, network, HWiNFO64 SM2, thermal broker/helper polling. |
| `src/diagnostics/game_perf.rs` | 9,122 | PresentMon 2.6.0 uninjected `--process_id` live capture, focus-aware aggregator (`Focused / Manual / Full`), canonical `1% Low` / `0.1% Low` / `P99`, Smart Auto Capture, launcher wrapper exclusion, delayed-child promotion. |
| `src/diagnostics/stutter_evidence.rs` | 3,159 | Synchronized hardware-correlation root-cause engine for frame-time stutters, conservative evidence grading, Alt+Tab exclusion. |
| `src/diagnostics/mod.rs` / `memory_pressure.rs` / `deep_scan.rs` / `crash_log.rs` / `stutter.rs` | 1,276 | Evidence-based 5-state memory pressure classifier, Deep Scan stages, local rotating crash log + breadcrumbs, freeze/incident synthesis. |
| `src/storage/game_sessions.rs` / `mod.rs` / `blackbox.rs` | 4,024 | `.pcdxs` game session container with compaction & async checkpoint writer, bounded `telemetry.redb` (2-tier 24h pruning to 3,600 rows), 4 MiB mmap `blackbox_flight.ring`. |
| `src/ui/screens_game.rs` / `screens_game_history.rs` / `spike_explorer.rs` | 14,767 | Tab 15 (`Games & FPS Detective`) 8 subpages: Game Selection, Live FPS Monitor, Gameplay & Stutters, Hardware Correlation, Crash & Freeze Analysis, Session Summary, Saved Sessions History, A/B Compare Sessions + Spike Explorer. |
| `src/ui/dashboard.rs` | 2,187 | 6-card Command Center (`CPU, GPU, RAM, SSD, Gaming, Network`), 24-segment bar meters, unified Health Interpretation & single top-priority warning. |
| `src/ui/rtl.rs` / `i18n.rs` / `locale_catalog.rs` / `charts.rs` / `theme.rs` / `mod.rs` | 4,040 | Full Arabic RTL mirroring + `ar-reshaper`/BiDi shaping, bilingual EN/AR catalog, synchronized `egui_plot` helpers, theme system. |
| `src/windows/native_cpu_sensor.rs` | 2,234 | GenuineIntel `CPUID.06H` Package/Core DTS decoding (`MSR 0x1A2`, `0x1B1`, `0x19C` strict read-only allowlist — zero write IOCTLs), `PawnIO` SHA-256/signature verification, game/anti-cheat detection. |
| `src/windows/thermal_broker_ipc.rs` | 1,602 | Hardened local Named Pipe (`\\.\pipe\pcdx_thermal_broker_v1`) IPC protocol, anti-squatting, session nonce rotation, rate limiting, PID/image/creation-time pinning, 500ms bounded overlapped I/O. |
| `src/windows/native_helper_ipc.rs` | 1,307 | Standalone on-demand helper pipe (`\\.\pipe\PCDX_NativeThermal_<pid>_<16hex>`) with 128-bit CNG session token & parent `SYNCHRONIZE` watchdog. |
| `src/windows/hwinfo_shm.rs` | 1,127 | Permanent read-only `Global\HWiNFO_SENS_SM2` (`FILE_MAP_READ`) CPU Package temperature integration with 25ms mutex sync, `poll_time` edge-sync, and 15s freshness/DEAD guard. |
| `src/windows/mod.rs` / `classify.rs` / `network.rs` / `emi_power.rs` / `graphics.rs` / `storage_io.rs` / `disk_latency.rs` / `startup_tray.rs` / `credentials.rs` / `dxgi.rs` | 3,754 | Windows Event Log XPath analyzer & WER/RADAR classifier, read-only `GetIfTable2` Network Monitor + opt-in ICMP Ping, Windows 11 EMI v2 power parser, DX12/DXGI adapter probe, read-only storage IOCTLs & PDH disk latency, tray & `HKCU\Run` opt-in startup, Windows Credential Manager. |
| `src/settings/mod.rs` | 1,040 | Backwards-compatible `AppSettings` persistence (`#[serde(default)]`, UTF-8 BOM stripping, partial/corrupt JSON backup & recovery, `PCDX_DATA_DIR` isolation). |
| `src/reports/mod.rs` & `src/ai/mod.rs` | 816 | PII-redacted (default ON) JSON/HTML/CSV report exporter & offline-by-default AI Diagnostic Assistant (localhost/explicit-HTTPS allowlist). |
| `src/bin/pcdx_thermal_broker.rs` | 417 | Optional Windows Service (`DemandStart`, `SERVICE_SID_TYPE_UNRESTRICTED`, `SeChangeNotifyPrivilege` only, fail-closed token stripping, auto-stops on app exit / 15s idle / game launch). |
| `src/bin/pcdx_sensor_helper.rs` | 378 | Optional standalone on-demand elevated helper fallback when `PawnIO` is present without the broker service. |
| `src/bin/native_cpu_temp_probe.rs` | 397 | Read-only CLI diagnostic probe for native CPU DTS verification. |

### 2.3 Git Branch & Milestone Lineage

| Branch | Tip Commit | Milestone |
|---|---|---|
| `master` | `43cbd54` | Stable **`V6.15.8`** (tagged `v6.15.8` & `v6.15.8-pre-native-sensors`): Permanent read-only HWiNFO64 Shared Memory CPU Package temp, 6-card Command Center, read-only Network Monitor, Smart Auto Capture, `228` tests passing. |
| `release/public-github-rc` | `20290ba` | `v6.15.8-rc2`: Windows DX12 `wgpu` backend (`DX12 -> Vulkan -> GL -> WARP`), cutting RAM nearly in half. |
| `feature/native-cpu-sensors` | `6785b03` | `v6.16.0-rc1`: Native Intel DTS sensor PoC (`MSR 0x1A2`/`0x1B1` read-only), static CRT (`+crt-static`), bilingual Inno Setup 6 `asInvoker` installer. |
| `exp/demand-start-thermal-broker` | `adfe006` | Experimental Demand-Start Thermal Broker prototype, zero-TOCTOU admin-locked staging vault, `UNRESTRICTED` SID + `SeChangeNotifyPrivilege`, live Intel Package DTS validation (`46°C` without HWiNFO or repeated UAC, clean `STATE=STOPPED` auto-stop). |
| `exp/thermal-broker-installer` *(HEAD)* | `728f0d7` *(code tag `v6.17.0-exp-rc3-nonpriv-verified`)* | **`v6.17.0-exp-rc3`**: Hardened transactional install/uninstall scripts, `Assert-AdminOwnedAuditFile`, Stage 6 service/SDDL/SHA-256 verification, `TxNonce` symmetry on `3010`, session nonce rotation, Scenario 29 corrupt-receipt guard, silent `NextButtonClick` `WizardSilent` guard, post-reset non-elevated E2E & DX12 verification. |

---

## 3. Final RC3 Status, Commit, Tag & Verified Hashes

### 3.1 Git References
- **Active Branch:** `exp/thermal-broker-installer`
- **Verified RC3 Code Commit:** `728f0d7658325bf539095ec1febf2b30861b0f93` (`728f0d7`)
- **Verified Annotated Tag:** `v6.17.0-exp-rc3-nonpriv-verified` → `728f0d7658325bf539095ec1febf2b30861b0f93`
- **Changes in `728f0d7` (strictly minimal RC3-specific fixes from `599c980`):**
  1. `installer/PCDetectiveX_ThermalBroker_Exp.iss` (`+8/-1` lines): Guarded `NextButtonClick(wpSelectTasks)` with `if not WizardSilent` so silent `/VERYSILENT /SUPPRESSMSGBOXES /TASKS="enablebroker"` invocations fail closed immediately (`BrokerConsentConfirmed := False` and uncheck `enablebroker`) without blocking on an interactive `MsgBox`.
  2. `scripts/controlled_broker_install_tx.ps1` (`$ExpectedBrokerSha256` sync): Updated pinned broker SHA-256 to `6B74E733412C0DC6A68C605F0EC4B11DF493696F4B755E93ED40C9CFA46BDFFC` matching the verified Rust 1.94.1 post-reset build of `pcdx-thermal-broker.exe`.
- **`Cargo.lock` Changes:** `0` bytes changed.

### 3.2 Verified RC3 & Preserved Artifact Hashes (`SHA-256`)

| Artifact | Size (bytes) | Verified `SHA-256` |
|---|---:|---|
| **`dist\installer_output\PCDetectiveX-6.17.0-exp-rc3-Setup.exe`** *(new RC3)* | `10,766,774` | `72D0A4DE17DAA4AC9BE09436E1FFB0C800D004BB595F6B9D19750BB0D85E7EC1` (`asInvoker=True`, matches `.sha256`) |
| `target\release\pc-detective-x.exe` *(RC3)* | `15,600,640` | `00D3E2CA96E23C5A4DE9DE61AE25B80F8060A32A6FADDB431A9A4BC97E53F2C2` |
| `target\release\pcdx-thermal-broker.exe` *(RC3)* | `381,440` | `6B74E733412C0DC6A68C605F0EC4B11DF493696F4B755E93ED40C9CFA46BDFFC` |
| `target\release\pcdx-sensor-helper.exe` *(RC3)* | `381,440` | `1F449C8E9A1DA79345E40E8A3B5A0AF7242458793687ECAA803ABB646B8D1D32` |
| `target\release\native_cpu_temp_probe.exe` *(RC3)* | `397,824` | `5411042F3DE41347BAA79B5E95F4828324D197AD8F4314A9CA4C06297065529A` |
| `dist\PCDetectiveX_V6158\pc-detective-x.exe` *(preserved stable)* | `14,159,872` | `EFDE919A6ACAB89F42B01F44855903F827C3A1936539CE8F2258CD4DA338A4A6` |
| `dist\installer_output\PCDetectiveX-6.16.0-rc1-Setup.exe` *(preserved)* | `10,694,826` | `5CE0A784FDB4F8AD91E2BA00DE2C7CEFDECEF7E71CA79A8390B6EDB75F663C3A` |
| `dist\installer_output\PCDetectiveX-6.17.0-exp-broker-Setup.exe` *(preserved)* | `10,763,806` | `33DE06AB85B6DBBAA63326F1B5CD46761984D344BC1269B70F20033251F62C9D` |
| `dist\installer_output\PCDetectiveX-6.17.0-exp-rc2-Setup.exe` *(preserved)* | `10,764,721` | `C448C73357F861B189A08233FBA7E59794F524411A62A94C00FAB765CE19E540` |
| `tools\PresentMon\PresentMon-2.6.0-x64.exe` *(bundled MIT)* | `980,320` | `B2A706BC6AD475749E3B7E3409263AA1E6906D45BDCF993F6DBC0F660188F1AF` |
| `dist\PCDetectiveX_617_EXP_RC3_STAGE\tools\PawnIO\PawnIO_setup.exe` *(optional v2.2.0)* | — | `1F519A22E47187F70A1379A48CA604981C4FCF694F4E65B734AAA74A9FBA3032` |
| `dist\PCDetectiveX_617_EXP_RC3_STAGE\tools\PawnIO\modules\IntelMSR.bin` *(v0.2.12 LGPL-2.1)* | — | `30A5A302283DE1E080DFEE99E686ECA91D7E53E911095CB91A320FB961F1CE12` |
| `scripts\manage_thermal_broker_service.ps1` *(pinned)* | — | `DC22FBA45AC8FFBE28372E3AA099552171A2234FD9FD041BAED4BAF368BD8D29` |
| `scripts\uninstall_pawnio_rollback.ps1` *(pinned)* | — | `C8FDBF246520298083E2A453E4CD18B2A3CB67EA08C9B5EC9920A246EC7E9129` |
| `C:\PCDX\antigravity_dev_artifacts\scratch\inno_tool\is6\ISCC.exe` *(Inno 6.7.3)* | `1,456,272` | `0A8757031B33777E4C9CBFFEE40F11A5062B36D25CBE144C1DB73B6102B80AD7` |

---

## 4. Complete RC3 Verification Results & Remaining Limitations

### 4.1 Passing Checks (Verified 2026-11-25 on Windows 11 Pro 26300, i9-14900KF 24C/32T, 32 GB RAM, RTX 4070 Ti SUPER)
- **Formatting:** `cargo fmt -- --check` → **PASS** (`ExitCode=0`).
- **Clippy (Rust 1.94.1):** `cargo clippy --all-targets --locked -- -D warnings` → **PASS** (`0` warnings).
- **Thermal Broker Suite:** `cargo test --test thermal_broker_exp_test` → **13 passed, 0 failed**.
- **Native CPU Sensor Suite:** `cargo test --test native_cpu_sensor_poc_test` → **15 passed, 0 failed**.
- **Full Release Test Suite:** `cargo test --release --locked` → **33 active suites: 256 passed, 0 failed, 2 ignored** (`ExitCode=0`; the 2 ignored tests are the explicit live-host HWiNFO SM2 smoke test and visual seeding helper).
- **Transactional Security Simulation:** `tests\broker_install_tx_simulation.ps1 -StageDir dist\PCDetectiveX_617_EXP_RC3_STAGE` → **29 / 29 PASS** (zero-TOCTOU vault, tampering rejection, reparse-point blocking, `3010` reboot receipt continuity, partial-failure rollback, pre-existing PawnIO protection, Scenario 29 corrupt receipt guard).
- **Non-Elevated E2E Suite:**
  - `E2E-1` (Fresh non-elevated RC3 install, no PawnIO): **PASS** (`14/14` `SHA256SUMS.txt`, 19 files, `24.23 MB`, `PawnIO`/`PcdxThermalBroker` absent `1060`).
  - `E2E-2` (Silent `/VERYSILENT /SUPPRESSMSGBOXES /TASKS="enablebroker"` bypass guard): **PASS** (blocked cleanly after `WizardSilent` fix, zero UAC, zero PawnIO/broker, clean uninstall).
  - `E2E-3a` (Real in-place upgrade `6.17.0-exp-rc2 -> 6.17.0-exp-rc3`): **PASS** (`14/14` `SHA256SUMS.txt`, UTF-8 BOM + `Arabic`/`Eco`/`Advanced`/`120`/`custom_user_key`/`native_thermal_broker_enabled` preserved, selective `--disable-thermal-broker-config` OK, clean uninstall leaving isolated data intact).
  - `E2E-4` (Live DX12 GUI Launches):
    - `Launch1_Arabic`: `ExitCode=0`, `Dx12Logged=true`, `WS=162.06 MB`, `Private=191.79 MB`, `CPU=1.047s`, `LeftoverProcs=0`.
    - `Launch2_English`: `ExitCode=0`, `Dx12Logged=true`, `WS=151.91 MB`, `Private=189.48 MB`, `CPU=0.562s`, `LeftoverProcs=0`.
    - Language/preference persistence across launches: **PASS**.
  - `E2E-5` (Clean uninstall): `ExitCode=0`, install directory removed, isolated settings preserved.
- **Sustained DX12 Overhead (Balanced Mode, 10s warmup + 30s / 6x5s samples, 32 logical threads):**
  - `AvgCpuPct = 0.065%` | `MaxCpuPct = 0.263%` (vs `0.075%` on V4.2 Balanced).
  - `WorkingSet = 151.30 -> 152.26 MB` (`-54%` vs V6.14.1 Vulkan `328–337 MB`).
  - `PrivateMemory = 188.68 -> 189.69 MB` (`-46%` vs V6.14.1 Vulkan `352–355 MB`).
  - `Threads = 57` (vs `77`), `Handles = 945` (vs `1,185`), flat memory trend (`+0.96 MB` over 30s).
- **Host Cleanliness Verified Post-Validation:** `PawnIO` (`1060` absent), `PcdxThermalBroker` (`1060` absent), `DriverStore` PawnIO packages = `0`, `%LOCALAPPDATA%\PCDetectiveX` absent (`False`), `%APPDATA%\PC DETECTIVE X` absent (`False`), all 6 preserved release/script hashes 100% intact.

### 4.2 Remaining Limitations & Known Technical Notes
1. **NOT Public GA Ready Yet — Outstanding Before Any Public v6.17 Release:**
   - Controlled live privileged opt-in setup, Zero-UAC launch, auto-stop, and selective uninstall validation (`docs/CONTROLLED_LIVE_V617_INSTALLER_TEST_PLAN.md`, Phases A–C) — requires explicit user approval with zero games/anti-cheat running.
   - Clean Windows 10 (22H2) & Windows 11 (23H2/24H2) VM testing checklist without VC++ Redistributable (`docs/WINDOWS_10_11_CLEAN_ENVIRONMENT_CHECKLIST_V617.md`, `W10/11-01..W10/11-14`).
   - EV/OV Authenticode code signing + RFC 3161 timestamping on `Setup.exe`, all shipped `.exe` binaries, and shipped `.ps1` scripts (unsigned installers trigger SmartScreen when downloaded with MotW).
2. **Rust `1.100.0` vs `1.94.1` Clippy Compatibility:**
   - Global default Rust is `1.100.0`, which adds 88 new Clippy style lints (`clippy::unnecessary_sort_by`, `clippy::chunks_exact_to_as_chunks`, etc.) under `-D warnings`.
   - Directory-local `rustup override` pins `C:\PCDX\pc-detective-x` to **`1.94.1-x86_64-pc-windows-msvc`** (0 warnings). Before migrating V7.0 to `1.100.0+`, address those lints deliberately in a dedicated cleanup commit on the V7.0 branch.
3. **Minor Automation Notes on `scripts/run_rc3_post_gaming_validation.ps1`:**
   - Line 17 default `$IsccPath` still points to a pre-format Antigravity scratch folder; always pass `-IsccPath "C:\PCDX\antigravity_dev_artifacts\scratch\inno_tool\is6\ISCC.exe"`.
   - On Windows 11 Build `26300`, `.NET Process.CloseMainWindow()` (line 146) can target the empty-title `UAC_InputIndicatorOverlayWnd` instead of `Window Class` (`PC DETECTIVE X`). Sending `WM_CLOSE` directly to the visible `PC DETECTIVE X` window closes cleanly with `ExitCode=0`.
4. **Honest Anti-Cheat & Sensor Disclosure (Must NEVER Be Weakened):**
   - Native Intel CPU Package DTS without HWiNFO64 relies on optional signed `PawnIO v2.2.0` + `IntelMSR.bin` (it is **NOT driver-free** when opted in).
   - Stopping/disabling `PcdxThermalBroker` pauses MSR reads cleanly, **does NOT unload `PawnIO` itself**, and **does NOT guarantee compatibility** with strict kernel anti-cheats (`Riot Vanguard`, `FACEIT AC`, or future `EAC`/`BattlEye`/`Ricochet` policies).
   - AMD CPUs cleanly report `UnsupportedCpu` and can use HWiNFO64 Shared Memory or standard OS telemetry.

---

## 5. Existing Functionality That MUST Be Preserved (V7.0 Non-Regression Contract)

Every V7.0 change MUST keep all existing diagnostic capabilities intact and passing (`256+` tests):
1. **All 15 Primary Diagnostic Tabs:** Command Center (6-card layout), Live Hardware Monitor, CPU Detective, GPU Detective, RAM Detective (5-state memory pressure classifier), SSD & Storage Health, Freeze & Crash Detective, Windows Event Analyzer, Process Explorer, Bottleneck Analyzer, Historical Timeline, AI Diagnostic Assistant (offline by default), Professional Report Center (PII redaction ON by default), Settings & Performance, and Games & FPS Detective (all 8 subpages).
2. **PresentMon 2.6.0 & Smart Auto Capture:** Uninjected `--process_id` capture, canonical `1% Low` / `0.1% Low` / `P99`, launcher wrapper exclusion, delayed-child promotion, Alt+Tab/background exclusion, `.pcdxs` compaction, 72h / 500 MiB / 20-session retention, pinning protection, and A/B Session Compare.
3. **Bilingual Parity & UX Modes:** Complete Arabic RTL (`ar-reshaper` + BiDi mirroring) & English LTR, Simple/Advanced view modes, Eco/Balanced/DeepDiagnostic sampling modes, and Safe Mode.
4. **Telemetry & Crash Storage:** `telemetry.redb` bounded 2-tier 24h pruning (3,600 rows), 4 MiB mmap `blackbox_flight.ring`, UTF-8 BOM & partial/corrupt `settings.json` recovery, `PCDX_DATA_DIR` test isolation.
5. **CPU Temp & Network Collectors:** Read-only HWiNFO64 Shared Memory (`Global\HWiNFO_SENS_SM2`), optional `PcdxThermalBroker` / `pcdx-sensor-helper` read-only MSR allowlist, read-only `GetIfTable2` Network Monitor + opt-in ICMP Ping.
6. **Least-Privilege Diagnostic Default:** Main GUI runs strictly as `asInvoker`, links `+crt-static` (zero `VCRUNTIME140.dll`), runs 100% offline by default, and never mutates BIOS/UEFI/voltages/clocks/fan curves.

---

## 6. Development Environment, Toolchain & Build Commands

### 6.1 Installed & Verified Local Toolchain
- **OS:** Windows 11 Pro (`10.0.26300` x64)
- **Git:** `git version 2.56.1.windows.1` (`C:\Program Files\Git\cmd\git.exe`)
- **MSVC Build Tools:** Visual Studio Build Tools 2022 (`17.14.37906.3`), MSVC Toolset `14.44.35207` (`cl.exe`, `link.exe 14.44.35230.0`, `libcmt.lib`)
- **Windows SDK:** Windows 11 SDK `10.0.26100.0` (`kernel32.lib`, `libucrt.lib`, `mt.exe`, `rc.exe`)
- **Rustup:** `1.29.3 (edbc831ce 2026-11-02)`
- **Active Project Toolchain (`rustup override` in `C:\PCDX\pc-detective-x`):**
  - `1.94.1-x86_64-pc-windows-msvc` (`rustc 1.94.1 (e408947bf 2026-03-25)`, `cargo 1.94.1`, `rustfmt 1.8.0-stable`, `clippy 0.1.94`)
  - *(Global default `stable-x86_64-pc-windows-msvc` is `1.100.0`, also installed.)*
- **Inno Setup 6.7.3 Compiler:** `C:\PCDX\antigravity_dev_artifacts\scratch\inno_tool\is6\ISCC.exe`
- **PresentMon 2.6.0:** `C:\PCDX\pc-detective-x\tools\PresentMon\PresentMon-2.6.0-x64.exe`

### 6.2 Standard Verification & Build Commands
```powershell
Set-Location C:\PCDX\pc-detective-x

# 1. Verify active toolchain (should show rustc 1.94.1 inside C:\PCDX\pc-detective-x)
rustc --version; cargo --version; cargo clippy --version

# 2. Format & Clippy (strict zero warnings, respect Cargo.lock)
cargo fmt -- --check
cargo clippy --all-targets --locked -- -D warnings

# 3. Targeted & full release test suites
cargo test --test thermal_broker_exp_test --locked
cargo test --test native_cpu_sensor_poc_test --locked
cargo test --release --locked

# 4. Release binary build (all 4 bins, static CRT + asInvoker manifest)
cargo build --release --bins --locked

# 5. Package single-file bilingual Inno Setup installer
$Iscc = "C:\PCDX\antigravity_dev_artifacts\scratch\inno_tool\is6\ISCC.exe"
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\package_exp_broker_installer.ps1 `
    -ReleaseVersion "6.17.0-exp-rc3" -IsccPath $Iscc

# 6. Run full 29-scenario transactional security simulation suite
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\broker_install_tx_simulation.ps1 `
    -StageDir .\dist\PCDetectiveX_617_EXP_RC3_STAGE

# 7. Post-gaming safety gate check (must return POST_GAMING_GATE_CLEAR, ExitCode=0)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_rc3_post_gaming_validation.ps1 -CheckGateOnly
```
> **Relocation Cache Note:** If the repository path ever moves again, run `cargo clean -p pc-detective-x && cargo clean -p pc-detective-x --release` so `build.rs` regenerates `/MANIFESTINPUT:<new_path>\assets\app.manifest`.

---

## 7. Agreed Roadmap — `PC DETECTIVE X V7.0 — Detective & Optimizer Edition`

> **Status:** Planned only — **DO NOT begin implementation without explicit user authorization and on a separate Git branch.**

### 7.1 Required V7.0 Feature Set
1. **100% Diagnostic Preservation:** Preserve every existing diagnostic tab, collector, PresentMon workflow, BlackBox, `redb` telemetry, HWiNFO64 SM2, and optional thermal broker functionality with zero regressions.
2. **Comprehensive Windows Tweaks with Individual ON/OFF Controls:**
   - Categories: **Services**, **Scheduled Tasks**, **Startup**, **Gaming**, **Network**, **CPU**, **GPU**, **Memory**, **Power**, **Privacy**, and **Windows Features**.
   - Every single tweak MUST have an individual toggle, risk/impact classification, current-vs-recommended state readout, and **simple, honest Arabic (RTL) and English (LTR) explanations** (what it changes, why, expected benefit, and potential trade-offs).
3. **Mandatory Safety & Backup Gates (Fail-Closed):**
   - **Mandatory verified Windows System Restore Point** creation & verification **AND** complete **original settings snapshot backup** (exact Registry values/types/absence, Service start types, Scheduled Task states, Power GUID values, Windows Feature states) BEFORE applying any tweak.
   - **Optional Full System Backup** guidance/workflow integration.
   - **Dry Run** mode (full preview of every exact Registry/Service/Task/Power mutation before execution) and **Pre-Application Warnings**.
   - **Restart, Sign-Out, and Administrator Permission Detection** per tweak and per batch.
4. **Profiles & Performance Verification:**
   - **Gaming Profiles** (curated, hardware-aware, inspectable bundles — never opaque black boxes).
   - **Before & After Performance Benchmarking** leveraging the existing native `PresentMon 2.6.0` + hardware telemetry engine (Avg FPS, 1% Low, 0.1% Low, P99, stutter count, CPU/RAM/GPU metrics).
   - **Post-Tweak Health Check** verifying system stability, critical services, Windows Event Log anomalies, and expected applied states after optimization.
5. **Reversibility & Recovery Suite:**
   - **Undo Last Optimization** (atomic single-click rollback of the most recent transaction batch).
   - **Individual Tweak Restoration** and **Restore All** (return every touched setting to its exact pre-tweak original state, including deleting keys/values that did not previously exist).
   - **Crash-Safe Rollback** (Write-Ahead Rollback Journal flushed to disk before each mutation so an unexpected crash/power loss mid-apply can still roll back cleanly on next launch).
   - **Emergency Recovery** (standalone offline CLI/PowerShell recovery tool bundled in the install folder that restores original snapshots even if the GUI cannot start or Windows is in Safe Mode).
   - **Export & Import Tweaks** (signed/schema-validated JSON profile exchange with compatibility & Dry Run preview before applying imported tweaks).
6. **Intelligence & Safety Analysis:**
   - **Tweak Detective** (read-only scanner inspecting current Windows settings, identifying already-applied tweaks, risky third-party tweaks, conflicting policies, and safe optimization opportunities).
   - **Smart Hardware Detection** (CPU vendor/hybrid P+E cores, GPU vendor/VRAM, RAM size, NVMe/SSD vs HDD, laptop battery vs desktop AC, Windows 10 vs 11 edition/build) to filter inapplicable or harmful tweaks automatically.
   - **Dependency and Compatibility Checker** (prevents disabling services/features required by Wi-Fi, Bluetooth, Printer, Xbox/Game Pass, Windows Update, Store, Audio, Defender, or anti-cheat).
7. **Distribution & Efficiency:**
   - **100% Offline Functionality** (zero required cloud/network dependency).
   - **Low CPU & RAM Overhead** (preserve DX12 `~150–190 MB` RAM and `<0.2%` idle CPU budget).
   - **Single All-in-One Installer for GitHub Distribution** (unified bilingual Inno Setup 6 installer).

### 7.2 Recommended Modular Architecture for V7.0
Do **NOT** bloat `src/app.rs` (10k lines), `src/ui/screens_game.rs` (10.7k lines), or `src/diagnostics/game_perf.rs` (9.1k lines). Isolate V7.0 cleanly:
- `src/optimizer/mod.rs` — Public facade & transaction orchestrator
- `src/optimizer/catalog.rs` — Declarative, data-driven bilingual tweak definitions (EN/AR simple explanations, category, risk level, admin/reboot/sign-out flags, hardware & OS preconditions, dependency graph, exact inspect/apply/revert descriptors)
- `src/optimizer/hardware.rs` — Smart Hardware Detection profile (CPU/GPU/RAM/Disk/Chassis/OS build)
- `src/optimizer/dependency.rs` — Dependency & Compatibility Checker
- `src/optimizer/detective.rs` — Read-only Tweak Detective scanner
- `src/optimizer/restore_point.rs` — Verified Windows System Restore Point creation & confirmation
- `src/optimizer/snapshot.rs` — Pre-tweak original-state capture (exact value existence, type, data) & immutable backup store
- `src/optimizer/journal.rs` — Crash-Safe Write-Ahead Rollback Journal (`PENDING -> APPLIED -> COMMITTED / ROLLED_BACK`)
- `src/optimizer/executor.rs` — Dry Run engine + audited on-demand elevated transactional worker
- `src/optimizer/health_check.rs` — Post-Tweak Health Check
- `src/optimizer/profiles.rs` — Gaming Profiles + Export & Import Tweaks (schema validation + Dry Run preview)
- `src/optimizer/benchmark.rs` — Bridge to existing `game_perf` / `PresentMon 2.6.0` for Before & After benchmarking
- `src/ui/screens_optimizer.rs` — Bilingual RTL/LTR UI for Optimizer, Tweak Detective, Dry Run, Profiles, Before/After Benchmark, Rollback & Health Check
- `src/bin/pcdx_emergency_recovery.rs` *(or standalone audited PowerShell + Rust CLI)* — Offline Emergency Recovery tool

---

## 8. Security, Performance & Rollback Invariants (Non-Negotiable)

1. **Least Privilege (`asInvoker` Default):** Main GUI and all read-only diagnostics, Dry Run, Tweak Detective, Smart Hardware Detection, and Dependency Checks MUST run as standard user (`asInvoker`). Elevation (`UAC`) is requested strictly on-demand when creating a restore point or executing/reverting privileged tweaks.
2. **Never Weaken Core Windows Security:** V7.0 MUST NEVER offer or apply tweaks that disable Windows Defender, Tamper Protection, SmartScreen, VBS/HVCI, Secure Boot, Kernel DMA Protection, or the Microsoft Vulnerable Driver Blocklist, and MUST NEVER touch anti-cheat drivers/services or hardware voltages/BIOS.
3. **Fail-Closed Pre-Tweak Safety Gate:** If Windows System Restore Point verification fails OR original settings snapshot write/fsync fails, **ABORT before mutating any setting**.
4. **Exact Original-State Restoration:** Distinguish cleanly between *"key/value did not exist"* (delete on restore) vs *"existed with value X"* (restore exact type and value X). Never hardcode "Windows default" assumptions as a substitute for the captured pre-tweak state.
5. **Anti-Cheat & Gaming Safety:** Never run elevated tweaks, driver operations, or service changes while a game or anti-cheat process/driver is active (reuse the proven fast ToolHelp + `ServiceController::GetDevices()` guard).
6. **Zero Unrequested Remote/GitHub Actions:** Never push, publish releases, restore personal AppData backups, or delete preserved backups (`V6.15.8`, `PC_DETECTIVE_X_FULL_BACKUP_V617_RC3.zip`, earlier installers) without explicit user instruction.
7. **Performance Budget:** Maintain idle DX12 overhead near `<= 0.15%` normalized CPU and `~150–190 MB` RAM; zero persistent background optimizer services; zero leftover processes on exit; full offline operation.

---

## 9. Exact Next Steps for Codex (or Antigravity on Next Session)

1. **Orient & Verify Clean State (Read-Only):**
   ```powershell
   Set-Location C:\PCDX\pc-detective-x
   git status -s
   git rev-parse --abbrev-ref HEAD
   git show --stat v6.17.0-exp-rc3-nonpriv-verified
   rustc --version
   ```
   Confirm `git status -s` is empty, tag `v6.17.0-exp-rc3-nonpriv-verified` resolves to `728f0d7658325bf539095ec1febf2b30861b0f93`, and `rustc` is `1.94.1`.
2. **Align With User Before Starting Implementation:**
   - Ask the user whether they want to:
     - **(Option A — Recommended before V7.0 if targeting v6.17 GA):** Execute optional privileged RC3 live opt-in validation (`docs/CONTROLLED_LIVE_V617_INSTALLER_TEST_PLAN.md`) and/or clean Windows 10/11 VM checks (`docs/WINDOWS_10_11_CLEAN_ENVIRONMENT_CHECKLIST_V617.md`), OR
     - **(Option B — Begin V7.0 Planning & Architecture):** Create a dedicated branch from the verified handoff commit:
       `git checkout -b feat/v7-detective-optimizer ebc3276fbfea5e507b6f04dce75807463b6ad093`
       *(Never develop V7.0 directly on `master` or `exp/thermal-broker-installer`.)*
3. **V7.0 Phase 1 (Design First — Zero Code Until Approved):**
   - Produce a detailed V7.0 Technical Design Specification covering:
     - Tweak catalog schema & exact initial safe tweak list across all 11 categories (with simple EN/AR explanations and dependency rules),
     - Fail-closed Restore Point + Original Snapshot + Write-Ahead Rollback Journal format,
     - On-demand elevated worker IPC/CLI security design (reusing `v6.17` Zero-TOCTOU/ACL/nonce hardening),
     - Standalone Emergency Recovery design,
     - Before & After Benchmark workflow reusing `PresentMon 2.6.0`,
     - Test plan (unit, crash-simulation rollback tests, Dry Run tests, Arabic RTL UI tests, non-regression on all 256 existing tests).
4. **V7.0 Incremental Vertical Slices (After Design Approval):**
   - **Slice 1:** `src/optimizer/` core engine (`hardware`, `dependency`, `snapshot`, `journal`, `restore_point`, `detective`, Dry Run) + exhaustive offline unit/simulation tests.
   - **Slice 2:** Bilingual tweak catalog (all 11 categories) + safe elevated transactional executor + Undo Last / Individual Restore / Restore All + Crash-Safe Rollback tests + standalone Emergency Recovery CLI.
   - **Slice 3:** Gaming Profiles, Export & Import Tweaks, Post-Tweak Health Check, and PresentMon Before & After Benchmark bridge.
   - **Slice 4:** Bilingual EN/AR RTL Optimizer UI (`src/ui/screens_optimizer.rs`) + full regression suite (`256+` existing tests + new V7.0 tests) + DX12 overhead verification + All-in-One Inno Setup 6 installer packaging.
5. **Maintain Continuous Handoff Discipline:**
   - Before ending any coding session, run `cargo fmt -- --check`, `cargo clippy --all-targets --locked -- -D warnings`, and `cargo test --release --locked`, commit cleanly locally, and append a dated entry to Section 10 below.

---

## 10. Handoff State Log (Update Every Milestone)

| Date (+03:00) | Agent | Branch / Commit / Tag | Summary of Completed Work & Next Action |
|---|---|---|---|
| `2026-11-25` | Antigravity | `exp/thermal-broker-installer` / `728f0d7` / tag `v6.17.0-exp-rc3-nonpriv-verified` | Completed post-format recovery in `C:\PCDX`, verified backup archive SHA-256 + 23 critical hashes + both Git repos/bundles, set up Git 2.56.1 + VS 2022 Build Tools (MSVC 14.44 + Win11 SDK 26100) + Rustup (`1.94.1` active override in project + `1.100.0` global), fixed real `WizardSilent` MsgBox hang in `PCDetectiveX_ThermalBroker_Exp.iss`, synced verified broker SHA-256, passed `cargo fmt`, `cargo clippy` (`0` warnings), `256/256` release tests (`33` suites, `2` ignored), `29/29` tx security sims, `E2E-1..5` (including `RC2->RC3` upgrade & DX12 AR/EN GUI + `0.065%` CPU / `152 MB` WS overhead), tagged `v6.17.0-exp-rc3-nonpriv-verified`, and authored `CODEX_HANDOFF.md`. **Next:** User chooses between optional privileged RC3 live/VM testing or branching `feat/v7-detective-optimizer` for V7.0 design. |
| 2026-11-26 (+03:00) | Codex | feat/v7-detective-optimizer / d0b9bfce9a522e552df65a9680d37de7e4a6d764 | Implementation checkpoint: isolated simulated recovery engine, CLI, 15-scenario test mapping, corrected sensor-helper digest and approved Arabic architecture. Both fmt checks, locked offline metadata and staged whitespace checks passed. Compilation, all tests and Clippy remain unexecuted under gaming safety mode. No live Windows acceptance. Next writer: after user confirms gaming ended, begin with the targeted recovery tests in docs/V7_PHASE1.md, then Clippy and regression gates. One active writer per tree. |
| 2026-11-26 (+03:00) | Codex | feat/v7-detective-optimizer / 7f354b9f8d41653ded7ff1133771bee8c5d62acd | Phase 1 simulator accepted. Recovery 10 unit + 1 integration passed, independent stand-alone release CLI fixture passed, diagnostic regression 256 passed / 0 failed / 2 historical ignores. Both release builds, formatting and zero-warning Clippy passed on Rust 1.94.1. See docs/V7_PHASE1.md for the 15-scenario map, repairs, exact scope and future live Windows gates. Next writer: verify this checkpoint and await Phase 2 authorization. |
| `2026-11-26 (+03:00)` | Antigravity (resumed from Codex) | `feat/v7-detective-optimizer` / `88815380459ce177752aeefb3b2ea100179ffea2` | **Phase 2 read-only catalog, Smart Hardware Detection, Tweak Detective & Dry Run preview completed and verified.** Preserved all Codex Phase 2 work (`optimizer/` crate, 132 reference targets + 13 additional = 145 typed definitions across 15 categories, `powercfg` power-plan query, `scripts/game_safety.ps1`, `read_only.ps1`), fixed `clippy::needless-late-init` in `optimizer/src/main.rs`, added `Scope` (`User`/`Machine`) to `Definition`, preserved proper nouns in EN copy, added `optimizer/src/hardware.rs` (`HardwareProfile`) and `optimizer/src/detective.rs` (`DetectiveReport` with exact `evidence_source`), fixed explicit power-plan switching & absent-dependant logic, added Dry Run prerequisites & bilingual warnings, added fail-closed `Preview::to_recovery_changes` bridging to Phase 1 `pcdx_recovery::Change`, expanded `optimizer/tests/phase2.rs` to 21 tests, and documented evidence in `docs/V7_PHASE2.md`. **Verified (Rust 1.94.1, gaming gate clear, non-admin, zero Windows writes, root `Cargo.lock` diff 0):** `read_only.ps1` PASS; `cargo fmt --check` (all 3 manifests) PASS; `cargo clippy --offline --locked --all-targets -- -D warnings` (all 3 manifests, `CARGO_INCREMENTAL=0`) PASS 0 warnings; `optimizer` release tests **21 passed / 0 failed**; `recovery` release tests **10 unit + 1 CLI = 11 passed / 0 failed**; root diagnostic release tests **33 suites: 256 passed / 0 failed / 2 historical ignored**; live read-only CLI probes (`hardware`, `detective`, `preview visual.animation=on`) PASS (`Known=113`, `Unavailable=32`, `49` findings incl. custom power plan `Khorvie's PowerPlan`). **Untested / Deferred to Phase 3+:** no real Windows write adapters, no real restore-point creation/verification, no elevated short-lived worker / ACL / SID boundary, no real OS crash/power-cut or Safe Mode/WinRE tests, no GUI Optimizer tab yet (`Get-NetAdapterRss` returned 0 rows under non-admin and reports `Unavailable` honestly). **Next writer (Codex or Antigravity):** verify clean working tree on `feat/v7-detective-optimizer`, confirm single-writer ownership, review `docs/V7_PHASE2.md` and `docs/V7_ARCHITECTURE_AR.md` Section "ترتيب المراحل وبوابات القبول" item 3, and **await explicit user authorization before starting Phase 3** (Windows gates, restore-point verification, protected short-lived worker ACL/SID design, and isolated VM validation of first candidate adapter `visual.animation`). |
| `2026-11-26 (+03:00)` | Antigravity | `feat/v7-detective-optimizer` / `7820a93ba4ad7775f814a20edfb5a2a89433261a` | **Phase 3 Windows Safety, Authenticated Recovery, Protected Worker & First Limited Adapter (`visual.animation`) implemented and verified in simulation + read-only host scope (NOT production-ready pending disposable Windows VM live write acceptance).** Preserved all Phase 1 `recovery/` tests (11), all Phase 2 `optimizer/` definitions (145) & tests (21), and all root diagnostic tests (256) with zero new dependencies (`Cargo.lock` diff `0` across all 3 manifests, Rust `1.94.1`). Implemented: (1) `recovery/src/restore_point.rs` (System Restore availability, System Protection detection, restore point enumeration, fail-closed uniquely marked `PCDX-V7-{tx_tag}` verification, stale/reused sequence rejection, strict respect for Windows frequency limits without bypass, bilingual EN/AR errors, rollback/undo/emergency independence); (2) `recovery/src/crypto.rs` & `recovery/src/engine.rs` (zero-dependency RFC 6234 SHA-256 + RFC 2104 HMAC-SHA256 + `BCryptGenRandom`, `RecoveryEngine` with HMAC-chained `recovery-journal.v2` + atomic `recovery-head.v2.seal` defending against malicious rewrites and trailing truncation, exact original snapshot capture, strict `StepPhase::Applied` external-change conflict detection incl. booleans, selective rollback, Undo Last Optimization, and independent Emergency Recovery); (3) `optimizer/src/worker.rs` & `optimizer/src/bin/pcdx_worker.rs` (short-lived elevated worker `pcdx-optimizer-worker.exe` — no permanent service, no kernel driver, main app stays `asInvoker`; protected install root + reparse-point + Win32 owner/ACL + EXE/dependency SHA-256 verification; UAC + interactive session + SID validation; `#[serde(deny_unknown_fields)]` typed allowlisted operations; durable `NonceLedger` replay protection; TTL/skew/timeout/lock enforcement; independent fresh-scan plan & `plan_digest` revalidation); (4) `optimizer/src/adapters/visual_animation.rs` (`SystemParametersInfoW` `SPI_GETANIMATION`/`SPI_SETANIMATION` + read-only `TurnOffSPIAnimations` policy detection + `Win32VisualAnimationBackend::read_only()` host guard + `MockVisualAnimationBackend`); (5) `optimizer/src/lib.rs` refined multi-stage `ExecutionReadiness` (`Blocked` / `DryRunValidOnly` / `CheckpointVerifiedAwaitingAuthorization` / `AuthorizedExecutable`), `plan_digest`, and `Preview::evaluate_authorization`; (6) `docs/V7_PHASE3.md` including complete classification review of all 145 definitions and 7 mandatory graduation gates for the 40 `Conditional` tweaks. **Verified (gaming gate clear, non-admin, zero host writes):** `read_only.ps1` PASS; `cargo fmt --check` (all 3 manifests) PASS; `cargo clippy --offline --locked --all-targets -- -D warnings` (all 3 manifests) PASS 0 warnings; `recovery` release tests **14 unit + 1 CLI = 15 passed / 0 failed**; `optimizer` release tests **21 Phase 2 + 7 Phase 3 = 28 passed / 0 failed**; root diagnostic release tests **33 suites: 256 passed / 0 failed / 2 historical ignored**; release binaries built (`pcdx-optimizer-worker.exe` SHA-256 `3BBE429A79A41AEC824B35C33B69A4EF8D1DA09F6ACC6A44BFAFDC60DFF3BCFA`); live read-only probes (`pcdx-optimizer-worker.exe self-check`, `pcdx-optimizer.exe preview visual.animation=on`, `Win32VisualAnimationBackend::read_only()`, `WindowsRestorePointBackend::read_only()`) PASS; host cleanliness PASS (`PawnIO` `1060`, `PcdxThermalBroker` `1060`, `DriverStore` `0`, host `visual.animation` unchanged `False`, `git remote -v` empty). **Pending / Security Limitations:** No hypervisor/VM installed on this host, so live Windows System Restore creation, live `SPI_SETANIMATION` apply/restore, real UAC + `C:\Program Files` ACL execution, DPAPI `LocalMachine` HMAC key sealing, and real crash/Safe Mode/WinRE recovery remain pending disposable Windows VM acceptance. **Next writer (Codex or Antigravity):** verify clean tree on `feat/v7-detective-optimizer`, review `docs/V7_PHASE3.md`, and **await explicit user authorization** before either running disposable Windows VM acceptance for Phase 3 or starting Phase 4. |
| `2026-11-26 (+03:00)` | Antigravity | `feat/v7-detective-optimizer` / `ecae7cbb31a3a8638c8b8079f01d639b1b0766f2` | **Phase 3B Security Hardening, Production DPAPI Key Protection Foundation & Disposable Windows 10/11 VM Validation Preparation completed and verified (simulation + read-only host scope; NOT production-ready pending VM execution).** Independent security review identified & fixed **7 concrete weaknesses (SEC-01..SEC-07)** with zero new crate dependencies (`Cargo.lock` diff `0` across all 3 manifests, Rust `1.94.1`): (1) migrated SHA-256/HMAC-SHA256/CSPRNG on Windows to Microsoft **Windows CNG (`bcrypt.dll`)** + zeroizing redacted `SecretKey32` + `black_box`-hardened `constant_time_eq` (`recovery/src/crypto.rs`); (2) fixed crash-consistency gap between journal `sync_all()` and `head.seal` update via Win32 `MoveFileExW(MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH)` + single-frame HMAC-chained seal healing on open + unique 128-bit `store_id` blocking cross-store frame/seal splicing while still rejecting trailing truncation & multi-frame seal rollback (`recovery/src/engine.rs`); (3) built production DPAPI `LocalMachine` key store (`recovery/src/keystore.rs`: `KeyStore`, `WindowsDpapiProvider` opt-in / disabled on host, `WindowsStorageAclChecker` enforcing `SE_DACL_PROTECTED` + admin-only ACLs + zero reparse points, strictly forbidding silent regeneration & preserving all recovery files on missing/corrupt/wrong-machine keys); (4) replaced caller-supplied worker identity claims with OS-verified `OsIdentityProvider` / `WindowsOsIdentityProvider` (`TokenUser`, `TokenElevation`, `TokenElevationType`, `TokenLinkedToken`, `CheckTokenMembership`, `ProcessIdToSessionId`), adding Separate-Admin Over-the-Shoulder UAC support (incl. built-in Admin RID `500`, `acting_admin_sid` journal attribution, and fail-closed `UserScopeProfileMismatch` guard preventing a separate admin from mutating the wrong user's `Scope::User` profile); (5) eliminated path TOCTOU in `WindowsInstallInspector` via single open-handle `GetFinalPathNameByHandleW` + `GetSecurityInfo` + CNG SHA-256 + `SE_DACL_PROTECTED` + parent-dir ACL checks + pinned `WorkerIntegrityManifest`; (6) upgraded `NonceLedger` to HMAC-SHA256 authenticated `worker-nonces.v2.jsonl` (`<= 4 MiB`, `ReplayLedgerTampered` on tamper); (7) enhanced `WindowsRestorePointBackend::probe_protection` to detect `VSS` `StartMode=Disabled`; (8) prepared reproducible triple-locked Windows 10/11 VM acceptance harness (`scripts/v7_vm_acceptance_harness.ps1`), host guard (`optimizer/tests/vm_scripts_guard.ps1`), and 14-scenario runbook (`docs/V7_PHASE3B_SECURITY_AND_VM_PLAN.md`, `VM-01..VM-14`). **Verified (gaming gate clear, non-admin, zero host writes):** `read_only.ps1` PASS; `vm_scripts_guard.ps1` PASS; `cargo fmt --check` (all 3 manifests) PASS; `cargo clippy --offline --locked --all-targets -- -D warnings` (all 3 manifests) PASS 0 warnings; `recovery` release tests **16 unit + 1 CLI = 17 passed / 0 failed**; `optimizer` release tests **21 Phase 2 + 7 Phase 3/3B = 28 passed / 0 failed**; targeted root diagnostic & security regression suites **7 suites: 68 passed / 0 failed**; live read-only `pcdx-optimizer-worker.exe self-check` PASS (`crypto_backend="Windows CNG (bcrypt.dll)"`, real OS `worker_process_sid` & `worker_session_id=1`, handle-resolved canonical path, SHA-256 `E3E348AF18765EBC1125ACE8CE7573BBA8DA1570096CAD141107657DB344E8E3`); host cleanliness PASS (`PawnIO` `1060`, `PcdxThermalBroker` `1060`, `DriverStore` `0`, `%LOCALAPPDATA%\PCDetectiveX` `False`, `%ProgramData%\PCDetectiveX\Recovery` `False`, host `visual.animation` unchanged `False`, `git remote -v` empty). **Exact next task:** Provision an approved disposable Windows 10 (`22H2`) + Windows 11 (`24H2`/`26300`) VM and execute `VM-01..VM-14` via `scripts/v7_vm_acceptance_harness.ps1` (confirming real DPAPI `LocalMachine`, real System Restore, real `visual.animation` write/restore/conflict, real hard power-off, and Safe Mode DPAPI feasibility) before authoring any additional real-write adapters or starting Phase 4. |
| `2026-11-26 (+03:00)` | Antigravity | `feat/v7-detective-optimizer` / `454ffd5e4ef2373e60dff38a5736a81b701908ad` | **Phase 4A Bilingual Optimizer & Recovery GUI Integration completed and verified (simulation & read-only mode only; real Windows modifications remain disabled pending VM acceptance).** Wired local path crates `pcdx-optimizer` and `pcdx-recovery` into root `Cargo.toml` (`Cargo.lock` added only those 2 local path packages; zero new third-party crates; Rust `1.94.1`). Added top-level `AppArea` (`Detective` / `Optimizer` / `Recovery`) in `src/ui/mod.rs` + `src/app.rs` preserving all **15** existing diagnostic tabs (`ScreenTab::all().len() == 15`) untouched. Implemented `src/ui/screens_optimizer.rs` reusing `pcdx_optimizer` and `pcdx_recovery` directly (zero duplicated logic): (1) Tweaks catalog (`145` definitions across `15` categories, bilingual name/explanation/recommendation, observed vs desired state, individual ON/OFF/Clear where applicable, locked `Protected` explanations, read-only `Informational`, preview-only `Conditional`, expandable technical details, AR/EN search, class & status filters, selected counter, reset, single-shot async read-only refresh, zero auto-selection); (2) Smart Hardware Detection (`HardwareProfile` equal-width 2-column grid, capability badges, degraded probe list); (3) Tweak Detective (`DetectiveReport`, UTC timestamp, zero-writes & honest attribution notice, custom power plan & policy findings, `FindingKind` filters, documented defaults); (4) Dry Run & Review (`ExecutionReadiness`, SHA-256 `plan_digest`, selected changes, blockers/conflicts, Admin/Restart/Sign-out/Network impacts, recovery prerequisites, **isolated temp/in-memory simulation only** button, permanently **DISABLED** Real Apply button); (5) Recovery GUI (read-only real host System Restore + `%ProgramData%\PCDetectiveX\Recovery` status, disabled real-host buttons, simulated transaction history + Undo Last / Restore Selected / Restore All sandbox, offline Emergency Recovery instructions). **Verified (gaming gate clear, non-admin, zero host writes):** `cargo fmt --check` PASS; `cargo clippy --offline --locked --all-targets -- -D warnings` PASS **0 warnings**; `tests/optimizer_gui_v7_phase4a_test.rs` **3 passed**; existing GUI/i18n regression suites (`arabic_translation_coverage_test` `6`, `game_perf_v6_test` `56`, `localization_bidi_v6_test` `8`, `tab_titles_test` `1`) **71 passed**; `recovery` **17 passed**; `optimizer` **28 passed**; `read_only.ps1` & `vm_scripts_guard.ps1` PASS; **7 live DX12 screenshots captured in isolated temp `PCDX_DATA_DIR` at `1280x800` and `2560x1440` (AR RTL + EN LTR) and visually inspected** (DX12 RAM **`151.9–159.0 MB`**, `LOCALAPPDATA\PCDetectiveX` `False`, host `visual.animation` unchanged `False`). See `docs/V7_PHASE4A_GUI.md`. **Next:** Execute mandatory disposable Windows 10/11 VM acceptance (`VM-01..VM-14`) via `scripts/v7_vm_acceptance_harness.ps1` before enabling any real Windows writes or adding new real-write adapters, or await explicit user direction for the next offline V7 milestone (e.g. profiles/export-import/benchmarking). |
| `2026-11-26 (+03:00)` | Antigravity | `feat/v7-detective-optimizer` / `47e9b521fadbf22259c54157a7456bcfb9e32ab4` | **Phase 4B Gaming Profiles & Safe Data-Only Export/Import completed and verified (GUI, read-only & simulation scope only; real Windows modifications remain disabled pending VM acceptance).** Zero new third-party dependencies (`Cargo.lock` diff `0` across all 3 manifests; Rust `1.94.1`). Implemented: (1) `optimizer/src/profiles.rs` (`ProfileLibrary`, `OptimizerProfile`, `ExportedProfileDocument`, `ProfileStore`, `analyze_compatibility`, `compare_profiles`, `export_profile_json`/`export_profile_to_path`, `parse_and_validate_import_json`/`parse_and_validate_import_file`): full CRUD (create, rename, edit descriptions & individual tweak states, duplicate, delete, AR/EN search), optional editable example profiles (`Competitive Gaming`, `Streaming & Gaming`, `Daily Use` — zero protected items, honest non-guarantee disclaimers, never auto-applied), read-only `BaselineSnapshot` capture from observed supported scan settings, side-by-side comparison, compatibility/protected/policy/unavailable/build-mismatch analysis, strict data-only versioned JSON export/import (`#[serde(deny_unknown_fields)]`, zero PII/credentials/DPAPI keys/recovery journals, pre-serde duplicate JSON key & duplicate entry rejection, hard rejection of commands/scripts/executables/arbitrary registry paths/unsupported schema & catalog versions/malformed JSON/files `> 128 KiB`, mandatory `ImportReview` gate, zero silent overwrite on collision), and versioned atomic storage (`optimizer_profiles.v1.json` reusing `pcdx_recovery::keystore::atomic_replace_file` via `MoveFileExW` write-through + non-destructive `.corrupt` backup quarantine); (2) `src/ui/screens_optimizer_profiles.rs` + `src/ui/screens_optimizer.rs` (`OptimizerSubView::Profiles` / `ملفات الألعاب` integrated in sidebar, toolbar & `--optimizer-view profiles`, native Arabic RTL right-to-left 2-column layout & shaped placeholders, English LTR, all **15** Detective tabs preserved). **Verified (gaming gate clear, non-admin, zero host writes):** `cargo fmt --check` (all 3 manifests) PASS; `cargo clippy --offline --locked --all-targets -- -D warnings` (all 3 manifests, `CARGO_INCREMENTAL=0`) PASS **0 warnings**; `optimizer` **35 passed** (`21` Phase 2 + `7` Phase 3 + `7` Phase 4B); `recovery` **17 passed**; `optimizer_gui_v7_phase4b_test` **2 passed**; `optimizer_gui_v7_phase4a_test` **3 passed**; localization/tab regression suites **15 passed**; `read_only.ps1` & `vm_scripts_guard.ps1` PASS; **4 live DX12 screenshots captured in isolated temp `PCDX_DATA_DIR` at `1280x800` & `2560x1440` (AR RTL + EN LTR) and visually inspected** (DX12 WS **`154.05–157.09 MB`**, Priv **`186.30–189.50 MB`**, `Exit=0`, host clean). See `docs/V7_PHASE4B_PROFILES.md`. **Next:** Provision an approved disposable Windows 10 (`22H2`) + Windows 11 (`24H2`/`26300`) VM to run mandatory `VM-01..VM-14` acceptance via `scripts/v7_vm_acceptance_harness.ps1` before enabling any live Windows writes, or await explicit user authorization for the next offline milestone (e.g., Phase 4C: Before & After Benchmarking bridge + Post-Tweak Health Check in simulation/read-only scope). |
| `2026-11-26 (+03:00)` | Antigravity | `feat/v7-detective-optimizer` / `4a0065eca0114fc565eef4db4afe71b0e434454d` | **Phase 4C Before & After Benchmark, Read-Only Post-Tweak Health Check & Native Windows Profile File Picker completed and verified (read-only, GUI & simulation scope; real Windows tweaks remain disabled pending VM acceptance).** Zero new third-party crates (`Cargo.lock` diff `0` across all 3 manifests; Rust `1.94.1`). Implemented: (1) `src/diagnostics/v7_benchmark.rs` + `src/ui/screens_optimizer_benchmark.rs` (`OptimizerSubView::Benchmark` / `قبل وبعد الأداء`): reuses PresentMon 2.6.0 `GameSessionStore` & canonical `FrameStatsSummary` metrics (Avg FPS, 1% Low, 0.1% Low, P50/P95/P99 frame times, stutters & stutters/min, CPU/GPU/RAM/VRAM, contextual-only background process count, optional ICMP latency/jitter/packet loss with failure honesty), records/discloses comparison conditions honestly, performs empirical A/A noise calibration (`2×SD`), repeated-run & paired A/B `t`-test analysis, classifies strictly into `MeasurableImprovement`/`MeasurableRegression`/`NoMeaningfulDifference`/`InsufficientEvidence`/`InvalidComparison`, blocks incompatible/corrupted/insufficient runs & never infers FPS gains from lower process count, renders `egui_plot` comparison bar charts, and persists baselines/annotations/history atomically in `optimizer_benchmarks.v1.json` with `.corrupt` quarantine; (2) `src/diagnostics/v7_health_check.rs` + `src/ui/screens_optimizer_health.rs` (`OptimizerSubView::HealthCheck` / `فحص السلامة`): 100% read-only single-shot worker inspecting all 8 domains (Network, Audio endpoints & services, GPU & driver, Essential Windows services via SCM, Critical Event Log findings, Pending Restart registry keys, 145 Optimizer targets, and Recovery/System Restore readiness), baseline comparison distinguishing `PreExistingIssue` vs `NewlyObservedRegression` & new vs pre-existing critical events with bilingual non-causality notice, zero auto-repair/auto-rollback, atomic `optimizer_health_history.v1.json`; (3) `src/windows/file_dialog.rs` + `src/ui/screens_optimizer_profiles.rs`: native Win32 `comdlg32` `GetOpenFileNameW`/`GetSaveFileNameW` (`OFN_NOCHANGEDIR`) file picker with `ProfileFileDialogProvider` + `MockFileDialogProvider`, preserving all Phase 4B security validation and mandatory explicit `ImportReview` gate (zero auto-load/execution); (4) all **15** existing Detective diagnostic tabs preserved untouched. **Verified (gaming gate clear, non-admin, zero host writes):** `cargo fmt --check` (all 3 manifests) PASS; `cargo clippy --offline --locked --all-targets -- -D warnings` (all 3 manifests, `CARGO_INCREMENTAL=0`) PASS **0 warnings**; `optimizer_v7_phase4c_test` **7 passed**; `optimizer_gui_v7_phase4b_test` **2 passed**; `optimizer_gui_v7_phase4a_test` **3 passed**; `game_perf_v6_test` **56 passed**; localization/tab regressions **15 passed**; `optimizer` **35 passed**; `recovery` **17 passed**; `read_only.ps1` & `vm_scripts_guard.ps1` PASS; **5 live DX12 screenshots captured & visually inspected (`1280x800` & `2560x1440`, AR RTL + EN LTR)**; **30s sustained idle DX12 overhead (`6×5s`, `10s` warmup, 32 logical cores): Avg Normalized CPU `0.117%` (max `0.263%`), Working Set `153.99 MB` avg (`154.14 MB` max), Private Bytes `185.85 MB` avg (`186.00 MB` max), `57` threads, `968` handles, `Exit=0`**. See `docs/V7_PHASE4C_BENCHMARK_AND_HEALTH.md`. **Exact Next Task:** Provision clean disposable Windows 10 (`22H2`) + Windows 11 (`24H2`/`26300`) VMs and execute mandatory `VM-01..VM-14` acceptance via `scripts/v7_vm_acceptance_harness.ps1` before enabling any real Windows writes or adding new real-write adapters (do not start another milestone without explicit user approval). |
| `2026-11-26 (+03:00)` | Antigravity | `feat/v7-detective-optimizer` / `8952ec51e8818aaf4fefe3529aac6c069e66b342` | **Phase 5A Real Windows Acceptance Preparation checkpoint (GAMING SAFETY MODE ACTIVE — `ROB RUN` + `Easy Anti-Cheat` running; zero compilation/Clippy/tests executed!).** Zero new dependencies (`Cargo.lock` diff `0` across all 3 manifests; Rust `1.94.1`), zero host OS/BIOS/hypervisor changes, zero new real-write adapters enabled. Completed: (1) **Read-only host VM readiness audit** (`docs/V7_PHASE5A_VM_READINESS_AND_SECURITY.md`): `i9-14900KF` (24C/32T, 31.76 GB RAM, 1,508.99 GB free on `C:`, Win11 Pro `26300`) supports Intel VT-x + SLAT/EPT, **but `VirtualizationFirmwareEnabled=False` in ASUS PRIME B760-PLUS BIOS 1825**, `HypervisorPresent=False`, `VBS_Status=0`, `0` VM tools installed, `0` Windows ISOs found; recommended **VMware Workstation Pro (free for personal use) + BIOS Intel VT-x ONLY** (keeping host Hyper-V/VBS OFF for 0% gaming/anti-cheat impact) with Hyper-V as Alternative B; (2) **Remaining Phase 3B security prerequisites**: OS-verified parent process inspection via `ntdll!NtQueryInformationProcess(ProcessBasicInformation)` (anti-cheat friendly, zero system-wide enumeration) + `GetProcessTimes` anti-PID-reuse check + parent CNG SHA-256 + `ParentProcessAuthPolicy` + HMAC-SHA256 `WorkerRequestEnvelope` (`optimizer/src/worker.rs`), `--stdin` zero-temp-file + anti-symlink validation (`optimizer/src/bin/pcdx_worker.rs`), `inspect-v2` & VM-locked `verify-v2-dpapi --confirm-vm-dpapi` (`recovery/src/main.rs`), plus regression test in `optimizer/tests/phase3.rs`; (3) **Benchmark statistical integrity** (`src/diagnostics/v7_benchmark.rs`, `src/ui/screens_optimizer_benchmark.rs`, `tests/optimizer_v7_phase4c_test.rs`): metric-specific sample sufficiency (`0.1% Low >= 5,000 frames / 45s`, `1% Low/P95/P99/stutter >= 1,000 / 30s`, `Avg/P50 >= 300 / 15s`, `MetricOutcome::InsufficientSamples`), strict single-run & unpaired blocking (never declares `MeasurableImprovement` unless `VerifiedPairedMultiRun` with `n_a == n_b >= 2`), and critical vs advisory metadata separation (`ConditionVerificationStatus::MissingCriticalMetadata` never treated as verified matching); (4) **Honest `VM-01..VM-14` harness upgrade & isolated package**: upgraded `scripts/v7_vm_acceptance_harness.ps1` with explicit `execution_kind`, real automated checks (`VM-01`, `VM-02` + `%TEMP%` reject, `VM-04`, `VM-05` cooldown without bypass, `VM-11`, `VM-12` post-power-cut, `VM-13` Safe Mode, `VM-14` `UninstallPreserveVerify`) and assembled `dist/V7_VM_ACCEPTANCE_PACKAGE/` (`bin/`, `scripts/`, `SHA256SUMS.txt`, `PACKAGE_MANIFEST.json` flagging `rebuild_required_after_gaming=true`, `VM_ACCEPTANCE_RUNBOOK_W10_W11.md`); (5) **145-entry real-write adapter expansion roadmap** (`docs/V7_PHASE5A_ADAPTER_ROADMAP.md`): individual review of all 145 entries (`1` Wave 0 + `7` Wave 1 + `30` Wave 2 + `8` Wave 3 + `37` Read-Only + `62` Excluded Protected; zero new adapters implemented). **Lightweight checks executed & passed:** `vm_scripts_guard.ps1` PASS, `read_only.ps1` PASS, `cargo fmt -- --check` (all 3 manifests) PASS, `git diff --check` PASS. **STRICTLY DEFERRED (NOT YET EXECUTED UNDER GAMING SAFETY MODE):** `cargo clippy --offline --locked --all-targets -- -D warnings` (all 3 manifests), `cargo test --release --locked` (recovery, optimizer, root including 2 new Phase 5A tests), `cargo build --release` (all 4 binaries), and refreshing `dist/V7_VM_ACCEPTANCE_PACKAGE/bin/` + `SHA256SUMS.txt`. **Exact Next Task:** Wait for user confirmation that gaming (`ROB RUN` / EAC) has ended -> verify post-gaming safety gate clear -> run full Rust 1.94.1 compile, zero-warning Clippy, full Phase 5A test verification, and refresh `dist/V7_VM_ACCEPTANCE_PACKAGE/bin/` -> await separate explicit user authorization before enabling BIOS VT-x or setting up the disposable Win10/Win11 VMs. |
| `2026-11-26 (+03:00)` | Antigravity | `feat/v7-detective-optimizer` / `8439fb1071074e3216cdc0e6edbc9c1c891d7ff5` | **Phase 5A Post-Gaming Validation, HMAC Trust-Boundary & OS SMBIOS VM Gate Hardening (PARTIAL — BLOCKED BY WINDOWS SMART APP CONTROL ENFORCED MODE).** Confirmed post-gaming safety gate CLEAR (`POST_GAMING_GATE_CLEAR`). Fixed `recovery/src/main.rs` `?` error-conversion bug and doc-comment lints, hardened `optimizer/src/worker.rs` (`verify_authenticated_request_envelope`: rejects all-zero `channel_key`, forbids `channel_key == recovery_master_key`, and atomically enforces `authorize_os_caller_with_parent_policy`), and added read-only kernel SMBIOS hardware VM gate (`recovery/src/keystore.rs`: `detect_disposable_vm_hardware_readonly()` reading `HKLM\HARDWARE\DESCRIPTION\System\BIOS` + `WindowsDpapiProvider::for_verified_disposable_vm()`) wired into `pcdx-emergency-recovery verify-v2-dpapi` so caller-controlled CLI flags/env vars alone can NEVER unlock DPAPI on a bare-metal host. **Verified PASS:** `cargo clippy --manifest-path recovery/Cargo.toml --offline --locked --all-targets -- -D warnings` (Exit `0`, 0 warnings); `cargo clippy --manifest-path optimizer/Cargo.toml --offline --locked --all-targets -- -D warnings` (Exit `0`, 0 warnings); `optimizer` release test compilation (`5.19s`, 0 errors); `vm_scripts_guard.ps1` & `read_only.ps1` PASS; `git diff --check` PASS; `Cargo.lock` diff `0`; zero host OS/security changes. **BLOCKED BY HOST OS (`VerifiedAndReputablePolicyState = 1`, `os error 4551`, CodeIntegrity Event IDs `3118`/`3077`/`3033`):** Windows Smart App Control automatically transitioned from Evaluation (`2`) to **Enforced Mode**, blocking `cargo-fmt`, unsigned Rust proc-macro DLLs (`serde_derive`, `zerofrom_derive`, `displaydoc`), and executing freshly built unsigned test/release executables (`phase2`/`phase3`/`pcdx_optimizer_worker`). Consequently, root `pc-detective-x` Clippy/compilation/tests, executing Release tests, rebuilding all 4 Release EXEs, and refreshing `dist/V7_VM_ACCEPTANCE_PACKAGE/bin/` are **BLOCKED** (not bypassed per strict security policy). **Exact Next Task:** User decides how to resolve Windows Smart App Control (manually disable in Windows Security — irreversible without OS reset — OR build/test inside a dedicated Dev VM/WSL), then re-run full fmt/Clippy/Release tests across all 3 crates, rebuild all 4 Release EXEs, refresh `dist/V7_VM_ACCEPTANCE_PACKAGE/` (`bin/` + `SHA256SUMS.txt`), and proceed with user-approved Win10/Win11 VM provisioning for `VM-01..VM-14`. |
| 2026-11-26 (+03:00) | Codex | feat/v7-detective-optimizer, after c77efd94aaf439014c43ee242219ecf0aa23ae9a | Hyper-V preparation reviewed and hardened. Four PowerShell ASTs and three mocked guest identity checks passed. Previous ISO hash matches Microsoft English x64. Gaming assumed active; no provisioning, Windows setup, builds or guest acceptance executed. Next: after explicit gaming clearance and provisioning approval, follow docs/V7_HYPERV_WIN11_TEST_VM_RUNBOOK.md from Step 1. Preserve all host protections. |
