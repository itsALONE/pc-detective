# PC DETECTIVE X V5.0 — Full System Safety & Code-Path Audit

This document records the complete code-path safety audit completed prior to the V5.0 release.

## 1. Mandatory Requirements Compliance Summary

| # | Requirement | Status | Verified Implementation & Evidence |
| :--- | :--- | :---: | :--- |
| 1 | Never modify BIOS, UEFI, firmware, CPU/GPU voltages, fan curves, RAM timings, XMP, or overclocking profiles | Verified | Zero firmware/MSR/UEFI/voltage/fan write APIs in `src/`. `query_motherboard_and_bios` ([`src/windows/mod.rs`](src/windows/mod.rs)) opens `HKLM\HARDWARE\DESCRIPTION\System\BIOS` strictly with `KEY_READ`. `nvml-wrapper` calls read-only query APIs only. |
| 2 | Never install or load kernel-mode drivers automatically | Verified | Zero `.sys` drivers, zero `CreateService`/`OpenSCManager` calls. CPU core MSR sensors unavailable without a ring-0 driver are honestly labeled `SensorAvailability::KernelDriverRequired` ([`src/collectors/mod.rs`](src/collectors/mod.rs)). |
| 3 | Never modify Windows services, startup entries, registry settings, system policies, or crash dumps without explicit consent | Verified | Zero Windows service/policy/dump modifications. The sole registry write path is per-user `HKCU\...\Run` ([`src/windows/startup_tray.rs`](src/windows/startup_tray.rs)), off by default (`start_with_windows = false`), disabled in Safe Mode, and gated behind a two-step UI confirmation panel showing the exact key and action before writing ([`src/app.rs`](src/app.rs)). |
| 4 | Never perform destructive hardware tests, forced shutdowns, crashes, or uncontrolled stress tests | Verified | Zero load generators, allocator bombs, disk write tests, or Windows power/shutdown APIs exist in `src/`. |
| 5 | Use documented Windows APIs and read-only hardware queries wherever possible | Verified | Uses documented Win32 APIs (`GetPerformanceInfo`, `GetTokenInformation`, `EvtQuery`/`EvtNext`/`EvtRender`, `GetProcessTimes`, `K32GetProcessMemoryInfo`, `CreateDXGIFactory1`/`IDXGIAdapter3`, `CredReadW`/`CredWriteW`, `RegOpenKeyExW`, read-only storage `DeviceIoControl`) plus `sysinfo` and read-only `nvml-wrapper`. |
| 6 | Treat storage devices as read-only diagnostic targets | Verified | [`src/windows/storage_io.rs`](src/windows/storage_io.rs) opens drives with `desired_access = 0`, `SHARE_READ_WRITE`, `OPEN_EXISTING`, issuing only `IOCTL_STORAGE_GET_DEVICE_NUMBER`, `IOCTL_STORAGE_QUERY_PROPERTY`, and `IOCTL_STORAGE_PREDICT_FAILURE`. Zero write/format/SMART self-test IOCTLs. |
| 7 | Dedicated app data directory, bounded storage retention, avoid unnecessary disk writes | Verified | Uses `%LOCALAPPDATA%\PCDetectiveX` (overridable explicitly via `PCDX_DATA_DIR`). `eframe` UI state is directed to `<app_data_dir>/eframe_ui.ron` ([`src/main.rs`](src/main.rs)). `redb` batch writes flush on schedule and prune keys beyond `retention_hours.clamp(1, 720)`; `blackbox_recovered_v1` caps at 2,000 rows; `blackbox_flight.ring` is a fixed 4 MiB mmap ring; `settings.json` writes atomically via temp+rename only when changed ([`src/app.rs`](src/app.rs), [`src/settings/mod.rs`](src/settings/mod.rs)). |
| 8 | Keep administrative elevation optional; explain why each privileged operation is necessary | Verified | Runs standard user (`asInvoker`), zero auto-elevation manifests or `RunAs` relaunches. Permission denials (`ERROR_ACCESS_DENIED`) return `SensorAvailability::AdminPrivilegeRequired` ([`src/windows/mod.rs`](src/windows/mod.rs), [`src/windows/storage_io.rs`](src/windows/storage_io.rs)). UI Command Center & Settings explain why elevated/protected process `PrivateUsage` and controller SMART IOCTLs may require optional Admin privileges. |
| 9 | Timeouts, cancellation, error recovery, and bounded resource usage for all collectors | Verified | Worker uses bounded channels (`frame_tx(64)`, `cmd_tx(8)`, etc.), `pending_db_frames` capped at 256, per-process RAM history capped at `MAX_PROCESS_MEMORY_SAMPLES = 600` (20-min timestamp window), `EvtQuery` bounded by wall-clock timeout (3–4 s), max record scan cap, and `AtomicBool` cancellation ([`src/windows/mod.rs`](src/windows/mod.rs)), deep scans single-flight guarded & cancellable ([`src/collectors/mod.rs`](src/collectors/mod.rs)), storage IOCTLs cached per physical disk, filtered to `HDD|SSD`, capped at 16 volumes & 1,500 ms budget, AI requests capped at 30 s + zero redirects + cancellable ([`src/ai/mod.rs`](src/ai/mod.rs)). |
| 10 | Never disable Windows Defender, AV, driver signature enforcement, Secure Boot, or Windows security features | Verified | Zero calls or commands touching Defender, `bcdedit`, Windows Security Center, or policies anywhere in the repository. |
| 11 | Optional PresentMon or background-service integration must be opt-in and never silently install software | Verified | `presentmon_import_enabled` defaults to `false` (explicit opt-in in Settings, disabled in Safe Mode), reads only user-placed CSVs <= 20 MB (`imports/presentmon.csv`), never bundles/installs binaries or live ETW sessions. `minimize_to_tray_on_close` and `start_with_windows` default to `false`. |
| 12 | All crash-recovery tests use isolated test processes and temp directories; never crash/reboot host OS | Verified | [`tests/blackbox_test.rs`](tests/blackbox_test.rs) spawns isolated child test executables writing to `std::env::temp_dir()` and exits via `std::process::exit`. |
| 13 | Provide Safe Mode (unprivileged, read-only telemetry; disables optional invasive integrations) | Verified | Triggered via `--safe-mode` / `--safe` CLI args, `PCDX_SAFE_MODE=1` env var, or UI toggle. Disables cross-process `OpenProcess(PROCESS_VM_READ)` handles, raw `\\.\PhysicalDriveN` IOCTLs, NVML vendor library loading (`nvml.dll`), all AI network requests (local & remote HTTPS), Credential Manager token saves, PresentMon CSV import, background tray residence, HKCU startup registry writes, and `explorer.exe` child launches. Unavailable metrics report `SensorAvailability::DisabledBySafeMode`. |
| 14 | Audit all code paths capable of changing system state and document them | Verified | Complete inventory documented in Section 2 below. |
| 15 | If a feature cannot be implemented safely, mark unavailable instead of bypassing Windows protections | Verified | `SensorAvailability` distinguishes `AdminPrivilegeRequired`, `PermissionRequired`, `KernelDriverRequired`, `UnsupportedFirmwareInterface`, `UnsupportedByHardware`, `TemporarilyUnavailable`, `ApiUnavailable`, and `DisabledBySafeMode`. |

---

## 2. Inventory of Code Paths Capable of Modifying State

Every code path in `src/` that performs any write (filesystem, registry, credential store, network, or child process) is listed below:

1. **Per-User Windows Autostart Registry (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run\PCDetectiveX`)**
   - File: [`src/windows/startup_tray.rs`](src/windows/startup_tray.rs) (`set_start_with_windows_with_guard`)
   - Default State: **OFF** (`AppSettings::start_with_windows = false`).
   - Trigger: Only executed after user toggles the Settings checkbox **and** clicks `"Confirm Registry Change"` in the explicit consent panel ([`src/app.rs`](src/app.rs)).
   - Safe Mode: Strictly blocked (`Err(...)` returned; UI control disabled). Disabling uses `RegOpenKeyExW` and returns `Ok(())` without creating a key if absent.

2. **Windows Credential Manager (`CredWriteW` target `"PCDetectiveX/AI_API_TOKEN"`)**
   - File: [`src/windows/credentials.rs`](src/windows/credentials.rs) (`save_api_token`)
   - Default State: No automatic writes; credentials are never stored in `settings.json`.
   - Trigger: Only on explicit click of `"Save Token Securely"` in Settings.
   - Safe Mode: UI button disabled while Safe Mode is active.

3. **Outbound AI HTTP/HTTPS Requests (`ureq`, 30 s timeout, 0 redirects)**
   - File: [`src/ai/mod.rs`](src/ai/mod.rs) (`request_explanation_checked`)
   - Default State: **OFF** (`ai_assistant_enabled = false`, `allow_remote_ai = false`, endpoint defaults to loopback `http://127.0.0.1:11434/api/generate`).
   - Trigger: Only when user explicitly enables AI, types a prompt, and clicks `"Ask AI"`. Remote HTTPS requires separate explicit opt-in (`allow_remote_ai = true`). Userinfo URLs (`localhost@evil`) and HTTP redirects are rejected.
   - Safe Mode: Completely blocked inside both UI and `request_explanation_checked`.

4. **Application Local Storage (`%LOCALAPPDATA%\PCDetectiveX` or explicit `PCDX_DATA_DIR`)**
   - `telemetry.redb`: [`src/storage/mod.rs`](src/storage/mod.rs) — batches frames and enforces `retention_hours.clamp(1, 720)` pruning plus 2,000-row cap on `blackbox_recovered_v1`.
   - `blackbox_flight.ring`: [`src/storage/blackbox.rs`](src/storage/blackbox.rs) — fixed 4 MiB (4,194,304 B) memory-mapped circular journal.
   - `settings.json`: [`src/settings/mod.rs`](src/settings/mod.rs) — atomic write (`settings.json.tmp` -> `settings.json`), skipped on exit when unchanged ([`src/app.rs`](src/app.rs)).
   - `eframe_ui.ron`: [`src/main.rs`](src/main.rs) — window layout persisted inside `app_data_directory()` rather than a separate global folder.

5. **User-Initiated Forensic Report Exports (`%LOCALAPPDATA%\PCDetectiveX\reports`)**
   - File: [`src/reports/mod.rs`](src/reports/mod.rs) (`export_json_report`, `export_html_report`, `export_csv_telemetry`)
   - Trigger: Explicit clicks on `"Export JSON/HTML/CSV"` in Tab 13. `redact_pii_on_export` defaults to `true` (redacts hostname, `event_data`, and process lists).

6. **Child Process Launch (`explorer.exe <reports_dir>`)**
   - File: [`src/app.rs`](src/app.rs) (`render_report_center`)
   - Trigger: Explicit click on `"Open Reports Folder"`.
   - Safe Mode: Disabled in Safe Mode (displays reports directory path in status banner instead of spawning `explorer.exe`).
