# PC DETECTIVE X — Autonomous Full Project Audit Report

**Audit Date:** 2026-11-17  
**Workspace Audited:** `C:\Users\iitsa\Downloads\pc-detective-x`  
**Audit Folder:** `C:\Users\iitsa\Downloads\pc-detective-x\PC_DETECTIVE_X_FULL_AUDIT`  
**Packaged Target Inspected:** `dist\PCDetectiveX_V6141\pc-detective-x.exe` (`13,784,576` bytes, built `2026-11-16 23:08:49`)  
**Safety Policy Observed:** Zero modifications made to `src/`, `tests/`, `Cargo.toml`, host registry, kernel drivers, security settings, BIOS/UEFI, or `%LOCALAPPDATA%\PCDetectiveX\data`. All live runs used isolated `PCDX_DATA_DIR` sandboxes with strict `10s` per-launch process timeouts after resolving an initial startup-lock stall.

---

## 1. Current Project State

- **Identity & Build Metadata (`Cargo.toml`):** Package `pc-detective-x` v`3.0.0` (application UX/feature lineage through `V6.14.1`), Rust Edition `2021`, compiled with `rustc 1.94.1` / `cargo 1.94.1`.
- **Native Stack:** 100% native Windows Rust desktop architecture (`eframe 0.29.1`, `egui 0.29.1`, `egui_plot 0.29.0` on `wgpu`/Vulkan+GL, `sysinfo 0.32.0`, `nvml-wrapper 0.10.0`, `redb 2.1.4`, `ar-reshaper 1.5`, `windows 0.58.0`, `ureq`, `memmap2`, `quick-xml`, `chrono`).
- **Source Footprint (`Source_Inspection/source_inventory.txt`):**
  - `src/`: `33` `.rs` files, **`49,291`** total lines (largest files: `src\ui\screens_game.rs` `10,713` lines, `src\diagnostics\game_perf.rs` `8,649` lines, `src\app.rs` `8,467` lines, `src\storage\game_sessions.rs` `3,521` lines, `src\diagnostics\stutter_evidence.rs` `3,193` lines, `src\ui\screens_game_history.rs` `2,997` lines, `src\ui\rtl.rs` `2,241` lines).
  - `tests/`: `24` integration test files, **`18,931`** total lines.
- **Version Control Status:** `.git` directory is **not present** (`Test-Path .git` = `False`); no VCS history tracking exists inside `C:\Users\iitsa\Downloads\pc-detective-x`. Multiple portable snapshots exist under `dist\` (`PCDetectiveX_V691` through `PCDetectiveX_V6141`).
- **Static & Automated Verification (`Test_Results/`):**
  - `cargo fmt --all -- --check`: **PASS** (exit code `0`)
  - `cargo check --all-targets`: **PASS** (exit code `0`)
  - `cargo clippy --all-targets`: **PASS** (`0` warnings, exit code `0`)
  - `cargo test --release`: **184 passed, 0 failed, 0 ignored** across unit + integration suites (`cargo_test_release.txt`).
- **Live Workstation State Observed (`AppData/Local/PCDetectiveX/data`):**
  - Host: `Windows 11 (26200)`, Motherboard `ASUSTeK COMPUTER INC. PRIME B760-PLUS (BIOS 1825)`, CPU `Intel(R) Core(TM) i9-14900KF` (24C/32T), GPU `NVIDIA GeForce RTX 4070 Ti SUPER` (16 GB VRAM, NVML active), RAM `31.8 GB` (`97.8%–98.5%` used during audit due to active workloads including `VirtualBoxVM.exe` and `ROB RUN.exe`), Disk `KINGSTON SNV2S2000G (C:)` (`1861 GB`, `85.8%` used, `47°C`).
  - Existing real user archive: `13` saved game sessions (`75.36 / 500 MiB`, `0 pinned`, `"Auto-cleanup: On (72h)"`) covering `cod.exe`, `Overwatch.exe`, `ROB RUN.exe`, and `start_protected_game.exe`.

---

## 2. All Pages Inspected

All `15` primary navigation tabs (`ScreenTab::all()`) and all `8` Games & FPS Detective subpages (`GameSubPage::ALL`) were launched under timeout-bounded (`<=10s` per launch), isolated `PCDX_DATA_DIR` environments (`1440x920`), captured, and visually inspected across **English Advanced View**, **English Simple View**, **Arabic RTL mode**, **Live Host (`ROB RUN.exe`)**, and **Smart Auto active badges (`PCDX_DEMO_SMART_AUTO` + full `settings.json` live auto-attach)**.

| Tab / Subpage | Modes Inspected | Observed Runtime Status & Notes |
|---|---|---|
| **1. Command Center** | EN Adv, EN Simple, AR RTL | Renders workstation hardware identity, 4 radial gauges (CPU/GPU/RAM/Disk), severity pills, and diagnostic interpretation. **Note:** Health summary text says *"critical thermal, memory, or crash signals"* even when only memory pressure is critical and GPU temp is `55°C`. Sidebar item `15.` truncates `"Detective"` -> `"Det"`. |
| **2. Live Hardware Monitor** | EN Adv, EN Simple, AR RTL | Renders live plot, time-range toggles (`1 Min / 5 Min / 15 Min / All`), series checkboxes, and auto-scroll. Honors gaps truthfully when sampling starts. |
| **3. CPU Detective** | EN Adv | Shows CPU load gauge (`34.7%`), clock (`3.20 GHz`), peak thread (`76.2%`), honest `KernelDriverRequired` thermal gauge, and 32 logical processor load bars. **Visual bug:** High-load bars (`T#08`, `T#10`, `T#12`) obscure/lose readable percentage text inside solid cyan fill. |
| **4. GPU Detective** | EN Adv, AR RTL | Displays RTX 4070 Ti SUPER utilization (`91–93%`), temp (`54–56°C`), board power (`~231 W`), clock (`2850 MHz`), system VRAM (`~5.3/16.0 GB`), and mirrored RTL gauges in Arabic. Notes `DXGI Process VRAM (Self): OS API Unavailable`. |
| **5. RAM Detective** | EN Adv | Shows Physical RAM (`97.9%`, `Severe Pressure Candidate`), System Commit (`77.6%`), Standby Cache (`OS API Unavailable`), and sortable per-process table (`WorkingSet`, `PrivateCommit`, `OLS Growth`, `R²`, `Admin Elevation Optional` on `MsMpEng.exe` / `Taskmgr.exe`). |
| **6. SSD & Storage Health** | EN Adv, EN Simple, AR RTL | Displays volume usage (`85.8%`), read/write MB/s, SMART temp (`47°C`), `SMART Status Unavailable`, and safety disclaimer explaining NVMe vendor wear telemetry is never fabricated. |
| **7. Freeze & Crash Detective** | EN Adv | Shows BlackBox 4 MiB mmap ring (`ACTIVE`), `redb` DB status, and structured incident list (`Kernel-Power 41` entries on `2026-11-05`/`11-07`, live RAM exhaustion on `2026-11-17`) with 4 collapsible evidence sections. |
| **8. Windows Event Analyzer** | EN Adv, AR RTL | Filters System/Application channels via `EVENT_QUERY_XPATH`. Startup loaded `47` events (`17` errors/crit); hosts `17 System + 100 Application = 117` after manual refresh due to `100`-per-channel cap. Reveals real host `WER 1001 BEX64 (pc-detective-x.exe)` and `LiveKernelEvent (193)` entries. |
| **9. Process Explorer** | EN Adv | Shows `36` live processes, normalized CPU %, Working Set, Private Bytes (`Admin Elevation Optional` for protected processes), Disk R/W KB/s, sort/filter controls. |
| **10. Bottleneck Analyzer** | EN Adv | Multi-signal indicator strip (`Total CPU`, `Peak Thread`, `GPU Core`, `System Commit`) accurately identifies `GPU Bound` (`96%`) with scientific note distinguishing utilization from micro-stutter. |
| **11. Historical Timeline** | EN Adv | Renders linked synchronized charts (CPU %, GPU %, RAM MB, Commit MB, Storage MB/s) across configurable time windows; in Simple View sidebar labels this as `"Session History"` (can confuse users vs Game History). |
| **12. AI Diagnostic Assistant** | EN Adv | Cleanly defaults to **Opt-In Disabled (Offline)**; shows local-only warning without making network requests. |
| **13. Professional Report Center** | EN Adv, AR RTL | Shows PII Redaction toggle ON (`[REDACTED-HOST]`), JSON/HTML/CSV export triggers, and report metadata preview (`Findings: 4`, `Events: 47`, `Frames: 1`). *Live OS click export untested interactively; backend verified via unit/integration tests.* |
| **14. Settings & Performance** | EN Adv, EN Simple, AR RTL | Exposes Simple/Advanced mode, `ECO / BALANCED / DEEP`, UI scale (`85%–125%`), Safe Mode, PresentMon CSV/Live/Smart Auto toggles, thresholds, storage retention (`72h`, `500 MiB`, `20` sessions), and isolated temp/AppData path readout. |
| **15.1 Game Selection** | EN Adv, EN Simple, Live Smart Auto (`ROB RUN.exe`) | Filters non-system heavy apps (`VirtualBoxVM.exe`, `ROB RUN.exe`, `start_protected_game.exe`, `language_server.exe`); live Smart Auto test with full valid `settings.json` auto-detected and attached `ROB RUN.exe (PID 32020)` automatically (`AUTO MONITORING`, `GAME DETECTED`, `STARTING CAPTURE`, `ACTIVE SESSION (TRACKING)`). |
| **15.2 Live FPS Monitor** | EN Adv, EN Simple, AR RTL, Live Host (`capture_window.ps1`), Smart Auto EN/AR | Displays Current/Avg FPS, canonical `1% Low` / `0.1% Low` / `P99` / `Worst ms`, confirmed stutters, plain-language Diagnostic Interpretation, FPS/frame-time plot, and PresentMon `2.6.0 — Ready` status. |
| **15.3 Gameplay & Stutters** | EN Adv, EN Simple, AR RTL | Shows scope selector (`Focused Gameplay Only` / `Manual` / `Full` / `Compare All`), Smart Stutter Explanation, top hardware correlation candidate (`Storage I/O`), and Focus-Aware breakdown table. |
| **15.4 Hardware Correlation** | EN Adv | Displays multi-axis synchronized hardware charts (`CPU/Game CPU`, `GPU/Temp/VRAM`, `RAM/Commit`, `Process Disk I/O MB/s`) with event markers. |
| **15.5 Crash & Freeze Analysis** | EN Adv | Shows Crash/Hang classification (`Live monitoring active — no incident`), Event-Log Search Scope, and Before/During/After Manual Telemetry Snapshot (`After (+2s..+15s)` displays `No Samples Yet` when centered on latest frame). |
| **15.6 Session Summary & Reports** | EN Adv | Summarizes Focused FPS, Stutters, Excluded Bg/Alt+Tab time, GPU Temp, System RAM, VRAM, and Export Game Performance Report action. |
| **15.7 Saved Sessions (History)** | EN Adv, EN Simple, AR RTL | Displays real cloned archive (`75.36 / 500 MiB`, `13/20 sessions`, `0 pinned`, `Auto-cleanup: On (72h)`), `ROB RUN.exe`, `start_protected_game.exe`, `Overwatch.exe`, `cod.exe`, Search, Pin filter, and EN/AR Compare action rows. |
| **15.8 Compare Sessions** | EN Adv, AR RTL | Side-by-side Scope-matched comparison of `cod.exe` Baseline vs Comparison, verdict summary, delta %, and Arabic RTL metric breakdown table. |

---

## 3. Screenshot Inventory

**Total Screenshots Captured:** `45` PNG files in `C:\Users\iitsa\Downloads\pc-detective-x\PC_DETECTIVE_X_FULL_AUDIT\Screenshots\` (at `1440x920`). All primary visual claims above were verified directly via image inspection (`34` screenshots opened directly, all `45` verified present on disk with non-zero PNG payloads).

- **Live Host & Smart Auto Verification (`4` files):**
  - `live_host_15_2_robrun_en.png` (`303,180` B) — Captured via `scripts/capture_window.ps1` (`PrintWindow` HWND `6816074`) showing real host Tab 15.2 (`PresentMon 2.6.0 — Ready`).
  - `smart_auto_live_robrun_select_en.png` (`300,016` B) — Live host auto-detection & auto-attach to running `ROB RUN.exe (PID 32020)` with full `settings.json`.
  - `smart_auto_en_adv.png` (`341,275` B) — EN Advanced Smart Auto indicators (`AUTO MONITORING`, `GAME DETECTED`, `ANOMALY DETECTED`, `SESSION SAVED`).
  - `smart_auto_ar_rtl.png` (`318,743` B) — Arabic RTL Smart Auto indicators (`مراقبة تلقائية نشطة`, `تم اكتشاف لعبة`, `تم رصد خلل بالأداء`, `تم حفظ الجلسة`).
- **English Advanced View — Tabs 1–14 & Tab 15 Subpages 1–8 (`22` files):**
  `01_command_center_en_adv.png` through `14_settings_en_adv.png`, `15_1_game_selection_en_adv.png`, `15_2_live_fps_en_adv.png`, `15_3_stutters_en_adv.png`, `15_4_hw_corr_en_adv.png`, `15_5_game_crash_en_adv.png`, `15_6_session_summary_en_adv.png`, `15_7_saved_sessions_en_adv.png`, `15_8_compare_sessions_en_adv.png`.
- **English Simple View (`8` files):**
  `simple_01_command_center_en.png`, `simple_02_live_monitor_en.png`, `simple_06_ssd_storage_en.png`, `simple_14_settings_en.png`, `simple_15_1_game_sel_en.png`, `simple_15_2_live_fps_en.png`, `simple_15_3_stutters_en.png`, `simple_15_7_history_en.png`.
- **Arabic RTL Mode (`11` files):**
  `ar_01_command_center_rtl.png`, `ar_02_live_monitor_rtl.png`, `ar_04_gpu_detective_rtl.png`, `ar_06_ssd_storage_rtl.png`, `ar_08_event_analyzer_rtl.png`, `ar_13_reports_rtl.png`, `ar_14_settings_rtl.png`, `ar_15_2_live_fps_rtl.png`, `ar_15_3_stutters_rtl.png`, `ar_15_7_history_rtl.png`, `ar_15_8_compare_rtl.png`.

---

## 4. Features Verified Working

1. **Core Hardware & OS Collectors (`collectors/mod.rs`, `windows/mod.rs`, `cpu_normalization_test`, `diagnostics_test`):**
   - Accurate logical-core-normalized CPU %, per-thread utilization grid (32 threads on i9-14900KF), clock frequency, NVIDIA NVML utilization/temp/power/clock & DXGI VRAM total/used, Win32 commit charge vs physical RAM pressure (`memory_pressure_test`: 5/5 passed), process OLS leak trend estimation, and PDH disk latency sampling (`lib.rs`: 3/3 passed).
2. **PresentMon 2.6.0 Validation & Canonical Metrics (`game_perf.rs`, `accuracy_consistency_v612_test`):**
   - Official bundled `PresentMon-2.6.0-x64.exe` validates without drivers or hooks (`--process_id`, `--output_stdout`, `--terminate_on_proc_exit`), computes unified canonical `1% Low`, `0.1% Low`, percentiles, and stutter episodes identically across live UI, saved `.pcdxs` archives, and A/B Compare (`4/4` tests passed in `accuracy_consistency_v612_test`).
3. **Smart Automatic Game Monitoring V6.11 / V6.14.1 (`smart_auto_monitoring_v611_test`, `smart_auto_v6141_test`, Live `ROB RUN.exe` Run):**
   - Verified `14/14` Smart Auto tests passed AND verified live on this workstation against running `ROB RUN.exe (PID 32020)` (`smart_auto_live_robrun_select_en.png`): ignores desktop apps/launchers/browsers, supports executables with spaces (`ROB RUN.exe`), prevents duplicate sessions, maintains manual Stop Capture pause per run without breaking subsequent new runs or PID reuse, and preserves real historical `.pcdxs` runs in `%LOCALAPPDATA%\PCDetectiveX\data\game_sessions` (e.g., `220.1 FPS` avg, `13,134` focused frames).
4. **BlackBox Crash Recovery & Telemetry Persistence (`blackbox_test`, `storage/blackbox.rs`, `storage/mod.rs`):**
   - 4 MiB fixed memory-mapped ring journal (`blackbox_flight.ring`) + `redb` batched telemetry storage with bounded retention (`1–720h`); subprocess termination recovery verified (`3/3` passed).
5. **Saved Session Retention, Pinning & Compare (`game_session_history_v610_test`, `comparison_recovery_v6131_test`, `arabic_compare_flow_v6132_test`):**
   - `72h` expiration, `500 MiB` quota, `20`-session limit, automatic eviction of oldest unpinned sessions, full protection of `pinned` and active sessions, read-only archive isolation, and safe same-game/cross-game A/B Compare verified (`19/19` passed across `v610`, `v6131`, `v6132` test suites).
6. **Stutter Root-Cause Evidence Engine (`stutter_evidence_v614_test`: `23/23` passed, `ux_intelligence_v613_test`: `5/5` passed):**
   - Synchronized hardware correlation, conservative evidence strength grading, Alt+Tab/background exclusion, and non-mutation of legacy `.pcdxs` records verified across all 28 suite tests.
7. **Arabic Localization & RTL Mirroring (`arabic_translation_coverage_test`: `6/6`, `arabic_bidi_test`: `1/1`, `localization_bidi_v6_test`: `8/8`, visual RTL checks):**
   - `ar-reshaper` + BiDi shaping keeps Arabic headings, tables, tabs, and RTL radial gauges aligned cleanly across screens.

---

## 5. Features Partially Working (Including Tested vs. Untested Boundaries)

1. **Interactive Desktop GUI Action Flows (Pin, Delete, Export Clicks, Dropdown Selection):**
   - **Verified via Automated Headless Tests:** `egui` headless tests exercise Saved Sessions filtering/pin/compare clicks (`arabic_compare_flow_v6132_test`), UX matrix (`ux_intelligence_v613_test`), and report exporters (`export_json_report_with_game`, `export_html_report_localized`, `export_game_performance_report_scoped` in `safety_audit_v5_test`, `game_perf_v6_test`, `accuracy_consistency_v612_test`).
   - **Untested Interactively in Live OS Desktop Window:** Clicking Win32 file-dialog / live export buttons or mouse-driving A/B compare clicks inside the live GPU desktop window was **not executed interactively** during this audit to avoid OS input-injection flakiness and post-stall indefinite waits.
2. **Sustained Multi-Minute Live Unprivileged PresentMon Stream Capture:**
   - **Verified:** Short-lived live attach against `ROB RUN.exe` (`smart_auto_live_robrun_select_en.png`) + existing real `ROB RUN.exe` `.pcdxs` sessions saved earlier on this host + `v6141_real_os_spaced_game_process_discovery_and_live_presentmon_spawn_probe`.
   - **Not Re-Tested End-to-End in Audit:** Leaving a fresh isolated instance capturing live ETW gameplay frames continuously for several minutes through game exit and auto-finalization was not re-run interactively in this audit after applying strict `10s` per-run timeouts.
3. **Partial / Hardware-Limited Sensor Fields (Design-Safe Fallback):**
   - **Process `PrivateBytes` for Protected/Elevated Processes** (`MsMpEng.exe`, `Taskmgr.exe`, `Secure System`): returns `Admin Elevation Optional` without elevation (`09_process_explorer_en_adv.png`).
   - **NVMe/SSD SMART Extended Attributes** (`remaining_life_pct`, `unsafe_shutdowns`, `media_errors`) & **`SMART Status`** (`KINGSTON SNV2S2000G`): show `SMART Status Unavailable` / `ApiUnavailable` via standard non-driver IOCTLs (`06_ssd_storage_en_adv.png`).
   - **AI Assistant HTTP Integration (`src/ai/mod.rs`):** Endpoint allowlisting (`endpoint_is_permitted` test) passed (`1/1`); live LLM inference against Ollama (`127.0.0.1:11434`) or HTTPS was not exercised (no local/remote model endpoint contacted).

---

## 6. Confirmed Bugs

1. **[HIGH] Silent Settings Deserialization Reset on Partial JSON or UTF-8 BOM (`src\settings\mod.rs:92-110, 290-294`):**
   - **Evidence:** Original `AppSettings` fields (`mode`, `language`, `custom_intervals`, `retention_hours`, `redact_pii_on_export`, `ai_assistant_enabled`, `ai_endpoint_url`, `suspend_ui_when_minimized`) lack `#[serde(default)]`, there is no struct-level `#[serde(default)]`, and `load_from_disk()` passes raw file contents directly into `serde_json::from_str` without stripping UTF-8 BOM (`\u{FEFF}`).
   - **Reproduced Impact:** When `settings.json` omits any older field (including files created by repo benchmark script `scripts\measure_exe.ps1` lines 19–25 or UTF-8 BOM files written by PowerShell `Set-Content -Encoding UTF8`), deserialization silently fails and falls back to `AppSettings::default()`, resetting `smart_auto_capture_enabled`, `presentmon_live_capture_enabled`, and `language`. Directly observed when partial `settings.json` rendered `14_settings_en_adv.png` / `15_1_game_selection_en_adv.png` with Smart Auto OFF, whereas full `settings.json` immediately engaged Smart Auto (`smart_auto_live_robrun_select_en.png`).
2. **[HIGH] Blocking Startup `MessageBox` Hang Under `TelemetryStore` Lock/Open Failure (`src\main.rs:67-80`):**
   - **Evidence:** When `TelemetryStore::open(&db_path)` returns `DatabaseAlreadyOpen` or another error (e.g., rapid restart before OS releases `.redb` lock or background collision), `main.rs:78` invokes a synchronous blocking Win32 `MessageBoxW` (`show_error_box`) before creating the `eframe` window.
   - **Reproduced Impact:** Observed live during audit `task-10776` when `pc-detective-x.exe` (`PID 8480`) immediately relaunched on the same `PCDX_DATA_DIR`, stayed at `0.0156s` CPU, `1` thread, `MainWindowHandle = 0`, `26.32 MB` WS for `3434.76s` waiting indefinitely.
3. **[MEDIUM] CPU Logical-Thread Progress Bar Text Unreadable Under High Utilization (`src\app.rs`, `03_cpu_detective_en_adv.png`):**
   - **Evidence:** Visual inspection of `03_cpu_detective_en_adv.png` shows threads `T#08`, `T#10`, and `T#12` rendered as solid cyan bars with percentage labels obscured/invisible against the filled bar, while lower-load bars (`T#00 38.9%`) remain legible.
4. **[MEDIUM] Arabic RTL Header Toolbar Wraps Onto Two Lines at `1440x920` + Minor BiDi Mixed-Token Ordering (`ar_01_command_center_rtl.png`, `ar_15_2_live_fps_rtl.png`):**
   - **Evidence:** Top toolbar in Arabic Advanced View wraps `"العرض المتقدم"` and `"English (LTR)"` onto a second row at `1440px` width. In `ar_15_2_live_fps_rtl.png`, `1% Low FPS` wraps `"Worst 0.1%\nms 56.2"` across line break and `"Drops=0<"` shows minor operator reversal across neutral LTR/RTL runs.
5. **[LOW / UX] Generic Command Center Health Summary Text & Truncated Sidebar / Overlapping Terminology:**
   - **Evidence:** `01_command_center_en_adv.png` displays `"including critical thermal, memory, or crash signals"` even when no thermal or crash finding is active (only RAM critical). Sidebar truncates `"15. Game Performance & Crash Det"` at default width (`01_command_center_en_adv.png`), and Simple View names Tab 11 `"Session History"` while Tab 15.7 is `"History"` / `"Saved Sessions"`.
6. **[HOST EVIDENCE NOTE] Historical WER `BEX64` Crash Events Logged for `pc-detective-x.exe` (`08_event_analyzer_en_adv.png`):**
   - **Evidence:** Live Windows `Application` Event Log (`Windows Error Reporting` Event ID `1001`, Records `117141–117144`) shows four `BEX64 (pc-detective-x.exe)` WER entries timestamped `2026-11-17 19:15:41–42` (or queued WER flush at `19:15`). *Exact dump stack was outside this read-only audit; no `V6.14.1` panic or `cargo test` failure occurred when given valid state.*

---

## 7. Missing Features

1. **Persistent Rotating Diagnostic Log File (`src\main.rs`):** Release builds declare `#![windows_subsystem = "windows"]` while `tracing_subscriber::fmt().init()` writes only to stdout, discarding all runtime diagnostic/collector/Smart-Auto logs in normal desktop launches (only panics write via `crash_log`).
2. **Optional / Pluggable CPU Temperature Telemetry:** Direct CPU DTS MSR package/core temperature (`i9-14900KF`) is unavailable without an external user-supplied read-only telemetry bridge or signed driver (`KernelDriverRequired`).
3. **NVMe Extended Firmware Wear & Controller Health Counters:** `remaining_life_pct`, `unsafe_shutdowns`, and `media_errors` remain `ApiUnavailable` (NVMe protocol-specific `IOCTL_STORAGE_QUERY_PROPERTY` queries not implemented).
4. **Windows Standby Cache & Hard Page Fault Counters:** `standby_cached_mb` and `page_faults_per_sec` in `windows/mod.rs` are hardcoded `ApiUnavailable` (`NtQuerySystemInformation(SystemMemoryListInformation)` / PDH memory counters not implemented).
5. **Standalone `.git` Repository & Source Modularization:** No `.git` repo exists in the workspace, and three files exceed `8,000` lines each (`screens_game.rs` `10,713`, `game_perf.rs` `8,649`, `app.rs` `8,467`), increasing maintenance risk.

---

## 8. Performance and Resource Overhead

Measured on `11/17/2026` during active host audit (`PC_DETECTIVE_X_FULL_AUDIT\Logs\live_host_tab15_robrun_overhead.csv`) and historical external `scripts\measure_exe.ps1` runs (`Logs\overhead_comparison_summary.txt`) on `32` logical processors:

| Measurement Profile | Avg CPU % | P95 / Max CPU % | Working Set (MB) | Private Bytes (MB) | Threads | Handles |
|---|---:|---:|---:|---:|---:|---:|
| **Live Audit Run (`V6.14.1`, Tab 15.2 w/ `ROB RUN.exe`, 5 samples / 15s)** | **0.039%** | Max **0.065%** | `328.4 – 336.6` MB | `352.4 – 353.4` MB | `77` | `1,185 – 1,189` |
| **V4.2 `Balanced` (`300s` external bench)** | **0.075%** | `0.253%` | `330.1 – 330.4` MB | `354.9` MB | — | — |
| **V4.2 `Eco` (`300s` external bench)** | **0.183%** | `0.282%` | `331.7 – 332.4` MB | `360.4` MB | — | — |
| **V4.2 `DeepDiagnostic` (`300s` external bench)** | **0.188%** | `0.263%` | `330.2 – 330.8` MB | `355.1` MB | — | — |
| **V4 `Minimized` (`Balanced`, minimized UI suspended)** | **0.212%** | `0.351%` | `332.0 – 332.3` MB | `359.4` MB | — | — |

- **UI Header Instantaneous Overhead Readings (from Screenshots):** `0.00%–0.48%` steady CPU (`3.07%–3.52%` transient spike on initial Tab 15 startup/clone indexing), `72.0 MB` (Tab 15 demo with isolated small DB) to `326–337.5 MB` Working Set with full workstation GPU/wgpu swapchain + `redb` (`1,552 KB`).
- **Verdict:** CPU overhead is remarkably low (`<0.25%` normalized on 32 logical threads); Working Set (`~330 MB`) is dominated cleanly by `wgpu`/Vulkan GPU buffers and UI textures rather than leaks (flat memory growth across `300s` benchmarks).

---

## 9. Security and Hardware Safety Assessment

Verified compliant with read-only host-safety rules (`docs\SAFETY_AUDIT_V5.md`, `tests\safety_audit_v5_test.rs`: `5/5` passed, direct code inspection):

- **Zero Hardware / Firmware Mutation:** Zero BIOS/UEFI writes, zero CPU/GPU voltage, fan curve, XMP/RAM timing, or clock modification calls. Registry BIOS reads use `KEY_READ`.
- **Zero Kernel Drivers or Security Weakening:** No `.sys` drivers, no `CreateService`/`OpenSCManager`, zero interaction with Windows Defender, Secure Boot, or UAC/DSE. Elevation remains standard-user (`asInvoker`); privileged denials fail honestly with `AdminPrivilegeRequired` / `KernelDriverRequired`.
- **Read-Only Storage IOCTLs (`src\windows\storage_io.rs`):** Opens drives with `desired_access = 0` (`SHARE_READ_WRITE`) and executes read-only property/failure prediction queries only.
- **Scoped Process Telemetry (`--process_id`):** PresentMon runs strictly uninjected (`std::process::Command` stdout CSV) scoped to a single selected game PID; never hooks game DLLs or continuously captures desktop frames.
- **Privacy & Network Guardrails (`src\ai\mod.rs`, `src\reports\mod.rs`, `src\windows\credentials.rs`):** AI assistant is OFF by default, blocks HTTP redirects and credentialed/spoofed URLs (`ai_endpoint_test`: `1/1` passed), requires explicit consent for remote HTTPS, and redacts hostnames, paths, `event_data`, and process lists in reports by default (`redact_pii_on_export = true`).
- **Sole State-Modifying User Paths (All Opt-In):** `HKCU\...\Run` (gated behind 2-step confirmation, OFF by default, disabled in Safe Mode), Windows Credential Manager token save (manual button only), AI POST request (manual send, OFF by default), local `%LOCALAPPDATA%\PCDetectiveX\data` / `PCDX_DATA_DIR`, explicit report exports, and `"Open Reports Folder"` (`explorer.exe`).

---

## 10. Prioritized Recommendations (For Approval Before Any Fixes)

1. **[P0 — Stability / Data Integrity]** Add `#[serde(default)]` at struct level (`AppSettings`) + strip UTF-8 BOM (`\u{FEFF}`) in `AppSettings::load_from_disk()` (`src\settings\mod.rs`), and fix `scripts\measure_exe.ps1` / BOM handling so partial settings files never silently discard Smart Auto / Live Capture / Language settings.
2. **[P0 — Startup UX / Deadlock Prevention]** Replace the headless/pre-window blocking `MessageBoxW` on `DatabaseAlreadyOpen` (`src\main.rs:67-80`) with either a brief lock retry (300–500 ms for rapid restarts), optional `--allow-wait` / timeout, or structured startup failure logging before showing any UI dialog, eliminating indefinite headless/automated stalls.
3. **[P1 — Observability]** Add bounded local rotating log output (e.g., `<PCDX_DATA_DIR>/logs/pcdx.log`) alongside `crash_log` (`src\main.rs`) so release GUI runs (`windows_subsystem = "windows"`) preserve PresentMon spawn diagnostics, Smart Auto transitions, and `redb` open errors for post-mortem debugging.
4. **[P1 — UI Clarity & Visual Polish]** Fix high-load cyan progress bar label contrast (`T#08`/`T#10`/`T#12`) on Tab 3 CPU Detective; tighten Arabic RTL top toolbar spacing/wrapping at `1440px` (`ar_01..ar_15`); widen or shorten sidebar item `"15. Game Performance & Crash Det"` so it doesn't clip; and align `"Session History"` (Tab 11) naming in Simple View to `"System Timeline"` to distinguish it from Game `"History"`.
5. **[P1 — Version Control & Modularity]** Initialize Git inside `C:\Users\iitsa\Downloads\pc-detective-x` (ignoring `target/`, `dist/`) and progressively split `screens_game.rs`, `game_perf.rs`, and `app.rs` into focused submodules.
6. **[P2 — Telemetry Enhancements & Diagnostic Copy]** Make `Command Center` Health Interpretation bullet phrasing strictly reflect actual triggered categories (avoiding *"thermal or crash signals"* when only RAM is critical), optionally explain `Per-Channel (100/ch)` Event Log truncation directly in the UI header (`Showing 117 / 11,336 matched`), and evaluate read-only PDH/NT memory standby & fault counters.

---

## Appendix — Phase 4 Technical Investigations (6 Specific Behaviors Verified)

1. **Event Log reporting `117` loaded events & `100`-per-channel cap (`windows_eventlog_verification.txt`, `src\windows\mod.rs:321-465`):**
   - `query_recent_windows_events_with_meta(max_events, ...)` divides the budget across `["System", "Application"]` via `per_channel_limit = max_events.div_ceil(2)`.
   - On startup (`max_events = 60`, `per_channel_limit = 30`), querying this host returns `17` matching `System` events + `30` (`Application` cap) = **`47`** events (`08_event_analyzer_en_adv.png`).
   - On Refresh (`max_events = 200`, `per_channel_limit = 100`), this host has **`17`** `EVENT_QUERY_XPATH`-matching events in `System` (out of `39,460` total) and **`11,319`** matching events in `Application` (out of `16,127` total), which caps `Application` at `100` -> **`17 + 100 = 117` loaded events** (`truncated_to_subset = true`).
2. **CPU Package Temperature unavailable without a kernel driver (`src\collectors\mod.rs:833-847`, `03_cpu_detective_en_adv.png`):**
   - `extract_cpu_temperature` scans `sysinfo::Components`; standard Windows desktops (including `PRIME B760-PLUS` + `i9-14900KF`) do not expose CPU core DTS MSRs via unprivileged ACPI/WMI without a ring-0 kernel driver. Thus the engine returns `SensorAvailability::KernelDriverRequired` (`"Unavailable"`) rather than shipping kernel drivers or fabricating values.
3. **Manual telemetry snapshots showing `No Samples Yet` for `After (+2s..+15s)` (`src\ui\screens_game.rs:5283-5300`, `src\diagnostics\game_perf.rs:4594-4649`, `15_5_game_crash_en_adv.png`):**
   - When `manual_snapshot_ts_ms` is unset, it anchors to `history.last().timestamp_unix_ms`. Because `After` queries `(target_ms + 2s, target_ms + 15s]`, zero future samples exist past the live tail (`No Samples Yet` confirmed visually in `15_5_game_crash_en_adv.png` at `19:59:05`) until more seconds elapse or the user clicks `< Older Sample`.
4. **Smart Auto pausing after manually stopping FPS capture (`src\ui\screens_game.rs:1841-1856, 2264-2280, 2546-2552`):**
   - `stop_live_capture_manual()` records `smart_auto.mark_manual_stop(&session.identity)` keyed by `(name, pid, start_time_secs)`, entering `SmartAutoPhase::CapturePaused` (`"AUTO PAUSED"`) so Smart Auto never overrides explicit user Stop during that same process run, while manual `Start FPS Capture`, PID reuse, or a new launch resumes cleanly (`v6141_manual_stop_respects_same_run_allows_pid_reuse_and_new_run_and_shows_paused_reason` passed).
5. **Historical sessions read-only behavior (`src\ui\screens_game_history.rs:400-490`, `src\ui\screens_game.rs:3397-3417`):**
   - Opening a `.pcdxs` record sets `state.viewed_saved_session` and routes Tabs `15.2–15.6` through `render_saved_session_subpage_view`, keeping live collectors/capture isolated from historical data and never mutating legacy `.pcdxs` metrics (verified by `v614_11_pre_v614_archive_read_only_byte_identical_preserves_low1_and_marks_limited`).
6. **`AUTO MONITORING` vs. `Smart Auto Capture` independent roles (`src\settings\mod.rs:295-305`, `src\ui\screens_game.rs:2498-2520`, `15_1_game_selection_en_adv.png` vs `smart_auto_live_robrun_select_en.png`):**
   - `Smart Auto Capture` is the persisted Settings opt-in (`settings.smart_auto_capture_enabled`, requiring `!safe_mode && presentmon_live_capture_enabled`). `AUTO MONITORING` (`SmartAutoPhase::AutoMonitoring`) is the active runtime state badge shown globally while `allows_smart_auto_capture()` is enabled and process-scanning for supported game launches is live. Both states were tested independently and verified: baseline telemetry works cleanly with Smart Auto OFF, while toggling full opt-in settings activates `AUTO MONITORING` -> `GAME DETECTED` -> `STARTING CAPTURE` -> `ACTIVE SESSION` against live `ROB RUN.exe`.
