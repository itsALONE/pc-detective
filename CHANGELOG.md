# CHANGELOG — PC DETECTIVE X

All notable releases verified with automated regression tests, Clippy/fmt checks, portable SHA-256 packaging guards, and isolated runtime evidence.

---

## V6.15.8 (2026-11-21) — Permanent Native HWiNFO64 Shared Memory CPU Temperature Integration

- **Executable:** `dist\PCDetectiveX_V6158\pc-detective-x.exe` (`14,159,872 bytes`, SHA-256: `EFDE919A6ACAB89F42B01F44855903F827C3A1936539CE8F2258CD4DA338A4A6`)
- **Bundled PresentMon:** `tools\PresentMon\PresentMon-2.6.0-x64.exe` (SHA-256: `B2A706BC6AD475749E3B7E3409263AA1E6906D45BDCF993F6DBC0F660188F1AF`)
- **Verification Suite:** `228 passed, 0 failed, 2 ignored` (`cargo test --release`, preserving all 221 V6.15.7 baseline tests + 7 new tests in `tests\hwinfo_cpu_temp_v6158_test.rs`) + live host smoke test `v6158_live_hwinfo_sm2_host_smoke` (`1 passed`), `cargo fmt --check` clean, `cargo clippy --all-targets -- -D warnings` clean.
- **Live Hardware Validation:** Verified against live running **HWiNFO64 v8.60** (`Global\HWiNFO_SENS_SM2` v2.1, `FILE_MAP_READ` as standard user) on **Intel Core i9-14900KF**, reading real `CPU [#0]: Intel Core i9-14900KF: DTS — CPU Package` (`58–64°C` during steady live polling, `70–71°C` during startup burst) while strictly rejecting `ASUS PRIME B760-PLUS (Nuvoton NCT6798D)` SuperIO and ACPI sensors.

### Added & Improved
1. **Native Read-Only HWiNFO64 Shared Memory Reader (`src\windows\hwinfo_shm.rs`, `src\collectors\mod.rs`):**
   - Automatically detects and reads `Global\HWiNFO_SENS_SM2` strictly via `FILE_MAP_READ` (zero bundled third-party binaries, zero kernel drivers loaded by PC DETECTIVE X, works as read-only standard user without admin rights).
   - Supports HWiNFO v2.x extended layouts (`offset=48`, dynamic `dwSizeOfSensorElement` >= 264, `dwSizeOfReadingElement` >= 316) with bounded 25ms `HWiNFO_SM2_MUTEX` synchronization and double-read `poll_time` tear-free fallback.
   - Strict CPU Package identity ranking (`CPU Package (DTS)` > `CPU Package (Enhanced)` > `CPU (Tctl/Tdie)` > `CPU Package`), strict rejection of motherboard SuperIO/ACPI/GPU/NVMe/VRM/PCH/throttling/Distance-to-TjMAX sensors, strict `°C`/`°F` unit and `[5°C, 125°C]` validation, and `>15s` freshness / `"DEAD"` expiry guard (respecting HWiNFO Free 12-hour Shared Memory session limits without displaying stale or fabricated values).
   - Automatically reconnects on temperature polling cadence whenever HWiNFO restarts; completely blocked in **Safe Mode**.
2. **Unified Telemetry, Diagnostics, Reports & UI Integration (`src\settings\mod.rs`, `src\diagnostics\mod.rs`, `src\diagnostics\game_perf.rs`, `src\reports\mod.rs`, `src\ui\dashboard.rs`, `src\app.rs`):**
   - Reuses existing `TelemetryFrame.cpu_temp_c` and `telemetry.redb` schema unchanged across **Overview**, **CPU Detective**, **Live Monitor**, **Historical Timeline**, **Startup Self-Check**, **Plain-Language Diagnosis**, **Priority Warnings** (`>=88°C` Warn, `>=95°C` Critical), and **CSV Export** (`cpu_temp_c` column).
   - Persists `hwinfo_cpu_temp_enabled` (default `true`, backwards-compatible with V6.15.7 `settings.json` and partial-JSON recovery).
   - Added bilingual one-time **CPU Temperature Sensor (HWiNFO64 Shared Memory)** setup card in **Settings** showing live status, verified sensor identity, `HWiNFO64.INI` detection (`SensorsOnly` / `SensorsSM`), manual recheck, HWiNFO licensing/12-hour notice, and an optional explicit-consent **Launch Installed HWiNFO64** button (never launched or elevated silently).

---

## V6.15.7 (2026-11-20) — Professional 6-Card Overview Dashboard & Safe Read-Only Network Monitor

- **Executable:** `dist\PCDetectiveX_V6157\pc-detective-x.exe` (`14,104,064 bytes`, SHA-256: `116AEF8B7D2DC4608749F318CC1E4492FE4AC333F61C93226FA6BF7746075DC9`)
- **Bundled PresentMon:** `tools\PresentMon\PresentMon-2.6.0-x64.exe` (SHA-256: `B2A706BC6AD475749E3B7E3409263AA1E6906D45BDCF993F6DBC0F660188F1AF`)
- **Verification Suite:** `220 passed, 0 failed, 1 ignored` (`cargo test --release`, preserving all 213 V6.15.6 baseline tests + 7 new tests in `tests\dashboard_and_network_v6157_test.rs`), `cargo fmt --check` clean, `cargo clippy --all-targets -- -D warnings` clean.

### Added & Improved
1. **Professional 6-Card Overview Dashboard (`src\ui\dashboard.rs`, `src\app.rs`):**
   - Redesigned Command Center (`Overview`) into six compact, balanced workstation cards (**CPU, GPU, RAM, SSD, Gaming, Network**) arranged in a responsive `3x2` grid (`1280x800`, `1440x900`, `1920x1080`) with sleek 24-segment horizontal bar meters instead of oversized semicircular gauges, full English LTR and Arabic RTL mirroring, and preserved `Advanced View` + all 15 diagnostic tabs.
   - Unified the top area into one prominent **System Health Interpretation** summary plus at most **one highest-priority actionable warning** with plain-language explanation and direct next action.
   - Eliminated exaggerated SSD capacity warnings when substantial free space remains (e.g., `240 GB` free at `87.1%` reports calm `Ample Space`), added plain-language severe RAM pressure guidance, kept GPU warnings strictly thermal-based, and surfaced honest `Live` / `Last Session` / `No Data` Gaming state without inventing FPS or missing CPU sensors.
2. **Safe Read-Only Native Windows Network Monitor (`src\windows\network.rs`, `src\collectors\mod.rs`, `src\settings\mod.rs`):**
   - Uses native read-only Windows `GetIfTable2` / `FreeMibTable` (`iphlpapi.dll`) on a 1–2 second passive polling cadence (`5s` in Eco Mode) with zero outbound network traffic, zero sockets, zero elevation required, and zero changes to `TelemetryFrame` or `telemetry.redb`.
   - Filters out loopback, NDIS filters, virtual/hypervisor adapters (`Hyper-V`, `VirtualBox`, `VMware`, `WAN Miniport`), and VPN tunnels (`Tailscale`, `WireGuard`, `OpenVPN`, `TAP-Windows`), metering the single primary physical Ethernet/Wi-Fi adapter to eliminate double-counting, with counter-reset, LUID-switch, sleep/wake gap, and link-speed anomaly guards.
   - Added strictly **opt-in** manual 4-probe ICMP Ping & Packet-Loss testing via native `IcmpSendEcho` (OFF by default, blocked in Safe Mode, explicit IPv4 target validation, clearly disclaims that generic ping is not game-server latency, never blames network traffic for game stutters).

---

## V6.15.6 (2026-11-20) — Smart Auto Game Process Selection & Launcher Promotion Fix

- **Executable:** `dist\PCDetectiveX_V6156\pc-detective-x.exe` (`13,989,888 bytes`, SHA-256: `3C44A8CB9D93263D7B46CD57302EDFCB4465ECF8A63EC7603F901C6A5334397B`)
- **Bundled PresentMon:** `tools\PresentMon\PresentMon-2.6.0-x64.exe` (SHA-256: `B2A706BC6AD475749E3B7E3409263AA1E6906D45BDCF993F6DBC0F660188F1AF`)
- **Verification Suite:** `213 passed, 0 failed, 1 ignored` (`cargo test --release`, including 6 new tests in `tests\smart_auto_launcher_v6156_test.rs`), `cargo fmt --check` clean, `cargo clippy --all-targets -- -D warnings` clean.

### Fixed
1. **Launcher / Protection Wrapper Exclusion (`src\diagnostics\game_perf.rs`):**
   - Excluded anti-cheat / game-wrapper bootstrappers (`start_protected_game.exe`, `eac_launcher.exe`, `easyanticheat_launcher.exe`, `battleye_launcher.exe`, `beclient_x64.exe`, `*prelauncher*`, etc.) from `ProcessCandidateKind::LikelyGame` in `classify_process_candidate` so launchers running inside `\steamapps\common\` never hijack Smart Auto Capture.
   - Granted `SupportedGameMatchReason::GameEngineShippingBinary` (`*-Win64-Shipping.exe`) equal candidate priority bonus (`+3,000`) alongside `KnownGameExecutable`.
2. **Automatic Delayed-Child Promotion & Zero-Frame Ambiguity Reporting (`src\diagnostics\game_perf.rs`, `src\ui\screens_game.rs`):**
   - Added `SmartAutoMonitorState::non_rendering_wrappers` + `detect_best_smart_auto_candidate` (`is_ambiguous` detection).
   - Inside `tick_smart_auto_monitor`, if an automatically selected session (`active_run_is_auto == true`) has `0` PresentMon frames (`frame_count() == 0 && live_frames.is_empty()`), Smart Auto now promotes monitoring to a newly spawned/stronger rendering game candidate (`elapsed >= 2s`), records the wrapper in `non_rendering_wrappers` (preventing bounce-back when the game exits while the wrapper remains alive), and discards unpersisted `<5s` zero-frame wrapper sessions cleanly without phantom entries.
   - Confirmed frame-producing games and manual user selections (`active_run_is_auto == false`) are never overridden; zero-frame ambiguous runs after `8s` surface an explicit bilingual status warning instead of silently hiding uncertainty.

---

## V6.15.5 (2026-11-19) — Critical Reliability, Concurrency & Performance Maintenance

- **Executable:** `dist\PCDetectiveX_V6155\pc-detective-x.exe` (`13,975,040 bytes`, SHA-256: `9571C18A8E50B47F011B1A8EBAF5374E6E097E22873D8A0DC79C19D8E874C880`)
- **Bundled PresentMon:** `tools\PresentMon\PresentMon-2.6.0-x64.exe` (SHA-256: `B2A706BC6AD475749E3B7E3409263AA1E6906D45BDCF993F6DBC0F660188F1AF`)
- **Verification Suite:** `207 passed, 0 failed, 1 ignored` (`cargo test --release` across all unit + integration suites including 8 new V6.15.5 tests), `cargo fmt --check` clean, `cargo clippy --all-targets -- -D warnings` clean.

### Fixed & Improved
1. **PresentMon Non-Deadlocking Shutdown & Saturation Telemetry (`src\diagnostics\game_perf.rs`, `src\ui\screens_game.rs`):**
   - Expanded bounded `LiveCaptureEvent` channel capacity (`64 -> 256`), replaced blocking producer `tx.send(...)` calls with `send_live_capture_event_bounded` (checks `stop_flag`, bounded `10ms x 10` backoff, and increments explicit `dropped_batches` / `dropped_frames` counters instead of blocking shutdown).
   - Replaced `stop()` + `try_recv()` ordering with `LivePresentMonCaptureHandle::stop_and_drain()`, draining queued channel events **before** `child.kill()` / thread join, and surfacing any dropped batch/frame totals in session `capture_limitations`.
2. **Alt+Tab / Minimized Focus Accuracy & Conservative `Unknown` Handling (`src\diagnostics\game_perf.rs`, `src\ui\screens_game.rs`, `src\app.rs`):**
   - Added an independent `100ms` non-intrusive Win32 foreground-PID observer thread (`pcdx_focus_<pid>` + `drain_focus_samples()`) synced with PresentMon capture anchoring before batch annotation.
   - Added `250ms` minimized polling wakeup in `app.rs` whenever `live_capture_handle.is_some()` without rendering heavy UI panels.
   - Added `FOCUSED_STAGING_HOLD_S = 0.65s` pre-transition staging (`flush_mature_focused_staging`) before feeding `focused_aggregator`, preventing pre-Alt+Tab frames from leaking into Focused Gameplay even after the `36,000`-frame plot ring evicts.
   - Excluded `GameFocusState::Unknown` intervals (e.g. UAC / lock screen) from Focused Gameplay whenever `FocusTimeline::has_verified_focus_tracking()` is active while preserving offline `None`-timeline CSV fallback.
3. **Session Storage Write & Payload Compaction (`src\storage\game_sessions.rs`, `src\ui\screens_game.rs`, `src\app.rs`):**
   - Added `last_recorded_episode_id` tracking in `recompute_live_summaries_now` so existing stutter episodes do not re-trigger `needs_finalize_current` every tick.
   - Added `compact_session_telemetry_frame` (retaining tracked game PID, all `>= 1024 MB` competing processes, top 4 non-game RAM, top 3 non-game CPU, and dropping unused `storage_health`), shrinking a 1,200-frame `.pcdxs` benchmark file from `25,154,540` bytes to `8,922,038` bytes (`-64.5%`) while preserving hardware correlation metrics (`external_ram_leader_*`, `external_cpu_leader_*`, `competing_process_count_mem`).
   - Removed duplicate `encode_session_container` pass in `GameSessionStore::upsert_session` and added bounded 1-slot coalescing `AsyncCheckpointWriter` (`pcdx_sess_ckpt`) for `60s` periodic / `15s` coalesced anomaly checkpoints off the GUI thread, keeping synchronous `upsert_session` for initial registration, natural `Completed` exit, shutdown, and `Drop`.
4. **CPU & Allocation Hot-Path Reductions (`src\ui\screens_game.rs`, `src\diagnostics\game_perf.rs`):**
   - Added `downsample_live_deque_for_plot` (`<= 2,400` peak-preserving plot points) when `full_aggregator.frame_count() > live_frames.len()`, avoiding cloning 36,000 `FrameSample` structs every recompute (`recompute_40x_36k_ring`: `408.25 ms -> 15.56 ms`, `-96.2%`), and throttled live recomputes to `500 ms`.
   - Added 64-frame cached P50 baseline in `StreamingFrameAggregator::push` (`aggregator_100k`: `47.77 ms -> 41.05 ms`, `-14.1%`) with identical avg FPS, 1% Low, 0.1% Low, and stutter episode detection.
5. **Diagnostic Recommendation Accuracy (`src\diagnostics\stutter_evidence.rs`):**
   - `build_session_stutter_diagnosis_summary` now selects `recommended_next_investigation` from confirmed episode candidates matching `dominant_correlation_category` with highest `(strength, score, peak_frame_time_ms)` instead of arbitrary episode `#0`.
   - Eliminated misleading `"Check if Safe Mode hid GPU/memory sensors"` advice in `UnknownUndetermined` when telemetry coverage is synchronized (`>= 80%`) and GPU/RAM sensors are present.

---

## V6.15.4 (2026-11-19) — Final Professional Polish, Reliability & Release

- **Executable:** `dist\PCDetectiveX_V6154\pc-detective-x.exe` (`13,912,064 bytes`, SHA-256: `DE3380288BF636D4A51F8EADAD4589161F8C79709EA221511A321EAE0EE0D71C`)
- **Commit:** See Git log following `c308b5e`

### Fixed & Improved
1. **System Timeline (`Tab 11`) Range Accuracy, Axis Sync & Memory Optimization (`src\app.rs`, `src\storage\mod.rs`, `src\ui\charts.rs`):**
   - Fixed 1-frame stale header counters (`Frames`, `Coverage`, `Recording Gaps`) after clicking `15 Min`, `1 Hour`, `6 Hours`, `24 Hours`, or `All`.
   - Keyed `egui_plot` plot IDs and `link_axis` / `link_cursor` IDs by selected range so switching between `1h`, `6h`, `24h`, and `All` immediately re-fits the X-axis across all 5 synchronized plots (`CPU`, `GPU`, `RAM`, `Commit`, `Storage`).
   - Added compact date-aware X-axis formatting (`MM-DD HH:MM` via `format_local_short_datetime`) for spans `>= 18h` and enforced non-negative Y-axis bounds (`compute_non_negative_y_upper`, zero vertical margin).
   - Added honest recorded coverage span indicator (`Recorded: Xh / Yh` when DB history is shorter than requested window vs `Recorded Span: Xh` when covered).
   - Stripped unused heavy vectors (`top_processes`, `storage_health`, `cpu_per_core_pct`) inside `TelemetryStore::load_timeline_frames` and live-history merges, and evicted `cached_timeline_frames` immediately upon leaving Tab 11.
   - Added CLI/env range selector `--hist-range` / `PCDX_HIST_RANGE` (`15m`, `1h`, `6h`, `24h`, `all`).
2. **Smart Auto Capture Restart Hygiene (`src\app.rs`):**
   - Deferred initial checkpointing and suppressed persisting empty `< 5s` `SmartAutoNormal` startup/shutdown artifacts (observed as sub-second `HardwareTelemetryOnly` duplicates during rapid app restart/elevation switches), while continuing to preserve all `ManualUser` sessions, all anomaly/crash/hang sessions (`SmartAutoAnomaly`, `SmartAutoCrashOrHang`), all sessions with focused FPS frames, and all genuine `>= 5s` sessions.
3. **Honest Telemetry Database Health Reporting (`src\storage\mod.rs`, `src\diagnostics\game_perf.rs`, `src\app.rs`):**
   - Added O(log N) read-only `TelemetryStore::health_details()` returning physical file size, logical row count, oldest/newest timestamps, recorded coverage hours, and pending-pruning state.
   - Updated `Startup & Subsystem Self-Check` (EN & AR) to clearly distinguish physical `.redb` file allocation on disk from logical row count (`MAX_TELEMETRY_DB_ROWS = 3,600`), active incremental pruning, and recorded history span.
4. **Packaging & Regression Suite (`scripts\package_portable.ps1`, `tests\reliability_fixes_v615_test.rs`):**
   - Added 3 new isolated regression tests (`v6154_system_timeline_range_clicks_and_24h_gap_accuracy`, `v6154_smart_auto_suppresses_sub5s_empty_restart_duplicates_while_preserving_real_sessions`, `v6154_telemetry_db_health_details_and_self_check_honesty`), bringing the release suite to **199 passing tests, 0 failures** (`+1 ignored` explicit visual-seeding helper).

---

## V6.15.3 (Commit `c308b5e`)
- Implemented two-tier 24-hour `telemetry.redb` bounded pruning (1,200 recent 2s frames + 2,400 historical >=45s anchors toward `3,600` row cap).
- Added startup phantom session guard preventing stale DB frames from triggering Smart Auto sessions before live telemetry arrives.
- Fixed zero-stutter Stutter Diagnosis Summary status badge honesty (never shows Strong Correlation when stutter count is 0).

## V6.15.2 (Commit `7c9a3b0`)
- Added permanent portable packaging guard (`scripts\package_portable.ps1`), zero-focus diagnostic accuracy, bounded `telemetry.redb` pruning, and Startup & Subsystem Self-Check.

## V6.15.1 (Commit `8708991`)
- Verified baseline portable build with UTF-8 BOM/partial settings preservation, non-blocking `DatabaseAlreadyOpen` handling, Arabic RTL fixes, and 72h / 500 MiB session retention.
