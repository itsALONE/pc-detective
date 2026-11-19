# CHANGELOG — PC DETECTIVE X

All notable releases verified with automated regression tests, Clippy/fmt checks, portable SHA-256 packaging guards, and isolated runtime evidence.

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
