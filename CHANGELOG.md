# CHANGELOG — PC DETECTIVE X

All notable releases verified with automated regression tests, Clippy/fmt checks, portable SHA-256 packaging guards, and isolated runtime evidence.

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
