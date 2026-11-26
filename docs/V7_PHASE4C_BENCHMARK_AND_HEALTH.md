# V7 Milestone 4C — Before & After Benchmark, Post-Tweak Health Check & Native Profile File Picker (2026-11-26)

Owner: Antigravity. Branch: `feat/v7-detective-optimizer`. Base: `e85a149489bf1eb6988a6949f86d67ce197f2b2b`.  
See the newest entry in `CODEX_HANDOFF.md` Section 10 for the exact Phase 4C implementation commit SHA.

> **Honest Status Notice:** Phase 4C adds the bilingual Before & After Benchmark statistical comparison engine, the 8-domain read-only Post-Tweak Health Check engine, and native Windows Open/Save file pickers for Gaming Profiles while keeping **all real Windows tweaks, administrator elevations, real restore point creations, real privileged worker activations, and additional real-write adapters STRICTLY DISABLED** until the mandatory disposable Windows 10/11 VM acceptance gates (`VM-01..VM-14`) pass.

---

## 1. Implemented Functionality

### 1.1 Before & After Benchmark (`src/diagnostics/v7_benchmark.rs` + `src/ui/screens_optimizer_benchmark.rs`)
- **Direct Reuse of Existing PresentMon 2.6.0 & `GameSessionStore` Infrastructure:**
  - Consumes indexed `SavedSessionSummary` and full `SavedGameSessionRecord` archives directly without duplicating FPS/percentile math (`FrameStatsSummary::canonical_1_pct_low_fps()`, `canonical_0_1_pct_low_fps()`, `avg_fps`, `median_frame_time_ms` / P50, `p95_frame_time_ms`, `p99_frame_time_ms`, `confirmed_focused_stutter_count`, `stutters_per_min`, `SessionTelemetryAggregate` CPU/GPU/RAM/VRAM).
  - Supports **Background Process Count** (strictly `MetricDirection::ContextualOnly` — reducing process count NEVER triggers `MeasurableImprovement`) and optional **Network Latency (ICMP avg), Jitter, and Packet Loss** derived from `PingTestResult` with honest unavailable/failure reporting.
- **Recorded Comparison Conditions (`BenchmarkConditions`):**
  - Captures game name, executable basename, game version, resolution, graphics settings, FPS cap, GPU driver version, CPU & GPU hardware, capture duration, capture quality tier (`High`/`Moderate`/`Low`/`Insufficient`), frame sample count, active power plan, foreground focus ratio, background excluded time, and `data_origin`.
  - Missing metadata stays `None` and is explicitly disclosed in `missing_metadata_notes_en` / `missing_metadata_notes_ar` (never fabricated).
  - Synthetic test fixtures carry `is_synthetic_fixture: true` and are strictly blocked from mixing with live recorded sessions or live history.
- **Persistent Local Storage (`BenchmarkStore`):**
  - Stored atomically in `<data_dir>/optimizer_benchmarks.v1.json` (via `pcdx_recovery::keystore::atomic_replace_file` + `.corrupt` quarantine backup) preserving saved baseline sets, optional per-session condition annotations, and up to 32 saved comparisons.

### 1.2 Statistical Comparison Methodology
1. **Data Integrity Gate (`validate_integrity`):** Rejects `NaN`/infinite metrics, negative durations, inverted percentiles (`P50 > P95` or `P95 > P99`), or impossible `1% Low > Avg FPS` as `InvalidComparison`.
2. **Condition Compatibility Gate:** Rejects mismatched game title, executable, CPU, GPU, GPU driver version, resolution, graphics preset, FPS cap, capture origin, or synthetic-vs-live mixing as `InvalidComparison` (never claims causal improvements from incomparable sessions).
3. **Evidence Sufficiency Gate:** Requires `sample_count >= 300` frames, `capture_duration_s >= 15.0s`, `foreground_ratio_pct >= 70%`, and PresentMon frame data; otherwise classifies as `InsufficientEvidence`.
4. **Empirical A/A Noise Calibration (`estimate_aa_noise`):**
   - When `>= 2` repeated baseline runs exist, computes sample mean & Bessel-corrected standard deviation (`n - 1`) and sets each metric's repeatability noise band to `max(min_floor, 2 * CV%)` (and `max(0.5 /min, 2 * SD)` for stutter rate).
   - When only 1 baseline run exists, applies conservative default floors (`±2.0%` Avg FPS, `±3.5%` 1% Low, `±5.0%` 0.1% Low, `±2.5%` P50/P95/P99 frame times, `±0.5/min` stutter rate) and explicitly recommends recording `2+` baseline runs.
5. **Repeated-Run & Paired A/B Analysis (`compare_benchmark_groups`):**
   - Computes absolute differences, percentage differences, group means/SDs, and—when `baseline.len() == candidate.len() >= 2`—paired differences `d_i = B_i - A_i` with paired two-tailed `t`-statistic gated against conservative `df = n - 1` critical values (`t_crit`: `4.30` for `n=2`, `3.18` for `n=3`, `2.78` for `n=4`, etc.).
   - Classifies strictly into **`MeasurableImprovement`**, **`MeasurableRegression`**, **`NoMeaningfulDifference`**, **`InsufficientEvidence`**, or **`InvalidComparison`** solely from primary frame/pacing metrics (never from process count).

### 1.3 Read-Only Post-Tweak Health Check (`src/diagnostics/v7_health_check.rs` + `src/ui/screens_optimizer_health.rs`)
- **Strictly 100% Read-Only & On-Demand:** Runs only on explicit user click in a single-shot worker thread (`pcdx_health_chk`) that exits immediately — zero background polling, zero automatic repairs, zero automatic rollbacks.
- **8 Inspected Domains:**
  1. Network adapter & connectivity (`NetworkTelemetrySample` + optional last `PingTestResult` failure honesty)
  2. Audio devices & services (Win32 `KEY_READ` active render endpoints + SCM `Audiosrv`/`AudioEndpointBuilder`)
  3. GPU & driver availability (live telemetry + Win32 `KEY_READ` Display class `DriverDesc`/`DriverVersion`)
  4. Essential Windows services (read-only SCM status & start type for `WinDefend`, `EventLog`, `Dhcp`, `Dnscache`, `NlaSvc`, `BFE`, `mpssvc`, `Audiosrv`, `AudioEndpointBuilder`, `RpcSs`, `Winmgmt`, `wuauserv`)
  5. Critical Windows Event Log findings (`level 1/2` deduplicated by `(record_id, fingerprint)`)
  6. Pending restart status (Win32 `KEY_READ` CBS `RebootPending`, Windows Update `RebootRequired`, `PendingFileRenameOperations`)
  7. Relevant optimizer targets (existing read-only `pcdx_optimizer::scan::Scan` over all 145 definitions)
  8. Recovery & journal availability (`WindowsRestorePointBackend::read_only().probe_protection()` + read-only presence check on `C:\ProgramData\PCDetectiveX\Recovery`)
- **Health Baseline Comparison (`compare_health_snapshots`):** Separates **`PreExistingIssue`**, **`NewlyObservedRegression`**, and **`ResolvedSinceBaseline`** plus pre-existing vs newly observed critical events, always displaying a bilingual **non-causality notice** explaining that timing alone does not prove a tweak caused an event.
- **Atomic Local History (`HealthCheckStore`):** Persists saved Health Baseline and up to 20 snapshots in `optimizer_health_history.v1.json` with `.corrupt` quarantine.

### 1.4 Native Windows Profile File Picker (`src/windows/file_dialog.rs` + `src/ui/screens_optimizer_profiles.rs`)
- Implemented native Win32 `comdlg32.dll` (`GetOpenFileNameW` / `GetSaveFileNameW` with `OFN_NOCHANGEDIR`) with zero new crates (`Cargo.lock` diff `0`).
- Preserves all Phase 4B JSON validation, compatibility checks, and explicit `ImportReview` gating (never auto-imports, never auto-loads into selections, never executes).
- Abstracted via `ProfileFileDialogProvider` (`NativeWin32FileDialogProvider` + `MockFileDialogProvider`) for deterministic cancellation & invalid-file testing.

---

## 2. Actual Test Results (Rust `1.94.1`, Gaming Gate Clear, Zero Host Writes)

| Verification Command / Suite | Observed Result |
|---|---|
| `scripts/run_rc3_post_gaming_validation.ps1 -CheckGateOnly` | **PASS** (`POST_GAMING_GATE_CLEAR`, ExitCode `0`) |
| `cargo fmt -- --check` (root, `recovery/`, `optimizer/`) | **PASS** (`ExitCode=0`) |
| `cargo clippy --offline --locked --all-targets -- -D warnings` (all 3 manifests, `CARGO_INCREMENTAL=0`) | **PASS** (**0 warnings**) |
| `tests/optimizer_v7_phase4c_test.rs` (A/A identical & noise calibration, process-count non-causality, paired A/B improvement & regression, insufficient samples, incompatible conditions, missing metadata, corrupted session data, canonical FPS/frame-time math, pre-existing vs newly observed health issues & network failures, native file-picker cancellation & invalid import rejection & review gate preservation, bilingual `1280x800` & `2560x1440` render matrix, 15 Detective tabs preserved) | **PASS** (**7 passed; 0 failed**) |
| `tests/optimizer_gui_v7_phase4b_test.rs` & `tests/optimizer_gui_v7_phase4a_test.rs` | **PASS** (`2` + `3` = **5 passed; 0 failed**) |
| `tests/game_perf_v6_test.rs` | **PASS** (**56 passed; 0 failed**) |
| Localization & tab regressions (`arabic_translation_coverage_test` `6`, `localization_bidi_v6_test` `8`, `tab_titles_test` `1`) | **PASS** (**15 passed; 0 failed**) |
| `optimizer/` full suite (`phase2` `21` + `phase3` `7` + `phase4b_profiles` `7`) | **PASS** (**35 passed; 0 failed**) |
| `recovery/` full suite (`16` unit + `1` CLI) | **PASS** (**17 passed; 0 failed**) |
| AST read-only & VM harness guards (`read_only.ps1`, `vm_scripts_guard.ps1`) | **PASS** (both `ExitCode=0`) |
| `Cargo.lock` diff across all 3 manifests | **0 bytes changed** |

---

## 3. Live DX12 Screenshots & Sustained Idle Performance Measurements

Captured directly from `target\release\pc-detective-x.exe` (`backend="DX12"`, RTX 4070 Ti SUPER) in isolated temp `PCDX_DATA_DIR` folders:

### Live Screenshots
- `phase4c_benchmark_ar_1280x800.png` (`1296x839`, `WS=154.80 MB`, `Priv=186.35 MB`, `Exit=0`) — Arabic RTL Before & After Benchmark at `1280x800`
- `phase4c_benchmark_en_2560x1440.png` (`2576x1479`, `WS=155.60 MB`, `Priv=188.46 MB`, `Exit=0`) — English LTR Before & After Benchmark at QHD `2560x1440`
- `phase4c_health_ar_1280x800.png` (`1296x839`, `WS=157.32 MB`, `Priv=188.91 MB`, `Exit=0`) — Arabic RTL Post-Tweak Health Check at `1280x800`
- `phase4c_health_en_2560x1440.png` (`2576x1479`, `WS=154.68 MB`, `Priv=187.29 MB`, `Exit=0`) — English LTR Post-Tweak Health Check at QHD `2560x1440`
- `phase4c_profiles_dialogs_en_1280x800.png` (`1296x839`, `WS=156.88 MB`, `Priv=189.89 MB`, `Exit=0`) — English LTR Gaming Profiles showing native Windows `Save As...` & `Browse & Validate...` dialog controls

### Sustained Normalized Idle Overhead (Balanced Mode, 32 Logical Cores, 10s Warmup + 30s / 6×5s Interval)
- **Normalized Idle CPU:** **`0.117%` average** (`0.263%` max across 6×5s samples: `0.263%`, `0.243%`, `0.000%`, `0.019%`, `0.000%`, `0.175%`)
- **Working Set (RAM):** **`153.99 MB` average** (`153.50 -> 154.14 MB`, max `154.14 MB`, flat trend `+0.64 MB` over 30s)
- **Private Bytes:** **`185.85 MB` average** (`185.25 -> 185.95 MB`, max `186.00 MB`, flat trend `+0.70 MB` over 30s)
- **Threads / Handles:** `57` threads, `968` handles, clean `ExitCode=0`, zero leftover processes.

---

## 4. Remaining Limitations & Exact Next Development Task

1. **Mandatory Disposable Windows 10 & Windows 11 VM Acceptance (`VM-01..VM-14`) Remains Pending:** No hypervisor/VM is installed on this host; all real Windows write paths (`Apply to Real Windows`, real UAC worker execution, real System Restore creation, real `SPI_SETANIMATION`, real DPAPI `LocalMachine` key sealing, hard power-off crash recovery, and Safe Mode recovery) remain structurally disabled.
2. **Unresolved Phase 3B Security Requirements Preserved:** Separate-Admin parent-PID handle verification and safe `Scope::User` handling under Separate-Admin UAC remain explicitly tracked prior to enabling live writes.
3. **PresentMon Summary P50 Detail:** Indexed `SavedSessionSummary` does not store `median_frame_time_ms` (P50); P50 is extracted from full `SavedGameSessionRecord` (`from_saved_record`) and honestly reported as `N/A` when comparing summary-only records (never approximated from Avg FPS).
4. **Exact Next Development Task:** Provision an approved disposable Windows 10 (`22H2`) + Windows 11 (`24H2`/`26300`) VM and execute the mandatory `VM-01..VM-14` acceptance suite via `scripts/v7_vm_acceptance_harness.ps1` before enabling live Windows writes or adding any new real-write adapters (or await explicit user direction for any remaining offline V7 polish/packaging milestone).
