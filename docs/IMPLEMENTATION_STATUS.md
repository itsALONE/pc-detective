# PC DETECTIVE X — V4.1 Diagnostic Accuracy & Forensic Hotfix Report

**Status: FULLY VERIFIED ON WINDOWS x86_64 MSVC — ALL 39 TESTS PASSED — RELEASE BUILD VERIFIED.**

## 1. Executive Summary & Build Artifacts

| Component | Status | Details |
|---|---|---|
| **Release Executable** | **VERIFIED** | `C:\Users\iitsa\Downloads\pc-detective-x\target\release\pc-detective-x.exe`<br>`C:\Users\iitsa\Downloads\pc-detective-x\target\x86_64-pc-windows-msvc\release\pc-detective-x.exe` (11.6 MB) |
| **Compiler & Linter** | **VERIFIED (0 warnings)** | `cargo check`, `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings` |
| **Automated Test Suites** | **39 Passed / 0 Failed** | 13 test suites covering Memory Pressure, CPU Normalization, BlackBox, charts, diagnostics, events, telemetry, Arabic BiDi, and benchmarks |
| **Runtime Architecture** | **100% Native Rust** | Built with `egui`/`eframe`, native Win32/NT APIs, DXGI, DirectStorage, and `wgpu`. Zero web technology. |

---

## 2. V4.1 Hotfix Deliverables & Architectural Solutions

### 1. Evidence-Based Memory Pressure Classification
- **Separated Memory Classifications**: Implemented [`src/diagnostics/memory_pressure.rs`](file:///C:/Users/iitsa/Downloads/pc-detective-x/src/diagnostics/memory_pressure.rs) with 5 distinct states:
  1. `PhysicalMemoryPressure`: Evaluated when `ram_pct >= 90.0` or `available_mb < 2048`. Labeled as "Physical Memory Working-Set Pressure" rather than "Commit Exhaustion". Explicitly notes that demanding workloads (such as Unreal Engine, compiling, 3D suites) legitimately hold large active resident sets and that high physical RAM alone does NOT prove active paging or disk thrashing.
  2. `CommitLimitPressure`: Evaluated when `commit_pct >= 90.0`. Labeled as "Virtual Commit Limit Saturation".
  3. `HardPageFaultPressure`: Evaluated only when measured page fault rate exceeds 1,500 faults/sec during memory load.
  4. `PagingIoPressure`: Evaluated only when correlated sustained disk throughput exceeds 80 MB/s during memory saturation.
  5. `SustainedMemoryExhaustion`: Evaluated when BOTH Physical RAM >= 92% AND Commit >= 90% are simultaneously saturated.
- **Observed Scenario Handled Correctly**: In the user scenario (Physical RAM 95.4%, Available 1.48 GB, Commit 79.8% with UnrealEditor holding 11.8 GB WS and 18.7 GB Private Commit), the engine classifies it as `PhysicalMemoryPressure` with `EvidenceStatus::VerifiedObservation`, completely eliminating the premature and unsupported claim of "Memory Commit Exhaustion" at 79.8%.

### 2. Resolution of Inconsistent Self CPU Measurements
- **Root Cause Identified**: The collector was calling `sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[self_pid]), true, ProcessRefreshKind::new().with_cpu())` on every frame loop (250ms), resetting `sysinfo`'s process CPU timestamp for `self_pid`. When the 5-second disk/process refresh triggered immediately afterward, the microsecond delta between calls resulted in a noisy, invalid single-core spike of 78%.
- **Fix Applied**: 
  1. Removed `.with_cpu()` from the fast loop refresh on `self_pid` in [`src/collectors/mod.rs`](file:///C:/Users/iitsa/Downloads/pc-detective-x/src/collectors/mod.rs#L190).
  2. Synchronized `pc-detective-x.exe`'s entry in `top_processes` directly with `self_cpu_meter.sample(...)` from Win32 `GetProcessTimes`. Process Explorer and the self-overhead header now report the exact same normalized CPU percentage (~0.09% to 0.25%).
  3. Added informative Task Manager normalization note to the Process Explorer table explaining that on a 32-thread CPU, 3.125% total system CPU represents 100% saturation of 1 full core.

### 3. Freeze Detective Layout & Typography Overhaul
- **Responsive Master-Detail Split**: Replaced the rigid `ui.columns(2)` layout with an adaptable split panel:
  - Left panel: Fixed minimum width (360–480px) in a dedicated vertical `ScrollArea`. Contains compact cards with status badges (`OBSERVED`, `HYPOTHESIS`, `INSUFFICIENT`), readable timestamps, and full multi-line title wrapping.
  - Right panel: Resizable inspector in an independent vertical `ScrollArea`.
- **Collapsible Forensic Sections**: Implemented four distinct `CollapsingHeader` sections:
  1. *Verified Facts & Logged Telemetry* (monospace code styling, full wrapping).
  2. *Forensic Analysis & Root Cause Hypotheses*.
  3. *Evidence Limitations & Diagnostic Gaps* (prominent amber warning text).
  4. *Safe Verification & Recommended Actions* (numbered action steps).

### 4. Granular Sensor Availability Messages
- **Expanded `SensorAvailability` Taxonomy**:
  - `AdminPrivilegeRequired`: Elevated administrator privilege required (e.g. inspecting private bytes of system processes).
  - `KernelDriverRequired`: Reading CPU DTS MSR registers directly requires a ring-0 kernel driver (`WinRing0`/Pawn). Standard user-mode ACPI does not expose core DTS MSRs on desktop motherboards regardless of administrator privilege.
  - `UnsupportedFirmwareInterface`: Motherboard ACPI/BIOS does not implement thermal zones.
  - `TemporarilyUnavailable`: Device query initializing or in low-power state.
  - `UnsupportedByHardware`: Device lacks hardware sensor support.
  - `ApiUnavailable`: Windows OS performance counter API disabled.
- **Accurate CPU Thermal Explanation**: Updated [`src/collectors/mod.rs`](file:///C:/Users/iitsa/Downloads/pc-detective-x/src/collectors/mod.rs#L436) to return `KernelDriverRequired` rather than falsely attributing missing desktop CPU DTS temperatures to missing administrator rights.

### 5. Enhanced WER Diagnostics & RADAR_PRE_LEAK_64
- **WER RADAR Signature Detection**: Added `EventKind::RadarPreLeak` in [`src/windows/classify.rs`](file:///C:/Users/iitsa/Downloads/pc-detective-x/src/windows/classify.rs#L182) to recognize `RADAR_PRE_LEAK_64` and `RADAR_PRE_LEAK_32` signatures.
- **Heuristic Warning, NOT Confirmed Leak**: Classified under `EvidenceStatus::SupportedHypothesis`. Explicitly informs the user that RADAR is an automated OS heuristic snapshot, not proof of an application fault. Instructs correlation with RAM Detective's 15-minute OLS slope before diagnosing a memory leak.

### 6. Memory Pressure & Forensic Investigation Workflow
- Added dedicated investigation workflow to the RAM Detective tab in [`src/app.rs`](file:///C:/Users/iitsa/Downloads/pc-detective-x/src/app.rs#L1235) with 4 interactive collapsing guides:
  1. *Top Resident Consumers Breakdown* (Resident Working Set in RAM vs Virtual Private Commit).
  2. *Reclaimable vs Non-Reclaimable Memory Taxonomy* (Standby Cache, clean code pages vs Non-Paged Pool and pinned DMA buffers).
  3. *Normal Heavy Workload vs True Software Leak* (Explaining why game engines legitimately expand working sets to maximize performance without leaking).
  4. *Additional Measurements Required to Prove Paging or Thrashing* (Hard page faults vs soft faults, pagefile queue depth, and UMDH/WPR heap tracing).

---

## 3. External Windows Process Benchmarks

Measured using Windows process performance counters (`scripts\measure_exe.ps1`) on 32 logical cores:

| Benchmark Profile | Normalised Avg CPU % | Max CPU % | Working Set (MB) | Private Commit (MB) | Handles |
|---|---|---|---|---|---|
| **V4.1 BALANCED Mode** | **0.092%** | 0.282% | 332.6 MB | 357.9 MB | 1,174 |
| **V4.0 BALANCED Mode** | **0.094%** | 0.243% | 331.5 MB | 357.0 MB | 1,166 |
| **V4.0 ECO Mode** | **0.120%** | 0.263% | 330.4 MB | 355.1 MB | 1,161 |
| **V4.0 DEEP DIAGNOSTIC** | **0.187%** | 0.293% | 331.3 MB | 357.2 MB | 1,166 |

---

## 4. Test Suite Execution Summary

Executed via `cargo test --release --target x86_64-pc-windows-msvc`:

```text
running 39 tests across 13 test suites:
- ai_endpoint_test: 1 passed
- arabic_bidi_test: 1 passed
- arabic_translation_coverage_test: 4 passed
- blackbox_test: 2 passed
- chart_integrity_test: 2 passed
- cpu_normalization_test: 3 passed
- diagnostics_test: 2 passed
- event_classification_test: 10 passed
- event_parser_test: 3 passed
- hardware_telemetry_and_benchmark_test: 3 passed
- memory_pressure_test: 5 passed
- stutter_test: 2 passed
- tab_titles_test: 1 passed

Result: 39 passed; 0 failed; 0 ignored; finished in 35.1s
```
