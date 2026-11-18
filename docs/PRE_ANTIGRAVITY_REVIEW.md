# Pre-Antigravity Source Review — 2026-11-12

**Result: Source improved, uncompiled and untested; no Windows EXE.**

## Changes in this handoff iteration

- Added strict URL parsing (`url::Url`) for AI endpoints; only HTTP loopback is permitted by default and HTTPS endpoints require explicit remote opt-in. Redirect following is disabled to avoid unintentional remote uploads.
- Added `tests/ai_endpoint_test.rs` covering spoofed localhost URL userinfo, non-HTTPS remote endpoints, and opt-in behavior.
- Moved slow read-only Deep Scan execution off the primary collector loop into a named separate Rust thread so regular telemetry / BlackBox sampling is not blocked by each scan.
- Reduced native process-handle queries by filtering for display/monitoring candidates before opening handles.
- Guarded process private-memory history by PID **and process start time**, to avoid false memory leak slopes when Windows reuses PIDs. Pruned departed process records.
- Bounded the database write backlog at 256 frames and logged write errors; prolonged disk failures cannot grow its memory without bound.
- Increased bounded UI telemetry queue capacity from 4 to 64 to reduce lost on-screen samples during UI pause/minimization. Database / BlackBox persistence remains separate.
- Corrected displayed disk throughput so intervals without a disk poll repeat the latest real observation instead of fabricating a zero rate.
- Changed all settings updates to propagate to the collector via nonblocking `try_send`, not only performance mode changes; persistent settings update on accepted dispatch.
- Avoided possible indefinite wait in the UI Drop path by using a bounded shutdown command timeout.
- Clarified the consent wording for remote AI: the typed question is transmitted verbatim and may contain sensitive information.
- Updated `build_windows.ps1` to run `cargo fmt --all` before the strict format-check/build sequence.

## Verified without Rust

- TOML parsed by Python's `tomllib`.
- Each ZIP artifact integrity-checked.
- Static presence of key modules and Rust test files verified.

## Not verified

- `cargo fmt`, `cargo check`, `cargo test`, `cargo clippy`, and `cargo build --release` could not be run in this Linux environment because neither `cargo` nor `rustc` is installed.
- Windows linker, native Win32 API call signatures, tray UI, hardware telemetry, crash recovery timing, and resource consumption remain unverified.
- Last version's `IMPLEMENTATION_STATUS.md` describes additional incomplete features; these still apply.

## Important caveat

These static code modifications have **not** been compiler-validated. They are engineering preparation for Antigravity, not a verified shipping build. Do not ignore compiler errors or remove safety checks to get an EXE.
