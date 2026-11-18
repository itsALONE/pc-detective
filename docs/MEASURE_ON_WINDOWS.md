# Windows verification and performance procedure

This source archive was edited in an environment without Rust, Cargo, Microsoft MSVC, a Windows SDK or hardware sensor access. **No build, test, benchmark or executable is claimed to have succeeded.**

## Build

On Windows 10/11 x64, install Rust stable MSVC via [rustup](https://rustup.rs/), Visual Studio C++ Build Tools, and Windows SDK. In PowerShell in the project folder:

```powershell
.\build_windows.ps1
```

This runs `cargo fmt --check`, `cargo check`, `cargo test --release`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release`, all for x86_64-pc-windows-msvc. A **successful** build places `pc-detective-x.exe` under `target\x86_64-pc-windows-msvc\release\`.

## Performance evidence collection

Run each mode for at least five minutes and record the application's own **Self Overhead** display (CPU %, working set MiB, database writes, sample duration). Cross-check with Windows Task Manager and Windows Performance Recorder for disk writes. Measure at idle with no other heavy applications, then again under known load. Report median/p95 CPU, working-set memory, database growth, and sample overhead for ECO, BALANCED, DEEP. Do not imply figures from the design target are measurements.

## Sensor and feature verification

- Compare actual CPU/RAM data against Task Manager; all unsupported sensors must be shown as unavailable.
- Verify NVIDIA readings against an established NVML tool; DXGI process VRAM must not be labeled machine-wide VRAM.
- Test `Kernel-Power 41` as a symptom only; WHEA-17/19 corrected; WHEA-18 fatal error but not verified CPU root cause.
- Compare parsed Windows Event XML to Event Viewer for System and Application channels.
- Test NVMe sensor queries as standard user and admin; value must be unavailable, not invented, on unsupported devices.
- Kill the application in Task Manager (without crashing Windows); on relaunch, verify the BlackBox is identified as an *unclean app session* and recovered records are not falsely labeled as an OS crash.
- Close the application normally and verify `clean_shutdown_flag` and persisted settings.
- Test tray functionality before relying on minimized operation; Windows native event-loop integration has not been verified.
- Import a real PresentMon CSV to `%LOCALAPPDATA%\PCDetectiveX\imports\presentmon.csv` and run Deep Scan; this is **import analysis**, not real-time ETW capture.
- Verify report redaction and permissions; never upload reports automatically.

## Known outstanding work

- Windows compile and runtime verification, including exact 0.58 API compatibility; all tests are currently unexecuted.
- True live PresentMon/ETW tracing with Windows' trace session APIs (native Rust) is not yet implemented; CSV import is wired instead.
- Full NVMe SMART protocol-specific health log (remaining life, unsafe shutdowns, media errors) is not implemented; only read-only temperature and predicted-failure IOCTL queries are attempted.
- Reliable mapping for multi-device/Storage Spaces volumes requires the volume disk extents API; current code uses `IOCTL_STORAGE_GET_DEVICE_NUMBER` and does not claim mappings where it fails.
- Crash journal's last flush cannot guarantee power-failure persistence; recovered gap to reboot event is NOT an exact freeze duration.
- Native tray behavior, text shaping/Arabic bidi, and remote HTTPS credential handling have not been tested on Windows.
- egui screens contain baseline functionality but the complete professional UX and advanced root-cause automation are still in progress.
