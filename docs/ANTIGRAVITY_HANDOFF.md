# PC DETECTIVE X — Actual Windows Build Handoff

**This is a native Rust source tree, NOT a verified executable.** Preserve every existing source file; do not replace the project with a demo or a web frontend.

## Intended workflow

1. Extract the ZIP into an ordinary user-writeable Windows folder, e.g. `C:\dev\pc-detective-x`.
2. In Antigravity: **Open Folder** containing `Cargo.toml`. Read `README.md`, `IMPLEMENTATION_STATUS.md`, and this document.
3. Verify Rust stable MSVC, Visual Studio C++ Build Tools and Windows SDK. Install missing toolchains only with explicit user consent from official sources.
4. Run `cargo fmt --all`, `cargo check --target x86_64-pc-windows-msvc`, `cargo test --release --target x86_64-pc-windows-msvc`, `cargo clippy --all-targets --target x86_64-pc-windows-msvc -- -D warnings`, `cargo build --release --target x86_64-pc-windows-msvc`.
5. Fix actual compiler/type/dependency errors, rerun every command, and retain complete logs. Do not change the app architecture or remove tests merely to satisfy the build.
6. Test on the local Windows host with real CPU/RAM/NVIDIA/Windows event data. Never replace missing sensors with fake values. Confirm no changes to BIOS, drivers or boot security.
7. Exercise clean exit, forced process termination, restart recovery, storage IOCTL, tray actions, startup opt-in, report exports, local AI and remote-AI denial/consent.
8. Measure idle and background CPU/RAM and disk usage for ECO, BALANCED and DEEP; targets are not measured facts until benchmarked.
9. Only after successful tests, produce and locate the `.exe` at `target\x86_64-pc-windows-msvc\release\pc-detective-x.exe`.

## High-priority remaining gaps

- Compiler/runtime and MSVC linking verification on Windows are completely outstanding.
- Fully device-specific NVMe SMART health log (remaining life %, media errors, unsafe shutdown counts) is not implemented. `IOCTL_STORAGE_PREDICT_FAILURE` is not a substitute for complete NVMe SMART.
- No continuous native PresentMon/ETW frame-time capture; only external CSV import is implemented.
- Full Arabic localization is incomplete and Arabic shaping / mixed Arabic-English glyph ordering must be tested in Windows UI.
- Tray hide/restore/minimize behavior may differ on Windows; needs a hands-on test.
- Driver-sensitive sensors may be unavailable, which is a valid status; do not silently load unsigned drivers.
- AI remote endpoint requires review of any typed question before transmission; redaction currently covers the program's generated summaries but not free-form user input.
- BlackBox mmap flush and recovery behavior must be tested under forced termination and abnormal power loss. A BlackBox observation gap is not proof of exact hang duration.
- Native Rust only; no Electron/Tauri/React/Python or C# runtime sidecar.

## Acceptance definition

`cargo build --release` is NOT the only acceptance criterion. Require passing tests and a real Windows UX check, including saved telemetry across restarts, sensor support states, report exports, and measured performance. Do not claim that complete root-cause detection is possible for silent hard locks: only evidence-supported hypotheses are valid.
