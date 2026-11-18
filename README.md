# PC DETECTIVE X — Native Rust source

A best-effort native Rust / egui prototype for investigating Windows hardware telemetry, event logs, memory pressure and unclean exits. It is source code, not a prebuilt app.

- **Start:** `docs/IMPLEMENTATION_STATUS.md` — source changes, limitations, exact unavailable Cargo outputs.
- **Build:** `build_windows.ps1` — run on Windows with Rust stable MSVC, Visual Studio C++ Build Tools and Windows SDK installed.
- **Benchmark:** `docs/MEASURE_ON_WINDOWS.md` — how to record measured CPU/RAM/storage in ECO/BALANCED/DEEP.
- **Safety Audit:** `docs/SAFETY_AUDIT_V5.md` — read-only code-path inventory and safety controls.
- **Privacy:** AI is optional and off by default. Export redaction is on by default, but inspect any report before sharing. Settings, telemetry, blackbox, and exports belong in `%LOCALAPPDATA%\PCDetectiveX` when run on Windows.

## Key limitations

A crashed process may leave an unclean session journal; this does not prove a whole-system freeze. No kernel drivers are installed. Many sensors are unavailable if no supported API exists. Full SSD SMART, live PresentMon ETW, and complete Arabic localization are **not yet delivered**.

## Latest static hardening

See `docs/PRE_ANTIGRAVITY_REVIEW.md` and `docs/ANTIGRAVITY_HANDOFF.md` for the 2026-11-12 improvements and the exact verification requirements. Compilation remains unverified.
