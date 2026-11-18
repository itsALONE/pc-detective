# PC DETECTIVE X — updated-source handoff

Please read **IMPLEMENTATION_STATUS.md** for the actual feature/defect matrix, exact attempted command output, incomplete functionality and limitations. Read **MEASURE_ON_WINDOWS.md** for resource benchmark steps.

This folder contains a real native Rust codebase, **not an EXE**. No Rust toolchain or MSVC was available in the authoring environment. Sources have not yet passed compilation and can still contain errors; do not regard them as production-ready.

On Windows with stable Rust MSVC toolchain, C++ Build Tools and Windows SDK installed, run `./build_windows.ps1` from PowerShell. Fix any compiler errors it reports and repeat until all checks pass.
