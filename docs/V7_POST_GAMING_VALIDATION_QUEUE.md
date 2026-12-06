# PC DETECTIVE X V7 (`R6_5_0`) — Post-Gaming Validation & Release Acceptance Results (`2026-12-06`)

> **GAMING SAFETY GATE STATUS:** **VERIFIED CLEAR** (`GAMING_GATE_CLEAR=True`, `IS_ADMIN=False`, `rustc 1.94.1`, all 3 Hyper-V VMs `Off` / `0 GB`). Stages 1–5 completed cleanly on `feat/v7-comprehensive-optimizer` at **`fbf7c85`**; Stages 6–7 remain honestly marked `BLOCKED` / `PENDING` below.

---

## Verified Execution Summary (`fbf7c85` — `2026-12-06`)

| Stage | Scope | Status | Verified Evidence |
|---|---|---|---|
| **Stage 1** | Gaming Safety Gate, `rustc 1.94.1`, clean Git baseline (`f4421a6` -> `19d558c` -> `fbf7c85`) | **PASS** | `GAMING_GATE_CLEAR=True`, `IS_ADMIN=False`, clean working tree |
| **Pre-Build Checks** | Neutral `Checking…` loading state, `CreateProcessWithTokenW` 237-char stdin pipe for elevated-launch scan, `message_ar` Arabic shaping in Recovery Diagnostics, zero missing glyphs (`More`/`Advanced +`), RTL apostrophe isolation | **PASS** | Commits `19d558c` & `fbf7c85` + 4 new passing unit tests + refreshed DX12 visual review |
| **Stage 2A/2B** | `cargo +1.94.1 fmt -- --check` & `cargo +1.94.1 clippy --all-targets --locked --offline -- -D warnings` (all 3 crates) | **PASS** | `0` format diffs, `0` Clippy warnings across `recovery`, `optimizer`, root |
| **Stage 2C** | Full 3-crate Release test suite (`--release --locked --offline`) | **PASS** | **`441 passed, 0 failed, 3 ignored`** (`recovery` `36/0/1`, `optimizer` `58/0/0`, `root` `347/0/2`, `target/r650-full-release-tests.log` + re-run in `v7_build_recovery_package.ps1` at `fbf7c85`) |
| **Stage 3** | `v7_release_qa.ps1 -Mode Safe`, `v7_installer_acl_simulation.ps1`, `optimizer/tests/*.ps1` | **PASS** | Safe QA `fd4c6904387e4a80a8129487028ca306/report.json` (`0`), ACL sim **`37/37`**, all 6 optimizer PS1 probe/guard suites `PASS` |
| **Stage 4** | Dependency-ordered 4-EXE build (`v7_build_recovery_package.ps1`) + Inno Setup `6.7.3` `R6_5_0` installer (`package_v7_installer.ps1`) | **PASS** | `dist\R6_5_0_PRODUCTION_UX_PACKAGE\PCDetectiveX-7.0.0-rc1-Setup.exe` (`8,967,794` B), **SHA-256 `8946DA9F44EE2E06F1D1EB0E143412605517048C664C975AF2CD13F91A9B0333`**, `PE=2` GUI/worker, `asInvoker`, `0` `VCRUNTIME140.dll`, cross-binary SHA-256 pins verified |
| **Stage 5** | `24` fresh DX12 screenshots (EN & AR RTL), Win32 `EnumWindows` zero-console probe, 60s steady-state idle overhead vs `R6_4_6` | **PASS** | `C:\PCDX\visual_evidence\v7_r6_5_0_ui\` (`24/24` PNGs, visually verified), `0` visible consoles, `0` lingering children, `WS 155.7->156.9 MB` (vs `R6_4_6` `157.2 MB`), `Handles 968->960` (vs `R6_4_6` `986`), `CpuAvg 0.141%` (`0.000%–0.016%` idle floor), clean `WM_CLOSE` exit `0` |
| **Stage 6A** | Clean Host QA (`-Mode Host`) & Live Disposable VM Acceptance (`QA10` Win10 + `QA11` Win11) | **BLOCKED** | Physical host preserves `%LOCALAPPDATA%\PCDetectiveX` & `C:\ProgramData\PCDetectiveX\Recovery` (clean-host preflight intentionally blocks); guest credentials not stored on host. All VMs remain `Off` (`0 GB`) with prior checkpoints untouched. |
| **Stage 6B** | Live Non-Elevated DXGI ETW Gameplay FPS Capture (`S-1-5-32-559` -> fresh logon -> PresentMon 2.6.0 -> Before & After) | **PENDING** | Hyper-V Basic Display Adapter yields `0` DXGI swapchain rows; pending controlled physical GPU trial or clean WDDM environment. |
| **Stage 7** | Public GA Gate — EV/OV Authenticode code signing + SmartScreen reputation | **BLOCKED** | External signing certificate prerequisite (`NO-GO` for Public GA). |

---

## Verified `R6_5_0` Binary & Installer Digests (`fbf7c85`)

- `dist\R6_5_0_PRODUCTION_UX_PACKAGE\PCDetectiveX-7.0.0-rc1-Setup.exe`: `8946DA9F44EE2E06F1D1EB0E143412605517048C664C975AF2CD13F91A9B0333`
- `pc-detective-x.exe` (`PE=2`): `4041B7614974B7C4BB2DBD41997A52CE2CDD8F4E891CFE53823CDE5D71D11A26`
- `pcdx-optimizer-worker.exe` (`PE=2`): `56ECEE5CFACEF63CEFD108C83C756619019BD0123CAF04D054F7F6117984C0B5`
- `pcdx-emergency-recovery.exe` (`PE=3`): `CD2EE957BA036CFF1CB116CFFC641E993174165E46F6812EE9F17A588040CE12`
- `pcdx-optimizer.exe` (`PE=3`): `2ABB8E3ADBA7EC7B14117401DAE1B483E9D861B29683644179675803941401D8`
- **Preserved `R6_4_6` Baseline (100% Untouched):** `dist\R6_4_6_PRESERVED\PCDetectiveX-7.0.0-rc1-Setup.exe` (`91CABDC0FC5818F9B70D742C5977C82D9953760DCD3BFDBBD88A56AAF26545CD`)

---

## Remaining Validation Commands for Clean Builder / Disposable VM & Public GA

### Stage 6 — Clean Builder Host QA, Disposable VM Acceptance (`QA10`/`QA11`) & Live GPU ETW (`BLOCKED` / `PENDING`)
- **Affected Guest Acceptance (Disposable Clones/Temporary Checkpoints ONLY — NEVER overwrite `01_CLEAN_WIN11` or `11_QA*_R6_4_4_ALL_ACCEPTANCE_PASSED`):**
  - Clean install / in-place upgrade over `R6_4_6` / repair / uninstall preservation.
  - Elevated-launch de-elevated scan (`CreateProcessWithTokenW` same-user vs fail-closed separate-admin).
  - Live Apply + authoritative readback + coupled BroadcastDVR (`GameDVR_Enabled` + `AppCaptureEnabled`) rollback + post-reboot & post-recovery 4-stage System Resources comparison + Simple Profile Apply & exact rollback + standalone `pcdx-emergency-recovery.exe`.
- **ETW Acceptance (`PENDING` — Requires Clean WDDM/Physical-GPU Windows Environment):**
  - Hyper-V Basic Display Adapter emits `0` DXGI swapchain frames, so full non-elevated ETW acceptance (`S-1-5-32-559` grant -> fresh logon token -> live PresentMon 2.6.0 FPS capture -> automatic game detection & session finalization -> persistent `.pcdxs` archive -> same-game Before & After comparison) requires a clean disposable Windows environment with real GPU rendering (or separate user-approved physical manual trial after `R6_5_0` passes Stages 1–5).
  - **Clean Builder Preparation Option (when clean Host QA is needed off this physical PC):** Provision a clean disposable Windows 11/10 VM with pinned Rust `1.94.1-x86_64-pc-windows-msvc`, offline Cargo cache, and pinned Inno Setup `6.7.3` (`0A875703...`) containing zero pre-existing `%LOCALAPPDATA%\PCDetectiveX` or `C:\ProgramData\PCDetectiveX` data.

### Stage 7 — Public GA Gate (External Prerequisite)
- EV/OV Authenticode code signing with RFC 3161 timestamping on all release binaries, shipped `.ps1` scripts, and `PCDetectiveX-7.0.0-rc1-Setup.exe` + Microsoft SmartScreen reputation verification.
