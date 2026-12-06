# PC DETECTIVE X V7 (`R6_5_0`) — Post-Gaming Validation & Release Acceptance Results (`2026-12-06`)

> **GAMING SAFETY GATE STATUS:** **VERIFIED CLEAR** (`GAMING_GATE_CLEAR=True`, `IS_ADMIN=False`, `rustc 1.94.1`, all 3 Hyper-V VMs `Off` / `0 GB`). Stages 1–5 completed cleanly on `feat/v7-comprehensive-optimizer` at **`47f56fc`** (building on `19d558c` / `fbf7c85`); Stages 6–7 remain honestly marked `NOT RUN` / `BLOCKED` / `PENDING` below.

---

## Verified Execution Summary (`47f56fc` — `2026-12-06`)

| Stage | Scope | Status | Verified Evidence |
|---|---|---|---|
| **Stage 1** | Gaming Safety Gate, `rustc 1.94.1`, clean Git baseline (`fbf7c85` -> `ed1f242` -> `47f56fc`) | **PASS** | `GAMING_GATE_CLEAR=True`, `IS_ADMIN=False`, clean working tree |
| **UX / RTL / User-Control Overhaul** | Dedicated `Windows Defender` tab + live Tamper Protection check, High-Risk Warning Modals for Xbox & 42 non-AV Security items + per-item `Access Denied` isolation, primary physical NIC auto-selection, Hardware consolidated Storage, Health Check fixes (`System Restore` / `wuauserv` / stale copy), Crashes 3-card Simple View + RTL split-pane, full-width RTL Running Apps/Events/RAM/CPU, larger typography, 2×2 Reports redesign, 3-tier Settings + CPU temp guide jump & highlight | **PASS** | Commit `47f56fc` + new `tests/v7_r6_5_0_ux_rtl_pack_test.rs` + `16/16` live DX12 `1920x1080` visual review pack |
| **Stage 2A/2B** | `cargo +1.94.1 fmt -- --check` & `cargo +1.94.1 clippy --all-targets --locked --offline -- -D warnings` (all 3 crates) | **PASS** | `0` format diffs, `0` Clippy warnings across `recovery`, `optimizer`, root |
| **Stage 2C** | Full 3-crate Release test suite (`--release --locked --offline`, via `v7_build_recovery_package.ps1`) | **PASS** | **`448 passed, 0 failed, 3 ignored`** (`recovery` `36/0/1`, `optimizer` `60/0/0`, `root` `352/0/2`, `target/recovery-validation-20261206T101532296Z`) |
| **Stage 3** | `v7_release_qa.ps1 -Mode Safe`, `v7_installer_acl_simulation.ps1`, `optimizer/tests/read_only.ps1` | **PASS** | Safe QA `f9d05b206a294d84be671a9c1dce188a/report.json` (`PASS`), ACL sim **`37/37`**, `read_only.ps1` `PASS` |
| **Stage 4** | Dependency-ordered 4-EXE build (`v7_build_recovery_package.ps1`) + Inno Setup `6.7.3` `R6_5_0` installer (`package_v7_installer.ps1`) | **PASS** | `dist\R6_5_0_PRODUCTION_UX_PACKAGE\PCDetectiveX-7.0.0-rc1-Setup.exe` (`9,019,414` B), **SHA-256 `0BD32AA7DB7B19986E43EB6EE028D811D552948CDA7F52F7A4444438115304E6`**, `PE=2` GUI/worker, `asInvoker`, `0` `VCRUNTIME140.dll`, cross-binary SHA-256 pins verified |
| **Stage 5** | Dedicated 16-shot `1920x1080` live DX12 EN/AR review pack (`C:\PCDX\visual_evidence\r6_5_0_review_pack\`) | **PASS** | **`16/16` PNGs** (`01_tweaks_windows_defender_tab_en.png`..`16_cpu_temp_guide_ar.png`) captured from final `pc-detective-x.exe` (`796578F6...`) and every screenshot visually inspected & verified clean |
| **Stage 6A** | Clean Host QA (`-Mode Host`) & Live Disposable VM Acceptance (`QA10` Win10 + `QA11` Win11) | **NOT RUN / BLOCKED** | Physical host preserves `%LOCALAPPDATA%\PCDetectiveX` & `C:\ProgramData\PCDetectiveX\Recovery` (clean-host preflight intentionally blocks); guest credentials not stored on host. All VMs remain `Off` (`0 GB`) with prior checkpoints untouched. |
| **Stage 6B** | Manual physical installation & re-test of updated `R6_5_0` + Live Non-Elevated DXGI ETW Gameplay FPS Capture | **PENDING** | Awaiting user manual installation & testing on physical PC (`PCDetectiveX-7.0.0-rc1-Setup.exe` was NOT auto-installed). |
| **Stage 7** | Public GA Gate — EV/OV Authenticode code signing + SmartScreen reputation | **BLOCKED** | External signing certificate prerequisite (`NO-GO` for Public GA). |

---

## Verified `R6_5_0` Binary & Installer Digests (`47f56fc`)

- `dist\R6_5_0_PRODUCTION_UX_PACKAGE\PCDetectiveX-7.0.0-rc1-Setup.exe` (`9,019,414` B): `0BD32AA7DB7B19986E43EB6EE028D811D552948CDA7F52F7A4444438115304E6`
- `pc-detective-x.exe` (`PE=2`, `18,056,704` B): `796578F6D3B2F89FEEE7B21A669919CBDFAF8990303EB7EAC552925B0B29349D`
- `pcdx-optimizer-worker.exe` (`PE=2`, `1,618,432` B): `26F6CE23627BB018075DB334904AFC2F87D5E8E93CAF3687010D3DF25F3E4534`
- `pcdx-emergency-recovery.exe` (`PE=3`, `1,292,800` B): `BE78DFFFF42ADC19D9311F47B8D025B6037949CDA755744F2B850E1137BC74CF`
- `pcdx-optimizer.exe` (`PE=3`, `950,784` B): `EFE9F999A780C9E252238CCA17B33780CD0A4894539E42473C084D24C75B005E`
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
