# R6_5_0 implementation and acceptance

The inherited source checkpoint is `04eb140`. This checklist records the reviewed state of the interrupted implementation. An unchecked item still requires implementation or evidence.

| Phase | Status and acceptance requirement |
|---|---|
| 0 | Preserved R6_4_6 installer verified by SHA-256. Existing physical restoration receipt checked, no new restoration. |
| 1 | Correct logging group SID, permission-aware PresentMon errors, explicit recording consent, group verification, and separate recovery inspection. Pending installed-worker UAC and fresh sign-in token tests on a disposable guest. Elevated-launch scan needs runtime verification. |
| 2 | Supported game selection replaces arbitrary high CPU/RAM attachment; Roblox recognized. Pending real frame and auto-save proofs with consent. |
| 3–4 | Atomic store now includes before/after snapshots; legacy libraries load without losing session baselines. Post-reboot and recovered stages, repeated sampling, conditions, transaction links and session retention require verification. |
| 5–6 | Post-apply readback and refresh coalescing under development. Verify stale scan, cancellation, concurrent edits, policy/absence, partial failure and exact recovery. |
| 7 | Simple three-state editor and atomic save, duplicate, edit and review through Tweaks. Advanced import/export retained. Known supported adapters distinguished in compatibility reporting. Targeted save/reopen and all-or-nothing staging regression passed. Visual and real-worker acceptance pending. |
| 8–11 | Review Health Check, Hardware and Simple/Advanced routes. |
| 12–14 | Reconcile 145 rows, service dependencies, Xbox, protected readbacks and recovery readiness. Retain protected worker checks. |
| 15–17 | Validate both GUI languages, console visibility, installer branding and ACL regression. |
| 18 | Attribute process changes to actual running services and report overhead without changing host settings. |
| 19–20 | Rebuild all four executables and installer, run Release QA and affected disposable-guest tests, inspect fresh screenshots; manual physical testing after verified package. |

### December 3 checkpoint evidence

- `138148f`: monitoring group, consent receipts and benchmark persistence. Two focused monitoring tests and one persisted baseline test passed on Windows. A guest membership grant and fresh token remain untested.
- `86b6b3b`: installer wording, shortcuts and branded images. Image decoding and static packaging validation passed. Inno compilation and screenshots remain pending.
- Later source adds explicit absence checks for DWORD/TCP readback, retention of saved gameplay baselines, accurate recovery/service health and Simple/Advanced navigation. New tests require a fresh, fixed-revision build after the gaming gate clears.

### December 4 reconciliation

- Phases 1–2: the grant, fresh logon token, non-elevated ETW frame capture and automatic game session still require separate runtime evidence. Cross-account UAC is rejected by the worker. The SID and focused consent tests cover only part of this workflow.
- Phases 3–6: the stored before/after pair, startup retention and exact readback cases exist in source. Post-reboot/recovered comparisons, repeated windows and transaction associations remain open.
- Phases 8–11: storage model, free capacity and power-plan name are now presented from existing observations. Advanced-only hardware capabilities and Bluetooth presence/error cases need GUI verification.
- Phases 12–14: the complete catalog matrix records 96 compiled adapters, 44 protected rows, four informational rows and one conditional row without an adapter. See `V7_ELIGIBILITY_AND_SECURITY_RECONCILIATION.md`. Runtime qualification and service-specific dependency review are separate gates.
- Phases 15–20: installer artwork and copy are present. Visuals, process attribution, overhead, real ETW and a new release require current evidence.

- Resource comparisons now store four capture stages, sample count and duration, workload, power plan, inventory time and tracked transaction IDs. Recovery comparisons require matching successful production rollback receipts. Legacy baseline loading, receipt rejection, repeated sampling and stage prerequisites passed with all 27 library tests in target/r650-series-receipts-20261204T131728987Z.log. Reboot and actual protected rollback are pending guest acceptance.

- Phases 1–4: first-launch consent enables local automatic recording and saving. New session checkpoints retain the observed hardware, power scheme and tracked transaction IDs. Historical comparisons no longer import current ping, process count or hardware. Saved sessions without these fields remain usable. Post-reboot comparisons require a strictly later parsed boot time. The completed log target/r650-recording-20261204T132154307Z.log records 27 library, 11 game history, 8 benchmark/health and 8 smart-auto regressions passed (54 total). Real ETW, reboot and recovery remain pending.

- Phase 5/6/12/13/14: the purple Apply action stays on the right in both languages. Confirmation uses a centered, scrollable window. Protected rows display actual startup, task or policy observations. Unknown values no longer render as OFF. Recovery requires a verified worker receipt in this session; visible files or an old timestamp cannot establish integrity. Missing applied counts or transaction/restore point receipts fail verification. Xbox package lookup errors fail closed for a system-wide service, explicit stop targets take the same inventory gate as disabling, and unreadable service snapshots cannot default to Stopped. Worker 7/7, root library 30/30 and bilingual headless redesign 10/10 passed in target/r650-{eligibility,recovery-ui}-20261205T101336577Z.log. Real protected writes remain guest-only acceptance.

- Phases 3/7/8/12/13/18: comparisons offer a 60-second settling interval, distinct service-host process counts and names of services entering or leaving the running set. The fixed read-only inventory reuses a single Win32_Service enumeration. Profiles share the Tweaks card frame, title and description. Windows Security opens only from an explicit button. Eligible disabled Xbox/printing services can stage manual startup safely, including when disabling remains blocked. Health handles a completely unreadable catalog. Passed 32 library, 8 benchmark/health and 10 redesign tests in target/r650-context-ui-20261205T101844376Z.log. The extracted PowerShell service-host probe also distinguished a shared PID and rejected an unknown PID. Timing and operating system acceptance remain pending.

- Phases 16–17, installer simulation: the S19 upgrade fixture inherited the protected production RecoveryRoot and received access denied, so its dependent S20/S21 fixtures had no backup. All simulated helper calls now supply a temporary recovery root. Independent verified rerun: 37/37 passed in target/r650-installer-isolated-20261205T102117191Z.log (first run 34/37). Production helper ACLs are unchanged. Installer manifest now labels visual.animation as the host canary scope. No installer was executed.
