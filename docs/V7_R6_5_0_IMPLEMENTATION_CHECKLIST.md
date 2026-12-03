# R6_5_0 implementation and acceptance

The inherited source checkpoint is `04eb140`. This checklist records the reviewed state of the interrupted implementation. An unchecked item still requires implementation or evidence.

| Phase | Status and acceptance requirement |
|---|---|
| 0 | Preserved R6_4_6 installer verified by SHA-256. Existing physical restoration receipt checked, no new restoration. |
| 1 | Correct logging group SID, permission-aware PresentMon errors, explicit recording consent, group verification, and separate recovery inspection. Pending installed-worker UAC and fresh sign-in token tests on a disposable guest. Elevated-launch scan needs runtime verification. |
| 2 | Supported game selection replaces arbitrary high CPU/RAM attachment; Roblox recognized. Pending real frame and auto-save proofs with consent. |
| 3–4 | Atomic store now includes before/after snapshots; legacy libraries load without losing session baselines. Post-reboot and recovered stages, repeated sampling, conditions, transaction links and session retention require verification. |
| 5–6 | Post-apply readback and refresh coalescing under development. Verify stale scan, cancellation, concurrent edits, policy/absence, partial failure and exact recovery. |
| 7 | Existing profile persistence, import/export and preview available. Three-state workflow and production eligibility reconciliation remain open. |
| 8–11 | Review Health Check, Hardware and Simple/Advanced routes. |
| 12–14 | Reconcile 145 rows, service dependencies, Xbox, protected readbacks and recovery readiness. Retain protected worker checks. |
| 15–17 | Validate both GUI languages, console visibility, installer branding and ACL regression. |
| 18 | Attribute process changes to actual running services and report overhead without changing host settings. |
| 19–20 | Rebuild all four executables and installer, run Release QA and affected disposable-guest tests, inspect fresh screenshots; manual physical testing after verified package. |

### December 3 checkpoint evidence

- `138148f`: monitoring group, consent receipts and benchmark persistence. Two focused monitoring tests and one persisted baseline test passed on Windows. A guest membership grant and fresh token remain untested.
- `86b6b3b`: installer wording, shortcuts and branded images. Image decoding and static packaging validation passed. Inno compilation and screenshots remain pending.
- Later source adds explicit absence checks for DWORD/TCP readback, retention of saved gameplay baselines, accurate recovery/service health and Simple/Advanced navigation. New tests require a fresh, fixed-revision build after the gaming gate clears.
