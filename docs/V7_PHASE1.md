# V7 milestone 1 — simulator acceptance verified (2026-11-26)

Owner at checkpoint: Codex. Branch: feat/v7-detective-optimizer. Base: ebc3276fbfea5e507b6f04dce75807463b6ad093. See the final dated CODEX_HANDOFF.md entry for the exact implementation commit. The Arabic architecture is in V7_ARCHITECTURE_AR.md. A checkpoint is not a release or a passing milestone.

## Simulator boundary and protocol

The independent recovery/Cargo.toml package has a library, an emergency CLI and its own generated offline lockfile. The diagnostic package and root Cargo.lock are unchanged. Direct dependencies serde, serde_json and crc32fast are existing repository dependency families. The CLI has no initialization command and requires an explicit existing simulator directory. Library creation requires a new directory. Tests use uniquely named temporary directories. No registry, service, task, restore-point, driver, elevation, network or user-profile adapter is present.

An exclusive file lock serializes cooperating processes. Each journal frame carries a format version, sequence, preceding checksum and CRC over domain, sequence, predecessor and payload. The separate simulated-values log records mock writes. Prepare stores typed originals, including explicit null for absence. Append writes, syncs and reads back each frame before returning. Apply persists intent, writes the mock value, records success and commits. A storage error poisons the open writer until reopen. Recovery replays validated records, inspects observed state, checks later owners and dependencies before restoration, and journals reverse-order compensation. Ready steps are skipped without touching values. Undo intents resume after interruption. Unknown third values produce a conflict. Repeated completed rollback appends nothing.

CLI: `pcdx-emergency-recovery status DIR` and `pcdx-emergency-recovery rollback DIR TX [RESOURCE ...]`. Omission of resource names selects the whole transaction. A non-empty selection must include active dependants. Status reports transaction states. CLI errors return failure.

## Evidence — 2026-11-26

Executed while gaming: rustc version check (1.94.1), baseline Git checks, SHA-256 of target/release/pcdx-sensor-helper.exe, root and recovery cargo fmt checks (both exit 0), offline locked Cargo metadata without dependencies (lib, binary and integration-test targets found), Git comparison for diagnostic sources, root manifest and lock, installer, scripts and legacy tests (no differences). No build, test, Clippy, benchmark, installer or process inspection was run. Rustfmt parses syntax but does not type-check.

At the implementation checkpoint these tests were unexecuted. At final validation all rows below passed. Function names refer to recovery/src/tests.rs except the CLI integration test in recovery/tests/emergency_cli.rs.

| Required scenario | Test |
|---|---|
| 1 Successful apply, 2 original absent, 9 repeat recovery, 11 preserve unrelated values | success_exact_absence_and_idempotence |
| 3 before write, 4 after write before receipt, 5 interrupted reopen | interruption_on_either_side_of_write; interrupted_undo_resumes_from_durable_intent |
| 6 corrupted/incomplete journal, 7 snapshot integrity | reject_damage_before_any_recovery_write |
| 8 storage write failure | storage_failure_before_intent_keeps_mock_unchanged (read-only backend handle) |
| 10 external modification, 12 overlapping transactions, 13 dependency-aware selective rollback | same_resource_external_conflict_and_dependency_order |
| 14 malformed/unsupported data | reject_damage_before_any_recovery_write; rejects_invalid_plans_and_concurrent_writer; malformed_snapshot_and_illegal_receipt_rejected |
| 15 independent CLI | independent_process_recovers_simulator |

## Validation procedure (completed)

1. Verify current branch, status, implementation commit and writer ownership. Do not inspect game or anti-cheat processes. Use the pinned project toolchain and isolated temporary test storage.
2. Run `cargo test --locked --manifest-path recovery/Cargo.toml` first. Fix and document any compile or runtime failures. Run `cargo clippy --locked --manifest-path recovery/Cargo.toml --all-targets -- -D warnings`.
3. Run both fmt checks, root `cargo clippy --all-targets --locked -- -D warnings` and `cargo test --release --locked` with isolation per existing tests. Record toolchain, exact commits, commands, exit codes, suite counts, ignored tests and reasons. Confirm root Cargo.lock and RC3 tag. Record a validated checkpoint only after the results are known.

## Unresolved risks and later gates

CRC and sequencing detect accidental damage, not malicious rewrites or removal of an entire valid trailing suffix. Same-value external writes have no distinguishable provenance. The simulator trusts its directory and cooperating writers. An invalid or partial frame blocks automatic recovery; no destructive repair or guessed state is attempted. Individual frames and logs are bounded; capacity reservation, safe compaction and recovery under genuinely exhausted storage need qualification before live use. Separate backup media, tamper-resistant storage, Windows ACLs/reparse handling, cross-build compatibility and privileged IPC are outside this checkpoint.

Fault injection/reopen tests simulate protocol boundaries; they cannot establish operating-system write ordering, directory-entry durability, physical disk flush behavior or real Windows rollback. Actual crash, power-cut, corrupted-media, restore-point, protected-worker and clean Windows VM/hardware tests remain separate future gates. Do not enable real adapters from this milestone.

## Final Phase 1 acceptance evidence — 2026-11-26

Starting HEAD 453b2edff526a27085af6b10b67be6e3da3e2202. Rust 1.94.1 x64 MSVC. Normal Windows token verified. Before compilation, read-only process and driver enumeration returned zero known game/anti-cheat matches, including ROB RUN and Easy Anti-Cheat. Name-based detection is scoped to the known list.

| Final command or probe | Observed result |
|---|---|
| cargo fmt -- --check (root and recovery manifest) | Both exit 0 |
| cargo clippy --offline --locked --all-targets -- -D warnings (both manifests, CARGO_INCREMENTAL=0) | Both exit 0, zero warnings. Incremental cache initially reported a filesystem hard-link fallback; non-incremental reruns were clean. |
| cargo build --release --offline --locked --bins (both manifests) | Both exit 0 |
| cargo test --release --offline --locked --manifest-path recovery/Cargo.toml | 10 library + 1 child-process CLI integration passed; 0 failed, 0 ignored |
| cargo test --release --offline --locked --no-fail-fast (root) | 256 passed in 33 non-empty groups; 0 failed, 2 ignored: live HWiNFO SM2 host smoke and visual screenshot seed |
| Independent release CLI probe | Copied only the executable into a fresh temp directory. Node built a v1 fixture and CRC chain independently of Rust, ending after the simulated resource write and before Applied. CLI reported Applying, restored an absent original, reported RolledBack, and a second rollback left both files byte-identical. |

All 15 mandatory scenarios in the table above have executed assertions. Added independent checks for reordered or missing interior journal frames, conflict preflight with both files byte-identical on rejection, and selective rollback persisting the exact reverse dependency order C then B with A and an unrelated sibling retained. The storage failure used a non-writable handle, not a filled physical disk.

The first regression run exposed a headless test that inspected only the first frame of a scrollable settings page. Captured painted labels confirmed that the network card filled the bottom of the viewport, with storage below it. The test now exercises real wheel events at the original viewport size, retaining English, Arabic, safe-mode, storage and archive assertions. No runtime UI changes. A sandbox run also denied local test pipes and Windows PowerShell module discovery. Final full-suite execution used a verified non-administrator token, an isolated PCDX_DATA_DIR and the standard Windows PowerShell module path, without weakening assertions, DACLs or OS settings.

Scope: simulator acceptance only. Original root Cargo.lock, runtime source, installer and RC3 tag preserved. Installer simulation, live installations, Windows restore points, driver paths, power-cut durability and emergency recovery of actual Windows settings were not requalified by this run. Next: await authorization for Phase 2; retain the future gates above.
