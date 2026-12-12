//! Authenticated Windows Recovery Engine (Phase 3 / Hardened in Phase 3B).
//!
//! Security & durability properties:
//! - Windows CNG (`bcrypt.dll`) HMAC-SHA256 frame chaining (`v2`) using a domain-separated
//!   subkey derived from a zeroizing `SecretKey32` (DPAPI-sealed via `KeyStore`).
//! - Unique 128-bit `store_id` bound into every frame MAC and head seal, blocking cross-store
//!   frame/seal transplantation.
//! - Separate atomic write-through `recovery-head.v2.seal` defending against trailing-suffix
//!   truncation and multi-frame seal rollback, with deterministic crash reconciliation when a
//!   crash occurs in the single-frame window after journal `sync_all` and before seal update.
//! - Protected original-state snapshots bound to verified `RestorePointVerification`,
//!   with separate-admin (`acting_admin_sid`) and target-user (`target_user_sid`) attribution.
//! - External modification conflict detection (including boolean flip-back on `Applied` steps)
//!   while preserving idempotent crash resume on interrupted `Intent` and `UndoIntent` steps.
//! - Selective rollback, Undo Last Optimization, and independent Emergency Recovery
//!   (none of which ever require creating a new Windows restore point).

use crate::{
    crypto::{constant_time_eq, fill_random, hmac_sha256_hex, to_hex, SecretKey32},
    keystore::{atomic_replace_file, DpapiProvider, KeyStore, KeyStoreError, StorageAclChecker},
    restore_point::RestorePointVerification,
    Change, Error, ResourceId, Result, TransactionState, Value,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

#[cfg(all(test, windows))]
mod guest_fault;

const LIMIT: u64 = 16 * 1024 * 1024;
const FRAME_LIMIT: usize = 256 * 1024;
const ENGINE_JOURNAL: &str = "recovery-journal.v2";
const ENGINE_SEAL: &str = "recovery-head.v2.seal";
const ENGINE_META: &str = "recovery-store.v2.meta";
const ENGINE_LOCK: &str = "recovery-engine.lock";
const ENGINE_MARKER: &[u8] = b"PCDX authenticated recovery v2\n";
const ZERO_TAG: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const JOURNAL_SUBKEY_DOMAIN: &[u8] = b"PCDX_RECOVERY_JOURNAL_V2";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterRead {
    Observed {
        value: Option<Value>,
        policy_controlled: bool,
    },
    Unsupported(String),
    AccessDenied(String),
    Error(String),
}

/// Pluggable backend for reading, applying, verifying, and restoring typed resources.
/// In Phase 3/3B, host tests use deterministic mock adapters; live host writes remain disabled.
pub trait ResourceAdapter {
    fn read(&self, id: &ResourceId) -> AdapterRead;
    fn apply(
        &mut self,
        id: &ResourceId,
        desired: &Option<Value>,
    ) -> std::result::Result<(), String>;
    fn verify(
        &self,
        id: &ResourceId,
        expected: &Option<Value>,
    ) -> std::result::Result<bool, String> {
        match self.read(id) {
            AdapterRead::Observed {
                value,
                policy_controlled: false,
            } => Ok(&value == expected),
            AdapterRead::Observed {
                policy_controlled: true,
                ..
            } => Err("resource became policy-controlled".into()),
            AdapterRead::Unsupported(m) => Err(format!("unsupported: {m}")),
            AdapterRead::AccessDenied(m) => Err(format!("access denied: {m}")),
            AdapterRead::Error(m) => Err(m),
        }
    }

    /// Optional hook allowing an adapter to read the pre-change baseline of `id` in the
    /// context of earlier peer steps in the same transaction (for example reading
    /// `cpu.ac-maximum` directly from the target power scheme GUID when `power.active-scheme`
    /// is also being switched in the same transaction).
    fn read_for_transaction_snapshot(
        &self,
        id: &ResourceId,
        _transaction_changes: &[Change],
    ) -> AdapterRead {
        self.read(id)
    }

    /// Compares an observed live value against a recorded (`desired` or `original`) snapshot
    /// during rollback preflight and execution. Defaults to exact equality; adapters may
    /// override for resources with OS-managed ephemeral fields (such as Windows service
    /// runtime state after reboot on Startup-Only `:keep` or `Manual` services, or per-user
    /// service LUID suffixes) while still strictly rejecting external configuration drift.
    fn values_equivalent_for_rollback(
        &self,
        _id: &ResourceId,
        observed: &Option<Value>,
        recorded: &Option<Value>,
        _original: &Option<Value>,
    ) -> bool {
        observed == recorded
    }

    /// Determines whether the live `observed` value has ALREADY converged to `original` so no
    /// restore write is needed during rollback. Distinct from `values_equivalent_for_rollback`
    /// (which authorizes rollback against OS runtime drift on `:keep`/`Manual` services): when an
    /// apply step intentionally altered runtime state (e.g., `auto:stop` or `manual:stop` stopped
    /// a running service), restore completion MUST require the service to be restarted (`Running`)
    /// rather than skipping restore because `start_mode` already matches.
    fn values_equivalent_for_restore_complete(
        &self,
        _id: &ResourceId,
        observed: &Option<Value>,
        original: &Option<Value>,
        _desired: &Option<Value>,
    ) -> bool {
        observed == original
    }

    /// Returns `true` ONLY when restoring `restored` during the current rollback pass causes
    /// Windows to synchronously mirror `target` back to its recorded original value (for example
    /// Windows BroadcastDVR coupling between `reg.appcaptureenabled` and `reg.gamedvr-enabled`).
    /// Preflight before any rollback write remains strictly unmodified so external modifications
    /// always fail closed with `Error::Conflict`.
    fn is_coupled_rollback_peer(&self, _restored: &ResourceId, _target: &ResourceId) -> bool {
        false
    }

    /// Returns `true` ONLY when an earlier step `earlier` in the same transaction legitimately
    /// created a shared parent container (e.g., an HKCU/HKLM registry subkey) so `target`'s own
    /// value is still absent (`None`), even though its pre-transaction snapshot recorded `AbsentKey`.
    /// Any external write to `target` itself (`Some(...)`) STILL fails closed with `Error::Conflict`.
    fn is_shared_container_apply_peer(
        &self,
        _earlier: &ResourceId,
        _target: &ResourceId,
        _original: &Option<Value>,
        _current: &Option<Value>,
    ) -> bool {
        false
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreMeta {
    version: u8,
    store_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthFrame {
    version: u8,
    sequence: u64,
    previous_mac: String,
    payload: String,
    mac: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeadSeal {
    version: u8,
    store_id: String,
    domain: String,
    count: u64,
    latest_mac: String,
    seal_mac: String,
}

fn frame_mac(
    key: &SecretKey32,
    store_id: &str,
    domain: &str,
    sequence: u64,
    previous_mac: &str,
    payload: &str,
) -> String {
    let mut input =
        Vec::with_capacity(store_id.len() + domain.len() + previous_mac.len() + payload.len() + 40);
    input.extend_from_slice(b"PCDX_FRAME_V2:");
    input.extend_from_slice(store_id.as_bytes());
    input.push(b'|');
    input.extend_from_slice(domain.as_bytes());
    input.push(b'|');
    input.extend_from_slice(&sequence.to_le_bytes());
    input.push(b'|');
    input.extend_from_slice(previous_mac.as_bytes());
    input.push(b'|');
    input.extend_from_slice(payload.as_bytes());
    hmac_sha256_hex(key.as_bytes(), &input)
}

fn seal_mac(
    key: &SecretKey32,
    store_id: &str,
    domain: &str,
    count: u64,
    latest_mac: &str,
) -> String {
    let mut input = Vec::with_capacity(store_id.len() + domain.len() + latest_mac.len() + 40);
    input.extend_from_slice(b"PCDX_SEAL_V2:");
    input.extend_from_slice(store_id.as_bytes());
    input.push(b'|');
    input.extend_from_slice(domain.as_bytes());
    input.push(b'|');
    input.extend_from_slice(&count.to_le_bytes());
    input.push(b'|');
    input.extend_from_slice(latest_mac.as_bytes());
    hmac_sha256_hex(key.as_bytes(), &input)
}

struct AuthenticatedLog {
    file: File,
    seal_path: PathBuf,
    store_id: String,
    domain: &'static str,
    key: SecretKey32,
    sequence: u64,
    previous_mac: String,
    seal_count: u64,
    open_mode: OpenMode,
    healed_lagging_seal: bool,
    lagging_seal_detected: bool,
    pending_temp_seal_present: bool,
}

struct JournalHead {
    count: u64,
    latest: String,
    parent: String,
}

/// Stream and authenticate one bounded frame at a time. Both reopen and read-only audit use
/// exactly the same framing, sequence and MAC checks; only reopen may subsequently heal a seal.
fn read_authenticated_frames<T: DeserializeOwned>(
    file: &mut File,
    store_id: &str,
    domain: &'static str,
    key: &SecretKey32,
    mut accept: impl FnMut(T) -> Result<()>,
) -> Result<JournalHead> {
    use std::io::{BufRead, BufReader};
    if file.metadata()?.len() > LIMIT {
        return Err(Error::Limit);
    }
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut total = 0u64;
    let mut head = JournalHead {
        count: 0,
        latest: ZERO_TAG.into(),
        parent: ZERO_TAG.into(),
    };
    loop {
        line.clear();
        let len = (&mut reader)
            .take(FRAME_LIMIT as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if len == 0 {
            break;
        }
        total += len as u64;
        if len > FRAME_LIMIT || total > LIMIT {
            return Err(Error::Limit);
        }
        if !line.ends_with(b"\n") {
            return Err(Error::Integrity(domain));
        }
        let frame: AuthFrame =
            serde_json::from_slice(&line).map_err(|_| Error::Integrity(domain))?;
        if frame.version != 2 {
            return Err(Error::Unsupported(frame.version));
        }
        let expected = frame_mac(
            key,
            store_id,
            domain,
            head.count,
            &head.latest,
            &frame.payload,
        );
        if frame.sequence != head.count
            || !constant_time_eq(frame.previous_mac.as_bytes(), head.latest.as_bytes())
            || !constant_time_eq(frame.mac.as_bytes(), expected.as_bytes())
        {
            return Err(Error::Integrity(domain));
        }
        accept(serde_json::from_str(&frame.payload)?)?;
        head.parent = frame.previous_mac;
        head.latest = frame.mac;
        head.count += 1;
    }
    Ok(head)
}

impl AuthenticatedLog {
    fn create(
        dir: &Path,
        store_id: &str,
        domain: &'static str,
        seal_name: &str,
        key: &SecretKey32,
    ) -> Result<()> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(domain))?
            .sync_all()?;
        write_seal(&dir.join(seal_name), store_id, domain, 0, ZERO_TAG, key)?;
        Ok(())
    }

    fn open<T: DeserializeOwned>(
        dir: &Path,
        store_id: String,
        domain: &'static str,
        seal_name: &str,
        key: SecretKey32,
        mode: OpenMode,
    ) -> Result<(Self, Vec<T>)> {
        let seal_path = dir.join(seal_name);
        // Clean up any abandoned temporary seal file left by a crash before atomic replacement,
        // strictly during authorized recovery opens; read-only inspection never mutates disk.
        let tmp_seal = seal_path.with_extension("seal.tmp");
        let mut pending_temp_seal_present = tmp_seal.exists();
        if mode == OpenMode::Recover {
            match fs::remove_file(&tmp_seal) {
                Ok(()) => pending_temp_seal_present = false,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    pending_temp_seal_present = false;
                }
                Err(e) => return Err(e.into()),
            }
        }
        let mut file = OpenOptions::new()
            .read(true)
            .append(mode == OpenMode::Recover)
            .open(dir.join(domain))?;
        let mut entries = Vec::new();
        let head = read_authenticated_frames(&mut file, &store_id, domain, &key, |event| {
            entries.push(event);
            Ok(())
        })?;
        let sequence = head.count;
        let previous_mac = head.latest;
        let seal = read_and_verify_seal_structure(&seal_path, &store_id, domain, &key)?;

        let mut healed_lagging_seal = false;
        let mut lagging_seal_detected = false;
        let mut effective_seal_count = seal.count;
        if seal.count == sequence
            && constant_time_eq(seal.latest_mac.as_bytes(), previous_mac.as_bytes())
        {
            // Healthy exact match.
        } else if sequence == seal.count.saturating_add(1) {
            // Crash-consistency window: journal synced frame N, process crashed BEFORE seal moved
            // from N -> N+1. Only recognize/reconcile if the single unsealed frame is HMAC-authenticated
            // (already verified above) AND chains directly onto `seal.latest_mac`.
            if !constant_time_eq(head.parent.as_bytes(), seal.latest_mac.as_bytes()) {
                return Err(Error::Integrity(ENGINE_SEAL));
            }
            if mode == OpenMode::Inspect {
                // Report the valid single-frame lag accurately without healing or writing disk.
                lagging_seal_detected = true;
            } else {
                write_seal(&seal_path, &store_id, domain, sequence, &previous_mac, &key)?;
                healed_lagging_seal = true;
                effective_seal_count = sequence;
            }
        } else {
            // Any truncation (`sequence < seal.count`) OR multi-frame seal rollback
            // (`sequence > seal.count + 1`) OR divergent MAC fails closed immediately.
            return Err(Error::Integrity(ENGINE_SEAL));
        }

        Ok((
            Self {
                file,
                seal_path,
                store_id,
                domain,
                key,
                sequence,
                previous_mac,
                seal_count: effective_seal_count,
                open_mode: mode,
                healed_lagging_seal,
                lagging_seal_detected,
                pending_temp_seal_present,
            },
            entries,
        ))
    }

    fn append_frame(&mut self, value: &impl Serialize) -> Result<(u64, String)> {
        let payload = serde_json::to_string(value)?;
        let mac = frame_mac(
            &self.key,
            &self.store_id,
            self.domain,
            self.sequence,
            &self.previous_mac,
            &payload,
        );
        let frame = AuthFrame {
            version: 2,
            sequence: self.sequence,
            previous_mac: self.previous_mac.clone(),
            payload,
            mac: mac.clone(),
        };
        let mut bytes = serde_json::to_vec(&frame)?;
        bytes.push(b'\n');
        if bytes.len() > FRAME_LIMIT || self.file.metadata()?.len() + bytes.len() as u64 > LIMIT {
            return Err(Error::Limit);
        }
        let start = self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(&bytes)?;
        self.file.sync_all()?;
        self.file.seek(SeekFrom::Start(start))?;
        let mut check = vec![0u8; bytes.len()];
        self.file.read_exact(&mut check)?;
        if bytes != check {
            return Err(Error::Integrity(self.domain));
        }
        let next_seq = self.sequence + 1;
        Ok((next_seq, mac))
    }

    fn commit_seal(&mut self, next_seq: u64, mac: String) -> Result<()> {
        write_seal(
            &self.seal_path,
            &self.store_id,
            self.domain,
            next_seq,
            &mac,
            &self.key,
        )?;
        self.sequence = next_seq;
        self.previous_mac = mac;
        Ok(())
    }

    #[cfg(test)]
    fn make_read_only(&mut self, path: &Path) {
        self.file = File::open(path).unwrap();
    }
}

fn write_seal(
    path: &Path,
    store_id: &str,
    domain: &'static str,
    count: u64,
    latest_mac: &str,
    key: &SecretKey32,
) -> Result<()> {
    let seal = HeadSeal {
        version: 2,
        store_id: store_id.to_string(),
        domain: domain.to_string(),
        count,
        latest_mac: latest_mac.to_string(),
        seal_mac: seal_mac(key, store_id, domain, count, latest_mac),
    };
    let bytes = serde_json::to_vec(&seal)?;
    let tmp = path.with_extension("seal.tmp");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    atomic_replace_file(&tmp, path)?;
    let read_back = fs::read(path)?;
    if read_back != bytes {
        return Err(Error::Integrity(ENGINE_SEAL));
    }
    Ok(())
}

fn read_and_verify_seal_structure(
    path: &Path,
    store_id: &str,
    domain: &'static str,
    key: &SecretKey32,
) -> Result<HeadSeal> {
    let raw = fs::read(path).map_err(|_| Error::Integrity(ENGINE_SEAL))?;
    let seal: HeadSeal = serde_json::from_slice(&raw).map_err(|_| Error::Integrity(ENGINE_SEAL))?;
    if seal.version != 2 {
        return Err(Error::Unsupported(seal.version));
    }
    let expected = seal_mac(key, store_id, domain, seal.count, &seal.latest_mac);
    if seal.store_id != store_id
        || seal.domain != domain
        || !constant_time_eq(seal.seal_mac.as_bytes(), expected.as_bytes())
    {
        return Err(Error::Integrity(ENGINE_SEAL));
    }
    Ok(seal)
}

fn write_store_meta(dir: &Path, store_id: &str) -> Result<()> {
    let meta = StoreMeta {
        version: 2,
        store_id: store_id.to_string(),
    };
    let bytes = serde_json::to_vec(&meta)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(ENGINE_META))?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    Ok(())
}

fn read_store_meta(dir: &Path) -> Result<String> {
    let raw = fs::read(dir.join(ENGINE_META)).map_err(|_| Error::Integrity(ENGINE_META))?;
    let meta: StoreMeta =
        serde_json::from_slice(&raw).map_err(|_| Error::Integrity(ENGINE_META))?;
    if meta.version != 2 {
        return Err(Error::Unsupported(meta.version));
    }
    if meta.store_id.len() != 32 || !meta.store_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Integrity(ENGINE_META));
    }
    Ok(meta.store_id)
}

type State = Option<Value>;

fn explicit_state<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<State, D::Error> {
    State::deserialize(deserializer)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRecord {
    pub change: Change,
    #[serde(deserialize_with = "explicit_state")]
    pub original: State,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StepPhase {
    Ready,
    Intent,
    Applied,
    UndoIntent,
    Undone,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionMetadata {
    pub tx_id: u64,
    pub plan_digest: String,
    pub target_user_sid: String,
    /// When authorized via over-the-shoulder Separate Administrator UAC, records the distinct
    /// approving administrator SID for tamper-evident audit attribution.
    #[serde(default)]
    pub acting_admin_sid: Option<String>,
    pub restore_point: RestorePointVerification,
}

#[derive(Debug)]
struct EngineTx {
    meta: TransactionMetadata,
    snapshots: Vec<SnapshotRecord>,
    steps: Vec<StepPhase>,
    state: TransactionState,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum EngineEvent {
    Prepare {
        meta: TransactionMetadata,
        snapshots: Vec<SnapshotRecord>,
    },
    Intent(u64, usize),
    Applied(u64, usize),
    Commit(u64),
    Skip(u64, usize),
    UndoIntent(u64, usize),
    Undone(u64, usize),
}

fn validate_snapshots(snapshots: &[SnapshotRecord]) -> Result<()> {
    if snapshots.is_empty() || snapshots.len() > 128 {
        return Err(Error::Invalid("transaction size"));
    }
    let mut seen = BTreeSet::new();
    for s in snapshots {
        ResourceId::new(&s.change.id.0)?;
        if matches!(&s.original, Some(Value::Text(t)) if t.len() > 2048)
            || matches!(&s.original, Some(Value::Bytes(b)) if b.len() > 2048)
            || matches!(&s.change.desired, Some(Value::Text(t)) if t.len() > 2048)
            || matches!(&s.change.desired, Some(Value::Bytes(b)) if b.len() > 2048)
        {
            return Err(Error::Limit);
        }
        let deps: BTreeSet<_> = s.change.requires.iter().collect();
        if deps.len() != s.change.requires.len()
            || !deps.is_subset(&seen)
            || !seen.insert(&s.change.id)
        {
            return Err(Error::Invalid(
                "duplicate resource or dependencies not in topological order",
            ));
        }
    }
    Ok(())
}

type EngineHistory = BTreeMap<u64, EngineTx>;

fn apply_event(history: &mut EngineHistory, event: EngineEvent) -> Result<()> {
    let bad = || Error::Invalid("illegal authenticated journal transition");
    let expected_old = match &event {
        EngineEvent::Skip(..) => Some(StepPhase::Ready),
        EngineEvent::Undone(..) => Some(StepPhase::UndoIntent),
        _ => None,
    };
    let (tx, idx, next) = match event {
        EngineEvent::Prepare { meta, snapshots } => {
            validate_snapshots(&snapshots)?;
            if !meta.restore_point.is_valid() || meta.plan_digest.len() != 64 {
                return Err(Error::Invalid(
                    "unverified restore point or invalid plan digest",
                ));
            }
            if meta.tx_id != history.len() as u64 + 1
                || history.values().any(|t| {
                    matches!(
                        t.state,
                        TransactionState::Applying | TransactionState::Prepared
                    )
                })
            {
                return Err(bad());
            }
            let steps = vec![StepPhase::Ready; snapshots.len()];
            let tx_id = meta.tx_id;
            history.insert(
                tx_id,
                EngineTx {
                    meta,
                    snapshots,
                    steps,
                    state: TransactionState::Prepared,
                },
            );
            return Ok(());
        }
        EngineEvent::Commit(tx) => {
            let t = history.get_mut(&tx).ok_or_else(bad)?;
            if t.state != TransactionState::Applying
                || !t.steps.iter().all(|s| *s == StepPhase::Applied)
            {
                return Err(bad());
            }
            t.state = TransactionState::Committed;
            return Ok(());
        }
        EngineEvent::Skip(tx, i) => (tx, i, StepPhase::Undone),
        EngineEvent::Intent(tx, i) => (tx, i, StepPhase::Intent),
        EngineEvent::Applied(tx, i) => (tx, i, StepPhase::Applied),
        EngineEvent::UndoIntent(tx, i) => (tx, i, StepPhase::UndoIntent),
        EngineEvent::Undone(tx, i) => (tx, i, StepPhase::Undone),
    };
    let t = history.get_mut(&tx).ok_or_else(bad)?;
    let old = *t.steps.get(idx).ok_or_else(bad)?;
    if expected_old.is_some_and(|e| e != old) {
        return Err(bad());
    }
    match (old, next) {
        (StepPhase::Ready, StepPhase::Intent)
            if matches!(
                t.state,
                TransactionState::Prepared | TransactionState::Applying
            ) && t.steps[..idx].iter().all(|s| *s == StepPhase::Applied) =>
        {
            t.state = TransactionState::Applying
        }
        (StepPhase::Intent, StepPhase::Applied) if t.state == TransactionState::Applying => (),
        (StepPhase::Ready, StepPhase::Undone)
        | (StepPhase::Intent | StepPhase::Applied, StepPhase::UndoIntent) => {
            if t.snapshots.iter().zip(&t.steps).any(|(s, phase)| {
                *phase != StepPhase::Undone
                    && s.change.requires.contains(&t.snapshots[idx].change.id)
            }) {
                return Err(bad());
            }
            t.state = TransactionState::RollingBack
        }
        (StepPhase::UndoIntent, StepPhase::Undone) => (),
        _ => return Err(bad()),
    }
    t.steps[idx] = next;
    if t.steps.iter().all(|s| *s == StepPhase::Undone) {
        t.state = TransactionState::RolledBack;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EmergencyRecoveryOutcome {
    pub tx_id: u64,
    pub final_state: String,
    pub conflict_resource: Option<ResourceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_error_resource: Option<ResourceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_error: Option<String>,
}

impl EmergencyRecoveryOutcome {
    pub fn has_failure(&self) -> bool {
        self.conflict_resource.is_some() || self.adapter_error_resource.is_some()
    }
}

/// Authenticated Phase 3/3B recovery engine backed by Windows CNG HMAC-SHA256 chained logs,
/// `store_id`-bound atomic `head.seal`, and DPAPI `KeyStore` integration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreAllScope {
    store_id: String,
    journal_head: String,
    pub transactions: Vec<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OpenMode {
    Inspect,
    Recover,
}

pub struct RecoveryEngine {
    _lock: File,
    journal: AuthenticatedLog,
    history: EngineHistory,
    poisoned: bool,
    #[cfg(test)]
    fault: Option<EngineFault>,
    #[cfg(all(test, windows))]
    boundary: Option<guest_fault::Boundary>,
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EngineFault {
    BeforeApplyWrite,
    AfterApplyWrite,
    AfterUndoIntent,
    BeforeSealUpdate,
}

impl RecoveryEngine {
    /// Create a brand-new recovery store with a DPAPI-sealed machine key and verified ACLs.
    /// Fails closed if the directory already contains recovery data (never silently regenerates).
    pub fn create_with_keystore(
        dir: &Path,
        dpapi: &dyn DpapiProvider,
        acl: &dyn StorageAclChecker,
    ) -> std::result::Result<Self, KeyStoreError> {
        let loaded = KeyStore::initialize_new(dir, dpapi, acl)?;
        Self::create_with_store_id(dir, &loaded.key, &loaded.store_id).map_err(|e| {
            KeyStoreError::IoFailure(crate::restore_point::BilingualError::new(
                format!("Failed to initialize authenticated recovery engine: {e}"),
                format!("تعذّر تهيئة محرك الاسترداد الموثّق: {e}"),
            ))
        })
    }

    /// Open an existing recovery store using its DPAPI-sealed key and verified ACLs.
    /// Fails closed on missing/corrupted key or mismatched `store_id` without modifying data.
    pub fn open_with_keystore(
        dir: &Path,
        dpapi: &dyn DpapiProvider,
        acl: &dyn StorageAclChecker,
    ) -> std::result::Result<Self, KeyStoreError> {
        Self::open_store(dir, dpapi, acl, OpenMode::Recover)
    }

    /// Read-only inspection view over an authenticated recovery journal.
    /// Exposes NO mutating operations; never opens files for write, never deletes `.seal.tmp`,
    /// and never silently heals a lagging head seal.
    pub fn inspect_with_keystore(
        dir: &Path,
        dpapi: &dyn DpapiProvider,
        acl: &dyn StorageAclChecker,
    ) -> std::result::Result<InspectedJournal, KeyStoreError> {
        Self::open_store(dir, dpapi, acl, OpenMode::Inspect).map(InspectedJournal)
    }

    /// Read-only inspection of an authenticated recovery store using an already-loaded master key.
    pub fn inspect(dir: &Path, master_key: &SecretKey32) -> Result<InspectedJournal> {
        Self::open_locked(dir, master_key, OpenMode::Inspect, None).map(InspectedJournal)
    }

    /// Read-only inspection verifying that on-disk `store_id` matches `expected_store_id`.
    pub fn inspect_with_expected_store_id(
        dir: &Path,
        master_key: &SecretKey32,
        expected_store_id: &str,
    ) -> Result<InspectedJournal> {
        Self::open_locked(dir, master_key, OpenMode::Inspect, Some(expected_store_id))
            .map(InspectedJournal)
    }

    fn open_store(
        dir: &Path,
        dpapi: &dyn DpapiProvider,
        acl: &dyn StorageAclChecker,
        mode: OpenMode,
    ) -> std::result::Result<Self, KeyStoreError> {
        let loaded = KeyStore::load_existing(dir, dpapi, acl)?;
        let engine =
            Self::open_locked(dir, &loaded.key, mode, Some(&loaded.store_id)).map_err(|e| {
                KeyStoreError::CorruptedKeyRecord(crate::restore_point::BilingualError::new(
                    format!("Authenticated recovery store verification failed: {e}"),
                    format!("فشل التحقق من سلامة مخزن الاسترداد الموثّق: {e}"),
                ))
            })?;
        if engine.store_id() != loaded.store_id {
            return Err(KeyStoreError::KeyFingerprintMismatch(
                crate::restore_point::BilingualError::new(
                    "Recovery store_id does not match the DPAPI-sealed key store_id.",
                    "معرّف مخزن الاسترداد لا يطابق المعرّف المحفوظ مع مفتاح DPAPI.",
                ),
            ));
        }
        Ok(engine)
    }

    pub fn create(dir: &Path, master_key: &SecretKey32) -> Result<Self> {
        fs::create_dir(dir)?;
        let mut id_bytes = [0u8; 16];
        fill_random(&mut id_bytes)?;
        let store_id = to_hex(&id_bytes);
        Self::create_with_store_id(dir, master_key, &store_id)
    }

    fn create_with_store_id(dir: &Path, master_key: &SecretKey32, store_id: &str) -> Result<Self> {
        let journal_key = master_key.derive_subkey(JOURNAL_SUBKEY_DOMAIN);
        write_store_meta(dir, store_id)?;
        AuthenticatedLog::create(dir, store_id, ENGINE_JOURNAL, ENGINE_SEAL, &journal_key)?;
        let mut marker = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(ENGINE_LOCK))?;
        marker.write_all(ENGINE_MARKER)?;
        marker.sync_all()?;
        Self::open(dir, master_key)
    }

    pub fn open(dir: &Path, master_key: &SecretKey32) -> Result<Self> {
        Self::open_locked(dir, master_key, OpenMode::Recover, None)
    }

    fn open_locked(
        dir: &Path,
        master_key: &SecretKey32,
        mode: OpenMode,
        expected_id: Option<&str>,
    ) -> Result<Self> {
        let mut lock = if mode == OpenMode::Inspect {
            OpenOptions::new().read(true).open(dir.join(ENGINE_LOCK))?
        } else {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(dir.join(ENGINE_LOCK))?
        };
        let lock_result = if mode == OpenMode::Inspect {
            lock.try_lock_shared()
        } else {
            lock.try_lock()
        };
        match lock_result {
            Ok(()) => (),
            Err(std::fs::TryLockError::WouldBlock) => return Err(Error::Busy),
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        }
        let mut marker = vec![0u8; ENGINE_MARKER.len()];
        lock.read_exact(&mut marker)?;
        if lock.metadata()?.len() != ENGINE_MARKER.len() as u64 || marker != ENGINE_MARKER {
            return Err(Error::Invalid("not an authenticated recovery directory"));
        }
        let store_id = read_store_meta(dir)?;
        if expected_id.is_some_and(|id| id != store_id) {
            return Err(Error::Integrity(ENGINE_META));
        }
        let journal_key = master_key.derive_subkey(JOURNAL_SUBKEY_DOMAIN);
        let (journal, events) = AuthenticatedLog::open::<EngineEvent>(
            dir,
            store_id,
            ENGINE_JOURNAL,
            ENGINE_SEAL,
            journal_key,
            mode,
        )?;
        let mut history = EngineHistory::new();
        for ev in events {
            apply_event(&mut history, ev)?;
        }
        Ok(Self {
            _lock: lock,
            journal,
            history,
            poisoned: false,
            #[cfg(test)]
            fault: None,
            #[cfg(all(test, windows))]
            boundary: None,
        })
    }

    /// Audit the on-disk chain, metadata and seal against the current locked writer's head.
    /// Never writes, heals or rotates files.
    pub fn verify_journal(&self) -> Result<()> {
        self.check_available()?;
        let log = &self.journal;
        let dir = log
            .seal_path
            .parent()
            .ok_or(Error::Invalid("missing recovery directory"))?;
        if read_store_meta(dir)? != log.store_id {
            return Err(Error::Integrity(ENGINE_META));
        }
        let mut file = File::open(dir.join(log.domain))?;
        let head = read_authenticated_frames(
            &mut file,
            &log.store_id,
            log.domain,
            &log.key,
            |_: EngineEvent| Ok(()),
        )?;
        let seal =
            read_and_verify_seal_structure(&log.seal_path, &log.store_id, log.domain, &log.key)?;
        if head.count != log.sequence
            || head.count != seal.count
            || !constant_time_eq(head.latest.as_bytes(), log.previous_mac.as_bytes())
            || !constant_time_eq(head.latest.as_bytes(), seal.latest_mac.as_bytes())
        {
            return Err(Error::Integrity(ENGINE_SEAL));
        }
        Ok(())
    }

    pub fn store_id(&self) -> &str {
        &self.journal.store_id
    }

    /// True if `open()` reconciled a single crash-interrupted unsealed frame onto `head.seal`.
    pub fn healed_lagging_seal(&self) -> bool {
        self.journal.healed_lagging_seal
    }

    fn check_available(&self) -> Result<()> {
        if self.poisoned {
            Err(Error::Reopen)
        } else {
            Ok(())
        }
    }

    fn record(&mut self, ev: EngineEvent) -> Result<()> {
        if self.journal.open_mode == OpenMode::Inspect {
            return Err(Error::Invalid(
                "read-only journal inspection cannot write to recovery storage",
            ));
        }
        self.check_available()?;
        self.poisoned = true;
        let (next_seq, mac) = self.journal.append_frame(&ev)?;
        #[cfg(test)]
        self.inject(EngineFault::BeforeSealUpdate)?;
        #[cfg(all(test, windows))]
        if let Some(boundary) = &self.boundary {
            boundary.wait_after_sync(&ev)?;
        }
        self.journal.commit_seal(next_seq, mac)?;
        apply_event(&mut self.history, ev)?;
        self.poisoned = false;
        Ok(())
    }

    pub fn state(&self, tx: u64) -> Result<TransactionState> {
        self.history
            .get(&tx)
            .map(|t| t.state)
            .ok_or(Error::Invalid("unknown transaction"))
    }

    pub fn metadata(&self, tx: u64) -> Result<&TransactionMetadata> {
        self.history
            .get(&tx)
            .map(|t| &t.meta)
            .ok_or(Error::Invalid("unknown transaction"))
    }

    pub fn transaction_resources(&self, tx: u64) -> Result<Vec<ResourceId>> {
        self.history
            .get(&tx)
            .map(|t| t.snapshots.iter().map(|s| s.change.id.clone()).collect())
            .ok_or(Error::Invalid("unknown transaction"))
    }

    /// Interactive bulk actions require a nonempty, exact set reviewed for this revision.
    pub fn restore_all_scope(&self) -> Option<RestoreAllScope> {
        let transactions: Vec<_> = self
            .history
            .iter()
            .rev()
            .filter(|(_, tx)| tx.state != TransactionState::RolledBack)
            .map(|(id, _)| *id)
            .collect();
        if transactions.is_empty() {
            None
        } else {
            Some(RestoreAllScope {
                store_id: self.journal.store_id.clone(),
                journal_head: self.journal.previous_mac.clone(),
                transactions,
            })
        }
    }

    pub fn restore_reviewed_scope(
        &mut self,
        scope: &RestoreAllScope,
        adapter: &mut dyn ResourceAdapter,
    ) -> Result<Vec<EmergencyRecoveryOutcome>> {
        if self.restore_all_scope().as_ref() != Some(scope) {
            return Err(Error::Invalid(
                "empty or changed restore scope; review active transactions again",
            ));
        }
        self.emergency_recover_all(adapter)
    }

    pub fn transactions(&self) -> Vec<(u64, TransactionState)> {
        self.history.iter().map(|(&id, t)| (id, t.state)).collect()
    }

    /// Returns `true` if any transaction in the journal was interrupted (`Prepared`, `Applying`,
    /// or has unfinished `Ready`/`Intent`/`UndoIntent` steps) and must be recovered before new
    /// applies create a Windows System Restore point.
    pub fn has_interrupted_transaction(&self) -> bool {
        self.history.values().any(|t| {
            matches!(
                t.state,
                TransactionState::Prepared | TransactionState::Applying
            ) || t.steps.iter().any(|s| {
                matches!(
                    s,
                    StepPhase::Ready | StepPhase::Intent | StepPhase::UndoIntent
                )
            })
        })
    }

    /// Execute an authorized batch using a verified restore point and live `ResourceAdapter`.
    /// Fails closed on unverified restore point, snapshot read failure, policy-controlled target,
    /// interrupted prior transaction, or post-write verification failure.
    pub fn apply_transaction(
        &mut self,
        plan_digest: String,
        target_user_sid: String,
        acting_admin_sid: Option<String>,
        restore_point: RestorePointVerification,
        changes: Vec<Change>,
        adapter: &mut dyn ResourceAdapter,
    ) -> Result<u64> {
        self.check_available()?;
        if !restore_point.is_valid() {
            return Err(Error::Invalid("mandatory verified restore point required"));
        }
        if plan_digest.len() != 64 || !plan_digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Invalid("invalid SHA-256 plan digest"));
        }
        if target_user_sid.is_empty() {
            return Err(Error::Invalid("missing target user SID"));
        }
        if self.has_interrupted_transaction() {
            return Err(Error::Invalid("recover interrupted transaction first"));
        }

        // Capture exact original states before journaling or writing anything.
        let mut snapshots = Vec::with_capacity(changes.len());
        for c in &changes {
            match adapter.read_for_transaction_snapshot(&c.id, &changes) {
                AdapterRead::Observed {
                    value,
                    policy_controlled: false,
                } => snapshots.push(SnapshotRecord {
                    change: c.clone(),
                    original: value,
                }),
                AdapterRead::Observed {
                    policy_controlled: true,
                    ..
                } => return Err(Error::Invalid("resource is policy-controlled")),
                AdapterRead::Unsupported(detail)
                | AdapterRead::AccessDenied(detail)
                | AdapterRead::Error(detail) => {
                    return Err(Error::Adapter {
                        resource: c.id.clone(),
                        operation: "snapshot / لقطة",
                        detail,
                    })
                }
            }
        }
        validate_snapshots(&snapshots)?;

        let tx_id = self.history.len() as u64 + 1;
        let meta = TransactionMetadata {
            tx_id,
            plan_digest,
            target_user_sid,
            acting_admin_sid,
            restore_point,
        };
        self.record(EngineEvent::Prepare { meta, snapshots })?;

        for (i, c) in changes.into_iter().enumerate() {
            // Another application can change this step while earlier steps are applied.
            // Leave an untouched step Ready so emergency rollback cannot claim that change.
            let original = &self.history[&tx_id].snapshots[i].original;
            match adapter.read(&c.id) {
                AdapterRead::Observed {
                    value,
                    policy_controlled: false,
                } if &value == original
                    || self.history[&tx_id].snapshots[..i].iter().any(|earlier| {
                        adapter.is_shared_container_apply_peer(
                            &earlier.change.id,
                            &c.id,
                            original,
                            &value,
                        )
                    }) => {}
                _ => return Err(Error::Conflict(c.id)),
            }
            self.record(EngineEvent::Intent(tx_id, i))?;
            #[cfg(test)]
            self.inject(EngineFault::BeforeApplyWrite)?;
            adapter
                .apply(&c.id, &c.desired)
                .map_err(|detail| Error::Adapter {
                    resource: c.id.clone(),
                    operation: "apply / تطبيق",
                    detail,
                })?;
            let verified = adapter
                .verify(&c.id, &c.desired)
                .map_err(|detail| Error::Adapter {
                    resource: c.id.clone(),
                    operation: "verify / تحقق",
                    detail,
                })?;
            if !verified {
                return Err(Error::Adapter {
                    resource: c.id.clone(),
                    operation: "verify / تحقق",
                    detail: "adapter state mismatch after apply".into(),
                });
            }
            #[cfg(test)]
            self.inject(EngineFault::AfterApplyWrite)?;
            self.record(EngineEvent::Applied(tx_id, i))?;
        }
        self.record(EngineEvent::Commit(tx_id))?;
        Ok(tx_id)
    }

    /// Roll back all or selected resources of `tx_id` in reverse dependency order.
    /// NEVER requires creating a new Windows restore point.
    pub fn rollback_transaction(
        &mut self,
        tx_id: u64,
        selection: &[ResourceId],
        adapter: &mut dyn ResourceAdapter,
    ) -> Result<()> {
        self.check_available()?;
        let t = self
            .history
            .get(&tx_id)
            .ok_or(Error::Invalid("unknown transaction"))?;
        let selected: BTreeSet<_> = selection.iter().collect();
        if selected.len() != selection.len()
            || selected
                .iter()
                .any(|id| !t.snapshots.iter().any(|s| &s.change.id == *id))
        {
            return Err(Error::Invalid("invalid rollback selection"));
        }

        let mut plan = Vec::new();
        for (i, s) in t.snapshots.iter().enumerate().rev() {
            let phase = t.steps[i];
            if phase == StepPhase::Undone
                || (!selection.is_empty() && !selected.contains(&s.change.id))
            {
                continue;
            }
            if t.snapshots.iter().zip(&t.steps).any(|(d, p)| {
                *p != StepPhase::Undone
                    && d.change.requires.contains(&s.change.id)
                    && !selection.is_empty()
                    && !selected.contains(&d.change.id)
            }) {
                return Err(Error::Invalid("include dependent resources"));
            }
            if self
                .history
                .range((std::ops::Bound::Excluded(tx_id), std::ops::Bound::Unbounded))
                .any(|(_, later)| {
                    later
                        .snapshots
                        .iter()
                        .zip(&later.steps)
                        .any(|(other, p)| other.change.id == s.change.id && *p != StepPhase::Undone)
                })
            {
                return Err(Error::Conflict(s.change.id.clone()));
            }
            if phase != StepPhase::Ready {
                match adapter.read(&s.change.id) {
                    AdapterRead::Observed {
                        value,
                        policy_controlled: false,
                    } => {
                        let allowed = match phase {
                            StepPhase::Applied => adapter.values_equivalent_for_rollback(
                                &s.change.id,
                                &value,
                                &s.change.desired,
                                &s.original,
                            ),
                            StepPhase::Intent | StepPhase::UndoIntent => {
                                adapter.values_equivalent_for_rollback(
                                    &s.change.id,
                                    &value,
                                    &s.original,
                                    &s.original,
                                ) || adapter.values_equivalent_for_rollback(
                                    &s.change.id,
                                    &value,
                                    &s.change.desired,
                                    &s.original,
                                )
                            }
                            StepPhase::Ready | StepPhase::Undone => true,
                        };
                        if !allowed {
                            return Err(Error::Conflict(s.change.id.clone()));
                        }
                    }
                    AdapterRead::Error(detail)
                    | AdapterRead::AccessDenied(detail)
                    | AdapterRead::Unsupported(detail) => {
                        return Err(Error::Adapter {
                            resource: s.change.id.clone(),
                            operation: "read / قراءة",
                            detail,
                        })
                    }
                    _ => return Err(Error::Conflict(s.change.id.clone())),
                }
            }
            plan.push((i, phase, s.clone()));
        }

        let mut restored_in_pass: Vec<ResourceId> = Vec::new();
        for (i, phase, s) in plan {
            if phase == StepPhase::Ready {
                self.record(EngineEvent::Skip(tx_id, i))?;
                continue;
            }
            if phase != StepPhase::UndoIntent {
                self.record(EngineEvent::UndoIntent(tx_id, i))?;
                #[cfg(test)]
                self.inject(EngineFault::AfterUndoIntent)?;
            }
            let coupled_converged = restored_in_pass
                .iter()
                .any(|prior| adapter.is_coupled_rollback_peer(prior, &s.change.id));
            let needs_restore = match adapter.read(&s.change.id) {
                AdapterRead::Observed {
                    value,
                    policy_controlled: false,
                } => {
                    let matches_desired = adapter.values_equivalent_for_rollback(
                        &s.change.id,
                        &value,
                        &s.change.desired,
                        &s.original,
                    );
                    let allowed_original_for_resume = adapter.values_equivalent_for_rollback(
                        &s.change.id,
                        &value,
                        &s.original,
                        &s.original,
                    );
                    let restore_already_complete = adapter.values_equivalent_for_restore_complete(
                        &s.change.id,
                        &value,
                        &s.original,
                        &s.change.desired,
                    );
                    if matches_desired
                        || ((phase != StepPhase::Applied || coupled_converged)
                            && (restore_already_complete || allowed_original_for_resume))
                    {
                        !restore_already_complete
                    } else {
                        return Err(Error::Conflict(s.change.id.clone()));
                    }
                }
                AdapterRead::Error(detail)
                | AdapterRead::AccessDenied(detail)
                | AdapterRead::Unsupported(detail) => {
                    return Err(Error::Adapter {
                        resource: s.change.id.clone(),
                        operation: "read / قراءة",
                        detail,
                    })
                }
                _ => return Err(Error::Conflict(s.change.id.clone())),
            };
            if needs_restore {
                adapter
                    .apply(&s.change.id, &s.original)
                    .map_err(|detail| Error::Adapter {
                        resource: s.change.id.clone(),
                        operation: "restore / استعادة",
                        detail,
                    })?;
                let ok = adapter
                    .verify(&s.change.id, &s.original)
                    .map_err(|detail| Error::Adapter {
                        resource: s.change.id.clone(),
                        operation: "verify / تحقق",
                        detail,
                    })?;
                if !ok {
                    return Err(Error::Adapter {
                        resource: s.change.id.clone(),
                        operation: "verify / تحقق",
                        detail: "adapter state mismatch after restore".into(),
                    });
                }
                restored_in_pass.push(s.change.id.clone());
            }
            self.record(EngineEvent::Undone(tx_id, i))?;
        }
        Ok(())
    }

    /// Undo Last Optimization: rolls back the most recent non-rolled-back transaction.
    /// Does NOT require creating a new Windows restore point.
    pub fn undo_last_optimization(&mut self, adapter: &mut dyn ResourceAdapter) -> Result<u64> {
        self.check_available()?;
        let latest = self
            .history
            .iter()
            .rev()
            .find(|(_, t)| t.state != TransactionState::RolledBack)
            .map(|(&id, _)| id)
            .ok_or(Error::Invalid("no optimization transaction to undo"))?;
        self.rollback_transaction(latest, &[], adapter)?;
        Ok(latest)
    }

    /// Independent Emergency Recovery: rolls back all active/interrupted/committed transactions
    /// in reverse chronological order without requiring GUI or Windows System Restore.
    pub fn emergency_recover_all(
        &mut self,
        adapter: &mut dyn ResourceAdapter,
    ) -> Result<Vec<EmergencyRecoveryOutcome>> {
        self.check_available()?;
        let tx_ids: Vec<u64> = self
            .history
            .iter()
            .rev()
            .filter(|(_, t)| t.state != TransactionState::RolledBack)
            .map(|(&id, _)| id)
            .collect();
        let mut outcomes = Vec::with_capacity(tx_ids.len());
        for tx_id in tx_ids {
            match self.rollback_transaction(tx_id, &[], adapter) {
                Ok(()) => outcomes.push(EmergencyRecoveryOutcome {
                    tx_id,
                    final_state: format!("{:?}", self.state(tx_id)?),
                    conflict_resource: None,
                    adapter_error_resource: None,
                    adapter_error: None,
                }),
                Err(Error::Conflict(rid)) => outcomes.push(EmergencyRecoveryOutcome {
                    tx_id,
                    final_state: format!("{:?}", self.state(tx_id)?),
                    conflict_resource: Some(rid),
                    adapter_error_resource: None,
                    adapter_error: None,
                }),
                Err(Error::Adapter {
                    resource, detail, ..
                }) if !self.poisoned => outcomes.push(EmergencyRecoveryOutcome {
                    tx_id,
                    final_state: format!("{:?} ({detail})", self.state(tx_id)?),
                    conflict_resource: None,
                    adapter_error_resource: Some(resource),
                    adapter_error: Some(detail),
                }),
                Err(e) => return Err(e),
            }
        }
        Ok(outcomes)
    }

    #[cfg(test)]
    fn inject(&mut self, point: EngineFault) -> Result<()> {
        if self.fault == Some(point) {
            self.fault = None;
            self.poisoned = true;
            return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
        }
        Ok(())
    }
}

/// Strictly read-only handle returned by `RecoveryEngine::inspect*`.
/// Holds only shared read handles and exposes no mutating recovery operations.
pub struct InspectedJournal(RecoveryEngine);

impl InspectedJournal {
    pub fn store_id(&self) -> &str {
        self.0.store_id()
    }

    pub fn state(&self, tx: u64) -> Result<TransactionState> {
        self.0.state(tx)
    }

    pub fn metadata(&self, tx: u64) -> Result<&TransactionMetadata> {
        self.0.metadata(tx)
    }

    pub fn transaction_resources(&self, tx: u64) -> Result<Vec<ResourceId>> {
        self.0.transaction_resources(tx)
    }

    pub fn transactions(&self) -> Vec<(u64, TransactionState)> {
        self.0.transactions()
    }

    pub fn restore_all_scope(&self) -> Option<RestoreAllScope> {
        self.0.restore_all_scope()
    }

    pub fn has_interrupted_transaction(&self) -> bool {
        self.0.has_interrupted_transaction()
    }

    /// Re-verifies exact store metadata, journal HMAC chain, and matching head seal without writing.
    /// Fails closed if the seal lags behind the journal or if any tamper occurred.
    pub fn verify_journal(&self) -> Result<()> {
        self.0.verify_journal()
    }

    /// True if read-only inspection observed a valid, HMAC-authenticated single-frame lagging seal
    /// left by a crash between journal `sync_all` and atomic seal replacement. Never healed here.
    pub fn lagging_seal_detected(&self) -> bool {
        self.0.journal.lagging_seal_detected
    }

    /// True if an abandoned `.seal.tmp` file exists on disk. Never deleted during read-only inspection.
    pub fn pending_temp_seal_present(&self) -> bool {
        self.0.journal.pending_temp_seal_present
    }

    /// Always `false` for read-only inspection.
    pub fn healed_lagging_seal(&self) -> bool {
        self.0.journal.healed_lagging_seal
    }

    pub fn seal_count(&self) -> u64 {
        self.0.journal.seal_count
    }

    pub fn journal_frame_count(&self) -> u64 {
        self.0.journal.sequence
    }
}

#[cfg(test)]
mod phase3_tests {
    use super::*;
    use crate::{
        crypto::{crypto_backend_name, zeroize_bytes},
        keystore::{MockDpapiProvider, MockStorageAclChecker, WindowsDpapiProvider, KEY_FILE_NAME},
        restore_point::{
            create_verified_restore_point, RestorePointBackend, RestorePointError,
            RestorePointRecord, SystemProtectionInfo, SystemRestoreAvailability,
        },
    };
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SERIAL: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(prefix: &str) -> Self {
            let ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            Self(std::env::temp_dir().join(format!(
                "pcdx-{prefix}-{}-{ns}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            )))
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Default)]
    struct MockAdapter {
        values: BTreeMap<ResourceId, Option<Value>>,
        policy_controlled: BTreeSet<ResourceId>,
        denied: BTreeSet<ResourceId>,
        fail_apply: BTreeSet<ResourceId>,
    }

    impl ResourceAdapter for MockAdapter {
        fn read(&self, id: &ResourceId) -> AdapterRead {
            if self.denied.contains(id) {
                return AdapterRead::AccessDenied("simulated deny".into());
            }
            AdapterRead::Observed {
                value: self.values.get(id).cloned().flatten(),
                policy_controlled: self.policy_controlled.contains(id),
            }
        }

        fn apply(
            &mut self,
            id: &ResourceId,
            desired: &Option<Value>,
        ) -> std::result::Result<(), String> {
            if self.fail_apply.contains(id) {
                return Err("injected apply failure".into());
            }
            self.values.insert(id.clone(), desired.clone());
            Ok(())
        }
    }

    #[test]
    fn read_only_audit_detects_truncated_chain_and_authentic_but_stale_seal_without_healing() {
        let dir = TempDir::new("journal-audit");
        let key = SecretKey32::from_bytes([0x42; 32]);
        let mut engine = RecoveryEngine::create(&dir.0, &key).unwrap();
        engine.verify_journal().unwrap();
        let old_seal = fs::read(dir.0.join(ENGINE_SEAL)).unwrap();
        let id = ResourceId::new("visual.animation").unwrap();
        engine
            .apply_transaction(
                digest_hex(),
                "test-user".into(),
                None,
                valid_rp(2),
                vec![Change {
                    id,
                    desired: Some(Value::Bool(true)),
                    requires: vec![],
                }],
                &mut MockAdapter::default(),
            )
            .unwrap();
        engine.verify_journal().unwrap();
        let path = dir.0.join(ENGINE_SEAL);
        let good_seal = fs::read(&path).unwrap();
        fs::write(&path, &old_seal).unwrap();
        assert!(matches!(engine.verify_journal(), Err(Error::Integrity(_))));
        assert_eq!(fs::read(&path).unwrap(), old_seal);
        fs::write(&path, &good_seal).unwrap();
        let journal = dir.0.join(ENGINE_JOURNAL);
        let mut truncated = fs::read(&journal).unwrap();
        truncated.pop();
        fs::write(&journal, &truncated).unwrap();
        assert!(matches!(engine.verify_journal(), Err(Error::Integrity(_))));
        assert_eq!(fs::read(&journal).unwrap(), truncated);
        assert_eq!(fs::read(path).unwrap(), good_seal);
    }

    #[test]
    fn external_change_after_snapshot_is_preserved_across_reopen_and_rollback() {
        struct ChangedAfterSnapshot(std::cell::Cell<bool>);
        impl ResourceAdapter for ChangedAfterSnapshot {
            fn read(&self, _: &ResourceId) -> AdapterRead {
                // First read sees an absent value. Another app then creates exactly the planned value.
                AdapterRead::Observed {
                    value: self.0.replace(true).then_some(Value::Bool(true)),
                    policy_controlled: false,
                }
            }
            fn apply(
                &mut self,
                _: &ResourceId,
                _: &Option<Value>,
            ) -> std::result::Result<(), String> {
                panic!("PCDX must not write or roll back the other application's value")
            }
        }
        let dir = TempDir::new("external-before-intent");
        let key = SecretKey32::from_bytes([0x55; 32]);
        let mut engine = RecoveryEngine::create(&dir.0, &key).unwrap();
        let id = ResourceId::new("visual.animation").unwrap();
        let mut adapter = ChangedAfterSnapshot(std::cell::Cell::new(false));
        let result = engine.apply_transaction(
            digest_hex(),
            "S-1-5-21-100-200-300-1001".into(),
            None,
            valid_rp(2),
            vec![Change {
                id: id.clone(),
                desired: Some(Value::Bool(true)),
                requires: vec![],
            }],
            &mut adapter,
        );
        assert!(matches!(result,Err(Error::Conflict(resource)) if resource == id));
        drop(engine);
        let mut engine = RecoveryEngine::open(&dir.0, &key).unwrap();
        engine.rollback_transaction(1, &[], &mut adapter).unwrap();
        assert_eq!(engine.state(1).unwrap(), TransactionState::RolledBack);
        engine.rollback_transaction(1, &[], &mut adapter).unwrap();
    }

    struct MockRestoreBackend {
        info: SystemProtectionInfo,
        records: RefCell<Vec<RestorePointRecord>>,
        next_seq: RefCell<u32>,
        simulate_stale: bool,
        simulate_wrong_marker: bool,
        duplicate_marker: bool,
        simulate_throttled: bool,
    }

    impl RestorePointBackend for MockRestoreBackend {
        fn probe_protection(&self) -> std::result::Result<SystemProtectionInfo, RestorePointError> {
            Ok(self.info.clone())
        }
        fn list_restore_points(
            &self,
        ) -> std::result::Result<Vec<RestorePointRecord>, RestorePointError> {
            Ok(self.records.borrow().clone())
        }
        fn create_restore_point(
            &self,
            description: &str,
        ) -> std::result::Result<(), RestorePointError> {
            if self.simulate_throttled {
                return Err(RestorePointError::FrequencyThrottled(
                    crate::restore_point::BilingualError::new("throttled", "مقيد بالتكرار"),
                ));
            }
            if self.simulate_stale {
                return Ok(());
            }
            let mut seq = self.next_seq.borrow_mut();
            *seq += 1;
            let desc = if self.simulate_wrong_marker {
                format!("Unrelated backup: {description}-copy")
            } else {
                description.to_string()
            };
            self.records.borrow_mut().push(RestorePointRecord {
                sequence_number: *seq,
                description: desc,
                creation_time: "20261126090000.000000-000".into(),
                restore_point_type: 12,
                event_type: 100,
            });
            if self.duplicate_marker {
                let mut duplicate = self.records.borrow().last().unwrap().clone();
                *seq += 1;
                duplicate.sequence_number = *seq;
                self.records.borrow_mut().push(duplicate);
            }
            Ok(())
        }
    }

    pub(super) fn valid_rp(seq: u32) -> RestorePointVerification {
        RestorePointVerification {
            verified: true,
            sequence_number: seq,
            previous_max_sequence: seq - 1,
            unique_marker: format!("PCDX-V7-TX{seq}"),
            description: format!("PC Detective X V7 [PCDX-V7-TX{seq}]"),
            created_at_utc: "2026-11-26T09:00:00Z".into(),
        }
    }

    pub(super) fn digest_hex() -> String {
        crate::crypto::sha256_hex(b"approved-plan-fixture")
    }

    #[test]
    fn windows_cng_sha256_hmac_and_secret_key_zeroization_match_standard_vectors() {
        #[cfg(windows)]
        assert_eq!(crypto_backend_name(), "Windows CNG (bcrypt.dll)");

        // FIPS 180-4 empty string & "abc"
        assert_eq!(
            crate::crypto::sha256_hex(b""),
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        );
        assert_eq!(
            crate::crypto::sha256_hex(b"abc"),
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
        );
        // RFC 4231 Test Case 2 (short key) & Test Case 6 (131-byte key > block size)
        assert_eq!(
            crate::crypto::hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5BDCC146BF60754E6A042426089575C75A003F089D2739839DEC58B964EC3843"
        );
        let long_key = [0xAAu8; 131];
        assert_eq!(
            crate::crypto::hmac_sha256_hex(
                &long_key,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60E431591EE0B67F0D8A26AACBF5B77F8E0BC6213728C5140546040F0EE37F54"
        );

        // SecretKey32 redacts Debug output and zeroizes cleanly.
        let k = SecretKey32::from_bytes([0xABu8; 32]);
        assert_eq!(format!("{k:?}"), "SecretKey32([REDACTED])");
        assert!(!format!("{k:?}").contains("AB"));
        let mut buf = [0x7Fu8; 32];
        zeroize_bytes(&mut buf);
        assert_eq!(buf, [0u8; 32]);
    }

    #[test]
    fn restore_point_verifies_unique_marker_and_rejects_disabled_throttled_stale_or_mismatched() {
        let ok_backend = MockRestoreBackend {
            info: SystemProtectionInfo {
                availability: SystemRestoreAvailability::Available,
                system_drive: "C:".into(),
                protection_enabled: Some(true),
                frequency_limit_minutes: None,
                detail: "OK".into(),
            },
            records: RefCell::new(vec![RestorePointRecord {
                sequence_number: 10,
                description: "Old".into(),
                creation_time: "20261125".into(),
                restore_point_type: 0,
                event_type: 100,
            }]),
            next_seq: RefCell::new(10),
            simulate_stale: false,
            duplicate_marker: false,
            simulate_wrong_marker: false,
            simulate_throttled: false,
        };
        let verified =
            create_verified_restore_point(&ok_backend, "TX01", "2026-11-26T09:00:00Z").unwrap();
        assert!(verified.is_valid());
        assert_eq!(verified.sequence_number, 11);
        assert_eq!(verified.previous_max_sequence, 10);

        let stale_backend = MockRestoreBackend {
            simulate_stale: true,
            ..ok_backend
        };
        assert!(matches!(
            create_verified_restore_point(&stale_backend, "TX02", "2026-11-26T09:01:00Z"),
            Err(RestorePointError::StaleOrReusedSequence {
                previous_max: 11,
                observed_max: 11,
                ..
            })
        ));

        let wrong_marker = MockRestoreBackend {
            simulate_stale: false,
            simulate_wrong_marker: true,
            ..stale_backend
        };
        assert!(matches!(
            create_verified_restore_point(&wrong_marker, "TX03", "2026-11-26T09:02:00Z"),
            Err(RestorePointError::MarkerNotFound { .. })
        ));

        let ambiguous = MockRestoreBackend {
            duplicate_marker: true,
            simulate_wrong_marker: false,
            ..wrong_marker
        };
        assert!(matches!(
            create_verified_restore_point(&ambiguous, "TX03D", "2026-11-26T09:02:01Z"),
            Err(RestorePointError::BackendFailure(_))
        ));
        let throttled = MockRestoreBackend {
            simulate_wrong_marker: false,
            simulate_throttled: true,
            ..ambiguous
        };
        assert!(matches!(
            create_verified_restore_point(&throttled, "TX04", "2026-11-26T09:03:00Z"),
            Err(RestorePointError::FrequencyThrottled(_))
        ));

        let disabled = MockRestoreBackend {
            info: SystemProtectionInfo {
                availability: SystemRestoreAvailability::SystemProtectionDisabled,
                system_drive: "C:".into(),
                protection_enabled: Some(false),
                frequency_limit_minutes: None,
                detail: "DisableSR=1".into(),
            },
            simulate_throttled: false,
            ..throttled
        };
        let err =
            create_verified_restore_point(&disabled, "TX05", "2026-11-26T09:04:00Z").unwrap_err();
        assert!(matches!(
            err,
            RestorePointError::SystemProtectionDisabled(_)
        ));
        assert!(!err.bilingual().en.is_empty() && !err.bilingual().ar.is_empty());
    }

    #[test]
    fn authenticated_journal_defends_against_rewrite_truncation_seal_rollback_and_cross_store_splice(
    ) {
        let dir = TempDir::new("auth-tamper");
        let key = SecretKey32::from_bytes([0x5Au8; 32]);
        let mut engine = RecoveryEngine::create(&dir.0, &key).unwrap();
        let mut adapter = MockAdapter::default();
        let rid = ResourceId::new("visual.animation").unwrap();
        adapter.values.insert(rid.clone(), Some(Value::Bool(true)));

        let tx = engine
            .apply_transaction(
                digest_hex(),
                "S-1-5-21-100-200-300-1001".into(),
                None,
                valid_rp(2),
                vec![Change {
                    id: rid.clone(),
                    desired: Some(Value::Bool(false)),
                    requires: vec![],
                }],
                &mut adapter,
            )
            .unwrap();
        assert_eq!(engine.state(tx).unwrap(), TransactionState::Committed);
        drop(engine);

        // 1. Wrong HMAC key rejects immediately.
        let wrong_key = SecretKey32::from_bytes([0x99u8; 32]);
        assert!(matches!(
            RecoveryEngine::open(&dir.0, &wrong_key),
            Err(Error::Integrity(_))
        ));

        // 2. Malicious trailing-suffix truncation (removing valid Commit frame) caught by head.seal.
        let jpath = dir.0.join(ENGINE_JOURNAL);
        let original = fs::read_to_string(&jpath).unwrap();
        let lines: Vec<_> = original.split_inclusive('\n').collect();
        assert!(lines.len() >= 4);
        fs::write(&jpath, lines[..lines.len() - 1].concat()).unwrap();
        assert!(matches!(
            RecoveryEngine::open(&dir.0, &key),
            Err(Error::Integrity(ENGINE_SEAL))
        ));

        // 3. Malicious payload rewrite (changing original Bool(true) -> Bool(false)) caught by HMAC.
        let tampered = original.replace("true", "false");
        fs::write(&jpath, tampered).unwrap();
        assert!(matches!(
            RecoveryEngine::open(&dir.0, &key),
            Err(Error::Integrity(ENGINE_JOURNAL))
        ));

        // Restoring original bytes reopens cleanly.
        fs::write(&jpath, &original).unwrap();
        assert!(RecoveryEngine::open(&dir.0, &key).is_ok());

        // 4. Cross-store frame & seal transplantation (copying journal+seal into Store B with same key)
        //    is caught by `store_id` domain binding!
        let dir_b = TempDir::new("auth-tamper-b");
        drop(RecoveryEngine::create(&dir_b.0, &key).unwrap());
        fs::copy(dir.0.join(ENGINE_JOURNAL), dir_b.0.join(ENGINE_JOURNAL)).unwrap();
        fs::copy(dir.0.join(ENGINE_SEAL), dir_b.0.join(ENGINE_SEAL)).unwrap();
        assert!(matches!(
            RecoveryEngine::open(&dir_b.0, &key),
            Err(Error::Integrity(_))
        ));
    }

    #[test]
    fn crash_between_journal_sync_and_seal_update_heals_cleanly_while_multi_frame_rollback_fails() {
        let dir = TempDir::new("seal-crash");
        let key = SecretKey32::from_bytes([0x77u8; 32]);
        let mut engine = RecoveryEngine::create(&dir.0, &key).unwrap();
        let mut adapter = MockAdapter::default();
        let rid = ResourceId::new("visual.animation").unwrap();
        adapter.values.insert(rid.clone(), Some(Value::Bool(true)));

        // Save empty seal (count=0) to later simulate a 2+ frame seal rollback attack.
        let seal_zero = fs::read(dir.0.join(ENGINE_SEAL)).unwrap();

        // Inject crash right AFTER journal frame sync and BEFORE head.seal update on Prepare!
        engine.fault = Some(EngineFault::BeforeSealUpdate);
        assert!(engine
            .apply_transaction(
                digest_hex(),
                "S-1-5-21-100-200-300-1001".into(),
                None,
                valid_rp(2),
                vec![Change {
                    id: rid.clone(),
                    desired: Some(Value::Bool(false)),
                    requires: vec![],
                }],
                &mut adapter,
            )
            .is_err());
        drop(engine);

        let seal_path = dir.0.join(ENGINE_SEAL);
        let temp = seal_path.with_extension("seal.tmp");
        let original_seal = fs::read(&seal_path).unwrap();
        fs::write(&temp, b"pending").unwrap();
        {
            let inspected = RecoveryEngine::inspect(&dir.0, &key).unwrap();
            assert!(inspected.lagging_seal_detected());
            assert!(inspected.pending_temp_seal_present());
            assert!(!inspected.healed_lagging_seal());
            assert_eq!(inspected.seal_count(), 0);
            assert_eq!(inspected.journal_frame_count(), 1);
            assert_eq!(inspected.state(1).unwrap(), TransactionState::Prepared);
            assert!(matches!(
                inspected.verify_journal(),
                Err(Error::Integrity(ENGINE_SEAL))
            ));
        }
        assert_eq!(fs::read(&seal_path).unwrap(), original_seal);
        assert_eq!(fs::read(&temp).unwrap(), b"pending");

        // Reopen MUST reconcile the single authenticated unsealed frame cleanly (NOT brick recovery!).
        let mut reopened = RecoveryEngine::open(&dir.0, &key).unwrap();
        assert!(reopened.healed_lagging_seal());
        assert_eq!(reopened.state(1).unwrap(), TransactionState::Prepared);

        // Roll back tx 1, then inject crash during rollback right BEFORE seal update on Undone!
        reopened.fault = Some(EngineFault::BeforeSealUpdate);
        assert!(reopened.rollback_transaction(1, &[], &mut adapter).is_err());
        drop(reopened);

        // Reopen heals lagging rollback seal cleanly and completes recovery!
        let mut resumed = RecoveryEngine::open(&dir.0, &key).unwrap();
        assert!(resumed.healed_lagging_seal());
        assert_eq!(resumed.state(1).unwrap(), TransactionState::RolledBack);
        assert_eq!(
            adapter.values.get(&rid).cloned().flatten(),
            Some(Value::Bool(true))
        );

        // Apply a full committed tx 2, then overwrite seal with old count=0 seal (multi-frame rollback > 1)
        // -> MUST fail closed with Error::Integrity(ENGINE_SEAL)!
        let tx2 = resumed
            .apply_transaction(
                digest_hex(),
                "S-1-5-21-100-200-300-1001".into(),
                None,
                valid_rp(3),
                vec![Change {
                    id: rid.clone(),
                    desired: Some(Value::Bool(false)),
                    requires: vec![],
                }],
                &mut adapter,
            )
            .unwrap();
        assert_eq!(resumed.state(tx2).unwrap(), TransactionState::Committed);
        drop(resumed);

        fs::write(dir.0.join(ENGINE_SEAL), &seal_zero).unwrap();
        assert!(matches!(
            RecoveryEngine::open(&dir.0, &key),
            Err(Error::Integrity(ENGINE_SEAL))
        ));
    }

    #[test]
    fn dpapi_keystore_enforces_acls_forbids_silent_regeneration_and_preserves_recovery_data() {
        let dir = TempDir::new("dpapi-keystore");
        fs::create_dir_all(&dir.0).unwrap();
        let dpapi = MockDpapiProvider::for_machine(b"machine-A");
        let good_acl = MockStorageAclChecker::admin_only_protected();

        // 1. Live Windows DPAPI provider is structurally disabled in host test mode.
        let host_dpapi = WindowsDpapiProvider::disabled_on_host();
        assert!(matches!(
            KeyStore::initialize_new(&dir.0, &host_dpapi, &good_acl),
            Err(KeyStoreError::DpapiProtectFailed(_))
        ));

        // 2. Weak ACLs (user-writable, unprotected inheritance, non-admin owner, reparse point) rejected!
        for bad_acl in [
            MockStorageAclChecker {
                non_admin_write_acl_present: true,
                ..good_acl.clone()
            },
            MockStorageAclChecker {
                dacl_protected_from_inheritance: false,
                ..good_acl.clone()
            },
            MockStorageAclChecker {
                owner_is_privileged: false,
                ..good_acl.clone()
            },
            MockStorageAclChecker {
                has_reparse_point_in_path: true,
                ..good_acl.clone()
            },
        ] {
            assert!(matches!(
                KeyStore::initialize_new(&dir.0, &dpapi, &bad_acl),
                Err(KeyStoreError::InsecureStorageAcl(_))
            ));
        }

        // 3. Valid DPAPI initialization creates sealed key + authenticated recovery engine.
        let mut engine = RecoveryEngine::create_with_keystore(&dir.0, &dpapi, &good_acl).unwrap();
        let mut adapter = MockAdapter::default();
        let rid = ResourceId::new("visual.animation").unwrap();
        adapter.values.insert(rid.clone(), Some(Value::Bool(true)));
        let tx = engine
            .apply_transaction(
                digest_hex(),
                "S-1-5-21-100-200-300-1001".into(),
                Some("S-1-5-21-100-200-300-1002".into()),
                valid_rp(2),
                vec![Change {
                    id: rid.clone(),
                    desired: Some(Value::Bool(false)),
                    requires: vec![],
                }],
                &mut adapter,
            )
            .unwrap();
        assert_eq!(
            engine.metadata(tx).unwrap().acting_admin_sid.as_deref(),
            Some("S-1-5-21-100-200-300-1002")
        );
        drop(engine);

        let journal_snapshot = fs::read(dir.0.join(ENGINE_JOURNAL)).unwrap();
        let key_backup = fs::read(dir.0.join(KEY_FILE_NAME)).unwrap();

        // 4. Attempting to re-initialize existing directory fails closed (no overwrite!).
        assert!(matches!(
            KeyStore::initialize_new(&dir.0, &dpapi, &good_acl),
            Err(KeyStoreError::AlreadyInitialized(_))
        ));

        // 5. Wrong machine DPAPI fails closed without regenerating or touching journal!
        let other_machine = MockDpapiProvider::for_machine(b"machine-B");
        assert!(matches!(
            RecoveryEngine::open_with_keystore(&dir.0, &other_machine, &good_acl),
            Err(KeyStoreError::DpapiUnprotectFailed(_))
        ));
        assert_eq!(
            fs::read(dir.0.join(ENGINE_JOURNAL)).unwrap(),
            journal_snapshot
        );

        // 6. Missing key file while recovery data exists -> KeyMissingMustNotRegenerate, journal preserved!
        fs::remove_file(dir.0.join(KEY_FILE_NAME)).unwrap();
        assert!(matches!(
            RecoveryEngine::open_with_keystore(&dir.0, &dpapi, &good_acl),
            Err(KeyStoreError::KeyMissingMustNotRegenerate(_))
        ));
        assert!(!dir.0.join(KEY_FILE_NAME).exists());
        assert_eq!(
            fs::read(dir.0.join(ENGINE_JOURNAL)).unwrap(),
            journal_snapshot
        );

        // 7. Corrupted key file -> CorruptedKeyRecord, no silent regeneration, journal preserved!
        fs::write(dir.0.join(KEY_FILE_NAME), b"{corrupted").unwrap();
        assert!(matches!(
            RecoveryEngine::open_with_keystore(&dir.0, &dpapi, &good_acl),
            Err(KeyStoreError::CorruptedKeyRecord(_))
        ));
        assert_eq!(
            fs::read(dir.0.join(ENGINE_JOURNAL)).unwrap(),
            journal_snapshot
        );

        // 8. Restore sealed key -> reopens cleanly and rolls back to exact original state!
        fs::write(dir.0.join(KEY_FILE_NAME), &key_backup).unwrap();
        let mut reopened = RecoveryEngine::open_with_keystore(&dir.0, &dpapi, &good_acl).unwrap();
        reopened
            .rollback_transaction(tx, &[], &mut adapter)
            .unwrap();
        assert_eq!(reopened.state(tx).unwrap(), TransactionState::RolledBack);
        assert_eq!(
            adapter.values.get(&rid).cloned().flatten(),
            Some(Value::Bool(true))
        );
    }

    #[test]
    fn engine_handles_snapshot_failure_interruption_conflict_undo_last_and_emergency_recovery() {
        let dir = TempDir::new("engine-flow");
        let key = SecretKey32::from_bytes([0x33u8; 32]);
        let mut engine = RecoveryEngine::create(&dir.0, &key).unwrap();
        let mut adapter = MockAdapter::default();
        let r_a = ResourceId::new("res.a").unwrap();
        let r_b = ResourceId::new("res.b").unwrap();

        adapter.denied.insert(r_a.clone());
        assert!(engine
            .apply_transaction(
                digest_hex(),
                "S-1-5-21-1-2-3-1001".into(),
                None,
                valid_rp(2),
                vec![Change {
                    id: r_a.clone(),
                    desired: Some(Value::Bool(true)),
                    requires: vec![],
                }],
                &mut adapter,
            )
            .is_err());
        assert!(engine.transactions().is_empty());
        adapter.denied.clear();

        let mut bad_rp = valid_rp(2);
        bad_rp.verified = false;
        assert!(engine
            .apply_transaction(
                digest_hex(),
                "S-1-5-21-1-2-3-1001".into(),
                None,
                bad_rp,
                vec![Change {
                    id: r_a.clone(),
                    desired: Some(Value::Bool(true)),
                    requires: vec![],
                }],
                &mut adapter,
            )
            .is_err());

        engine.journal.make_read_only(&dir.0.join(ENGINE_JOURNAL));
        assert!(matches!(
            engine.apply_transaction(
                digest_hex(),
                "S-1-5-21-1-2-3-1001".into(),
                None,
                valid_rp(2),
                vec![Change {
                    id: r_a.clone(),
                    desired: Some(Value::Bool(true)),
                    requires: vec![],
                }],
                &mut adapter,
            ),
            Err(Error::Io(_))
        ));
        assert_eq!(adapter.values.get(&r_a), None);
        drop(engine);

        let mut engine = RecoveryEngine::open(&dir.0, &key).unwrap();
        assert!(matches!(
            RecoveryEngine::open(&dir.0, &key),
            Err(Error::Busy)
        ));

        engine.fault = Some(EngineFault::AfterApplyWrite);
        assert!(engine
            .apply_transaction(
                digest_hex(),
                "S-1-5-21-1-2-3-1001".into(),
                None,
                valid_rp(3),
                vec![
                    Change {
                        id: r_a.clone(),
                        desired: Some(Value::Bool(true)),
                        requires: vec![],
                    },
                    Change {
                        id: r_b.clone(),
                        desired: Some(Value::Integer(7)),
                        requires: vec![r_a.clone()],
                    },
                ],
                &mut adapter,
            )
            .is_err());
        assert_eq!(
            adapter.values.get(&r_a).cloned().flatten(),
            Some(Value::Bool(true))
        );
        drop(engine);

        let mut engine = RecoveryEngine::open(&dir.0, &key).unwrap();
        let outcomes = engine.emergency_recover_all(&mut adapter).unwrap();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].final_state, "RolledBack");
        assert_eq!(adapter.values.get(&r_a).cloned().flatten(), None);

        adapter.values.insert(r_a.clone(), Some(Value::Bool(false)));
        let tx2 = engine
            .apply_transaction(
                digest_hex(),
                "S-1-5-21-1-2-3-1001".into(),
                None,
                valid_rp(4),
                vec![Change {
                    id: r_a.clone(),
                    desired: Some(Value::Bool(true)),
                    requires: vec![],
                }],
                &mut adapter,
            )
            .unwrap();
        adapter
            .values
            .insert(r_a.clone(), Some(Value::Integer(999)));
        assert!(matches!(
            engine.undo_last_optimization(&mut adapter),
            Err(Error::Conflict(c)) if c == r_a
        ));
        assert_eq!(engine.state(tx2).unwrap(), TransactionState::Committed);
    }

    fn snapshot_dir_hashes(dir: &Path) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            let bytes = fs::read(entry.path()).unwrap();
            out.insert(name, crate::crypto::sha256_hex(&bytes));
        }
        out
    }

    #[test]
    fn read_only_inspection_never_mutates_files_reports_lagging_seal_and_rejects_corruption() {
        let dir = TempDir::new("ro-inspect-hashes");
        fs::create_dir_all(&dir.0).unwrap();
        let dpapi = MockDpapiProvider::for_machine(b"ro-inspect-machine");
        let acl = MockStorageAclChecker::admin_only_protected();
        let rid = ResourceId::new("visual.animation").unwrap();
        let mut adapter = MockAdapter::default();
        adapter.values.insert(rid.clone(), Some(Value::Bool(true)));

        let engine = RecoveryEngine::create_with_keystore(&dir.0, &dpapi, &acl).unwrap();
        let seal_zero = fs::read(dir.0.join(ENGINE_SEAL)).unwrap();
        let store_id = engine.store_id().to_string();

        // 1. Healthy store: read-only inspection allows shared concurrent readers and changes zero bytes.
        drop(engine);
        let hashes_healthy_before = snapshot_dir_hashes(&dir.0);
        {
            let r1 = RecoveryEngine::inspect_with_keystore(&dir.0, &dpapi, &acl).unwrap();
            let r2 = RecoveryEngine::inspect_with_keystore(&dir.0, &dpapi, &acl).unwrap();
            assert!(!r1.lagging_seal_detected());
            assert!(!r1.pending_temp_seal_present());
            assert!(!r1.healed_lagging_seal());
            assert_eq!(r1.store_id(), store_id);
            assert_eq!(r2.store_id(), store_id);
            r1.verify_journal().unwrap();
            r2.verify_journal().unwrap();
        }
        assert_eq!(snapshot_dir_hashes(&dir.0), hashes_healthy_before);

        // 2. Active exclusive writer blocks read-only inspection (no torn reads).
        {
            let mut writer = RecoveryEngine::open_with_keystore(&dir.0, &dpapi, &acl).unwrap();
            let loaded = KeyStore::load_existing(&dir.0, &dpapi, &acl).unwrap();
            assert!(matches!(
                RecoveryEngine::inspect(&dir.0, &loaded.key),
                Err(Error::Busy)
            ));
            // Trigger crash right after journal sync and BEFORE head seal update on Prepare!
            writer.fault = Some(EngineFault::BeforeSealUpdate);
            assert!(writer
                .apply_transaction(
                    digest_hex(),
                    "S-1-5-21-100-200-300-1001".into(),
                    None,
                    valid_rp(2),
                    vec![Change {
                        id: rid.clone(),
                        desired: Some(Value::Bool(false)),
                        requires: vec![],
                    }],
                    &mut adapter,
                )
                .is_err());
        }

        // Leave an abandoned .seal.tmp file behind to prove read-only inspection NEVER deletes it.
        let tmp_seal = dir.0.join(ENGINE_SEAL).with_extension("seal.tmp");
        fs::write(&tmp_seal, b"abandoned-temp-seal-bytes").unwrap();
        let hashes_lagging_before = snapshot_dir_hashes(&dir.0);
        assert!(hashes_lagging_before.contains_key("recovery-head.v2.seal.tmp"));

        // 3. Valid single-frame lagging seal: reported accurately with ZERO writes (all hashes identical).
        {
            let inspected = RecoveryEngine::inspect_with_keystore(&dir.0, &dpapi, &acl).unwrap();
            assert!(inspected.lagging_seal_detected());
            assert!(inspected.pending_temp_seal_present());
            assert!(!inspected.healed_lagging_seal());
            assert_eq!(inspected.seal_count(), 0);
            assert_eq!(inspected.journal_frame_count(), 1);
            assert_eq!(
                inspected.transactions(),
                vec![(1, TransactionState::Prepared)]
            );
            assert!(matches!(
                inspected.verify_journal(),
                Err(Error::Integrity(ENGINE_SEAL))
            ));
        }
        assert_eq!(snapshot_dir_hashes(&dir.0), hashes_lagging_before);

        // 4. Negative cases under read-only inspection: rejected fail-closed with ZERO file changes.
        let journal_path = dir.0.join(ENGINE_JOURNAL);
        let seal_path = dir.0.join(ENGINE_SEAL);
        let valid_journal = fs::read(&journal_path).unwrap();
        let valid_lag_seal = fs::read(&seal_path).unwrap();

        // 4a. Truncated journal frame
        fs::write(&journal_path, &valid_journal[..valid_journal.len() - 5]).unwrap();
        let h_trunc = snapshot_dir_hashes(&dir.0);
        assert!(RecoveryEngine::inspect_with_keystore(&dir.0, &dpapi, &acl).is_err());
        assert_eq!(snapshot_dir_hashes(&dir.0), h_trunc);

        // 4b. Tampered journal payload
        let tampered_journal = String::from_utf8_lossy(&valid_journal).replace("true", "false");
        fs::write(&journal_path, tampered_journal.as_bytes()).unwrap();
        let h_tamp = snapshot_dir_hashes(&dir.0);
        assert!(RecoveryEngine::inspect_with_keystore(&dir.0, &dpapi, &acl).is_err());
        assert_eq!(snapshot_dir_hashes(&dir.0), h_tamp);
        fs::write(&journal_path, &valid_journal).unwrap();

        // 4c. Corrupted seal bytes
        fs::write(&seal_path, b"{\"broken\":true}").unwrap();
        let h_bad_seal = snapshot_dir_hashes(&dir.0);
        assert!(RecoveryEngine::inspect_with_keystore(&dir.0, &dpapi, &acl).is_err());
        assert_eq!(snapshot_dir_hashes(&dir.0), h_bad_seal);
        fs::write(&seal_path, &valid_lag_seal).unwrap();

        // 4d. Mismatched expected store_id
        let loaded = KeyStore::load_existing(&dir.0, &dpapi, &acl).unwrap();
        let h_mismatch = snapshot_dir_hashes(&dir.0);
        assert!(matches!(
            RecoveryEngine::inspect_with_expected_store_id(
                &dir.0,
                &loaded.key,
                "00000000000000000000000000000000",
            ),
            Err(Error::Integrity(ENGINE_META))
        ));
        assert_eq!(snapshot_dir_hashes(&dir.0), h_mismatch);

        // 5. Authorized recovery open DOES heal the single-frame lagging seal, cleans .seal.tmp,
        //    and allows full rollback!
        {
            let mut recovered = RecoveryEngine::open_with_keystore(&dir.0, &dpapi, &acl).unwrap();
            assert!(recovered.healed_lagging_seal());
            assert!(!tmp_seal.exists());
            recovered
                .rollback_transaction(1, &[], &mut adapter)
                .unwrap();
            assert_eq!(recovered.state(1).unwrap(), TransactionState::RolledBack);
            recovered.verify_journal().unwrap();
        }

        // 6. Multi-frame seal rollback (count=0 seal on multi-frame journal) rejected read-only with ZERO writes.
        fs::write(&seal_path, &seal_zero).unwrap();
        let h_rollback_attack = snapshot_dir_hashes(&dir.0);
        assert!(RecoveryEngine::inspect_with_keystore(&dir.0, &dpapi, &acl).is_err());
        assert_eq!(snapshot_dir_hashes(&dir.0), h_rollback_attack);
    }

    #[test]
    fn coupled_broadcast_dvr_rollback_converges_cleanly_while_external_change_still_conflicts() {
        struct CoupledDvrAdapter {
            values: BTreeMap<ResourceId, Option<Value>>,
        }
        impl ResourceAdapter for CoupledDvrAdapter {
            fn read(&self, id: &ResourceId) -> AdapterRead {
                AdapterRead::Observed {
                    value: self.values.get(id).cloned().flatten(),
                    policy_controlled: false,
                }
            }
            fn apply(
                &mut self,
                id: &ResourceId,
                desired: &Option<Value>,
            ) -> std::result::Result<(), String> {
                self.values.insert(id.clone(), desired.clone());
                // Simulate Windows BroadcastDVR mirroring AppCaptureEnabled=1 -> GameDVR_Enabled=1.
                if id.as_str() == "reg.appcaptureenabled" && *desired == Some(Value::Integer(1)) {
                    let gamedvr = ResourceId::new("reg.gamedvr-enabled").unwrap();
                    self.values.insert(gamedvr, Some(Value::Integer(1)));
                }
                Ok(())
            }
            fn is_coupled_rollback_peer(&self, restored: &ResourceId, target: &ResourceId) -> bool {
                matches!(
                    (restored.as_str(), target.as_str()),
                    ("reg.appcaptureenabled", "reg.gamedvr-enabled")
                        | ("reg.gamedvr-enabled", "reg.appcaptureenabled")
                )
            }
        }

        let gamedvr = ResourceId::new("reg.gamedvr-enabled").unwrap();
        let appcap = ResourceId::new("reg.appcaptureenabled").unwrap();

        // Case 1: Both originally 1 -> disabled to 0 -> rollback restores appcap=1 which mirrors
        // gamedvr=1 before gamedvr step runs. Rollback must converge cleanly without Conflict!
        let dir = TempDir::new("coupled-dvr-rollback");
        let key = SecretKey32::from_bytes([0x61; 32]);
        let mut engine = RecoveryEngine::create(&dir.0, &key).unwrap();
        let mut adapter = CoupledDvrAdapter {
            values: BTreeMap::from([
                (gamedvr.clone(), Some(Value::Integer(1))),
                (appcap.clone(), Some(Value::Integer(1))),
            ]),
        };
        let tx = engine
            .apply_transaction(
                digest_hex(),
                "S-1-5-21-100-200-300-1001".into(),
                None,
                valid_rp(13),
                vec![
                    Change {
                        id: gamedvr.clone(),
                        desired: Some(Value::Integer(0)),
                        requires: vec![],
                    },
                    Change {
                        id: appcap.clone(),
                        desired: Some(Value::Integer(0)),
                        requires: vec![],
                    },
                ],
                &mut adapter,
            )
            .unwrap();
        engine.rollback_transaction(tx, &[], &mut adapter).unwrap();
        assert_eq!(engine.state(tx).unwrap(), TransactionState::RolledBack);
        assert_eq!(adapter.values.get(&gamedvr), Some(&Some(Value::Integer(1))));
        assert_eq!(adapter.values.get(&appcap), Some(&Some(Value::Integer(1))));

        // Case 2: External change to gamedvr BEFORE rollback starts MUST still fail closed!
        let dir2 = TempDir::new("coupled-dvr-external-conflict");
        let mut engine2 = RecoveryEngine::create(&dir2.0, &key).unwrap();
        let mut adapter2 = CoupledDvrAdapter {
            values: BTreeMap::from([
                (gamedvr.clone(), Some(Value::Integer(1))),
                (appcap.clone(), Some(Value::Integer(1))),
            ]),
        };
        let tx2 = engine2
            .apply_transaction(
                digest_hex(),
                "S-1-5-21-100-200-300-1001".into(),
                None,
                valid_rp(14),
                vec![
                    Change {
                        id: gamedvr.clone(),
                        desired: Some(Value::Integer(0)),
                        requires: vec![],
                    },
                    Change {
                        id: appcap.clone(),
                        desired: Some(Value::Integer(0)),
                        requires: vec![],
                    },
                ],
                &mut adapter2,
            )
            .unwrap();
        // External tool flips gamedvr back to 1 before rollback begins: preflight MUST reject!
        adapter2
            .values
            .insert(gamedvr.clone(), Some(Value::Integer(1)));
        let err = engine2
            .rollback_transaction(tx2, &[], &mut adapter2)
            .unwrap_err();
        assert!(matches!(err, Error::Conflict(id) if id == gamedvr));
    }
}
