//! Authenticated Windows Recovery Engine (Phase 3).
//!
//! Extends Phase 1's simulated journal protocol with:
//! - HMAC-SHA256 frame chaining (`v2`) defending against malicious payload rewrites,
//! - Separate durable `head.seal` defending against trailing-suffix truncation attacks,
//! - Protected original-state snapshots bound to verified `RestorePointVerification`,
//! - Real `ResourceAdapter` abstraction (read / apply / verify / exact restore),
//! - External modification conflict detection before any destructive rollback write,
//! - Selective rollback, Undo Last Optimization, and independent Emergency Recovery
//!   (none of which ever require creating a new Windows restore point).

use crate::{
    crypto::{constant_time_eq, hmac_sha256_hex},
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

const LIMIT: u64 = 16 * 1024 * 1024;
const FRAME_LIMIT: usize = 256 * 1024;
const ENGINE_JOURNAL: &str = "recovery-journal.v2";
const ENGINE_SEAL: &str = "recovery-head.v2.seal";
const ENGINE_LOCK: &str = "recovery-engine.lock";
const ENGINE_MARKER: &[u8] = b"PCDX authenticated recovery v2\n";
const ZERO_TAG: &str = "0000000000000000000000000000000000000000000000000000000000000000";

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
/// In Phase 3, tests use deterministic mock adapters; live host writes remain disabled.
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
    domain: String,
    count: u64,
    latest_mac: String,
    seal_mac: String,
}

fn frame_mac(
    key: &[u8; 32],
    domain: &str,
    sequence: u64,
    previous_mac: &str,
    payload: &str,
) -> String {
    let mut input = Vec::with_capacity(domain.len() + previous_mac.len() + payload.len() + 32);
    input.extend_from_slice(b"PCDX_FRAME_V2:");
    input.extend_from_slice(domain.as_bytes());
    input.push(b'|');
    input.extend_from_slice(&sequence.to_le_bytes());
    input.push(b'|');
    input.extend_from_slice(previous_mac.as_bytes());
    input.push(b'|');
    input.extend_from_slice(payload.as_bytes());
    hmac_sha256_hex(key, &input)
}

fn seal_mac(key: &[u8; 32], domain: &str, count: u64, latest_mac: &str) -> String {
    let mut input = Vec::with_capacity(domain.len() + latest_mac.len() + 32);
    input.extend_from_slice(b"PCDX_SEAL_V2:");
    input.extend_from_slice(domain.as_bytes());
    input.push(b'|');
    input.extend_from_slice(&count.to_le_bytes());
    input.push(b'|');
    input.extend_from_slice(latest_mac.as_bytes());
    hmac_sha256_hex(key, &input)
}

struct AuthenticatedLog {
    file: File,
    seal_path: PathBuf,
    domain: &'static str,
    key: [u8; 32],
    sequence: u64,
    previous_mac: String,
}

impl AuthenticatedLog {
    fn create(dir: &Path, domain: &'static str, seal_name: &str, key: &[u8; 32]) -> Result<()> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(domain))?
            .sync_all()?;
        write_seal(&dir.join(seal_name), domain, 0, ZERO_TAG, key)?;
        Ok(())
    }

    fn open<T: DeserializeOwned>(
        dir: &Path,
        domain: &'static str,
        seal_name: &str,
        key: [u8; 32],
    ) -> Result<(Self, Vec<T>)> {
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .open(dir.join(domain))?;
        if file.metadata()?.len() > LIMIT {
            return Err(Error::Limit);
        }
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        if !data.is_empty() && !data.ends_with(b"\n") {
            return Err(Error::Integrity(domain));
        }

        let mut entries = Vec::new();
        let mut previous_mac = ZERO_TAG.to_string();
        for line in data.split_inclusive(|b| *b == b'\n') {
            if line.len() > FRAME_LIMIT {
                return Err(Error::Limit);
            }
            let f: AuthFrame =
                serde_json::from_slice(line).map_err(|_| Error::Integrity(domain))?;
            if f.version != 2 {
                return Err(Error::Unsupported(f.version));
            }
            let n = entries.len() as u64;
            let expected = frame_mac(&key, domain, n, &previous_mac, &f.payload);
            if f.sequence != n
                || !constant_time_eq(f.previous_mac.as_bytes(), previous_mac.as_bytes())
                || !constant_time_eq(f.mac.as_bytes(), expected.as_bytes())
            {
                return Err(Error::Integrity(domain));
            }
            entries.push(serde_json::from_str(&f.payload)?);
            previous_mac = f.mac;
        }

        let sequence = entries.len() as u64;
        let seal_path = dir.join(seal_name);
        verify_seal(&seal_path, domain, sequence, &previous_mac, &key)?;

        Ok((
            Self {
                file,
                seal_path,
                domain,
                key,
                sequence,
                previous_mac,
            },
            entries,
        ))
    }

    fn append(&mut self, value: &impl Serialize) -> Result<()> {
        let payload = serde_json::to_string(value)?;
        let mac = frame_mac(
            &self.key,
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
        write_seal(&self.seal_path, self.domain, next_seq, &mac, &self.key)?;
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
    domain: &'static str,
    count: u64,
    latest_mac: &str,
    key: &[u8; 32],
) -> Result<()> {
    let seal = HeadSeal {
        version: 2,
        domain: domain.to_string(),
        count,
        latest_mac: latest_mac.to_string(),
        seal_mac: seal_mac(key, domain, count, latest_mac),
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
    fs::rename(&tmp, path)?;
    let read_back = fs::read(path)?;
    if read_back != bytes {
        return Err(Error::Integrity(ENGINE_SEAL));
    }
    Ok(())
}

fn verify_seal(
    path: &Path,
    domain: &'static str,
    count: u64,
    latest_mac: &str,
    key: &[u8; 32],
) -> Result<()> {
    let raw = fs::read(path).map_err(|_| Error::Integrity(ENGINE_SEAL))?;
    let seal: HeadSeal = serde_json::from_slice(&raw).map_err(|_| Error::Integrity(ENGINE_SEAL))?;
    if seal.version != 2 {
        return Err(Error::Unsupported(seal.version));
    }
    let expected = seal_mac(key, domain, count, latest_mac);
    if seal.domain != domain
        || seal.count != count
        || !constant_time_eq(seal.latest_mac.as_bytes(), latest_mac.as_bytes())
        || !constant_time_eq(seal.seal_mac.as_bytes(), expected.as_bytes())
    {
        return Err(Error::Integrity(ENGINE_SEAL));
    }
    Ok(())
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
}

/// Authenticated Phase 3 recovery engine backed by HMAC-SHA256 chained logs and `head.seal`.
pub struct RecoveryEngine {
    _lock: File,
    journal: AuthenticatedLog,
    history: EngineHistory,
    poisoned: bool,
    #[cfg(test)]
    fault: Option<EngineFault>,
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EngineFault {
    BeforeApplyWrite,
    AfterApplyWrite,
    AfterUndoIntent,
}

impl RecoveryEngine {
    pub fn create(dir: &Path, hmac_key: [u8; 32]) -> Result<Self> {
        fs::create_dir(dir)?;
        AuthenticatedLog::create(dir, ENGINE_JOURNAL, ENGINE_SEAL, &hmac_key)?;
        let mut marker = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(ENGINE_LOCK))?;
        marker.write_all(ENGINE_MARKER)?;
        marker.sync_all()?;
        Self::open(dir, hmac_key)
    }

    pub fn open(dir: &Path, hmac_key: [u8; 32]) -> Result<Self> {
        let mut lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join(ENGINE_LOCK))?;
        match lock.try_lock() {
            Ok(()) => (),
            Err(std::fs::TryLockError::WouldBlock) => return Err(Error::Busy),
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        }
        let mut marker = vec![0u8; ENGINE_MARKER.len()];
        lock.read_exact(&mut marker)?;
        if lock.metadata()?.len() != ENGINE_MARKER.len() as u64 || marker != ENGINE_MARKER {
            return Err(Error::Invalid("not an authenticated recovery directory"));
        }
        let (journal, events) =
            AuthenticatedLog::open::<EngineEvent>(dir, ENGINE_JOURNAL, ENGINE_SEAL, hmac_key)?;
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
        })
    }

    fn check_available(&self) -> Result<()> {
        if self.poisoned {
            Err(Error::Reopen)
        } else {
            Ok(())
        }
    }

    fn record(&mut self, ev: EngineEvent) -> Result<()> {
        self.check_available()?;
        self.poisoned = true;
        self.journal.append(&ev)?;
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

    pub fn transactions(&self) -> Vec<(u64, TransactionState)> {
        self.history.iter().map(|(&id, t)| (id, t.state)).collect()
    }

    /// Execute an authorized batch using a verified restore point and live `ResourceAdapter`.
    /// Fails closed on unverified restore point, snapshot read failure, policy-controlled target,
    /// interrupted prior transaction, or post-write verification failure.
    pub fn apply_transaction(
        &mut self,
        plan_digest: String,
        target_user_sid: String,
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
        if self.history.values().any(|t| {
            matches!(
                t.state,
                TransactionState::Prepared | TransactionState::Applying
            ) || t.steps.iter().any(|s| {
                matches!(
                    s,
                    StepPhase::Ready | StepPhase::Intent | StepPhase::UndoIntent
                )
            })
        }) {
            return Err(Error::Invalid("recover interrupted transaction first"));
        }

        // Capture exact original states before journaling or writing anything.
        let mut snapshots = Vec::with_capacity(changes.len());
        for c in &changes {
            match adapter.read(&c.id) {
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
                AdapterRead::Unsupported(_) => return Err(Error::Invalid("resource unsupported")),
                AdapterRead::AccessDenied(_) => {
                    return Err(Error::Invalid("snapshot read access denied"))
                }
                AdapterRead::Error(_) => return Err(Error::Invalid("snapshot read failed")),
            }
        }
        validate_snapshots(&snapshots)?;

        let tx_id = self.history.len() as u64 + 1;
        let meta = TransactionMetadata {
            tx_id,
            plan_digest,
            target_user_sid,
            restore_point,
        };
        self.record(EngineEvent::Prepare { meta, snapshots })?;

        for (i, c) in changes.into_iter().enumerate() {
            self.record(EngineEvent::Intent(tx_id, i))?;
            #[cfg(test)]
            self.inject(EngineFault::BeforeApplyWrite)?;
            adapter
                .apply(&c.id, &c.desired)
                .map_err(|_| Error::Invalid("adapter apply failed"))?;
            let verified = adapter
                .verify(&c.id, &c.desired)
                .map_err(|_| Error::Invalid("adapter post-apply verification failed"))?;
            if !verified {
                return Err(Error::Invalid("adapter state mismatch after apply"));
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
                            // A committed/verified Applied step must still hold its applied value;
                            // any drift (including an external flip back to original on a boolean)
                            // is an external modification conflict.
                            StepPhase::Applied => value == s.change.desired,
                            // Interrupted Intent or UndoIntent may legitimately hold either boundary value.
                            StepPhase::Intent | StepPhase::UndoIntent => {
                                value == s.original || value == s.change.desired
                            }
                            StepPhase::Ready | StepPhase::Undone => true,
                        };
                        if !allowed {
                            return Err(Error::Conflict(s.change.id.clone()));
                        }
                    }
                    _ => return Err(Error::Conflict(s.change.id.clone())),
                }
            }
            plan.push((i, phase, s.clone()));
        }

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
            let needs_restore = match adapter.read(&s.change.id) {
                AdapterRead::Observed {
                    value,
                    policy_controlled: false,
                } => value != s.original,
                _ => return Err(Error::Conflict(s.change.id.clone())),
            };
            if needs_restore {
                adapter
                    .apply(&s.change.id, &s.original)
                    .map_err(|_| Error::Invalid("adapter restore failed"))?;
                let ok = adapter
                    .verify(&s.change.id, &s.original)
                    .map_err(|_| Error::Invalid("adapter restore verification failed"))?;
                if !ok {
                    return Err(Error::Invalid("adapter state mismatch after restore"));
                }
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
                }),
                Err(Error::Conflict(rid)) => outcomes.push(EmergencyRecoveryOutcome {
                    tx_id,
                    final_state: format!("{:?}", self.state(tx_id)?),
                    conflict_resource: Some(rid),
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

#[cfg(test)]
mod phase3_tests {
    use super::*;
    use crate::restore_point::{
        create_verified_restore_point, RestorePointBackend, RestorePointError, RestorePointRecord,
        SystemProtectionInfo, SystemRestoreAvailability,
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

    struct MockRestoreBackend {
        info: SystemProtectionInfo,
        records: RefCell<Vec<RestorePointRecord>>,
        next_seq: RefCell<u32>,
        simulate_stale: bool,
        simulate_wrong_marker: bool,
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
                "Windows Update Automatic Checkpoint".to_string()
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
            Ok(())
        }
    }

    fn valid_rp(seq: u32) -> RestorePointVerification {
        RestorePointVerification {
            verified: true,
            sequence_number: seq,
            previous_max_sequence: seq - 1,
            unique_marker: format!("PCDX-V7-TX{seq}"),
            description: format!("PC Detective X V7 [PCDX-V7-TX{seq}]"),
            created_at_utc: "2026-11-26T09:00:00Z".into(),
        }
    }

    fn digest_hex() -> String {
        crate::crypto::sha256_hex(b"approved-plan-fixture")
    }

    #[test]
    fn crypto_sha256_and_hmac_match_standard_vectors() {
        // RFC 6234 / FIPS 180-4 SHA-256("abc")
        assert_eq!(
            crate::crypto::sha256_hex(b"abc"),
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
        );
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        assert_eq!(
            crate::crypto::hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5BDCC146BF60754E6A042426089575C75A003F089D2739839DEC58B964EC3843"
        );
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
            simulate_wrong_marker: false,
            simulate_throttled: false,
        };
        let verified =
            create_verified_restore_point(&ok_backend, "TX01", "2026-11-26T09:00:00Z").unwrap();
        assert!(verified.is_valid());
        assert_eq!(verified.sequence_number, 11);
        assert_eq!(verified.previous_max_sequence, 10);

        // Stale / silently skipped sequence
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

        // Wrong marker on newer sequence
        let wrong_marker = MockRestoreBackend {
            simulate_stale: false,
            simulate_wrong_marker: true,
            ..stale_backend
        };
        assert!(matches!(
            create_verified_restore_point(&wrong_marker, "TX03", "2026-11-26T09:02:00Z"),
            Err(RestorePointError::MarkerNotFound { .. })
        ));

        // Windows frequency throttled (never bypassed)
        let throttled = MockRestoreBackend {
            simulate_wrong_marker: false,
            simulate_throttled: true,
            ..wrong_marker
        };
        assert!(matches!(
            create_verified_restore_point(&throttled, "TX04", "2026-11-26T09:03:00Z"),
            Err(RestorePointError::FrequencyThrottled(_))
        ));

        // System Protection disabled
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
    fn authenticated_journal_defends_against_malicious_rewrite_and_suffix_truncation() {
        let dir = TempDir::new("auth-tamper");
        let key = [0x5Au8; 32];
        let mut engine = RecoveryEngine::create(&dir.0, key).unwrap();
        let mut adapter = MockAdapter::default();
        let rid = ResourceId::new("visual.animation").unwrap();
        adapter.values.insert(rid.clone(), Some(Value::Bool(true)));

        let tx = engine
            .apply_transaction(
                digest_hex(),
                "S-1-5-21-100-200-300-1001".into(),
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

        // 1. Wrong HMAC key rejects immediately
        assert!(matches!(
            RecoveryEngine::open(&dir.0, [0x99u8; 32]),
            Err(Error::Integrity(_))
        ));

        // 2. Malicious trailing-suffix truncation (removing valid Commit frame) caught by head.seal
        let jpath = dir.0.join(ENGINE_JOURNAL);
        let original = fs::read_to_string(&jpath).unwrap();
        let lines: Vec<_> = original.split_inclusive('\n').collect();
        assert!(lines.len() >= 4);
        fs::write(&jpath, lines[..lines.len() - 1].concat()).unwrap();
        assert!(matches!(
            RecoveryEngine::open(&dir.0, key),
            Err(Error::Integrity(ENGINE_SEAL))
        ));

        // 3. Malicious payload rewrite (changing original Bool(true) -> Bool(false)) caught by HMAC
        let tampered = original.replace("true", "false");
        fs::write(&jpath, tampered).unwrap();
        assert!(matches!(
            RecoveryEngine::open(&dir.0, key),
            Err(Error::Integrity(ENGINE_JOURNAL))
        ));

        // Restoring original bytes reopens cleanly
        fs::write(&jpath, original).unwrap();
        assert!(RecoveryEngine::open(&dir.0, key).is_ok());
    }

    #[test]
    fn engine_handles_snapshot_failure_interruption_conflict_undo_last_and_emergency_recovery() {
        let dir = TempDir::new("engine-flow");
        let key = [0x33u8; 32];
        let mut engine = RecoveryEngine::create(&dir.0, key).unwrap();
        let mut adapter = MockAdapter::default();
        let r_a = ResourceId::new("res.a").unwrap();
        let r_b = ResourceId::new("res.b").unwrap();

        // Snapshot failure (access denied) writes zero journal entries
        adapter.denied.insert(r_a.clone());
        assert!(engine
            .apply_transaction(
                digest_hex(),
                "S-1-5-21-1-2-3-1001".into(),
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

        // Unverified restore point rejected fail-closed
        let mut bad_rp = valid_rp(2);
        bad_rp.verified = false;
        assert!(engine
            .apply_transaction(
                digest_hex(),
                "S-1-5-21-1-2-3-1001".into(),
                bad_rp,
                vec![Change {
                    id: r_a.clone(),
                    desired: Some(Value::Bool(true)),
                    requires: vec![],
                }],
                &mut adapter,
            )
            .is_err());

        // Storage write failure before intent keeps adapter untouched
        engine.journal.make_read_only(&dir.0.join(ENGINE_JOURNAL));
        assert!(matches!(
            engine.apply_transaction(
                digest_hex(),
                "S-1-5-21-1-2-3-1001".into(),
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

        // Concurrent lock contention rejected
        let mut engine = RecoveryEngine::open(&dir.0, key).unwrap();
        assert!(matches!(
            RecoveryEngine::open(&dir.0, key),
            Err(Error::Busy)
        ));

        // Interrupted apply after write -> reopen -> emergency recovery restores exact absence
        engine.fault = Some(EngineFault::AfterApplyWrite);
        assert!(engine
            .apply_transaction(
                digest_hex(),
                "S-1-5-21-1-2-3-1001".into(),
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

        let mut engine = RecoveryEngine::open(&dir.0, key).unwrap();
        // Emergency recovery succeeds without any restore point backend!
        let outcomes = engine.emergency_recover_all(&mut adapter).unwrap();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].final_state, "RolledBack");
        assert_eq!(adapter.values.get(&r_a).cloned().flatten(), None);

        // Apply clean tx, externally modify value -> Undo Last detects conflict fail-closed
        adapter.values.insert(r_a.clone(), Some(Value::Bool(false)));
        let tx2 = engine
            .apply_transaction(
                digest_hex(),
                "S-1-5-21-1-2-3-1001".into(),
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
        // Restore expected post-tx value -> Undo Last restores original Bool(false)
        adapter.values.insert(r_a.clone(), Some(Value::Bool(true)));
        assert_eq!(engine.undo_last_optimization(&mut adapter).unwrap(), tx2);
        assert_eq!(engine.state(tx2).unwrap(), TransactionState::RolledBack);
        assert_eq!(
            adapter.values.get(&r_a).cloned().flatten(),
            Some(Value::Bool(false))
        );
    }
}
