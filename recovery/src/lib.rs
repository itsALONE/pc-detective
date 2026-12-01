//! Recovery protocol for an explicitly initialized, file-backed simulator
//! plus Phase 3 authenticated Windows safety & recovery infrastructure.
#[cfg(windows)]
pub mod animation_policy;
pub mod crypto;
pub mod engine;
pub mod gaming;
pub mod keystore;
mod log;
pub mod real_adapters;
pub mod restore_point;
use log::Log;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{self, File, OpenOptions},
    path::Path,
};

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Format(serde_json::Error),
    Integrity(&'static str),
    Unsupported(u8),
    Invalid(&'static str),
    Conflict(ResourceId),
    Adapter {
        resource: ResourceId,
        operation: &'static str,
        detail: String,
    },
    Busy,
    Limit,
    Reopen,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Adapter {
                resource,
                operation,
                detail,
            } => write!(f, "{operation} [{}]: {detail}", resource.as_str()),
            Self::Conflict(id) => {
                write!(f, "Recovery conflict / تعارض في الاسترداد [{}]", id.as_str())
            }
            _ => write!(f, "{self:?}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::Format(e)
    }
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ResourceId(String);
impl ResourceId {
    pub fn new(name: &str) -> Result<Self> {
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(Error::Invalid("invalid simulated resource identifier"));
        }
        Ok(Self(name.into()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Value {
    Bool(bool),
    Integer(i64),
    Text(String),
    Bytes(Vec<u8>),
}
type State = Option<Value>;
fn explicit_state<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<State, D::Error> {
    State::deserialize(deserializer)
}
fn validate_value(v: &State) -> Result<()> {
    if matches!(v,Some(Value::Text(s)) if s.len()>2048)
        || matches!(v,Some(Value::Bytes(b)) if b.len()>2048)
    {
        return Err(Error::Limit);
    }
    Ok(())
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub id: ResourceId,
    #[serde(deserialize_with = "explicit_state")]
    pub desired: Option<Value>,
    pub requires: Vec<ResourceId>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    change: Change,
    #[serde(deserialize_with = "explicit_state")]
    original: State,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Ready,
    Intent,
    Applied,
    UndoIntent,
    Undone,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionState {
    Prepared,
    Applying,
    Committed,
    RollingBack,
    RolledBack,
}
#[derive(Debug)]
struct Transaction {
    snapshots: Vec<Snapshot>,
    steps: Vec<Step>,
    state: TransactionState,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Event {
    Prepare { tx: u64, snapshots: Vec<Snapshot> },
    Intent(u64, usize),
    Applied(u64, usize),
    Commit(u64),
    Skip(u64, usize),
    UndoIntent(u64, usize),
    Undone(u64, usize),
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Write {
    id: ResourceId,
    #[serde(deserialize_with = "explicit_state")]
    value: State,
}
const JOURNAL: &str = "transactions.v1";
const MOCK: &str = "simulated-values.v1";
const MARKER: &[u8] = b"PCDX simulated resources v1\n";

fn validate(snapshots: &[Snapshot]) -> Result<()> {
    if snapshots.is_empty() || snapshots.len() > 128 {
        return Err(Error::Invalid("transaction size"));
    }
    let mut seen = BTreeSet::new();
    for s in snapshots {
        ResourceId::new(&s.change.id.0)?;
        validate_value(&s.original)?;
        validate_value(&s.change.desired)?;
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

type History = BTreeMap<u64, Transaction>;
fn transition(history: &mut History, event: Event) -> Result<()> {
    let bad = || Error::Invalid("illegal journal transition");
    let expected_old = match &event {
        Event::Skip(..) => Some(Step::Ready),
        Event::Undone(..) => Some(Step::UndoIntent),
        _ => None,
    };
    let (tx, i, next) = match event {
        Event::Prepare { tx, snapshots } => {
            validate(&snapshots)?;
            if tx != history.len() as u64 + 1
                || history.values().any(|t| {
                    matches!(
                        t.state,
                        TransactionState::Applying | TransactionState::Prepared
                    )
                })
            {
                return Err(bad());
            }
            let steps = vec![Step::Ready; snapshots.len()];
            history.insert(
                tx,
                Transaction {
                    snapshots,
                    steps,
                    state: TransactionState::Prepared,
                },
            );
            return Ok(());
        }
        Event::Commit(tx) => {
            let t = history.get_mut(&tx).ok_or_else(bad)?;
            if t.state != TransactionState::Applying || !t.steps.iter().all(|s| *s == Step::Applied)
            {
                return Err(bad());
            }
            t.state = TransactionState::Committed;
            return Ok(());
        }
        Event::Skip(tx, i) => (tx, i, Step::Undone),
        Event::Intent(tx, i) => (tx, i, Step::Intent),
        Event::Applied(tx, i) => (tx, i, Step::Applied),
        Event::UndoIntent(tx, i) => (tx, i, Step::UndoIntent),
        Event::Undone(tx, i) => (tx, i, Step::Undone),
    };
    let t = history.get_mut(&tx).ok_or_else(bad)?;
    let old = *t.steps.get(i).ok_or_else(bad)?;
    if expected_old.is_some_and(|expected| expected != old) {
        return Err(bad());
    }
    match (old, next) {
        (Step::Ready, Step::Intent)
            if matches!(
                t.state,
                TransactionState::Prepared | TransactionState::Applying
            ) && t.steps[..i].iter().all(|s| *s == Step::Applied) =>
        {
            t.state = TransactionState::Applying
        }
        (Step::Intent, Step::Applied) if t.state == TransactionState::Applying => (),
        (Step::Ready, Step::Undone) | (Step::Intent | Step::Applied, Step::UndoIntent) => {
            if t.snapshots.iter().zip(&t.steps).any(|(s, phase)| {
                *phase != Step::Undone && s.change.requires.contains(&t.snapshots[i].change.id)
            }) {
                return Err(bad());
            }
            t.state = TransactionState::RollingBack
        }
        (Step::UndoIntent, Step::Undone) => (),
        _ => return Err(bad()),
    }
    t.steps[i] = next;
    if t.steps.iter().all(|s| *s == Step::Undone) {
        t.state = TransactionState::RolledBack
    }
    Ok(())
}

pub struct Store {
    _lock: File,
    journal: Log,
    mock: Log,
    history: History,
    values: BTreeMap<ResourceId, State>,
    poisoned: bool,
    #[cfg(test)]
    fault: Option<Fault>,
}
impl Store {
    /// Requires a new directory. Existing stores are opened explicitly.
    pub fn create(dir: &Path) -> Result<Self> {
        use std::io::Write as _;
        fs::create_dir(dir)?;
        Log::create(dir, JOURNAL)?;
        Log::create(dir, MOCK)?;
        let mut marker = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join("simulator.lock"))?;
        marker.write_all(MARKER)?;
        marker.sync_all()?;
        Self::open(dir)
    }
    pub fn open(dir: &Path) -> Result<Self> {
        let mut lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join("simulator.lock"))?;
        match lock.try_lock() {
            Ok(()) => (),
            Err(std::fs::TryLockError::WouldBlock) => return Err(Error::Busy),
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        }
        use std::io::Read as _;
        let mut marker = vec![0; MARKER.len()];
        lock.read_exact(&mut marker)?;
        if lock.metadata()?.len() != MARKER.len() as u64 || marker != MARKER {
            return Err(Error::Invalid("not a simulator"));
        }
        let (journal, events) = Log::open(dir, JOURNAL)?;
        let (mock, writes) = Log::open::<Write>(dir, MOCK)?;
        let mut history = History::new();
        for event in events {
            transition(&mut history, event)?
        }
        let mut values = BTreeMap::new();
        for w in writes {
            ResourceId::new(&w.id.0)?;
            validate_value(&w.value)?;
            values.insert(w.id, w.value);
        }
        Ok(Self {
            _lock: lock,
            journal,
            mock,
            history,
            values,
            poisoned: false,
            #[cfg(test)]
            fault: None,
        })
    }
    fn available(&self) -> Result<()> {
        if self.poisoned {
            Err(Error::Reopen)
        } else {
            Ok(())
        }
    }
    fn record(&mut self, event: Event) -> Result<()> {
        self.available()?;
        self.poisoned = true;
        self.journal.append(&event)?;
        transition(&mut self.history, event)?;
        self.poisoned = false;
        Ok(())
    }
    pub fn value(&self, id: &ResourceId) -> Option<Value> {
        self.values.get(id).cloned().flatten()
    }
    pub fn state(&self, tx: u64) -> Result<TransactionState> {
        self.history
            .get(&tx)
            .map(|t| t.state)
            .ok_or(Error::Invalid("unknown transaction"))
    }
    pub fn transactions(&self) -> impl Iterator<Item = (u64, TransactionState)> + '_ {
        self.history.iter().map(|(id, t)| (*id, t.state))
    }
    /// Changes only the simulated backing store, including when modelling an external writer.
    pub fn simulate_write(&mut self, id: ResourceId, value: Option<Value>) -> Result<()> {
        self.available()?;
        ResourceId::new(&id.0)?;
        validate_value(&value)?;
        self.poisoned = true;
        self.mock.append(&Write {
            id: id.clone(),
            value: value.clone(),
        })?;
        self.values.insert(id, value);
        self.poisoned = false;
        Ok(())
    }
    pub fn apply(&mut self, changes: Vec<Change>) -> Result<u64> {
        self.available()?;
        if self.history.values().any(|t| {
            matches!(
                t.state,
                TransactionState::Prepared | TransactionState::Applying
            ) || t
                .steps
                .iter()
                .any(|s| matches!(s, Step::Ready | Step::Intent | Step::UndoIntent))
        }) {
            return Err(Error::Invalid("recover interrupted transaction first"));
        }
        let snapshots: Vec<_> = changes
            .iter()
            .map(|c| Snapshot {
                change: c.clone(),
                original: self.value(&c.id),
            })
            .collect();
        validate(&snapshots)?;
        let tx = self.history.len() as u64 + 1;
        self.record(Event::Prepare { tx, snapshots })?;
        for (i, c) in changes.into_iter().enumerate() {
            self.record(Event::Intent(tx, i))?;
            #[cfg(test)]
            self.inject(Fault::BeforeWrite)?;
            self.simulate_write(c.id, c.desired)?;
            #[cfg(test)]
            self.inject(Fault::AfterWrite)?;
            self.record(Event::Applied(tx, i))?;
        }
        self.record(Event::Commit(tx))?;
        Ok(tx)
    }
    /// Explicit selection must include all live dependants. Empty selection means all.
    pub fn rollback(&mut self, tx: u64, selection: &[ResourceId]) -> Result<()> {
        self.available()?;
        let t = self
            .history
            .get(&tx)
            .ok_or(Error::Invalid("unknown transaction"))?;
        let selected: BTreeSet<_> = selection.iter().collect();
        if selected.len() != selection.len()
            || selected
                .iter()
                .any(|id| !t.snapshots.iter().any(|s| &s.change.id == *id))
        {
            return Err(Error::Invalid("invalid selection"));
        }
        let mut plan = Vec::new();
        for (i, s) in t.snapshots.iter().enumerate().rev() {
            let phase = t.steps[i];
            if phase == Step::Undone || (!selection.is_empty() && !selected.contains(&s.change.id))
            {
                continue;
            }
            if t.snapshots.iter().zip(&t.steps).any(|(d, p)| {
                *p != Step::Undone
                    && d.change.requires.contains(&s.change.id)
                    && !selection.is_empty()
                    && !selected.contains(&d.change.id)
            }) {
                return Err(Error::Invalid("include dependent resources"));
            }
            if self
                .history
                .range((std::ops::Bound::Excluded(tx), std::ops::Bound::Unbounded))
                .any(|(_, later)| {
                    later
                        .snapshots
                        .iter()
                        .zip(&later.steps)
                        .any(|(other, p)| other.change.id == s.change.id && *p != Step::Undone)
                })
            {
                return Err(Error::Conflict(s.change.id.clone()));
            }
            let current = self.value(&s.change.id);
            if phase != Step::Ready && current != s.original && current != s.change.desired {
                return Err(Error::Conflict(s.change.id.clone()));
            }
            plan.push((i, phase, s.clone()));
        }
        for (i, phase, s) in plan {
            if phase == Step::Ready {
                self.record(Event::Skip(tx, i))?;
                continue;
            }
            if phase != Step::UndoIntent {
                self.record(Event::UndoIntent(tx, i))?
            }
            if phase != Step::Ready && self.value(&s.change.id) != s.original {
                self.simulate_write(s.change.id, s.original)?
            }
            self.record(Event::Undone(tx, i))?;
        }
        Ok(())
    }
}
#[cfg(test)]
#[derive(PartialEq)]
enum Fault {
    BeforeWrite,
    AfterWrite,
}
#[cfg(test)]
impl Store {
    fn inject(&mut self, point: Fault) -> Result<()> {
        if self.fault.as_ref() == Some(&point) {
            self.fault = None;
            self.poisoned = true;
            return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests;
