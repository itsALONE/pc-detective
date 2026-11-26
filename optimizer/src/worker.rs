//! Protected Short-Lived Privileged Worker Architecture (Phase 3).
//!
//! Security boundaries enforced by this module:
//! 1. Main PC DETECTIVE X application stays non-elevated (`asInvoker`).
//! 2. Worker is short-lived and invoked only on demand (NO permanent Windows service, NO kernel driver).
//! 3. Protected installation location verification: rejects relative, UNC, traversal (`..`),
//!    non-admin user-writable directories, symlink/junction reparse points, insecure ACLs,
//!    and mismatched executable or dependency SHA-256 digests.
//! 4. Strict caller validation: requires explicit elevation + UAC approval, interactive non-zero
//!    session ID matching `target_session_id`, and valid interactive user SID (`S-1-5-21-...`,
//!    RID >= 1000) matching `target_user_sid`.
//! 5. Strictly typed allowlisted requests (`#[serde(deny_unknown_fields)]`): arbitrary commands,
//!    scripts, executable paths, or arbitrary registry keys are structurally unrepresentable.
//! 6. Durable replay protection (`NonceLedger`), bounded TTL & clock skew, execution timeouts,
//!    and OS-level exclusive transaction locking (`RecoveryEngine`).
//! 7. Independent plan revalidation inside the worker using compiled `catalog()`, fresh `Scan`,
//!    constant-time `plan_digest` verification, `PHASE3_EXECUTABLE_ALLOWLIST`, and mandatory
//!    verified Windows System Restore checkpoint (`ApplyApprovedPlan` only; NEVER required for
//!    rollback, Undo Last Optimization, or Emergency Recovery).

use crate::{
    adapters::has_executable_adapter,
    catalog::{catalog, VERSION},
    preview,
    scan::Scan,
    ExecutionReadiness, Selection,
};
use pcdx_recovery::{
    crypto::{constant_time_eq, sha256_hex},
    engine::{EmergencyRecoveryOutcome, RecoveryEngine, ResourceAdapter},
    restore_point::{
        create_verified_restore_point, BilingualError, RestorePointBackend, RestorePointError,
        RestorePointVerification,
    },
    Error as RecoveryError, ResourceId, TransactionState,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub const WORKER_PROTOCOL_VERSION: u16 = 1;
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_REQUEST_TTL_SECS: u64 = 300;
pub const MAX_CLOCK_SKEW_SECS: u64 = 30;
pub const MIN_TIMEOUT_MS: u64 = 100;
pub const MAX_TIMEOUT_MS: u64 = 60_000;
const NONCE_LEDGER_FILE: &str = "worker-nonces.v1.jsonl";
const NONCE_LOCK_FILE: &str = "worker-nonces.lock";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerRequest {
    pub protocol_version: u16,
    pub request_id: String,
    pub nonce: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub timeout_ms: u64,
    pub target_user_sid: String,
    pub target_session_id: u32,
    pub operation: WorkerOperation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum WorkerOperation {
    ApplyApprovedPlan {
        catalog_version: u16,
        plan_digest: String,
        selection: Selection,
        created_at_utc: String,
    },
    RollbackTransaction {
        tx_id: u64,
        resources: Vec<String>,
    },
    UndoLastOptimization,
    EmergencyRecover,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status")]
pub enum WorkerResponse {
    Applied {
        tx_id: u64,
        plan_digest: String,
        readiness: ExecutionReadiness,
        restore_point: RestorePointVerification,
    },
    RolledBack {
        tx_id: u64,
        state: String,
    },
    UndoneLast {
        tx_id: u64,
        state: String,
    },
    EmergencyRecovered {
        outcomes: Vec<EmergencyRecoveryOutcome>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum WorkerError {
    MalformedRequest(BilingualError),
    InstallIntegrityFailed(BilingualError),
    ElevationRequired(BilingualError),
    UnauthorizedCaller(BilingualError),
    SessionMismatch(BilingualError),
    ExpiredOrFutureRequest(BilingualError),
    ReplayDetected(BilingualError),
    TimeoutExceeded(BilingualError),
    TransactionLocked(BilingualError),
    GamingActive(BilingualError),
    StaleOrTamperedPlan(BilingualError),
    PlanRejected(BilingualError),
    ResourceNotAllowlisted(BilingualError),
    RestorePointFailed(RestorePointError),
    RecoveryFailed(BilingualError),
}

impl WorkerError {
    pub fn bilingual(&self) -> &BilingualError {
        match self {
            Self::MalformedRequest(m)
            | Self::InstallIntegrityFailed(m)
            | Self::ElevationRequired(m)
            | Self::UnauthorizedCaller(m)
            | Self::SessionMismatch(m)
            | Self::ExpiredOrFutureRequest(m)
            | Self::ReplayDetected(m)
            | Self::TimeoutExceeded(m)
            | Self::TransactionLocked(m)
            | Self::GamingActive(m)
            | Self::StaleOrTamperedPlan(m)
            | Self::PlanRejected(m)
            | Self::ResourceNotAllowlisted(m)
            | Self::RecoveryFailed(m) => m,
            Self::RestorePointFailed(rp) => rp.bilingual(),
        }
    }
}

impl fmt::Display for WorkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = self.bilingual();
        write!(f, "{} / {}", msg.en, msg.ar)
    }
}

impl std::error::Error for WorkerError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerContext {
    pub is_elevated: bool,
    pub uac_explicitly_approved: bool,
    pub caller_sid: String,
    pub session_id: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallIntegrityPolicy {
    pub allowed_install_roots: Vec<PathBuf>,
    pub expected_worker_sha256: String,
    pub expected_dependencies_sha256: BTreeMap<String, String>,
    pub require_admin_only_acl: bool,
    pub forbid_reparse_points: bool,
}

impl InstallIntegrityPolicy {
    pub fn default_protected_roots() -> Vec<PathBuf> {
        vec![
            PathBuf::from(r"C:\Program Files\PC Detective X"),
            PathBuf::from(r"C:\Program Files (x86)\PC Detective X"),
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstallInspection {
    pub executable_path: PathBuf,
    pub worker_sha256: String,
    pub dependency_hashes: BTreeMap<String, String>,
    pub has_reparse_point_in_path: bool,
    pub owner_is_privileged: bool,
    pub non_admin_write_acl_present: bool,
}

pub trait InstallInspector {
    fn inspect(&self, exe_path: &Path, dep_names: &[String]) -> Result<InstallInspection, String>;
}

pub trait ScanProvider {
    fn fresh_scan(&self) -> Result<Scan, String>;
}

pub struct LiveScanProvider;

impl ScanProvider for LiveScanProvider {
    fn fresh_scan(&self) -> Result<Scan, String> {
        crate::scan::inspect()
    }
}

pub struct StaticScanProvider {
    scan: Scan,
}

impl StaticScanProvider {
    pub fn new(scan: Scan) -> Self {
        Self { scan }
    }
}

impl ScanProvider for StaticScanProvider {
    fn fresh_scan(&self) -> Result<Scan, String> {
        Ok(self.scan.clone())
    }
}

pub trait Clock {
    fn now_unix(&self) -> u64;
    fn monotonic_ms(&self) -> u64;
}

pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_unix(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn monotonic_ms(&self) -> u64 {
        self.origin.elapsed().as_millis() as u64
    }
}

/// Validates standard interactive Windows user SID (`S-1-5-21-<a1>-<a2>-<a3>-<rid>`, RID >= 1000).
/// Explicitly rejects `SYSTEM` (`S-1-5-18`), `LocalService`, `NetworkService`, `Everyone`,
/// `Built-in Guest` (501), and malformed strings.
pub fn is_valid_interactive_user_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    if parts.len() != 4 {
        return false;
    }
    let parsed: Option<Vec<u32>> = parts.iter().map(|p| p.parse::<u32>().ok()).collect();
    let Some(nums) = parsed else {
        return false;
    };
    nums[3] >= 1000
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parse and structurally validate a raw JSON worker request without mutating anything.
pub fn parse_worker_request(raw: &[u8]) -> Result<WorkerRequest, WorkerError> {
    if raw.len() > MAX_REQUEST_BYTES {
        return Err(WorkerError::MalformedRequest(BilingualError::new(
            "Worker request exceeds maximum allowed size.",
            "يتجاوز طلب العامل المصعّد الحجم الأقصى المسموح به.",
        )));
    }
    let req: WorkerRequest = serde_json::from_slice(raw).map_err(|e| {
        WorkerError::MalformedRequest(BilingualError::new(
            format!("Rejected malformed or non-allowlisted worker request: {e}"),
            format!("تم رفض طلب غير صالح أو يحتوي على حقول غير مسموح بها: {e}"),
        ))
    })?;
    validate_request_structure(&req)?;
    Ok(req)
}

pub fn validate_request_structure(req: &WorkerRequest) -> Result<(), WorkerError> {
    if req.protocol_version != WORKER_PROTOCOL_VERSION {
        return Err(WorkerError::MalformedRequest(BilingualError::new(
            format!(
                "Unsupported worker protocol version {}.",
                req.protocol_version
            ),
            format!(
                "إصدار بروتوكول العامل المصعّد غير مدعوم ({}).",
                req.protocol_version
            ),
        )));
    }
    if !(8..=32).contains(&req.request_id.len())
        || !req
            .request_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err(WorkerError::MalformedRequest(BilingualError::new(
            "Invalid worker request_id format.",
            "تنسيق معرّف الطلب غير صالح.",
        )));
    }
    if !(32..=128).contains(&req.nonce.len()) || !is_hex(&req.nonce) {
        return Err(WorkerError::MalformedRequest(BilingualError::new(
            "Invalid replay-protection nonce format.",
            "تنسيق رمز منع إعادة الإرسال (nonce) غير صالح.",
        )));
    }
    if req.expires_at_unix <= req.issued_at_unix
        || req.expires_at_unix - req.issued_at_unix > MAX_REQUEST_TTL_SECS
    {
        return Err(WorkerError::ExpiredOrFutureRequest(BilingualError::new(
            "Request lifetime exceeds allowed TTL window.",
            "تتجاوز مدة صلاحية الطلب الحد الأقصى المسموح به.",
        )));
    }
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&req.timeout_ms) {
        return Err(WorkerError::MalformedRequest(BilingualError::new(
            "Worker timeout_ms is outside safe bounds (100..=60000 ms).",
            "مهلة التنفيذ المحددة خارج النطاق الآمن (100 إلى 60000 مللي ثانية).",
        )));
    }
    if req.target_session_id == 0 {
        return Err(WorkerError::SessionMismatch(BilingualError::new(
            "Session 0 non-interactive execution is forbidden.",
            "يُمنع التنفيذ داخل الجلسة غير التفاعلية Session 0.",
        )));
    }
    if !is_valid_interactive_user_sid(&req.target_user_sid) {
        return Err(WorkerError::UnauthorizedCaller(BilingualError::new(
            "Target user SID is invalid or non-interactive.",
            "معرّف المستخدم المستهدف (SID) غير صالح أو غير تفاعلي.",
        )));
    }
    match &req.operation {
        WorkerOperation::ApplyApprovedPlan {
            catalog_version,
            plan_digest,
            selection,
            created_at_utc,
        } => {
            if *catalog_version != VERSION {
                return Err(WorkerError::PlanRejected(BilingualError::new(
                    format!(
                        "Catalog version mismatch (got {catalog_version}, expected {VERSION})."
                    ),
                    format!(
                        "عدم تطابق إصدار الفهرس (المستلم {catalog_version} والمتوقع {VERSION})."
                    ),
                )));
            }
            if plan_digest.len() != 64 || !is_hex(plan_digest) {
                return Err(WorkerError::MalformedRequest(BilingualError::new(
                    "Invalid SHA-256 plan_digest format.",
                    "بصمة الخطة SHA-256 غير صالحة.",
                )));
            }
            if selection.is_empty() || selection.len() > 64 {
                return Err(WorkerError::PlanRejected(BilingualError::new(
                    "Selection must contain between 1 and 64 catalog identifiers.",
                    "يجب أن يحتوي التحديد على معرّف واحد إلى 64 معرّفاً من الفهرس.",
                )));
            }
            for id in selection.keys() {
                ResourceId::new(id).map_err(|_| {
                    WorkerError::MalformedRequest(BilingualError::new(
                        format!("Invalid catalog resource identifier '{id}'."),
                        format!("معرّف المورد «{id}» غير صالح."),
                    ))
                })?;
            }
            if created_at_utc.is_empty() || created_at_utc.len() > 64 {
                return Err(WorkerError::MalformedRequest(BilingualError::new(
                    "Invalid created_at_utc timestamp.",
                    "طابع الوقت created_at_utc غير صالح.",
                )));
            }
        }
        WorkerOperation::RollbackTransaction { tx_id, resources } => {
            if *tx_id == 0 || resources.len() > 128 {
                return Err(WorkerError::MalformedRequest(BilingualError::new(
                    "Invalid rollback transaction ID or resource count.",
                    "رقم معاملة التراجع أو عدد الموارد غير صالح.",
                )));
            }
            for id in resources {
                ResourceId::new(id).map_err(|_| {
                    WorkerError::MalformedRequest(BilingualError::new(
                        format!("Invalid rollback resource identifier '{id}'."),
                        format!("معرّف مورد التراجع «{id}» غير صالح."),
                    ))
                })?;
            }
        }
        WorkerOperation::UndoLastOptimization | WorkerOperation::EmergencyRecover => {}
    }
    Ok(())
}

fn normalize_windows_path(p: &Path) -> Result<String, WorkerError> {
    let raw = p.to_str().ok_or_else(|| {
        WorkerError::InstallIntegrityFailed(BilingualError::new(
            "Executable path is not valid UTF-8.",
            "مسار الملف التنفيذي غير صالح.",
        ))
    })?;
    if raw.is_empty() || raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "UNC or network paths are forbidden for privileged worker execution.",
            "يُمنع تشغيل العامل المصعّد من مسار شبكي أو UNC.",
        )));
    }
    if !p.is_absolute() {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "Privileged worker executable path must be absolute.",
            "يجب أن يكون مسار العامل المصعّد مساراً مطلقاً.",
        )));
    }
    for c in p.components() {
        if matches!(c, Component::ParentDir) {
            return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
                "Path traversal ('..') is forbidden in worker installation path.",
                "يُمنع استخدام مقاطع اجتياز المسار (..) في مسار العامل المصعّد.",
            )));
        }
    }
    Ok(raw.replace('/', "\\").to_ascii_lowercase())
}

fn is_under_root(exe_norm: &str, root: &Path) -> bool {
    let Ok(root_norm) = normalize_windows_path(root) else {
        return false;
    };
    let prefix = if root_norm.ends_with('\\') {
        root_norm
    } else {
        format!("{root_norm}\\")
    };
    exe_norm.starts_with(&prefix) && exe_norm.len() > prefix.len()
}

pub fn validate_install_integrity(
    exe_path: &Path,
    policy: &InstallIntegrityPolicy,
    inspector: &dyn InstallInspector,
) -> Result<InstallInspection, WorkerError> {
    let exe_norm = normalize_windows_path(exe_path)?;
    if !policy
        .allowed_install_roots
        .iter()
        .any(|root| is_under_root(&exe_norm, root))
    {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "Privileged worker must reside inside a protected administrator installation directory.",
            "يجب أن يوجد العامل المصعّد داخل مجلد تثبيت محمي بصلاحيات المسؤول فقط.",
        )));
    }
    if policy.expected_worker_sha256.len() != 64 || !is_hex(&policy.expected_worker_sha256) {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "Invalid expected worker SHA-256 pin.",
            "بصمة SHA-256 المرجعية للعامل المصعّد غير صالحة.",
        )));
    }

    let dep_names: Vec<String> = policy
        .expected_dependencies_sha256
        .keys()
        .cloned()
        .collect();
    let inspection = inspector.inspect(exe_path, &dep_names).map_err(|e| {
        WorkerError::InstallIntegrityFailed(BilingualError::new(
            format!("Failed to inspect worker installation integrity: {e}"),
            format!("تعذّر فحص سلامة تثبيت العامل المصعّد: {e}"),
        ))
    })?;

    if policy.forbid_reparse_points && inspection.has_reparse_point_in_path {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "Symlink or directory junction detected in privileged worker path.",
            "تم اكتشاف رابط رمزي أو نقطة إعادة تحليل في مسار العامل المصعّد.",
        )));
    }
    if policy.require_admin_only_acl
        && (!inspection.owner_is_privileged || inspection.non_admin_write_acl_present)
    {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "Privileged worker path does not enforce administrator-only write ACLs.",
            "مسار العامل المصعّد لا يفرض صلاحيات ACL محصورة بالمسؤولين فقط.",
        )));
    }
    let expected_exe = policy.expected_worker_sha256.to_ascii_lowercase();
    let actual_exe = inspection.worker_sha256.to_ascii_lowercase();
    if !constant_time_eq(expected_exe.as_bytes(), actual_exe.as_bytes()) {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "Privileged worker executable SHA-256 integrity verification failed.",
            "فشل التحقق من بصمة SHA-256 للملف التنفيذي للعامل المصعّد.",
        )));
    }
    for (dep_name, expected_hash) in &policy.expected_dependencies_sha256 {
        let Some(actual_hash) = inspection.dependency_hashes.get(dep_name) else {
            return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
                format!("Required worker dependency '{dep_name}' is missing."),
                format!("الملف المرافق المطلوب «{dep_name}» مفقود."),
            )));
        };
        let exp = expected_hash.to_ascii_lowercase();
        let act = actual_hash.to_ascii_lowercase();
        if exp.len() != 64 || !constant_time_eq(exp.as_bytes(), act.as_bytes()) {
            return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
                format!("Dependency '{dep_name}' failed SHA-256 integrity verification."),
                format!("فشل التحقق من بصمة SHA-256 للملف المرافق «{dep_name}»."),
            )));
        }
    }
    Ok(inspection)
}

pub fn validate_caller(caller: &CallerContext, req: &WorkerRequest) -> Result<(), WorkerError> {
    if !caller.is_elevated || !caller.uac_explicitly_approved {
        return Err(WorkerError::ElevationRequired(BilingualError::new(
            "Explicit UAC administrator approval is required for privileged worker execution.",
            "يلزم تصعيد صريح وموافقة المسؤول (UAC) لتشغيل العامل المصعّد.",
        )));
    }
    if caller.session_id == 0
        || req.target_session_id == 0
        || caller.session_id != req.target_session_id
    {
        return Err(WorkerError::SessionMismatch(BilingualError::new(
            "Caller Windows session ID does not match the interactive target session.",
            "رقم جلسة ويندوز للمستدعي لا يطابق الجلسة التفاعلية المستهدفة.",
        )));
    }
    if !is_valid_interactive_user_sid(&caller.caller_sid)
        || caller.caller_sid != req.target_user_sid
    {
        return Err(WorkerError::UnauthorizedCaller(BilingualError::new(
            "Caller Windows SID is unauthorized or does not match the target user SID.",
            "هوية المستخدم المستدعي (SID) غير مخوّلة أو لا تطابق المستخدم المستهدف.",
        )));
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NonceEntry {
    nonce: String,
    expires_at_unix: u64,
}

/// Durable file-backed replay-protection ledger stored inside the recovery directory.
pub struct NonceLedger {
    dir: PathBuf,
}

impl NonceLedger {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
        }
    }

    pub fn record_once(
        &self,
        nonce: &str,
        expires_at_unix: u64,
        now_unix: u64,
    ) -> Result<(), WorkerError> {
        let lock_path = self.dir.join(NONCE_LOCK_FILE);
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| {
                WorkerError::RecoveryFailed(BilingualError::new(
                    format!("Failed to open replay-protection lock: {e}"),
                    format!("تعذّر فتح قفل حماية منع إعادة الإرسال: {e}"),
                ))
            })?;
        match lock_file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(WorkerError::TransactionLocked(BilingualError::new(
                    "Another privileged worker request is already in progress.",
                    "هناك طلب آخر للعامل المصعّد قيد التنفيذ حالياً.",
                )));
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(WorkerError::RecoveryFailed(BilingualError::new(
                    format!("Replay-protection lock error: {e}"),
                    format!("خطأ في قفل حماية منع إعادة الإرسال: {e}"),
                )));
            }
        }

        let ledger_path = self.dir.join(NONCE_LEDGER_FILE);
        let mut seen = BTreeSet::new();
        if ledger_path.exists() {
            let content = fs::read_to_string(&ledger_path).map_err(|e| {
                WorkerError::RecoveryFailed(BilingualError::new(
                    format!("Failed to read replay ledger: {e}"),
                    format!("تعذّرت قراءة سجل منع إعادة الإرسال: {e}"),
                ))
            })?;
            for line in content.lines().filter(|l| !l.trim().is_empty()) {
                let entry: NonceEntry = serde_json::from_str(line).map_err(|_| {
                    WorkerError::RecoveryFailed(BilingualError::new(
                        "Replay-protection ledger integrity error.",
                        "تلف في سلامة سجل منع إعادة الإرسال.",
                    ))
                })?;
                // Keep every non-expired nonce (and still reject any exact duplicate present in ledger).
                if entry.expires_at_unix + MAX_CLOCK_SKEW_SECS >= now_unix
                    || entry.nonce.eq_ignore_ascii_case(nonce)
                {
                    seen.insert(entry.nonce.to_ascii_lowercase());
                }
            }
        }

        let normalized = nonce.to_ascii_lowercase();
        if seen.contains(&normalized) {
            return Err(WorkerError::ReplayDetected(BilingualError::new(
                "Duplicate worker request nonce rejected (replay attack protection).",
                "تم رفض طلب مكرر (حماية ضد هجمات إعادة الإرسال).",
            )));
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&ledger_path)
            .map_err(|e| {
                WorkerError::RecoveryFailed(BilingualError::new(
                    format!("Failed to open replay ledger for append: {e}"),
                    format!("تعذّر فتح سجل منع إعادة الإرسال للكتابة: {e}"),
                ))
            })?;
        let line = serde_json::to_string(&NonceEntry {
            nonce: normalized,
            expires_at_unix,
        })
        .map_err(|e| {
            WorkerError::RecoveryFailed(BilingualError::new(
                format!("Failed to serialize replay entry: {e}"),
                format!("تعذّر تسلسل سجل منع إعادة الإرسال: {e}"),
            ))
        })?;
        file.write_all(line.as_bytes())
            .and_then(|_| file.write_all(b"\n"))
            .and_then(|_| file.sync_all())
            .map_err(|e| {
                WorkerError::RecoveryFailed(BilingualError::new(
                    format!("Failed to persist replay nonce: {e}"),
                    format!("تعذّر حفظ رمز منع إعادة الإرسال على القرص: {e}"),
                ))
            })?;
        Ok(())
    }
}

pub struct WorkerRuntime<'a> {
    pub worker_exe_path: &'a Path,
    pub install_policy: &'a InstallIntegrityPolicy,
    pub install_inspector: &'a dyn InstallInspector,
    pub caller: &'a CallerContext,
    pub recovery_dir: &'a Path,
    pub hmac_key: [u8; 32],
    pub scan_provider: &'a dyn ScanProvider,
    pub restore_backend: &'a dyn RestorePointBackend,
    pub adapter: &'a mut dyn ResourceAdapter,
    pub clock: &'a dyn Clock,
}

fn check_timeout(clock: &dyn Clock, start_ms: u64, timeout_ms: u64) -> Result<(), WorkerError> {
    let elapsed = clock.monotonic_ms().saturating_sub(start_ms);
    if elapsed > timeout_ms {
        return Err(WorkerError::TimeoutExceeded(BilingualError::new(
            format!("Worker execution timeout exceeded ({elapsed} ms > {timeout_ms} ms)."),
            format!("تم تجاوز المهلة الزمنية لتنفيذ العامل المصعّد ({elapsed} مللي ثانية)."),
        )));
    }
    Ok(())
}

fn map_recovery_error(err: RecoveryError) -> WorkerError {
    match err {
        RecoveryError::Busy => WorkerError::TransactionLocked(BilingualError::new(
            "Recovery transaction store is locked by another writer.",
            "مخزن معاملات الاسترداد مقفل بواسطة عملية أخرى حالياً.",
        )),
        RecoveryError::Conflict(id) => WorkerError::RecoveryFailed(BilingualError::new(
            format!(
                "External modification or newer transaction conflict detected for '{}'; refusing unsafe overwrite.",
                id.as_str()
            ),
            format!(
                "تم رصد تعديل خارجي أو تعارض معاملة أحدث للمورد «{}»؛ تم رفض الكتابة غير الآمنة.",
                id.as_str()
            ),
        )),
        other => WorkerError::RecoveryFailed(BilingualError::new(
            format!("Recovery engine rejected operation: {other}"),
            format!("رفض محرك الاسترداد العملية: {other}"),
        )),
    }
}

fn format_tx_state(state: TransactionState) -> String {
    format!("{state:?}")
}

/// Execute a strictly validated, replay-protected, independently revalidated worker request.
pub fn execute_worker_request(
    req: &WorkerRequest,
    rt: &mut WorkerRuntime<'_>,
) -> Result<WorkerResponse, WorkerError> {
    let start_ms = rt.clock.monotonic_ms();
    validate_request_structure(req)?;

    let now = rt.clock.now_unix();
    if req.issued_at_unix > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err(WorkerError::ExpiredOrFutureRequest(BilingualError::new(
            "Worker request timestamp is too far in the future.",
            "طابع وقت الطلب متقدم بشكل غير مسموح به.",
        )));
    }
    if now > req.expires_at_unix {
        return Err(WorkerError::ExpiredOrFutureRequest(BilingualError::new(
            "Worker request has expired; re-preview and re-approve before retrying.",
            "انتهت صلاحية طلب العامل المصعّد؛ أعد المعاينة والموافقة قبل المحاولة مجدداً.",
        )));
    }

    validate_install_integrity(rt.worker_exe_path, rt.install_policy, rt.install_inspector)?;
    validate_caller(rt.caller, req)?;
    check_timeout(rt.clock, start_ms, req.timeout_ms)?;

    // Acquire exclusive recovery engine lock BEFORE recording nonce or touching Windows.
    let mut engine =
        RecoveryEngine::open(rt.recovery_dir, rt.hmac_key).map_err(map_recovery_error)?;
    let ledger = NonceLedger::new(rt.recovery_dir);
    ledger.record_once(&req.nonce, req.expires_at_unix, now)?;

    match &req.operation {
        WorkerOperation::ApplyApprovedPlan {
            catalog_version,
            plan_digest,
            selection,
            created_at_utc,
        } => {
            if *catalog_version != VERSION {
                return Err(WorkerError::PlanRejected(BilingualError::new(
                    "Catalog version mismatch inside worker.",
                    "عدم تطابق إصدار الفهرس داخل العامل المصعّد.",
                )));
            }
            let cat = catalog().map_err(|e| {
                WorkerError::PlanRejected(BilingualError::new(
                    format!("Failed to load compiled catalog: {e}"),
                    format!("تعذّر تحميل الفهرس المعتمد: {e}"),
                ))
            })?;
            let fresh_scan = rt.scan_provider.fresh_scan().map_err(|e| {
                WorkerError::PlanRejected(BilingualError::new(
                    format!("Independent live scan failed inside worker: {e}"),
                    format!("فشل الفحص المستقل داخل العامل المصعّد: {e}"),
                ))
            })?;
            let fresh_preview = preview(&cat, &fresh_scan, selection);

            if !fresh_preview.prerequisites.gaming_gate_clear {
                return Err(WorkerError::GamingActive(BilingualError::new(
                    "Active game or anti-cheat detected during independent worker validation; execution blocked.",
                    "تم رصد لعبة أو نظام مكافحة غش نشط أثناء التحقق المستقل؛ تم حجب التنفيذ.",
                )));
            }
            if !fresh_preview.dry_run_valid || !fresh_preview.all_items_eligible {
                return Err(WorkerError::PlanRejected(BilingualError::new(
                    "Independent worker revalidation found blockers, unsupported items, or non-eligible targets.",
                    "اكتشف التحقق المستقل داخل العامل المصعّد عوائق أو خيارات غير مؤهلة للتنفيذ.",
                )));
            }
            let fresh_digest = fresh_preview.plan_digest.to_ascii_lowercase();
            let req_digest = plan_digest.to_ascii_lowercase();
            if !constant_time_eq(fresh_digest.as_bytes(), req_digest.as_bytes()) {
                return Err(WorkerError::StaleOrTamperedPlan(BilingualError::new(
                    "Approved plan digest no longer matches fresh system state; re-preview and re-approve.",
                    "بصمة الخطة الموافق عليها لم تعد تطابق حالة النظام الحالية؛ يلزم إعادة المعاينة والموافقة.",
                )));
            }
            for item in &fresh_preview.items {
                if !has_executable_adapter(item.resource.as_str()) {
                    return Err(WorkerError::ResourceNotAllowlisted(BilingualError::new(
                        format!(
                            "Resource '{}' is not in the Phase 3 executable adapter allowlist.",
                            item.resource.as_str()
                        ),
                        format!(
                            "المورد «{}» غير مدرج في القائمة المسموح بتنفيذها في المرحلة الثالثة.",
                            item.resource.as_str()
                        ),
                    )));
                }
            }

            check_timeout(rt.clock, start_ms, req.timeout_ms)?;
            let restore_point =
                create_verified_restore_point(rt.restore_backend, &req.request_id, created_at_utc)
                    .map_err(WorkerError::RestorePointFailed)?;

            let readiness = fresh_preview.evaluate_authorization(Some(&restore_point), true);
            if readiness != ExecutionReadiness::AuthorizedExecutable {
                return Err(WorkerError::PlanRejected(BilingualError::new(
                    "Transaction did not reach AuthorizedExecutable readiness.",
                    "لم تصل المعاملة إلى حالة الجاهزية المخوّلة للتنفيذ.",
                )));
            }

            check_timeout(rt.clock, start_ms, req.timeout_ms)?;
            let changes = fresh_preview.to_recovery_changes(&cat).map_err(|e| {
                WorkerError::PlanRejected(BilingualError::new(
                    format!("Failed to export verified plan changes: {e}"),
                    format!("تعذّر تصدير تغييرات الخطة الموثّقة: {e}"),
                ))
            })?;

            let tx_id = engine
                .apply_transaction(
                    fresh_preview.plan_digest.clone(),
                    req.target_user_sid.clone(),
                    restore_point.clone(),
                    changes,
                    rt.adapter,
                )
                .map_err(map_recovery_error)?;

            Ok(WorkerResponse::Applied {
                tx_id,
                plan_digest: fresh_preview.plan_digest,
                readiness,
                restore_point,
            })
        }
        WorkerOperation::RollbackTransaction { tx_id, resources } => {
            // Rollback NEVER requires creating a new restore point.
            let rids: Vec<ResourceId> = resources
                .iter()
                .map(|r| ResourceId::new(r))
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(map_recovery_error)?;
            engine
                .rollback_transaction(*tx_id, &rids, rt.adapter)
                .map_err(map_recovery_error)?;
            let state = engine.state(*tx_id).map_err(map_recovery_error)?;
            Ok(WorkerResponse::RolledBack {
                tx_id: *tx_id,
                state: format_tx_state(state),
            })
        }
        WorkerOperation::UndoLastOptimization => {
            // Undo Last Optimization NEVER requires creating a new restore point.
            let tx_id = engine
                .undo_last_optimization(rt.adapter)
                .map_err(map_recovery_error)?;
            let state = engine.state(tx_id).map_err(map_recovery_error)?;
            Ok(WorkerResponse::UndoneLast {
                tx_id,
                state: format_tx_state(state),
            })
        }
        WorkerOperation::EmergencyRecover => {
            // Emergency Recovery NEVER requires creating a new restore point.
            let outcomes = engine
                .emergency_recover_all(rt.adapter)
                .map_err(map_recovery_error)?;
            Ok(WorkerResponse::EmergencyRecovered { outcomes })
        }
    }
}

/// Deterministic mock installation inspector for security boundary testing.
#[derive(Debug, Clone)]
pub struct MockInstallInspector {
    pub worker_sha256: String,
    pub dependency_hashes: BTreeMap<String, String>,
    pub has_reparse_point_in_path: bool,
    pub owner_is_privileged: bool,
    pub non_admin_write_acl_present: bool,
}

impl InstallInspector for MockInstallInspector {
    fn inspect(&self, exe_path: &Path, dep_names: &[String]) -> Result<InstallInspection, String> {
        let mut deps = BTreeMap::new();
        for name in dep_names {
            if let Some(h) = self.dependency_hashes.get(name) {
                deps.insert(name.clone(), h.clone());
            }
        }
        Ok(InstallInspection {
            executable_path: exe_path.to_path_buf(),
            worker_sha256: self.worker_sha256.clone(),
            dependency_hashes: deps,
            has_reparse_point_in_path: self.has_reparse_point_in_path,
            owner_is_privileged: self.owner_is_privileged,
            non_admin_write_acl_present: self.non_admin_write_acl_present,
        })
    }
}

/// Read-only real Windows install integrity inspector (reparse points, SHA-256, DACL/owner).
pub struct WindowsInstallInspector;

fn hash_file_sha256(path: &Path) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(sha256_hex(&buf))
}

#[cfg(windows)]
mod win32_security {
    use std::{ffi::c_void, path::Path};

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

    // Any write/modify/delete/ownership/ACL permission bits
    const WRITE_MASK: u32 = 0x0000_0002 // FILE_WRITE_DATA
        | 0x0000_0004 // FILE_APPEND_DATA
        | 0x0000_0010 // FILE_WRITE_EA
        | 0x0000_0100 // FILE_WRITE_ATTRIBUTES
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000 // WRITE_OWNER
        | 0x1000_0000 // GENERIC_ALL
        | 0x4000_0000; // GENERIC_WRITE

    #[repr(C)]
    struct AclSizeInformation {
        ace_count: u32,
        acl_bytes_in_use: u32,
        acl_bytes_free: u32,
    }

    #[repr(C)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }

    #[repr(C)]
    struct AccessAllowedAce {
        header: AceHeader,
        mask: u32,
        sid_start: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileAttributesW(lp_file_name: *const u16) -> u32;
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
        fn GetCurrentProcess() -> isize;
        fn CloseHandle(h_object: isize) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn GetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn GetAclInformation(
            p_acl: *mut c_void,
            p_acl_information: *mut c_void,
            n_acl_information_length: u32,
            dw_acl_information_class: u32,
        ) -> i32;
        fn GetAce(p_acl: *mut c_void, dw_ace_index: u32, p_ace: *mut *mut c_void) -> i32;
        fn OpenProcessToken(
            process_handle: isize,
            desired_access: u32,
            token_handle: *mut isize,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: isize,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    fn wide_z(p: &Path) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    unsafe fn sid_to_string(sid: *mut c_void) -> Option<String> {
        if sid.is_null() {
            return None;
        }
        let mut ptr: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut ptr) == 0 || ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
        LocalFree(ptr.cast::<c_void>());
        Some(s)
    }

    fn is_privileged_sid(sid: &str) -> bool {
        matches!(
            sid,
            "S-1-5-18" // SYSTEM
            | "S-1-5-32-544" // BUILTIN\Administrators
            | "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" // TrustedInstaller
        )
    }

    pub fn has_reparse_point_in_ancestors(path: &Path) -> bool {
        let mut cur = Some(path);
        while let Some(p) = cur {
            let w = wide_z(p);
            let attrs = unsafe { GetFileAttributesW(w.as_ptr()) };
            if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return true;
            }
            cur = p.parent();
        }
        false
    }

    pub fn inspect_owner_and_acl(path: &Path) -> Result<(bool, bool), String> {
        let w = wide_z(path);
        let mut owner_sid: *mut c_void = std::ptr::null_mut();
        let mut dacl: *mut c_void = std::ptr::null_mut();
        let mut sd: *mut c_void = std::ptr::null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                w.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner_sid,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != 0 {
            return Err(format!("GetNamedSecurityInfoW failed (win32={rc})"));
        }
        let owner_str = unsafe { sid_to_string(owner_sid) }.unwrap_or_default();
        let owner_is_privileged = is_privileged_sid(&owner_str);

        let mut non_admin_write = false;
        if dacl.is_null() {
            // A NULL DACL grants Everyone full access.
            non_admin_write = true;
        } else {
            let mut info = AclSizeInformation {
                ace_count: 0,
                acl_bytes_in_use: 0,
                acl_bytes_free: 0,
            };
            let ok = unsafe {
                GetAclInformation(
                    dacl,
                    (&mut info as *mut AclSizeInformation).cast::<c_void>(),
                    std::mem::size_of::<AclSizeInformation>() as u32,
                    ACL_SIZE_INFORMATION_CLASS,
                )
            };
            if ok == 0 {
                non_admin_write = true;
            } else {
                for i in 0..info.ace_count {
                    let mut ace_ptr: *mut c_void = std::ptr::null_mut();
                    if unsafe { GetAce(dacl, i, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                        non_admin_write = true;
                        break;
                    }
                    let hdr = unsafe { &*(ace_ptr.cast::<AceHeader>()) };
                    if hdr.ace_type == ACCESS_ALLOWED_ACE_TYPE {
                        let ace = unsafe { &*(ace_ptr.cast::<AccessAllowedAce>()) };
                        if (ace.mask & WRITE_MASK) != 0 {
                            let sid_ptr =
                                (&ace.sid_start as *const u32).cast_mut().cast::<c_void>();
                            let sid_str = unsafe { sid_to_string(sid_ptr) }.unwrap_or_default();
                            if !is_privileged_sid(&sid_str) {
                                non_admin_write = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
        if !sd.is_null() {
            unsafe {
                LocalFree(sd);
            }
        }
        Ok((owner_is_privileged, non_admin_write))
    }

    pub fn current_process_is_elevated() -> bool {
        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_ELEVATION_CLASS: u32 = 20;
        let mut token: isize = 0;
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return false;
        }
        let mut elevated: u32 = 0;
        let mut ret_len: u32 = 0;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS,
                (&mut elevated as *mut u32).cast::<c_void>(),
                std::mem::size_of::<u32>() as u32,
                &mut ret_len,
            )
        };
        unsafe {
            CloseHandle(token);
        }
        ok != 0 && elevated != 0
    }
}

pub fn current_process_is_elevated() -> bool {
    #[cfg(windows)]
    {
        win32_security::current_process_is_elevated()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

impl InstallInspector for WindowsInstallInspector {
    fn inspect(&self, exe_path: &Path, dep_names: &[String]) -> Result<InstallInspection, String> {
        let worker_sha256 = hash_file_sha256(exe_path)?;
        let parent = exe_path
            .parent()
            .ok_or_else(|| "worker executable has no parent directory".to_string())?;
        let mut dependency_hashes = BTreeMap::new();
        for name in dep_names {
            if name.contains('/') || name.contains('\\') || name.contains("..") {
                return Err(format!("invalid dependency filename '{name}'"));
            }
            let dep_path = parent.join(name);
            if dep_path.exists() {
                dependency_hashes.insert(name.clone(), hash_file_sha256(&dep_path)?);
            }
        }
        #[cfg(windows)]
        let (has_reparse_point_in_path, (owner_is_privileged, non_admin_write_acl_present)) = {
            let reparse = win32_security::has_reparse_point_in_ancestors(exe_path);
            let acl = win32_security::inspect_owner_and_acl(exe_path)?;
            (reparse, acl)
        };
        #[cfg(not(windows))]
        let (has_reparse_point_in_path, (owner_is_privileged, non_admin_write_acl_present)) =
            (false, (false, true));

        Ok(InstallInspection {
            executable_path: exe_path.to_path_buf(),
            worker_sha256,
            dependency_hashes,
            has_reparse_point_in_path,
            owner_is_privileged,
            non_admin_write_acl_present,
        })
    }
}
