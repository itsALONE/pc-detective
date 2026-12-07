//! Protected Short-Lived Privileged Worker Architecture (Phase 3 / Hardened in Phase 3B).
//!
//! Security boundaries enforced by this module:
//! 1. Main PC DETECTIVE X application stays non-elevated (`asInvoker`).
//! 2. Worker is short-lived and invoked only on demand (NO permanent Windows service, NO kernel driver).
//! 3. Handle-based TOCTOU-resistant installation integrity verification:
//!    - Opens the worker executable once and inspects kernel-resolved final path
//!      (`GetFinalPathNameByHandleW`), security descriptor (`GetSecurityInfo` on the open handle),
//!      `SE_DACL_PROTECTED` (inheritance protection), parent directory ACLs, ancestor reparse points,
//!      Windows CNG SHA-256 executable digest, and optional pinned `WorkerIntegrityManifest`.
//! 4. OS-verified caller authorization (NEVER trusts caller-supplied security claims):
//!    - Queries the OS token directly via `OsIdentityProvider` (`TokenUser`, `TokenElevation`,
//!      `TokenElevationType`, `TokenLinkedToken`, `CheckTokenMembership`, `ProcessIdToSessionId`).
//!    - Supports BOTH Split-Token UAC (same user elevated) AND Over-the-Shoulder Separate-Admin UAC
//!      (validating OS-verified parent SID + interactive session, recording `acting_admin_sid`,
//!      and failing closed with `UserScopeProfileMismatch` before a separate admin could mutate
//!      the wrong user's `Scope::User` HKCU/SPI profile).
//! 5. Strictly typed allowlisted requests (`#[serde(deny_unknown_fields)]`): arbitrary commands,
//!    scripts, executable paths, or arbitrary registry paths are structurally unrepresentable.
//! 6. HMAC-SHA256 authenticated durable replay ledger (`NonceLedger`), bounded TTL & clock skew,
//!    execution timeouts, and OS-level exclusive transaction locking (`RecoveryEngine`).
//! 7. Independent plan revalidation inside the worker using compiled `catalog()`, fresh `Scan`,
//!    constant-time `plan_digest` verification, `PHASE3_EXECUTABLE_ALLOWLIST`, and mandatory
//!    verified Windows System Restore checkpoint (`ApplyApprovedPlan` only; NEVER required for
//!    rollback, Undo Last Optimization, or Emergency Recovery).

use crate::{
    adapters::has_executable_adapter,
    catalog::{catalog, Scope, VERSION},
    preview,
    scan::Scan,
    ExecutionReadiness, Selection,
};
use pcdx_recovery::{
    crypto::{constant_time_eq, hmac_sha256_hex, sha256_hex, SecretKey32},
    engine::{EmergencyRecoveryOutcome, RecoveryEngine, ResourceAdapter},
    keystore::{DpapiProvider, KeyStore, KeyStoreError, StorageAclChecker},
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
pub const WORKER_MANIFEST_VERSION: u16 = 1;
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_REQUEST_TTL_SECS: u64 = 300;
pub const MAX_CLOCK_SKEW_SECS: u64 = 30;
pub const MIN_TIMEOUT_MS: u64 = 100;
pub const MAX_TIMEOUT_MS: u64 = 60_000;
const MAX_NONCE_LEDGER_BYTES: u64 = 4 * 1024 * 1024;
const NONCE_LEDGER_FILE: &str = "worker-nonces.v2.jsonl";
const NONCE_LOCK_FILE: &str = "worker-nonces.lock";
const NONCE_SUBKEY_DOMAIN: &[u8] = b"PCDX_WORKER_NONCE_LEDGER_V1";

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
        uac_mode: UacAuthorizationMode,
        acting_admin_sid: Option<String>,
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
    UserScopeProfileMismatch(BilingualError),
    ExpiredOrFutureRequest(BilingualError),
    ReplayDetected(BilingualError),
    ReplayLedgerTampered(BilingualError),
    TimeoutExceeded(BilingualError),
    TransactionLocked(BilingualError),
    GamingActive(BilingualError),
    StaleOrTamperedPlan(BilingualError),
    PlanRejected(BilingualError),
    ResourceNotAllowlisted(BilingualError),
    KeyStoreFailed(KeyStoreError),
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
            | Self::UserScopeProfileMismatch(m)
            | Self::ExpiredOrFutureRequest(m)
            | Self::ReplayDetected(m)
            | Self::ReplayLedgerTampered(m)
            | Self::TimeoutExceeded(m)
            | Self::TransactionLocked(m)
            | Self::GamingActive(m)
            | Self::StaleOrTamperedPlan(m)
            | Self::PlanRejected(m)
            | Self::ResourceNotAllowlisted(m)
            | Self::RecoveryFailed(m) => m,
            Self::KeyStoreFailed(ks) => ks.bilingual(),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenElevationKind {
    Default,
    Full,
    Limited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UacAuthorizationMode {
    /// Same interactive user elevated via Windows Split-Token UAC.
    SplitTokenSameUser,
    /// Distinct Administrator account authorized via Over-the-Shoulder UAC inside the target session.
    SeparateAdminOverTheShoulder,
}

/// OS-verified caller & worker process token identity.
/// Populated exclusively from kernel/Win32 token & parent-process queries — NEVER from untrusted request JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OsCallerIdentity {
    pub worker_process_sid: String,
    pub worker_session_id: u32,
    pub is_elevated: bool,
    pub elevation_type: TokenElevationKind,
    pub is_admin_member: bool,
    pub linked_user_sid: Option<String>,
    pub parent_pid: Option<u32>,
    pub parent_creation_time_100ns: Option<u64>,
    pub parent_created_before_worker: bool,
    pub parent_image_path: Option<PathBuf>,
    pub parent_image_sha256: Option<String>,
    pub parent_process_sid: Option<String>,
    pub parent_session_id: Option<u32>,
}

/// Optional policy pinning the OS-verified parent GUI/CLI executable that spawned the worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentProcessAuthPolicy {
    pub allowed_install_roots: Vec<PathBuf>,
    pub expected_parent_sha256: Option<String>,
    pub require_parent_created_before_worker: bool,
}

/// Authenticated transport envelope binding a `WorkerRequest` to an OS-verified parent process
/// and ephemeral channel key via Windows CNG HMAC-SHA256 (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerRequestEnvelope {
    pub envelope_version: u16,
    pub parent_pid: u32,
    pub parent_creation_time_100ns: u64,
    pub request: WorkerRequest,
    pub channel_mac_hex: String,
}

pub const WORKER_ENVELOPE_VERSION: u16 = 1;
const WORKER_CHANNEL_SUBKEY_DOMAIN: &[u8] = b"PCDX_WORKER_CHANNEL_ENVELOPE_V1";

fn compute_envelope_mac(
    channel_key: &SecretKey32,
    envelope_version: u16,
    parent_pid: u32,
    parent_creation_time_100ns: u64,
    request: &WorkerRequest,
) -> Result<String, WorkerError> {
    let subkey = channel_key.derive_subkey(WORKER_CHANNEL_SUBKEY_DOMAIN);
    let req_bytes = serde_json::to_vec(request).map_err(|e| {
        WorkerError::MalformedRequest(BilingualError::new(
            format!("Failed to canonicalize worker request for channel MAC: {e}"),
            format!("تعذّر توحيد صيغة طلب العامل لحساب توقيع القناة: {e}"),
        ))
    })?;
    let mut preimage = Vec::with_capacity(req_bytes.len() + 64);
    preimage.extend_from_slice(
        format!("PCDX_ENV:{envelope_version}|{parent_pid}|{parent_creation_time_100ns}|")
            .as_bytes(),
    );
    preimage.extend_from_slice(&req_bytes);
    Ok(hmac_sha256_hex(subkey.as_bytes(), &preimage))
}

/// Seal a `WorkerRequest` into an HMAC-SHA256 authenticated transport envelope bound to the
/// invoking parent process's PID and creation timestamp.
///
/// Trust boundary invariant: `channel_key` MUST be a fresh non-zero ephemeral per-invocation key
/// distinct from the admin-only DPAPI recovery journal `master_key`.
pub fn seal_request_envelope(
    request: WorkerRequest,
    parent_pid: u32,
    parent_creation_time_100ns: u64,
    channel_key: &SecretKey32,
) -> Result<WorkerRequestEnvelope, WorkerError> {
    if channel_key.as_bytes().iter().all(|&b| b == 0) {
        return Err(WorkerError::UnauthorizedCaller(BilingualError::new(
            "Rejected weak all-zero worker channel key.",
            "تم رفض مفتاح قناة عامل ضعيف (صفري بالكامل).",
        )));
    }
    validate_request_structure(&request)?;
    let mac = compute_envelope_mac(
        channel_key,
        WORKER_ENVELOPE_VERSION,
        parent_pid,
        parent_creation_time_100ns,
        &request,
    )?;
    Ok(WorkerRequestEnvelope {
        envelope_version: WORKER_ENVELOPE_VERSION,
        parent_pid,
        parent_creation_time_100ns,
        request,
        channel_mac_hex: mac,
    })
}

/// Parse and verify an authenticated `WorkerRequestEnvelope` against the OS-verified parent
/// process identity and ephemeral channel key (zero trust in caller-supplied claims).
pub fn verify_request_envelope(
    raw: &[u8],
    os_id: &OsCallerIdentity,
    channel_key: &SecretKey32,
) -> Result<WorkerRequest, WorkerError> {
    if channel_key.as_bytes().iter().all(|&b| b == 0) {
        return Err(WorkerError::UnauthorizedCaller(BilingualError::new(
            "Rejected weak all-zero worker channel key.",
            "تم رفض مفتاح قناة عامل ضعيف (صفري بالكامل).",
        )));
    }
    if raw.len() > MAX_REQUEST_BYTES {
        return Err(WorkerError::MalformedRequest(BilingualError::new(
            "Worker request envelope exceeds maximum allowed size.",
            "يتجاوز غلاف طلب العامل المصعّد الحجم الأقصى المسموح به.",
        )));
    }
    let env: WorkerRequestEnvelope = serde_json::from_slice(raw).map_err(|e| {
        WorkerError::MalformedRequest(BilingualError::new(
            format!("Rejected malformed worker request envelope: {e}"),
            format!("تم رفض غلاف طلب عامل مصعّد غير صالح: {e}"),
        ))
    })?;
    if env.envelope_version != WORKER_ENVELOPE_VERSION {
        return Err(WorkerError::MalformedRequest(BilingualError::new(
            format!(
                "Unsupported worker envelope version {}.",
                env.envelope_version
            ),
            format!("إصدار غلاف طلب العامل غير مدعوم ({}).", env.envelope_version),
        )));
    }
    validate_request_structure(&env.request)?;
    if !os_id.parent_created_before_worker
        || os_id.parent_pid != Some(env.parent_pid)
        || os_id.parent_creation_time_100ns != Some(env.parent_creation_time_100ns)
    {
        return Err(WorkerError::UnauthorizedCaller(BilingualError::new(
            "OS-verified parent process PID or creation timestamp does not match authenticated request envelope.",
            "معرّف العملية الأب أو وقت إنشائها الموثّق من النظام لا يطابق غلاف الطلب الموقّع.",
        )));
    }
    let expected = compute_envelope_mac(
        channel_key,
        env.envelope_version,
        env.parent_pid,
        env.parent_creation_time_100ns,
        &env.request,
    )?;
    let got_lower = env.channel_mac_hex.to_ascii_lowercase();
    let exp_lower = expected.to_ascii_lowercase();
    if got_lower.len() != 64 || !constant_time_eq(got_lower.as_bytes(), exp_lower.as_bytes()) {
        return Err(WorkerError::UnauthorizedCaller(BilingualError::new(
            "Worker request envelope HMAC-SHA256 authentication failed (tampered or unauthorized sender).",
            "فشل التحقق من توقيع HMAC-SHA256 لغلاف طلب العامل (تلاعب أو مرسِل غير مخوّل).",
        )));
    }
    Ok(env.request)
}

/// Full trust-boundary verification combining:
/// 1. Strict HMAC key separation (`channel_key != recovery_master_key`, non-zero key): guarantees the
///    non-admin parent GUI never shares or possesses the admin-only DPAPI recovery journal master key.
/// 2. Envelope HMAC-SHA256 + OS parent PID + creation-time anti-PID-reuse check.
/// 3. Independent OS kernel parent executable path + pinned SHA-256 + elevated admin token + session
///    authorization (`authorize_os_caller_with_parent_policy`), so an unauthorized caller cannot
///    self-authorize by inventing its own `channel_key`.
pub fn verify_authenticated_request_envelope(
    raw: &[u8],
    os_id: &OsCallerIdentity,
    channel_key: &SecretKey32,
    recovery_master_key: &SecretKey32,
    parent_policy: &ParentProcessAuthPolicy,
) -> Result<(WorkerRequest, AuthorizationVerdict), WorkerError> {
    if constant_time_eq(channel_key.as_bytes(), recovery_master_key.as_bytes()) {
        return Err(WorkerError::UnauthorizedCaller(BilingualError::new(
            "HMAC trust-boundary violation: transport channel key MUST NOT reuse the recovery journal master key.",
            "انتهاك حدود الثقة لمفاتيح HMAC: يُمنع إعادة استخدام المفتاح الرئيسي لسجل الاسترداد كمفتاح لقناة النقل.",
        )));
    }
    let req = verify_request_envelope(raw, os_id, channel_key)?;
    let verdict = authorize_os_caller_with_parent_policy(os_id, &req, parent_policy)?;
    Ok((req, verdict))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationVerdict {
    pub uac_mode: UacAuthorizationMode,
    pub acting_admin_sid: Option<String>,
    /// True only when the worker's own Windows token matches `target_user_sid` (safe for `Scope::User`).
    pub target_user_profile_matches: bool,
}

pub trait OsIdentityProvider {
    fn inspect_current_caller(&self) -> Result<OsCallerIdentity, String>;
}

/// Trusted companion integrity manifest schema (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerIntegrityManifest {
    pub version: u16,
    pub worker_exe_name: String,
    pub worker_exe_sha256: String,
    pub companion_files_sha256: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallIntegrityPolicy {
    pub allowed_install_roots: Vec<PathBuf>,
    pub expected_worker_sha256: String,
    pub expected_dependencies_sha256: BTreeMap<String, String>,
    /// Optional pinned SHA-256 of a `WorkerIntegrityManifest` JSON file sitting next to the worker.
    pub expected_manifest_name: Option<String>,
    pub expected_manifest_sha256: Option<String>,
    pub require_admin_only_acl: bool,
    pub require_dacl_protected: bool,
    pub require_parent_dir_hardened: bool,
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
    pub requested_path: PathBuf,
    /// Kernel-resolved final path from the open executable handle (`GetFinalPathNameByHandleW`).
    pub canonical_executable_path: PathBuf,
    pub worker_sha256: String,
    pub dependency_hashes: BTreeMap<String, String>,
    pub manifest_sha256: Option<String>,
    pub manifest_bytes: Option<Vec<u8>>,
    pub has_reparse_point_in_path: bool,
    pub owner_is_privileged: bool,
    pub non_admin_write_acl_present: bool,
    pub dacl_protected_from_inheritance: bool,
    pub parent_owner_is_privileged: bool,
    pub parent_non_admin_write_acl_present: bool,
    pub parent_dacl_protected: bool,
}

pub trait InstallInspector {
    fn inspect(
        &self,
        exe_path: &Path,
        dep_names: &[String],
        manifest_name: Option<&str>,
    ) -> Result<InstallInspection, String>;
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

/// WinBuiltinPerfLoggingUsersSid (S-1-5-32-559).
pub const PERF_LOGGING_USERS_SID_TYPE: u32 = 58;

/// Validates standard interactive Windows user SIDs:
/// - Local / Active Directory user SID (`S-1-5-21-<a1>-<a2>-<a3>-<rid>`, RID == 500 or RID >= 1000)
/// - Microsoft Entra ID (Azure AD) user SID (`S-1-12-1-<a1>-<a2>-<a3>-<a4>`)
///
/// Explicitly rejects `SYSTEM` (`S-1-5-18`), `LocalService`, `NetworkService`, `Everyone`,
/// `Built-in Guest` (`501`), and malformed strings.
pub fn is_valid_interactive_user_sid(sid: &str) -> bool {
    if let Some(rest) = sid.strip_prefix("S-1-5-21-") {
        let parts: Vec<&str> = rest.split('-').collect();
        if parts.len() != 4 {
            return false;
        }
        let Some(nums) = parts
            .iter()
            .map(|p| p.parse::<u32>().ok())
            .collect::<Option<Vec<u32>>>()
        else {
            return false;
        };
        return nums[3] == 500 || nums[3] >= 1000;
    }
    if let Some(rest) = sid.strip_prefix("S-1-12-1-") {
        let parts: Vec<&str> = rest.split('-').collect();
        if parts.len() != 4 {
            return false;
        }
        return parts.iter().all(|p| p.parse::<u32>().is_ok());
    }
    false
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
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    if stripped.is_empty()
        || stripped.starts_with(r"\\")
        || stripped.starts_with("//")
        || stripped.starts_with("UNC\\")
    {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "UNC or network paths are forbidden for privileged worker execution.",
            "يُمنع تشغيل العامل المصعّد من مسار شبكي أو UNC.",
        )));
    }
    let cleaned = Path::new(stripped);
    if !cleaned.is_absolute() {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "Privileged worker executable path must be absolute.",
            "يجب أن يكون مسار العامل المصعّد مساراً مطلقاً.",
        )));
    }
    for c in cleaned.components() {
        if matches!(c, Component::ParentDir) {
            return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
                "Path traversal ('..') is forbidden in worker installation path.",
                "يُمنع استخدام مقاطع اجتياز المسار (..) في مسار العامل المصعّد.",
            )));
        }
    }
    Ok(stripped.replace('/', "\\").to_ascii_lowercase())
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

pub fn verify_recovery_binary(path: &Path, pin: &str) -> Result<(), String> {
    let policy = InstallIntegrityPolicy {
        allowed_install_roots: InstallIntegrityPolicy::default_protected_roots(),
        expected_worker_sha256: pin.into(),
        expected_dependencies_sha256: BTreeMap::new(),
        expected_manifest_name: None,
        expected_manifest_sha256: None,
        require_admin_only_acl: true,
        require_dacl_protected: true,
        require_parent_dir_hardened: true,
        forbid_reparse_points: true,
    };
    validate_install_integrity(path, &policy, &WindowsInstallInspector)
        .map(|_| ())
        .map_err(|e| format!("{} / {}", e.bilingual().en, e.bilingual().ar))
}

/// Defense-in-depth self-boundary check for the worker executable itself when invoked directly:
/// verifies protected Program Files root, kernel-resolved canonical path, zero reparse points,
/// administrator-only write ACLs, `SE_DACL_PROTECTED`, and hardened parent directory ACLs.
pub fn verify_self_install_boundary(exe_path: &Path) -> Result<InstallInspection, WorkerError> {
    let req_norm = normalize_windows_path(exe_path)?;
    let roots = InstallIntegrityPolicy::default_protected_roots();
    if !roots.iter().any(|root| is_under_root(&req_norm, root)) {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "Privileged worker must reside inside a protected administrator installation directory.",
            "يجب أن يوجد العامل المصعّد داخل مجلد تثبيت محمي بصلاحيات المسؤول فقط.",
        )));
    }
    let inspection = WindowsInstallInspector
        .inspect(exe_path, &[], None)
        .map_err(|e| {
            WorkerError::InstallIntegrityFailed(BilingualError::new(
                format!("Failed to inspect worker installation integrity: {e}"),
                format!("تعذّر فحص سلامة تثبيت العامل المصعّد: {e}"),
            ))
        })?;
    let canon_norm = normalize_windows_path(&inspection.canonical_executable_path)?;
    if !roots.iter().any(|root| is_under_root(&canon_norm, root)) {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "Kernel-resolved worker path escaped protected installation directory (path substitution detected).",
            "المسار الحقيقي للعامل المصعّد يخرج عن مجلد التثبيت المحمي (تم رصد استبدال مسار).",
        )));
    }
    if inspection.has_reparse_point_in_path {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "Symlink or directory junction detected in privileged worker path.",
            "تم اكتشاف رابط رمزي أو نقطة إعادة تحليل في مسار العامل المصعّد.",
        )));
    }
    if !inspection.owner_is_privileged || inspection.non_admin_write_acl_present {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "Privileged worker executable does not enforce administrator-only write ACLs.",
            "الملف التنفيذي للعامل المصعّد لا يفرض صلاحيات ACL محصورة بالمسؤولين فقط.",
        )));
    }
    if !inspection.dacl_protected_from_inheritance {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "Privileged worker executable DACL allows unprotected permission inheritance.",
            "قائمة صلاحيات العامل المصعّد (DACL) غير محمية من التوريث.",
        )));
    }
    if !inspection.parent_owner_is_privileged
        || inspection.parent_non_admin_write_acl_present
        || !inspection.parent_dacl_protected
    {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "Privileged worker parent install directory is not hardened against non-admin writes or ACL inheritance.",
            "مجلد التثبيت الأب للعامل المصعّد غير محصّن ضد كتابة غير المسؤولين أو توريث الصلاحيات.",
        )));
    }
    Ok(inspection)
}

pub fn validate_install_integrity(
    exe_path: &Path,
    policy: &InstallIntegrityPolicy,
    inspector: &dyn InstallInspector,
) -> Result<InstallInspection, WorkerError> {
    let req_norm = normalize_windows_path(exe_path)?;
    if !policy
        .allowed_install_roots
        .iter()
        .any(|root| is_under_root(&req_norm, root))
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
    let inspection = inspector
        .inspect(
            exe_path,
            &dep_names,
            policy.expected_manifest_name.as_deref(),
        )
        .map_err(|e| {
            WorkerError::InstallIntegrityFailed(BilingualError::new(
                format!("Failed to inspect worker installation integrity: {e}"),
                format!("تعذّر فحص سلامة تثبيت العامل المصعّد: {e}"),
            ))
        })?;

    // Verify the kernel-resolved canonical final path (from open handle) ALSO stays strictly
    // inside allowed protected roots (blocks symlink/junction/SUBST path substitution!).
    let canon_norm = normalize_windows_path(&inspection.canonical_executable_path)?;
    if !policy
        .allowed_install_roots
        .iter()
        .any(|root| is_under_root(&canon_norm, root))
    {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "Kernel-resolved worker path escaped protected installation directory (path substitution detected).",
            "المسار الحقيقي للعامل المصعّد يخرج عن مجلد التثبيت المحمي (تم رصد استبدال مسار).",
        )));
    }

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
            "Privileged worker executable does not enforce administrator-only write ACLs.",
            "الملف التنفيذي للعامل المصعّد لا يفرض صلاحيات ACL محصورة بالمسؤولين فقط.",
        )));
    }
    if policy.require_dacl_protected && !inspection.dacl_protected_from_inheritance {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "Privileged worker executable DACL allows unprotected permission inheritance.",
            "قائمة صلاحيات العامل المصعّد (DACL) غير محمية من التوريث.",
        )));
    }
    if policy.require_parent_dir_hardened
        && (!inspection.parent_owner_is_privileged
            || inspection.parent_non_admin_write_acl_present
            || (policy.require_dacl_protected && !inspection.parent_dacl_protected))
    {
        return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
            "Privileged worker parent install directory is not hardened against non-admin writes or ACL inheritance.",
            "مجلد التثبيت الأب للعامل المصعّد غير محصّن ضد كتابة غير المسؤولين أو توريث الصلاحيات.",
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

    // Verify pinned trusted integrity manifest if configured.
    if let Some(expected_manifest_hash) = &policy.expected_manifest_sha256 {
        let Some(actual_manifest_hash) = &inspection.manifest_sha256 else {
            return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
                "Required trusted worker integrity manifest is missing.",
                "ملف بيان السلامة الموثوق للعامل المصعّد مفقود.",
            )));
        };
        let exp_m = expected_manifest_hash.to_ascii_lowercase();
        let act_m = actual_manifest_hash.to_ascii_lowercase();
        if exp_m.len() != 64 || !constant_time_eq(exp_m.as_bytes(), act_m.as_bytes()) {
            return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
                "Trusted worker integrity manifest SHA-256 verification failed.",
                "فشل التحقق من بصمة SHA-256 لبيان السلامة الموثوق.",
            )));
        }
        let Some(manifest_bytes) = &inspection.manifest_bytes else {
            return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
                "Trusted worker manifest payload unavailable for parsing.",
                "تعذّر قراءة محتوى بيان السلامة الموثوق.",
            )));
        };
        let manifest: WorkerIntegrityManifest =
            serde_json::from_slice(manifest_bytes).map_err(|_| {
                WorkerError::InstallIntegrityFailed(BilingualError::new(
                    "Trusted worker integrity manifest JSON is malformed.",
                    "صيغة بيان السلامة الموثوق غير صالحة.",
                ))
            })?;
        if manifest.version != WORKER_MANIFEST_VERSION
            || !constant_time_eq(
                manifest.worker_exe_sha256.to_ascii_lowercase().as_bytes(),
                actual_exe.as_bytes(),
            )
        {
            return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
                "Trusted worker manifest version or worker SHA-256 disagrees with binary.",
                "إصدار أو بصمة العامل داخل بيان السلامة لا تطابق الملف التنفيذي.",
            )));
        }
        for (dep_name, dep_hash) in &manifest.companion_files_sha256 {
            let Some(observed) = inspection.dependency_hashes.get(dep_name) else {
                return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
                    format!("Manifest-pinned companion file '{dep_name}' is missing."),
                    format!("الملف المرافق المثبّت في بيان السلامة «{dep_name}» مفقود."),
                )));
            };
            if !constant_time_eq(
                dep_hash.to_ascii_lowercase().as_bytes(),
                observed.to_ascii_lowercase().as_bytes(),
            ) {
                return Err(WorkerError::InstallIntegrityFailed(BilingualError::new(
                    format!("Manifest-pinned companion file '{dep_name}' hash mismatch."),
                    format!("عدم تطابق بصمة الملف المرافق «{dep_name}» مع بيان السلامة."),
                )));
            }
        }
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

/// Authorize a worker request solely from OS-verified token & session identity.
/// Supports both Split-Token UAC (same user) and Over-the-Shoulder Separate-Admin UAC.
pub fn authorize_os_caller(
    os_id: &OsCallerIdentity,
    req: &WorkerRequest,
) -> Result<AuthorizationVerdict, WorkerError> {
    if !os_id.is_elevated || !os_id.is_admin_member {
        return Err(WorkerError::ElevationRequired(BilingualError::new(
            "OS-verified UAC administrator elevation and Administrators group membership are required.",
            "يلزم تصعيد مسؤول موثّق من نظام التشغيل (UAC) وعضوية مجموعة المسؤولين.",
        )));
    }
    if os_id.worker_session_id == 0
        || req.target_session_id == 0
        || os_id.worker_session_id != req.target_session_id
    {
        return Err(WorkerError::SessionMismatch(BilingualError::new(
            "OS-verified Windows session ID does not match the interactive target session.",
            "رقم جلسة ويندوز الموثّق من النظام لا يطابق الجلسة التفاعلية المستهدفة.",
        )));
    }
    if !is_valid_interactive_user_sid(&os_id.worker_process_sid)
        || !is_valid_interactive_user_sid(&req.target_user_sid)
    {
        return Err(WorkerError::UnauthorizedCaller(BilingualError::new(
            "OS-verified worker SID or target user SID is not a valid interactive account.",
            "هوية العامل أو المستخدم المستهدف (SID) ليست حساباً تفاعلياً صالحاً.",
        )));
    }

    // Case A: Split-Token UAC (or elevated admin acting on their own interactive session).
    if os_id.worker_process_sid == req.target_user_sid {
        // If Windows reports a linked token, it MUST also belong to the exact same user SID.
        if let Some(ref linked) = os_id.linked_user_sid {
            if linked != &req.target_user_sid {
                return Err(WorkerError::UnauthorizedCaller(BilingualError::new(
                    "OS linked UAC token SID disagrees with target user SID.",
                    "معرّف الرمز المرتبط بـ UAC لا يطابق المستخدم المستهدف.",
                )));
            }
        }
        return Ok(AuthorizationVerdict {
            uac_mode: UacAuthorizationMode::SplitTokenSameUser,
            acting_admin_sid: None,
            target_user_profile_matches: true,
        });
    }

    // Case B: Separate Administrator Account UAC ("Over-the-Shoulder" UAC).
    // Requires OS-verified invoking parent process SID, session, AND pre-worker creation time
    // (defending against PID reuse spoofing)!
    if os_id.parent_created_before_worker
        && os_id.parent_process_sid.as_deref() == Some(req.target_user_sid.as_str())
        && os_id.parent_session_id == Some(req.target_session_id)
    {
        return Ok(AuthorizationVerdict {
            uac_mode: UacAuthorizationMode::SeparateAdminOverTheShoulder,
            acting_admin_sid: Some(os_id.worker_process_sid.clone()),
            target_user_profile_matches: false,
        });
    }

    Err(WorkerError::UnauthorizedCaller(BilingualError::new(
        "OS-verified caller identity is neither the target user nor an authorized separate-admin UAC invocation for the target user's session.",
        "هوية المستدعي الموثّقة من النظام لا تطابق المستخدم المستهدف ولا تثبت تصعيد مسؤول منفصل لجلسته.",
    )))
}

/// Authorize caller identity AND verify the invoking parent executable against a pinned
/// `ParentProcessAuthPolicy` (protected install root + SHA-256 pin + creation-time anti-PID-reuse).
pub fn authorize_os_caller_with_parent_policy(
    os_id: &OsCallerIdentity,
    req: &WorkerRequest,
    parent_policy: &ParentProcessAuthPolicy,
) -> Result<AuthorizationVerdict, WorkerError> {
    let verdict = authorize_os_caller(os_id, req)?;
    if parent_policy.require_parent_created_before_worker && !os_id.parent_created_before_worker {
        return Err(WorkerError::UnauthorizedCaller(BilingualError::new(
            "OS parent process creation-time check failed (possible exited parent or PID reuse).",
            "فشل التحقق من وقت إنشاء العملية الأب (احتمال إنهاء العملية أو إعادة استخدام معرّف PID).",
        )));
    }
    let Some(ref parent_path) = os_id.parent_image_path else {
        return Err(WorkerError::UnauthorizedCaller(BilingualError::new(
            "OS-verified parent executable image path is unavailable.",
            "مسار الملف التنفيذي للعملية الأب الموثّق من النظام غير متاح.",
        )));
    };
    let parent_norm = normalize_windows_path(parent_path)?;
    if !parent_policy
        .allowed_install_roots
        .iter()
        .any(|root| is_under_root(&parent_norm, root))
    {
        return Err(WorkerError::UnauthorizedCaller(BilingualError::new(
            "Invoking parent executable is outside the protected administrator installation directory.",
            "الملف التنفيذي للعملية الأب خارج مجلد التثبيت المحمي بصلاحيات المسؤول.",
        )));
    }
    if let Some(ref expected_hash) = parent_policy.expected_parent_sha256 {
        let Some(ref actual_hash) = os_id.parent_image_sha256 else {
            return Err(WorkerError::UnauthorizedCaller(BilingualError::new(
                "OS-verified parent executable SHA-256 digest is unavailable.",
                "بصمة SHA-256 للملف التنفيذي للعملية الأب غير متاحة.",
            )));
        };
        let exp = expected_hash.to_ascii_lowercase();
        let act = actual_hash.to_ascii_lowercase();
        if exp.len() != 64 || !constant_time_eq(exp.as_bytes(), act.as_bytes()) {
            return Err(WorkerError::UnauthorizedCaller(BilingualError::new(
                "Invoking parent executable failed pinned SHA-256 authentication.",
                "فشل التحقق من بصمة SHA-256 المثبّتة للملف التنفيذي للعملية الأب.",
            )));
        }
    }
    Ok(verdict)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthenticatedNonceEntry {
    nonce: String,
    request_id: String,
    expires_at_unix: u64,
    mac: String,
}

fn nonce_entry_mac(
    key: &SecretKey32,
    nonce: &str,
    request_id: &str,
    expires_at_unix: u64,
) -> String {
    let preimage = format!("PCDX_NONCE_V1:{nonce}|{request_id}|{expires_at_unix}");
    hmac_sha256_hex(key.as_bytes(), preimage.as_bytes())
}

/// HMAC-SHA256 authenticated durable replay-protection ledger stored in the recovery directory.
pub struct NonceLedger {
    dir: PathBuf,
    key: SecretKey32,
}

impl NonceLedger {
    pub fn new(dir: &Path, master_key: &SecretKey32) -> Self {
        Self {
            dir: dir.to_path_buf(),
            key: master_key.derive_subkey(NONCE_SUBKEY_DOMAIN),
        }
    }

    pub fn record_once(
        &self,
        nonce: &str,
        request_id: &str,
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
            let meta = fs::metadata(&ledger_path).map_err(|e| {
                WorkerError::RecoveryFailed(BilingualError::new(
                    format!("Failed to stat replay ledger: {e}"),
                    format!("تعذّر فحص سجل منع إعادة الإرسال: {e}"),
                ))
            })?;
            if meta.len() > MAX_NONCE_LEDGER_BYTES {
                return Err(WorkerError::ReplayLedgerTampered(BilingualError::new(
                    "Replay-protection ledger exceeded safe size bound.",
                    "تجاوز سجل منع إعادة الإرسال الحد الآمن للحجم.",
                )));
            }
            let content = fs::read_to_string(&ledger_path).map_err(|e| {
                WorkerError::RecoveryFailed(BilingualError::new(
                    format!("Failed to read replay ledger: {e}"),
                    format!("تعذّرت قراءة سجل منع إعادة الإرسال: {e}"),
                ))
            })?;
            for line in content.lines().filter(|l| !l.trim().is_empty()) {
                let entry: AuthenticatedNonceEntry = serde_json::from_str(line).map_err(|_| {
                    WorkerError::ReplayLedgerTampered(BilingualError::new(
                        "Replay-protection ledger JSON is corrupted or tampered.",
                        "سجل منع إعادة الإرسال تالف أو تعرض للتلاعب.",
                    ))
                })?;
                let expected = nonce_entry_mac(
                    &self.key,
                    &entry.nonce,
                    &entry.request_id,
                    entry.expires_at_unix,
                );
                if !constant_time_eq(expected.as_bytes(), entry.mac.as_bytes()) {
                    return Err(WorkerError::ReplayLedgerTampered(BilingualError::new(
                        "Replay-protection ledger HMAC verification failed (tampering detected).",
                        "فشل التحقق من توقيع HMAC لسجل منع إعادة الإرسال (تم رصد تلاعب).",
                    )));
                }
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

        let mac = nonce_entry_mac(&self.key, &normalized, request_id, expires_at_unix);
        let entry = AuthenticatedNonceEntry {
            nonce: normalized,
            request_id: request_id.to_string(),
            expires_at_unix,
            mac,
        };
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
        let line = serde_json::to_string(&entry).map_err(|e| {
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
    pub identity_provider: &'a dyn OsIdentityProvider,
    pub recovery_dir: &'a Path,
    pub master_key: &'a SecretKey32,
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

/// Convenience entry point that loads the DPAPI-sealed key from `recovery_dir` (enforcing
/// restrictive admin ACLs and zero silent regeneration) and executes the worker request.
#[allow(clippy::too_many_arguments)]
pub fn execute_worker_request_with_keystore(
    req: &WorkerRequest,
    worker_exe_path: &Path,
    install_policy: &InstallIntegrityPolicy,
    install_inspector: &dyn InstallInspector,
    identity_provider: &dyn OsIdentityProvider,
    recovery_dir: &Path,
    dpapi: &dyn DpapiProvider,
    storage_acl: &dyn StorageAclChecker,
    scan_provider: &dyn ScanProvider,
    restore_backend: &dyn RestorePointBackend,
    adapter: &mut dyn ResourceAdapter,
    clock: &dyn Clock,
) -> Result<WorkerResponse, WorkerError> {
    let loaded = KeyStore::load_existing(recovery_dir, dpapi, storage_acl)
        .map_err(WorkerError::KeyStoreFailed)?;
    let mut rt = WorkerRuntime {
        worker_exe_path,
        install_policy,
        install_inspector,
        identity_provider,
        recovery_dir,
        master_key: &loaded.key,
        scan_provider,
        restore_backend,
        adapter,
        clock,
    };
    execute_worker_request(req, &mut rt)
}

/// Execute a strictly validated, OS-authorized, HMAC replay-protected, independently revalidated request.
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

    // Query caller identity directly from the OS (never trust caller-supplied claims).
    let os_identity = rt.identity_provider.inspect_current_caller().map_err(|e| {
        WorkerError::UnauthorizedCaller(BilingualError::new(
            format!("OS caller identity verification failed: {e}"),
            format!("فشل التحقق من هوية المستدعي عبر نظام التشغيل: {e}"),
        ))
    })?;
    let auth = authorize_os_caller(&os_identity, req)?;
    check_timeout(rt.clock, start_ms, req.timeout_ms)?;

    // Acquire exclusive recovery engine lock BEFORE recording nonce or touching Windows.
    let mut engine =
        RecoveryEngine::open(rt.recovery_dir, rt.master_key).map_err(map_recovery_error)?;
    let ledger = NonceLedger::new(rt.recovery_dir, rt.master_key);
    ledger.record_once(&req.nonce, &req.request_id, req.expires_at_unix, now)?;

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
                // Separate-Admin UAC safety guard: refuse direct `Scope::User` writes when the
                // elevated worker runs under a different administrator's HKCU/SPI user profile!
                if cat.get(item.resource.as_str()).map(|d| d.scope) == Some(Scope::User)
                    && !auth.target_user_profile_matches
                {
                    return Err(WorkerError::UserScopeProfileMismatch(BilingualError::new(
                        format!(
                            "Refusing to apply user-scoped setting '{}' under separate administrator token ({}); doing so would mutate the administrator's profile instead of target user {}.",
                            item.resource.as_str(),
                            auth.acting_admin_sid.as_deref().unwrap_or("admin"),
                            req.target_user_sid
                        ),
                        format!(
                            "تم رفض تطبيق إعداد نطاق المستخدم «{}» تحت رمز مسؤول منفصل لأن ذلك سيعدّل ملف المسؤول بدلاً من ملف المستخدم المستهدف.",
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
                    auth.acting_admin_sid.clone(),
                    restore_point.clone(),
                    changes,
                    rt.adapter,
                )
                .map_err(map_recovery_error)?;

            Ok(WorkerResponse::Applied {
                tx_id,
                plan_digest: fresh_preview.plan_digest,
                readiness,
                uac_mode: auth.uac_mode,
                acting_admin_sid: auth.acting_admin_sid,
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
            let outcomes = engine
                .emergency_recover_all(rt.adapter)
                .map_err(map_recovery_error)?;
            Ok(WorkerResponse::EmergencyRecovered { outcomes })
        }
    }
}

/// Deterministic mock OS caller identity provider for security boundary tests.
#[derive(Debug, Clone)]
pub struct MockOsIdentityProvider {
    pub identity: OsCallerIdentity,
}

impl MockOsIdentityProvider {
    pub fn split_token_elevated(user_sid: &str, session_id: u32) -> Self {
        Self {
            identity: OsCallerIdentity {
                worker_process_sid: user_sid.into(),
                worker_session_id: session_id,
                is_elevated: true,
                elevation_type: TokenElevationKind::Full,
                is_admin_member: true,
                linked_user_sid: Some(user_sid.into()),
                parent_pid: Some(4242),
                parent_creation_time_100ns: Some(133_700_000_000_000_000),
                parent_created_before_worker: true,
                parent_image_path: Some(PathBuf::from(
                    r"C:\Program Files\PC Detective X\pc-detective-x.exe",
                )),
                parent_image_sha256: Some("b".repeat(64)),
                parent_process_sid: Some(user_sid.into()),
                parent_session_id: Some(session_id),
            },
        }
    }

    pub fn separate_admin_uac(admin_sid: &str, target_user_sid: &str, session_id: u32) -> Self {
        Self {
            identity: OsCallerIdentity {
                worker_process_sid: admin_sid.into(),
                worker_session_id: session_id,
                is_elevated: true,
                elevation_type: TokenElevationKind::Default,
                is_admin_member: true,
                linked_user_sid: None,
                parent_pid: Some(4242),
                parent_creation_time_100ns: Some(133_700_000_000_000_000),
                parent_created_before_worker: true,
                parent_image_path: Some(PathBuf::from(
                    r"C:\Program Files\PC Detective X\pc-detective-x.exe",
                )),
                parent_image_sha256: Some("b".repeat(64)),
                parent_process_sid: Some(target_user_sid.into()),
                parent_session_id: Some(session_id),
            },
        }
    }
}

impl OsIdentityProvider for MockOsIdentityProvider {
    fn inspect_current_caller(&self) -> Result<OsCallerIdentity, String> {
        Ok(self.identity.clone())
    }
}

/// Deterministic mock installation inspector for security boundary testing.
#[derive(Debug, Clone)]
pub struct MockInstallInspector {
    pub canonical_override: Option<PathBuf>,
    pub worker_sha256: String,
    pub dependency_hashes: BTreeMap<String, String>,
    pub manifest_sha256: Option<String>,
    pub manifest_bytes: Option<Vec<u8>>,
    pub has_reparse_point_in_path: bool,
    pub owner_is_privileged: bool,
    pub non_admin_write_acl_present: bool,
    pub dacl_protected_from_inheritance: bool,
    pub parent_owner_is_privileged: bool,
    pub parent_non_admin_write_acl_present: bool,
    pub parent_dacl_protected: bool,
}

impl InstallInspector for MockInstallInspector {
    fn inspect(
        &self,
        exe_path: &Path,
        dep_names: &[String],
        _manifest_name: Option<&str>,
    ) -> Result<InstallInspection, String> {
        let mut deps = BTreeMap::new();
        for name in dep_names {
            if let Some(h) = self.dependency_hashes.get(name) {
                deps.insert(name.clone(), h.clone());
            }
        }
        // Also expose any manifest-pinned companion files present in the mock map.
        for (name, h) in &self.dependency_hashes {
            deps.entry(name.clone()).or_insert_with(|| h.clone());
        }
        Ok(InstallInspection {
            requested_path: exe_path.to_path_buf(),
            canonical_executable_path: self
                .canonical_override
                .clone()
                .unwrap_or_else(|| exe_path.to_path_buf()),
            worker_sha256: self.worker_sha256.clone(),
            dependency_hashes: deps,
            manifest_sha256: self.manifest_sha256.clone(),
            manifest_bytes: self.manifest_bytes.clone(),
            has_reparse_point_in_path: self.has_reparse_point_in_path,
            owner_is_privileged: self.owner_is_privileged,
            non_admin_write_acl_present: self.non_admin_write_acl_present,
            dacl_protected_from_inheritance: self.dacl_protected_from_inheritance,
            parent_owner_is_privileged: self.parent_owner_is_privileged,
            parent_non_admin_write_acl_present: self.parent_non_admin_write_acl_present,
            parent_dacl_protected: self.parent_dacl_protected,
        })
    }
}

/// Real read-only Windows OS token & session inspector.
pub struct WindowsOsIdentityProvider;

/// Real read-only handle-based Windows install integrity inspector (eliminates path TOCTOU).
pub struct WindowsInstallInspector;

fn hash_reader_sha256(mut r: impl Read, label: &str) -> Result<String, String> {
    let mut buf = Vec::new();
    r.read_to_end(&mut buf)
        .map_err(|e| format!("read {label}: {e}"))?;
    Ok(sha256_hex(&buf))
}

#[cfg(windows)]
mod win32_security {
    use super::{OsCallerIdentity, TokenElevationKind};
    use std::{
        ffi::c_void,
        fs::File,
        os::windows::{ffi::OsStrExt, io::AsRawHandle},
        path::{Path, PathBuf},
    };

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 10;
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const TOKEN_ELEVATION_TYPE_CLASS: u32 = 18;
    const TOKEN_LINKED_TOKEN_CLASS: u32 = 19;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    const WIN_BUILTIN_ADMINISTRATORS_SID: i32 = 26;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    impl FileTime {
        fn as_u64(&self) -> u64 {
            ((self.high as u64) << 32) | (self.low as u64)
        }
    }

    #[repr(C)]
    struct ProcessBasicInformation {
        exit_status: i32,
        peb_base_address: *mut c_void,
        affinity_mask: usize,
        base_priority: i32,
        unique_process_id: usize,
        inherited_from_unique_process_id: usize,
    }

    const WRITE_MASK: u32 = 0x0000_0002
        | 0x0000_0004
        | 0x0000_0010
        | 0x0000_0040 // FILE_DELETE_CHILD
        | 0x0000_0100
        | 0x0001_0000
        | 0x0004_0000
        | 0x0008_0000
        | 0x1000_0000
        | 0x4000_0000;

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

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileAttributesW(lp_file_name: *const u16) -> u32;
        fn GetFileInformationByHandle(
            h_file: *mut c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetFinalPathNameByHandleW(
            h_file: *mut c_void,
            lpsz_file_path: *mut u16,
            cch_file_path: u32,
            dw_flags: u32,
        ) -> u32;
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
        fn GetCurrentProcess() -> isize;
        fn GetCurrentProcessId() -> u32;
        fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> i32;
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> isize;
        fn GetProcessTimes(
            h_process: isize,
            lp_creation_time: *mut FileTime,
            lp_exit_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> i32;
        fn QueryFullProcessImageNameW(
            h_process: isize,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            process_handle: isize,
            process_information_class: u32,
            process_information: *mut c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn GetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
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
        fn GetSecurityDescriptorControl(
            p_security_descriptor: *mut c_void,
            p_control: *mut u16,
            lpdw_revision: *mut u32,
        ) -> i32;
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
        fn CreateWellKnownSid(
            well_known_sid_type: i32,
            domain_sid: *mut c_void,
            p_sid: *mut u8,
            cb_sid: *mut u32,
        ) -> i32;
        fn CheckTokenMembership(
            token_handle: isize,
            sid_to_check: *mut c_void,
            is_member: *mut i32,
        ) -> i32;
    }

    fn wide_z(p: &Path) -> Vec<u16> {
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
            "S-1-5-18"
                | "S-1-5-32-544"
                | "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        )
    }

    pub fn has_reparse_point_in_ancestors(path: &Path) -> bool {
        let mut cur = Some(path);
        while let Some(p) = cur {
            let w = wide_z(p);
            let attrs = unsafe { GetFileAttributesW(w.as_ptr()) };
            if attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return true;
            }
            cur = p.parent();
        }
        false
    }

    pub fn file_hardlink_count(file: &File) -> Result<u32, String> {
        let mut info = ByHandleFileInformation {
            file_attributes: 0,
            creation_time: FileTime { low: 0, high: 0 },
            last_access_time: FileTime { low: 0, high: 0 },
            last_write_time: FileTime { low: 0, high: 0 },
            volume_serial_number: 0,
            file_size_high: 0,
            file_size_low: 0,
            number_of_links: 0,
            file_index_high: 0,
            file_index_low: 0,
        };
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
        if ok == 0 {
            return Err("GetFileInformationByHandle failed".into());
        }
        Ok(info.number_of_links)
    }

    pub fn final_path_for_handle(file: &File) -> Result<PathBuf, String> {
        let handle = file.as_raw_handle();
        let mut buf = vec![0u16; 1024];
        let len =
            unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, 0) };
        if len == 0 || len as usize >= buf.len() {
            return Err("GetFinalPathNameByHandleW failed".into());
        }
        let raw = String::from_utf16_lossy(&buf[..len as usize]);
        let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        Ok(PathBuf::from(clean))
    }

    unsafe fn analyze_sd(
        owner_sid: *mut c_void,
        dacl: *mut c_void,
        sd: *mut c_void,
    ) -> (bool, bool, bool) {
        let owner_str = sid_to_string(owner_sid).unwrap_or_default();
        let owner_is_privileged = is_privileged_sid(&owner_str);

        let mut control: u16 = 0;
        let mut rev: u32 = 0;
        let dacl_protected = GetSecurityDescriptorControl(sd, &mut control, &mut rev) != 0
            && (control & SE_DACL_PROTECTED) != 0;

        let mut non_admin_write = false;
        if dacl.is_null() {
            non_admin_write = true;
        } else {
            let mut info = AclSizeInformation {
                ace_count: 0,
                acl_bytes_in_use: 0,
                acl_bytes_free: 0,
            };
            let ok = GetAclInformation(
                dacl,
                (&mut info as *mut AclSizeInformation).cast::<c_void>(),
                std::mem::size_of::<AclSizeInformation>() as u32,
                ACL_SIZE_INFORMATION_CLASS,
            );
            if ok == 0 {
                non_admin_write = true;
            } else {
                for i in 0..info.ace_count {
                    let mut ace_ptr: *mut c_void = std::ptr::null_mut();
                    if GetAce(dacl, i, &mut ace_ptr) == 0 || ace_ptr.is_null() {
                        non_admin_write = true;
                        break;
                    }
                    let hdr = &*(ace_ptr.cast::<AceHeader>());
                    if hdr.ace_type == ACCESS_ALLOWED_ACE_TYPE {
                        let ace = &*(ace_ptr.cast::<AccessAllowedAce>());
                        if (ace.mask & WRITE_MASK) != 0 {
                            let sid_ptr =
                                (&ace.sid_start as *const u32).cast_mut().cast::<c_void>();
                            let sid_str = sid_to_string(sid_ptr).unwrap_or_default();
                            if !is_privileged_sid(&sid_str) {
                                non_admin_write = true;
                                break;
                            }
                        }
                    } else if hdr.ace_type != ACCESS_DENIED_ACE_TYPE
                        && hdr.ace_type != ACCESS_DENIED_CALLBACK_ACE_TYPE
                    {
                        // Fail closed on unexpected/callback/object allow ACE types.
                        non_admin_write = true;
                        break;
                    }
                }
            }
        }
        (owner_is_privileged, non_admin_write, dacl_protected)
    }

    pub fn inspect_handle_acl(file: &File) -> Result<(bool, bool, bool), String> {
        let mut owner_sid: *mut c_void = std::ptr::null_mut();
        let mut dacl: *mut c_void = std::ptr::null_mut();
        let mut sd: *mut c_void = std::ptr::null_mut();
        let rc = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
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
            return Err(format!("GetSecurityInfo failed (win32={rc})"));
        }
        let result = unsafe { analyze_sd(owner_sid, dacl, sd) };
        if !sd.is_null() {
            unsafe {
                LocalFree(sd);
            }
        }
        Ok(result)
    }

    pub fn inspect_path_acl(path: &Path) -> Result<(bool, bool, bool), String> {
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
        let result = unsafe { analyze_sd(owner_sid, dacl, sd) };
        if !sd.is_null() {
            unsafe {
                LocalFree(sd);
            }
        }
        Ok(result)
    }

    unsafe fn token_user_sid(token: isize) -> Option<String> {
        let mut needed: u32 = 0;
        GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
        if needed == 0 || needed > 4096 {
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        if GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr().cast::<c_void>(),
            needed,
            &mut needed,
        ) == 0
        {
            return None;
        }
        let user = &*(buf.as_ptr().cast::<SidAndAttributes>());
        sid_to_string(user.sid)
    }

    pub(crate) fn current_token_sid() -> Result<String, String> {
        let mut token = 0;
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err("Cannot open process token".into());
        }
        let sid = unsafe { token_user_sid(token) };
        unsafe { CloseHandle(token) };
        sid.ok_or_else(|| "Cannot read process token SID".into())
    }

    pub fn inspect_current_os_identity() -> Result<OsCallerIdentity, String> {
        let mut token: isize = 0;
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err("OpenProcessToken failed".into());
        }

        let worker_process_sid = unsafe { token_user_sid(token) }.unwrap_or_default();

        let mut elevated: u32 = 0;
        let mut ret_len: u32 = 0;
        let is_elevated = unsafe {
            GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS,
                (&mut elevated as *mut u32).cast::<c_void>(),
                std::mem::size_of::<u32>() as u32,
                &mut ret_len,
            ) != 0
                && elevated != 0
        };

        let mut elev_type_raw: u32 = 1;
        let elevation_type = if unsafe {
            GetTokenInformation(
                token,
                TOKEN_ELEVATION_TYPE_CLASS,
                (&mut elev_type_raw as *mut u32).cast::<c_void>(),
                std::mem::size_of::<u32>() as u32,
                &mut ret_len,
            ) != 0
        } {
            match elev_type_raw {
                2 => TokenElevationKind::Full,
                3 => TokenElevationKind::Limited,
                _ => TokenElevationKind::Default,
            }
        } else {
            TokenElevationKind::Default
        };

        let mut linked_handle: isize = 0;
        let linked_user_sid = if unsafe {
            GetTokenInformation(
                token,
                TOKEN_LINKED_TOKEN_CLASS,
                (&mut linked_handle as *mut isize).cast::<c_void>(),
                std::mem::size_of::<isize>() as u32,
                &mut ret_len,
            ) != 0
                && linked_handle != 0
        } {
            let sid = unsafe { token_user_sid(linked_handle) };
            unsafe {
                CloseHandle(linked_handle);
            }
            sid
        } else {
            None
        };

        unsafe {
            CloseHandle(token);
        }

        let mut admin_sid_buf = [0u8; 68];
        let mut sid_size: u32 = admin_sid_buf.len() as u32;
        let mut is_member: i32 = 0;
        let is_admin_member = unsafe {
            CreateWellKnownSid(
                WIN_BUILTIN_ADMINISTRATORS_SID,
                std::ptr::null_mut(),
                admin_sid_buf.as_mut_ptr(),
                &mut sid_size,
            ) != 0
                && CheckTokenMembership(
                    0,
                    admin_sid_buf.as_mut_ptr().cast::<c_void>(),
                    &mut is_member,
                ) != 0
                && is_member != 0
        };

        let mut worker_session_id: u32 = 0;
        unsafe {
            ProcessIdToSessionId(GetCurrentProcessId(), &mut worker_session_id);
        }

        let (
            parent_pid,
            parent_creation_time_100ns,
            parent_created_before_worker,
            parent_image_path,
            parent_image_sha256,
            parent_process_sid,
            parent_session_id,
        ) = inspect_parent_process_os_verified();

        Ok(OsCallerIdentity {
            worker_process_sid,
            worker_session_id,
            is_elevated,
            elevation_type,
            is_admin_member,
            linked_user_sid,
            parent_pid,
            parent_creation_time_100ns,
            parent_created_before_worker,
            parent_image_path,
            parent_image_sha256,
            parent_process_sid,
            parent_session_id,
        })
    }

    /// Query the invoking parent process directly via `NtQueryInformationProcess(ProcessBasicInformation)`
    /// (zero global process enumeration — anti-cheat friendly), open `PROCESS_QUERY_LIMITED_INFORMATION`,
    /// pin its creation timestamp against PID reuse, hash its image handle with Windows CNG SHA-256,
    /// and read its kernel token user SID and session ID.
    #[allow(clippy::type_complexity)]
    fn inspect_parent_process_os_verified() -> (
        Option<u32>,
        Option<u64>,
        bool,
        Option<PathBuf>,
        Option<String>,
        Option<String>,
        Option<u32>,
    ) {
        let mut pbi = ProcessBasicInformation {
            exit_status: 0,
            peb_base_address: std::ptr::null_mut(),
            affinity_mask: 0,
            base_priority: 0,
            unique_process_id: 0,
            inherited_from_unique_process_id: 0,
        };
        let mut ret_len = 0u32;
        let status = unsafe {
            NtQueryInformationProcess(
                GetCurrentProcess(),
                PROCESS_BASIC_INFORMATION_CLASS,
                (&mut pbi as *mut ProcessBasicInformation).cast::<c_void>(),
                std::mem::size_of::<ProcessBasicInformation>() as u32,
                &mut ret_len,
            )
        };
        if status != 0 || pbi.inherited_from_unique_process_id == 0 {
            return (None, None, false, None, None, None, None);
        }
        let parent_pid = pbi.inherited_from_unique_process_id as u32;

        let mut self_create = FileTime { low: 0, high: 0 };
        let mut dummy1 = FileTime { low: 0, high: 0 };
        let mut dummy2 = FileTime { low: 0, high: 0 };
        let mut dummy3 = FileTime { low: 0, high: 0 };
        let self_time_ok = unsafe {
            GetProcessTimes(
                GetCurrentProcess(),
                &mut self_create,
                &mut dummy1,
                &mut dummy2,
                &mut dummy3,
            ) != 0
        };

        let parent_handle =
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, parent_pid) };
        if parent_handle == 0 {
            return (Some(parent_pid), None, false, None, None, None, None);
        }

        let mut parent_create = FileTime { low: 0, high: 0 };
        let parent_time_ok = unsafe {
            GetProcessTimes(
                parent_handle,
                &mut parent_create,
                &mut dummy1,
                &mut dummy2,
                &mut dummy3,
            ) != 0
        };
        let parent_ts = parent_time_ok.then(|| parent_create.as_u64());
        let created_before_worker =
            self_time_ok && parent_time_ok && parent_create.as_u64() <= self_create.as_u64();

        let mut path_buf = vec![0u16; 1024];
        let mut path_len = path_buf.len() as u32;
        let parent_image_path = if unsafe {
            QueryFullProcessImageNameW(parent_handle, 0, path_buf.as_mut_ptr(), &mut path_len) != 0
        } && path_len > 0
        {
            Some(PathBuf::from(String::from_utf16_lossy(
                &path_buf[..path_len as usize],
            )))
        } else {
            None
        };

        let parent_image_sha256 = parent_image_path.as_ref().and_then(|p| {
            if has_reparse_point_in_ancestors(p) {
                return None;
            }
            let f = File::open(p).ok()?;
            if file_hardlink_count(&f).ok()? > 1 {
                return None;
            }
            let final_p = final_path_for_handle(&f).ok()?;
            if has_reparse_point_in_ancestors(&final_p) {
                return None;
            }
            super::hash_reader_sha256(f, "parent_exe").ok()
        });

        let mut parent_token: isize = 0;
        let parent_process_sid =
            if unsafe { OpenProcessToken(parent_handle, TOKEN_QUERY, &mut parent_token) != 0 } {
                let sid = unsafe { token_user_sid(parent_token) };
                unsafe {
                    CloseHandle(parent_token);
                }
                sid
            } else {
                None
            };

        let mut p_sess = 0u32;
        let parent_session_id = if unsafe { ProcessIdToSessionId(parent_pid, &mut p_sess) != 0 } {
            Some(p_sess)
        } else {
            None
        };

        unsafe {
            CloseHandle(parent_handle);
        }

        (
            Some(parent_pid),
            parent_ts,
            created_before_worker,
            parent_image_path,
            parent_image_sha256,
            parent_process_sid,
            parent_session_id,
        )
    }
}

pub fn current_token_sid() -> Result<String, String> {
    #[cfg(windows)]
    {
        win32_security::current_token_sid()
    }
    #[cfg(not(windows))]
    {
        Err("Windows token unavailable".into())
    }
}

impl OsIdentityProvider for WindowsOsIdentityProvider {
    fn inspect_current_caller(&self) -> Result<OsCallerIdentity, String> {
        #[cfg(windows)]
        {
            win32_security::inspect_current_os_identity()
        }
        #[cfg(not(windows))]
        {
            Err("Windows OS token inspection requires Windows".into())
        }
    }
}

pub fn current_process_is_elevated() -> bool {
    WindowsOsIdentityProvider
        .inspect_current_caller()
        .map(|id| id.is_elevated)
        .unwrap_or(false)
}

impl WindowsInstallInspector {
    /// Read-only diagnostic inspection used strictly by `pcdx-optimizer-worker.exe self-check`.
    /// Unlike `InstallInspector::inspect` (which ALWAYS fails closed on `nNumberOfLinks > 1`),
    /// this reports the exact NTFS link count so `self-check` can inspect Cargo-hardlinked
    /// development binaries while still exposing `hardlink_count` / `has_hardlink` transparently.
    pub fn inspect_for_self_check(
        &self,
        exe_path: &Path,
    ) -> Result<(InstallInspection, u32), String> {
        self.inspect_inner(exe_path, &[], None, false)
    }

    fn inspect_inner(
        &self,
        exe_path: &Path,
        dep_names: &[String],
        manifest_name: Option<&str>,
        reject_exe_hardlink: bool,
    ) -> Result<(InstallInspection, u32), String> {
        // Open executable ONCE to eliminate path-lookup TOCTOU between ACL check, final-path check,
        // and SHA-256 hashing.
        let mut exe_file =
            fs::File::open(exe_path).map_err(|e| format!("open {}: {e}", exe_path.display()))?;

        #[cfg(windows)]
        let (
            link_count,
            canonical_executable_path,
            (owner_is_privileged, non_admin_write_acl_present, dacl_protected_from_inheritance),
        ) = {
            let link_count = win32_security::file_hardlink_count(&exe_file)?;
            if reject_exe_hardlink && link_count > 1 {
                return Err(format!(
                    "hardlink detected on privileged worker binary (nNumberOfLinks={link_count})"
                ));
            }
            let final_path = win32_security::final_path_for_handle(&exe_file)?;
            let acl = win32_security::inspect_handle_acl(&exe_file)?;
            (link_count, final_path, acl)
        };
        #[cfg(not(windows))]
        let (
            link_count,
            canonical_executable_path,
            (owner_is_privileged, non_admin_write_acl_present, dacl_protected_from_inheritance),
        ) = (1u32, exe_path.to_path_buf(), (false, true, false));

        let worker_sha256 = hash_reader_sha256(
            &mut exe_file,
            &canonical_executable_path.display().to_string(),
        )?;
        let parent = canonical_executable_path
            .parent()
            .ok_or_else(|| "worker executable has no parent directory".to_string())?;

        #[cfg(windows)]
        let (
            has_reparse_point_in_path,
            (parent_owner_is_privileged, parent_non_admin_write_acl_present, parent_dacl_protected),
        ) = {
            let reparse = win32_security::has_reparse_point_in_ancestors(exe_path)
                || win32_security::has_reparse_point_in_ancestors(&canonical_executable_path);
            let parent_acl = win32_security::inspect_path_acl(parent)?;
            (reparse, parent_acl)
        };
        #[cfg(not(windows))]
        let (
            has_reparse_point_in_path,
            (parent_owner_is_privileged, parent_non_admin_write_acl_present, parent_dacl_protected),
        ) = (false, (false, true, false));

        let mut manifest_sha256 = None;
        let mut manifest_bytes = None;
        let mut all_dep_names: BTreeSet<String> = dep_names.iter().cloned().collect();
        if let Some(m_name) = manifest_name {
            if m_name.contains('/') || m_name.contains('\\') || m_name.contains("..") {
                return Err(format!("invalid manifest filename '{m_name}'"));
            }
            let m_path = parent.join(m_name);
            if m_path.exists() {
                #[cfg(windows)]
                if win32_security::has_reparse_point_in_ancestors(&m_path) {
                    return Err(format!(
                        "reparse point detected on worker integrity manifest '{m_name}'"
                    ));
                }
                let mut mf = fs::File::open(&m_path)
                    .map_err(|e| format!("open manifest {}: {e}", m_path.display()))?;
                #[cfg(windows)]
                {
                    let m_links = win32_security::file_hardlink_count(&mf)?;
                    if m_links > 1 {
                        return Err(format!(
                            "hardlink detected on worker integrity manifest '{m_name}' (nNumberOfLinks={m_links})"
                        ));
                    }
                }
                let mut raw = Vec::new();
                mf.read_to_end(&mut raw)
                    .map_err(|e| format!("read manifest {}: {e}", m_path.display()))?;
                manifest_sha256 = Some(sha256_hex(&raw));
                if let Ok(parsed) = serde_json::from_slice::<WorkerIntegrityManifest>(&raw) {
                    for dep in parsed.companion_files_sha256.keys() {
                        all_dep_names.insert(dep.clone());
                    }
                }
                manifest_bytes = Some(raw);
            }
        }

        let mut dependency_hashes = BTreeMap::new();
        for name in all_dep_names {
            if name.contains('/') || name.contains('\\') || name.contains("..") {
                return Err(format!("invalid dependency filename '{name}'"));
            }
            let dep_path = parent.join(&name);
            if dep_path.exists() {
                #[cfg(windows)]
                if win32_security::has_reparse_point_in_ancestors(&dep_path) {
                    return Err(format!(
                        "reparse point detected on worker dependency '{name}'"
                    ));
                }
                let f = fs::File::open(&dep_path)
                    .map_err(|e| format!("open {}: {e}", dep_path.display()))?;
                #[cfg(windows)]
                {
                    let dep_links = win32_security::file_hardlink_count(&f)?;
                    if dep_links > 1 {
                        return Err(format!(
                            "hardlink detected on worker dependency '{name}' (nNumberOfLinks={dep_links})"
                        ));
                    }
                }
                dependency_hashes.insert(
                    name,
                    hash_reader_sha256(f, &dep_path.display().to_string())?,
                );
            }
        }

        Ok((
            InstallInspection {
                requested_path: exe_path.to_path_buf(),
                canonical_executable_path,
                worker_sha256,
                dependency_hashes,
                manifest_sha256,
                manifest_bytes,
                has_reparse_point_in_path,
                owner_is_privileged,
                non_admin_write_acl_present,
                dacl_protected_from_inheritance,
                parent_owner_is_privileged,
                parent_non_admin_write_acl_present,
                parent_dacl_protected,
            },
            link_count,
        ))
    }
}

impl InstallInspector for WindowsInstallInspector {
    fn inspect(
        &self,
        exe_path: &Path,
        dep_names: &[String],
        manifest_name: Option<&str>,
    ) -> Result<InstallInspection, String> {
        self.inspect_inner(exe_path, dep_names, manifest_name, true)
            .map(|(inspection, _)| inspection)
    }
}
