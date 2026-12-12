//! PC DETECTIVE X V7.0 (Phase 4C) — Read-Only Post-Tweak Health Check Engine.
//!
//! Safety & honesty invariants:
//! - Strictly 100% READ-ONLY: never restarts services, never modifies registry/settings,
//!   never applies automatic repairs, and never automatically rolls back changes.
//! - Inspects all 8 domains: Network, Audio, GPU & driver, Essential Windows services,
//!   Critical Event Log findings, Pending Restart, Relevant optimizer targets, and Recovery/Journal.
//! - Compares against a saved read-only Health Baseline to distinguish `PreExistingIssue`
//!   from `NewlyObservedRegression` (and `ResolvedSinceBaseline`).
//! - Never claims that a newly observed event or regression was caused by a tweak without
//!   sufficient evidence.

use crate::collectors::TelemetryFrame;
use crate::windows::{
    network::{NetworkConnectionStatus, NetworkTelemetrySample, PingTestResult},
    WindowsSystemEvent,
};
use pcdx_optimizer::{
    catalog::Catalog,
    scan::{observe, Scan, Status as ScanStatus},
};
use pcdx_recovery::{
    keystore::atomic_replace_file,
    restore_point::{RestorePointBackend, SystemRestoreAvailability, WindowsRestorePointBackend},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

pub const HEALTH_STORE_SCHEMA_VERSION: u16 = 1;
pub const HEALTH_STORE_FILE_NAME: &str = "optimizer_health_history.v1.json";
pub const MAX_HEALTH_STORE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_SAVED_HEALTH_HISTORY: usize = 20;

static HEALTH_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HealthDomain {
    Network,
    Audio,
    GpuDriver,
    EssentialServices,
    CriticalEvents,
    PendingRestart,
    OptimizerTargets,
    RecoveryInfrastructure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum HealthSeverity {
    Healthy,
    Advisory,
    Warning,
    Critical,
    Unavailable,
    PermissionRequired,
    Unknown,
}

impl HealthSeverity {
    pub fn is_issue(self) -> bool {
        matches!(self, Self::Warning | Self::Critical)
    }

    pub fn is_unverified(self) -> bool {
        matches!(
            self,
            Self::Unavailable | Self::PermissionRequired | Self::Unknown
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCheckItem {
    pub id: String,
    pub domain: HealthDomain,
    pub severity: HealthSeverity,
    pub title_en: String,
    pub title_ar: String,
    pub detail_en: String,
    pub detail_ar: String,
    pub recommendation_en: String,
    pub recommendation_ar: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCriticalEventSummary {
    pub fingerprint: String,
    pub record_id: u64,
    pub provider_name: String,
    pub event_id: u32,
    pub level: u8,
    pub timestamp_unix_ms: i64,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCheckSnapshot {
    pub snapshot_id: String,
    pub checked_at_utc: String,
    pub overall_severity: HealthSeverity,
    pub pending_restart_detected: bool,
    pub items: Vec<HealthCheckItem>,
    pub critical_events: Vec<HealthCriticalEventSummary>,
}

impl HealthCheckSnapshot {
    pub fn issue_count(&self) -> usize {
        self.items.iter().filter(|i| i.severity.is_issue()).count()
    }

    pub fn healthy_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.severity == HealthSeverity::Healthy)
            .count()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HealthDeltaClassification {
    NewlyObservedRegression,
    PreExistingIssue,
    ResolvedSinceBaseline,
    UnchangedHealthy,
    AdvisoryOrUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthItemDiff {
    pub item_id: String,
    pub domain: HealthDomain,
    pub classification: HealthDeltaClassification,
    pub baseline_severity: Option<HealthSeverity>,
    pub current_severity: HealthSeverity,
    pub title_en: String,
    pub title_ar: String,
    pub detail_en: String,
    pub detail_ar: String,
    pub recommendation_en: String,
    pub recommendation_ar: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthDiffReport {
    pub baseline_id: String,
    pub baseline_checked_at_utc: String,
    pub current_id: String,
    pub current_checked_at_utc: String,
    pub newly_observed_regressions: Vec<HealthItemDiff>,
    pub pre_existing_issues: Vec<HealthItemDiff>,
    pub resolved_issues: Vec<HealthItemDiff>,
    pub new_critical_events: Vec<HealthCriticalEventSummary>,
    pub pre_existing_critical_events: Vec<HealthCriticalEventSummary>,
    pub non_causality_notice_en: String,
    pub non_causality_notice_ar: String,
}

/// Compare a saved health baseline against a newer health check snapshot.
/// Distinguishes pre-existing issues from newly observed regressions without claiming causation.
pub fn compare_health_snapshots(
    baseline: &HealthCheckSnapshot,
    current: &HealthCheckSnapshot,
) -> HealthDiffReport {
    let base_map: BTreeMap<&str, &HealthCheckItem> =
        baseline.items.iter().map(|i| (i.id.as_str(), i)).collect();

    let mut newly_observed = Vec::new();
    let mut pre_existing = Vec::new();
    let mut resolved = Vec::new();

    for item in &current.items {
        let base_sev = base_map.get(item.id.as_str()).map(|b| b.severity);
        let was_issue = base_sev.is_some_and(HealthSeverity::is_issue);
        let is_issue = item.severity.is_issue();

        let (cls, target_vec) = match (was_issue, is_issue) {
            (false, true) => (
                HealthDeltaClassification::NewlyObservedRegression,
                Some(&mut newly_observed),
            ),
            (true, true) => (
                HealthDeltaClassification::PreExistingIssue,
                Some(&mut pre_existing),
            ),
            (true, false) => (
                HealthDeltaClassification::ResolvedSinceBaseline,
                Some(&mut resolved),
            ),
            (false, false) => (HealthDeltaClassification::UnchangedHealthy, None),
        };

        if let Some(bucket) = target_vec {
            bucket.push(HealthItemDiff {
                item_id: item.id.clone(),
                domain: item.domain,
                classification: cls,
                baseline_severity: base_sev,
                current_severity: item.severity,
                title_en: item.title_en.clone(),
                title_ar: item.title_ar.clone(),
                detail_en: item.detail_en.clone(),
                detail_ar: item.detail_ar.clone(),
                recommendation_en: item.recommendation_en.clone(),
                recommendation_ar: item.recommendation_ar.clone(),
            });
        }
    }

    // Event diff by exact record_id (and fingerprint fallback if record_id == 0)
    let base_event_keys: BTreeSet<(u64, &str)> = baseline
        .critical_events
        .iter()
        .map(|e| (e.record_id, e.fingerprint.as_str()))
        .collect();
    let mut new_events = Vec::new();
    let mut old_events = Vec::new();
    for ev in &current.critical_events {
        if base_event_keys.contains(&(ev.record_id, ev.fingerprint.as_str())) {
            old_events.push(ev.clone());
        } else {
            new_events.push(ev.clone());
        }
    }

    HealthDiffReport {
        baseline_id: baseline.snapshot_id.clone(),
        baseline_checked_at_utc: baseline.checked_at_utc.clone(),
        current_id: current.snapshot_id.clone(),
        current_checked_at_utc: current.checked_at_utc.clone(),
        newly_observed_regressions: newly_observed,
        pre_existing_issues: pre_existing,
        resolved_issues: resolved,
        new_critical_events: new_events,
        pre_existing_critical_events: old_events,
        non_causality_notice_en: "Observation notice: Newly observed issues or events appeared after your saved health baseline, which shows timing only — NOT proof that any tweak caused them. No automatic repairs or rollbacks are ever executed.".into(),
        non_causality_notice_ar: "تنبيه منهجي: العناصر أو الأحداث الجديدة ظهرت بعد حفظ خط أساس السلامة، مما يدل على التزامن الزمني فقط وليس دليلاً على أن تحسيناً محدداً سببها. لا يتم تنفيذ أي إصلاح أو تراجع تلقائي أبداً.".into(),
    }
}

/// Pure read-only inputs gathered from OS probes and existing diagnostic collectors.
#[derive(Debug, Clone, Default)]
pub struct HealthProbeInputs {
    pub network_sample: Option<NetworkTelemetrySample>,
    pub last_ping: Option<PingTestResult>,
    pub latest_frame: Option<TelemetryFrame>,
    pub events: Vec<WindowsSystemEvent>,
    pub optimizer_scan: Option<Scan>,
    pub audio_render_endpoint_count: Option<usize>,
    pub gpu_driver_desc: Option<String>,
    pub gpu_driver_version: Option<String>,
    pub services: Vec<ServiceProbeState>,
    pub pending_restart_reasons: Vec<String>,
    pub restore_availability: Option<SystemRestoreAvailability>,
    pub restore_detail: Option<String>,
    pub recovery_dir_exists: bool,
    pub recovery_journal_exists: bool,
    pub recovery_seal_exists: bool,
    pub recovery_key_exists: bool,
    pub recovery_verified_ready: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceProbeState {
    pub service_name: String,
    pub display_en: String,
    pub display_ar: String,
    pub expected_running: bool,
    pub found: bool,
    pub running: bool,
    pub disabled: bool,
    pub access_denied: bool,
}

/// Evaluate a complete read-only `HealthCheckSnapshot` from gathered probe inputs.
/// Deterministic and testable without touching live Windows state.
pub fn evaluate_health_snapshot(
    inputs: &HealthProbeInputs,
    catalog: Option<&Catalog>,
    checked_at_utc: String,
) -> HealthCheckSnapshot {
    let mut items = Vec::with_capacity(14);

    // 1. Network adapter & connectivity status
    items.push(build_network_item(
        inputs.network_sample.as_ref(),
        inputs.last_ping.as_ref(),
    ));

    // 2. Audio devices & relevant audio services
    items.push(build_audio_item(
        inputs.audio_render_endpoint_count,
        &inputs.services,
    ));

    // 3. GPU & driver availability
    items.push(build_gpu_item(
        inputs.latest_frame.as_ref(),
        inputs.gpu_driver_desc.as_deref(),
        inputs.gpu_driver_version.as_deref(),
    ));

    // 4. Essential Windows services
    items.push(build_essential_services_item(&inputs.services));

    // 5. Critical Windows Event Log findings
    let crit_events: Vec<HealthCriticalEventSummary> = inputs
        .events
        .iter()
        .filter(|e| e.level == 1 || e.level == 2)
        .take(25)
        .map(|e| HealthCriticalEventSummary {
            fingerprint: format!("{}:{}", e.provider_name, e.event_id),
            record_id: e.record_id,
            provider_name: e.provider_name.clone(),
            event_id: e.event_id,
            level: e.level,
            timestamp_unix_ms: e.timestamp_unix_ms,
            summary: e.summary.clone(),
        })
        .collect();
    items.push(build_events_item(
        &crit_events,
        inputs.events.len(),
        &checked_at_utc,
    ));

    // 6. Pending restart status
    let pending_restart = !inputs.pending_restart_reasons.is_empty();
    items.push(if pending_restart {
        let joined = inputs.pending_restart_reasons.join(", ");
        HealthCheckItem {
            id: "health.pending_restart".into(),
            domain: HealthDomain::PendingRestart,
            severity: HealthSeverity::Warning,
            title_en: "Windows Pending Restart Detected".into(),
            title_ar: "يوجد طلب إعادة تشغيل معلّق في ويندوز".into(),
            detail_en: format!("Read-only Windows servicing keys indicate a pending reboot ({joined})."),
            detail_ar: format!("تشير مفاتيح صيانة ويندوز (للقراءة فقط) إلى وجود إعادة تشغيل معلّقة ({joined})."),
            recommendation_en: "Restart Windows manually before running new benchmarks so pending updates do not skew measurements.".into(),
            recommendation_ar: "أعد تشغيل ويندوز يدوياً قبل إجراء قياسات أداء جديدة حتى لا تؤثر التحديثات المعلّقة على النتائج.".into(),
        }
    } else {
        HealthCheckItem {
            id: "health.pending_restart".into(),
            domain: HealthDomain::PendingRestart,
            severity: HealthSeverity::Healthy,
            title_en: "No Pending Windows Restart Detected".into(),
            title_ar: "لا توجد إعادة تشغيل معلّقة في ويندوز".into(),
            detail_en: "Standard CBS, Windows Update, and PendingFileRenameOperations indicators are clear.".into(),
            detail_ar: "مؤشرات CBS وتحديثات ويندوز وعمليات إعادة التسمية المعلّقة خالية.".into(),
            recommendation_en: "No restart action needed.".into(),
            recommendation_ar: "لا حاجة لإعادة التشغيل حالياً.".into(),
        }
    });

    // 7. Relevant optimizer targets (from existing read-only Scan)
    items.push(build_optimizer_targets_item(
        inputs.optimizer_scan.as_ref(),
        catalog,
    ));

    // 8. Recovery & journal availability (read-only)
    items.push(build_recovery_item(inputs));

    let overall_severity = items
        .iter()
        .map(|i| i.severity)
        .filter(|s| !s.is_unverified())
        .max()
        .unwrap_or(HealthSeverity::Unknown);

    let seq = HEALTH_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    HealthCheckSnapshot {
        snapshot_id: format!("hc-{}-{seq}", checked_at_utc.replace([':', '-'], "")),
        checked_at_utc,
        overall_severity,
        pending_restart_detected: pending_restart,
        items,
        critical_events: crit_events,
    }
}

fn build_network_item(
    net: Option<&NetworkTelemetrySample>,
    ping: Option<&PingTestResult>,
) -> HealthCheckItem {
    let ping_note_en = ping.map(|p| {
        if let Some(ref err) = p.error_note {
            format!(" Last opt-in ping failed: {err}.")
        } else if let Some(avg) = p.avg_rtt_ms {
            format!(
                " Last opt-in ping ({}) avg {:.1} ms, loss {:.0}%.",
                p.target_ip, avg, p.packet_loss_pct
            )
        } else {
            format!(" Last opt-in ping ({}) received 0 replies.", p.target_ip)
        }
    });
    let ping_failed = ping.is_some_and(|p| {
        p.error_note.is_some() || p.probes_received == 0 || p.packet_loss_pct >= 50.0
    });

    match net {
        Some(n) if n.status == NetworkConnectionStatus::Connected => {
            let adapter = n.adapter_name.as_deref().unwrap_or("Physical adapter");
            let link = n
                .link_speed_mbps
                .map(|s| format!("{s} Mbps"))
                .unwrap_or_else(|| "link rate unavailable".into());
            let severity = if ping_failed {
                HealthSeverity::Warning
            } else {
                HealthSeverity::Healthy
            };
            HealthCheckItem {
                id: "health.network".into(),
                domain: HealthDomain::Network,
                severity,
                title_en: if ping_failed {
                    "Network Adapter Connected (Opt-In Ping Warning)".into()
                } else {
                    "Network Adapter Connected".into()
                },
                title_ar: if ping_failed {
                    "محوّل الشبكة متصل (تحذير في اختبار Ping الاختياري)".into()
                } else {
                    "محوّل الشبكة متصل ويعمل".into()
                },
                detail_en: format!(
                    "{adapter} ({:?}, {link}).{}",
                    n.connection_kind,
                    ping_note_en.unwrap_or_default()
                ),
                detail_ar: format!(
                    "المحوّل {adapter} ({link}).{}",
                    if ping_failed {
                        " فشل آخر اختبار Ping اختياري أو سُجّل فقدان حزم مرتفع."
                    } else {
                        " الاتصال المادي نشط."
                    }
                ),
                recommendation_en: if ping_failed {
                    "Check router, cable, DNS, or firewall manually; ICMP failure alone does not prove a local Windows setting fault.".into()
                } else {
                    "Network connectivity appears healthy.".into()
                },
                recommendation_ar: if ping_failed {
                    "تحقق يدوياً من الموجّه أو الكابل أو جدار الحماية؛ فشل ICMP وحده لا يثبت عطلاً في إعدادات ويندوز.".into()
                } else {
                    "حالة الاتصال بالشبكة تبدو سليمة.".into()
                },
            }
        }
        Some(n) if n.status == NetworkConnectionStatus::Disconnected => HealthCheckItem {
            id: "health.network".into(),
            domain: HealthDomain::Network,
            severity: HealthSeverity::Critical,
            title_en: "No Connected Physical Network Adapter".into(),
            title_ar: "لا يوجد محوّل شبكة مادي متصل".into(),
            detail_en: "Passive GetIfTable2 probe observed zero connected physical Ethernet or Wi-Fi interfaces.".into(),
            detail_ar: "لم يرصد فحص GetIfTable2 السلبي أي محوّل إيثرنت أو واي فاي متصل حالياً.".into(),
            recommendation_en: "Inspect physical cable/Wi-Fi toggle and Windows Network Adapter settings manually.".into(),
            recommendation_ar: "افحص كابل الشبكة أو تفعيل الواي فاي وإعدادات محوّلات الشبكة في ويندوز يدوياً.".into(),
        },
        _ => HealthCheckItem {
            id: "health.network".into(),
            domain: HealthDomain::Network,
            severity: HealthSeverity::Unavailable,
            title_en: "Network Status Unavailable".into(),
            title_ar: "حالة الشبكة غير متاحة حالياً".into(),
            detail_en: "Passive network sample has not been collected yet.".into(),
            detail_ar: "لم تُجمع عينة الشبكة السلبية بعد.".into(),
            recommendation_en: "Wait a moment or refresh the Health Check.".into(),
            recommendation_ar: "انتظر لحظة ثم أعد تحديث فحص السلامة.".into(),
        },
    }
}

fn build_audio_item(
    render_endpoints: Option<usize>,
    services: &[ServiceProbeState],
) -> HealthCheckItem {
    let audiosrv = services
        .iter()
        .find(|s| s.service_name.eq_ignore_ascii_case("Audiosrv"));
    let endpoint_svc = services
        .iter()
        .find(|s| s.service_name.eq_ignore_ascii_case("AudioEndpointBuilder"));

    let readable = |s: &ServiceProbeState| s.found && !s.access_denied;
    let svc_down = [audiosrv, endpoint_svc]
        .into_iter()
        .flatten()
        .any(|s| readable(s) && (!s.running || s.disabled));
    let no_endpoints = render_endpoints == Some(0);

    if svc_down {
        HealthCheckItem {
            id: "health.audio".into(),
            domain: HealthDomain::Audio,
            severity: HealthSeverity::Critical,
            title_en: "Windows Audio Service Not Running or Disabled".into(),
            title_ar: "خدمة الصوت في ويندوز متوقفة أو معطّلة".into(),
            detail_en: "Audiosrv or AudioEndpointBuilder is stopped or disabled.".into(),
            detail_ar: "خدمة Audiosrv أو AudioEndpointBuilder متوقفة أو معطّلة.".into(),
            recommendation_en: "Review Windows Audio services in services.msc manually; no automatic service restart is performed.".into(),
            recommendation_ar: "راجع خدمات الصوت في services.msc يدوياً؛ لا يقوم التطبيق بإعادة تشغيل الخدمات تلقائياً.".into(),
        }
    } else if no_endpoints {
        HealthCheckItem {
            id: "health.audio".into(),
            domain: HealthDomain::Audio,
            severity: HealthSeverity::Warning,
            title_en: "No Active Audio Output Devices Detected".into(),
            title_ar: "لم يتم رصد أجهزة إخراج صوت نشطة".into(),
            detail_en: "Windows reported zero active audio output devices.".into(),
            detail_ar: "لم يرصد ويندوز أي جهاز إخراج صوت نشط.".into(),
            recommendation_en:
                "Verify headset/speaker connection and Windows Sound output selection manually."
                    .into(),
            recommendation_ar: "تحقق من توصيل السماعات واختيار جهاز الإخراج في إعدادات الصوت يدوياً."
                .into(),
        }
    } else {
        if !audiosrv.is_some_and(readable) || !endpoint_svc.is_some_and(readable) {
            return HealthCheckItem {
                id: "health.audio".into(),
                domain: HealthDomain::Audio,
                severity: HealthSeverity::Unavailable,
                title_en: "Audio service status unverified".into(),
                title_ar: "تعذّر التحقق من حالة خدمات الصوت".into(),
                detail_en: "The service check returned incomplete information.".into(),
                detail_ar: "أعاد فحص خدمات الصوت معلومات غير مكتملة.".into(),
                recommendation_en: "Refresh Health Check.".into(),
                recommendation_ar: "حدّث فحص السلامة.".into(),
            };
        }
        let ep_txt = render_endpoints
            .map(|n| format!("{n} active audio render endpoint(s)"))
            .unwrap_or_else(|| "endpoint count unavailable".into());
        HealthCheckItem {
            id: "health.audio".into(),
            domain: HealthDomain::Audio,
            severity: HealthSeverity::Healthy,
            title_en: "Audio Services & Devices Available".into(),
            title_ar: "خدمات وأجهزة الصوت متاحة وتعمل".into(),
            detail_en: format!("Windows Audio services running; {ep_txt}."),
            detail_ar: format!(
                "خدمات الصوت الأساسية تعمل؛ {}.",
                render_endpoints
                    .map(|n| format!("عدد أجهزة الإخراج النشطة: {n}"))
                    .unwrap_or_else(|| "عدد الأجهزة غير متاح".into())
            ),
            recommendation_en: "Audio subsystem appears healthy.".into(),
            recommendation_ar: "منظومة الصوت تبدو سليمة.".into(),
        }
    }
}

fn build_gpu_item(
    frame: Option<&TelemetryFrame>,
    driver_desc: Option<&str>,
    driver_ver: Option<&str>,
) -> HealthCheckItem {
    let model = frame
        .map(|f| f.gpu.model_name.as_str())
        .filter(|s| !s.trim().is_empty())
        .or(driver_desc);
    let ver = driver_ver.unwrap_or("driver version unavailable");

    if let Some(gpu_name) = model {
        let basic_driver = gpu_name.to_ascii_lowercase().contains("microsoft basic");
        if basic_driver {
            HealthCheckItem {
                id: "health.gpu_driver".into(),
                domain: HealthDomain::GpuDriver,
                severity: HealthSeverity::Critical,
                title_en: "Microsoft Basic Display Adapter Active".into(),
                title_ar: "محوّل العرض الأساسي من مايكروسوفت هو النشط".into(),
                detail_en: format!("Active display adapter reports '{gpu_name}' ({ver}) instead of a vendor GPU driver."),
                detail_ar: format!("محوّل العرض النشط هو «{gpu_name}» ({ver}) بدلاً من تعريف البطاقة الرسومية الفعلي."),
                recommendation_en: "Verify GPU status in Device Manager and reinstall the official vendor GPU driver manually.".into(),
                recommendation_ar: "تحقق من حالة البطاقة في إدارة الأجهزة وأعد تثبيت تعريف الشركة المصنّعة يدوياً.".into(),
            }
        } else {
            HealthCheckItem {
                id: "health.gpu_driver".into(),
                domain: HealthDomain::GpuDriver,
                severity: HealthSeverity::Healthy,
                title_en: "GPU & Graphics Driver Available".into(),
                title_ar: "البطاقة الرسومية والتعريف متاحان".into(),
                detail_en: format!("Detected {gpu_name} (Driver: {ver})."),
                detail_ar: format!("تم رصد {gpu_name} (التعريف: {ver})."),
                recommendation_en: "Graphics adapter and driver registration look healthy.".into(),
                recommendation_ar: "البطاقة الرسومية وتسجيل التعريف بحالة سليمة.".into(),
            }
        }
    } else {
        HealthCheckItem {
            id: "health.gpu_driver".into(),
            domain: HealthDomain::GpuDriver,
            severity: HealthSeverity::Unavailable,
            title_en: "GPU Driver Telemetry Unavailable".into(),
            title_ar: "بيانات تعريف البطاقة الرسومية غير متاحة".into(),
            detail_en: "No GPU adapter telemetry or display class driver entry was readable."
                .into(),
            detail_ar: "تعذّرت قراءة بيانات البطاقة الرسومية أو سجل تعريف العرض.".into(),
            recommendation_en: "Refresh Health Check or inspect GPU Detective tab.".into(),
            recommendation_ar: "حدّث فحص السلامة أو راجع تبويب كارت الشاشة.".into(),
        }
    }
}

fn build_essential_services_item(services: &[ServiceProbeState]) -> HealthCheckItem {
    if !services.iter().any(|s| s.found && !s.access_denied) {
        return HealthCheckItem {
            id: "health.essential_services".into(),
            domain: HealthDomain::EssentialServices,
            severity: HealthSeverity::Unavailable,
            title_en: "Essential Windows service status unverified".into(),
            title_ar: "تعذّر التحقق من حالة خدمات ويندوز الأساسية".into(),
            detail_en: "Run a read-only Health Check to query essential Windows services via SCM."
                .into(),
            detail_ar: "شغّل فحص السلامة للقراءة فقط للاستعلام عن خدمات ويندوز الأساسية.".into(),
            recommendation_en: "Click Refresh Health Check.".into(),
            recommendation_ar: "اضغط على تحديث فحص السلامة.".into(),
        };
    }

    let mut bad: Vec<&ServiceProbeState> = Vec::new();
    let mut denied = 0usize;
    for s in services {
        if s.access_denied {
            denied += 1;
            continue;
        }
        let is_trigger_start_ok = s.service_name.eq_ignore_ascii_case("wuauserv");
        if s.found && (s.disabled || (!is_trigger_start_ok && s.expected_running && !s.running)) {
            bad.push(s);
        }
    }

    if !bad.is_empty() {
        let names_en: Vec<String> = bad
            .iter()
            .map(|s| {
                format!(
                    "{} ({})",
                    s.service_name,
                    if s.disabled { "Disabled" } else { "Stopped" }
                )
            })
            .collect();
        let names_ar: Vec<String> = bad
            .iter()
            .map(|s| {
                format!(
                    "{} ({})",
                    s.display_ar,
                    if s.disabled {
                        "معطّلة"
                    } else {
                        "متوقفة"
                    }
                )
            })
            .collect();
        HealthCheckItem {
            id: "health.essential_services".into(),
            domain: HealthDomain::EssentialServices,
            severity: HealthSeverity::Warning,
            title_en: format!("{} Essential Service(s) Disabled or Stopped", bad.len()),
            title_ar: format!("{} خدمة أساسية معطّلة أو متوقفة", bad.len()),
            detail_en: format!("Flagged: {}.", names_en.join(", ")),
            detail_ar: format!("الخدمات المرصودة: {}.", names_ar.join("، ")),
            recommendation_en: "Inspect these services in Windows Services (services.msc). Do not disable core security or networking services.".into(),
            recommendation_ar: "افحص هذه الخدمات في إدارة خدمات ويندوز (services.msc) وتجنب تعطيل خدمات الأمان أو الشبكة الأساسية.".into(),
        }
    } else {
        let note_en = if denied > 0 {
            format!(" ({denied} protected service(s) restricted under standard user token).")
        } else {
            String::new()
        };
        let note_ar = if denied > 0 {
            format!(" ({denied} خدمة محمية بصلاحيات محدودة تحت المستخدم القياسي).")
        } else {
            String::new()
        };
        HealthCheckItem {
            id: "health.essential_services".into(),
            domain: HealthDomain::EssentialServices,
            severity: HealthSeverity::Healthy,
            title_en: "Essential Windows Services Healthy".into(),
            title_ar: "خدمات ويندوز الأساسية بحالة سليمة".into(),
            detail_en: format!(
                "Checked {} essential Windows services; all readable expected services are active/enabled.{note_en}",
                services.len()
            ),
            detail_ar: format!(
                "تم فحص {} خدمة أساسية؛ جميع الخدمات المقروءة المطلوبة نشطة ومفعّلة.{note_ar}",
                services.len()
            ),
            recommendation_en: "No service issues detected.".into(),
            recommendation_ar: "لم تُرصد مشاكل في الخدمات الأساسية.".into(),
        }
    }
}

fn build_events_item(
    crit_events: &[HealthCriticalEventSummary],
    total_events_inspected: usize,
    checked_at_utc: &str,
) -> HealthCheckItem {
    if crit_events.is_empty() {
        HealthCheckItem {
            id: "health.critical_events".into(),
            domain: HealthDomain::CriticalEvents,
            severity: HealthSeverity::Healthy,
            title_en: "No Recent Critical or Error Event Log Findings".into(),
            title_ar: "لا توجد أحداث حرجة أو أخطاء حديثة في سجل ويندوز".into(),
            detail_en: format!("Inspected {total_events_inspected} retrieved Windows Event Log record(s); 0 Critical/Error items."),
            detail_ar: format!("تم فحص {total_events_inspected} سجلاً من سجل أحداث ويندوز؛ 0 أحداث حرجة أو أخطاء."),
            recommendation_en: "Event Log subset appears clean.".into(),
            recommendation_ar: "مجموعة سجلات الأحداث المسترجعة خالية من الأخطاء الحرجة.".into(),
        }
    } else {
        // Real Windows Event Log timestamps (>= 2020-01-01) older than 24h are classified as
        // historical advisories so old past incidents do not falsely grade a healthy PC Critical.
        const REAL_EPOCH_FLOOR_MS: i64 = 1_577_836_800_000;
        const RECENT_WINDOW_MS: i64 = 86_400_000;
        let checked_ms = chrono::DateTime::parse_from_rfc3339(checked_at_utc)
            .ok()
            .map(|dt| dt.timestamp_millis());
        let is_historical = |ts_ms: i64| -> bool {
            checked_ms.is_some_and(|now_ms| {
                now_ms >= REAL_EPOCH_FLOOR_MS
                    && ts_ms >= REAL_EPOCH_FLOOR_MS
                    && now_ms.saturating_sub(ts_ms) > RECENT_WINDOW_MS
            })
        };

        let recent_events: Vec<&HealthCriticalEventSummary> = crit_events
            .iter()
            .filter(|e| !is_historical(e.timestamp_unix_ms))
            .collect();
        let historical_count = crit_events.len().saturating_sub(recent_events.len());

        let top_ids: Vec<String> = crit_events
            .iter()
            .take(4)
            .map(|e| format!("{} #{}", e.provider_name, e.event_id))
            .collect();

        if recent_events.is_empty() {
            return HealthCheckItem {
                id: "health.critical_events".into(),
                domain: HealthDomain::CriticalEvents,
                severity: HealthSeverity::Advisory,
                title_en: format!(
                    "{historical_count} Historical Event Log Entry(ies) (>24h Old)"
                ),
                title_ar: format!(
                    "{historical_count} أحداث تاريخية في سجل ويندوز (أقدم من 24 ساعة)"
                ),
                detail_en: format!(
                    "No critical errors occurred in the last 24 hours. Older historical entries: {}. Historical events do not indicate an active fault.",
                    top_ids.join(", ")
                ),
                detail_ar: format!(
                    "لم تقع أخطاء حرجة خلال آخر 24 ساعة. السجلات الأقدم: {}. الأحداث التاريخية لا تعني وجود عطل نشط حالياً.",
                    top_ids.join("، ")
                ),
                recommendation_en: "No action needed unless you are currently experiencing freezes or crashes.".into(),
                recommendation_ar: "لا حاجة لأي إجراء إلا إذا كنت تواجه تجمداً أو أعطالاً حالياً.".into(),
            };
        }

        let crit_lvl1 = recent_events.iter().filter(|e| e.level == 1).count();
        HealthCheckItem {
            id: "health.critical_events".into(),
            domain: HealthDomain::CriticalEvents,
            severity: if crit_lvl1 > 0 {
                HealthSeverity::Critical
            } else {
                HealthSeverity::Warning
            },
            title_en: format!(
                "{} Recent Critical/Error Event Log Finding(s) Observed",
                recent_events.len()
            ),
            title_ar: format!(
                "تم رصد {} حدثاً حرجاً أو خطأً حديثاً في سجل أحداث ويندوز",
                recent_events.len()
            ),
            detail_en: format!(
                "Recent entries include: {}. Event presence alone does not prove causation by a tweak.",
                top_ids.join(", ")
            ),
            detail_ar: format!(
                "أبرز السجلات المرصودة: {}. وجود الحدث وحده لا يثبت أن تحسيناً معيّناً هو السبب.",
                top_ids.join("، ")
            ),
            recommendation_en: "Open Windows Event Analyzer or Freeze & Crash Detective to inspect timestamps and compare against your saved Health Baseline.".into(),
            recommendation_ar: "افتح تبويب سجل أحداث النظام أو الأعطال والتجمد لمراجعة التوقيت ومقارنتها مع خط أساس السلامة المحفوظ.".into(),
        }
    }
}

fn build_optimizer_targets_item(scan: Option<&Scan>, catalog: Option<&Catalog>) -> HealthCheckItem {
    let total_targets = catalog
        .map(BTreeMap::len)
        .or_else(|| pcdx_optimizer::catalog::catalog().ok().map(|c| c.len()))
        .unwrap_or(0);
    let (Some(s), Some(c)) = (scan, catalog) else {
        return HealthCheckItem {
            id: "health.optimizer_targets".into(),
            domain: HealthDomain::OptimizerTargets,
            severity: HealthSeverity::Advisory,
            title_en: "Optimizer Read-Only Scan Not Yet Loaded".into(),
            title_ar: "لم يُحمّل فحص أهداف المحسّن للقراءة فقط بعد".into(),
            detail_en: format!(
                "Run 'Refresh System State' in Optimizer to inspect all {total_targets} catalog targets."
            ),
            detail_ar: format!(
                "اضغط «تحديث حالة النظام» في المحسّن لفحص جميع الأهداف الـ {total_targets} للقراءة فقط."
            ),
            recommendation_en: "Trigger a single-shot read-only scan from the Optimizer toolbar."
                .into(),
            recommendation_ar: "شغّل فحصاً واحداً للقراءة فقط من شريط أدوات المحسّن.".into(),
        };
    };

    let mut known = 0usize;
    let mut policy = 0usize;
    let mut denied = 0usize;
    let mut unavail = 0usize;
    for def in c.values() {
        match observe(def, s).status {
            ScanStatus::Known => known += 1,
            ScanStatus::PolicyControlled => policy += 1,
            ScanStatus::AccessDenied => denied += 1,
            ScanStatus::Unavailable | ScanStatus::Unsupported | ScanStatus::Unknown => unavail += 1,
        }
    }
    HealthCheckItem {
        id: "health.optimizer_targets".into(),
        domain: HealthDomain::OptimizerTargets,
        severity: if known == 0 && policy == 0 { HealthSeverity::Unavailable } else if denied > 0 {
            HealthSeverity::Advisory
        } else {
            HealthSeverity::Healthy
        },
        title_en: format!("Optimizer Catalog Inspected ({} Targets Read-Only)", c.len()),
        title_ar: format!("تم فحص فهرس المحسّن ({} هدفاً للقراءة فقط)", c.len()),
        detail_en: format!("Known: {known} • Policy Controlled: {policy} • Unavailable/Other: {unavail} • Access Denied: {denied}."),
        detail_ar: format!("مرصود: {known} • خاضع لسياسة: {policy} • غير متاح/أخرى: {unavail} • وصول مرفوض: {denied}."),
        recommendation_en: "Open System Configuration Audit in Advanced View to review policies and custom power plans.".into(),
        recommendation_ar: "افتح تدقيق إعدادات النظام في العرض المتقدم لمراجعة السياسات وخطط الطاقة المخصصة.".into(),
    }
}

fn build_recovery_item(inputs: &HealthProbeInputs) -> HealthCheckItem {
    use SystemRestoreAvailability::*;
    let explicit_disabled_or_unavail = matches!(
        inputs.restore_availability,
        Some(SystemProtectionDisabled | ServiceUnavailable | Unsupported)
    );
    let (severity, title_en, title_ar, detail_en, detail_ar) = if inputs.recovery_verified_ready
        && !explicit_disabled_or_unavail
    {
        (
                HealthSeverity::Healthy,
                "Recovery Ready — System Protection Verified",
                "الاسترداد جاهز — تم التحقق من حماية النظام",
                "Protected recovery storage and Windows System Protection were verified ready in this session.",
                "تم التحقق في هذه الجلسة من جاهزية مخزن الاسترداد المحمي وحماية النظام في ويندوز.",
            )
    } else {
        match inputs.restore_availability {
                Some(Available) => (
                    HealthSeverity::Healthy,
                    "Windows System Protection is available",
                    "حماية النظام في ويندوز متاحة",
                    "Open Recovery to verify the protected journal before applying changes.",
                    "افتح الاسترداد للتحقق من السجل المحمي قبل تطبيق التغييرات.",
                ),
                Some(SystemProtectionDisabled) => (
                    HealthSeverity::Warning,
                    "Windows System Protection is off",
                    "حماية النظام في ويندوز متوقفة",
                    "Windows cannot create the restore point required before applying changes.",
                    "يتعذّر على ويندوز إنشاء نقطة الاستعادة المطلوبة قبل تطبيق التغييرات.",
                ),
                Some(ServiceUnavailable | Unsupported) => (
                    HealthSeverity::Warning,
                    "System Restore is unavailable",
                    "استعادة النظام غير متاحة",
                    "Windows reported that System Restore is unavailable on this system.",
                    "أفاد ويندوز بأن استعادة النظام غير متاحة على هذا الجهاز.",
                ),
                Some(AccessDenied) => (
                    HealthSeverity::PermissionRequired,
                    "Permission needed to verify System Protection",
                    "يلزم إذن للتحقق من حماية النظام",
                    "Windows restricted the standard-user check. This does NOT mean System Protection is disabled — open Recovery to verify with administrator approval.",
                    "قيّد ويندوز الفحص بحساب المستخدم العادي. هذا لا يعني أن حماية النظام معطّلة — افتح الاسترداد للتحقق بصلاحية المسؤول.",
                ),
                Some(Unknown) | None => (
                    HealthSeverity::Unknown,
                    "System Protection has not been verified",
                    "لم يتم التحقق من حماية النظام",
                    "Refresh Health Check or open Recovery to read the current Windows status.",
                    "حدّث فحص السلامة أو افتح الاسترداد لقراءة الحالة الحالية في ويندوز.",
                ),
            }
    };
    HealthCheckItem {
        id: "health.recovery".into(),
        domain: HealthDomain::RecoveryInfrastructure,
        severity,
        title_en: title_en.into(),
        title_ar: title_ar.into(),
        detail_en: detail_en.into(),
        detail_ar: detail_ar.into(),
        recommendation_en: "Use Recovery for journal verification and rollback.".into(),
        recommendation_ar: "استخدم الاسترداد للتحقق من السجل والتراجع عن التغييرات.".into(),
    }
}

/// Perform a single-shot, strictly read-only live OS probe for the Health Check screen.
/// Zero modifications, zero UAC, zero service restarts, zero restore point creations.
pub fn probe_live_health_read_only(
    network_sample: Option<NetworkTelemetrySample>,
    last_ping: Option<PingTestResult>,
    latest_frame: Option<TelemetryFrame>,
    events: Vec<WindowsSystemEvent>,
    optimizer_scan: Option<Scan>,
    catalog: Option<&Catalog>,
) -> HealthCheckSnapshot {
    probe_live_health_read_only_with_recovery(
        network_sample,
        last_ping,
        latest_frame,
        events,
        optimizer_scan,
        catalog,
        false,
    )
}

pub fn probe_live_health_read_only_with_recovery(
    network_sample: Option<NetworkTelemetrySample>,
    last_ping: Option<PingTestResult>,
    latest_frame: Option<TelemetryFrame>,
    events: Vec<WindowsSystemEvent>,
    optimizer_scan: Option<Scan>,
    catalog: Option<&Catalog>,
    recovery_verified_ready: bool,
) -> HealthCheckSnapshot {
    let services = probe_essential_services_readonly();
    let audio_render_endpoint_count = probe_active_audio_render_endpoints_readonly();
    let (gpu_driver_desc, gpu_driver_version) = probe_display_driver_readonly();
    let pending_restart_reasons = probe_pending_restart_readonly();

    let rp_backend = WindowsRestorePointBackend::read_only();
    let (restore_availability, restore_detail) = match rp_backend.probe_protection() {
        Ok(info) => (Some(info.availability), Some(info.detail)),
        Err(e) => (None, Some(e.bilingual().en.clone())),
    };
    let rec_dir = PathBuf::from(r"C:\ProgramData\PCDetectiveX\Recovery");

    let inputs = HealthProbeInputs {
        network_sample,
        last_ping,
        latest_frame,
        events,
        optimizer_scan,
        audio_render_endpoint_count,
        gpu_driver_desc,
        gpu_driver_version,
        services,
        pending_restart_reasons,
        restore_availability,
        restore_detail,
        recovery_dir_exists: rec_dir.exists(),
        recovery_journal_exists: rec_dir.join("recovery-journal.v2").exists(),
        recovery_seal_exists: rec_dir.join("recovery-head.v2.seal").exists(),
        recovery_key_exists: rec_dir.join("recovery-key.v1.dpapi").exists(),
        recovery_verified_ready,
    };

    let now_utc = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    evaluate_health_snapshot(&inputs, catalog, now_utc)
}

#[cfg(target_os = "windows")]
fn probe_essential_services_readonly() -> Vec<ServiceProbeState> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
        QueryServiceStatusEx, QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
        SERVICE_DEMAND_START, SERVICE_DISABLED, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
        SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
    };

    const SPECS: &[(&str, &str, &str, bool)] = &[
        (
            "WinDefend",
            "Microsoft Defender Antivirus",
            "مكافحة الفيروسات (Defender)",
            true,
        ),
        ("EventLog", "Windows Event Log", "سجل أحداث ويندوز", true),
        ("Dhcp", "DHCP Client", "عميل DHCP للشبكة", true),
        ("Dnscache", "DNS Client", "عميل DNS للشبكة", true),
        (
            "NlaSvc",
            "Network Location Awareness",
            "التعرّف على موقع الشبكة",
            true,
        ),
        (
            "BFE",
            "Base Filtering Engine",
            "محرك التصفية الأساسي (الجدار الناري)",
            true,
        ),
        (
            "mpssvc",
            "Windows Defender Firewall",
            "جدار حماية ويندوز",
            true,
        ),
        ("Audiosrv", "Windows Audio", "خدمة الصوت في ويندوز", true),
        (
            "AudioEndpointBuilder",
            "Windows Audio Endpoint Builder",
            "منشئ نقاط نهاية الصوت",
            true,
        ),
        (
            "RpcSs",
            "Remote Procedure Call (RPC)",
            "استدعاء الإجراءات البعيدة (RPC)",
            true,
        ),
        (
            "Winmgmt",
            "Windows Management Instrumentation",
            "إدارة نظام ويندوز (WMI)",
            true,
        ),
        ("wuauserv", "Windows Update", "تحديثات ويندوز", false),
    ];

    let Ok(scm) = (unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) })
    else {
        return Vec::new();
    };

    let mut out = Vec::with_capacity(SPECS.len());
    for &(name, disp_en, disp_ar, expected_running) in SPECS {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let open_res = unsafe {
            OpenServiceW(
                scm,
                PCWSTR(wide.as_ptr()),
                SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
            )
        };
        match open_res {
            Ok(svc) => {
                let mut ssp = SERVICE_STATUS_PROCESS::default();
                let mut needed = 0u32;
                let buf_slice = unsafe {
                    std::slice::from_raw_parts_mut(
                        (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                        std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
                    )
                };
                let status = unsafe {
                    QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(buf_slice), &mut needed)
                };
                let running = status.is_ok() && ssp.dwCurrentState == SERVICE_RUNNING;

                let mut cfg_buf = vec![0usize; 8192 / std::mem::size_of::<usize>()];
                let mut cfg_needed = 0u32;
                let config = unsafe {
                    QueryServiceConfigW(
                        svc,
                        Some(cfg_buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()),
                        std::mem::size_of_val(cfg_buf.as_slice()) as u32,
                        &mut cfg_needed,
                    )
                };
                let mode = config.as_ref().ok().map(|_| unsafe {
                    (*(cfg_buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>())).dwStartType
                });
                // Demand-start (Manual / Trigger Start) services stopping while idle is normal Windows behavior;
                // only flag them if StartupType is explicitly Disabled.
                let expected_running = expected_running && mode != Some(SERVICE_DEMAND_START);
                let disabled = mode == Some(SERVICE_DISABLED);
                let readable = config.is_ok() && status.is_ok();
                let access_denied = [config.err(), status.err()]
                    .into_iter()
                    .flatten()
                    .any(|e| e.code().0 as u32 & 0xffff == 5);

                unsafe {
                    let _ = CloseServiceHandle(svc);
                }
                out.push(ServiceProbeState {
                    service_name: name.into(),
                    display_en: disp_en.into(),
                    display_ar: disp_ar.into(),
                    expected_running,
                    found: readable || access_denied,
                    running,
                    disabled,
                    access_denied,
                });
            }
            Err(e) => {
                let code = e.code().0 as u32 & 0xFFFF;
                out.push(ServiceProbeState {
                    service_name: name.into(),
                    display_en: disp_en.into(),
                    display_ar: disp_ar.into(),
                    expected_running,
                    found: code == 5, // ERROR_ACCESS_DENIED means service exists
                    running: false,
                    disabled: false,
                    access_denied: code == 5,
                });
            }
        }
    }
    unsafe {
        let _ = CloseServiceHandle(scm);
    }
    out
}

#[cfg(not(target_os = "windows"))]
fn probe_essential_services_readonly() -> Vec<ServiceProbeState> {
    Vec::new()
}

#[cfg(target_os = "windows")]
fn probe_active_audio_render_endpoints_readonly() -> Option<usize> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_DWORD, REG_VALUE_TYPE,
    };

    let root: Vec<u16> = r"SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut hroot = HKEY::default();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(root.as_ptr()),
            0,
            KEY_READ,
            &mut hroot,
        )
    }
    .is_err()
    {
        return None;
    }

    let state_name: Vec<u16> = "DeviceState"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut active_count = 0usize;
    let mut idx = 0u32;
    loop {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let res = unsafe {
            RegEnumKeyExW(
                hroot,
                idx,
                windows::core::PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                windows::core::PWSTR::null(),
                None,
                None,
            )
        };
        if res.is_err() {
            break;
        }
        idx += 1;
        let mut hsub = HKEY::default();
        if unsafe { RegOpenKeyExW(hroot, PCWSTR(name_buf.as_ptr()), 0, KEY_READ, &mut hsub) }
            .is_ok()
        {
            let mut val = 0u32;
            let mut val_size = std::mem::size_of::<u32>() as u32;
            let mut kind = REG_VALUE_TYPE::default();
            let q = unsafe {
                RegQueryValueExW(
                    hsub,
                    PCWSTR(state_name.as_ptr()),
                    None,
                    Some(&mut kind),
                    Some((&mut val as *mut u32).cast::<u8>()),
                    Some(&mut val_size),
                )
            };
            if q.is_ok() && kind == REG_DWORD && val == 1 {
                active_count += 1; // DEVICE_STATE_ACTIVE == 0x00000001
            }
            unsafe {
                let _ = RegCloseKey(hsub);
            }
        }
    }
    unsafe {
        let _ = RegCloseKey(hroot);
    }
    Some(active_count)
}

#[cfg(not(target_os = "windows"))]
fn probe_active_audio_render_endpoints_readonly() -> Option<usize> {
    None
}

#[cfg(target_os = "windows")]
fn probe_display_driver_readonly() -> (Option<String>, Option<String>) {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        REG_VALUE_TYPE,
    };

    unsafe fn read_sz(hkey: HKEY, val_name: &str) -> Option<String> {
        let wide: Vec<u16> = val_name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut buf = vec![0u16; 256];
        let mut bytes = (buf.len() * 2) as u32;
        let mut kind = REG_VALUE_TYPE::default();
        if RegQueryValueExW(
            hkey,
            PCWSTR(wide.as_ptr()),
            None,
            Some(&mut kind),
            Some(buf.as_mut_ptr().cast::<u8>()),
            Some(&mut bytes),
        )
        .is_ok()
        {
            let chars = (bytes as usize / 2).saturating_sub(1);
            let s = String::from_utf16_lossy(&buf[..chars]).trim().to_string();
            (!s.is_empty()).then_some(s)
        } else {
            None
        }
    }

    for sub in ["0000", "0001", "0002"] {
        let path = format!(
            r"SYSTEM\CurrentControlSet\Control\Class\{{4d36e968-e325-11ce-bfc1-08002be10318}}\{sub}"
        );
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(wide.as_ptr()),
                0,
                KEY_READ,
                &mut hkey,
            )
        }
        .is_ok()
        {
            let desc = unsafe { read_sz(hkey, "DriverDesc") };
            let ver = unsafe { read_sz(hkey, "DriverVersion") };
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            if desc.is_some() || ver.is_some() {
                return (desc, ver);
            }
        }
    }
    (None, None)
}

#[cfg(not(target_os = "windows"))]
fn probe_display_driver_readonly() -> (Option<String>, Option<String>) {
    (None, None)
}

#[cfg(target_os = "windows")]
fn probe_pending_restart_readonly() -> Vec<String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        REG_VALUE_TYPE,
    };

    let mut reasons = Vec::new();
    let key_checks = [
        (
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
            "Component Based Servicing (RebootPending)",
        ),
        (
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
            "Windows Update (RebootRequired)",
        ),
    ];
    for (subkey, label) in key_checks {
        let wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(wide.as_ptr()),
                0,
                KEY_READ,
                &mut hkey,
            )
        }
        .is_ok()
        {
            reasons.push(label.to_string());
            unsafe {
                let _ = RegCloseKey(hkey);
            }
        }
    }

    let sm_path: Vec<u16> = r"SYSTEM\CurrentControlSet\Control\Session Manager"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut hsm = HKEY::default();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sm_path.as_ptr()),
            0,
            KEY_READ,
            &mut hsm,
        )
    }
    .is_ok()
    {
        let val_name: Vec<u16> = "PendingFileRenameOperations"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut bytes = 0u32;
        let mut kind = REG_VALUE_TYPE::default();
        if unsafe {
            RegQueryValueExW(
                hsm,
                PCWSTR(val_name.as_ptr()),
                None,
                Some(&mut kind),
                None,
                Some(&mut bytes),
            )
        }
        .is_ok()
            && bytes > 4
        {
            reasons.push("Session Manager (PendingFileRenameOperations)".to_string());
        }
        unsafe {
            let _ = RegCloseKey(hsm);
        }
    }

    reasons
}

#[cfg(not(target_os = "windows"))]
fn probe_pending_restart_readonly() -> Vec<String> {
    Vec::new()
}

/// Persistent read-only health baseline + local history store.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HealthHistoryState {
    pub baseline: Option<HealthCheckSnapshot>,
    pub history: Vec<HealthCheckSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HealthStoreFile {
    schema_version: u16,
    state: HealthHistoryState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthStoreWarning {
    pub corrupt_backup_path: Option<PathBuf>,
    pub message_en: String,
    pub message_ar: String,
}

#[derive(Debug, Clone)]
pub struct HealthCheckStore {
    dir: PathBuf,
}

impl HealthCheckStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn file_path(&self) -> PathBuf {
        self.dir.join(HEALTH_STORE_FILE_NAME)
    }

    pub fn load(&self) -> (HealthHistoryState, Option<HealthStoreWarning>) {
        let path = self.file_path();
        if !path.exists() {
            return (HealthHistoryState::default(), None);
        }
        let res = (|| -> Result<HealthHistoryState, String> {
            let meta = fs::metadata(&path).map_err(|e| e.to_string())?;
            if meta.len() > MAX_HEALTH_STORE_BYTES as u64 {
                return Err(format!("store exceeds {MAX_HEALTH_STORE_BYTES} bytes"));
            }
            let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let parsed: HealthStoreFile =
                serde_json::from_str(raw.trim_start_matches('\u{FEFF}').trim())
                    .map_err(|e| e.to_string())?;
            if parsed.schema_version != HEALTH_STORE_SCHEMA_VERSION {
                return Err(format!(
                    "unsupported health store schema {}",
                    parsed.schema_version
                ));
            }
            Ok(parsed.state)
        })();
        match res {
            Ok(state) => (state, None),
            Err(err) => {
                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let seq = HEALTH_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let backup = self
                    .dir
                    .join(format!("{HEALTH_STORE_FILE_NAME}.corrupt.{stamp}.{seq}"));
                let preserved = if fs::rename(&path, &backup).is_ok() {
                    Some(backup)
                } else if fs::copy(&path, &backup).is_ok() {
                    let _ = fs::remove_file(&path);
                    Some(backup)
                } else {
                    None
                };
                (
                    HealthHistoryState::default(),
                    Some(HealthStoreWarning {
                        corrupt_backup_path: preserved,
                        message_en: format!(
                            "Health check history file was unreadable ({err}) and has been preserved as a backup."
                        ),
                        message_ar: format!(
                            "تعذّرت قراءة ملف سجل فحص السلامة ({err}) وتم حفظ نسخة احتياطية منه بأمان."
                        ),
                    }),
                )
            }
        }
    }

    pub fn save(&self, state: &HealthHistoryState) -> Result<(), String> {
        fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        let mut bounded = state.clone();
        if bounded.history.len() > MAX_SAVED_HEALTH_HISTORY {
            let keep_from = bounded.history.len() - MAX_SAVED_HEALTH_HISTORY;
            bounded.history.drain(0..keep_from);
        }
        let payload = HealthStoreFile {
            schema_version: HEALTH_STORE_SCHEMA_VERSION,
            state: bounded,
        };
        let bytes = serde_json::to_vec_pretty(&payload).map_err(|e| e.to_string())?;
        if bytes.len() > MAX_HEALTH_STORE_BYTES {
            return Err("health store exceeds maximum size limit".into());
        }
        let target = self.file_path();
        let seq = HEALTH_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = target.with_extension(format!("json.tmp.{}.{seq}", std::process::id()));
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)
                .map_err(|e| e.to_string())?;
            f.write_all(&bytes)
                .and_then(|_| f.sync_all())
                .map_err(|e| e.to_string())?;
        }
        atomic_replace_file(&tmp, &target).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            e.to_string()
        })
    }
}

/// Public helper for Benchmark to read the current display driver version read-only.
pub fn read_current_gpu_driver_version_readonly() -> Option<String> {
    probe_display_driver_readonly().1
}

#[cfg(test)]
mod recovery_status_tests {
    use super::*;

    #[test]
    fn permission_failure_and_disabled_protection_have_distinct_statuses() {
        for (availability, severity) in [
            (
                SystemRestoreAvailability::AccessDenied,
                HealthSeverity::PermissionRequired,
            ),
            (SystemRestoreAvailability::Unknown, HealthSeverity::Unknown),
            (
                SystemRestoreAvailability::SystemProtectionDisabled,
                HealthSeverity::Warning,
            ),
            (
                SystemRestoreAvailability::Available,
                HealthSeverity::Healthy,
            ),
        ] {
            let item = build_recovery_item(&HealthProbeInputs {
                restore_availability: Some(availability),
                ..Default::default()
            });
            assert_eq!(item.severity, severity);
            assert!(!item.title_en.contains("Recovery Ready"));
        }
    }

    #[test]
    fn historical_critical_events_older_than_24h_do_not_grade_healthy_pc_critical() {
        // Check time: 2026-12-05T12:00:00Z
        let checked_at = "2026-12-05T12:00:00Z";
        let checked_ms = chrono::DateTime::parse_from_rfc3339(checked_at)
            .unwrap()
            .timestamp_millis();
        let old_ev = HealthCriticalEventSummary {
            fingerprint: "Microsoft-Windows-Kernel-Power:41".into(),
            record_id: 901,
            provider_name: "Microsoft-Windows-Kernel-Power".into(),
            event_id: 41,
            level: 1,
            timestamp_unix_ms: checked_ms - (72 * 3_600 * 1_000),
            summary: "Historical unclean reboot 3 days ago".into(),
        };
        let hist_item = build_events_item(&[old_ev], 50, checked_at);
        assert_eq!(hist_item.severity, HealthSeverity::Advisory);
        assert!(!hist_item.severity.is_issue());

        let recent_ev = HealthCriticalEventSummary {
            fingerprint: "Microsoft-Windows-Kernel-Power:41".into(),
            record_id: 902,
            provider_name: "Microsoft-Windows-Kernel-Power".into(),
            event_id: 41,
            level: 1,
            timestamp_unix_ms: checked_ms - (3_600 * 1_000),
            summary: "Recent critical event 1 hour ago".into(),
        };
        let recent_item = build_events_item(&[recent_ev], 50, checked_at);
        assert_eq!(recent_item.severity, HealthSeverity::Critical);
        assert!(recent_item.severity.is_issue());
    }

    #[test]
    fn recovery_verified_ready_overrides_standard_user_access_denied_and_wuauserv_idle_is_healthy()
    {
        let ready_item = build_recovery_item(&HealthProbeInputs {
            restore_availability: Some(SystemRestoreAvailability::AccessDenied),
            recovery_verified_ready: true,
            ..Default::default()
        });
        assert_eq!(ready_item.severity, HealthSeverity::Healthy);
        assert!(!ready_item.detail_en.contains("VM acceptance"));

        let wuauserv_stopped_manual = ServiceProbeState {
            service_name: "wuauserv".into(),
            display_en: "Windows Update".into(),
            display_ar: "تحديثات ويندوز".into(),
            expected_running: true,
            found: true,
            running: false,
            disabled: false,
            access_denied: false,
        };
        let item_idle =
            build_essential_services_item(std::slice::from_ref(&wuauserv_stopped_manual));
        assert_eq!(item_idle.severity, HealthSeverity::Healthy);

        let mut wuauserv_disabled = wuauserv_stopped_manual;
        wuauserv_disabled.disabled = true;
        let item_dis = build_essential_services_item(&[wuauserv_disabled]);
        assert_eq!(item_dis.severity, HealthSeverity::Warning);
        assert!(item_dis.detail_en.contains("wuauserv (Disabled)"));
    }
}
