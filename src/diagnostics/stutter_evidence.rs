//! V6.14 Evidence-Based Game Stutter & Root-Cause Intelligence Engine.
//!
//! Correlates actual PresentMon frame-time episodes with synchronized Windows
//! hardware, memory, storage, process, focus, and OS fault telemetry across
//! Before / During / After windows without inventing readings or confusing
//! normal utilization with hardware defects.

use crate::collectors::TelemetryFrame;
use crate::diagnostics::game_perf::{
    attach_disk_latency_to_slice, is_non_gameplay_spike, summarize_telemetry_slice,
    CorrelatedFrameSpike, CorrelatedStutterEpisode, FramePacingRegime, FrameStatsSummary,
    GameFocusState, GameTelemetryAggregates, SpikeCorrelationStatus, StutterCauseCandidate,
    StutterClassification, StutterEpisode, TelemetrySliceMetrics, TelemetryWindowStatus,
};
use crate::settings::Language;
use crate::windows::classify::EventKind;
use crate::windows::disk_latency::DiskLatencySample;
use crate::windows::{SensorAvailability, WindowsSystemEvent};
use serde::{Deserialize, Serialize};

/// Exact required fallback statement when a frame-time anomaly is confirmed
/// but available telemetry cannot responsibly identify a hardware cause.
pub const UNDETERMINED_ANOMALY_EN: &str =
    "Frame-time anomaly confirmed; root cause remains undetermined.";
pub const UNDETERMINED_ANOMALY_AR: &str = "تم تأكيد شذوذ زمن الإطار؛ والسبب الجذري لا يزال غير محدد.";

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BilingualText {
    pub en: String,
    pub ar: String,
}

impl BilingualText {
    pub fn new(en: impl Into<String>, ar: impl Into<String>) -> Self {
        Self {
            en: en.into(),
            ar: ar.into(),
        }
    }

    pub fn text(&self, lang: Language) -> &str {
        match lang {
            Language::Arabic => &self.ar,
            Language::English => &self.en,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum EvidenceTone {
    Ok,
    Info,
    Warn,
    Critical,
    #[default]
    Neutral,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum DiagnosticCandidateCategory {
    GpuRenderingPressure,
    CpuOrMainThreadLimitation,
    PhysicalRamAndCommitPressure,
    VramCapacityPressure,
    StorageIoCorrelation,
    ThermalOrPowerLimitation,
    BackgroundWorkloadInterference,
    FocusMenuLoadingOrFrameCap,
    #[default]
    UnknownUndetermined,
}

impl DiagnosticCandidateCategory {
    pub const ALL: [Self; 9] = [
        Self::GpuRenderingPressure,
        Self::CpuOrMainThreadLimitation,
        Self::PhysicalRamAndCommitPressure,
        Self::VramCapacityPressure,
        Self::StorageIoCorrelation,
        Self::ThermalOrPowerLimitation,
        Self::BackgroundWorkloadInterference,
        Self::FocusMenuLoadingOrFrameCap,
        Self::UnknownUndetermined,
    ];

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::GpuRenderingPressure, Language::English) => "GPU Rendering Pressure Candidate",
            (Self::GpuRenderingPressure, Language::Arabic) => "مرشح ضغط المعالجة الرسومية (GPU)",
            (Self::CpuOrMainThreadLimitation, Language::English) => {
                "CPU or Main-Thread Limitation Candidate"
            }
            (Self::CpuOrMainThreadLimitation, Language::Arabic) => {
                "مرشح قيد المعالج أو الخيط الرئيسي (CPU)"
            }
            (Self::PhysicalRamAndCommitPressure, Language::English) => {
                "Physical RAM & Commit Pressure Candidate"
            }
            (Self::PhysicalRamAndCommitPressure, Language::Arabic) => {
                "مرشح ضغط الذاكرة الفعلية والالتزام (RAM/Commit)"
            }
            (Self::VramCapacityPressure, Language::English) => "VRAM Capacity Pressure Candidate",
            (Self::VramCapacityPressure, Language::Arabic) => "مرشح امتلاء سعة ذاكرة الفيديو (VRAM)",
            (Self::StorageIoCorrelation, Language::English) => "Storage I/O Correlation Candidate",
            (Self::StorageIoCorrelation, Language::Arabic) => {
                "مرشح ارتباط نشاط التخزين (Storage I/O)"
            }
            (Self::ThermalOrPowerLimitation, Language::English) => {
                "Thermal or Power Limitation Candidate"
            }
            (Self::ThermalOrPowerLimitation, Language::Arabic) => "مرشح القيد الحراري أو حد الطاقة",
            (Self::BackgroundWorkloadInterference, Language::English) => {
                "Background Workload Interference Candidate"
            }
            (Self::BackgroundWorkloadInterference, Language::Arabic) => {
                "مرشح تداخل أحمال الخلفية المنافسة"
            }
            (Self::FocusMenuLoadingOrFrameCap, Language::English) => {
                "Focus, Menu, Loading, or Frame-Cap Effect"
            }
            (Self::FocusMenuLoadingOrFrameCap, Language::Arabic) => {
                "تأثير تبديل التركيز أو القوائم أو سقف الإطارات"
            }
            (Self::UnknownUndetermined, Language::English) => "Unknown / Undetermined Root Cause",
            (Self::UnknownUndetermined, Language::Arabic) => "غير معروف / أدلة غير كافية",
        }
    }

    pub fn short_label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::GpuRenderingPressure, Language::English) => "GPU pressure",
            (Self::GpuRenderingPressure, Language::Arabic) => "ضغط GPU",
            (Self::CpuOrMainThreadLimitation, Language::English) => "CPU/thread limit",
            (Self::CpuOrMainThreadLimitation, Language::Arabic) => "قيد المعالج/خيط",
            (Self::PhysicalRamAndCommitPressure, Language::English) => "RAM/Commit",
            (Self::PhysicalRamAndCommitPressure, Language::Arabic) => "الرام/الالتزام",
            (Self::VramCapacityPressure, Language::English) => "VRAM capacity",
            (Self::VramCapacityPressure, Language::Arabic) => "سعة VRAM",
            (Self::StorageIoCorrelation, Language::English) => "Storage I/O",
            (Self::StorageIoCorrelation, Language::Arabic) => "نشاط التخزين",
            (Self::ThermalOrPowerLimitation, Language::English) => "Thermal/Power",
            (Self::ThermalOrPowerLimitation, Language::Arabic) => "حرارة/طاقة",
            (Self::BackgroundWorkloadInterference, Language::English) => "Background load",
            (Self::BackgroundWorkloadInterference, Language::Arabic) => "حمل خلفية",
            (Self::FocusMenuLoadingOrFrameCap, Language::English) => "Focus/Cap",
            (Self::FocusMenuLoadingOrFrameCap, Language::Arabic) => "تركيز/سقف",
            (Self::UnknownUndetermined, Language::English) => "Undetermined",
            (Self::UnknownUndetermined, Language::Arabic) => "غير محدد",
        }
    }

    pub fn to_legacy_cause_candidate(self) -> StutterCauseCandidate {
        match self {
            Self::GpuRenderingPressure | Self::ThermalOrPowerLimitation => {
                StutterCauseCandidate::GpuSaturationCandidate
            }
            Self::CpuOrMainThreadLimitation | Self::BackgroundWorkloadInterference => {
                StutterCauseCandidate::CpuProcessingPressureCandidate
            }
            Self::PhysicalRamAndCommitPressure => StutterCauseCandidate::PhysicalRamPressure,
            Self::VramCapacityPressure => StutterCauseCandidate::VramPressure,
            Self::StorageIoCorrelation => StutterCauseCandidate::StorageIoActivity,
            Self::FocusMenuLoadingOrFrameCap | Self::UnknownUndetermined => {
                StutterCauseCandidate::InsufficientEvidence
            }
        }
    }

    pub fn tone(self, strength: EvidenceStrength) -> EvidenceTone {
        if self == Self::FocusMenuLoadingOrFrameCap {
            return EvidenceTone::Neutral;
        }
        if self == Self::UnknownUndetermined || strength == EvidenceStrength::Insufficient {
            return EvidenceTone::Neutral;
        }
        match (self, strength) {
            // High GPU utilization alone must never render as a critical hardware error badge.
            (Self::GpuRenderingPressure, _) => EvidenceTone::Info,
            (Self::ThermalOrPowerLimitation, EvidenceStrength::Strong) => EvidenceTone::Critical,
            (Self::PhysicalRamAndCommitPressure, EvidenceStrength::Strong) => EvidenceTone::Warn,
            (_, EvidenceStrength::Strong | EvidenceStrength::Moderate) => EvidenceTone::Warn,
            (_, EvidenceStrength::Weak) => EvidenceTone::Info,
            (_, EvidenceStrength::Insufficient) => EvidenceTone::Neutral,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub enum EvidenceStrength {
    #[default]
    Insufficient = 0,
    Weak = 1,
    Moderate = 2,
    Strong = 3,
}

impl EvidenceStrength {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Strong, Language::English) => "Strong correlation",
            (Self::Strong, Language::Arabic) => "ارتباط قوي",
            (Self::Moderate, Language::English) => "Moderate correlation",
            (Self::Moderate, Language::Arabic) => "ارتباط متوسط",
            (Self::Weak, Language::English) => "Weak / Limited evidence",
            (Self::Weak, Language::Arabic) => "أدلة ضعيفة / محدودة",
            (Self::Insufficient, Language::English) => "Insufficient evidence",
            (Self::Insufficient, Language::Arabic) => "أدلة غير كافية",
        }
    }

    pub fn short_label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Strong, Language::English) => "Strong",
            (Self::Strong, Language::Arabic) => "قوي",
            (Self::Moderate, Language::English) => "Moderate",
            (Self::Moderate, Language::Arabic) => "متوسط",
            (Self::Weak, Language::English) => "Weak",
            (Self::Weak, Language::Arabic) => "ضعيف",
            (Self::Insufficient, Language::English) => "Insufficient",
            (Self::Insufficient, Language::Arabic) => "غير كافٍ",
        }
    }

    pub fn status_phrase(self) -> (&'static str, &'static str) {
        match self {
            Self::Strong => ("Supported correlation", "ارتباط مدعوم بالأدلة"),
            Self::Moderate => ("Supported correlation", "ارتباط محتمل مدعوم"),
            Self::Weak => ("Possible contributor", "مساهم محتمل (أدلة محدودة)"),
            Self::Insufficient => ("Insufficient evidence", "أدلة غير كافية"),
        }
    }

    pub fn tone(self) -> EvidenceTone {
        match self {
            Self::Strong => EvidenceTone::Warn,
            Self::Moderate => EvidenceTone::Warn,
            Self::Weak => EvidenceTone::Info,
            Self::Insufficient => EvidenceTone::Neutral,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TelemetryFreshness {
    ObservedSynchronous,
    LimitedSingleSample,
    StaleNearestFallback {
        distance_ms: i64,
    },
    EstimatedOrCachedRate,
    #[default]
    Unavailable,
}

impl TelemetryFreshness {
    pub fn describe(&self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::ObservedSynchronous, Language::English) => {
                "Observed synchronous samples within episode window"
            }
            (Self::ObservedSynchronous, Language::Arabic) => {
                "عينات متزامنة مرصودة داخل نافذة النوبة"
            }
            (Self::LimitedSingleSample, Language::English) => {
                "Limited: only 1 hardware sample fell inside the window (insufficient for sustained proof)"
            }
            (Self::LimitedSingleSample, Language::Arabic) => {
                "محدود: عينة عتاد واحدة فقط داخل النافذة (لا تكفي لإثبات حالة مستمرة)"
            }
            (Self::StaleNearestFallback { .. }, Language::English) => {
                "Stale fallback: nearest hardware poll was outside the immediate episode window"
            }
            (Self::StaleNearestFallback { .. }, Language::Arabic) => {
                "قياس متباعد زمنياً: أقرب عينة كانت خارج النطاق الفوري للنوبة"
            }
            (Self::EstimatedOrCachedRate, Language::English) => {
                "Cached interval rates (processes/disk update on a slower polling interval)"
            }
            (Self::EstimatedOrCachedRate, Language::Arabic) => {
                "معدلات فترة مخزنة (تُحدّث العمليات والقرص بوتيرة أبطأ من المعالج والرام)"
            }
            (Self::Unavailable, Language::English) => {
                "Telemetry unavailable or timestamps unaligned"
            }
            (Self::Unavailable, Language::Arabic) => "القياسات غير متاحة أو التوقيت غير متوائم",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodeHardwareDeltaItem {
    pub metric_en: String,
    pub metric_ar: String,
    pub before_val: String,
    pub during_val: String,
    pub after_val: String,
    pub change_note_en: String,
    pub change_note_ar: String,
    pub tone: EvidenceTone,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticCandidate {
    pub category: DiagnosticCandidateCategory,
    pub strength: EvidenceStrength,
    pub title: BilingualText,
    pub status_phrase: BilingualText,
    pub supporting_observations: Vec<BilingualText>,
    pub contradictory_or_absent: Vec<BilingualText>,
    pub before_during_after_notes: Vec<BilingualText>,
    pub explanation: BilingualText,
    pub safe_next_action: BilingualText,
    pub score: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EpisodeDiagnosticEvidence {
    pub what_happened: BilingualText,
    pub is_anomaly_confirmed: bool,
    pub freshness: TelemetryFreshness,
    pub primary_category: DiagnosticCandidateCategory,
    pub primary_strength: EvidenceStrength,
    pub status_summary: BilingualText,
    pub has_equally_plausible_tie: bool,
    pub ranked_candidates: Vec<DiagnosticCandidate>,
    pub matched_os_events: Vec<BilingualText>,
    pub hardware_comparisons: Vec<EpisodeHardwareDeltaItem>,
    pub missing_evidence: Vec<BilingualText>,
    pub sample_coverage_summary: BilingualText,
    pub safe_next_step: BilingualText,
    pub is_historical_limited: bool,
}

/// Per-category mutually exclusive breakdown of confirmed gameplay stutter causes
/// for the inline "Top Stutter Causes" summary strip directly underneath the FPS KPI cards.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StutterCauseBreakdownItem {
    pub category: DiagnosticCandidateCategory,
    pub episode_count: usize,
    pub pct_of_confirmed: f64,
    pub max_strength: EvidenceStrength,
    pub top_score: u16,
}

/// Computes the top `max_items` mutually exclusive primary cause categories across confirmed
/// gameplay stutter episodes (summing cleanly to 100%, prioritizing identified hardware/workload
/// causes ahead of `UnknownUndetermined`).
pub fn compute_top_stutter_causes(
    correlated_episodes: &[CorrelatedStutterEpisode],
    max_items: usize,
) -> Vec<StutterCauseBreakdownItem> {
    if max_items == 0 {
        return Vec::new();
    }
    let mut confirmed_total = 0usize;
    let mut buckets: Vec<(DiagnosticCandidateCategory, usize, EvidenceStrength, u16)> = Vec::new();
    for ep_corr in correlated_episodes {
        if !ep_corr
            .episode
            .classification
            .is_confirmed_gameplay_stutter()
        {
            continue;
        }
        confirmed_total += 1;
        let (cat, strn, score) = if let Some(ev) = &ep_corr.evidence {
            let top_score = ev
                .ranked_candidates
                .iter()
                .find(|c| c.category == ev.primary_category)
                .map(|c| c.score)
                .unwrap_or(0);
            (ev.primary_category, ev.primary_strength, top_score)
        } else {
            (
                DiagnosticCandidateCategory::UnknownUndetermined,
                EvidenceStrength::Insufficient,
                0,
            )
        };
        if let Some(slot) = buckets.iter_mut().find(|(c, _, _, _)| *c == cat) {
            slot.1 += 1;
            if strn > slot.2 {
                slot.2 = strn;
            }
            slot.3 = slot.3.max(score);
        } else {
            buckets.push((cat, 1, strn, score));
        }
    }
    if confirmed_total == 0 {
        return Vec::new();
    }
    buckets.sort_by(|a, b| {
        let a_known = a.0 != DiagnosticCandidateCategory::UnknownUndetermined;
        let b_known = b.0 != DiagnosticCandidateCategory::UnknownUndetermined;
        b_known
            .cmp(&a_known)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| b.3.cmp(&a.3))
    });
    buckets
        .into_iter()
        .take(max_items)
        .map(
            |(category, episode_count, max_strength, top_score)| StutterCauseBreakdownItem {
                category,
                episode_count,
                pct_of_confirmed: (episode_count as f64 / confirmed_total as f64) * 100.0,
                max_strength,
                top_score,
            },
        )
        .collect()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionStutterDiagnosisSummary {
    pub confirmed_anomaly_count: usize,
    pub non_gameplay_count: usize,
    pub isolated_spike_count: usize,
    #[serde(default)]
    pub episodes_capped: bool,
    #[serde(default)]
    pub spikes_capped: bool,
    pub worst_measured_frame_ms: f64,
    pub canonical_avg_fps: f64,
    pub canonical_low_1_pct_fps: Option<f64>,
    pub overall_verdict_title: BilingualText,
    pub dominant_correlation_category: DiagnosticCandidateCategory,
    pub dominant_evidence_strength: EvidenceStrength,
    pub has_equally_plausible_tie: bool,
    pub tied_categories: Vec<DiagnosticCandidateCategory>,
    pub healthy_gpu_bound_note: Option<BilingualText>,
    pub key_missing_telemetry: Vec<BilingualText>,
    pub recommended_next_investigation: BilingualText,
    pub telemetry_coverage_pct: f64,
    pub is_historical_limited: bool,
    pub evidence_status_phrase: BilingualText,
    /// Top 2–3 mutually exclusive primary cause categories across confirmed stutter episodes.
    #[serde(default)]
    pub top_cause_breakdown: Vec<StutterCauseBreakdownItem>,
    /// R6.5.5 Read-only attribution of heavy background processes (downloaders, patchers, CPU/RAM/GPU-recorder)
    /// detected during gameplay or correlated with stutter episodes.
    #[serde(default)]
    pub background_culprits: Vec<crate::diagnostics::game_perf::BackgroundCulpritFinding>,
}

impl SessionStutterDiagnosisSummary {
    /// Enriches `background_culprits` with session-wide telemetry frames (catching downloaders or
    /// heavy apps running during the game session even between individual stutter windows).
    pub fn with_session_frames_culprits(
        mut self,
        correlated_episodes: &[CorrelatedStutterEpisode],
        session_frames: &[crate::collectors::TelemetryFrame],
        identity: &crate::collectors::TrackedGameIdentity,
    ) -> Self {
        self.background_culprits =
            crate::diagnostics::game_perf::aggregate_session_background_culprits(
                correlated_episodes,
                session_frames,
                Some(identity),
            );
        self
    }
    /// Returns the status badge tone and text for the Stutter Diagnosis Summary header,
    /// guaranteeing that a zero-stutter session never displays a misleading "Strong correlation"
    /// warning badge.
    pub fn header_badge(&self, lang: Language) -> (EvidenceTone, &str) {
        if self.confirmed_anomaly_count == 0 {
            if self.evidence_status_phrase.en == "Insufficient evidence" {
                (
                    EvidenceTone::Neutral,
                    self.evidence_status_phrase.text(lang),
                )
            } else {
                (EvidenceTone::Ok, self.evidence_status_phrase.text(lang))
            }
        } else {
            (
                self.dominant_evidence_strength.tone(),
                self.dominant_evidence_strength.label(lang),
            )
        }
    }
}

/// Evaluates an individual clustered PresentMon episode with synchronized
/// Before / During / After hardware slices and nearby Windows fault events.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_episode_evidence(
    ep: &StutterEpisode,
    status: SpikeCorrelationStatus,
    before_status: TelemetryWindowStatus,
    during_status: TelemetryWindowStatus,
    after_status: TelemetryWindowStatus,
    before: Option<&TelemetrySliceMetrics>,
    during: Option<&TelemetrySliceMetrics>,
    after: Option<&TelemetrySliceMetrics>,
    estimated_unix_ms: Option<i64>,
    events: &[WindowsSystemEvent],
    is_historical_limited: bool,
) -> EpisodeDiagnosticEvidence {
    let is_anomaly_confirmed = matches!(
        ep.classification,
        StutterClassification::ConfirmedFocusedGameplayStutter
            | StutterClassification::SustainedFpsDegradation
    );
    let what_happened = build_what_happened(ep);
    let sample_coverage_summary = build_sample_coverage_summary(
        status,
        before_status,
        during_status,
        after_status,
        before,
        during,
        after,
    );
    let hardware_comparisons = build_hardware_comparisons(before, during, after);
    let (matched_event_refs, matched_os_events) =
        collect_matched_os_events(estimated_unix_ms, ep.duration_ms, events);
    let mut missing_evidence = collect_missing_evidence(
        status,
        during_status,
        before,
        during,
        after,
        is_historical_limited,
    );

    // Non-gameplay / steady frame-cap / loading-screen classifications take precedence (Category H)
    // so hardware components are never falsely blamed for Alt+Tab, loading freezes, or menu caps.
    if matches!(
        ep.classification,
        StutterClassification::FocusTransitionHitch
            | StutterClassification::BackgroundFpsCap
            | StutterClassification::StableLowFpsPacing
            | StutterClassification::LoadingOrSceneTransition
    ) {
        let cand = build_focus_cap_candidate(ep, &what_happened);
        return EpisodeDiagnosticEvidence {
            what_happened,
            is_anomaly_confirmed: false,
            freshness: determine_freshness(status, during),
            primary_category: DiagnosticCandidateCategory::FocusMenuLoadingOrFrameCap,
            primary_strength: EvidenceStrength::Strong,
            status_summary: BilingualText::new(
                "Window focus, background cap, or steady frame-cap pattern observed (no hardware fault indicated)",
                "تم رصد نمط تبديل نافذة أو سقف خلفية أو وتيرة ثابتة (لا يوجد مؤشر عطل عتادي)",
            ),
            has_equally_plausible_tie: false,
            ranked_candidates: vec![cand.clone()],
            matched_os_events,
            hardware_comparisons,
            missing_evidence,
            sample_coverage_summary,
            safe_next_step: cand.safe_next_action,
            is_historical_limited,
        };
    }

    let freshness = determine_freshness(status, during);
    let max_utilization_strength = max_strength_for_freshness(&freshness);

    if status != SpikeCorrelationStatus::MatchedTelemetry || during.is_none() {
        let unknown = build_undetermined_candidate(
            is_anomaly_confirmed,
            &freshness,
            &missing_evidence,
            &matched_event_refs,
        );
        let status_summary = if is_anomaly_confirmed {
            BilingualText::new(UNDETERMINED_ANOMALY_EN, UNDETERMINED_ANOMALY_AR)
        } else {
            BilingualText::new(
                "Insufficient evidence to confirm a hardware cause",
                "أدلة غير كافية لتأكيد سبب عتادي",
            )
        };
        return EpisodeDiagnosticEvidence {
            what_happened,
            is_anomaly_confirmed,
            freshness,
            primary_category: DiagnosticCandidateCategory::UnknownUndetermined,
            primary_strength: if matched_event_refs.is_empty() {
                EvidenceStrength::Insufficient
            } else {
                EvidenceStrength::Moderate
            },
            status_summary,
            has_equally_plausible_tie: false,
            ranked_candidates: vec![unknown.clone()],
            matched_os_events,
            hardware_comparisons,
            missing_evidence,
            sample_coverage_summary,
            safe_next_step: unknown.safe_next_action,
            is_historical_limited,
        };
    }

    let dur = during.expect("checked is_some above");
    let has_stale_fallback = matches!(
        freshness,
        TelemetryFreshness::StaleNearestFallback { distance_ms } if distance_ms > 3_500
    );

    let mut candidates: Vec<DiagnosticCandidate> = Vec::new();
    if !has_stale_fallback {
        if let Some(c) = eval_thermal_or_power(before, dur, after, max_utilization_strength) {
            candidates.push(c);
        }
        if let Some(c) = eval_cpu_or_thread(ep, before, dur, after, max_utilization_strength) {
            candidates.push(c);
        }
        if let Some(c) = eval_ram_and_commit(
            before,
            dur,
            after,
            &matched_event_refs,
            max_utilization_strength,
        ) {
            candidates.push(c);
        }
        if let Some(c) = eval_vram_capacity(before, dur, max_utilization_strength) {
            candidates.push(c);
        }
        if let Some(c) = eval_storage_io(
            before,
            dur,
            after,
            &matched_event_refs,
            max_utilization_strength,
        ) {
            candidates.push(c);
        }
        if let Some(c) = eval_gpu_rendering_pressure(
            ep,
            before,
            dur,
            after,
            &matched_event_refs,
            max_utilization_strength,
        ) {
            candidates.push(c);
        }
        if let Some(c) = eval_background_workload(before, dur, after, max_utilization_strength) {
            candidates.push(c);
        }
    }

    candidates.sort_by(|a, b| {
        b.strength
            .cmp(&a.strength)
            .then_with(|| b.score.cmp(&a.score))
    });

    append_candidate_missing_evidence(&mut missing_evidence, &candidates);

    if candidates.is_empty() {
        let unknown = build_undetermined_candidate(
            is_anomaly_confirmed,
            &freshness,
            &missing_evidence,
            &matched_event_refs,
        );
        let status_summary = if is_anomaly_confirmed {
            BilingualText::new(UNDETERMINED_ANOMALY_EN, UNDETERMINED_ANOMALY_AR)
        } else {
            BilingualText::new(
                "No hardware cause established from available telemetry",
                "لم يثبت وجود سبب عتادي من القياسات المتاحة",
            )
        };
        return EpisodeDiagnosticEvidence {
            what_happened,
            is_anomaly_confirmed,
            freshness,
            primary_category: DiagnosticCandidateCategory::UnknownUndetermined,
            primary_strength: EvidenceStrength::Insufficient,
            status_summary,
            has_equally_plausible_tie: false,
            ranked_candidates: vec![unknown.clone()],
            matched_os_events,
            hardware_comparisons,
            missing_evidence,
            sample_coverage_summary,
            safe_next_step: unknown.safe_next_action,
            is_historical_limited,
        };
    }

    let top = &candidates[0];
    let top_strength = top.strength;
    let top_score = top.score;
    let tied_count = candidates
        .iter()
        .filter(|c| c.strength == top_strength && top_score.saturating_sub(c.score) <= 10)
        .count();
    let has_tie = tied_count >= 2;

    let status_summary = if has_tie {
        let tied_names_en: Vec<&str> = candidates
            .iter()
            .take(tied_count)
            .map(|c| c.category.short_label(Language::English))
            .collect();
        let tied_names_ar: Vec<&str> = candidates
            .iter()
            .take(tied_count)
            .map(|c| c.category.short_label(Language::Arabic))
            .collect();
        BilingualText::new(
            format!(
                "Verified frame-time anomaly with multiple possible contributors: {}",
                tied_names_en.join(" / ")
            ),
            format!(
                "شذوذ زمن إطار موثق مع عدة عوامل مساهمة متقاربة: {}",
                tied_names_ar.join(" / ")
            ),
        )
    } else {
        let (phrase_en, phrase_ar) = top_strength.status_phrase();
        BilingualText::new(
            format!("{phrase_en}: {}", top.category.label(Language::English)),
            format!("{phrase_ar}: {}", top.category.label(Language::Arabic)),
        )
    };

    let safe_next_step = top.safe_next_action.clone();
    EpisodeDiagnosticEvidence {
        what_happened,
        is_anomaly_confirmed,
        freshness,
        primary_category: top.category,
        primary_strength: top_strength,
        status_summary,
        has_equally_plausible_tie: has_tie,
        ranked_candidates: candidates,
        matched_os_events,
        hardware_comparisons,
        missing_evidence,
        sample_coverage_summary,
        safe_next_step,
        is_historical_limited,
    }
}

/// Synthesizes session-wide V6.14 Stutter Diagnosis Summary from PresentMon stats,
/// all correlated episodes, and hardware telemetry aggregates.
pub fn build_session_stutter_diagnosis_summary(
    frame_sum: &FrameStatsSummary,
    correlated_episodes: &[CorrelatedStutterEpisode],
    hw: &GameTelemetryAggregates,
    is_historical_limited: bool,
) -> SessionStutterDiagnosisSummary {
    let confirmed_count = frame_sum.confirmed_focused_stutter_count;
    let non_gameplay_count = frame_sum.non_gameplay_episode_count();
    let gameplay_spike_count = frame_sum
        .spikes
        .iter()
        .filter(|s| !is_non_gameplay_spike(s, &frame_sum.stutter_episodes))
        .count();
    let isolated_spike_count = if confirmed_count == 0 {
        gameplay_spike_count
    } else {
        frame_sum.stutter_spike_count
    };
    let worst_ms = frame_sum.worst_frame_time_ms;
    let avg_fps = frame_sum.avg_fps;
    let low_1 = frame_sum.canonical_1_pct_low_fps();

    let mut matched_confirmed = 0usize;
    let mut confirmed_eps = 0usize;
    let mut category_counts: Vec<(DiagnosticCandidateCategory, usize, EvidenceStrength, u16)> =
        Vec::new();

    for ep_corr in correlated_episodes {
        if !ep_corr
            .episode
            .classification
            .is_confirmed_gameplay_stutter()
        {
            continue;
        }
        confirmed_eps += 1;
        if ep_corr.status == SpikeCorrelationStatus::MatchedTelemetry && ep_corr.during.is_some() {
            matched_confirmed += 1;
        }
        if let Some(ev) = &ep_corr.evidence {
            for cand in &ev.ranked_candidates {
                if cand.category == DiagnosticCandidateCategory::UnknownUndetermined {
                    continue;
                }
                if let Some(slot) = category_counts
                    .iter_mut()
                    .find(|(cat, _, _, _)| *cat == cand.category)
                {
                    slot.1 += 1;
                    if cand.strength > slot.2 {
                        slot.2 = cand.strength;
                    }
                    slot.3 = slot.3.max(cand.score);
                } else {
                    category_counts.push((cand.category, 1, cand.strength, cand.score));
                }
            }
        }
    }

    category_counts.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.3.cmp(&a.3))
    });

    let coverage_pct = if confirmed_eps > 0 {
        (matched_confirmed as f64 / confirmed_eps as f64) * 100.0
    } else if hw.sample_count > 0 {
        100.0
    } else {
        0.0
    };

    // Check smooth GPU-bound workload explicitly (Phase 3.A / Phase 9.1):
    // GPU at 90-100% with smooth pacing and safe temperature is healthy normal behavior.
    let gpu_smooth_bound = confirmed_count == 0
        && isolated_spike_count <= 2
        && hw.gpu_util_avg_pct.is_some_and(|u| u >= 90.0)
        && hw.gpu_temp_max_c.is_none_or(|t| t < 85);

    let healthy_gpu_bound_note = if gpu_smooth_bound {
        let u = hw.gpu_util_avg_pct.unwrap_or(0.0);
        Some(BilingualText::new(
            format!(
                "GPU averaged {u:.0}% utilization with smooth frame pacing — normal GPU-bound 3D rendering, not a hardware fault."
            ),
            format!(
                "بلغ متوسط استغلال GPU نسبة {u:.0}% مع سلاسة منتظمة في الإطارات — سلوك طبيعي للألعاب ثلاثية الأبعاد وليس خللاً بالعتاد."
            ),
        ))
    } else {
        None
    };

    let (
        dominant_category,
        dominant_strength,
        has_tie,
        tied_categories,
        overall_verdict_title,
        evidence_status_phrase,
        recommended_next_investigation,
    ) = if confirmed_count == 0 {
        if frame_sum.frame_count < 30 {
            (
                DiagnosticCandidateCategory::UnknownUndetermined,
                EvidenceStrength::Insufficient,
                false,
                Vec::new(),
                BilingualText::new(
                    "Capture >= 30 gameplay frames to evaluate stutter correlation",
                    "يلزم تسجيل 30 إطار لعب على الأقل لتقييم ارتباط التقطيع",
                ),
                BilingualText::new("Insufficient evidence", "أدلة غير كافية"),
                BilingualText::new(
                    "Keep PresentMon capture running for at least 30–60 seconds of active in-game play.",
                    "واصل تسجيل PresentMon لمدة 30–60 ثانية من اللعب الفعلي.",
                ),
            )
        } else if non_gameplay_count > 0
            || frame_sum.pacing_regime == FramePacingRegime::StableLowFpsCapOrLobby
        {
            (
                DiagnosticCandidateCategory::FocusMenuLoadingOrFrameCap,
                EvidenceStrength::Insufficient,
                false,
                Vec::new(),
                BilingualText::new(
                    "No confirmed gameplay stutters; observed variance occurred during Alt+Tab transitions, background caps, or steady frame limits",
                    "لا توجد نوبات تقطيع لعب مؤكدة؛ التذبذب المرصود ارتبط بتبديل النوافذ أو سقف الخلفية أو تحديد الإطارات",
                ),
                BilingualText::new("No hardware cause established", "لا يوجد سبب عتادي للقلق"),
                BilingualText::new(
                    "No hardware issue indicated. Exclude menus or Alt+Tab transitions via a Manual Gameplay Segment for focused verification.",
                    "لا يوجد مؤشر على خلل عتادي. يمكنك استخدام مقطع اللعب اليدوي لعزل وقت اللعب الفعلي عن القوائم.",
                ),
            )
        } else {
            let gpu_suffix_en = healthy_gpu_bound_note
                .as_ref()
                .map(|_| " Normal high GPU utilization (healthy 3D load).")
                .unwrap_or("");
            let gpu_suffix_ar = healthy_gpu_bound_note
                .as_ref()
                .map(|_| " استغلال GPU المرتفع طبيعي وصحي في الألعاب.")
                .unwrap_or("");
            (
                DiagnosticCandidateCategory::UnknownUndetermined,
                EvidenceStrength::Insufficient,
                false,
                Vec::new(),
                BilingualText::new(
                    format!("No confirmed gameplay stutters detected — frame pacing stayed steady.{gpu_suffix_en}"),
                    format!("لم تُرصد نوبات تقطيع مؤكدة — بقي زمن الإطار مستقراً.{gpu_suffix_ar}"),
                ),
                BilingualText::new("Normal & steady frame pacing", "انتظام سليم ومستقر"),
                BilingualText::new(
                    "No troubleshooting required. Keep this session as a clean baseline for future Comparisons.",
                    "لا يلزم أي إجراء؛ يمكنك حفظ هذه الجلسة كمرجع نظيف للمقارنات.",
                ),
            )
        }
    } else if let Some((top_cat, _, top_str, top_sc)) = category_counts.first().copied() {
        let tied: Vec<DiagnosticCandidateCategory> = category_counts
            .iter()
            .filter(|(_, _, st, sc)| *st == top_str && top_sc.saturating_sub(*sc) <= 10)
            .map(|(cat, _, _, _)| *cat)
            .collect();
        let is_tie = tied.len() >= 2;
        let title = if is_tie {
            let en_list: Vec<&str> = tied
                .iter()
                .map(|c| c.short_label(Language::English))
                .collect();
            let ar_list: Vec<&str> = tied
                .iter()
                .map(|c| c.short_label(Language::Arabic))
                .collect();
            BilingualText::new(
                format!(
                    "{confirmed_count} confirmed gameplay stutter(s) — equally plausible contributors: {}",
                    en_list.join(" / ")
                ),
                format!(
                    "{confirmed_count} نوبة تقطيع مؤكدة — مساهمون محتملون متقاربون: {}",
                    ar_list.join(" / ")
                ),
            )
        } else {
            BilingualText::new(
                format!(
                    "{confirmed_count} confirmed gameplay stutter(s) — top candidate: {}",
                    top_cat.label(Language::English)
                ),
                format!(
                    "{confirmed_count} نوبة تقطيع مؤكدة — أبرز مرشح مرتبط: {}",
                    top_cat.label(Language::Arabic)
                ),
            )
        };
        let (ph_en, ph_ar) = top_str.status_phrase();
        let next = correlated_episodes
            .iter()
            .filter(|c| c.episode.classification.is_confirmed_gameplay_stutter())
            .filter_map(|c| {
                let ev = c.evidence.as_ref()?;
                let peak = c.episode.peak_frame_time_ms.round().max(0.0) as u32;
                if let Some(cand) = ev
                    .ranked_candidates
                    .iter()
                    .find(|cand| cand.category == top_cat)
                {
                    return Some((cand.strength, cand.score, peak, cand.safe_next_action.clone()));
                }
                if ev.primary_category == top_cat {
                    return Some((ev.primary_strength, 0u16, peak, ev.safe_next_step.clone()));
                }
                None
            })
            .max_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)))
            .map(|(_, _, _, step)| step)
            .unwrap_or_else(|| {
                BilingualText::new(
                    "Inspect individual episodes below to compare Before/During/After telemetry deltas.",
                    "راجع تفاصيل النوبات أدناه لمقارنة قراءات العتاد قبل وأثناء وبعد كل نوبة.",
                )
            });
        (
            top_cat,
            top_str,
            is_tie,
            tied,
            title,
            BilingualText::new(ph_en, ph_ar),
            next,
        )
    } else {
        let next = if coverage_pct >= 80.0 && hw.gpu_util_avg_pct.is_some() {
            BilingualText::new(
                "Synchronized CPU, GPU, and RAM telemetry stayed within normal margins across confirmed stutters (suggesting game-engine, shader, or single-thread frame spikes); inspect individual episodes below and compare in-game shader/streaming settings.",
                "بقيت قياسات المعالج والبطاقة والذاكرة المتزامنة ضمن الحدود الطبيعية خلال النوبات المؤكدة (ما يرجّح تقطيع محرك اللعبة أو تجميع الشيدر أو عنق خيط واحد)؛ راجع النوبات الفردية أدناه وقارن إعدادات الشيدر/البث.",
            )
        } else if coverage_pct >= 80.0 {
            BilingualText::new(
                "Synchronized CPU/RAM telemetry stayed within normal margins while GPU sensors were unavailable in this capture; inspect individual episodes below or capture with GPU sensors enabled to rule out GPU bottlenecks.",
                "بقيت قياسات المعالج والرام المتزامنة ضمن الحدود الطبيعية مع عدم توفر مستشعر البطاقة في هذا التسجيل؛ راجع النوبات الفردية أو فعّل مستشعرات البطاقة لاستبعاد عنق GPU.",
            )
        } else {
            BilingualText::new(
                "Telemetry inside some stutter windows was missing or unaligned; inspect matched episodes below or keep capture running continuously during active gameplay.",
                "كانت بعض القياسات المتزامنة مفقودة أو غير محاذية؛ راجع النوبات المطابقة أدناه أو واصل التسجيل باستمرار أثناء اللعب الفعلي.",
            )
        };
        (
            DiagnosticCandidateCategory::UnknownUndetermined,
            EvidenceStrength::Insufficient,
            false,
            Vec::new(),
            BilingualText::new(
                format!("{confirmed_count} confirmed stutter(s): {UNDETERMINED_ANOMALY_EN}"),
                format!("{confirmed_count} نوبة تقطيع: {UNDETERMINED_ANOMALY_AR}"),
            ),
            BilingualText::new("Verified frame-time anomaly", "شذوذ زمن إطار موثق"),
            next,
        )
    };

    let mut key_missing_telemetry = Vec::new();
    if hw.sample_count == 0 {
        key_missing_telemetry.push(BilingualText::new(
            "No synchronized hardware telemetry frames were attached to this session.",
            "لم ترتبط أي عينات قياس عتاد بهذه الجلسة.",
        ));
    } else {
        if hw.cpu_temp_max_c.is_none() {
            key_missing_telemetry.push(BilingualText::new(
                "CPU temperature sensor unavailable (standard read-only user mode without kernel driver).",
                "مستشعر حرارة المعالج غير متاح (وضع القراءة القياسي دون تعريف نواة).",
            ));
        }
        if hw.gpu_util_avg_pct.is_none() {
            key_missing_telemetry.push(BilingualText::new(
                "GPU utilization/clock telemetry unavailable (Safe Mode active or non-NVML adapter).",
                "قياسات استغلال البطاقة وترددها غير متاحة (الوضع الآمن مفعل أو محول دون NVML).",
            ));
        }
    }
    if correlated_episodes
        .iter()
        .any(|c| c.evidence.as_ref().is_some_and(|e| e.is_historical_limited))
        || is_historical_limited
    {
        key_missing_telemetry.push(BilingualText::new(
            "Historical archive lacks newer V6.14 per-thread or paging counters; conclusions are bounded strictly to recorded data.",
            "الأرشيف التاريخي يفتقر لبعض عدادات V6.14 كالخيوط الفردية أو الترحيل؛ يقتصر التحليل على البيانات المسجلة فعلاً.",
        ));
    }
    if confirmed_count > 0 && coverage_pct < 99.0 && hw.sample_count > 0 {
        key_missing_telemetry.push(BilingualText::new(
            format!(
                "Telemetry window coverage: {coverage_pct:.0}% of confirmed episodes had matching hardware samples."
            ),
            format!(
                "نسبة تغطية قياسات العتاد: {coverage_pct:.0}% من النوبات المؤكدة احتوت على عينات متزامنة."
            ),
        ));
    }

    let background_culprits = crate::diagnostics::game_perf::aggregate_session_background_culprits(
        correlated_episodes,
        &[],
        None,
    );
    let top_cause_breakdown = compute_top_stutter_causes(correlated_episodes, 3);

    SessionStutterDiagnosisSummary {
        confirmed_anomaly_count: confirmed_count,
        non_gameplay_count,
        isolated_spike_count,
        episodes_capped: frame_sum.stutter_episodes_capped,
        spikes_capped: frame_sum.stutter_spikes_capped,
        worst_measured_frame_ms: worst_ms,
        canonical_avg_fps: avg_fps,
        canonical_low_1_pct_fps: low_1,
        overall_verdict_title,
        dominant_correlation_category: dominant_category,
        dominant_evidence_strength: dominant_strength,
        has_equally_plausible_tie: has_tie,
        tied_categories,
        healthy_gpu_bound_note,
        key_missing_telemetry,
        recommended_next_investigation,
        telemetry_coverage_pct: coverage_pct,
        is_historical_limited,
        evidence_status_phrase,
        top_cause_breakdown,
        background_culprits,
    }
}

/// Evaluates how much nearest-fallback staleness or window sparsity affects confidence.
fn determine_freshness(
    status: SpikeCorrelationStatus,
    during: Option<&TelemetrySliceMetrics>,
) -> TelemetryFreshness {
    if status != SpikeCorrelationStatus::MatchedTelemetry {
        return TelemetryFreshness::Unavailable;
    }
    let Some(m) = during else {
        return TelemetryFreshness::Unavailable;
    };
    if let Some(dist) = m.max_nearest_distance_ms {
        if dist > 1_500 {
            return TelemetryFreshness::StaleNearestFallback { distance_ms: dist };
        }
    }
    if m.sample_count <= 1 {
        TelemetryFreshness::LimitedSingleSample
    } else {
        TelemetryFreshness::ObservedSynchronous
    }
}

fn max_strength_for_freshness(freshness: &TelemetryFreshness) -> EvidenceStrength {
    match freshness {
        TelemetryFreshness::ObservedSynchronous => EvidenceStrength::Strong,
        TelemetryFreshness::EstimatedOrCachedRate => EvidenceStrength::Moderate,
        TelemetryFreshness::LimitedSingleSample => EvidenceStrength::Weak,
        TelemetryFreshness::StaleNearestFallback { distance_ms } => {
            if *distance_ms > 3_500 {
                EvidenceStrength::Insufficient
            } else {
                EvidenceStrength::Weak
            }
        }
        TelemetryFreshness::Unavailable => EvidenceStrength::Insufficient,
    }
}

fn clamp_strength(raw: EvidenceStrength, ceiling: EvidenceStrength) -> EvidenceStrength {
    if raw > ceiling {
        ceiling
    } else {
        raw
    }
}

fn build_what_happened(ep: &StutterEpisode) -> BilingualText {
    match ep.classification {
        StutterClassification::ConfirmedFocusedGameplayStutter => BilingualText::new(
            format!(
                "Verified focused gameplay stutter (#{}, t+{:.1}s, {:.0} ms duration): frame time jumped from {:.1} ms baseline ({:.0} FPS) to {:.1} ms ({:.0} FPS, -{:.0}%), with {} slow frames ({} verified dropped).",
                ep.episode_id,
                ep.start_time_s,
                ep.duration_ms,
                ep.local_baseline_ms,
                ep.local_baseline_fps,
                ep.peak_frame_time_ms,
                ep.min_fps_during_episode,
                ep.drop_ratio_pct,
                ep.slow_frame_count,
                ep.verified_dropped_frames,
            ),
            format!(
                "نوبة تقطيع لعب مؤكدة في المقدمة (#{}، عند t+{:.1}ث، المدة {:.0} ms): ارتفع زمن الإطار من خط أساس {:.1} ms ({:.0} FPS) إلى {:.1} ms ({:.0} FPS، هبوط {:.0}%) عبر {} إطارات بطيئة ({} مفقود مؤكد).",
                ep.episode_id,
                ep.start_time_s,
                ep.duration_ms,
                ep.local_baseline_ms,
                ep.local_baseline_fps,
                ep.peak_frame_time_ms,
                ep.min_fps_during_episode,
                ep.drop_ratio_pct,
                ep.slow_frame_count,
                ep.verified_dropped_frames,
            ),
        ),
        StutterClassification::SustainedFpsDegradation => BilingualText::new(
            format!(
                "Sustained FPS degradation (#{}, t+{:.1}s, {:.0} ms duration): pacing dropped from {:.0} FPS to {:.0} FPS (-{:.0}%, peak {:.1} ms) across {} slow frames while window stayed focused.",
                ep.episode_id,
                ep.start_time_s,
                ep.duration_ms,
                ep.local_baseline_fps,
                ep.min_fps_during_episode,
                ep.drop_ratio_pct,
                ep.peak_frame_time_ms,
                ep.slow_frame_count,
            ),
            format!(
                "هبوط مستمر في معدل الإطارات (#{}، عند t+{:.1}ث، المدة {:.0} ms): انخفضت الوتيرة من {:.0} إلى {:.0} FPS (-{:.0}%، ذروة {:.1} ms) عبر {} إطارات أثناء التركيز.",
                ep.episode_id,
                ep.start_time_s,
                ep.duration_ms,
                ep.local_baseline_fps,
                ep.min_fps_during_episode,
                ep.drop_ratio_pct,
                ep.peak_frame_time_ms,
                ep.slow_frame_count,
            ),
        ),
        _ => BilingualText::new(
            format!(
                "Measured {} at t+{:.1}s ({:.0} ms duration, {:.0} -> {:.0} FPS, peak {:.1} ms, focus: {}).",
                ep.classification.label(Language::English),
                ep.start_time_s,
                ep.duration_ms,
                ep.local_baseline_fps,
                ep.min_fps_during_episode,
                ep.peak_frame_time_ms,
                ep.focus_state.label(Language::English),
            ),
            format!(
                "رُصد {} عند t+{:.1}ث (المدة {:.0} ms، {:.0} -> {:.0} FPS، الذروة {:.1} ms، الحالة: {}).",
                ep.classification.label(Language::Arabic),
                ep.start_time_s,
                ep.duration_ms,
                ep.local_baseline_fps,
                ep.min_fps_during_episode,
                ep.peak_frame_time_ms,
                ep.focus_state.label(Language::Arabic),
            ),
        ),
    }
}

fn build_focus_cap_candidate(
    ep: &StutterEpisode,
    what_happened: &BilingualText,
) -> DiagnosticCandidate {
    let explanation = match ep.classification {
        StutterClassification::FocusTransitionHitch => BilingualText::new(
            "Frame spike occurred during or within the post-Alt+Tab transition cooldown window; excluded from gameplay hardware stutter statistics. Note: Win32 focus confirms window transition, not whether a menu or match was active.",
            "وقعت قفزة الإطار أثناء تبديل النوافذ (Alt+Tab) أو ضمن فترة التهدئة التالية له، وتم استبعادها من إحصاءات اللعب. ملاحظة: حالة التركيز تثبت تبديل النافذة وليس حالة اللعب داخل مباراة.",
        ),
        StutterClassification::BackgroundFpsCap => BilingualText::new(
            "The game window was unfocused/minimized in the background; engines and drivers intentionally throttle unfocused FPS to conserve GPU/CPU power.",
            "كانت نافذة اللعبة في الخلفية؛ تقوم معظم الألعاب والتعريفات بتقييد الإطارات عمداً في الخلفية لتقليل الاستهلاك.",
        ),
        StutterClassification::LoadingOrSceneTransition => BilingualText::new(
            "Isolated long freeze (>= 500 ms) consistent with a loading screen, level stream, or scene switch — excluded from active gameplay micro-stutter counts.",
            "تجمّد معزول طويل (>= 500 مللي ثانية) يتوافق مع شاشة تحميل أو انتقال مشهد — تم استبعاده من عدّاد التقطيع الفعلي أثناء اللعب.",
        ),
        _ => BilingualText::new(
            "Frame rate stepped smoothly into a consistent lower pacing band (typical of menus, loading screens, VSync, or an intentional FPS cap). Note: Win32 foreground status does not prove active gameplay versus a lobby/menu.",
            "انتقلت الإطارات بسلاسة إلى وتيرة ثابتة أقل (مثل القوائم أو شاشات التحميل أو سقف FPS). ملاحظة: كون النافذة في المقدمة لا يثبت اللعب الفعلي داخل مباراة مقابل القوائم.",
        ),
    };
    DiagnosticCandidate {
        category: DiagnosticCandidateCategory::FocusMenuLoadingOrFrameCap,
        strength: EvidenceStrength::Strong,
        title: BilingualText::new(
            DiagnosticCandidateCategory::FocusMenuLoadingOrFrameCap.label(Language::English),
            DiagnosticCandidateCategory::FocusMenuLoadingOrFrameCap.label(Language::Arabic),
        ),
        status_phrase: BilingualText::new(
            "Focus / frame-cap behavior (not hardware failure)",
            "سلوك تركيز أو سقف إطارات (ليس خللاً عتادياً)",
        ),
        supporting_observations: vec![what_happened.clone()],
        contradictory_or_absent: vec![BilingualText::new(
            "Win32 foreground state alone cannot separate menus/loading screens from active match rendering.",
            "حالة المقدمة في Win32 وحدها لا تفصل بين القوائم أو التحميل واللعب النشط.",
        )],
        before_during_after_notes: Vec::new(),
        explanation,
        safe_next_action: BilingualText::new(
            "Switch scope to 'Focused Gameplay Only' or record a Manual Gameplay Segment during active combat/movement without Alt+Tab.",
            "اختر نطاق 'اللعب النشط فقط' أو سجّل مقطع لعب يدوي أثناء اللعب الفعلي دون استخدام Alt+Tab.",
        ),
        score: 95,
    }
}

fn eval_gpu_rendering_pressure(
    _ep: &StutterEpisode,
    before: Option<&TelemetrySliceMetrics>,
    dur: &TelemetrySliceMetrics,
    after: Option<&TelemetrySliceMetrics>,
    os_events: &[&WindowsSystemEvent],
    ceiling: EvidenceStrength,
) -> Option<DiagnosticCandidate> {
    let has_tdr = os_events.iter().any(|e| {
        matches!(
            e.kind,
            EventKind::DisplayTimeout | EventKind::GpuDriverEvent
        )
    });
    let gpu_u = dur.gpu_util_pct;
    let before_u = before.and_then(|b| b.gpu_util_pct);
    let jump_to_sat = match (before_u, gpu_u) {
        (Some(bu), Some(du)) => du >= 94.0 && (du - bu) >= 8.0,
        _ => false,
    };
    let sustained_sat = gpu_u.is_some_and(|u| u >= 95.0);
    let power_surge = match (before.and_then(|b| b.gpu_power_w), dur.gpu_power_w) {
        (Some(bp), Some(dp)) => dp - bp >= 20.0 && dp >= 150.0,
        _ => false,
    };
    let clk_surge = match (before.and_then(|b| b.gpu_clock_mhz), dur.gpu_clock_mhz) {
        (Some(bc), Some(dc)) => dc >= bc.saturating_add(120),
        _ => false,
    };
    let after_drop = after
        .and_then(|a| a.gpu_util_pct)
        .is_some_and(|au| gpu_u.is_some_and(|du| du - au >= 8.0));

    if !has_tdr && !sustained_sat && !jump_to_sat {
        return None;
    }

    let mut obs = Vec::new();
    let mut contra = Vec::new();
    let mut bda = Vec::new();
    let mut raw_strength = EvidenceStrength::Weak;
    let mut score: u16 = 35;

    if has_tdr {
        raw_strength = EvidenceStrength::Strong;
        score += 45;
        obs.push(BilingualText::new(
            "Synchronized Windows display timeout (TDR) / GPU driver recovery event logged near this episode.",
            "رُصد حدث انقطاع عرض Windows (TDR) أو استعادة تعريف GPU متزامن مع النوبة.",
        ));
    }

    if let Some(u) = gpu_u {
        if jump_to_sat {
            raw_strength = raw_strength.max(EvidenceStrength::Moderate);
            score += 25;
            let bu = before_u.unwrap_or(u);
            obs.push(BilingualText::new(
                format!("GPU utilization surged from {bu:.0}% Before to {u:.0}% During the stutter window."),
                format!("ارتفع استغلال GPU من {bu:.0}% قبل النوبة إلى {u:.0}% أثناءها."),
            ));
        } else if sustained_sat {
            if power_surge || after_drop || clk_surge {
                raw_strength = raw_strength.max(EvidenceStrength::Moderate);
                score += 18;
            } else {
                raw_strength = raw_strength.max(EvidenceStrength::Weak);
                score += 12;
            }
            obs.push(BilingualText::new(
                format!("GPU utilization averaged {u:.0}% during the episode (near full rendering ceiling)."),
                format!("بلغ متوسط استغلال GPU نسبة {u:.0}% أثناء النوبة (قرب الحد الأقصى للرسم)."),
            ));
            contra.push(BilingualText::new(
                "Sustained 95–100% GPU utilization is often expected GPU-bound behavior; utilization saturation alone does not prove a GPU defect.",
                "وصول GPU إلى 95–100% باستمرار سلوك متوقع عند الاعتماد على البطاقة ولا يثبت وحده وجود عطل عتادي.",
            ));
        }
    }

    if power_surge {
        score += 10;
        obs.push(BilingualText::new(
            format!(
                "GPU board power climbed from {:.0}W Before to {:.0}W During the episode.",
                before.and_then(|b| b.gpu_power_w).unwrap_or(0.0),
                dur.gpu_power_w.unwrap_or(0.0)
            ),
            format!(
                "ارتفع سحب طاقة GPU من {:.0}W قبل النوبة إلى {:.0}W أثناءها.",
                before.and_then(|b| b.gpu_power_w).unwrap_or(0.0),
                dur.gpu_power_w.unwrap_or(0.0)
            ),
        ));
    }

    if let (Some(bc), Some(dc)) = (before.and_then(|b| b.gpu_clock_mhz), dur.gpu_clock_mhz) {
        bda.push(BilingualText::new(
            format!("GPU clock: {bc} MHz Before -> {dc} MHz During."),
            format!("تردد GPU: {bc} MHz قبل -> {dc} MHz أثناء."),
        ));
    }

    let strength = if has_tdr {
        raw_strength
    } else {
        clamp_strength(raw_strength, ceiling)
    };
    let (ph_en, ph_ar) = strength.status_phrase();
    Some(DiagnosticCandidate {
        category: DiagnosticCandidateCategory::GpuRenderingPressure,
        strength,
        title: BilingualText::new(
            DiagnosticCandidateCategory::GpuRenderingPressure.label(Language::English),
            DiagnosticCandidateCategory::GpuRenderingPressure.label(Language::Arabic),
        ),
        status_phrase: BilingualText::new(ph_en, ph_ar),
        supporting_observations: obs,
        contradictory_or_absent: contra,
        before_during_after_notes: bda,
        explanation: BilingualText::new(
            "Frame delivery experienced timing variance while GPU rendering demand reached high utilization. High GPU usage itself is normal unless paired with sharp frame-time spikes or driver resets.",
            "تذبذب زمن الإطار تزامن مع بلوغ ضغط المعالجة الرسومية مستوى مرتفعاً؛ استغلال البطاقة العالي طبيعي ما لم يترافق مع قفزات حادة أو إعادة ضبط للتعريف.",
        ),
        safe_next_action: BilingualText::new(
            "Test lowering one heavy shader/ray-tracing or resolution scale setting temporarily, and monitor whether spikes subside.",
            "جرّب خفض إعداد رسومي ثقيل (مثل تتبع الأشعة أو دقة العرض) مؤقتاً لملاحظة ما إذا كانت النوبات تختفي.",
        ),
        score,
    })
}

fn eval_cpu_or_thread(
    _ep: &StutterEpisode,
    before: Option<&TelemetrySliceMetrics>,
    dur: &TelemetrySliceMetrics,
    after: Option<&TelemetrySliceMetrics>,
    ceiling: EvidenceStrength,
) -> Option<DiagnosticCandidate> {
    let peak_t = dur.cpu_peak_thread_pct;
    let single_thread_sat = peak_t.is_some_and(|t| t >= 88.0);
    let agg_high = dur.cpu_avg_pct >= 85.0 || dur.cpu_max_pct >= 93.0;
    let game_cpu_high = dur.game_cpu_pct.is_some_and(|g| g >= 65.0);

    if !single_thread_sat && !agg_high && !game_cpu_high {
        return None;
    }

    let mut obs = Vec::new();
    let mut contra = Vec::new();
    let mut bda = Vec::new();
    let mut score: u16 = 40;
    let mut raw_strength = EvidenceStrength::Moderate;

    if let Some(pt) = peak_t {
        if pt >= 88.0 && dur.cpu_avg_pct < 65.0 {
            score += 30;
            obs.push(BilingualText::new(
                format!(
                    "Single-logical-thread saturation ({pt:.0}% peak thread) while aggregate CPU stayed low ({:.1}% avg across {} threads).",
                    dur.cpu_avg_pct,
                    dur.cpu_thread_count.unwrap_or(0)
                ),
                format!(
                    "تشبع خيط منطقي منفرد (ذروة {pt:.0}%) رغم بقاء إجمالي المعالج منخفضاً (متوسط {:.1}% عبر {} خيطاً).",
                    dur.cpu_avg_pct,
                    dur.cpu_thread_count.unwrap_or(0)
                ),
            ));
        } else if pt >= 88.0 {
            score += 20;
            obs.push(BilingualText::new(
                format!(
                    "Peak logical thread reached {pt:.0}% (aggregate CPU {:.1}%).",
                    dur.cpu_avg_pct
                ),
                format!(
                    "بلغ أعلى خيط منطقي {pt:.0}% (المعالج الكلي {:.1}%).",
                    dur.cpu_avg_pct
                ),
            ));
        }
    }

    if agg_high {
        score += 15;
        obs.push(BilingualText::new(
            format!(
                "Aggregate CPU load reached {:.1}% avg / {:.1}% max.",
                dur.cpu_avg_pct, dur.cpu_max_pct
            ),
            format!(
                "بلغ حمل المعالج الكلي متوسط {:.1}% / أقصى {:.1}%.",
                dur.cpu_avg_pct, dur.cpu_max_pct
            ),
        ));
    }

    if let Some(gc) = dur.game_cpu_pct {
        score += 10;
        obs.push(BilingualText::new(
            format!("Game process CPU consumption measured {gc:.1}% (sampled on process polling interval)."),
            format!("استهلاك عملية اللعبة للمعالج بلغ {gc:.1}% (ضمن وتيرة فحص العمليات)."),
        ));
    } else {
        raw_strength = raw_strength.min(EvidenceStrength::Moderate);
        contra.push(BilingualText::new(
            "Per-process CPU counter for the game was not aligned in this short window; logical thread saturation could include background tasks.",
            "لم تتزامن عينة استهلاك عملية اللعبة تحديداً؛ قد يتضمن ضغط الخيط مهام خلفية.",
        ));
    }

    if let Some(gu) = dur.gpu_util_pct {
        if gu < 88.0 {
            score += 15;
            obs.push(BilingualText::new(
                format!("GPU had headroom ({gu:.0}% utilization), consistent with CPU-side pacing limitation."),
                format!("توفّر هامش فارغ بالبطاقة ({gu:.0}%) مما يتسق مع قيد من جهة المعالج."),
            ));
        } else {
            raw_strength = EvidenceStrength::Moderate;
        }
    }

    if let (Some(bp), Some(dp)) = (
        before.and_then(|b| b.cpu_peak_thread_pct),
        dur.cpu_peak_thread_pct,
    ) {
        let ap_txt = after
            .and_then(|a| a.cpu_peak_thread_pct)
            .map(|v| format!("{v:.0}%"))
            .unwrap_or_else(|| "N/A".to_owned());
        bda.push(BilingualText::new(
            format!("Peak thread: {bp:.0}% Before -> {dp:.0}% During -> {ap_txt} After."),
            format!("أعلى خيط: {bp:.0}% قبل -> {dp:.0}% أثناء -> {ap_txt} بعد."),
        ));
        if dp - bp >= 12.0 && dur.sample_count >= 3 {
            raw_strength = EvidenceStrength::Strong;
            score += 15;
        }
    }

    // Never claim confirmed game main-thread bottleneck from per-core utilization alone.
    contra.push(BilingualText::new(
        "OS telemetry observes per-logical-core usage without kernel ETW thread call stacks; this identifies a logical-thread bottleneck candidate without proving it was exclusively the game render/main thread.",
        "القياسات تراقب النوى المنطقية دون تتبع حزم ETW لكل خيط؛ لذا تُعد مرشح قيد خيوط دون الجزم بأنها الخيط الرئيسي للعبة حصراً.",
    ));

    let strength = clamp_strength(raw_strength, ceiling);
    let (ph_en, ph_ar) = strength.status_phrase();
    Some(DiagnosticCandidate {
        category: DiagnosticCandidateCategory::CpuOrMainThreadLimitation,
        strength,
        title: BilingualText::new(
            DiagnosticCandidateCategory::CpuOrMainThreadLimitation.label(Language::English),
            DiagnosticCandidateCategory::CpuOrMainThreadLimitation.label(Language::Arabic),
        ),
        status_phrase: BilingualText::new(ph_en, ph_ar),
        supporting_observations: obs,
        contradictory_or_absent: contra,
        before_during_after_notes: bda,
        explanation: BilingualText::new(
            "At least one CPU thread or aggregate CPU scheduling capacity saturated during the stutter window, leaving insufficient headroom for frame submission.",
            "تشبّع خيط معالجة منفرد أو السعة الكلية للمعالج أثناء النوبة مما قلل هامش إرسال الإطارات.",
        ),
        safe_next_action: BilingualText::new(
            "Check Running Processes for concurrent CPU spikes and test reducing CPU-heavy game settings (crowd density, physics, draw distance).",
            "تحقق من البرامج الجارية لأي قفزات معالج مرافقة وجرّب خفض إعدادات المعالج الثقيلة مثل الحشود أو الفيزياء.",
        ),
        score,
    })
}

fn eval_ram_and_commit(
    before: Option<&TelemetrySliceMetrics>,
    dur: &TelemetrySliceMetrics,
    after: Option<&TelemetrySliceMetrics>,
    os_events: &[&WindowsSystemEvent],
    ceiling: EvidenceStrength,
) -> Option<DiagnosticCandidate> {
    let has_resource_exhaust = os_events
        .iter()
        .any(|e| e.kind == EventKind::ResourceExhaustion);
    let ram_high = dur.ram_pct >= 88.0;
    let low_avail_ram = dur.ram_available_mb.is_some_and(|a| a <= 1_536);
    let commit_high = dur.commit_pct.is_some_and(|c| c >= 88.0);
    let paging_high = dur.page_faults_per_sec.is_some_and(|p| p >= 80.0);
    let commit_surge = match (before.and_then(|b| b.commit_pct), dur.commit_pct) {
        (Some(bc), Some(dc)) => dc - bc >= 5.0 && dc >= 82.0,
        _ => false,
    };

    // Guard against Phase 3.C / 9.5 false positive:
    // High RAM% (>90%) WITHOUT corroborating commit pressure, low available RAM,
    // verified paging counter, commit surge, or Windows ResourceExhaustion MUST NOT
    // be elevated as a confirmed/supported RAM stutter cause.
    let corroborated = has_resource_exhaust
        || commit_high
        || paging_high
        || commit_surge
        || (low_avail_ram && dur.ram_pct >= 92.0);
    if !ram_high && !commit_high && !has_resource_exhaust {
        return None;
    }
    if !corroborated {
        // Return NO hardware RAM stutter blame (keep Phase 9.5 honest: normal Windows
        // working-set/standby caching without paging/commit evidence is not proven stutter).
        return None;
    }

    let mut obs = Vec::new();
    let mut contra = Vec::new();
    let mut bda = Vec::new();
    let mut score: u16 = 45;
    let mut raw_strength = EvidenceStrength::Moderate;

    if has_resource_exhaust {
        raw_strength = EvidenceStrength::Strong;
        score += 35;
        obs.push(BilingualText::new(
            "Windows Resource Exhaustion event logged around this episode window.",
            "رُصد حدث استنزاف ذاكرة (Resource Exhaustion) في سجل Windows قرب هذه النوبة.",
        ));
    }
    if let Some(av) = dur.ram_available_mb {
        obs.push(BilingualText::new(
            format!(
                "Physical RAM reached {:.0}% used (only {av} MB free available).",
                dur.ram_pct
            ),
            format!(
                "وصلت الذاكرة الفعلية إلى {:.0}% ({av} MB متاح فقط).",
                dur.ram_pct
            ),
        ));
    } else {
        obs.push(BilingualText::new(
            format!(
                "Physical RAM usage averaged {:.0}% during the episode.",
                dur.ram_pct
            ),
            format!(
                "بلغ استغلال الذاكرة الفعلية {:.0}% أثناء النوبة.",
                dur.ram_pct
            ),
        ));
    }
    if let Some(cp) = dur.commit_pct {
        score += 15;
        obs.push(BilingualText::new(
            format!("System virtual commit charge reached {cp:.0}%."),
            format!("بلغ الالتزام الافتراضي للنظام {cp:.0}%."),
        ));
        if cp >= 93.0 && low_avail_ram && dur.sample_count >= 3 {
            raw_strength = EvidenceStrength::Strong;
            score += 15;
        }
    }
    if let Some(pf) = dur.page_faults_per_sec {
        score += 15;
        obs.push(BilingualText::new(
            format!("Measured page read/fault activity: {pf:.1}/s."),
            format!("نشاط أخطاء/قراءة الصفحات المقاس: {pf:.1}/ث."),
        ));
    } else {
        contra.push(BilingualText::new(
            "Hard page-reads/sec PDH counter is unavailable here; commit & low free physical RAM support pressure without confirming exact page-in stall duration.",
            "عداد قراءة الصفحات الصلبة غير متاح؛ ضغط الالتزام ونقص الذاكرة الحرة يرجحان الضغط دون قياس زمن الترحيل بدقة.",
        ));
    }
    if let (Some(gw), Some(gp)) = (dur.game_ws_mb, dur.game_private_mb) {
        obs.push(BilingualText::new(
            format!("Game process memory: {gw} MB working set / {gp} MB private commit (allocated footprint != memory leak)."),
            format!("ذاكرة اللعبة: {gw} MB مجموعة عمل / {gp} MB التزام خاص (الذاكرة المخصصة لا تعني بالضرورة تسرباً)."),
        ));
    }
    if let (Some(br), Some(ac)) = (before.map(|b| b.ram_pct), after.map(|a| a.ram_pct)) {
        bda.push(BilingualText::new(
            format!(
                "RAM: {br:.0}% Before -> {:.0}% During -> {ac:.0}% After.",
                dur.ram_pct
            ),
            format!(
                "الرام: {br:.0}% قبل -> {:.0}% أثناء -> {ac:.0}% بعد.",
                dur.ram_pct
            ),
        ));
    }

    let strength = clamp_strength(raw_strength, ceiling);
    let (ph_en, ph_ar) = strength.status_phrase();
    Some(DiagnosticCandidate {
        category: DiagnosticCandidateCategory::PhysicalRamAndCommitPressure,
        strength,
        title: BilingualText::new(
            DiagnosticCandidateCategory::PhysicalRamAndCommitPressure.label(Language::English),
            DiagnosticCandidateCategory::PhysicalRamAndCommitPressure.label(Language::Arabic),
        ),
        status_phrase: BilingualText::new(ph_en, ph_ar),
        supporting_observations: obs,
        contradictory_or_absent: contra,
        before_during_after_notes: bda,
        explanation: BilingualText::new(
            "Physical memory exhaustion combined with elevated virtual commit charge or paging signals increases the likelihood of OS page-ins pausing game frames.",
            "تزامن ضغط الذاكرة الفعلية مع ارتفاع الالتزام الافتراضي يرجح حدوث توقفات مؤقتة لترحيل الصفحات.",
        ),
        safe_next_action: BilingualText::new(
            "Inspect high-memory background processes alongside the game and test re-running with unnecessary background apps closed.",
            "راجع التطبيقات عالية الاستهلاك للذاكرة المرافقة للعبة وأعد الاختبار بعد إغلاق البرامج غير الضرورية.",
        ),
        score,
    })
}

fn eval_vram_capacity(
    before: Option<&TelemetrySliceMetrics>,
    dur: &TelemetrySliceMetrics,
    ceiling: EvidenceStrength,
) -> Option<DiagnosticCandidate> {
    let (used, total) = match (dur.vram_used_mb, dur.vram_total_mb) {
        (Some(u), Some(t)) if t > 0 => (u, t),
        _ => return None,
    };
    let vram_pct = (used as f64 / total as f64) * 100.0;
    // Normal texture pre-allocation/caching frequently reaches 80-89% without issues.
    if vram_pct < 90.0 {
        return None;
    }

    let before_pct = before.and_then(|b| match (b.vram_used_mb, b.vram_total_mb) {
        (Some(u), Some(t)) if t > 0 => Some((u as f64 / t as f64) * 100.0),
        _ => None,
    });
    let jumped = before_pct.is_some_and(|bp| vram_pct - bp >= 4.0);
    let raw_strength = if vram_pct >= 96.0 && jumped {
        EvidenceStrength::Moderate
    } else {
        EvidenceStrength::Weak
    };
    let strength = clamp_strength(raw_strength, ceiling);
    let (ph_en, ph_ar) = strength.status_phrase();

    let mut obs = vec![BilingualText::new(
        format!("Dedicated VRAM allocation reached {used} / {total} MB ({vram_pct:.0}%)."),
        format!("بلغ تخصيص VRAM المخصصة {used} / {total} MB ({vram_pct:.0}%)."),
    )];
    if jumped {
        obs.push(BilingualText::new(
            format!(
                "VRAM allocation climbed from {:.0}% Before to {vram_pct:.0}% During the stutter.",
                before_pct.unwrap_or(vram_pct)
            ),
            format!(
                "ارتفع تخصيص VRAM من {:.0}% قبل النوبة إلى {vram_pct:.0}% أثناءها.",
                before_pct.unwrap_or(vram_pct)
            ),
        ));
    }

    Some(DiagnosticCandidate {
        category: DiagnosticCandidateCategory::VramCapacityPressure,
        strength,
        title: BilingualText::new(
            DiagnosticCandidateCategory::VramCapacityPressure.label(Language::English),
            DiagnosticCandidateCategory::VramCapacityPressure.label(Language::Arabic),
        ),
        status_phrase: BilingualText::new(ph_en, ph_ar),
        supporting_observations: obs,
        contradictory_or_absent: vec![BilingualText::new(
            "NVML reports allocated VRAM total only; DXGI/D3D12 residency eviction and PCIe page-in counters are unavailable, so intentional texture pre-caching cannot be separated from active VRAM thrashing.",
            "تقيس NVML إجمالي VRAM المخصصة فقط دون عدادات الطرد الفعلي (Eviction)، لذا لا يمكن فصل التخزين المؤقت الطبيعي عن نقص السعة الحقيقي.",
        )],
        before_during_after_notes: Vec::new(),
        explanation: BilingualText::new(
            "Dedicated GPU video memory allocation is near capacity. Without eviction telemetry this remains a possible texture-streaming contributor rather than proof of VRAM shortage.",
            "امتلاء ذاكرة الفيديو قريب من الحد الأقصى؛ في غياب عدادات الإخلاء يُعد مساهماً محتملاً لتدفق الخامات وليس دليلاً قاطعاً.",
        ),
        safe_next_action: BilingualText::new(
            "Test lowering Texture Quality or Texture Streaming Pool size by one step to see if asset-streaming hitches disappear.",
            "جرّب خفض جودة الخامات درجة واحدة لمعرفة ما إذا كانت قفزات التحميل تتوقف.",
        ),
        score: if jumped { 55 } else { 35 },
    })
}

fn eval_storage_io(
    before: Option<&TelemetrySliceMetrics>,
    dur: &TelemetrySliceMetrics,
    _after: Option<&TelemetrySliceMetrics>,
    os_events: &[&WindowsSystemEvent],
    ceiling: EvidenceStrength,
) -> Option<DiagnosticCandidate> {
    let has_storage_event = os_events
        .iter()
        .any(|e| matches!(e.kind, EventKind::StorageStall | EventKind::StorageError));
    let latency_ms = dur.disk_avg_response_ms;
    let queue_len = dur.disk_queue_length;
    let high_latency = latency_ms.is_some_and(|ms| ms >= 20.0);
    let elevated_latency =
        latency_ms.is_some_and(|ms| ms >= 10.0) || queue_len.is_some_and(|q| q >= 3.0);
    let total_mbps = dur.disk_read_mbps + dur.disk_write_mbps;
    let before_mbps = before.map(|b| b.disk_read_mbps + b.disk_write_mbps);
    let burst_vs_before =
        before_mbps.is_some_and(|bm| total_mbps >= 120.0 && total_mbps >= bm * 3.0);
    let heavy_burst = total_mbps >= 200.0;
    let ext_disk_mbps =
        dur.external_disk_leader_read_kbps
            .unwrap_or(0)
            .saturating_add(dur.external_disk_leader_write_kbps.unwrap_or(0)) as f64
            / 1024.0;
    let ext_disk_downloader = dur.external_disk_leader_name.as_deref().is_some_and(|n| {
        crate::diagnostics::game_perf::is_known_downloader_or_updater_process(n)
            && ext_disk_mbps >= 5.0
    });
    let ext_disk_heavy = dur.external_disk_leader_name.is_some() && ext_disk_mbps >= 25.0;

    if !has_storage_event
        && !high_latency
        && !elevated_latency
        && !burst_vs_before
        && !heavy_burst
        && !ext_disk_downloader
        && !ext_disk_heavy
    {
        return None;
    }

    let raw_strength = if has_storage_event || high_latency {
        EvidenceStrength::Strong
    } else if elevated_latency {
        EvidenceStrength::Moderate
    } else {
        // Without physical disk queue depth / latency or a Windows StorageStall event,
        // throughput (MB/s) alone never promotes above Weak!
        EvidenceStrength::Weak
    };
    let strength = if has_storage_event {
        raw_strength
    } else {
        clamp_strength(raw_strength, ceiling)
    };
    let (ph_en, ph_ar) = strength.status_phrase();

    let mut obs = Vec::new();
    if has_storage_event {
        obs.push(BilingualText::new(
            "Windows logged a StorageStall or StorageError event near this episode window.",
            "سجّل نظام Windows حدث تعثر أو خطأ تخزين (StorageStall/Error) متزامناً مع النوبة.",
        ));
    }
    if let Some(lat) = latency_ms {
        let q_note = queue_len
            .map(|q| format!(" · Queue {q:.1}"))
            .unwrap_or_default();
        obs.push(BilingualText::new(
            format!("Measured physical disk response time (PDH): {lat:.1} ms/transfer{q_note}."),
            format!("زمن استجابة القرص الفعلي المقاس (PDH): {lat:.1} ms{q_note}."),
        ));
    }
    obs.push(BilingualText::new(
        format!(
            "Observed process-aggregated disk throughput: Read {:.1} MB/s + Write {:.1} MB/s.",
            dur.disk_read_mbps, dur.disk_write_mbps
        ),
        format!(
            "معدل القرص المقاس عبر العمليات: قراءة {:.1} MB/s + كتابة {:.1} MB/s.",
            dur.disk_read_mbps, dur.disk_write_mbps
        ),
    ));
    if let (Some(gr), Some(gw)) = (dur.game_disk_read_kbps, dur.game_disk_write_kbps) {
        obs.push(BilingualText::new(
            format!("Game process I/O rate: R {gr} KB/s / W {gw} KB/s."),
            format!("معدل إدخال/إخراج عملية اللعبة: قراءة {gr} KB/s / كتابة {gw} KB/s."),
        ));
    }
    if let Some(ref ext_name) = dur.external_disk_leader_name {
        if ext_disk_downloader || ext_disk_heavy {
            let ext_pid = dur.external_disk_leader_pid.unwrap_or(0);
            obs.push(BilingualText::new(
                format!(
                    "High background download/disk activity: {ext_name} (PID {ext_pid}) at {ext_disk_mbps:.1} MB/s."
                ),
                format!(
                    "نشاط تحميل/قرص مرتفع في الخلفية: \u{2066}{ext_name}\u{2069} (PID {ext_pid}) بمعدل \u{2066}{ext_disk_mbps:.1} MB/s\u{2069}."
                ),
            ));
        }
    }

    let mut absent_notes = Vec::new();
    if latency_ms.is_none() {
        absent_notes.push(BilingualText::new(
            "Physical disk response latency (PDH) was unavailable in this slice; high throughput (MB/s) alone does not prove SSD latency.",
            "زمن استجابة القرص (PDH) غير متاح في هذه الشريحة؛ ارتفاع معدل النقل (MB/s) وحده لا يثبت بطء SSD.",
        ));
    } else if !high_latency && !elevated_latency {
        absent_notes.push(BilingualText::new(
            "Measured disk latency stayed low despite high MB/s throughput, suggesting asset streaming rather than a stalled SSD.",
            "بقي زمن استجابة القرص منخفضاً رغم ارتفاع النقل (MB/s)، ما يرجح تحميل أصول طبيعي وليس تعثر القرص.",
        ));
    }

    Some(DiagnosticCandidate {
        category: DiagnosticCandidateCategory::StorageIoCorrelation,
        strength,
        title: BilingualText::new(
            DiagnosticCandidateCategory::StorageIoCorrelation.label(Language::English),
            DiagnosticCandidateCategory::StorageIoCorrelation.label(Language::Arabic),
        ),
        status_phrase: BilingualText::new(ph_en, ph_ar),
        supporting_observations: obs,
        contradictory_or_absent: absent_notes,
        before_during_after_notes: before_mbps
            .map(|bm| {
                vec![BilingualText::new(
                    format!("Total disk R+W: {bm:.1} MB/s Before -> {total_mbps:.1} MB/s During."),
                    format!("إجمالي نقل القرص: {bm:.1} MB/s قبل -> {total_mbps:.1} MB/s أثناء."),
                )]
            })
            .unwrap_or_default(),
        explanation: BilingualText::new(
            if has_storage_event || high_latency {
                "Windows storage stall events or elevated PDH disk response latency coincided directly with the frame-time hitch."
            } else {
                "Heavy storage read/write activity coincided with the window (likely level streaming or background download); throughput correlation alone cannot confirm physical disk latency."
            },
            if has_storage_event || high_latency {
                "تزامن ارتفاع زمن استجابة القرص (PDH) أو أحداث تعثر التخزين مباشرة مع قفزة زمن الإطار."
            } else {
                "تزامن نشاط قرص مرتفع مع النوبة (مثل تحميل مراحل أو تنزيل بالخلفية)؛ معدل النقل وحده لا يؤكد بطء استجابة القرص."
            },
        ),
        safe_next_action: BilingualText::new(
            "Pause background game updates/launchers or shader downloads and inspect Storage Health (SMART) if disk latency (>20 ms) or OS stall events appear.",
            "أوقف التحديثات أو التنزيلات في الخلفية مؤقتاً وافحص تبويب صحة التخزين (SMART) إذا ارتفع زمن الاستجابة (>20 ms) أو ظهرت أحداث تعثر القرص.",
        ),
        score: if has_storage_event {
            82
        } else if high_latency {
            74
        } else if elevated_latency {
            48
        } else {
            28
        },
    })
}

fn eval_thermal_or_power(
    before: Option<&TelemetrySliceMetrics>,
    dur: &TelemetrySliceMetrics,
    _after: Option<&TelemetrySliceMetrics>,
    ceiling: EvidenceStrength,
) -> Option<DiagnosticCandidate> {
    let gpu_temp = dur.gpu_temp_c;
    let cpu_temp = dur.cpu_temp_c;
    let gpu_hot = gpu_temp.is_some_and(|t| t >= 83.0);
    let gpu_limit = gpu_temp.is_some_and(|t| t >= 89.0);
    let cpu_hot = cpu_temp.is_some_and(|t| t >= 88.0);
    let gpu_clk_drop = match (before.and_then(|b| b.gpu_clock_mhz), dur.gpu_clock_mhz) {
        (Some(bc), Some(dc)) if bc > 300 => ((bc.saturating_sub(dc)) as f64 / bc as f64) >= 0.08,
        _ => false,
    };
    let cpu_clk_drop = match (
        before.and_then(|b| b.cpu_freq_avg_mhz),
        dur.cpu_freq_avg_mhz,
    ) {
        (Some(bf), Some(df)) if bf > 800 => ((bf.saturating_sub(df)) as f64 / bf as f64) >= 0.10,
        _ => false,
    };
    let gpu_pwr_drop = match (before.and_then(|b| b.gpu_power_w), dur.gpu_power_w) {
        (Some(bp), Some(dp)) if bp >= 60.0 => (bp - dp) / bp >= 0.15,
        _ => false,
    };

    if !gpu_hot && !cpu_hot {
        return None;
    }

    let corroborated_throttle =
        (gpu_hot && (gpu_clk_drop || gpu_pwr_drop)) || (cpu_hot && cpu_clk_drop);
    let raw_strength = if (gpu_limit || cpu_hot) && corroborated_throttle && dur.sample_count >= 2 {
        EvidenceStrength::Strong
    } else if corroborated_throttle {
        EvidenceStrength::Moderate
    } else {
        // Phase 3.F: Do not infer active throttling from temperature alone without clock/power drop!
        EvidenceStrength::Weak
    };
    let strength = clamp_strength(raw_strength, ceiling);
    let (ph_en, ph_ar) = strength.status_phrase();

    let mut obs = Vec::new();
    let mut contra = Vec::new();
    if let Some(gt) = gpu_temp {
        obs.push(BilingualText::new(
            format!("GPU temperature averaged {gt:.0}°C during the episode."),
            format!("بلغت حرارة البطاقة الرسومية {gt:.0}°C أثناء النوبة."),
        ));
    }
    if let Some(ct) = cpu_temp {
        obs.push(BilingualText::new(
            format!("CPU temperature averaged {ct:.0}°C during the episode."),
            format!("بلغت حرارة المعالج {ct:.0}°C أثناء النوبة."),
        ));
    }
    if gpu_clk_drop {
        obs.push(BilingualText::new(
            format!(
                "GPU core clock dropped from {} MHz Before to {} MHz During.",
                before.and_then(|b| b.gpu_clock_mhz).unwrap_or(0),
                dur.gpu_clock_mhz.unwrap_or(0)
            ),
            format!(
                "انخفض تردد GPU من {} MHz قبل إلى {} MHz أثناء النوبة.",
                before.and_then(|b| b.gpu_clock_mhz).unwrap_or(0),
                dur.gpu_clock_mhz.unwrap_or(0)
            ),
        ));
    } else if gpu_hot && !cpu_clk_drop {
        contra.push(BilingualText::new(
            "Elevated temperature without observed core clock pullback or hardware throttle-reason flag; cannot confirm active thermal throttling.",
            "ارتفعت الحرارة دون هبوط مقاس في التردد أو علم خفض مباشر؛ لا يمكن تأكيد حدوث خفض تردد حراري فعلي.",
        ));
    }

    Some(DiagnosticCandidate {
        category: DiagnosticCandidateCategory::ThermalOrPowerLimitation,
        strength,
        title: BilingualText::new(
            DiagnosticCandidateCategory::ThermalOrPowerLimitation.label(Language::English),
            DiagnosticCandidateCategory::ThermalOrPowerLimitation.label(Language::Arabic),
        ),
        status_phrase: BilingualText::new(ph_en, ph_ar),
        supporting_observations: obs,
        contradictory_or_absent: contra,
        before_during_after_notes: Vec::new(),
        explanation: BilingualText::new(
            if corroborated_throttle {
                "Elevated temperature coincided with clock or power reduction during the stutter episode."
            } else {
                "Temperature approached warm limits, though no clock drop was directly captured in this window."
            },
            if corroborated_throttle {
                "تزامن ارتفاع الحرارة مع انخفاض في التردد أو استهلاك الطاقة أثناء نوبة التقطيع."
            } else {
                "اقتربت الحرارة من الحدود الدافئة دون رصد هبوط مباشر في التردد ضمن هذه النافذة."
            },
        ),
        safe_next_action: BilingualText::new(
            "Inspect case airflow, dust filters, and ambient room temperature; observe sustained clock stability under load.",
            "تحقق من تهوية الصندوق وفلاتر الغبار ودرجة حرارة الغرفة مع مراقبة ثبات الترددات.",
        ),
        score: if corroborated_throttle { 78 } else { 32 },
    })
}

fn eval_background_workload(
    before: Option<&TelemetrySliceMetrics>,
    dur: &TelemetrySliceMetrics,
    _after: Option<&TelemetrySliceMetrics>,
    ceiling: EvidenceStrength,
) -> Option<DiagnosticCandidate> {
    let ext_cpu = dur.max_external_cpu_pct.unwrap_or(0.0);
    let ext_ram = dur.external_ram_leader_ws_mb.unwrap_or(0);
    let before_ext_cpu = before
        .and_then(|b| b.max_external_cpu_pct)
        .unwrap_or(ext_cpu);
    let cpu_burst = ext_cpu >= 15.0 && (ext_cpu >= 25.0 || ext_cpu - before_ext_cpu >= 10.0);
    let corroborated_mem_pressure = dur.commit_pct.is_some_and(|c| c >= 85.0)
        || dur.ram_available_mb.is_some_and(|a| a <= 1_536)
        || dur.page_faults_per_sec.is_some_and(|pf| pf >= 25.0);
    let ram_contention = ext_ram >= 2048 && dur.ram_pct >= 84.0 && corroborated_mem_pressure;
    let ext_disk_mbps =
        dur.external_disk_leader_read_kbps
            .unwrap_or(0)
            .saturating_add(dur.external_disk_leader_write_kbps.unwrap_or(0)) as f64
            / 1024.0;
    let disk_downloader_burst = dur.external_disk_leader_name.as_deref().is_some_and(|n| {
        (crate::diagnostics::game_perf::is_known_downloader_or_updater_process(n)
            && ext_disk_mbps >= 5.0)
            || ext_disk_mbps >= 20.0
    });

    if !cpu_burst && !ram_contention && !disk_downloader_burst {
        return None;
    }

    let raw_strength = if (cpu_burst && ext_cpu >= 30.0 && dur.cpu_avg_pct >= 75.0)
        || (disk_downloader_burst && ext_disk_mbps >= 30.0)
    {
        EvidenceStrength::Moderate
    } else {
        EvidenceStrength::Weak
    };
    let strength = clamp_strength(raw_strength, ceiling);
    let (ph_en, ph_ar) = strength.status_phrase();

    let mut obs = Vec::new();
    if disk_downloader_burst {
        if let Some(ref name) = dur.external_disk_leader_name {
            obs.push(BilingualText::new(
                format!(
                    "High background download/disk activity: {name} ({ext_disk_mbps:.1} MB/s, PID {}).",
                    dur.external_disk_leader_pid.unwrap_or(0)
                ),
                format!(
                    "نشاط تحميل/قرص مرتفع في الخلفية: \u{2066}{name}\u{2069} (\u{2066}{ext_disk_mbps:.1} MB/s\u{2069}، PID {}).",
                    dur.external_disk_leader_pid.unwrap_or(0)
                ),
            ));
        }
    }
    if cpu_burst {
        if let Some(ref name) = dur.external_cpu_leader_name {
            obs.push(BilingualText::new(
                format!(
                    "Concurrent non-game CPU workload: {name} (PID {}) using {ext_cpu:.1}% CPU.",
                    dur.external_cpu_leader_pid.unwrap_or(0)
                ),
                format!(
                    "حمل معالج مرافق خارج اللعبة: {name} (PID {}) بنسبة {ext_cpu:.1}%.",
                    dur.external_cpu_leader_pid.unwrap_or(0)
                ),
            ));
        }
    }
    if ram_contention {
        if let Some(ref name) = dur.external_ram_leader_name {
            obs.push(BilingualText::new(
                format!(
                    "Heavy concurrent memory holder: {name} (PID {}) holding {ext_ram} MB while system RAM reached {:.0}%.",
                    dur.external_ram_leader_pid.unwrap_or(0),
                    dur.ram_pct
                ),
                format!(
                    "تطبيق كبير ممسك بالذاكرة بالتزامن: {name} (PID {}) يستهلك {ext_ram} MB مع بلوغ الرام {:.0}%.",
                    dur.external_ram_leader_pid.unwrap_or(0),
                    dur.ram_pct
                ),
            ));
        }
    }

    Some(DiagnosticCandidate {
        category: DiagnosticCandidateCategory::BackgroundWorkloadInterference,
        strength,
        title: BilingualText::new(
            DiagnosticCandidateCategory::BackgroundWorkloadInterference.label(Language::English),
            DiagnosticCandidateCategory::BackgroundWorkloadInterference.label(Language::Arabic),
        ),
        status_phrase: BilingualText::new(ph_en, ph_ar),
        supporting_observations: obs,
        contradictory_or_absent: vec![BilingualText::new(
            "CPU/RAM activity in another process is temporal correlation, not proof that it stalled the game's render loop (process list also refreshes every ~5s).",
            "استهلاك تطبيق آخر للمعالج أو الذاكرة هو ارتباط زمني وليس دليلاً على تعطيله حلقة الرسم (تُحدّث قائمة العمليات كل ~5 ثوانٍ).",
        )],
        before_during_after_notes: Vec::new(),
        explanation: BilingualText::new(
            "A heavy background application ran concurrently with the stutter episode; closing or pausing unrelated heavy apps is a safe isolation check.",
            "عمل تطبيق ثقيل في الخلفية بالتزامن مع نوبة التقطيع؛ إغلاقه مؤقتاً خطوة تحقق آمنة.",
        ),
        safe_next_action: BilingualText::new(
            "Re-test gameplay with heavy background editors, browsers, or updaters closed to check whether pacing improves.",
            "أعد تجربة اللعب بعد إغلاق المحررات أو المتصفحات أو برامج التحديث الثقيلة لمعرفة تحسن السلاسة.",
        ),
        score: if disk_downloader_burst && ext_disk_mbps >= 25.0 {
            54
        } else if cpu_burst {
            50
        } else if disk_downloader_burst {
            44
        } else {
            34
        },
    })
}

fn build_undetermined_candidate(
    is_anomaly_confirmed: bool,
    freshness: &TelemetryFreshness,
    missing: &[BilingualText],
    os_events: &[&WindowsSystemEvent],
) -> DiagnosticCandidate {
    let explanation = if is_anomaly_confirmed {
        BilingualText::new(
            format!(
                "{} {}",
                UNDETERMINED_ANOMALY_EN,
                freshness.describe(Language::English)
            ),
            format!(
                "{} {}",
                UNDETERMINED_ANOMALY_AR,
                freshness.describe(Language::Arabic)
            ),
        )
    } else {
        BilingualText::new(
            "Insufficient evidence to correlate hardware pressure with this event.",
            "الأدلة المتاحة غير كافية لربط الحدث بضغط عتادي.",
        )
    };
    let safe_mode_or_unaligned = matches!(
        freshness,
        TelemetryFreshness::Unavailable | TelemetryFreshness::StaleNearestFallback { .. }
    ) || missing.iter().any(|m| {
        m.en.contains("Safe Mode")
            || m.en.contains("GPU utilization/clock telemetry unavailable")
            || m.en.contains("timestamps")
    });
    let safe_next_action = if safe_mode_or_unaligned {
        BilingualText::new(
            "Check whether GPU/memory sensors were hidden or PresentMon timestamps were unaligned; capture a clean active gameplay run.",
            "تحقق مما إذا كانت بعض قياسات البطاقة/الذاكرة محجوبة أو غير متوائمة زمنياً، وسجّل جلسة لعب نشطة.",
        )
    } else if !is_anomaly_confirmed {
        BilingualText::new(
            "Observed hardware sensors remained within normal bounds; no hardware remediation indicated.",
            "بقيت قياسات العتاد المرصودة ضمن الحدود الطبيعية؛ لا يوجد إجراء عتادي مطلوب.",
        )
    } else {
        BilingualText::new(
            "Hardware sensors stayed within normal margins during this spike (possible game-engine, shader, or single-thread hitch); compare in-game shader/streaming settings or OS events.",
            "بقيت قراءات العتاد ضمن الحدود الطبيعية أثناء هذه القفزة (احتمال تقطيع محرك لعبة أو تجميع شيدر أو خيط واحد)؛ قارن إعدادات الشيدر/البث داخل اللعبة أو أحداث النظام.",
        )
    };
    DiagnosticCandidate {
        category: DiagnosticCandidateCategory::UnknownUndetermined,
        strength: if os_events.is_empty() {
            EvidenceStrength::Insufficient
        } else {
            EvidenceStrength::Weak
        },
        title: BilingualText::new(
            DiagnosticCandidateCategory::UnknownUndetermined.label(Language::English),
            DiagnosticCandidateCategory::UnknownUndetermined.label(Language::Arabic),
        ),
        status_phrase: BilingualText::new(
            "No hardware cause established",
            "لم يثبت وجود سبب عتادي",
        ),
        supporting_observations: if is_anomaly_confirmed {
            vec![BilingualText::new(
                "PresentMon verified an actual frame-time anomaly above local pacing baseline.",
                "أكد PresentMon حدوث شذوذ فعلي في زمن الإطار فوق خط الأساس المحلي.",
            )]
        } else {
            Vec::new()
        },
        contradictory_or_absent: missing.to_vec(),
        before_during_after_notes: Vec::new(),
        explanation,
        safe_next_action,
        score: 0,
    }
}

fn collect_matched_os_events<'a>(
    estimated_unix_ms: Option<i64>,
    duration_ms: f64,
    events: &'a [WindowsSystemEvent],
) -> (Vec<&'a WindowsSystemEvent>, Vec<BilingualText>) {
    let Some(mid_ms) = estimated_unix_ms else {
        return (Vec::new(), Vec::new());
    };
    let half = ((duration_ms.round() as i64) / 2).max(1_500) + 5_000;
    let refs: Vec<&'a WindowsSystemEvent> = events
        .iter()
        .filter(|ev| (ev.timestamp_unix_ms - mid_ms).abs() <= half)
        .filter(|ev| {
            matches!(
                ev.kind,
                EventKind::DisplayTimeout
                    | EventKind::GpuDriverEvent
                    | EventKind::ApplicationHang
                    | EventKind::ApplicationCrash
                    | EventKind::StorageStall
                    | EventKind::StorageError
                    | EventKind::ResourceExhaustion
                    | EventKind::WheaFatal
                    | EventKind::BugCheckReport
            )
        })
        .take(5)
        .collect();
    let labels = refs
        .iter()
        .map(|ev| {
            let delta = ev.timestamp_unix_ms - mid_ms;
            let kind_lbl = ev.kind.label();
            BilingualText::new(
                format!("[{delta:+}ms] {kind_lbl}: {}", ev.summary),
                format!("[{delta:+}ms] {kind_lbl}: {}", ev.summary),
            )
        })
        .collect();
    (refs, labels)
}

fn collect_missing_evidence(
    status: SpikeCorrelationStatus,
    during_status: TelemetryWindowStatus,
    before: Option<&TelemetrySliceMetrics>,
    dur: Option<&TelemetrySliceMetrics>,
    after: Option<&TelemetrySliceMetrics>,
    is_historical_limited: bool,
) -> Vec<BilingualText> {
    let mut out = Vec::new();
    if status == SpikeCorrelationStatus::TimestampUnaligned {
        out.push(BilingualText::new(
            "PresentMon CSV timestamps are not aligned to the Windows Unix telemetry clock.",
            "توقيتات ملف PresentMon غير متوائمة مع ساعة قياسات Windows.",
        ));
    } else if during_status == TelemetryWindowStatus::RecordingGap {
        out.push(BilingualText::new(
            "Telemetry recording gap spanned across this episode; no synchronous hardware frame captured.",
            "توجد فجوة تسجيل في قياسات العتاد عبر هذه النوبة دون عينات متزامنة.",
        ));
    } else if dur.is_none() {
        out.push(BilingualText::new(
            "No hardware telemetry samples matched inside the episode window.",
            "لا توجد عينات قياس عتاد مطابقة داخل نافذة هذه النوبة.",
        ));
    }

    if let Some(m) = dur {
        if let Some(dist) = m.max_nearest_distance_ms {
            if dist > 1_500 {
                out.push(BilingualText::new(
                    format!("Nearest telemetry sample was {dist} ms away from episode center (stale outside synchronous window)."),
                    format!("أقرب عينة قياس كانت على بُعد {dist} ms من منتصف النوبة (خارج التزامن المباشر)."),
                ));
            }
        }
        if m.sample_count <= 1 {
            out.push(BilingualText::new(
                "Only 1 telemetry sample in During window (limited evidence; cannot prove sustained hardware condition).",
                "عينة واحدة فقط أثناء النوبة (أدلة محدودة لا تثبت استمرار الضغط).",
            ));
        }
        if m.sensor_statuses.cpu_temp != SensorAvailability::Available {
            out.push(BilingualText::new(
                "CPU temperature sensor unavailable (standard Safe Read-Only mode without kernel driver).",
                "مستشعر حرارة المعالج غير متاح (وضع القراءة الآمن دون تعريف نواة).",
            ));
        }
        if m.sensor_statuses.gpu_util != SensorAvailability::Available {
            out.push(BilingualText::new(
                "GPU utilization/clock telemetry unavailable (Safe Mode disabled NVML or non-NVIDIA GPU).",
                "قياسات استغلال GPU والتردد غير متاحة (تعطيل NVML بالوضع الآمن أو بطاقة أخرى).",
            ));
        }
        if m.page_faults_per_sec.is_none() {
            out.push(BilingualText::new(
                "Per-second hard page-read/fault counter unavailable (only RAM% & Commit% observed).",
                "عداد قراءة الصفحات الصلبة/ث غير متاح (تتوفر نسبة الرام والالتزام فقط).",
            ));
        }
        if m.cpu_peak_thread_pct.is_none() {
            out.push(BilingualText::new(
                "Per-logical-thread CPU breakdown unavailable in this slice.",
                "تفصيل استخدام الخيوط المنطقية للمعالج غير متوفر في هذه الشريحة.",
            ));
        }
    }
    if before.is_none() || after.is_none() {
        out.push(BilingualText::new(
            "Missing Before or After comparison window limits baseline-shift detection.",
            "غياب نافذة القياس قبل أو بعد النوبة يحد من مقارنة تغير حالة العتاد.",
        ));
    }
    if is_historical_limited {
        out.push(BilingualText::new(
            "Pre-V6.14 saved session archive: analysis reflects only originally saved counters.",
            "أرشيف محفوظ قبل V6.14: يعرض التحليل القيم الأصلية المحفوظة دون اختلاق أي مستشعرات.",
        ));
    }
    out
}

fn append_candidate_missing_evidence(
    missing_evidence: &mut Vec<BilingualText>,
    candidates: &[DiagnosticCandidate],
) {
    let mut push_unique = |en: &str, ar: &str| {
        if !missing_evidence.iter().any(|m| m.en == en) {
            missing_evidence.push(BilingualText::new(en, ar));
        }
    };
    for cand in candidates {
        match cand.category {
            DiagnosticCandidateCategory::CpuOrMainThreadLimitation => push_unique(
                "No kernel ETW thread call stacks/wait attribution; logical-thread saturation cannot confirm whether the stall was specifically the game render/main thread.",
                "لا توجد تتبعات ETW لخيوط النواة؛ تشبع الخيط المنطقي لا يؤكد حصراً أنه الخيط الرئيسي للعبة.",
            ),
            DiagnosticCandidateCategory::VramCapacityPressure => push_unique(
                "WDDM/DXGI per-allocation VRAM eviction and residency paging counters are unavailable without kernel ETW hooks.",
                "عدادات طرد أو إقامة الذاكرة الرسومية (WDDM/DXGI Eviction) غير متاحة دون خطافات نواة ETW.",
            ),
            DiagnosticCandidateCategory::StorageIoCorrelation => push_unique(
                "Physical disk queue depth and per-request I/O latency (ms) are unavailable; process I/O rates poll on a ~5s interval.",
                "عمق طابور القرص وزمن استجابة الإدخال/الإخراج الفعلي (ms) غير متاحين؛ القراءات تُفحص كل ~5 ثوانٍ.",
            ),
            DiagnosticCandidateCategory::GpuRenderingPressure
            | DiagnosticCandidateCategory::PhysicalRamAndCommitPressure
            | DiagnosticCandidateCategory::ThermalOrPowerLimitation
            | DiagnosticCandidateCategory::BackgroundWorkloadInterference
            | DiagnosticCandidateCategory::FocusMenuLoadingOrFrameCap
            | DiagnosticCandidateCategory::UnknownUndetermined => {}
        }
    }
}

fn build_sample_coverage_summary(
    status: SpikeCorrelationStatus,
    before_status: TelemetryWindowStatus,
    during_status: TelemetryWindowStatus,
    after_status: TelemetryWindowStatus,
    before: Option<&TelemetrySliceMetrics>,
    dur: Option<&TelemetrySliceMetrics>,
    after: Option<&TelemetrySliceMetrics>,
) -> BilingualText {
    let b_cnt = before.map(|m| m.sample_count).unwrap_or(0);
    let d_cnt = dur.map(|m| m.sample_count).unwrap_or(0);
    let a_cnt = after.map(|m| m.sample_count).unwrap_or(0);
    let dist_note_en = dur
        .and_then(|m| m.max_nearest_distance_ms)
        .filter(|&d| d > 1_500)
        .map(|d| format!(" · fallback offset {d} ms"))
        .unwrap_or_default();
    let dist_note_ar = dur
        .and_then(|m| m.max_nearest_distance_ms)
        .filter(|&d| d > 1_500)
        .map(|d| format!(" · بُعد بديل {d} ms"))
        .unwrap_or_default();

    let win_lbl = |w: TelemetryWindowStatus, lang: Language| -> &'static str {
        match (w, lang) {
            (TelemetryWindowStatus::SamplesAvailable, Language::English) => "available",
            (TelemetryWindowStatus::SamplesAvailable, Language::Arabic) => "متاحة",
            (TelemetryWindowStatus::NoSamplesYet, Language::English) => "no samples",
            (TelemetryWindowStatus::NoSamplesYet, Language::Arabic) => "دون عينات",
            (TelemetryWindowStatus::RecordingGap, Language::English) => "recording gap",
            (TelemetryWindowStatus::RecordingGap, Language::Arabic) => "فجوة تسجيل",
        }
    };
    let corr_lbl = |s: SpikeCorrelationStatus, lang: Language| -> &'static str {
        match (s, lang) {
            (SpikeCorrelationStatus::MatchedTelemetry, Language::English) => "matched telemetry",
            (SpikeCorrelationStatus::MatchedTelemetry, Language::Arabic) => "متطابق مع القياس",
            (SpikeCorrelationStatus::NoTelemetryInWindow, Language::English) => {
                "no telemetry in window"
            }
            (SpikeCorrelationStatus::NoTelemetryInWindow, Language::Arabic) => "لا قياس ضمن النافذة",
            (SpikeCorrelationStatus::TimestampUnaligned, Language::English) => {
                "timestamp unaligned"
            }
            (SpikeCorrelationStatus::TimestampUnaligned, Language::Arabic) => "توقيت غير محاذي",
        }
    };

    BilingualText::new(
        format!(
            "Samples: Before {b_cnt} ({}) · During {d_cnt} ({}) · After {a_cnt} ({}) · Status: {}{dist_note_en} (CPU/RAM ~2s, Temp ~3s, Proc/Disk ~5s).",
            win_lbl(before_status, Language::English),
            win_lbl(during_status, Language::English),
            win_lbl(after_status, Language::English),
            corr_lbl(status, Language::English),
        ),
        format!(
            "العينات: قبل {b_cnt} ({}) · أثناء {d_cnt} ({}) · بعد {a_cnt} ({}) · الحالة: {}{dist_note_ar} (المعالج/الرام 2ث، الحرارة 3ث، العمليات/القرص 5ث).",
            win_lbl(before_status, Language::Arabic),
            win_lbl(during_status, Language::Arabic),
            win_lbl(after_status, Language::Arabic),
            corr_lbl(status, Language::Arabic),
        ),
    )
}

fn build_hardware_comparisons(
    before: Option<&TelemetrySliceMetrics>,
    dur: Option<&TelemetrySliceMetrics>,
    after: Option<&TelemetrySliceMetrics>,
) -> Vec<EpisodeHardwareDeltaItem> {
    let Some(d) = dur else {
        return Vec::new();
    };
    let mut rows = Vec::new();

    // 1. CPU Aggregate + Peak Thread
    let fmt_cpu = |m: Option<&TelemetrySliceMetrics>| -> String {
        m.map(|s| {
            if let Some(pt) = s.cpu_peak_thread_pct {
                format!("{:.0}% (thread {pt:.0}%)", s.cpu_avg_pct)
            } else {
                format!("{:.0}% / {:.0}%", s.cpu_avg_pct, s.cpu_max_pct)
            }
        })
        .unwrap_or_else(|| "N/A".into())
    };
    rows.push(EpisodeHardwareDeltaItem {
        metric_en: "CPU (Avg / Peak Thread)".into(),
        metric_ar: "المعالج (متوسط / أعلى خيط)".into(),
        before_val: fmt_cpu(before),
        during_val: fmt_cpu(Some(d)),
        after_val: fmt_cpu(after),
        change_note_en: before
            .map(|b| format!("{:+.1}% avg", d.cpu_avg_pct - b.cpu_avg_pct))
            .unwrap_or_else(|| "No baseline".into()),
        change_note_ar: before
            .map(|b| format!("{:+.1}% متوسط", d.cpu_avg_pct - b.cpu_avg_pct))
            .unwrap_or_else(|| "دون خط أساس".into()),
        tone: if d.cpu_peak_thread_pct.is_some_and(|t| t >= 90.0) || d.cpu_avg_pct >= 88.0 {
            EvidenceTone::Warn
        } else {
            EvidenceTone::Neutral
        },
    });

    // 2. GPU Util & Clock
    let fmt_gpu = |m: Option<&TelemetrySliceMetrics>| -> String {
        m.and_then(|s| {
            s.gpu_util_pct.map(|u| {
                let clk = s
                    .gpu_clock_mhz
                    .map(|c| format!(" · {c} MHz"))
                    .unwrap_or_default();
                format!("{u:.0}%{clk}")
            })
        })
        .unwrap_or_else(|| "Unavailable".into())
    };
    rows.push(EpisodeHardwareDeltaItem {
        metric_en: "GPU Util / Clock".into(),
        metric_ar: "الرسوميات / التردد".into(),
        before_val: fmt_gpu(before),
        during_val: fmt_gpu(Some(d)),
        after_val: fmt_gpu(after),
        change_note_en: match (before.and_then(|b| b.gpu_util_pct), d.gpu_util_pct) {
            (Some(bu), Some(du)) => format!("{:+.0}%", du - bu),
            _ => "Unavailable".into(),
        },
        change_note_ar: match (before.and_then(|b| b.gpu_util_pct), d.gpu_util_pct) {
            (Some(bu), Some(du)) => format!("{:+.0}%", du - bu),
            _ => "غير متاح".into(),
        },
        tone: if d.gpu_util_pct.is_some_and(|u| u >= 92.0) {
            EvidenceTone::Info
        } else {
            EvidenceTone::Neutral
        },
    });

    // 3. RAM & Commit & Free RAM
    let fmt_ram = |m: Option<&TelemetrySliceMetrics>| -> String {
        m.map(|s| {
            let com = s
                .commit_pct
                .map(|c| format!(" · Com {c:.0}%"))
                .unwrap_or_default();
            let av = s
                .ram_available_mb
                .map(|a| format!(" ({a} MB free)"))
                .unwrap_or_default();
            format!("{:.0}%{com}{av}", s.ram_pct)
        })
        .unwrap_or_else(|| "N/A".into())
    };
    rows.push(EpisodeHardwareDeltaItem {
        metric_en: "RAM / Commit / Free".into(),
        metric_ar: "الرام / الالتزام / المتاح".into(),
        before_val: fmt_ram(before),
        during_val: fmt_ram(Some(d)),
        after_val: fmt_ram(after),
        change_note_en: before
            .map(|b| format!("{:+.1}% RAM", d.ram_pct - b.ram_pct))
            .unwrap_or_else(|| "No baseline".into()),
        change_note_ar: before
            .map(|b| format!("{:+.1}% رام", d.ram_pct - b.ram_pct))
            .unwrap_or_else(|| "دون خط أساس".into()),
        tone: if d.commit_pct.is_some_and(|c| c >= 90.0) {
            EvidenceTone::Warn
        } else {
            EvidenceTone::Neutral
        },
    });

    // 4. VRAM
    let fmt_vram = |m: Option<&TelemetrySliceMetrics>| -> String {
        m.and_then(|s| match (s.vram_used_mb, s.vram_total_mb) {
            (Some(u), Some(t)) => Some(format!("{u} / {t} MB")),
            (Some(u), None) => Some(format!("{u} MB")),
            _ => s.dxgi_process_vram_mb.map(|dx| format!("DXGI {dx} MB")),
        })
        .unwrap_or_else(|| "Unavailable".into())
    };
    rows.push(EpisodeHardwareDeltaItem {
        metric_en: "VRAM Used".into(),
        metric_ar: "ذاكرة الفيديو VRAM".into(),
        before_val: fmt_vram(before),
        during_val: fmt_vram(Some(d)),
        after_val: fmt_vram(after),
        change_note_en: match (before.and_then(|b| b.vram_used_mb), d.vram_used_mb) {
            (Some(bu), Some(du)) => format!("{:+} MB", du as i64 - bu as i64),
            _ => "Allocation only".into(),
        },
        change_note_ar: match (before.and_then(|b| b.vram_used_mb), d.vram_used_mb) {
            (Some(bu), Some(du)) => format!("{:+} MB", du as i64 - bu as i64),
            _ => "تخصيص فقط".into(),
        },
        tone: EvidenceTone::Neutral,
    });

    // 5. Disk R/W
    let fmt_disk = |m: Option<&TelemetrySliceMetrics>| -> String {
        m.map(|s| {
            format!(
                "R {:.1} / W {:.1} MB/s",
                s.disk_read_mbps, s.disk_write_mbps
            )
        })
        .unwrap_or_else(|| "N/A".into())
    };
    rows.push(EpisodeHardwareDeltaItem {
        metric_en: "Disk Throughput (R / W)".into(),
        metric_ar: "معدل القرص (قراءة / كتابة)".into(),
        before_val: fmt_disk(before),
        during_val: fmt_disk(Some(d)),
        after_val: fmt_disk(after),
        change_note_en: before
            .map(|b| {
                format!(
                    "{:+.1} MB/s",
                    (d.disk_read_mbps + d.disk_write_mbps) - (b.disk_read_mbps + b.disk_write_mbps)
                )
            })
            .unwrap_or_else(|| "No baseline".into()),
        change_note_ar: before
            .map(|b| {
                format!(
                    "{:+.1} MB/s",
                    (d.disk_read_mbps + d.disk_write_mbps) - (b.disk_read_mbps + b.disk_write_mbps)
                )
            })
            .unwrap_or_else(|| "دون خط أساس".into()),
        tone: EvidenceTone::Neutral,
    });

    // 6. Physical Disk Latency & Queue Depth (PDH when available, explicit Unavailable otherwise)
    let fmt_lat = |m: Option<&TelemetrySliceMetrics>| -> String {
        m.and_then(|s| match (s.disk_avg_response_ms, s.disk_queue_length) {
            (Some(ms), Some(q)) => Some(format!("{ms:.1} ms (Q {q:.1})")),
            (Some(ms), None) => Some(format!("{ms:.1} ms")),
            (None, Some(q)) => Some(format!("Q {q:.1}")),
            (None, None) => None,
        })
        .unwrap_or_else(|| "Unavailable".into())
    };
    rows.push(EpisodeHardwareDeltaItem {
        metric_en: "Disk Latency / Queue (PDH)".into(),
        metric_ar: "استجابة القرص والطابور (PDH)".into(),
        before_val: fmt_lat(before),
        during_val: fmt_lat(Some(d)),
        after_val: fmt_lat(after),
        change_note_en: match (
            before.and_then(|b| b.disk_avg_response_ms),
            d.disk_avg_response_ms,
        ) {
            (Some(bl), Some(dl)) => format!("{:+.1} ms", dl - bl),
            _ => "High MB/s != high latency".into(),
        },
        change_note_ar: match (
            before.and_then(|b| b.disk_avg_response_ms),
            d.disk_avg_response_ms,
        ) {
            (Some(bl), Some(dl)) => format!("{:+.1} ms", dl - bl),
            _ => "النقل العالي لا يعني تأخر القرص".into(),
        },
        tone: if d.disk_avg_response_ms.is_some_and(|ms| ms >= 20.0)
            || d.disk_queue_length.is_some_and(|q| q >= 4.0)
        {
            EvidenceTone::Warn
        } else {
            EvidenceTone::Neutral
        },
    });

    rows
}

/// Checks whether a `CorrelatedStutterEpisode` already carries V6.14 evidence;
/// if loaded from an older pre-V6.14 `.pcdxs` archive (`evidence == None`), re-evaluates
/// evidence safely from existing archived `Before`/`During`/`After` metrics or raw frames
/// WITHOUT fabricating missing sensors and marking `is_historical_limited = true`.
pub fn upgrade_legacy_correlated_episodes_read_only(
    existing: &[CorrelatedStutterEpisode],
    events: &[WindowsSystemEvent],
) -> Vec<CorrelatedStutterEpisode> {
    existing
        .iter()
        .map(|orig| {
            if orig.evidence.is_some() {
                return orig.clone();
            }
            let ev = evaluate_episode_evidence(
                &orig.episode,
                orig.status,
                orig.before_status,
                orig.during_status,
                orig.after_status,
                orig.before.as_ref(),
                orig.during.as_ref(),
                orig.after.as_ref(),
                orig.estimated_unix_ms,
                events,
                true,
            );
            let mut upgraded = orig.clone();
            upgraded.cause_candidate = ev.primary_category.to_legacy_cause_candidate();
            upgraded.evidence = Some(ev);
            upgraded
        })
        .collect()
}

// =============================================================================
// V6.14 Redesign: Honest Spike Classification, Coverage Reasons,
// Synchronized Spike Forensics & User-Reported Experience Feedback
// =============================================================================

/// Five explicit, honest PresentMon spike evidence categories.
/// Never equates window foreground focus alone with proven active gameplay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SpikeEvidenceCategory {
    VerifiedFrameTimeSpike,
    SustainedFramePacingDegradation,
    PossibleLoadingOrSceneTransition,
    ManuallyMarkedGameplayStutter,
    UnclassifiedInsufficientContext,
}

impl SpikeEvidenceCategory {
    pub const ALL: [Self; 5] = [
        Self::VerifiedFrameTimeSpike,
        Self::SustainedFramePacingDegradation,
        Self::PossibleLoadingOrSceneTransition,
        Self::ManuallyMarkedGameplayStutter,
        Self::UnclassifiedInsufficientContext,
    ];

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::VerifiedFrameTimeSpike, Language::English) => "Verified frame-time spike",
            (Self::VerifiedFrameTimeSpike, Language::Arabic) => "قفزة موثقة في زمن الإطار",
            (Self::SustainedFramePacingDegradation, Language::English) => {
                "Sustained frame-pacing degradation"
            }
            (Self::SustainedFramePacingDegradation, Language::Arabic) => {
                "تدهور مستمر في انتظام الإطارات"
            }
            (Self::PossibleLoadingOrSceneTransition, Language::English) => {
                "Possible loading / scene-transition event"
            }
            (Self::PossibleLoadingOrSceneTransition, Language::Arabic) => {
                "احتمال تحميل مرحلة أو انتقال مشهد"
            }
            (Self::ManuallyMarkedGameplayStutter, Language::English) => {
                "Manually marked gameplay stutter"
            }
            (Self::ManuallyMarkedGameplayStutter, Language::Arabic) => {
                "تقطيع ضمن مقطع لعب محدد يدوياً"
            }
            (Self::UnclassifiedInsufficientContext, Language::English) => {
                "Unclassified / insufficient gameplay context"
            }
            (Self::UnclassifiedInsufficientContext, Language::Arabic) => {
                "غير مصنف / سياق لعب غير كافٍ"
            }
        }
    }

    pub fn short_label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::VerifiedFrameTimeSpike, Language::English) => "Verified spike",
            (Self::VerifiedFrameTimeSpike, Language::Arabic) => "قفزة موثقة",
            (Self::SustainedFramePacingDegradation, Language::English) => "Sustained pacing",
            (Self::SustainedFramePacingDegradation, Language::Arabic) => "تدهور مستمر",
            (Self::PossibleLoadingOrSceneTransition, Language::English) => "Loading / transition",
            (Self::PossibleLoadingOrSceneTransition, Language::Arabic) => "تحميل / انتقال",
            (Self::ManuallyMarkedGameplayStutter, Language::English) => "Manual gameplay",
            (Self::ManuallyMarkedGameplayStutter, Language::Arabic) => "لعب محدد يدوياً",
            (Self::UnclassifiedInsufficientContext, Language::English) => "Unclassified context",
            (Self::UnclassifiedInsufficientContext, Language::Arabic) => "سياق غير كافٍ",
        }
    }

    pub fn context_note(
        self,
        lang: Language,
        in_manual_segment: bool,
        inferred_focus: GameFocusState,
    ) -> BilingualText {
        let _ = lang;
        match self {
            Self::ManuallyMarkedGameplayStutter => BilingualText::new(
                "Occurred inside a user-marked Manual Gameplay Segment (direct gameplay boundary).",
                "وقع داخل مقطع لعب محدد يدوياً (حدود لعب مؤكدة من المستخدم).",
            ),
            Self::SustainedFramePacingDegradation => BilingualText::new(
                if in_manual_segment {
                    "Sustained multi-frame pacing slowdown inside a manually marked gameplay segment."
                } else {
                    "Sustained multi-frame pacing slowdown; focus interval is inferred rather than manually verified gameplay."
                },
                if in_manual_segment {
                    "بطء ممتد لعدة إطارات داخل مقطع لعب محدد يدوياً."
                } else {
                    "بطء ممتد لعدة إطارات؛ حالة التركيز استنتاجية وليست تأكيداً يدوياً للعب."
                },
            ),
            Self::PossibleLoadingOrSceneTransition => BilingualText::new(
                "Pattern matches a focus change, loading burst, or scene transition rather than steady in-world rendering.",
                "النمط يطابق تبديل تركيز أو تحميل مرحلة أو انتقال مشهد أكثر من اللعب المستقر.",
            ),
            Self::VerifiedFrameTimeSpike => BilingualText::new(
                format!(
                    "PresentMon measured a discrete frame-time spike; window focus ({}) shows foreground state, not proof of active gameplay.",
                    inferred_focus.label(Language::English)
                ),
                format!(
                    "قاس PresentMon قفزة فعلية في زمن الإطار؛ تركيز النافذة ({}) يدل على الواجهة فقط ولا يثبت اللعب الفعلي.",
                    inferred_focus.label(Language::Arabic)
                ),
            ),
            Self::UnclassifiedInsufficientContext => BilingualText::new(
                "Window focus/gameplay context was absent, unfocused, or unaligned; cannot distinguish menu idle from gameplay.",
                "سياق النافذة أو اللعب غير متاح أو خارج التركيز؛ لا يمكن التمييز الموثوق بين القوائم واللعب.",
            ),
        }
    }
}

/// Re-evaluated severity level preventing short isolated hitches from being
/// labeled Critical/Red merely due to high instantaneous FPS drop percentages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HonestSpikeSeverity {
    Informational,
    Minor,
    Elevated,
    Critical,
}

impl HonestSpikeSeverity {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Critical, Language::English) => "Severe",
            (Self::Critical, Language::Arabic) => "شديد",
            (Self::Elevated, Language::English) => "Elevated",
            (Self::Elevated, Language::Arabic) => "مرتفع",
            (Self::Minor, Language::English) => "Minor",
            (Self::Minor, Language::Arabic) => "طفيف",
            (Self::Informational, Language::English) => "Info",
            (Self::Informational, Language::Arabic) => "معلوماتي",
        }
    }

    pub fn tone(self) -> EvidenceTone {
        match self {
            Self::Critical => EvidenceTone::Critical,
            Self::Elevated => EvidenceTone::Warn,
            Self::Minor => EvidenceTone::Info,
            Self::Informational => EvidenceTone::Neutral,
        }
    }
}

/// Re-evaluates severity from magnitude, episode duration, repeated nearby spikes,
/// baseline pacing impact, and corroborating OS/hardware evidence while preserving raw numbers.
pub fn reevaluate_spike_severity(
    spike_ft_ms: f64,
    baseline_ms: f64,
    episode_duration_ms: f64,
    slow_frame_count: usize,
    nearby_spike_count_10s: usize,
    has_corroborating_hw_or_os: bool,
    is_background_or_unverified: bool,
) -> HonestSpikeSeverity {
    let ratio = spike_ft_ms / baseline_ms.max(4.0);
    // An isolated brief hitch (< 25 ms or single slow frame without corroboration)
    // is never promoted to red Critical purely from a large FPS-drop percentage.
    if is_background_or_unverified && !has_corroborating_hw_or_os && spike_ft_ms < 120.0 {
        return HonestSpikeSeverity::Informational;
    }

    let is_brief_isolated =
        episode_duration_ms < 25.0 && slow_frame_count <= 1 && nearby_spike_count_10s == 0;
    if is_brief_isolated && !has_corroborating_hw_or_os {
        return if spike_ft_ms >= 66.7 {
            HonestSpikeSeverity::Elevated
        } else if spike_ft_ms >= 25.0 {
            HonestSpikeSeverity::Minor
        } else {
            HonestSpikeSeverity::Informational
        };
    }

    if (spike_ft_ms >= 100.0
        && (episode_duration_ms >= 80.0
            || slow_frame_count >= 2
            || nearby_spike_count_10s >= 2
            || has_corroborating_hw_or_os))
        || (spike_ft_ms >= 66.7
            && episode_duration_ms >= 25.0
            && (slow_frame_count >= 2 || nearby_spike_count_10s >= 2)
            && has_corroborating_hw_or_os)
    {
        return HonestSpikeSeverity::Critical;
    }

    if spike_ft_ms >= 50.0
        || (spike_ft_ms >= 35.0
            && (slow_frame_count >= 2 || nearby_spike_count_10s >= 2 || ratio >= 3.0))
        || has_corroborating_hw_or_os
    {
        return HonestSpikeSeverity::Elevated;
    }

    if spike_ft_ms >= 25.0 && ratio >= 1.75 {
        HonestSpikeSeverity::Minor
    } else {
        HonestSpikeSeverity::Informational
    }
}

/// Machine-readable reason explaining telemetry coverage state so the UI never displays
/// misleading "No Samples Yet" when data is unaligned, post-stop, or absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TelemetryCoverageReason {
    MatchedSynced,
    CaptureNotStartedOrStoppedEarly,
    TimestampAnchorUnaligned,
    CollectorBufferEmpty,
    TelemetryWindowMissed,
    ArchiveReadOnlyHistorical,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryCoverageDiagnosis {
    pub reason: TelemetryCoverageReason,
    pub total_events: usize,
    pub matched_events: usize,
    pub unaligned_events: usize,
    pub no_window_events: usize,
    pub coverage_pct: f64,
    pub available_telemetry_frames: usize,
    pub summary: BilingualText,
}

pub fn diagnose_telemetry_coverage(
    spikes: &[CorrelatedFrameSpike],
    episodes: &[CorrelatedStutterEpisode],
    telemetry_frames: &[TelemetryFrame],
    anchor_unix_ms: Option<i64>,
    capture_active: bool,
    is_archived: bool,
) -> TelemetryCoverageDiagnosis {
    let use_spikes = !spikes.is_empty();
    let total_events = if use_spikes {
        spikes.len()
    } else {
        episodes.len()
    };
    let matched_events = if use_spikes {
        spikes
            .iter()
            .filter(|s| s.status == SpikeCorrelationStatus::MatchedTelemetry)
            .count()
    } else {
        episodes
            .iter()
            .filter(|e| e.status == SpikeCorrelationStatus::MatchedTelemetry)
            .count()
    };
    let unaligned_events = if use_spikes {
        spikes
            .iter()
            .filter(|s| s.status == SpikeCorrelationStatus::TimestampUnaligned)
            .count()
    } else {
        episodes
            .iter()
            .filter(|e| e.status == SpikeCorrelationStatus::TimestampUnaligned)
            .count()
    };
    let no_window_events = total_events
        .saturating_sub(matched_events)
        .saturating_sub(unaligned_events);
    let coverage_pct = if total_events > 0 {
        (matched_events as f64 / total_events as f64) * 100.0
    } else if !telemetry_frames.is_empty() {
        100.0
    } else {
        0.0
    };

    let (reason, summary) = if total_events > 0 && matched_events == 0 {
        if anchor_unix_ms.is_none() || unaligned_events > 0 {
            (
                TelemetryCoverageReason::TimestampAnchorUnaligned,
                BilingualText::new(
                    "No matching telemetry recorded — PresentMon CSV anchor timestamp did not align with system telemetry.",
                    "لم تُسجّل قياسات متطابقة — توقيت بدء PresentMon غير متوائم مع ساعة قياسات النظام.",
                ),
            )
        } else if telemetry_frames.is_empty() {
            (
                TelemetryCoverageReason::CollectorBufferEmpty,
                BilingualText::new(
                    if is_archived {
                        "No matching telemetry recorded — saved archive contained zero hardware telemetry frames in this window."
                    } else if !capture_active {
                        "No matching telemetry recorded — capture stopped or no hardware telemetry frames exist for this session."
                    } else {
                        "No matching telemetry recorded — background telemetry collector has not produced frames in this window."
                    },
                    if is_archived {
                        "لم تُسجّل قياسات متطابقة — لا يحتوي الأرشيف المحفوظ على عينات عتاد ضمن هذه النافذة."
                    } else if !capture_active {
                        "لم تُسجّل قياسات متطابقة — تم إيقاف الالتقاط أو لا توجد عينات عتاد لهذه الجلسة."
                    } else {
                        "لم تُسجّل قياسات متطابقة — جامع قياسات الخلفية لم يُصدر عينات بعد لهذه النافذة."
                    },
                ),
            )
        } else {
            let min_ts = telemetry_frames
                .iter()
                .map(|f| f.timestamp_unix_ms)
                .min()
                .unwrap_or(0);
            let max_ts = telemetry_frames
                .iter()
                .map(|f| f.timestamp_unix_ms)
                .max()
                .unwrap_or(0);
            let first_ev_ms = spikes
                .first()
                .and_then(|s| s.estimated_unix_ms)
                .or_else(|| episodes.first().and_then(|e| e.estimated_unix_ms))
                .unwrap_or(anchor_unix_ms.unwrap_or(0));
            let gap_s = ((min_ts - first_ev_ms) as f64 / 1000.0).round() as i64;
            let _ = max_ts;
            (
                if !capture_active && !is_archived {
                    TelemetryCoverageReason::CaptureNotStartedOrStoppedEarly
                } else {
                    TelemetryCoverageReason::TelemetryWindowMissed
                },
                BilingualText::new(
                    format!(
                        "No matching telemetry recorded — {} buffered hardware frames lie outside event timestamps (offset ~{gap_s:+}s from first event).",
                        telemetry_frames.len()
                    ),
                    format!(
                        "لم تُسجّل قياسات متطابقة — الـ {} عينة المتاحة تقع خارج توقيتات القفزات (فارق ~{gap_s:+} ثانية عن أول حدث).",
                        telemetry_frames.len()
                    ),
                ),
            )
        }
    } else if total_events > 0 {
        (
            if is_archived && no_window_events > 0 {
                TelemetryCoverageReason::ArchiveReadOnlyHistorical
            } else {
                TelemetryCoverageReason::MatchedSynced
            },
            BilingualText::new(
                format!(
                    "Matched {matched_events} of {total_events} events ({coverage_pct:.0}%) across {} aligned hardware frames.",
                    telemetry_frames.len()
                ),
                format!(
                    "تطابق {matched_events} من أصل {total_events} حدث ({coverage_pct:.0}%) عبر {} عينة عتاد متزامنة.",
                    telemetry_frames.len()
                ),
            ),
        )
    } else if telemetry_frames.is_empty() {
        (
            TelemetryCoverageReason::CollectorBufferEmpty,
            BilingualText::new(
                "No telemetry samples captured in this window yet.",
                "لا توجد عينات قياس عتاد مسجلة في هذه النافذة بعد.",
            ),
        )
    } else {
        (
            TelemetryCoverageReason::MatchedSynced,
            BilingualText::new(
                format!(
                    "{} hardware telemetry samples synced (no spikes exceeded detection threshold).",
                    telemetry_frames.len()
                ),
                format!(
                    "تمت مزامنة {} عينة قياس عتاد (لم تتجاوز أي قفزة حد الكشف).",
                    telemetry_frames.len()
                ),
            ),
        )
    };

    TelemetryCoverageDiagnosis {
        reason,
        total_events,
        matched_events,
        unaligned_events,
        no_window_events,
        coverage_pct,
        available_telemetry_frames: telemetry_frames.len(),
        summary,
    }
}

/// Optional user-reported perceptual feedback (strictly separated from PresentMon telemetry).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StutterFeedbackVote {
    Noticed,
    NotNoticed,
    Unsure,
}

impl StutterFeedbackVote {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Noticed, Language::English) => "I noticed this stutter",
            (Self::Noticed, Language::Arabic) => "لاحظت هذا التقطيع",
            (Self::NotNoticed, Language::English) => "I did not notice this",
            (Self::NotNoticed, Language::Arabic) => "لم ألاحظ هذا التقطيع",
            (Self::Unsure, Language::English) => "Not sure",
            (Self::Unsure, Language::Arabic) => "غير متأكد",
        }
    }

    pub fn short_badge(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Noticed, Language::English) => "User: Noticed",
            (Self::Noticed, Language::Arabic) => "المستخدم: مُلاحَظ",
            (Self::NotNoticed, Language::English) => "User: Not noticed",
            (Self::NotNoticed, Language::Arabic) => "المستخدم: غير مُلاحَظ",
            (Self::Unsure, Language::English) => "User: Unsure",
            (Self::Unsure, Language::Arabic) => "المستخدم: غير متأكد",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserStutterFeedbackEntry {
    pub event_key: String,
    pub vote: StutterFeedbackVote,
    pub updated_unix_ms: i64,
}

pub fn spike_feedback_key(time_s: f64, frame_time_ms: f64) -> String {
    let t_cs = (time_s.max(0.0) * 100.0).round() as u64;
    let ft_dm = (frame_time_ms.max(0.0) * 10.0).round() as u64;
    format!("spike:{t_cs}:{ft_dm}")
}

pub fn episode_feedback_key(episode_id: usize, start_time_s: f64) -> String {
    let t_cs = (start_time_s.max(0.0) * 100.0).round() as u64;
    format!("ep:{episode_id}:{t_cs}")
}

/// Detailed forensics investigation record for a selected frame-time spike.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpikeForensicsDetail {
    pub event_key: String,
    pub spike_index: usize,
    pub evidence_category: SpikeEvidenceCategory,
    pub honest_severity: HonestSpikeSeverity,
    pub nearby_spike_count_10s: usize,
    pub in_manual_gameplay_segment: bool,
    pub context_explanation: BilingualText,
    pub before: Option<TelemetrySliceMetrics>,
    pub during: Option<TelemetrySliceMetrics>,
    pub after: Option<TelemetrySliceMetrics>,
    pub before_status: TelemetryWindowStatus,
    pub during_status: TelemetryWindowStatus,
    pub after_status: TelemetryWindowStatus,
    pub hardware_comparisons: Vec<EpisodeHardwareDeltaItem>,
    pub pressure_flags: Vec<BilingualText>,
    pub matched_os_events: Vec<BilingualText>,
    pub missing_or_stale_notes: Vec<BilingualText>,
}

/// Evaluates synchronized hardware/OS context around a single frame-time spike.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_spike_forensics(
    spike_index: usize,
    spike: &CorrelatedFrameSpike,
    all_spikes: &[CorrelatedFrameSpike],
    episodes: &[CorrelatedStutterEpisode],
    telemetry_frames: &[TelemetryFrame],
    disk_samples: &[DiskLatencySample],
    events: &[WindowsSystemEvent],
    identity: &crate::collectors::TrackedGameIdentity,
    has_manual_gameplay_segment: bool,
    in_manual_gameplay_segment: bool,
    is_historical_limited: bool,
) -> SpikeForensicsDetail {
    let nearby_spike_count_10s = all_spikes
        .iter()
        .enumerate()
        .filter(|(idx, other)| {
            *idx != spike_index && (other.spike.time_s - spike.spike.time_s).abs() <= 10.0
        })
        .count();

    let overlapping_ep = episodes
        .iter()
        .find(|e| {
            spike.spike.time_s >= e.episode.start_time_s - 0.1
                && spike.spike.time_s <= e.episode.end_time_s + 0.1
        })
        .or_else(|| {
            episodes
                .iter()
                .min_by(|a, b| {
                    (a.episode.start_time_s - spike.spike.time_s)
                        .abs()
                        .total_cmp(&(b.episode.start_time_s - spike.spike.time_s).abs())
                })
                .filter(|e| (e.episode.start_time_s - spike.spike.time_s).abs() <= 1.0)
        });

    let mut before = None;
    let mut during = spike.metrics.clone();
    let mut after = None;
    let mut before_status = TelemetryWindowStatus::NoSamplesYet;
    let mut during_status = if during.is_some() {
        TelemetryWindowStatus::SamplesAvailable
    } else {
        TelemetryWindowStatus::NoSamplesYet
    };
    let mut after_status = TelemetryWindowStatus::NoSamplesYet;

    if let Some(target_ms) = spike.estimated_unix_ms {
        let b_refs: Vec<&TelemetryFrame> = telemetry_frames
            .iter()
            .filter(|f| {
                f.timestamp_unix_ms >= target_ms - 5_000 && f.timestamp_unix_ms < target_ms - 500
            })
            .collect();
        before = summarize_telemetry_slice(&b_refs, identity);
        if let Some(ref mut bm) = before {
            attach_disk_latency_to_slice(bm, target_ms - 5_000, target_ms - 500, disk_samples);
            before_status = TelemetryWindowStatus::SamplesAvailable;
        } else if overlapping_ep.is_some_and(|e| e.before.is_some()) {
            before = overlapping_ep.and_then(|e| e.before.clone());
            before_status = overlapping_ep
                .map(|e| e.before_status)
                .unwrap_or(TelemetryWindowStatus::NoSamplesYet);
        }

        let mut d_refs: Vec<&TelemetryFrame> = telemetry_frames
            .iter()
            .filter(|f| {
                f.timestamp_unix_ms >= target_ms - 1_500 && f.timestamp_unix_ms <= target_ms + 1_500
            })
            .collect();
        let mut nearest_dist = None;
        if d_refs.is_empty() {
            if let Some(nearest) = telemetry_frames
                .iter()
                .filter(|f| (f.timestamp_unix_ms - target_ms).abs() <= 10_000)
                .min_by_key(|f| (f.timestamp_unix_ms - target_ms).abs())
            {
                nearest_dist = Some((nearest.timestamp_unix_ms - target_ms).abs());
                d_refs.push(nearest);
            }
        }
        if !d_refs.is_empty() {
            let mut dm = summarize_telemetry_slice(&d_refs, identity);
            if let Some(ref mut slice) = dm {
                slice.max_nearest_distance_ms = nearest_dist;
                attach_disk_latency_to_slice(
                    slice,
                    target_ms - 1_500,
                    target_ms + 1_500,
                    disk_samples,
                );
            }
            during = dm;
            during_status = TelemetryWindowStatus::SamplesAvailable;
        } else if let Some(ref mut slice) = during {
            attach_disk_latency_to_slice(slice, target_ms - 2_500, target_ms + 2_500, disk_samples);
            during_status = TelemetryWindowStatus::SamplesAvailable;
        }

        let a_refs: Vec<&TelemetryFrame> = telemetry_frames
            .iter()
            .filter(|f| {
                f.timestamp_unix_ms > target_ms + 500 && f.timestamp_unix_ms <= target_ms + 5_000
            })
            .collect();
        after = summarize_telemetry_slice(&a_refs, identity);
        if let Some(ref mut am) = after {
            attach_disk_latency_to_slice(am, target_ms + 500, target_ms + 5_000, disk_samples);
            after_status = TelemetryWindowStatus::SamplesAvailable;
        } else if overlapping_ep.is_some_and(|e| e.after.is_some()) {
            after = overlapping_ep.and_then(|e| e.after.clone());
            after_status = overlapping_ep
                .map(|e| e.after_status)
                .unwrap_or(TelemetryWindowStatus::NoSamplesYet);
        }
    }

    let (matched_event_refs, matched_os_events) =
        collect_matched_os_events(spike.estimated_unix_ms, spike.spike.frame_time_ms, events);

    let mut pressure_flags: Vec<BilingualText> = Vec::new();
    let aligned_during = if spike.status == SpikeCorrelationStatus::MatchedTelemetry {
        during
            .as_ref()
            .filter(|d| d.max_nearest_distance_ms.is_none_or(|dist| dist <= 3_500))
    } else {
        None
    };

    if let Some(d) = aligned_during {
        if d.cpu_peak_thread_pct.is_some_and(|t| t >= 92.0) || d.cpu_avg_pct >= 88.0 {
            pressure_flags.push(BilingualText::new(
                format!(
                    "Aligned CPU pressure: {:.0}% avg / peak thread {:.0}%",
                    d.cpu_avg_pct,
                    d.cpu_peak_thread_pct.unwrap_or(d.cpu_max_pct)
                ),
                format!(
                    "ضغط معالج متزامن: متوسط {:.0}% / أعلى خيط {:.0}%",
                    d.cpu_avg_pct,
                    d.cpu_peak_thread_pct.unwrap_or(d.cpu_max_pct)
                ),
            ));
        }
        if d.gpu_temp_c.is_some_and(|t| t >= 85.0) || d.cpu_temp_c.is_some_and(|t| t >= 90.0) {
            pressure_flags.push(BilingualText::new(
                "Elevated GPU/CPU temperature observed during window.",
                "ارتفاع حراري في المعالج أو GPU أثناء النافذة.",
            ));
        }
        if d.ram_pct >= 92.0 || d.commit_pct.is_some_and(|c| c >= 92.0) {
            pressure_flags.push(BilingualText::new(
                format!(
                    "High RAM / Commit utilization: {:.0}% RAM / {:.0}% Commit",
                    d.ram_pct,
                    d.commit_pct.unwrap_or(0.0)
                ),
                format!(
                    "استغلال مرتفع للرام/الالتزام: {:.0}% رام / {:.0}% التزام",
                    d.ram_pct,
                    d.commit_pct.unwrap_or(0.0)
                ),
            ));
        }
        if let (Some(u), Some(tot)) = (d.vram_used_mb, d.vram_total_mb) {
            if tot > 0 && (u as f64 / tot as f64) * 100.0 >= 94.0 {
                pressure_flags.push(BilingualText::new(
                    format!("Dedicated VRAM near capacity ({u}/{tot} MB allocated)."),
                    format!("امتلاء تقريبي لذاكرة الفيديو VRAM ({u}/{tot} MB)."),
                ));
            }
        }
        if d.disk_avg_response_ms.is_some_and(|ms| ms >= 20.0)
            || d.disk_queue_length.is_some_and(|q| q >= 4.0)
        {
            pressure_flags.push(BilingualText::new(
                format!(
                    "Elevated PDH physical disk response latency ({:.1} ms, Q {:.1}).",
                    d.disk_avg_response_ms.unwrap_or(0.0),
                    d.disk_queue_length.unwrap_or(0.0)
                ),
                format!(
                    "ارتفاع زمن استجابة القرص الفعلي ({:.1} ms، طابور {:.1}).",
                    d.disk_avg_response_ms.unwrap_or(0.0),
                    d.disk_queue_length.unwrap_or(0.0)
                ),
            ));
        }
    }
    if !matched_event_refs.is_empty() {
        pressure_flags.push(BilingualText::new(
            format!(
                "{} Windows fault/warning event(s) aligned within window.",
                matched_event_refs.len()
            ),
            format!(
                "تزامن {} حدث خطأ/تحذير من Windows ضمن النافذة.",
                matched_event_refs.len()
            ),
        ));
    }

    let has_corroboration = !pressure_flags.is_empty() || !matched_event_refs.is_empty();
    let (evidence_category, honest_severity) = classify_spike_category_and_severity(
        spike,
        overlapping_ep,
        during.as_ref(),
        has_manual_gameplay_segment && in_manual_gameplay_segment,
        nearby_spike_count_10s,
        has_corroboration,
    );

    let mut missing_or_stale_notes = collect_missing_evidence(
        spike.status,
        during_status,
        before.as_ref(),
        during.as_ref(),
        after.as_ref(),
        is_historical_limited,
    );
    if during
        .as_ref()
        .is_some_and(|d| d.disk_avg_response_ms.is_none())
    {
        missing_or_stale_notes.push(BilingualText::new(
            "Disk Response Latency / Queue (PDH) unavailable in this slice (displayed as Unavailable; high MB/s is not SSD latency).",
            "زمن استجابة القرص وطابور الانتظار (PDH) غير متاح في هذه الشريحة (ارتفاع MB/s لا يساوي بطء SSD).",
        ));
    }

    let inferred_focus = overlapping_ep
        .map(|e| e.episode.focus_state)
        .unwrap_or(spike.spike.focus_state);
    let hardware_comparisons =
        build_hardware_comparisons(before.as_ref(), during.as_ref(), after.as_ref());

    SpikeForensicsDetail {
        event_key: spike_feedback_key(spike.spike.time_s, spike.spike.frame_time_ms),
        spike_index,
        evidence_category,
        honest_severity,
        nearby_spike_count_10s,
        in_manual_gameplay_segment,
        context_explanation: evidence_category.context_note(
            Language::English,
            in_manual_gameplay_segment,
            inferred_focus,
        ),
        before,
        during,
        after,
        before_status,
        during_status,
        after_status,
        hardware_comparisons,
        pressure_flags,
        matched_os_events,
        missing_or_stale_notes,
    }
}

/// Shared honest classification and severity evaluation for a spike event (used by both
/// the Frame-Time Spike Explorer table and the detailed Spike Forensics Inspector).
pub fn classify_spike_category_and_severity(
    spike: &CorrelatedFrameSpike,
    overlapping_ep: Option<&CorrelatedStutterEpisode>,
    during_metrics: Option<&TelemetrySliceMetrics>,
    in_manual_segment: bool,
    nearby_10s: usize,
    has_hw_corroboration: bool,
) -> (SpikeEvidenceCategory, HonestSpikeSeverity) {
    let ep_focus = overlapping_ep.map(|e| e.episode.focus_state);
    let ep_cls = overlapping_ep.map(|e| e.episode.classification);
    let is_bg_episode = matches!(spike.spike.focus_state, GameFocusState::Background)
        || ep_focus == Some(GameFocusState::Background)
        || ep_cls == Some(StutterClassification::BackgroundFpsCap);
    let is_transition_episode =
        matches!(spike.spike.focus_state, GameFocusState::TransitionCooldown)
            || ep_focus == Some(GameFocusState::TransitionCooldown)
            || ep_cls == Some(StutterClassification::FocusTransitionHitch);

    let evidence_category = if in_manual_segment {
        SpikeEvidenceCategory::ManuallyMarkedGameplayStutter
    } else if is_bg_episode {
        SpikeEvidenceCategory::UnclassifiedInsufficientContext
    } else if is_transition_episode
        || during_metrics
            .is_some_and(|d| d.disk_read_mbps >= 150.0 && d.gpu_util_pct.is_none_or(|g| g < 85.0))
    {
        SpikeEvidenceCategory::PossibleLoadingOrSceneTransition
    } else if overlapping_ep.is_some_and(|e| {
        e.episode.classification == StutterClassification::SustainedFpsDegradation
            || (e.episode.classification.is_confirmed_gameplay_stutter()
                && e.episode.slow_frame_count >= 5
                && e.episode.duration_ms >= 250.0)
    }) {
        SpikeEvidenceCategory::SustainedFramePacingDegradation
    } else if matches!(
        ep_focus,
        Some(GameFocusState::Background | GameFocusState::Unknown) | None
    ) && !spike.spike.verified_dropped.unwrap_or(false)
        && spike.spike.frame_time_ms < spike.spike.baseline_ms.max(8.0) * 2.5
    {
        SpikeEvidenceCategory::UnclassifiedInsufficientContext
    } else {
        SpikeEvidenceCategory::VerifiedFrameTimeSpike
    };

    if is_bg_episode || is_transition_episode {
        return (evidence_category, HonestSpikeSeverity::Informational);
    }

    let ep_dur = overlapping_ep
        .map(|e| e.episode.duration_ms)
        .unwrap_or(spike.spike.frame_time_ms);
    let slow_cnt = overlapping_ep
        .map(|e| e.episode.slow_frame_count)
        .unwrap_or(1);
    let is_bg_or_unverified = matches!(
        evidence_category,
        SpikeEvidenceCategory::PossibleLoadingOrSceneTransition
            | SpikeEvidenceCategory::UnclassifiedInsufficientContext
    );
    let honest_severity = reevaluate_spike_severity(
        spike.spike.frame_time_ms,
        spike.spike.baseline_ms,
        ep_dur,
        slow_cnt,
        nearby_10s,
        has_hw_corroboration,
        is_bg_or_unverified,
    );
    (evidence_category, honest_severity)
}
