//! PC DETECTIVE X V7.0 (Phase 4C) — Before & After Benchmark Statistical Comparison Engine.
//!
//! Measurement integrity & honesty invariants:
//! - Reuses existing PresentMon 2.6.0 `SavedGameSessionRecord` / `SavedSessionSummary` and
//!   canonical `FrameStatsSummary` metrics directly (zero duplicated FPS math).
//! - Supports repeated-run comparison, empirical A/A noise estimation, and paired A/B analysis.
//! - Distinguishes strictly between `MeasurableImprovement`, `MeasurableRegression`,
//!   `NoMeaningfulDifference`, `InsufficientEvidence`, and `InvalidComparison`.
//! - Represents missing metadata honestly (`Option<T>`) without inventing defaults.
//! - Never infers that reducing background process count automatically improves gaming FPS.
//! - Never claims causal improvements from incomparable sessions.
//! - Strictly separates `is_synthetic_fixture` test data from live recorded sessions.

use crate::collectors::ProcessTelemetry;
use crate::diagnostics::game_perf::AnalysisScope;
use crate::settings::Language;
use crate::storage::game_sessions::{SavedDataOrigin, SavedGameSessionRecord, SavedSessionSummary};
use crate::windows::network::PingTestResult;
use pcdx_recovery::keystore::atomic_replace_file;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub const BENCHMARK_STORE_SCHEMA_VERSION: u16 = 1;
pub const BENCHMARK_STORE_FILE_NAME: &str = "optimizer_benchmarks.v1.json";
pub const MAX_BENCHMARK_STORE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_SAVED_BENCHMARK_HISTORY: usize = 32;

/// Minimum analyzed frames required for baseline average FPS / P50 comparisons.
pub const MIN_BENCHMARK_FRAMES: usize = 300;
/// Minimum focused/active capture duration (seconds) required for baseline average FPS.
pub const MIN_BENCHMARK_DURATION_S: f64 = 15.0;
/// Minimum analyzed frames required for reliable 1% Low FPS, P95, P99, and stutter-rate comparisons
/// (>= 10 frames in the slowest 1% tail).
pub const MIN_LOW_1_PCT_FRAMES: usize = 1_000;
/// Minimum capture duration (seconds) required for 1% Low / P95 / P99 / stutters-per-minute.
pub const MIN_LOW_1_PCT_DURATION_S: f64 = 30.0;
/// Minimum analyzed frames required for reliable 0.1% Low FPS comparisons
/// (>= 5 frames in the slowest 0.1% tail).
pub const MIN_LOW_0_1_PCT_FRAMES: usize = 5_000;
/// Minimum capture duration (seconds) required for reliable 0.1% Low FPS.
pub const MIN_LOW_0_1_PCT_DURATION_S: f64 = 45.0;
/// Minimum foreground share (%) before a session is downgraded for background contamination.
pub const MIN_FOREGROUND_RATIO_PCT: f64 = 70.0;

// Conservative default repeatability floors used ONLY when < 2 A/A baseline runs exist.
pub const DEFAULT_AVG_FPS_NOISE_PCT: f64 = 2.0;
pub const DEFAULT_LOW_1_PCT_NOISE_PCT: f64 = 3.5;
pub const DEFAULT_LOW_0_1_PCT_NOISE_PCT: f64 = 5.0;
pub const DEFAULT_FRAME_TIME_NOISE_PCT: f64 = 2.5;
pub const DEFAULT_STUTTER_RATE_MIN_ABS: f64 = 0.5;
pub const DEFAULT_UTIL_NOISE_ABS_PCT: f64 = 3.0;
pub const DEFAULT_NET_LATENCY_NOISE_MS: f64 = 2.0;

static BENCH_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptureQualityTier {
    High,
    Moderate,
    Low,
    Insufficient,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkNetworkMetrics {
    pub target_ip: Option<String>,
    pub latency_avg_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub packet_loss_pct: Option<f64>,
    pub measured: bool,
    pub error_note: Option<String>,
}

impl BenchmarkNetworkMetrics {
    /// Derive network latency, jitter (half-range spread across bounded ICMP probes), and
    /// packet loss honestly from an explicit opt-in `PingTestResult`.
    pub fn from_ping_result(ping: &PingTestResult) -> Self {
        if let Some(ref err) = ping.error_note {
            return Self {
                target_ip: Some(ping.target_ip.clone()),
                latency_avg_ms: ping.avg_rtt_ms.filter(|v| v.is_finite() && *v >= 0.0),
                jitter_ms: None,
                packet_loss_pct: if ping.packet_loss_pct.is_finite() {
                    Some(ping.packet_loss_pct.clamp(0.0, 100.0))
                } else {
                    None
                },
                measured: false,
                error_note: Some(err.clone()),
            };
        }
        let latency = ping.avg_rtt_ms.filter(|v| v.is_finite() && *v >= 0.0);
        let jitter = match (ping.min_rtt_ms, ping.max_rtt_ms) {
            (Some(lo), Some(hi)) if lo.is_finite() && hi.is_finite() && hi >= lo => {
                Some((hi - lo) * 0.5)
            }
            _ => None,
        };
        let loss = if ping.packet_loss_pct.is_finite() {
            Some(ping.packet_loss_pct.clamp(0.0, 100.0))
        } else {
            None
        };
        Self {
            target_ip: Some(ping.target_ip.clone()),
            latency_avg_ms: latency,
            jitter_ms: jitter,
            packet_loss_pct: loss,
            measured: latency.is_some() && ping.probes_received > 0,
            error_note: if ping.probes_received == 0 {
                Some("0 ICMP echo replies received (network timeout or host unreachable).".into())
            } else {
                None
            },
        }
    }

    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            target_ip: None,
            latency_avg_ms: None,
            jitter_ms: None,
            packet_loss_pct: None,
            measured: false,
            error_note: Some(reason.into()),
        }
    }
}

/// Recorded comparison conditions for a benchmark run. Missing values remain `None` honestly.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkConditions {
    pub game_name: String,
    pub executable: Option<String>,
    pub game_version: Option<String>,
    pub resolution: Option<String>,
    pub graphics_settings: Option<String>,
    pub fps_cap: Option<u32>,
    pub gpu_driver_version: Option<String>,
    pub cpu_model: Option<String>,
    pub gpu_model: Option<String>,
    pub capture_duration_s: f64,
    pub capture_quality: CaptureQualityTier,
    pub sample_count: usize,
    pub active_power_plan: Option<String>,
    pub foreground_ratio_pct: Option<f64>,
    pub background_excluded_s: f64,
    pub data_origin: SavedDataOrigin,
    /// Strictly `true` ONLY for isolated unit/test fixtures; NEVER presented as live measurements.
    #[serde(default)]
    pub is_synthetic_fixture: bool,
}

/// Optional user-annotated or environment-detected conditions attached to a recorded session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionConditionAnnotations {
    #[serde(default)]
    pub game_version: Option<String>,
    #[serde(default)]
    pub resolution: Option<String>,
    #[serde(default)]
    pub graphics_settings: Option<String>,
    #[serde(default)]
    pub fps_cap: Option<u32>,
    #[serde(default)]
    pub gpu_driver_version: Option<String>,
    #[serde(default)]
    pub cpu_model: Option<String>,
    #[serde(default)]
    pub gpu_model: Option<String>,
    #[serde(default)]
    pub active_power_plan: Option<String>,
}

/// Complete, canonical benchmark metrics extracted from a recorded game session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkRunSnapshot {
    pub session_id: String,
    pub recorded_at_unix_ms: i64,
    pub scope: AnalysisScope,
    pub conditions: BenchmarkConditions,

    // Frame performance metrics (canonical PresentMon calculations)
    pub avg_fps: Option<f64>,
    pub low_1_pct_fps: Option<f64>,
    pub low_0_1_pct_fps: Option<f64>,
    pub p50_frame_time_ms: Option<f64>,
    pub p95_frame_time_ms: Option<f64>,
    pub p99_frame_time_ms: Option<f64>,
    pub stutter_count: usize,
    pub stutters_per_min: Option<f64>,

    // System utilization & contextual metrics
    pub cpu_util_avg_pct: Option<f64>,
    pub gpu_util_avg_pct: Option<f64>,
    pub ram_used_avg_mb: Option<f64>,
    pub ram_total_mb: Option<u64>,
    pub vram_used_avg_mb: Option<f64>,
    pub vram_total_mb: Option<u64>,
    /// Strictly contextual — fewer background processes NEVER proves gaming performance gain.
    pub background_process_count: Option<usize>,

    // Optional network metrics (honestly None/unmeasured unless explicitly measured)
    #[serde(default)]
    pub network: BenchmarkNetworkMetrics,
}

impl BenchmarkRunSnapshot {
    /// Extract canonical benchmark metrics from a full `SavedGameSessionRecord`.
    pub fn from_saved_record(
        record: &SavedGameSessionRecord,
        scope: AnalysisScope,
        annotations: &SessionConditionAnnotations,
        network: Option<BenchmarkNetworkMetrics>,
        background_process_count: Option<usize>,
    ) -> Self {
        let stats = record.effective_display_summary(scope);
        let summary = &record.summary;

        let (
            sample_count,
            duration_s,
            avg_fps,
            low_1,
            low_0_1,
            p50_ms,
            p95_ms,
            p99_ms,
            stutter_count,
            stutters_per_min,
        ) = if let Some(s) = stats {
            let dur = s.duration_s.max(0.0);
            let spm = if dur >= 1.0 {
                Some((s.confirmed_focused_stutter_count as f64) / (dur / 60.0))
            } else {
                None
            };
            (
                s.frame_count,
                dur,
                finite_pos(s.avg_fps),
                s.canonical_1_pct_low_fps(),
                s.canonical_0_1_pct_low_fps(),
                finite_pos(s.median_frame_time_ms),
                finite_pos(s.p95_frame_time_ms),
                finite_pos(s.p99_frame_time_ms),
                s.confirmed_focused_stutter_count,
                spm,
            )
        } else {
            let dur = (summary.focused_duration_ms.max(summary.duration_ms).max(0) as f64) / 1000.0;
            (
                summary.focused_frame_count.max(summary.full_frame_count),
                dur,
                summary.avg_fps.and_then(finite_pos),
                summary.canonical_1_pct_low_fps(),
                summary.canonical_0_1_pct_low_fps(),
                None,
                summary.p95_frame_time_ms.and_then(finite_pos),
                summary.p99_frame_time_ms.and_then(finite_pos),
                summary.stutter_count,
                summary
                    .stutters_per_min
                    .filter(|v| v.is_finite() && *v >= 0.0),
            )
        };

        let total_dur_s = (summary.duration_ms.max(0) as f64) / 1000.0;
        let bg_excl_s = summary.total_excluded_time_s();
        let fg_ratio = if total_dur_s > 0.0 {
            Some((((total_dur_s - bg_excl_s).max(0.0)) / total_dur_s * 100.0).clamp(0.0, 100.0))
        } else {
            None
        };

        let capture_quality =
            classify_capture_quality(sample_count, duration_s, fg_ratio, summary.data_origin);
        let exe_basename = summary
            .exe_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name().and_then(|f| f.to_str()))
            .map(ToString::to_string);

        let gpu_model = annotations.gpu_model.clone().or_else(|| {
            record
                .telemetry_frames
                .first()
                .map(|f| f.gpu.model_name.clone())
                .filter(|m| !m.trim().is_empty())
        });

        let bg_proc = background_process_count.or_else(|| {
            let counts: Vec<usize> = record
                .telemetry_frames
                .iter()
                .map(|f| f.top_processes.len())
                .filter(|&c| c > 0)
                .collect();
            if counts.is_empty() {
                None
            } else {
                Some(counts.iter().sum::<usize>() / counts.len())
            }
        });

        let agg = &summary.telemetry_agg;
        Self {
            session_id: summary.session_id.clone(),
            recorded_at_unix_ms: summary.primary_sort_timestamp_ms(),
            scope,
            conditions: BenchmarkConditions {
                game_name: summary.game_name.clone(),
                executable: exe_basename,
                game_version: annotations.game_version.clone(),
                resolution: annotations.resolution.clone(),
                graphics_settings: annotations.graphics_settings.clone(),
                fps_cap: annotations.fps_cap,
                gpu_driver_version: annotations.gpu_driver_version.clone(),
                cpu_model: annotations.cpu_model.clone(),
                gpu_model,
                capture_duration_s: duration_s,
                capture_quality,
                sample_count,
                active_power_plan: annotations.active_power_plan.clone(),
                foreground_ratio_pct: fg_ratio,
                background_excluded_s: bg_excl_s,
                data_origin: summary.data_origin,
                is_synthetic_fixture: false,
            },
            avg_fps,
            low_1_pct_fps: low_1,
            low_0_1_pct_fps: low_0_1,
            p50_frame_time_ms: p50_ms,
            p95_frame_time_ms: p95_ms,
            p99_frame_time_ms: p99_ms,
            stutter_count,
            stutters_per_min,
            cpu_util_avg_pct: agg.cpu_util_avg_pct.filter(|v| v.is_finite()),
            gpu_util_avg_pct: agg.gpu_util_avg_pct.filter(|v| v.is_finite()),
            ram_used_avg_mb: agg.ram_used_avg_mb.filter(|v| v.is_finite()),
            ram_total_mb: agg.ram_total_mb,
            vram_used_avg_mb: agg.vram_used_avg_mb.filter(|v| v.is_finite()),
            vram_total_mb: agg.vram_total_mb,
            background_process_count: bg_proc,
            network: network.unwrap_or_else(|| {
                BenchmarkNetworkMetrics::unavailable(
                    "No opt-in network ping measurement was linked to this game session.",
                )
            }),
        }
    }

    /// Extract canonical benchmark metrics from an indexed `SavedSessionSummary` (fast path).
    pub fn from_saved_summary(
        summary: &SavedSessionSummary,
        annotations: &SessionConditionAnnotations,
        network: Option<BenchmarkNetworkMetrics>,
        background_process_count: Option<usize>,
    ) -> Self {
        let dur_s = (summary.focused_duration_ms.max(summary.duration_ms).max(0) as f64) / 1000.0;
        let total_dur_s = (summary.duration_ms.max(0) as f64) / 1000.0;
        let bg_excl_s = summary.total_excluded_time_s();
        let fg_ratio = if total_dur_s > 0.0 {
            Some((((total_dur_s - bg_excl_s).max(0.0)) / total_dur_s * 100.0).clamp(0.0, 100.0))
        } else {
            None
        };
        let samples = if summary.focused_frame_count > 0 {
            summary.focused_frame_count
        } else {
            summary.full_frame_count
        };
        let capture_quality =
            classify_capture_quality(samples, dur_s, fg_ratio, summary.data_origin);
        let exe_basename = summary
            .exe_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name().and_then(|f| f.to_str()))
            .map(ToString::to_string);
        let agg = &summary.telemetry_agg;
        // Derive P50 estimate ONLY as None when summary doesn't carry median_frame_time_ms
        // (full record supplies exact P50; never fabricate P50 from Avg FPS!).
        Self {
            session_id: summary.session_id.clone(),
            recorded_at_unix_ms: summary.primary_sort_timestamp_ms(),
            scope: summary.primary_scope,
            conditions: BenchmarkConditions {
                game_name: summary.game_name.clone(),
                executable: exe_basename,
                game_version: annotations.game_version.clone(),
                resolution: annotations.resolution.clone(),
                graphics_settings: annotations.graphics_settings.clone(),
                fps_cap: annotations.fps_cap,
                gpu_driver_version: annotations.gpu_driver_version.clone(),
                cpu_model: annotations.cpu_model.clone(),
                gpu_model: annotations.gpu_model.clone(),
                capture_duration_s: dur_s,
                capture_quality,
                sample_count: samples,
                active_power_plan: annotations.active_power_plan.clone(),
                foreground_ratio_pct: fg_ratio,
                background_excluded_s: bg_excl_s,
                data_origin: summary.data_origin,
                is_synthetic_fixture: false,
            },
            avg_fps: summary.avg_fps.and_then(finite_pos),
            low_1_pct_fps: summary.canonical_1_pct_low_fps(),
            low_0_1_pct_fps: summary.canonical_0_1_pct_low_fps(),
            p50_frame_time_ms: None,
            p95_frame_time_ms: summary.p95_frame_time_ms.and_then(finite_pos),
            p99_frame_time_ms: summary.p99_frame_time_ms.and_then(finite_pos),
            stutter_count: summary.stutter_count,
            stutters_per_min: summary
                .stutters_per_min
                .filter(|v| v.is_finite() && *v >= 0.0),
            cpu_util_avg_pct: agg.cpu_util_avg_pct.filter(|v| v.is_finite()),
            gpu_util_avg_pct: agg.gpu_util_avg_pct.filter(|v| v.is_finite()),
            ram_used_avg_mb: agg.ram_used_avg_mb.filter(|v| v.is_finite()),
            ram_total_mb: agg.ram_total_mb,
            vram_used_avg_mb: agg.vram_used_avg_mb.filter(|v| v.is_finite()),
            vram_total_mb: agg.vram_total_mb,
            background_process_count,
            network: network.unwrap_or_else(|| {
                BenchmarkNetworkMetrics::unavailable(
                    "No opt-in network ping measurement was linked to this game session.",
                )
            }),
        }
    }

    /// Validate mathematical sanity of a run snapshot (catches NaN, Inf, inverted percentiles, etc.).
    pub fn validate_integrity(&self) -> Result<(), (String, String)> {
        if self.session_id.trim().is_empty() || self.conditions.game_name.trim().is_empty() {
            return Err((
                "Session is missing required identity or game name.".into(),
                "الجلسة تفتقد المعرّف أو اسم اللعبة المطلوب.",
            )
                .into_owned_pair());
        }
        if !self.conditions.capture_duration_s.is_finite()
            || self.conditions.capture_duration_s < 0.0
        {
            return Err((
                "Session has corrupted or negative capture duration.".into(),
                "تحتوي الجلسة على مدة التقاط تالفة أو سالبة.".into(),
            ));
        }
        for (label, val) in [
            ("avg_fps", self.avg_fps),
            ("low_1_pct_fps", self.low_1_pct_fps),
            ("low_0_1_pct_fps", self.low_0_1_pct_fps),
            ("p50_frame_time_ms", self.p50_frame_time_ms),
            ("p95_frame_time_ms", self.p95_frame_time_ms),
            ("p99_frame_time_ms", self.p99_frame_time_ms),
        ] {
            if let Some(v) = val {
                if !v.is_finite() || v <= 0.0 || v > 100_000.0 {
                    return Err((
                        format!("Session contains corrupted metric '{label}' = {v}."),
                        format!("تحتوي الجلسة على قيمة تالفة للمؤشر «{label}» = {v}."),
                    ));
                }
            }
        }
        if let (Some(p50), Some(p95)) = (self.p50_frame_time_ms, self.p95_frame_time_ms) {
            if p50 > p95 + 0.01 {
                return Err((
                    format!("Corrupted frame-time percentiles: P50 ({p50:.2} ms) > P95 ({p95:.2} ms)."),
                    format!("نسب توقيت الإطارات تالفة: P50 ({p50:.2} مللي ثانية) أكبر من P95 ({p95:.2} مللي ثانية)."),
                ));
            }
        }
        if let (Some(p95), Some(p99)) = (self.p95_frame_time_ms, self.p99_frame_time_ms) {
            if p95 > p99 + 0.01 {
                return Err((
                    format!("Corrupted frame-time percentiles: P95 ({p95:.2} ms) > P99 ({p99:.2} ms)."),
                    format!("نسب توقيت الإطارات تالفة: P95 ({p95:.2} مللي ثانية) أكبر من P99 ({p99:.2} مللي ثانية)."),
                ));
            }
        }
        if let (Some(avg), Some(l1)) = (self.avg_fps, self.low_1_pct_fps) {
            if l1 > avg * 1.05 {
                return Err((
                    format!("Corrupted FPS summary: 1% Low ({l1:.1}) exceeds Avg FPS ({avg:.1})."),
                    format!("ملخص FPS تالف: أدنى 1% ({l1:.1}) أعلى من متوسط الإطارات ({avg:.1})."),
                ));
            }
        }
        Ok(())
    }
}

trait PairStringHelper {
    fn into_owned_pair(self) -> (String, String);
}
impl PairStringHelper for (String, &'static str) {
    fn into_owned_pair(self) -> (String, String) {
        (self.0, self.1.to_string())
    }
}

fn finite_pos(v: f64) -> Option<f64> {
    (v.is_finite() && v > 0.0).then_some(v)
}

fn classify_capture_quality(
    samples: usize,
    duration_s: f64,
    fg_ratio: Option<f64>,
    origin: SavedDataOrigin,
) -> CaptureQualityTier {
    if origin == SavedDataOrigin::HardwareTelemetryOnly
        || samples < MIN_BENCHMARK_FRAMES
        || duration_s < MIN_BENCHMARK_DURATION_S
    {
        return CaptureQualityTier::Insufficient;
    }
    if fg_ratio.is_some_and(|r| r < MIN_FOREGROUND_RATIO_PCT) {
        return CaptureQualityTier::Low;
    }
    if samples >= 2000 && duration_s >= 60.0 && fg_ratio.unwrap_or(100.0) >= 90.0 {
        CaptureQualityTier::High
    } else {
        CaptureQualityTier::Moderate
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BenchmarkVerdict {
    MeasurableImprovement,
    MeasurableRegression,
    NoMeaningfulDifference,
    InsufficientEvidence,
    InvalidComparison,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MetricDirection {
    HigherIsBetter,
    LowerIsBetter,
    ContextualOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MetricOutcome {
    Improved,
    Regressed,
    WithinNoise,
    InsufficientSamples,
    Contextual,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ConditionVerificationStatus {
    /// All critical benchmark conditions (game, exe, CPU, GPU, driver, resolution, graphics preset, FPS cap)
    /// were recorded on every run and verified matching.
    AllCriticalVerifiedMatching,
    /// No critical conflicts were found, but one or more critical conditions were unrecorded (`None`).
    /// Never treated as verified matching.
    #[default]
    MissingCriticalMetadata,
    /// One or more critical conditions explicitly disagreed across compared runs.
    CriticalMismatchInvalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum StatisticalConfidence {
    /// Paired repeated runs (`n_a == n_b >= 2`), all critical conditions verified matching,
    /// empirical A/A noise calibration applied, and paired t-test consistent.
    VerifiedPairedMultiRun,
    /// Single-run comparison (`n_a < 2 || n_b < 2`): cannot establish repeatability or statistical proof.
    PreliminarySingleRunUnverified,
    /// Repeated runs had mismatched counts (`n_a != n_b`): valid pairing required for verified claims.
    UnpairedMultiRunUnverified,
    /// Repeated runs passed pairing, but missing critical metadata prevents verified condition matching.
    UnverifiedMissingCriticalConditions,
    #[default]
    Insufficient,
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkMetricDelta {
    pub key: String,
    pub label_en: String,
    pub label_ar: String,
    pub unit: String,
    pub direction: MetricDirection,
    pub baseline_mean: Option<f64>,
    pub candidate_mean: Option<f64>,
    pub baseline_stddev: Option<f64>,
    pub candidate_stddev: Option<f64>,
    pub delta_abs: Option<f64>,
    pub delta_pct: Option<f64>,
    pub noise_threshold_pct: Option<f64>,
    pub noise_threshold_abs: Option<f64>,
    pub paired_t_stat: Option<f64>,
    pub outcome: MetricOutcome,
    pub note_en: Option<String>,
    pub note_ar: Option<String>,
}

/// Empirical A/A repeatability noise floor computed from repeated baseline runs (`n >= 2`),
/// or conservative default thresholds when only a single baseline run is available.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AaNoiseFloor {
    pub calibrated_from_aa: bool,
    pub aa_run_count: usize,
    pub avg_fps_noise_pct: f64,
    pub low_1_pct_noise_pct: f64,
    pub low_0_1_pct_noise_pct: f64,
    pub frame_time_noise_pct: f64,
    pub stutter_rate_noise_abs: f64,
    pub explanation_en: String,
    pub explanation_ar: String,
}

/// Estimate repeatability noise from repeated A/A runs of the same baseline condition.
pub fn estimate_aa_noise(baseline_runs: &[BenchmarkRunSnapshot]) -> AaNoiseFloor {
    if baseline_runs.len() < 2 {
        return AaNoiseFloor {
            calibrated_from_aa: false,
            aa_run_count: baseline_runs.len(),
            avg_fps_noise_pct: DEFAULT_AVG_FPS_NOISE_PCT,
            low_1_pct_noise_pct: DEFAULT_LOW_1_PCT_NOISE_PCT,
            low_0_1_pct_noise_pct: DEFAULT_LOW_0_1_PCT_NOISE_PCT,
            frame_time_noise_pct: DEFAULT_FRAME_TIME_NOISE_PCT,
            stutter_rate_noise_abs: DEFAULT_STUTTER_RATE_MIN_ABS,
            explanation_en: "Single baseline run: using conservative default noise floors (±2.0% Avg FPS, ±3.5% 1% Low, ±5.0% 0.1% Low). Record 2+ baseline runs for empirical A/A calibration.".into(),
            explanation_ar: "جلسة أساس واحدة فقط: يتم استخدام عتبات ضجيج افتراضية محافظة (±2.0% لمتوسط FPS، ±3.5% لأدنى 1%، ±5.0% لأدنى 0.1%). سجّل جلستَي أساس أو أكثر لمعايرة ضجيج A/A فعلياً.".into(),
        };
    }

    let avg_vals: Vec<f64> = baseline_runs.iter().filter_map(|r| r.avg_fps).collect();
    let l1_vals: Vec<f64> = baseline_runs
        .iter()
        .filter_map(|r| r.low_1_pct_fps)
        .collect();
    let l01_vals: Vec<f64> = baseline_runs
        .iter()
        .filter_map(|r| r.low_0_1_pct_fps)
        .collect();
    let p99_vals: Vec<f64> = baseline_runs
        .iter()
        .filter_map(|r| r.p99_frame_time_ms)
        .collect();
    let stut_vals: Vec<f64> = baseline_runs
        .iter()
        .filter_map(|r| r.stutters_per_min)
        .collect();

    // Empirical repeatability threshold = max(default_min_floor, 2 * sample_CV%) so noisy runs
    // raise the bar honestly while identical A/A runs never collapse noise floor to 0.0%.
    let avg_noise = empirical_cv_floor(&avg_vals, 1.5, DEFAULT_AVG_FPS_NOISE_PCT);
    let l1_noise = empirical_cv_floor(&l1_vals, 2.5, DEFAULT_LOW_1_PCT_NOISE_PCT);
    let l01_noise = empirical_cv_floor(&l01_vals, 3.5, DEFAULT_LOW_0_1_PCT_NOISE_PCT);
    let ft_noise = empirical_cv_floor(&p99_vals, 2.0, DEFAULT_FRAME_TIME_NOISE_PCT);
    let stut_noise = sample_stddev(&stut_vals)
        .map(|s| (2.0 * s).max(DEFAULT_STUTTER_RATE_MIN_ABS))
        .unwrap_or(DEFAULT_STUTTER_RATE_MIN_ABS);

    AaNoiseFloor {
        calibrated_from_aa: true,
        aa_run_count: baseline_runs.len(),
        avg_fps_noise_pct: avg_noise,
        low_1_pct_noise_pct: l1_noise,
        low_0_1_pct_noise_pct: l01_noise,
        frame_time_noise_pct: ft_noise,
        stutter_rate_noise_abs: stut_noise,
        explanation_en: format!(
            "Empirically calibrated from {} baseline A/A runs (2×SD repeatability band: ±{:.2}% Avg FPS, ±{:.2}% 1% Low, ±{:.2}% P99).",
            baseline_runs.len(),
            avg_noise,
            l1_noise,
            ft_noise
        ),
        explanation_ar: format!(
            "معايرة تجريبية لضجيج A/A من {} جلسات أساس (نطاق التكرارية 2×SD: ±{:.2}% لمتوسط FPS، ±{:.2}% لأدنى 1%، ±{:.2}% لـ P99).",
            baseline_runs.len(),
            avg_noise,
            l1_noise,
            ft_noise
        ),
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkComparisonReport {
    pub verdict: BenchmarkVerdict,
    #[serde(default)]
    pub statistical_confidence: StatisticalConfidence,
    #[serde(default)]
    pub condition_verification: ConditionVerificationStatus,
    pub paired_analysis_used: bool,
    pub baseline_run_count: usize,
    pub candidate_run_count: usize,
    pub contains_synthetic_fixtures: bool,
    pub noise_floor: AaNoiseFloor,
    pub validity_blockers_en: Vec<String>,
    pub validity_blockers_ar: Vec<String>,
    #[serde(default)]
    pub missing_critical_metadata_en: Vec<String>,
    #[serde(default)]
    pub missing_critical_metadata_ar: Vec<String>,
    pub missing_metadata_notes_en: Vec<String>,
    pub missing_metadata_notes_ar: Vec<String>,
    pub methodology_summary_en: String,
    pub methodology_summary_ar: String,
    pub verdict_explanation_en: String,
    pub verdict_explanation_ar: String,
    pub metrics: Vec<BenchmarkMetricDelta>,
}

/// Compare one or more baseline ("Before") runs against one or more candidate ("After") runs.
///
/// Automatically performs:
/// 1. Data integrity validation (rejects corrupted/NaN/inverted metrics).
/// 2. Strict condition compatibility gating (game, exe, hardware, driver, resolution, preset, FPS cap).
/// 3. Sample-count, duration, and foreground-ratio evidence checks.
/// 4. Empirical A/A noise estimation (or conservative single-run noise floor).
/// 5. Paired A/B t-test when `baseline.len() == candidate.len() >= 2` (or group mean comparison).
/// 6. Honest 5-state classification without claiming causality from incomparable runs or process count.
pub fn compare_benchmark_groups(
    baseline_runs: &[BenchmarkRunSnapshot],
    candidate_runs: &[BenchmarkRunSnapshot],
) -> BenchmarkComparisonReport {
    let noise_floor = estimate_aa_noise(baseline_runs);
    let contains_synthetic = baseline_runs
        .iter()
        .chain(candidate_runs.iter())
        .any(|r| r.conditions.is_synthetic_fixture);
    let paired_used = baseline_runs.len() >= 2 && baseline_runs.len() == candidate_runs.len();

    let mut blockers_en = Vec::new();
    let mut blockers_ar = Vec::new();
    let mut missing_critical_en = Vec::new();
    let mut missing_critical_ar = Vec::new();
    let mut missing_en = Vec::new();
    let mut missing_ar = Vec::new();

    if baseline_runs.is_empty() || candidate_runs.is_empty() {
        blockers_en.push(
            "Select at least one baseline (Before) run and one candidate (After) run.".into(),
        );
        blockers_ar.push("اختر جلسة أساس (قبل) واحدة وجلسة مقارنة (بعد) واحدة على الأقل.".into());
        return build_invalid_report(
            BenchmarkVerdict::InsufficientEvidence,
            StatisticalConfidence::Insufficient,
            ConditionVerificationStatus::MissingCriticalMetadata,
            baseline_runs.len(),
            candidate_runs.len(),
            paired_used,
            contains_synthetic,
            noise_floor,
            blockers_en,
            blockers_ar,
            missing_critical_en,
            missing_critical_ar,
            missing_en,
            missing_ar,
            vec![],
        );
    }

    // 1. Validate mathematical integrity of every run
    let mut hard_invalid = false;
    for run in baseline_runs.iter().chain(candidate_runs.iter()) {
        if let Err((en, ar)) = run.validate_integrity() {
            hard_invalid = true;
            blockers_en.push(format!("[{}] {en}", run.session_id));
            blockers_ar.push(format!("[{}] {ar}", run.session_id));
        }
    }

    // 2. Check condition compatibility across all runs vs first baseline reference
    let ref_c = &baseline_runs[0].conditions;
    for run in baseline_runs.iter().skip(1).chain(candidate_runs.iter()) {
        let c = &run.conditions;
        if !ref_c.game_name.eq_ignore_ascii_case(&c.game_name) {
            hard_invalid = true;
            blockers_en.push(format!(
                "Different games compared: '{}' vs '{}'. Cannot compare performance across different titles.",
                ref_c.game_name, c.game_name
            ));
            blockers_ar.push(format!(
                "مقارنة لعبتين مختلفتين: «{}» مقابل «{}». لا يمكن مقارنة الأداء بين ألعاب مختلفة.",
                ref_c.game_name, c.game_name
            ));
        }
        if let (Some(a), Some(b)) = (&ref_c.executable, &c.executable) {
            if !a.eq_ignore_ascii_case(b) {
                hard_invalid = true;
                blockers_en.push(format!("Different executables: '{a}' vs '{b}'."));
                blockers_ar.push(format!("ملفات تنفيذية مختلفة: «{a}» مقابل «{b}»."));
            }
        }
        if let (Some(a), Some(b)) = (&ref_c.gpu_model, &c.gpu_model) {
            if !a.eq_ignore_ascii_case(b) {
                hard_invalid = true;
                blockers_en.push(format!("Different GPU hardware: '{a}' vs '{b}'."));
                blockers_ar.push(format!("بطاقة رسوميات مختلفة: «{a}» مقابل «{b}»."));
            }
        }
        if let (Some(a), Some(b)) = (&ref_c.cpu_model, &c.cpu_model) {
            if !a.eq_ignore_ascii_case(b) {
                hard_invalid = true;
                blockers_en.push(format!("Different CPU hardware: '{a}' vs '{b}'."));
                blockers_ar.push(format!("معالج مختلف: «{a}» مقابل «{b}»."));
            }
        }
        if let (Some(a), Some(b)) = (&ref_c.gpu_driver_version, &c.gpu_driver_version) {
            if !a.eq_ignore_ascii_case(b) {
                hard_invalid = true;
                blockers_en.push(format!(
                    "Different GPU driver versions: '{a}' vs '{b}'. Driver changes confound tweak attribution."
                ));
                blockers_ar.push(format!(
                    "إصدار تعريف البطاقة الرسومية مختلف: «{a}» مقابل «{b}». تغيّر التعريف يبطل نسب الفارق للتحسينات."
                ));
            }
        }
        if let (Some(a), Some(b)) = (&ref_c.resolution, &c.resolution) {
            if !a.eq_ignore_ascii_case(b) {
                hard_invalid = true;
                blockers_en.push(format!("Different display resolutions: '{a}' vs '{b}'."));
                blockers_ar.push(format!("دقة عرض مختلفة: «{a}» مقابل «{b}»."));
            }
        }
        if let (Some(a), Some(b)) = (&ref_c.graphics_settings, &c.graphics_settings) {
            if !a.eq_ignore_ascii_case(b) {
                hard_invalid = true;
                blockers_en.push(format!("Different graphics presets: '{a}' vs '{b}'."));
                blockers_ar.push(format!("إعدادات رسوميات مختلفة: «{a}» مقابل «{b}»."));
            }
        }
        if let (Some(a), Some(b)) = (ref_c.fps_cap, c.fps_cap) {
            if a != b {
                hard_invalid = true;
                blockers_en.push(format!(
                    "Different FPS caps configured: {a} FPS vs {b} FPS."
                ));
                blockers_ar.push(format!("حد الإطارات (FPS Cap) مختلف: {a} مقابل {b}."));
            }
        }
        if ref_c.data_origin != c.data_origin {
            hard_invalid = true;
            blockers_en.push(format!(
                "Different capture origins: {:?} vs {:?}.",
                ref_c.data_origin, c.data_origin
            ));
            blockers_ar.push(format!(
                "مصدر التقاط مختلف: {:?} مقابل {:?}.",
                ref_c.data_origin, c.data_origin
            ));
        }
        if ref_c.is_synthetic_fixture != c.is_synthetic_fixture {
            hard_invalid = true;
            blockers_en
                .push("Cannot mix synthetic test fixtures with live recorded sessions.".into());
            blockers_ar.push("لا يمكن خلط عينات الاختبار الاصطناعية مع جلسات القياس الحية.".into());
        }
    }

    // 3. Record missing metadata honestly (never fabricated) and separate CRITICAL vs advisory metadata
    let mut check_missing =
        |label_en: &str, label_ar: &str, any_missing: bool, is_critical: bool| {
            if any_missing {
                let note_en =
                    format!("{label_en} was not recorded on one or more sessions (unverified).");
                let note_ar = format!("بيانات {label_ar} غير مسجّلة في جلسة أو أكثر (غير موثّقة).");
                if is_critical {
                    missing_critical_en.push(note_en.clone());
                    missing_critical_ar.push(note_ar.clone());
                }
                missing_en.push(note_en);
                missing_ar.push(note_ar);
            }
        };
    let all_runs: Vec<&BenchmarkRunSnapshot> =
        baseline_runs.iter().chain(candidate_runs.iter()).collect();
    check_missing(
        "Executable",
        "الملف التنفيذي للعبة",
        all_runs.iter().any(|r| r.conditions.executable.is_none()),
        true,
    );
    check_missing(
        "CPU model",
        "طراز المعالج",
        all_runs.iter().any(|r| r.conditions.cpu_model.is_none()),
        true,
    );
    check_missing(
        "GPU model",
        "طراز البطاقة الرسومية",
        all_runs.iter().any(|r| r.conditions.gpu_model.is_none()),
        true,
    );
    check_missing(
        "GPU driver version",
        "إصدار تعريف البطاقة",
        all_runs
            .iter()
            .any(|r| r.conditions.gpu_driver_version.is_none()),
        true,
    );
    check_missing(
        "Resolution",
        "دقة الشاشة",
        all_runs.iter().any(|r| r.conditions.resolution.is_none()),
        true,
    );
    check_missing(
        "Graphics settings",
        "إعدادات الرسوميات",
        all_runs
            .iter()
            .any(|r| r.conditions.graphics_settings.is_none()),
        true,
    );
    check_missing(
        "FPS cap",
        "حد الإطارات (FPS Cap)",
        all_runs.iter().any(|r| r.conditions.fps_cap.is_none()),
        true,
    );
    check_missing(
        "Game version",
        "إصدار اللعبة",
        all_runs.iter().any(|r| r.conditions.game_version.is_none()),
        false,
    );
    check_missing(
        "Active power plan",
        "خطة الطاقة النشطة",
        all_runs
            .iter()
            .any(|r| r.conditions.active_power_plan.is_none()),
        false,
    );

    let condition_verification = if hard_invalid {
        ConditionVerificationStatus::CriticalMismatchInvalid
    } else if !missing_critical_en.is_empty() {
        ConditionVerificationStatus::MissingCriticalMetadata
    } else {
        ConditionVerificationStatus::AllCriticalVerifiedMatching
    };

    // 4. Build all metric deltas (still shown transparently even when invalid or insufficient!)
    let metrics =
        compute_all_metric_deltas(baseline_runs, candidate_runs, &noise_floor, paired_used);

    if hard_invalid {
        return build_invalid_report(
            BenchmarkVerdict::InvalidComparison,
            StatisticalConfidence::Invalid,
            ConditionVerificationStatus::CriticalMismatchInvalid,
            baseline_runs.len(),
            candidate_runs.len(),
            paired_used,
            contains_synthetic,
            noise_floor,
            blockers_en,
            blockers_ar,
            missing_critical_en,
            missing_critical_ar,
            missing_en,
            missing_ar,
            metrics,
        );
    }

    // 5. Evidence sufficiency checks (sample count, capture duration, foreground ratio)
    let mut insufficient = false;
    for run in &all_runs {
        if run.conditions.data_origin == SavedDataOrigin::HardwareTelemetryOnly {
            insufficient = true;
            blockers_en.push(format!(
                "[{}] Hardware-telemetry-only session has no PresentMon frame-time data.",
                run.session_id
            ));
            blockers_ar.push(format!(
                "[{}] جلسة قياسات عتاد فقط ولا تحتوي على بيانات إطارات PresentMon.",
                run.session_id
            ));
        }
        if run.conditions.sample_count < MIN_BENCHMARK_FRAMES {
            insufficient = true;
            blockers_en.push(format!(
                "[{}] Insufficient frame samples ({} < {MIN_BENCHMARK_FRAMES} minimum).",
                run.session_id, run.conditions.sample_count
            ));
            blockers_ar.push(format!(
                "[{}] عدد عينات الإطارات غير كافٍ ({} أقل من الحد الأدنى {MIN_BENCHMARK_FRAMES}).",
                run.session_id, run.conditions.sample_count
            ));
        }
        if run.conditions.capture_duration_s < MIN_BENCHMARK_DURATION_S {
            insufficient = true;
            blockers_en.push(format!(
                "[{}] Capture duration too short ({:.1}s < {MIN_BENCHMARK_DURATION_S:.0}s minimum).",
                run.session_id, run.conditions.capture_duration_s
            ));
            blockers_ar.push(format!(
                "[{}] مدة الالتقاط قصيرة جداً ({:.1} ثانية أقل من الحد الأدنى {MIN_BENCHMARK_DURATION_S:.0} ثانية).",
                run.session_id, run.conditions.capture_duration_s
            ));
        }
        if let Some(fg) = run.conditions.foreground_ratio_pct {
            if fg < MIN_FOREGROUND_RATIO_PCT {
                insufficient = true;
                blockers_en.push(format!(
                    "[{}] Low foreground focus ratio ({fg:.1}% < {MIN_FOREGROUND_RATIO_PCT:.0}% minimum).",
                    run.session_id
                ));
                blockers_ar.push(format!(
                    "[{}] نسبة التركيز في الواجهة الأمامية منخفضة ({fg:.1}% أقل من {MIN_FOREGROUND_RATIO_PCT:.0}%).",
                    run.session_id
                ));
            }
        }
    }

    let primary_keys = [
        "avg_fps",
        "low_1_pct_fps",
        "low_0_1_pct_fps",
        "p50_frame_time_ms",
        "p95_frame_time_ms",
        "p99_frame_time_ms",
        "stutters_per_min",
    ];
    let primary_metrics: Vec<&BenchmarkMetricDelta> = metrics
        .iter()
        .filter(|m| {
            primary_keys.contains(&m.key.as_str())
                && m.outcome != MetricOutcome::Unavailable
                && m.outcome != MetricOutcome::InsufficientSamples
        })
        .collect();

    if insufficient || primary_metrics.is_empty() {
        if primary_metrics.is_empty() {
            blockers_en.push(
                "No comparable primary FPS or frame-time metrics met minimum sample thresholds."
                    .into(),
            );
            blockers_ar.push(
                "لا توجد مؤشرات إطارات أو توقيت إطارات أساسية حققت الحد الأدنى لعدد العينات.".into(),
            );
        }
        return build_invalid_report(
            BenchmarkVerdict::InsufficientEvidence,
            StatisticalConfidence::Insufficient,
            condition_verification,
            baseline_runs.len(),
            candidate_runs.len(),
            paired_used,
            contains_synthetic,
            noise_floor,
            blockers_en,
            blockers_ar,
            missing_critical_en,
            missing_critical_ar,
            missing_en,
            missing_ar,
            metrics,
        );
    }

    let statistical_confidence = if baseline_runs.len() < 2 || candidate_runs.len() < 2 {
        StatisticalConfidence::PreliminarySingleRunUnverified
    } else if !paired_used {
        StatisticalConfidence::UnpairedMultiRunUnverified
    } else if condition_verification == ConditionVerificationStatus::MissingCriticalMetadata {
        StatisticalConfidence::UnverifiedMissingCriticalConditions
    } else {
        StatisticalConfidence::VerifiedPairedMultiRun
    };

    // 6. Synthesize overall verdict STRICTLY from primary frame metrics (NEVER process count!)
    let improved_count = primary_metrics
        .iter()
        .filter(|m| m.outcome == MetricOutcome::Improved)
        .count();
    let regressed_count = primary_metrics
        .iter()
        .filter(|m| m.outcome == MetricOutcome::Regressed)
        .count();

    let (verdict, exp_en, exp_ar) = if regressed_count > 0 && improved_count == 0 {
        (
            BenchmarkVerdict::MeasurableRegression,
            format!(
                "Measurable regression detected across {regressed_count} primary frame metric(s) exceeding the repeatability noise floor. Review individual deltas and consider reverting recent changes."
            ),
            format!(
                "تم رصد تراجع قابل للقياس في {regressed_count} من مؤشرات الإطارات الأساسية يتجاوز عتبة الضجيج. راجع الفروقات الفردية وفكّر في التراجع عن التغييرات الأخيرة."
            ),
        )
    } else if improved_count > 0 && regressed_count == 0 {
        match statistical_confidence {
            StatisticalConfidence::VerifiedPairedMultiRun => (
                BenchmarkVerdict::MeasurableImprovement,
                format!(
                    "Statistically verified improvement observed across {improved_count} primary frame metric(s) across {} matched pairs with all critical conditions verified matching and zero primary regressions.",
                    baseline_runs.len()
                ),
                format!(
                    "تم رصد تحسّن موثّق إحصائياً في {improved_count} من مؤشرات الإطارات الأساسية عبر {} أزواج متطابقة مع التحقق من تطابق جميع الظروف الحرجة ودون أي تراجع في المؤشرات الأساسية.",
                    baseline_runs.len()
                ),
            ),
            StatisticalConfidence::PreliminarySingleRunUnverified => {
                blockers_en.push(
                    "Single-run comparison cannot establish statistical repeatability. Record at least 2 matched Before and 2 matched After runs to verify an improvement.".into(),
                );
                blockers_ar.push(
                    "مقارنة جلسة واحدة مقابل واحدة لا تثبت التكرارية الإحصائية. سجّل جلستَين متطابقتَين (قبل) وجلستَين (بعد) على الأقل لإثبات التحسّن.".into(),
                );
                (
                    BenchmarkVerdict::InsufficientEvidence,
                    format!(
                        "Preliminary single-run delta observed on {improved_count} primary metric(s), NOT a statistically verified improvement. Record >= 2 matched Before/After pairs to verify repeatability."
                    ),
                    format!(
                        "تم رصد فارق إيجابي مبدئي في جلسة واحدة ضمن {improved_count} من المؤشرات الأساسية، ولكنه لا يُعد تحسّناً موثّقاً إحصائياً. سجّل زوجَين متطابقَين (قبل/بعد) على الأقل للتحقق."
                    ),
                )
            }
            StatisticalConfidence::UnpairedMultiRunUnverified => {
                blockers_en.push(format!(
                    "Unpaired repeated-run counts ({} Before vs {} After). Equal matched pair counts (n_a == n_b >= 2) are required before declaring a verified improvement.",
                    baseline_runs.len(),
                    candidate_runs.len()
                ));
                blockers_ar.push(format!(
                    "عدد الجلسات غير متكافئ للأزواج ({} قبل مقابل {} بعد). يُشترط تساوي عدد الجلسات المتطابقة (n_a == n_b >= 2) لإعلان تحسّن موثّق.",
                    baseline_runs.len(),
                    candidate_runs.len()
                ));
                (
                    BenchmarkVerdict::InsufficientEvidence,
                    format!(
                        "Unpaired multi-run delta observed on {improved_count} primary metric(s), NOT a verified paired improvement ({} Before vs {} After). Select equal matched pairs to verify.",
                        baseline_runs.len(),
                        candidate_runs.len()
                    ),
                    format!(
                        "تم رصد فارق إيجابي في جلسات غير مزدوجة ({} قبل مقابل {} بعد) ضمن {improved_count} من المؤشرات الأساسية، ولا يُعد تحسّناً موثّقاً حتى تتساوى الأزواج المتطابقة.",
                        baseline_runs.len(),
                        candidate_runs.len()
                    ),
                )
            }
            StatisticalConfidence::UnverifiedMissingCriticalConditions => {
                blockers_en.push(
                    "Critical comparison conditions (executable, CPU/GPU, driver, resolution, graphics preset, or FPS cap) are missing on one or more sessions. Missing metadata is NOT treated as verified matching.".into(),
                );
                blockers_ar.push(
                    "توجد ظروف مقارنة حرجة مفقودة (الملف التنفيذي أو العتاد أو التعريف أو الدقة أو إعدادات الرسوميات أو حد الإطارات). البيانات المفقودة لا تُعامل أبداً على أنها متطابقة وموثّقة.".into(),
                );
                (
                    BenchmarkVerdict::InsufficientEvidence,
                    format!(
                        "Positive delta observed on {improved_count} primary metric(s), but missing critical condition metadata prevents verified attribution. Annotate all critical conditions before claiming improvement."
                    ),
                    format!(
                        "تم رصد فارق إيجابي في {improved_count} من المؤشرات الأساسية، لكن نقص بيانات الظروف الحرجة يمنع نسب التحسّن بشكل موثّق. وثّق جميع الظروف الحرجة أولاً."
                    ),
                )
            }
            _ => (
                BenchmarkVerdict::InsufficientEvidence,
                "Insufficient statistical confidence to declare a verified improvement.".into(),
                "الثقة الإحصائية غير كافية لإعلان تحسّن موثّق.".into(),
            ),
        }
    } else if improved_count > 0 && regressed_count > 0 {
        (
            BenchmarkVerdict::InsufficientEvidence,
            format!(
                "Mixed primary results ({improved_count} improved, {regressed_count} regressed — e.g. higher average FPS paired with worse 1% Low/P99). Additional matched runs are required."
            ),
            format!(
                "نتائج مختلطة في المؤشرات الأساسية ({improved_count} تحسّن مقابل {regressed_count} تراجع). يلزم إجراء جلسات متطابقة إضافية للحسم."
            ),
        )
    } else {
        (
            BenchmarkVerdict::NoMeaningfulDifference,
            "All primary FPS, frame-time percentile, and stutter metrics fall within the repeatability noise floor (no meaningful gaming performance difference observed).".into(),
            "تقع جميع مؤشرات الإطارات وتوقيت الإطارات والتقطيع ضمن نطاق ضجيج التكرارية (لا يوجد فرق أداء ذو دلالة).".into(),
        )
    };

    let (meth_en, meth_ar) = methodology_text(
        baseline_runs.len(),
        candidate_runs.len(),
        paired_used,
        &noise_floor,
    );

    BenchmarkComparisonReport {
        verdict,
        statistical_confidence,
        condition_verification,
        paired_analysis_used: paired_used,
        baseline_run_count: baseline_runs.len(),
        candidate_run_count: candidate_runs.len(),
        contains_synthetic_fixtures: contains_synthetic,
        noise_floor,
        validity_blockers_en: blockers_en,
        validity_blockers_ar: blockers_ar,
        missing_critical_metadata_en: missing_critical_en,
        missing_critical_metadata_ar: missing_critical_ar,
        missing_metadata_notes_en: missing_en,
        missing_metadata_notes_ar: missing_ar,
        methodology_summary_en: meth_en,
        methodology_summary_ar: meth_ar,
        verdict_explanation_en: exp_en,
        verdict_explanation_ar: exp_ar,
        metrics,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_invalid_report(
    verdict: BenchmarkVerdict,
    statistical_confidence: StatisticalConfidence,
    condition_verification: ConditionVerificationStatus,
    baseline_run_count: usize,
    candidate_run_count: usize,
    paired_analysis_used: bool,
    contains_synthetic_fixtures: bool,
    noise_floor: AaNoiseFloor,
    validity_blockers_en: Vec<String>,
    validity_blockers_ar: Vec<String>,
    missing_critical_metadata_en: Vec<String>,
    missing_critical_metadata_ar: Vec<String>,
    missing_metadata_notes_en: Vec<String>,
    missing_metadata_notes_ar: Vec<String>,
    metrics: Vec<BenchmarkMetricDelta>,
) -> BenchmarkComparisonReport {
    let (exp_en, exp_ar) = match verdict {
        BenchmarkVerdict::InvalidComparison => (
            "Invalid comparison: sessions do not share compatible game, hardware, driver, resolution, preset, FPS cap, or valid data. No causal performance claim can be made.".into(),
            "مقارنة غير صالحة: الجلسات لا تتطابق في اللعبة أو العتاد أو التعريف أو الدقة أو الإعدادات أو حد الإطارات أو تحتوي بيانات تالفة. لا يمكن الجزم بأي أثر للأداء.".into(),
        ),
        _ => (
            "Insufficient evidence: capture duration, frame sample count, or foreground focus did not meet minimum benchmark reliability thresholds.".into(),
            "أدلة غير كافية: مدة الالتقاط أو عدد الإطارات أو نسبة التركيز الأمامي لم تبلغ الحد الأدنى لموثوقية القياس.".into(),
        ),
    };
    let (meth_en, meth_ar) = methodology_text(
        baseline_run_count,
        candidate_run_count,
        paired_analysis_used,
        &noise_floor,
    );
    BenchmarkComparisonReport {
        verdict,
        statistical_confidence,
        condition_verification,
        paired_analysis_used,
        baseline_run_count,
        candidate_run_count,
        contains_synthetic_fixtures,
        noise_floor,
        validity_blockers_en,
        validity_blockers_ar,
        missing_critical_metadata_en,
        missing_critical_metadata_ar,
        missing_metadata_notes_en,
        missing_metadata_notes_ar,
        methodology_summary_en: meth_en,
        methodology_summary_ar: meth_ar,
        verdict_explanation_en: exp_en,
        verdict_explanation_ar: exp_ar,
        metrics,
    }
}

fn methodology_text(
    n_a: usize,
    n_b: usize,
    paired: bool,
    noise: &AaNoiseFloor,
) -> (String, String) {
    let mode_en = if paired {
        format!(
            "Paired A/B analysis ({n_a} matched pairs, two-tailed t-gate + repeatability band)."
        )
    } else if n_a > 1 || n_b > 1 {
        format!("Repeated-run group comparison ({n_a} Before vs {n_b} After, mean ± SD vs repeatability band).")
    } else {
        "Single-run comparison (1 Before vs 1 After against conservative repeatability noise floors).".into()
    };
    let mode_ar = if paired {
        format!("تحليل A/B مزدوج ({n_a} أزواج متطابقة، اختبار t ثنائي الطرف مع نطاق التكرارية).")
    } else if n_a > 1 || n_b > 1 {
        format!("مقارنة مجموعات متكررة ({n_a} قبل مقابل {n_b} بعد، المتوسط ± الانحراف المعياري مقابل عتبة الضجيج).")
    } else {
        "مقارنة جلسة واحدة مقابل واحدة وفق عتبات ضجيج محافظة.".into()
    };
    (
        format!("{mode_en} {}", noise.explanation_en),
        format!("{mode_ar} {}", noise.explanation_ar),
    )
}

fn compute_all_metric_deltas(
    a_runs: &[BenchmarkRunSnapshot],
    b_runs: &[BenchmarkRunSnapshot],
    noise: &AaNoiseFloor,
    paired: bool,
) -> Vec<BenchmarkMetricDelta> {
    let min_frames = a_runs
        .iter()
        .chain(b_runs.iter())
        .map(|r| r.conditions.sample_count)
        .min()
        .unwrap_or(0);
    let min_dur_s = a_runs
        .iter()
        .chain(b_runs.iter())
        .map(|r| r.conditions.capture_duration_s)
        .fold(f64::INFINITY, f64::min);
    let min_dur_s = if min_dur_s.is_finite() {
        min_dur_s
    } else {
        0.0
    };

    let apply_metric_floor = |mut m: BenchmarkMetricDelta, req_frames: usize, req_dur_s: f64| {
        if m.outcome != MetricOutcome::Unavailable
            && (min_frames < req_frames || min_dur_s < req_dur_s)
        {
            m.outcome = MetricOutcome::InsufficientSamples;
            m.note_en = Some(format!(
                "Insufficient samples for {}: requires >= {req_frames} frames and >= {req_dur_s:.0}s per run (observed min {min_frames} frames / {min_dur_s:.1}s).",
                m.label_en
            ));
            m.note_ar = Some(format!(
                "عينات غير كافية لمؤشر {}: يتطلب {req_frames} إطاراً و{req_dur_s:.0} ثانية على الأقل لكل جلسة (الأدنى المرصود {min_frames} إطاراً / {min_dur_s:.1} ثانية).",
                m.label_ar
            ));
        }
        m
    };

    let mut out = Vec::with_capacity(16);

    out.push(apply_metric_floor(
        eval_metric(
            "avg_fps",
            "Average FPS",
            "متوسط الإطارات (Avg FPS)",
            "FPS",
            MetricDirection::HigherIsBetter,
            &extract(a_runs, |r| r.avg_fps),
            &extract(b_runs, |r| r.avg_fps),
            Some(noise.avg_fps_noise_pct),
            None,
            paired,
            None,
            None,
        ),
        MIN_BENCHMARK_FRAMES,
        MIN_BENCHMARK_DURATION_S,
    ));
    out.push(apply_metric_floor(
        eval_metric(
            "low_1_pct_fps",
            "1% Low FPS",
            "أدنى 1% إطارات (1% Low)",
            "FPS",
            MetricDirection::HigherIsBetter,
            &extract(a_runs, |r| r.low_1_pct_fps),
            &extract(b_runs, |r| r.low_1_pct_fps),
            Some(noise.low_1_pct_noise_pct),
            None,
            paired,
            None,
            None,
        ),
        MIN_LOW_1_PCT_FRAMES,
        MIN_LOW_1_PCT_DURATION_S,
    ));
    out.push(apply_metric_floor(
        eval_metric(
            "low_0_1_pct_fps",
            "0.1% Low FPS",
            "أدنى 0.1% إطارات (0.1% Low)",
            "FPS",
            MetricDirection::HigherIsBetter,
            &extract(a_runs, |r| r.low_0_1_pct_fps),
            &extract(b_runs, |r| r.low_0_1_pct_fps),
            Some(noise.low_0_1_pct_noise_pct),
            None,
            paired,
            None,
            None,
        ),
        MIN_LOW_0_1_PCT_FRAMES,
        MIN_LOW_0_1_PCT_DURATION_S,
    ));
    out.push(apply_metric_floor(
        eval_metric(
            "p50_frame_time_ms",
            "P50 Frame Time (Median)",
            "الوسيط لزمن الإطار (P50)",
            "ms",
            MetricDirection::LowerIsBetter,
            &extract(a_runs, |r| r.p50_frame_time_ms),
            &extract(b_runs, |r| r.p50_frame_time_ms),
            Some(noise.frame_time_noise_pct),
            None,
            paired,
            None,
            None,
        ),
        MIN_BENCHMARK_FRAMES,
        MIN_BENCHMARK_DURATION_S,
    ));
    out.push(apply_metric_floor(
        eval_metric(
            "p95_frame_time_ms",
            "P95 Frame Time",
            "زمن الإطار P95",
            "ms",
            MetricDirection::LowerIsBetter,
            &extract(a_runs, |r| r.p95_frame_time_ms),
            &extract(b_runs, |r| r.p95_frame_time_ms),
            Some(noise.frame_time_noise_pct),
            None,
            paired,
            None,
            None,
        ),
        MIN_LOW_1_PCT_FRAMES,
        MIN_LOW_1_PCT_DURATION_S,
    ));
    out.push(apply_metric_floor(
        eval_metric(
            "p99_frame_time_ms",
            "P99 Frame Time",
            "زمن الإطار P99",
            "ms",
            MetricDirection::LowerIsBetter,
            &extract(a_runs, |r| r.p99_frame_time_ms),
            &extract(b_runs, |r| r.p99_frame_time_ms),
            Some(noise.frame_time_noise_pct),
            None,
            paired,
            None,
            None,
        ),
        MIN_LOW_1_PCT_FRAMES,
        MIN_LOW_1_PCT_DURATION_S,
    ));
    out.push(eval_metric(
        "stutter_count",
        "Confirmed Stutters",
        "التقطيع المؤكد",
        "count",
        MetricDirection::ContextualOnly,
        &extract(a_runs, |r| Some(r.stutter_count as f64)),
        &extract(b_runs, |r| Some(r.stutter_count as f64)),
        None,
        Some(1.0),
        paired,
        Some("Raw stutter counts depend on capture duration; use Stutters/min for normalized comparison.".into()),
        Some("العدد الخام يعتمد على مدة الالتقاط؛ اعتمد التقطيع/دقيقة للمقارنة المعيارية.".into()),
    ));
    out.push(apply_metric_floor(
        eval_metric(
            "stutters_per_min",
            "Stutters per Minute",
            "التقطيع في الدقيقة",
            "/min",
            MetricDirection::LowerIsBetter,
            &extract(a_runs, |r| r.stutters_per_min),
            &extract(b_runs, |r| r.stutters_per_min),
            Some(15.0),
            Some(noise.stutter_rate_noise_abs),
            paired,
            None,
            None,
        ),
        MIN_LOW_1_PCT_FRAMES,
        MIN_LOW_1_PCT_DURATION_S,
    ));
    out.push(eval_metric(
        "cpu_util_avg_pct",
        "CPU Utilization (Avg)",
        "متوسط استخدام المعالج",
        "%",
        MetricDirection::ContextualOnly,
        &extract(a_runs, |r| r.cpu_util_avg_pct),
        &extract(b_runs, |r| r.cpu_util_avg_pct),
        None,
        Some(DEFAULT_UTIL_NOISE_ABS_PCT),
        paired,
        Some("Contextual telemetry; higher CPU utilization can occur naturally alongside higher FPS.".into()),
        Some("مؤشر سياقي؛ قد يرتفع استخدام المعالج طبيعياً مع ارتفاع الإطارات.".into()),
    ));
    out.push(eval_metric(
        "gpu_util_avg_pct",
        "GPU Utilization (Avg)",
        "متوسط استخدام البطاقة الرسومية",
        "%",
        MetricDirection::ContextualOnly,
        &extract(a_runs, |r| r.gpu_util_avg_pct),
        &extract(b_runs, |r| r.gpu_util_avg_pct),
        None,
        Some(DEFAULT_UTIL_NOISE_ABS_PCT),
        paired,
        Some(
            "Contextual telemetry; higher GPU utilization can indicate reduced CPU bottlenecking."
                .into(),
        ),
        Some("مؤشر سياقي؛ قد يشير ارتفاع استخدام البطاقة إلى تقليل اختناق المعالج.".into()),
    ));
    out.push(eval_metric(
        "ram_used_avg_mb",
        "RAM Utilization (Avg)",
        "متوسط استهلاك الذاكرة (RAM)",
        "MB",
        MetricDirection::ContextualOnly,
        &extract(a_runs, |r| r.ram_used_avg_mb),
        &extract(b_runs, |r| r.ram_used_avg_mb),
        Some(5.0),
        Some(256.0),
        paired,
        None,
        None,
    ));
    out.push(eval_metric(
        "vram_used_avg_mb",
        "VRAM Utilization (Avg)",
        "متوسط استهلاك ذاكرة الفيديو (VRAM)",
        "MB",
        MetricDirection::ContextualOnly,
        &extract(a_runs, |r| r.vram_used_avg_mb),
        &extract(b_runs, |r| r.vram_used_avg_mb),
        Some(5.0),
        Some(128.0),
        paired,
        None,
        None,
    ));
    out.push(eval_metric(
        "background_process_count",
        "Background Process Count",
        "عدد عمليات الخلفية",
        "procs",
        MetricDirection::ContextualOnly,
        &extract(a_runs, |r| r.background_process_count.map(|v| v as f64)),
        &extract(b_runs, |r| r.background_process_count.map(|v| v as f64)),
        None,
        Some(3.0),
        paired,
        Some("Strictly contextual: reducing process count does NOT automatically improve FPS or frame pacing.".into()),
        Some("مؤشر سياقي فقط: تقليل عدد العمليات لا يعني تلقائياً تحسّن الإطارات أو سلاسة الأداء.".into()),
    ));

    // Optional Network metrics (honestly Unavailable when not measured or probe failed)
    let net_err = a_runs
        .iter()
        .chain(b_runs.iter())
        .find_map(|r| r.network.error_note.clone());
    out.push(eval_metric(
        "network_latency_ms",
        "Network Latency (ICMP Avg)",
        "زمن استجابة الشبكة (ICMP)",
        "ms",
        MetricDirection::ContextualOnly,
        &extract(a_runs, |r| {
            r.network
                .measured
                .then_some(r.network.latency_avg_ms)
                .flatten()
        }),
        &extract(b_runs, |r| {
            r.network
                .measured
                .then_some(r.network.latency_avg_ms)
                .flatten()
        }),
        Some(10.0),
        Some(DEFAULT_NET_LATENCY_NOISE_MS),
        paired,
        net_err.clone().or_else(|| {
            Some(
                "ICMP probe latency is contextual and NOT equivalent to in-game server RTT.".into(),
            )
        }),
        Some("زمن استجابة ICMP سياقي ولا يعادل بالضرورة بنج خادم اللعبة.".into()),
    ));
    out.push(eval_metric(
        "network_jitter_ms",
        "Network Jitter",
        "تذبذب الشبكة (Jitter)",
        "ms",
        MetricDirection::ContextualOnly,
        &extract(a_runs, |r| {
            r.network.measured.then_some(r.network.jitter_ms).flatten()
        }),
        &extract(b_runs, |r| {
            r.network.measured.then_some(r.network.jitter_ms).flatten()
        }),
        None,
        Some(1.0),
        paired,
        net_err.clone(),
        None,
    ));
    out.push(eval_metric(
        "network_packet_loss_pct",
        "Network Packet Loss",
        "فقدان حزم الشبكة",
        "%",
        MetricDirection::ContextualOnly,
        &extract(a_runs, |r| {
            r.network
                .measured
                .then_some(r.network.packet_loss_pct)
                .flatten()
        }),
        &extract(b_runs, |r| {
            r.network
                .measured
                .then_some(r.network.packet_loss_pct)
                .flatten()
        }),
        None,
        Some(1.0),
        paired,
        net_err,
        None,
    ));

    out
}

fn extract<F: Fn(&BenchmarkRunSnapshot) -> Option<f64>>(
    runs: &[BenchmarkRunSnapshot],
    f: F,
) -> Vec<Option<f64>> {
    runs.iter()
        .map(|r| f(r).filter(|v| v.is_finite()))
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn eval_metric(
    key: &str,
    label_en: &str,
    label_ar: &str,
    unit: &str,
    direction: MetricDirection,
    a_raw: &[Option<f64>],
    b_raw: &[Option<f64>],
    noise_pct: Option<f64>,
    noise_abs: Option<f64>,
    paired: bool,
    note_en: Option<String>,
    note_ar: Option<String>,
) -> BenchmarkMetricDelta {
    let a_vals: Vec<f64> = a_raw.iter().copied().flatten().collect();
    let b_vals: Vec<f64> = b_raw.iter().copied().flatten().collect();
    let a_mean = mean(&a_vals);
    let b_mean = mean(&b_vals);
    let a_sd = sample_stddev(&a_vals);
    let b_sd = sample_stddev(&b_vals);

    let (delta_abs, delta_pct) = match (a_mean, b_mean) {
        (Some(a), Some(b)) => {
            let d = b - a;
            let pct = if a.abs() > 1e-9 {
                Some((d / a) * 100.0)
            } else if d.abs() <= 1e-9 {
                Some(0.0)
            } else {
                None
            };
            (Some(d), pct)
        }
        _ => (None, None),
    };

    // Paired t-statistic when exact pairs are available (n >= 2)
    let paired_t = if paired && a_raw.len() == b_raw.len() {
        let diffs: Vec<f64> = a_raw
            .iter()
            .zip(b_raw.iter())
            .filter_map(|(a, b)| Some((*b)? - (*a)?))
            .collect();
        paired_t_statistic(&diffs)
    } else {
        None
    };

    let outcome = match (direction, a_mean, b_mean, delta_abs) {
        (_, None, _, _) | (_, _, None, _) | (_, _, _, None) => MetricOutcome::Unavailable,
        (MetricDirection::ContextualOnly, _, _, _) => MetricOutcome::Contextual,
        (dir, Some(_), Some(_), Some(d_abs)) => {
            let exceeds_pct = match (delta_pct, noise_pct) {
                (Some(p), Some(th)) => p.abs() >= th,
                (_, None) => true,
                (None, Some(_)) => d_abs.abs() > 1e-9,
            };
            let exceeds_abs = match noise_abs {
                Some(th) => d_abs.abs() >= th,
                None => true,
            };
            // For paired multi-run analysis (n >= 2), also require statistical consistency:
            // t_crit conservative threshold (~2.1 for small n) unless variance is zero and delta > noise.
            let stat_consistent = if let Some(t) = paired_t {
                t.abs() >= paired_t_critical(a_vals.len().min(b_vals.len()))
            } else {
                true
            };
            if exceeds_pct && exceeds_abs && stat_consistent {
                let good = match dir {
                    MetricDirection::HigherIsBetter => d_abs > 0.0,
                    MetricDirection::LowerIsBetter => d_abs < 0.0,
                    MetricDirection::ContextualOnly => false,
                };
                if good {
                    MetricOutcome::Improved
                } else {
                    MetricOutcome::Regressed
                }
            } else {
                MetricOutcome::WithinNoise
            }
        }
    };

    BenchmarkMetricDelta {
        key: key.to_string(),
        label_en: label_en.to_string(),
        label_ar: label_ar.to_string(),
        unit: unit.to_string(),
        direction,
        baseline_mean: a_mean,
        candidate_mean: b_mean,
        baseline_stddev: a_sd,
        candidate_stddev: b_sd,
        delta_abs,
        delta_pct,
        noise_threshold_pct: noise_pct,
        noise_threshold_abs: noise_abs,
        paired_t_stat: paired_t,
        outcome,
        note_en,
        note_ar,
    }
}

fn mean(vals: &[f64]) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    Some(vals.iter().sum::<f64>() / (vals.len() as f64))
}

fn sample_stddev(vals: &[f64]) -> Option<f64> {
    if vals.len() < 2 {
        return None;
    }
    let m = mean(vals)?;
    let var = vals.iter().map(|v| (v - m).powi(2)).sum::<f64>() / ((vals.len() - 1) as f64);
    Some(var.sqrt())
}

fn empirical_cv_floor(vals: &[f64], min_floor_pct: f64, fallback_pct: f64) -> f64 {
    let (Some(m), Some(sd)) = (mean(vals), sample_stddev(vals)) else {
        return fallback_pct;
    };
    if m.abs() <= 1e-9 {
        return fallback_pct;
    }
    let two_cv = (2.0 * sd / m.abs()) * 100.0;
    two_cv.max(min_floor_pct)
}

fn paired_t_statistic(diffs: &[f64]) -> Option<f64> {
    if diffs.len() < 2 {
        return None;
    }
    let m = mean(diffs)?;
    let sd = sample_stddev(diffs)?;
    if sd <= 1e-12 {
        return if m.abs() <= 1e-12 {
            Some(0.0)
        } else {
            Some(m.signum() * 100.0)
        };
    }
    let se = sd / (diffs.len() as f64).sqrt();
    Some(m / se)
}

/// Conservative two-tailed critical t-values (~95% CI, df = n - 1).
fn paired_t_critical(n_pairs: usize) -> f64 {
    match n_pairs {
        0 | 1 => f64::INFINITY,
        2 => 4.30, // conservative for n=2 (df=1) to prevent single-pair noise false positives
        3 => 3.18,
        4 => 2.78,
        5 => 2.57,
        6..=10 => 2.31,
        _ => 2.09,
    }
}

/// Saved local benchmark comparison entry (never mixes synthetic fixtures with live records).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedBenchmarkComparison {
    pub id: String,
    pub created_at_utc: String,
    pub label: String,
    pub baseline_session_ids: Vec<String>,
    pub candidate_session_ids: Vec<String>,
    pub report: BenchmarkComparisonReport,
}

/// Auto-detected running user desktop application captured with an idle system snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedOpenApp {
    pub name: String,
    #[serde(default)]
    pub exe_path: String,
    #[serde(default)]
    pub working_set_mb: u64,
}

/// Minimum sustained low-CPU settle window (30 seconds) before accepting an automatic idle state.
pub const AUTO_IDLE_SETTLE_WINDOW_MS: i64 = 30_000;
/// Retain a slightly wider buffer than 30s before trimming so real Windows polling cadence jitter
/// (e.g. 2014 ms ticks) never falls into an exact-millisecond dead zone.
pub const AUTO_IDLE_BUFFER_WINDOW_MS: i64 = 35_000;
/// Minimum sustained span accepted for an observed 30-second quiet window under real OS timer jitter.
pub const AUTO_IDLE_MIN_SUSTAINED_SPAN_MS: i64 = 28_000;
/// Minimum boot-timestamp difference (seconds) to classify a new boot as strictly after a prior boot,
/// preventing WMI sub-second rounding or NTP jitter within the same boot from triggering "After Reboot".
pub const MIN_REBOOT_DELTA_SECS: i64 = 15;
/// Maximum CPU % across the settle window for a sample to qualify as settled Windows idle.
pub const AUTO_IDLE_MAX_CPU_PCT: f32 = 10.0;
/// Minimum Windows uptime (120s) before automatic idle sampling starts (post-boot settle guard).
pub const AUTO_IDLE_BOOT_SETTLE_SECS: u64 = 120;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SystemResourceSnapshot {
    /// Process IDs identify shared service hosts only within this single observation.
    #[serde(default)]
    pub service_hosts: Option<BTreeMap<String, u32>>,
    #[serde(default)]
    pub sample_count: usize,
    #[serde(default)]
    pub sample_span_ms: i64,
    #[serde(default)]
    pub boot_utc: Option<String>,
    #[serde(default)]
    pub inventory_utc: Option<String>,
    #[serde(default)]
    pub power_scheme: Option<String>,
    #[serde(default)]
    pub workload: String,
    /// `true` when captured automatically by the continuous best-idle background monitor.
    #[serde(default)]
    pub auto_captured: bool,
    /// User-facing desktop apps observed during this snapshot (auto-detected, zero manual typing).
    #[serde(default)]
    pub open_user_apps: Vec<DetectedOpenApp>,
    /// `true` when no major user-facing desktop apps were open during this observation.
    #[serde(default)]
    pub clean_desktop: bool,
    pub captured_at_utc: String,
    pub process_count: u32,
    pub thread_count: u32,
    pub handle_count: u32,
    pub running_services: Option<usize>,
    pub ram_used_mb: Option<u64>,
    pub ram_total_mb: Option<u64>,
    pub cpu_pct: Option<f32>,
    pub disk_io_mbps: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BenchmarkLibraryState {
    #[serde(default)]
    pub system_before: Option<SystemResourceSnapshot>,
    #[serde(default)]
    pub system_after: Option<SystemResourceSnapshot>,
    #[serde(default)]
    pub system_rebooted: Option<SystemResourceSnapshot>,
    #[serde(default)]
    pub system_restored: Option<SystemResourceSnapshot>,
    /// Continuously tracked lightest idle state observed BEFORE tweaks were applied.
    #[serde(default)]
    pub auto_idle_before: Option<SystemResourceSnapshot>,
    /// Continuously tracked lightest post-reboot idle state observed AFTER tweaks were applied.
    #[serde(default)]
    pub auto_idle_after_reboot: Option<SystemResourceSnapshot>,
    /// Automatically selected highest-quality valid gameplay baseline session ID per normalized game key.
    #[serde(default)]
    pub auto_baseline_best_per_game: BTreeMap<String, String>,
    /// Normalized game keys where the user manually set or cleared baseline selection (never clobbered).
    #[serde(default)]
    pub manual_baseline_override_games: BTreeSet<String>,
    #[serde(default)]
    pub series_transactions: std::collections::BTreeSet<u64>,
    #[serde(default)]
    pub restored_transactions: std::collections::BTreeSet<u64>,
    pub baseline_session_ids: Vec<String>,
    pub annotations: BTreeMap<String, SessionConditionAnnotations>,
    pub history: Vec<SavedBenchmarkComparison>,
}

/// Identifies major user-facing desktop applications from a read-only process telemetry snapshot,
/// aggregating multi-process apps (e.g. Chrome/Brave/Edge/Discord) by friendly name with total RAM.
pub fn detect_open_user_apps(procs: &[ProcessTelemetry]) -> Vec<DetectedOpenApp> {
    const KNOWN_APPS: &[(&str, &str)] = &[
        ("discord", "Discord"),
        ("brave", "Brave"),
        ("chrome", "Chrome"),
        ("msedge", "Edge"),
        ("firefox", "Firefox"),
        ("opera", "Opera"),
        ("vivaldi", "Vivaldi"),
        ("steam", "Steam"),
        ("steamwebhelper", "Steam"),
        ("epicgameslauncher", "Epic Games"),
        ("stremio", "Stremio"),
        ("spotify", "Spotify"),
        ("obs64", "OBS Studio"),
        ("obs32", "OBS Studio"),
        ("telegram", "Telegram"),
        ("whatsapp", "WhatsApp"),
        ("slack", "Slack"),
        ("ms-teams", "Teams"),
        ("teams", "Teams"),
        ("code", "VS Code"),
        ("cursor", "Cursor"),
        ("vlc", "VLC"),
        ("qbittorrent", "qBittorrent"),
        ("battle.net", "Battle.net"),
        ("eadesktop", "EA App"),
        ("upc", "Ubisoft Connect"),
        ("riotclientux", "Riot Client"),
        ("photoshop", "Photoshop"),
        ("blender", "Blender"),
        ("notion", "Notion"),
        ("obsidian", "Obsidian"),
        ("thunderbird", "Thunderbird"),
        ("notepad++", "Notepad++"),
        ("winword", "Word"),
        ("excel", "Excel"),
        ("powerpnt", "PowerPoint"),
    ];

    const IGNORED_SUBSTRINGS: &[&str] = &[
        "pc-detective-x",
        "pcdx-",
        "presentmon",
        "msedgewebview2",
        "crashpad",
        "updater",
        "nvcontainer",
        "nvdisplay",
        "nvidia web helper",
        "nvidia share",
        "rtss",
        "msiafterburner",
        "hwinfo",
        "svchost",
        "explorer",
        "searchhost",
        "startmenuexperiencehost",
        "shellexperiencehost",
        "textinputhost",
        "runtimebroker",
        "applicationframehost",
        "widgetservice",
        "widgets",
        "phoneexperiencehost",
        "securityhealth",
        "msmpeng",
        "mpdefender",
        "nissrv",
        "smartscreen",
        "dwm",
        "csrss",
        "lsass",
        "services",
        "wininit",
        "winlogon",
        "sihost",
        "taskhostw",
        "ctfmon",
        "fontdrvhost",
        "audiodg",
        "conhost",
        "system",
        "registry",
        "memcompression",
        "vmmem",
        "codex",
        "antigravity",
    ];

    let mut aggregated: BTreeMap<String, DetectedOpenApp> = BTreeMap::new();
    for p in procs {
        let stem = p
            .name
            .trim()
            .trim_end_matches(".exe")
            .trim_end_matches(".EXE")
            .to_ascii_lowercase();
        if stem.is_empty() {
            continue;
        }
        if IGNORED_SUBSTRINGS.iter().any(|ig| stem.contains(ig)) {
            continue;
        }
        let known_label = KNOWN_APPS
            .iter()
            .find(|(k, _)| *k == stem)
            .map(|(_, label)| (*label).to_owned());

        let friendly = if let Some(lbl) = known_label {
            lbl
        } else {
            let path_low = p.exe_path.to_ascii_lowercase();
            let is_windows_dir = path_low.is_empty()
                || path_low.contains(r"\windows\")
                || path_low.contains(r"\windowsapps\microsoft.")
                || path_low.contains(r"\system32\");
            let looks_background_daemon = stem.ends_with("service")
                || stem.ends_with("svc")
                || stem.ends_with("helper")
                || stem.ends_with("agent")
                || stem.ends_with("broker")
                || stem.ends_with("daemon");
            if is_windows_dir || looks_background_daemon || p.working_set_mb < 120 {
                continue;
            }
            let raw = p
                .name
                .trim()
                .trim_end_matches(".exe")
                .trim_end_matches(".EXE");
            let mut chars = raw.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => continue,
            }
        };

        let entry = aggregated
            .entry(friendly.clone())
            .or_insert_with(|| DetectedOpenApp {
                name: friendly,
                exe_path: String::new(),
                working_set_mb: 0,
            });
        entry.working_set_mb = entry.working_set_mb.saturating_add(p.working_set_mb);
        // Prefer main launcher/browser exe path (not helper subprocesses) when choosing icon path.
        if entry.exe_path.is_empty()
            || (!p.exe_path.is_empty()
                && !stem.contains("helper")
                && entry.exe_path.to_ascii_lowercase().contains("helper"))
        {
            entry.exe_path = p.exe_path.clone();
        }
    }

    let mut out: Vec<DetectedOpenApp> = aggregated.into_values().collect();
    out.sort_by(|a, b| {
        b.working_set_mb
            .cmp(&a.working_set_mb)
            .then_with(|| a.name.cmp(&b.name))
    });
    out.truncate(8);
    out
}

/// Formats an honest human-readable open-apps context label for a captured idle snapshot.
pub fn format_open_apps_summary(apps: &[DetectedOpenApp], lang: Language) -> String {
    if apps.is_empty() {
        return match lang {
            Language::English => "Clean Desktop (no major user apps open)".to_owned(),
            Language::Arabic => "سطح مكتب نظيف (لا توجد تطبيقات مستخدم كبرى مفتوحة)".to_owned(),
        };
    }
    let list = apps
        .iter()
        .take(5)
        .map(|a| {
            if a.working_set_mb > 0 {
                format!("{} ({} MB)", a.name, a.working_set_mb)
            } else {
                a.name.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(if lang == Language::Arabic {
            "، "
        } else {
            ", "
        });
    match lang {
        Language::English => format!("Best observed state with running apps: {list}"),
        Language::Arabic => format!("أفضل حالة مرصودة مع البرامج المفتوحة: {list}"),
    }
}

/// Checks whether a sequence of `(timestamp_ms, cpu_pct, disk_mbps)` telemetry readings represents
/// a genuine settled Windows idle period (`< 10%` CPU sustained for `>= 30s`, boot settled, no game).
pub fn evaluate_settled_idle_window(
    samples: &[(i64, f32, f64)],
    now_ms: i64,
    boot_settled: bool,
    game_active: bool,
) -> Option<(usize, i64, f32, f64)> {
    if game_active || !boot_settled {
        return None;
    }
    let window_start = now_ms.saturating_sub(AUTO_IDLE_SETTLE_WINDOW_MS + 15_000);
    let mut valid: Vec<(i64, f32, f64)> = Vec::new();
    let mut prev_ts: Option<i64> = None;
    for &(ts, cpu, disk) in samples {
        if ts < window_start
            || ts > now_ms
            || prev_ts.is_some_and(|p| ts <= p)
            || !(0.0..=100.0).contains(&cpu)
            || !disk.is_finite()
            || disk < 0.0
        {
            continue;
        }
        prev_ts = Some(ts);
        valid.push((ts, cpu, disk));
    }
    let last_ts = valid.last()?.0;
    // Allow 12 seconds of staleness so 5-second Eco Mode ticks plus OS timer jitter never
    // discard an otherwise healthy settled idle window.
    if now_ms.saturating_sub(last_ts) > 12_000 {
        return None;
    }
    let trailing_cutoff = last_ts.saturating_sub(AUTO_IDLE_BUFFER_WINDOW_MS);
    let trailing: Vec<(i64, f32, f64)> = valid
        .into_iter()
        .filter(|(ts, _, _)| *ts >= trailing_cutoff)
        .collect();
    let first_ts = trailing.first()?.0;
    let span_ms = last_ts.saturating_sub(first_ts);
    if trailing.len() < 5 || span_ms < AUTO_IDLE_MIN_SUSTAINED_SPAN_MS {
        return None;
    }
    if trailing
        .iter()
        .any(|(_, cpu, _)| *cpu >= AUTO_IDLE_MAX_CPU_PCT)
    {
        return None;
    }
    let n = trailing.len();
    let avg_cpu = (trailing.iter().map(|(_, c, _)| f64::from(*c)).sum::<f64>() / n as f64) as f32;
    let avg_disk = trailing.iter().map(|(_, _, d)| *d).sum::<f64>() / n as f64;
    Some((n, span_ms, avg_cpu, avg_disk))
}

/// Returns `true` when `candidate` is strictly lighter / cleaner than `current` as an idle baseline.
/// Clean Desktop always outranks a desktop with open major apps; within the same tier, lower RAM
/// (with process count and CPU % tie-breakers) wins deterministically.
pub fn is_lighter_idle_state(
    candidate: &SystemResourceSnapshot,
    current: &SystemResourceSnapshot,
) -> bool {
    if candidate.clean_desktop && !current.clean_desktop {
        return true;
    }
    if !candidate.clean_desktop && current.clean_desktop {
        return false;
    }
    if !candidate.clean_desktop && candidate.open_user_apps.len() != current.open_user_apps.len() {
        return candidate.open_user_apps.len() < current.open_user_apps.len();
    }
    match (candidate.ram_used_mb, current.ram_used_mb) {
        (Some(cand_ram), Some(cur_ram)) if cand_ram.abs_diff(cur_ram) >= 16 => cand_ram < cur_ram,
        (Some(_), None) => true,
        (None, Some(_)) => false,
        _ => {
            if candidate.process_count != current.process_count {
                candidate.process_count < current.process_count
            } else {
                match (candidate.cpu_pct, current.cpu_pct) {
                    (Some(c), Some(cur)) => c + 0.25 < cur,
                    (Some(_), None) => true,
                    _ => false,
                }
            }
        }
    }
}

/// Returns `true` when `before` and `after` idle snapshots were captured under materially
/// different desktop app contexts (Clean Desktop vs open apps, or different major user apps)
/// so the UI can flag RAM/process deltas honestly instead of attributing them purely to tweaks.
pub fn has_open_apps_context_mismatch(
    before: &SystemResourceSnapshot,
    after: &SystemResourceSnapshot,
) -> bool {
    if before.clean_desktop != after.clean_desktop {
        return true;
    }
    if before.clean_desktop && after.clean_desktop {
        return false;
    }
    let normalized = |snap: &SystemResourceSnapshot| -> std::collections::BTreeSet<String> {
        snap.open_user_apps
            .iter()
            .map(|a| a.name.trim().to_ascii_lowercase())
            .filter(|n| !n.is_empty())
            .collect()
    };
    normalized(before) != normalized(after)
}

/// Returns `true` when `current_boot_utc` is strictly later than `prior_boot_utc` by at least
/// `MIN_REBOOT_DELTA_SECS` (valid RFC-3339), absorbing WMI sub-second jitter within the same boot.
pub fn is_boot_strictly_later(
    prior_boot_utc: Option<&str>,
    current_boot_utc: Option<&str>,
) -> bool {
    let (Some(old), Some(now)) = (prior_boot_utc, current_boot_utc) else {
        return false;
    };
    chrono::DateTime::parse_from_rfc3339(old)
        .ok()
        .zip(chrono::DateTime::parse_from_rfc3339(now).ok())
        .is_some_and(|(o, n)| (n - o).num_seconds() >= MIN_REBOOT_DELTA_SECS)
}

/// Canonical normalized key identifying a game for automatic per-game baseline selection.
pub fn normalize_game_baseline_key(cond: &BenchmarkConditions) -> String {
    let raw = cond
        .executable
        .as_deref()
        .and_then(|p| Path::new(p).file_name().and_then(|f| f.to_str()))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&cond.game_name);
    raw.trim()
        .trim_end_matches(".exe")
        .trim_end_matches(".EXE")
        .to_ascii_lowercase()
}

/// Returns `true` when a recorded run qualifies for automatic Best Baseline selection:
/// must be a real (non-synthetic) PresentMon FPS capture with valid FPS metrics, sufficient
/// frame count (`>= MIN_BENCHMARK_FRAMES`), sufficient duration (`>= MIN_BENCHMARK_DURATION_S`),
/// and non-`Insufficient` quality tier.
pub fn is_valid_auto_baseline_run(run: &BenchmarkRunSnapshot) -> bool {
    !run.conditions.is_synthetic_fixture
        && run.avg_fps.is_some_and(|v| v.is_finite() && v > 0.0)
        && run.conditions.sample_count >= MIN_BENCHMARK_FRAMES
        && run.conditions.capture_duration_s.is_finite()
        && run.conditions.capture_duration_s >= MIN_BENCHMARK_DURATION_S
        && run.conditions.capture_quality != CaptureQualityTier::Insufficient
}

fn quality_tier_rank(tier: CaptureQualityTier) -> u8 {
    match tier {
        CaptureQualityTier::High => 3,
        CaptureQualityTier::Moderate => 2,
        CaptureQualityTier::Low => 1,
        CaptureQualityTier::Insufficient => 0,
    }
}

/// Automatically selects the longest / highest-quality valid PresentMon gameplay session per game
/// as that game's recommended `Before` baseline, skipping `0 frames`, `No FPS data`, and
/// `Insufficient` sessions deterministically.
pub fn select_best_game_baselines(runs: &[BenchmarkRunSnapshot]) -> BTreeMap<String, String> {
    let mut best: BTreeMap<String, &BenchmarkRunSnapshot> = BTreeMap::new();
    for run in runs {
        if !is_valid_auto_baseline_run(run) {
            continue;
        }
        let key = normalize_game_baseline_key(&run.conditions);
        if key.is_empty() {
            continue;
        }
        let replace = match best.get(&key) {
            None => true,
            Some(cur) => {
                let cand_rank = quality_tier_rank(run.conditions.capture_quality);
                let cur_rank = quality_tier_rank(cur.conditions.capture_quality);
                if cand_rank != cur_rank {
                    cand_rank > cur_rank
                } else if (run.conditions.capture_duration_s - cur.conditions.capture_duration_s)
                    .abs()
                    > 0.5
                {
                    run.conditions.capture_duration_s > cur.conditions.capture_duration_s
                } else if run.conditions.sample_count != cur.conditions.sample_count {
                    run.conditions.sample_count > cur.conditions.sample_count
                } else {
                    run.recorded_at_unix_ms < cur.recorded_at_unix_ms
                }
            }
        };
        if replace {
            best.insert(key, run);
        }
    }
    best.into_iter()
        .map(|(k, r)| (k, r.session_id.clone()))
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BenchmarkStoreFile {
    schema_version: u16,
    state: BenchmarkLibraryState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchmarkStoreWarning {
    pub corrupt_backup_path: Option<PathBuf>,
    pub message_en: String,
    pub message_ar: String,
}

/// Versioned atomic local storage for benchmark baselines, session annotations, and comparison history.
#[derive(Debug, Clone)]
pub struct BenchmarkStore {
    dir: PathBuf,
}

impl BenchmarkStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn file_path(&self) -> PathBuf {
        self.dir.join(BENCHMARK_STORE_FILE_NAME)
    }

    pub fn load(&self) -> (BenchmarkLibraryState, Option<BenchmarkStoreWarning>) {
        let path = self.file_path();
        if !path.exists() {
            return (BenchmarkLibraryState::default(), None);
        }
        let res = (|| -> Result<BenchmarkLibraryState, String> {
            let meta = fs::metadata(&path).map_err(|e| e.to_string())?;
            if meta.len() > MAX_BENCHMARK_STORE_BYTES as u64 {
                return Err(format!("store exceeds {MAX_BENCHMARK_STORE_BYTES} bytes"));
            }
            let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let parsed: BenchmarkStoreFile =
                serde_json::from_str(raw.trim_start_matches('\u{FEFF}').trim())
                    .map_err(|e| e.to_string())?;
            if parsed.schema_version != BENCHMARK_STORE_SCHEMA_VERSION {
                return Err(format!(
                    "unsupported benchmark store schema {}",
                    parsed.schema_version
                ));
            }
            Ok(parsed.state)
        })();
        match res {
            Ok(state) => (state, None),
            Err(err) => {
                let backup = quarantine_corrupt(&self.dir, &path, BENCHMARK_STORE_FILE_NAME);
                (
                    BenchmarkLibraryState::default(),
                    Some(BenchmarkStoreWarning {
                        corrupt_backup_path: backup,
                        message_en: format!(
                            "Benchmark history file was unreadable ({err}) and has been preserved as a backup."
                        ),
                        message_ar: format!(
                            "تعذّرت قراءة ملف سجل القياسات ({err}) وتم حفظ نسخة احتياطية منه بأمان."
                        ),
                    }),
                )
            }
        }
    }

    pub fn save(&self, state: &BenchmarkLibraryState) -> Result<(), String> {
        fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        let mut bounded = state.clone();
        if bounded.history.len() > MAX_SAVED_BENCHMARK_HISTORY {
            let keep_from = bounded.history.len() - MAX_SAVED_BENCHMARK_HISTORY;
            bounded.history.drain(0..keep_from);
        }
        let payload = BenchmarkStoreFile {
            schema_version: BENCHMARK_STORE_SCHEMA_VERSION,
            state: bounded,
        };
        let bytes = serde_json::to_vec_pretty(&payload).map_err(|e| e.to_string())?;
        if bytes.len() > MAX_BENCHMARK_STORE_BYTES {
            return Err("benchmark store exceeds maximum size limit".into());
        }
        let target = self.file_path();
        let seq = BENCH_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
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

fn quarantine_corrupt(dir: &Path, path: &Path, base_name: &str) -> Option<PathBuf> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let seq = BENCH_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let backup = dir.join(format!("{base_name}.corrupt.{stamp}.{seq}"));
    if fs::rename(path, &backup).is_ok() {
        return Some(backup);
    }
    if fs::copy(path, &backup).is_ok() {
        let _ = fs::remove_file(path);
        return Some(backup);
    }
    None
}

/// Hardware metadata included in a shareable Before & After benchmark summary.
/// Every field is optional so missing hardware values are reported honestly without fabrication.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ShareableBenchmarkHardware {
    pub cpu: Option<String>,
    pub gpu: Option<String>,
    pub ram_total_gb: Option<f64>,
    pub os_version: Option<String>,
    pub power_plan: Option<String>,
}

/// Complete input for generating a shareable Markdown/text benchmark summary card
/// suitable for GitHub, Reddit, or Discord.
#[derive(Debug, Clone, Default)]
pub struct ShareableBenchmarkInput<'a> {
    pub hardware: ShareableBenchmarkHardware,
    pub system_before: Option<&'a SystemResourceSnapshot>,
    pub system_after: Option<&'a SystemResourceSnapshot>,
    pub system_after_label_en: &'a str,
    pub system_after_label_ar: &'a str,
    pub game_display_name: Option<&'a str>,
    pub game_exe_name: Option<&'a str>,
    pub fps_report: Option<&'a BenchmarkComparisonReport>,
    pub generated_at_utc: &'a str,
}

fn fmt_opt_str<'a>(val: Option<&'a str>, na: &'a str) -> &'a str {
    val.map(str::trim).filter(|s| !s.is_empty()).unwrap_or(na)
}

fn fmt_sys_val(val: Option<f64>, unit: &str, decimal: bool, na: &str) -> String {
    match val {
        Some(v) if v.is_finite() && decimal => format!("{v:.2}{unit}"),
        Some(v) if v.is_finite() => format!("{v:.0}{unit}"),
        _ => na.to_owned(),
    }
}

fn fmt_sys_delta(before: Option<f64>, after: Option<f64>, unit: &str, decimal: bool) -> String {
    match (before, after) {
        (Some(b), Some(a)) if b.is_finite() && a.is_finite() => {
            let d = a - b;
            let pct = if b.abs() > 0.001 {
                format!(" ({:+.1}%)", (d / b) * 100.0)
            } else {
                String::new()
            };
            if decimal {
                format!("{d:+.2}{unit}{pct}")
            } else {
                format!("{d:+.0}{unit}{pct}")
            }
        }
        _ => "—".to_owned(),
    }
}

fn format_verdict_text(verdict: BenchmarkVerdict, lang: Language) -> &'static str {
    match (verdict, lang) {
        (BenchmarkVerdict::MeasurableImprovement, Language::English) => "Measurable Improvement",
        (BenchmarkVerdict::MeasurableImprovement, Language::Arabic) => "تحسّن قابل للقياس",
        (BenchmarkVerdict::MeasurableRegression, Language::English) => "Measurable Regression",
        (BenchmarkVerdict::MeasurableRegression, Language::Arabic) => "تراجع قابل للقياس",
        (BenchmarkVerdict::NoMeaningfulDifference, Language::English) => "No Meaningful Difference",
        (BenchmarkVerdict::NoMeaningfulDifference, Language::Arabic) => "لا يوجد فرق ذو دلالة",
        (BenchmarkVerdict::InsufficientEvidence, Language::English) => "Insufficient Evidence",
        (BenchmarkVerdict::InsufficientEvidence, Language::Arabic) => "أدلة غير كافية",
        (BenchmarkVerdict::InvalidComparison, Language::English) => "Invalid Comparison",
        (BenchmarkVerdict::InvalidComparison, Language::Arabic) => "مقارنة غير صالحة",
    }
}

/// Formats a clean, honest, shareable Markdown summary covering hardware, Before vs. After
/// system resources, and Before vs. After gameplay FPS / 1% Low / stutter metrics.
/// Missing or partial baselines are disclosed explicitly and never fabricated.
pub fn format_shareable_benchmark_summary(
    input: &ShareableBenchmarkInput<'_>,
    lang: Language,
) -> String {
    let ar = lang == Language::Arabic;
    let na = if ar {
        "غير متاح"
    } else {
        "Not captured"
    };
    let mut out = String::with_capacity(2048);

    if ar {
        out.push_str("## PC Detective V7 — ملخص مقارنة الأداء قبل وبعد\n");
        if !input.generated_at_utc.trim().is_empty() {
            out.push_str(&format!(
                "_تاريخ الإنشاء (UTC): {}_\n",
                input.generated_at_utc.trim()
            ));
        }
        out.push_str("\n### مواصفات الجهاز\n");
        out.push_str(&format!(
            "- **المعالج (CPU):** {}\n",
            fmt_opt_str(input.hardware.cpu.as_deref(), na)
        ));
        out.push_str(&format!(
            "- **البطاقة الرسومية (GPU):** {}\n",
            fmt_opt_str(input.hardware.gpu.as_deref(), na)
        ));
        let ram_str = input
            .hardware
            .ram_total_gb
            .filter(|v| v.is_finite() && *v > 0.0)
            .map(|gb| format!("{gb:.1} GB"))
            .unwrap_or_else(|| na.to_owned());
        out.push_str(&format!("- **الذاكرة (RAM):** {ram_str}\n"));
        out.push_str(&format!(
            "- **نظام التشغيل:** {}\n",
            fmt_opt_str(input.hardware.os_version.as_deref(), na)
        ));
        out.push_str(&format!(
            "- **خطة الطاقة:** {}\n",
            fmt_opt_str(input.hardware.power_plan.as_deref(), na)
        ));
    } else {
        out.push_str("## PC Detective V7 — Before & After Benchmark Summary\n");
        if !input.generated_at_utc.trim().is_empty() {
            out.push_str(&format!(
                "_Generated (UTC): {}_\n",
                input.generated_at_utc.trim()
            ));
        }
        out.push_str("\n### Hardware\n");
        out.push_str(&format!(
            "- **CPU:** {}\n",
            fmt_opt_str(input.hardware.cpu.as_deref(), na)
        ));
        out.push_str(&format!(
            "- **GPU:** {}\n",
            fmt_opt_str(input.hardware.gpu.as_deref(), na)
        ));
        let ram_str = input
            .hardware
            .ram_total_gb
            .filter(|v| v.is_finite() && *v > 0.0)
            .map(|gb| format!("{gb:.1} GB"))
            .unwrap_or_else(|| na.to_owned());
        out.push_str(&format!("- **RAM:** {ram_str}\n"));
        out.push_str(&format!(
            "- **OS:** {}\n",
            fmt_opt_str(input.hardware.os_version.as_deref(), na)
        ));
        out.push_str(&format!(
            "- **Power Plan:** {}\n",
            fmt_opt_str(input.hardware.power_plan.as_deref(), na)
        ));
    }

    // Section 2: System Resources (Idle Overhead)
    if ar {
        out.push_str("\n### موارد النظام (السكون — قبل وبعد)\n");
    } else {
        out.push_str("\n### System Resources (Idle Overhead — Before vs. After)\n");
    }
    match (input.system_before, input.system_after) {
        (Some(before), Some(after)) => {
            let after_hdr = if ar {
                if input.system_after_label_ar.trim().is_empty() {
                    "بعد"
                } else {
                    input.system_after_label_ar.trim()
                }
            } else if input.system_after_label_en.trim().is_empty() {
                "After"
            } else {
                input.system_after_label_en.trim()
            };
            if ar {
                out.push_str(&format!("| المقياس | قبل | {after_hdr} | الفرق |\n"));
            } else {
                out.push_str(&format!("| Metric | Before | {after_hdr} | Delta |\n"));
            }
            out.push_str("|---|---:|---:|---:|\n");
            struct SummarySysRow<'r> {
                en: &'r str,
                ar: &'r str,
                before: Option<f64>,
                after: Option<f64>,
                unit: &'r str,
                decimal: bool,
            }
            let rows = [
                SummarySysRow {
                    en: "Processes",
                    ar: "العمليات",
                    before: Some(before.process_count as f64),
                    after: Some(after.process_count as f64),
                    unit: "",
                    decimal: false,
                },
                SummarySysRow {
                    en: "RAM In Use",
                    ar: "الذاكرة المستخدمة",
                    before: before.ram_used_mb.map(|v| v as f64),
                    after: after.ram_used_mb.map(|v| v as f64),
                    unit: " MB",
                    decimal: false,
                },
                SummarySysRow {
                    en: "Running Services",
                    ar: "الخدمات النشطة",
                    before: before.running_services.map(|v| v as f64),
                    after: after.running_services.map(|v| v as f64),
                    unit: "",
                    decimal: false,
                },
                SummarySysRow {
                    en: "Threads",
                    ar: "الخيوط",
                    before: Some(before.thread_count as f64),
                    after: Some(after.thread_count as f64),
                    unit: "",
                    decimal: false,
                },
                SummarySysRow {
                    en: "Handles",
                    ar: "المقابض",
                    before: Some(before.handle_count as f64),
                    after: Some(after.handle_count as f64),
                    unit: "",
                    decimal: false,
                },
                SummarySysRow {
                    en: "CPU Usage",
                    ar: "استخدام المعالج",
                    before: before.cpu_pct.map(f64::from),
                    after: after.cpu_pct.map(f64::from),
                    unit: "%",
                    decimal: true,
                },
                SummarySysRow {
                    en: "Disk Activity",
                    ar: "نشاط القرص",
                    before: before.disk_io_mbps,
                    after: after.disk_io_mbps,
                    unit: " MB/s",
                    decimal: true,
                },
            ];
            for row in rows {
                let lbl = if ar { row.ar } else { row.en };
                out.push_str(&format!(
                    "| {lbl} | {} | {} | {} |\n",
                    fmt_sys_val(row.before, row.unit, row.decimal, na),
                    fmt_sys_val(row.after, row.unit, row.decimal, na),
                    fmt_sys_delta(row.before, row.after, row.unit, row.decimal)
                ));
            }
            let ctx_b = format_open_apps_summary(&before.open_user_apps, lang);
            let ctx_a = format_open_apps_summary(&after.open_user_apps, lang);
            if ar {
                out.push_str(&format!("- **سياق قبل:** {ctx_b}\n"));
                out.push_str(&format!("- **سياق {after_hdr}:** {ctx_a}\n"));
            } else {
                out.push_str(&format!("- **Before Context:** {ctx_b}\n"));
                out.push_str(&format!("- **{after_hdr} Context:** {ctx_a}\n"));
            }
        }
        (Some(before), None) => {
            if ar {
                out.push_str(
                    "_ملاحظة: تم تسجيل لقطة الأساس (قبل التحسين) فقط؛ لقطة بعد التحسين / إعادة التشغيل غير متوفرة بعد._\n\n",
                );
                out.push_str("| المقياس | قبل | بعد |\n|---|---:|---:|\n");
            } else {
                out.push_str(
                    "_Partial baseline: Before snapshot captured; After / post-reboot snapshot has not been recorded yet._\n\n",
                );
                out.push_str("| Metric | Before | After |\n|---|---:|---:|\n");
            }
            let pending = if ar {
                "غير مسجّل بعد"
            } else {
                "Pending"
            };
            let rows: [(&str, &str, Option<f64>, &str, bool); 5] = [
                (
                    "Processes",
                    "العمليات",
                    Some(before.process_count as f64),
                    "",
                    false,
                ),
                (
                    "RAM In Use",
                    "الذاكرة المستخدمة",
                    before.ram_used_mb.map(|v| v as f64),
                    " MB",
                    false,
                ),
                (
                    "Running Services",
                    "الخدمات النشطة",
                    before.running_services.map(|v| v as f64),
                    "",
                    false,
                ),
                (
                    "CPU Usage",
                    "استخدام المعالج",
                    before.cpu_pct.map(f64::from),
                    "%",
                    true,
                ),
                (
                    "Disk Activity",
                    "نشاط القرص",
                    before.disk_io_mbps,
                    " MB/s",
                    true,
                ),
            ];
            for (en, ar_lbl, b, unit, dec) in rows {
                let lbl = if ar { ar_lbl } else { en };
                out.push_str(&format!(
                    "| {lbl} | {} | {pending} |\n",
                    fmt_sys_val(b, unit, dec, na)
                ));
            }
        }
        (None, Some(after)) => {
            if ar {
                out.push_str(&format!(
                    "_أساس قبل التحسين غير مسجّل؛ تتوفر فقط لقطة لاحقة ({} عملية)._\n",
                    after.process_count
                ));
            } else {
                out.push_str(&format!(
                    "_Before baseline not captured yet; only post-change snapshot recorded ({} processes)._\n",
                    after.process_count
                ));
            }
        }
        (None, None) => {
            if ar {
                out.push_str("_لم يتم تسجيل أي لقطات لموارد النظام قبل أو بعد التحسين بعد._\n");
            } else {
                out.push_str("_No Before or After system resource baselines captured yet._\n");
            }
        }
    }

    // Section 3: Gameplay FPS (PresentMon)
    if ar {
        out.push_str("\n### أداء الألعاب (PresentMon FPS — قبل وبعد)\n");
    } else {
        out.push_str("\n### Gameplay FPS (PresentMon — Before vs. After)\n");
    }
    if let Some(report) = input.fps_report {
        if let Some(game) = input
            .game_display_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let game_line = match input
                .game_exe_name
                .map(str::trim)
                .filter(|e| !e.is_empty() && !e.eq_ignore_ascii_case(game))
            {
                Some(exe) => format!("{game} (`{exe}`)"),
                None => game.to_owned(),
            };
            if ar {
                out.push_str(&format!("- **اللعبة:** {game_line}\n"));
            } else {
                out.push_str(&format!("- **Game:** {game_line}\n"));
            }
        }
        let verdict_txt = format_verdict_text(report.verdict, lang);
        if ar {
            out.push_str(&format!(
                "- **النتيجة:** {verdict_txt} (جلسات قبل: {} • جلسات بعد: {})\n\n",
                report.baseline_run_count, report.candidate_run_count
            ));
            out.push_str("| المقياس | قبل | بعد | الفرق |\n|---|---:|---:|---:|\n");
        } else {
            out.push_str(&format!(
                "- **Verdict:** {verdict_txt} (Before runs: {} • After runs: {})\n\n",
                report.baseline_run_count, report.candidate_run_count
            ));
            out.push_str("| Metric | Before | After | Delta |\n|---|---:|---:|---:|\n");
        }
        let wanted_keys = [
            "avg_fps",
            "low_1_pct_fps",
            "low_0_1_pct_fps",
            "p95_frame_time_ms",
            "p99_frame_time_ms",
            "stutters_per_min",
        ];
        for key in wanted_keys {
            if let Some(m) = report.metrics.iter().find(|m| m.key == key) {
                let lbl = if ar { &m.label_ar } else { &m.label_en };
                let unit_sep = if m.unit.is_empty() {
                    String::new()
                } else {
                    format!(" {}", m.unit)
                };
                let b_txt = m
                    .baseline_mean
                    .filter(|v| v.is_finite())
                    .map(|v| format!("{v:.1}{unit_sep}"))
                    .unwrap_or_else(|| na.to_owned());
                let a_txt = m
                    .candidate_mean
                    .filter(|v| v.is_finite())
                    .map(|v| format!("{v:.1}{unit_sep}"))
                    .unwrap_or_else(|| na.to_owned());
                let d_txt = match (m.delta_abs, m.delta_pct) {
                    (Some(da), Some(dp)) if da.is_finite() && dp.is_finite() => {
                        format!("{da:+.1}{unit_sep} ({dp:+.1}%)")
                    }
                    (Some(da), None) if da.is_finite() => format!("{da:+.1}{unit_sep}"),
                    _ => "—".to_owned(),
                };
                out.push_str(&format!("| {lbl} | {b_txt} | {a_txt} | {d_txt} |\n"));
            }
        }
    } else if ar {
        out.push_str(
            "_لم يتم اختيار مقارنة FPS قبل وبعد للألعاب بعد (سجّل جلسة قبل التحسين وجلسة بعده عبر PresentMon)._\n",
        );
    } else {
        out.push_str(
            "_No Before vs. After gameplay FPS comparison selected yet (record Before and After PresentMon sessions to populate)._\n",
        );
    }

    if ar {
        out.push_str(
            "\n> _ملاحظة: أُنشئ هذا الملخص بواسطة PC Detective V7. تغييرات موارد النظام منفصلة عن أداء الإطارات FPS ولا يتم اختلاق أي أرقام ناقصة._\n",
        );
    } else {
        out.push_str(
            "\n> _Generated by PC Detective V7. Idle system resource changes are strictly separate from measured gameplay FPS; missing metrics are never fabricated._\n",
        );
    }
    out
}

#[cfg(test)]
mod system_snapshot_store_tests {
    use super::*;

    #[test]
    fn old_benchmark_library_accepts_snapshots_and_reopens_without_losing_baseline() {
        let dir = std::env::temp_dir().join(format!(
            "pcdx-system-snapshot-{}-{}",
            std::process::id(),
            BENCH_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let store = BenchmarkStore::new(&dir);
        fs::write(
            store.file_path(),
            serde_json::to_vec(&serde_json::json!({
                "schema_version": BENCHMARK_STORE_SCHEMA_VERSION,
                "state":{"baseline_session_ids":["pinned-game"],"annotations":{},"history":[]}
            }))
            .unwrap(),
        )
        .unwrap();
        let (mut state, warning) = store.load();
        assert!(warning.is_none() && state.system_before.is_none());
        let before = SystemResourceSnapshot {
            captured_at_utc: "2026-12-03T12:00:00Z".into(),
            process_count: 120,
            thread_count: 1010,
            handle_count: 4000,
            running_services: None,
            ram_used_mb: Some(1400),
            ram_total_mb: Some(6100),
            cpu_pct: None,
            disk_io_mbps: Some(0.0),
            ..Default::default()
        };
        state.system_before = Some(before.clone());
        state.system_after = Some(SystemResourceSnapshot {
            process_count: 118,
            ..before.clone()
        });
        store.save(&state).unwrap();
        let (restored, warning) = BenchmarkStore::new(&dir).load();
        assert!(warning.is_none());
        assert_eq!(restored.system_before, Some(before));
        assert_eq!(restored.system_after, state.system_after);
        assert_eq!(restored.baseline_session_ids, ["pinned-game"]);
        fs::remove_file(store.file_path()).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
