//! V6.15.7 Clean Professional Hardware, Gaming & Safe Network Overview Dashboard.
//!
//! Design principles:
//! - Six compact, balanced workstation cards (CPU, GPU, RAM, SSD, Gaming, Network) that fit cleanly
//!   at 1280x800, 1440x900, and 1920x1080 in both English (LTR) and Arabic (RTL).
//! - Sleek 24-segment horizontal bar meters instead of oversized decorative semicircular gauges.
//! - One prominent System Health Summary and at most ONE highest-priority actionable warning.
//! - Honest sensor reporting: never invents missing sensors, avoids exaggerated SSD warnings when
//!   substantial free capacity remains, explains severe RAM pressure in plain language, distinguishes
//!   live throughput from maximum ISP speed, and never claims network traffic caused a game stutter.

use crate::collectors::{GpuTelemetry, TelemetryFrame};
use crate::diagnostics::game_perf::{
    FrameCaptureStatus, LiveCaptureState, PlainDiagnosticVerdict, PlainLanguageGameDiagnosis,
};
use crate::diagnostics::{DiagnosticFinding, EvidenceStatus};
use crate::settings::Language;
use crate::storage::game_sessions::{GameSessionStore, SavedSessionSummary};
use crate::ui::i18n::tr_logical;
use crate::ui::rtl;
use crate::ui::screens_game::GameDetectiveState;
use crate::ui::theme::{Palette, SeverityTone};
use crate::ui::ScreenTab;
use crate::windows::network::{
    ping_target_display_label, NetworkConnectionKind, NetworkConnectionStatus,
    NetworkTelemetrySample, PingTestResult,
};
use crate::windows::HardwareInventory;
use egui::{Color32, FontId, Pos2, Rect, Rounding, Sense, Stroke, Ui, Vec2};

/// Fixed compact card height so all 6 cards align cleanly in a 3x2 grid at 1280x800+.
pub const DASHBOARD_CARD_HEIGHT: f32 = 212.0;

// ----------------------------------------------------------------------------
// 1. Pure Evaluation Helpers (100% deterministic & unit-testable)
// ----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct SsdDashboardEvaluation {
    pub has_capacity: bool,
    pub used_pct: Option<f32>,
    pub used_gb: u64,
    pub avail_gb: u64,
    pub capacity_gb: u64,
    pub tone: SeverityTone,
    pub status_en: &'static str,
    pub status_ar: &'static str,
    pub badge_en: Option<&'static str>,
    pub badge_ar: Option<&'static str>,
    pub health_en: String,
    pub health_ar: String,
    pub note_en: String,
    pub note_ar: String,
    pub is_actionable_warning: bool,
}

/// Evaluates SSD/storage capacity and SMART health without exaggerated warnings when substantial
/// free capacity remains (e.g., 200+ GB free on a 2 TB SSD at 87% used is healthy, not alarming).
pub fn evaluate_ssd_dashboard_state(
    used_gb: u64,
    avail_gb: u64,
    capacity_gb: u64,
    any_smart_fail: bool,
    any_smart_ok: bool,
    first_temp_c: Option<i32>,
) -> SsdDashboardEvaluation {
    let has_capacity = capacity_gb > 0 && (used_gb > 0 || avail_gb > 0);
    let used_pct = if has_capacity {
        Some(((used_gb as f32 / capacity_gb as f32) * 100.0).clamp(0.0, 100.0))
    } else {
        None
    };

    let health_en = if any_smart_fail {
        match first_temp_c {
            Some(t) => format!("SMART Warning • {t}°C"),
            None => "SMART Warning".to_owned(),
        }
    } else if any_smart_ok {
        match first_temp_c {
            Some(t) => format!("SMART Healthy • {t}°C"),
            None => "SMART Healthy".to_owned(),
        }
    } else {
        match first_temp_c {
            Some(t) => format!("{t}°C • SMART N/A"),
            None => "SMART N/A".to_owned(),
        }
    };
    let health_ar = if any_smart_fail {
        match first_temp_c {
            Some(t) => format!("تحذير SMART • {t}°C"),
            None => "تحذير SMART".to_owned(),
        }
    } else if any_smart_ok {
        match first_temp_c {
            Some(t) => format!("حالة SMART سليمة • {t}°C"),
            None => "حالة SMART سليمة".to_owned(),
        }
    } else {
        match first_temp_c {
            Some(t) => format!("{t}°C • حالة SMART غير متاحة"),
            None => "حالة SMART غير متاحة".to_owned(),
        }
    };

    if any_smart_fail {
        return SsdDashboardEvaluation {
            has_capacity,
            used_pct,
            used_gb,
            avail_gb,
            capacity_gb,
            tone: SeverityTone::Critical,
            status_en: "SMART Warning",
            status_ar: "تحذير SMART",
            badge_en: Some("SMART Warning"),
            badge_ar: Some("تحذير SMART"),
            health_en,
            health_ar,
            note_en: "Drive reported a SMART failure warning — back up important data promptly."
                .to_owned(),
            note_ar: "أبلغ القرص عن تحذير عطل SMART — يُنصح بنسخ بياناتك المهمة احتياطياً."
                .to_owned(),
            is_actionable_warning: true,
        };
    }

    let Some(pct) = used_pct else {
        return SsdDashboardEvaluation {
            has_capacity,
            used_pct: None,
            used_gb,
            avail_gb,
            capacity_gb,
            tone: SeverityTone::Neutral,
            status_en: "Capacity N/A",
            status_ar: "السعة غير متاحة",
            badge_en: None,
            badge_ar: None,
            health_en,
            health_ar,
            note_en: "Storage capacity sensor not reported by Windows.".to_owned(),
            note_ar: "سعة التخزين غير متاحة حالياً من نظام Windows.".to_owned(),
            is_actionable_warning: false,
        };
    };

    // Require BOTH tight absolute free GB and high percentage (or critically low absolute GB)
    // so large SSDs with 150+ GB free never trigger exaggerated warnings.
    if avail_gb < 15 || (pct >= 95.0 && avail_gb < 40) {
        SsdDashboardEvaluation {
            has_capacity,
            used_pct: Some(pct),
            used_gb,
            avail_gb,
            capacity_gb,
            tone: SeverityTone::Critical,
            status_en: "Nearly Full",
            status_ar: "شبه ممتلئ",
            badge_en: Some("Nearly Full"),
            badge_ar: Some("شبه ممتلئ"),
            health_en,
            health_ar,
            note_en: format!("Only {avail_gb} GB free — Windows updates and games may stall."),
            note_ar: format!("يتبقى {avail_gb} GB فقط — قد تتأثر التحديثات وسرعة الكتابة."),
            is_actionable_warning: true,
        }
    } else if avail_gb < 40 || (pct >= 92.0 && avail_gb < 80) {
        SsdDashboardEvaluation {
            has_capacity,
            used_pct: Some(pct),
            used_gb,
            avail_gb,
            capacity_gb,
            tone: SeverityTone::Warn,
            status_en: "Low Free Space",
            status_ar: "مساحة حرة منخفضة",
            badge_en: Some("Low Free Space"),
            badge_ar: Some("مساحة حرة منخفضة"),
            health_en,
            health_ar,
            note_en: format!("{avail_gb} GB free — consider clearing unused files soon."),
            note_ar: format!("يتوفر {avail_gb} GB فقط — يُفضّل تفريغ بعض الملفات قريباً."),
            is_actionable_warning: true,
        }
    } else if pct >= 85.0 && avail_gb < 150 {
        SsdDashboardEvaluation {
            has_capacity,
            used_pct: Some(pct),
            used_gb,
            avail_gb,
            capacity_gb,
            tone: SeverityTone::Info,
            status_en: "Low Free Space",
            status_ar: "المساحة الحرة تتناقص",
            badge_en: None,
            badge_ar: None,
            health_en,
            health_ar,
            note_en: format!("{avail_gb} GB free — adequate for now, monitor before big installs."),
            note_ar: format!("يتوفر {avail_gb} GB — كافية حالياً، راقبها قبل التثبيتات الكبيرة."),
            is_actionable_warning: false,
        }
    } else if pct >= 70.0 {
        SsdDashboardEvaluation {
            has_capacity,
            used_pct: Some(pct),
            used_gb,
            avail_gb,
            capacity_gb,
            tone: SeverityTone::Ok,
            status_en: "Filling Up",
            status_ar: "بدء امتلاء المساحة",
            badge_en: None,
            badge_ar: None,
            health_en,
            health_ar,
            note_en: format!("{avail_gb} GB free — ample capacity remaining."),
            note_ar: format!("يتوفر {avail_gb} GB — مساحة كافية متبقية."),
            is_actionable_warning: false,
        }
    } else {
        SsdDashboardEvaluation {
            has_capacity,
            used_pct: Some(pct),
            used_gb,
            avail_gb,
            capacity_gb,
            tone: SeverityTone::Ok,
            status_en: "Ample Space",
            status_ar: "مساحة كافية",
            badge_en: None,
            badge_ar: None,
            health_en,
            health_ar,
            note_en: format!("{avail_gb} GB free — ample capacity remaining."),
            note_ar: format!("يتوفر {avail_gb} GB — مساحة كافية متبقية."),
            is_actionable_warning: false,
        }
    }
}

/// Evaluates all mounted storage drives individually so a critically full system drive (`C:`)
/// is never masked by an empty secondary data drive (`D:`). Returns the highest-severity drive
/// state when any drive has an actionable warning (or SMART failure), or the fullest drive's
/// status while preserving accurate capacity numbers.
pub fn evaluate_ssd_drives_dashboard_state(
    drives: &[crate::windows::StorageSmartHealth],
) -> SsdDashboardEvaluation {
    if drives.is_empty() {
        return evaluate_ssd_dashboard_state(0, 0, 0, false, false, None);
    }
    let severity_rank = |tone: SeverityTone| -> u8 {
        match tone {
            SeverityTone::Critical => 4,
            SeverityTone::Warn => 3,
            SeverityTone::Info => 2,
            SeverityTone::Ok => 1,
            SeverityTone::Neutral => 0,
        }
    };
    let mut worst: Option<SsdDashboardEvaluation> = None;
    for d in drives {
        let eval = evaluate_ssd_dashboard_state(
            d.used_gb,
            d.available_gb,
            d.capacity_gb,
            d.predicted_failure.value == Some(true),
            d.predicted_failure.value == Some(false),
            d.temperature_c.value,
        );
        let replace = match &worst {
            None => true,
            Some(cur) => {
                let r_new = severity_rank(eval.tone);
                let r_cur = severity_rank(cur.tone);
                r_new > r_cur
                    || (r_new == r_cur
                        && eval.used_pct.unwrap_or(-1.0) > cur.used_pct.unwrap_or(-1.0))
            }
        };
        if replace {
            worst = Some(eval);
        }
    }
    worst.unwrap_or_else(|| evaluate_ssd_dashboard_state(0, 0, 0, false, false, None))
}

#[derive(Debug, Clone, PartialEq)]
pub struct RamDashboardEvaluation {
    pub used_pct: f32,
    pub used_gb: f64,
    pub avail_gb: f64,
    pub total_gb: f64,
    pub tone: SeverityTone,
    pub status_en: &'static str,
    pub status_ar: &'static str,
    pub badge_en: Option<&'static str>,
    pub badge_ar: Option<&'static str>,
    pub note_en: String,
    pub note_ar: String,
    pub is_severe_pressure: bool,
}

/// Evaluates physical RAM usage and provides plain-language guidance under severe memory pressure.
pub fn evaluate_ram_dashboard_state(
    used_mb: u64,
    avail_mb: u64,
    total_mb: u64,
    commit_total_mb: Option<u64>,
    commit_limit_mb: Option<u64>,
) -> RamDashboardEvaluation {
    let used_pct = ((used_mb as f32 / total_mb.max(1) as f32) * 100.0).clamp(0.0, 100.0);
    let used_gb = used_mb as f64 / 1024.0;
    let avail_gb = avail_mb as f64 / 1024.0;
    let total_gb = total_mb as f64 / 1024.0;
    let commit_pct = match (commit_total_mb, commit_limit_mb) {
        (Some(u), Some(l)) if l > 0 => Some((u as f64 / l as f64) * 100.0),
        _ => None,
    };

    if used_pct >= 92.0 || (total_gb >= 8.0 && avail_gb < 2.0) {
        RamDashboardEvaluation {
            used_pct,
            used_gb,
            avail_gb,
            total_gb,
            tone: SeverityTone::Critical,
            status_en: "Severe Pressure",
            status_ar: "ضغط ذاكرة شديد",
            badge_en: Some("Severe Pressure"),
            badge_ar: Some("ضغط ذاكرة شديد"),
            note_en: format!(
                "RAM nearly full ({avail_gb:.1} GB free) — Windows may page to disk, causing stutters."
            ),
            note_ar: format!(
                "الذاكرة شبه ممتلئة ({avail_gb:.1} GB متاحة) — قد يضطر النظام للقرص مما يسبب تقطيعاً."
            ),
            is_severe_pressure: true,
        }
    } else if used_pct >= 85.0 {
        RamDashboardEvaluation {
            used_pct,
            used_gb,
            avail_gb,
            total_gb,
            tone: SeverityTone::Warn,
            status_en: "High Memory Load",
            status_ar: "ضغط ذاكرة مرتفع",
            badge_en: Some("High Memory Load"),
            badge_ar: Some("ضغط ذاكرة مرتفع"),
            note_en: format!(
                "High memory load ({avail_gb:.1} GB free); close unused apps before heavy gaming."
            ),
            note_ar: format!(
                "ضغط ذاكرة مرتفع ({avail_gb:.1} GB متاحة)؛ أغلق البرامج غير اللازمة قبل اللعب."
            ),
            is_severe_pressure: false,
        }
    } else if used_pct >= 70.0 {
        RamDashboardEvaluation {
            used_pct,
            used_gb,
            avail_gb,
            total_gb,
            tone: SeverityTone::Info,
            status_en: "Elevated Usage",
            status_ar: "استخدام مرتفع نسبياً",
            badge_en: None,
            badge_ar: None,
            note_en: format!(
                "Elevated Usage ({avail_gb:.1} GB free) — active workloads fit in RAM."
            ),
            note_ar: format!(
                "استخدام مرتفع نسبياً ({avail_gb:.1} GB متاحة) — التطبيقات ضمن الذاكرة الفعلية."
            ),
            is_severe_pressure: false,
        }
    } else {
        let commit_en = commit_pct
            .map(|c| format!("Commit {c:.0}% • Healthy memory headroom."))
            .unwrap_or_else(|| "Healthy physical memory headroom.".to_owned());
        let commit_ar = commit_pct
            .map(|c| format!("الالتزام {c:.0}% • هامش ذاكرة مريح."))
            .unwrap_or_else(|| "هامش ذاكرة عشوائية مريح.".to_owned());
        RamDashboardEvaluation {
            used_pct,
            used_gb,
            avail_gb,
            total_gb,
            tone: SeverityTone::Ok,
            status_en: "Routine Usage",
            status_ar: "استخدام اعتيادي",
            badge_en: None,
            badge_ar: None,
            note_en: commit_en,
            note_ar: commit_ar,
            is_severe_pressure: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct GpuDashboardEvaluation {
    pub primary_value: Option<f32>,
    pub primary_display_en: String,
    pub primary_display_ar: String,
    pub primary_caption_en: &'static str,
    pub primary_caption_ar: &'static str,
    pub status_en: &'static str,
    pub status_ar: &'static str,
    pub bar_tone: SeverityTone,
    pub badge_en: Option<&'static str>,
    pub badge_ar: Option<&'static str>,
    pub badge_tone: SeverityTone,
    pub thermal_warning: bool,
}

/// Evaluates GPU utilization and temperature with thermal-only warnings (never flags healthy
/// 99% 3D utilization as an error).
pub fn evaluate_gpu_dashboard_state(gpu: &GpuTelemetry) -> GpuDashboardEvaluation {
    let temp = gpu.temperature_c.value;
    let util = gpu.utilization_pct.value;

    let (thermal_crit, thermal_warn) = match temp {
        Some(t) if t >= 90 => (true, false),
        Some(t) if t >= 85 => (false, true),
        _ => (false, false),
    };

    let (status_en, status_ar) = match util {
        Some(u) if u >= 95 => ("Fully Utilized", "استغلال كامل"),
        Some(u) if u >= 75 => ("High Load", "حمل مرتفع"),
        Some(u) if u >= 40 => ("Moderate Load", "حمل متوسط"),
        Some(_) => ("Light Load", "حمل خفيف"),
        None => ("", ""),
    };

    let (badge_en, badge_ar, badge_tone, bar_tone) = if thermal_crit {
        (
            Some("Thermal Limit"),
            Some("حرارة حرجة"),
            SeverityTone::Critical,
            SeverityTone::Critical,
        )
    } else if thermal_warn {
        (
            Some("High Temp"),
            Some("حرارة مرتفعة"),
            SeverityTone::Warn,
            SeverityTone::Warn,
        )
    } else if util.is_some_and(|u| u >= 95) {
        (
            Some("Fully Utilized"),
            Some("استغلال كامل"),
            SeverityTone::Info,
            SeverityTone::Info,
        )
    } else {
        (None, None, SeverityTone::Ok, SeverityTone::Info)
    };

    if let Some(u) = util {
        GpuDashboardEvaluation {
            primary_value: Some((u as f32).clamp(0.0, 100.0)),
            primary_display_en: format!("{u}%"),
            primary_display_ar: format!("{u}%"),
            primary_caption_en: "GPU Usage",
            primary_caption_ar: "استهلاك الرسوميات",
            status_en,
            status_ar,
            bar_tone,
            badge_en,
            badge_ar,
            badge_tone,
            thermal_warning: thermal_crit || thermal_warn,
        }
    } else if let Some(t) = temp {
        GpuDashboardEvaluation {
            primary_value: Some((t as f32).clamp(0.0, 100.0)),
            primary_display_en: format!("{t}°C"),
            primary_display_ar: format!("{t}°C"),
            primary_caption_en: "GPU Temperature",
            primary_caption_ar: "حرارة الرسوميات",
            status_en,
            status_ar,
            bar_tone,
            badge_en,
            badge_ar,
            badge_tone,
            thermal_warning: thermal_crit || thermal_warn,
        }
    } else {
        GpuDashboardEvaluation {
            primary_value: None,
            primary_display_en: "Sensor N/A".to_owned(),
            primary_display_ar: "الحساس غير متاح".to_owned(),
            primary_caption_en: "GPU Usage",
            primary_caption_ar: "استهلاك الرسوميات",
            status_en: "",
            status_ar: "",
            bar_tone: SeverityTone::Neutral,
            badge_en: None,
            badge_ar: None,
            badge_tone: SeverityTone::Neutral,
            thermal_warning: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GamingCardState {
    Live,
    LastSession,
    NoData,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GamingDashboardSnapshot {
    pub state: GamingCardState,
    pub game_name: Option<String>,
    /// Live instantaneous/recent FPS (populated ONLY in `Live` state when frames exist).
    pub current_fps: Option<f64>,
    pub avg_focused_fps: Option<f64>,
    pub low_1_pct_fps: Option<f64>,
    pub confirmed_stutters: Option<usize>,
    pub interpretation_en: String,
    pub interpretation_ar: String,
    pub tone: SeverityTone,
}

fn interpret_gaming_metrics(
    avg_fps: Option<f64>,
    low1_fps: Option<f64>,
    stutters: Option<usize>,
    duration_s: f64,
    has_crash: bool,
) -> (SeverityTone, String, String) {
    if has_crash {
        return (
            SeverityTone::Critical,
            "Crash or hang recorded in this game session — inspect Games & FPS.".to_owned(),
            "تم رصد انهيار أو تجمد في هذه الجلسة — افحص تبويب الألعاب.".to_owned(),
        );
    }
    let Some(avg) = avg_fps.filter(|v| v.is_finite() && *v > 0.0) else {
        return (
            SeverityTone::Neutral,
            "Game detected; waiting for verified PresentMon frame data.".to_owned(),
            "تم رصد اللعبة؛ بانتظار بيانات إطارات PresentMon.".to_owned(),
        );
    };
    let st = stutters.unwrap_or(0);
    let mins = (duration_s / 60.0).max(0.25);
    let rate = st as f64 / mins;
    let low_ratio = low1_fps
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|l| l / avg)
        .unwrap_or(1.0);

    if st == 0 && low_ratio >= 0.50 {
        (
            SeverityTone::Ok,
            "Smooth focused gameplay with zero confirmed stutters.".to_owned(),
            "أداء لعب سلس دون أي تقطيع مؤكد أثناء التركيز.".to_owned(),
        )
    } else if st <= 2 && rate < 1.5 && low_ratio >= 0.40 {
        (
            SeverityTone::Ok,
            "Mostly smooth gameplay with only rare minor frame-time spikes.".to_owned(),
            "أداء جيد ومستقر إجمالاً مع ارتفاعات نادرة وبسيطة في زمن الإطار.".to_owned(),
        )
    } else if rate >= 4.0 || low_ratio < 0.30 {
        (
            SeverityTone::Warn,
            format!(
                "{st} confirmed gameplay stutters — inspect Games & FPS for hardware evidence."
            ),
            format!("تم رصد {st} تقطيع مؤكد — افتح تبويب الألعاب لمراجعة أدلة العتاد."),
        )
    } else {
        (
            SeverityTone::Info,
            format!("Solid {avg:.0} FPS average with {st} confirmed gameplay stutter(s)."),
            format!("متوسط قوي {avg:.0} FPS مع {st} تقطيع مؤكد أثناء اللعب."),
        )
    }
}

/// Builds a pure Gaming overview snapshot strictly from live Game Detective state or the most
/// recent saved game session with frame telemetry — never invents FPS or blames network.
pub fn build_gaming_dashboard_snapshot(
    game_detective: &GameDetectiveState,
    session_store: &GameSessionStore,
) -> GamingDashboardSnapshot {
    let active_live = game_detective
        .active_session
        .as_ref()
        .filter(|s| s.is_active);
    let is_live_capture = game_detective.live_capture_state == LiveCaptureState::Ready;

    if let Some(sess) = active_live {
        // Compute current live FPS from the last <= 60 recent frames when live frames exist.
        let recent_fps = if !game_detective.live_frames.is_empty() {
            let take_n = game_detective.live_frames.len().min(30);
            let tail_iter = game_detective
                .live_frames
                .iter()
                .rev()
                .take(take_n)
                .filter(|s| s.frame_time_ms.is_finite() && s.frame_time_ms > 0.1);
            let mut sum_ms = 0.0;
            let mut cnt = 0usize;
            for f in tail_iter {
                sum_ms += f.frame_time_ms;
                cnt += 1;
            }
            if cnt > 0 && sum_ms > 0.0 {
                Some(1000.0 / (sum_ms / cnt as f64))
            } else {
                None
            }
        } else if let FrameCaptureStatus::Available { samples, .. } = &game_detective.frame_capture
        {
            let tail_iter = samples
                .iter()
                .rev()
                .take(30)
                .filter(|s| s.frame_time_ms.is_finite() && s.frame_time_ms > 0.1);
            let mut sum_ms = 0.0;
            let mut cnt = 0usize;
            for f in tail_iter {
                sum_ms += f.frame_time_ms;
                cnt += 1;
            }
            if cnt > 0 && sum_ms > 0.0 {
                Some(1000.0 / (sum_ms / cnt as f64))
            } else {
                None
            }
        } else {
            None
        };

        let stats_opt = game_detective
            .focused_summary_cache
            .as_ref()
            .filter(|s| s.frame_count > 0)
            .or_else(|| match &game_detective.frame_capture {
                FrameCaptureStatus::Available { summary, .. } if summary.frame_count > 0 => {
                    Some(summary.as_ref())
                }
                _ => None,
            });

        let (avg_fps, low1, stutters, dur_s) = match stats_opt {
            Some(st) => (
                (st.avg_fps.is_finite() && st.avg_fps > 0.0).then_some(st.avg_fps),
                st.canonical_1_pct_low_fps(),
                Some(st.confirmed_focused_stutter_count),
                st.duration_s,
            ),
            None => (None, None, None, 0.0),
        };
        let (tone, interp_en, interp_ar) = if !is_live_capture && avg_fps.is_none() {
            (
                SeverityTone::Info,
                "Game running; enable PresentMon or Smart Auto for live FPS.".to_owned(),
                "اللعبة قيد التشغيل؛ فعّل PresentMon أو الالتقاط الذكي لقياس FPS الحي.".to_owned(),
            )
        } else {
            interpret_gaming_metrics(avg_fps, low1, stutters, dur_s, false)
        };

        return GamingDashboardSnapshot {
            state: GamingCardState::Live,
            game_name: Some(sess.identity.name.clone()),
            current_fps: recent_fps,
            avg_focused_fps: avg_fps,
            low_1_pct_fps: low1,
            confirmed_stutters: stutters,
            interpretation_en: interp_en,
            interpretation_ar: interp_ar,
            tone,
        };
    }

    // Fall back to the most recent saved session with genuine frame data.
    let best_saved: Option<&SavedSessionSummary> = session_store
        .list_summaries()
        .iter()
        .filter(|s| s.focused_frame_count > 0 || s.full_frame_count > 0)
        .max_by_key(|s| s.primary_sort_timestamp_ms());

    if let Some(s) = best_saved {
        let avg_fps = s.avg_fps.filter(|v| v.is_finite() && *v > 0.0);
        let low1 = s.canonical_1_pct_low_fps();
        let stutters = Some(s.stutter_count);
        let dur_s = (s.focused_duration_ms.max(s.duration_ms).max(0) as f64) / 1000.0;
        let (tone, interp_en, interp_ar) = interpret_gaming_metrics(
            avg_fps,
            low1,
            stutters,
            dur_s,
            s.has_confirmed_crash_or_hang,
        );
        return GamingDashboardSnapshot {
            state: GamingCardState::LastSession,
            game_name: Some(s.game_name.clone()),
            current_fps: None, // Explicitly NOT live
            avg_focused_fps: avg_fps,
            low_1_pct_fps: low1,
            confirmed_stutters: stutters,
            interpretation_en: interp_en,
            interpretation_ar: interp_ar,
            tone,
        };
    }

    GamingDashboardSnapshot {
        state: GamingCardState::NoData,
        game_name: None,
        current_fps: None,
        avg_focused_fps: None,
        low_1_pct_fps: None,
        confirmed_stutters: None,
        interpretation_en:
            "No game session recorded yet. Enable Smart Auto or launch a game to track FPS."
                .to_owned(),
        interpretation_ar: "لا توجد جلسة لعب مسجلة بعد. فعّل الالتقاط الذكي أو شغّل لعبة لقياس الأداء."
            .to_owned(),
        tone: SeverityTone::Neutral,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PriorityWarning {
    pub tone: SeverityTone,
    pub title_en: String,
    pub title_ar: String,
    pub explanation_en: String,
    pub explanation_ar: String,
    pub next_action_en: String,
    pub next_action_ar: String,
    pub target_tab: ScreenTab,
    pub target_label_en: &'static str,
    pub target_label_ar: &'static str,
}

/// Selects at most ONE highest-priority actionable warning so the user gets immediate clarity
/// without alert fatigue or conflicting banners.
pub fn select_top_priority_warning(
    latest: Option<&TelemetryFrame>,
    findings: &[DiagnosticFinding],
) -> Option<PriorityWarning> {
    // 1. Fatal hardware crash (WHEA + KP41) or GPU TDR
    if let Some(f) = findings
        .iter()
        .find(|f| f.id.starts_with("whea-kp41") && f.status == EvidenceStatus::VerifiedObservation)
    {
        return Some(PriorityWarning {
            tone: SeverityTone::Critical,
            title_en: f.title_en.clone(),
            title_ar: f.title_ar.clone(),
            explanation_en: "A hardware exception preceded an unexpected restart in Windows logs."
                .to_owned(),
            explanation_ar: "سجل النظام خطأً عتادياً قبل إعادة تشغيل غير متوقعة.".to_owned(),
            next_action_en: "Open Crashes & Freezes to inspect timeline evidence and restore stock CPU/RAM clocks."
                .to_owned(),
            next_action_ar: "افتح تبويب الأعطال والتجمد لمراجعة الأدلة والتحقق من استقرار إعدادات المعالج والذاكرة."
                .to_owned(),
            target_tab: ScreenTab::FreezeCrashDetective,
            target_label_en: "Inspect Crashes →",
            target_label_ar: "← فحص الأعطال",
        });
    }

    if let Some(frame) = latest {
        // 2. GPU / CPU thermal limit warning
        if let Some(t) = frame.gpu.temperature_c.value.filter(|&t| t >= 85) {
            let crit = t >= 90;
            return Some(PriorityWarning {
                tone: if crit {
                    SeverityTone::Critical
                } else {
                    SeverityTone::Warn
                },
                title_en: format!("GPU Temperature Elevated ({t}°C)"),
                title_ar: format!("ارتفاع حرارة بطاقة الرسوميات ({t}°C)"),
                explanation_en: if crit {
                    "GPU is approaching thermal throttling limits under current load.".to_owned()
                } else {
                    "GPU temperature is running warm; check cooling if it stays above 85°C."
                        .to_owned()
                },
                explanation_ar: if crit {
                    "بطاقة الرسوميات قريبة من حد الاختناق الحراري تحت الحمل الحالي.".to_owned()
                } else {
                    "حرارة البطاقة مرتفعة نسبياً؛ راقب التبريد إذا استمرت فوق 85°C.".to_owned()
                },
                next_action_en:
                    "Inspect GPU fan speed, case airflow, and thermal trends in GPU Detective."
                        .to_owned(),
                next_action_ar:
                    "افحص سرعة المراوح وتدفق الهواء واتجاه الحرارة في تبويب كارت الشاشة.".to_owned(),
                target_tab: ScreenTab::GpuDetective,
                target_label_en: "Open GPU →",
                target_label_ar: "فتح كارت الشاشة ←",
            });
        }
        if let Some(t) = frame.cpu_temp_c.value.filter(|&t| t >= 88.0) {
            let crit = t >= 95.0;
            return Some(PriorityWarning {
                tone: if crit {
                    SeverityTone::Critical
                } else {
                    SeverityTone::Warn
                },
                title_en: format!("CPU Temperature Elevated ({t:.0}°C)"),
                title_ar: format!("ارتفاع حرارة المعالج ({t:.0}°C)"),
                explanation_en: if crit {
                    "Processor is approaching thermal throttling limits under current workload."
                        .to_owned()
                } else {
                    "Processor temperature is high under current workload.".to_owned()
                },
                explanation_ar: if crit {
                    "المعالج قريب من حد الاختناق الحراري تحت الحمل الحالي.".to_owned()
                } else {
                    "حرارة المعالج مرتفعة تحت الحمل الحالي.".to_owned()
                },
                next_action_en:
                    "Check cooler contact, pump/fan speeds, and per-core load in CPU Detective."
                        .to_owned(),
                next_action_ar: "تحقق من المشتت والمراوح وتوزيع الضغط في تبويب المعالج.".to_owned(),
                target_tab: ScreenTab::CpuDetective,
                target_label_en: "Open CPU →",
                target_label_ar: "فتح المعالج ←",
            });
        }

        // 3. Severe physical memory pressure
        let ram = evaluate_ram_dashboard_state(
            frame.memory.in_use_physical_mb,
            frame.memory.available_physical_mb,
            frame.memory.total_physical_mb,
            frame.memory.commit_total_mb.value,
            frame.memory.commit_limit_mb.value,
        );
        if ram.is_severe_pressure {
            return Some(PriorityWarning {
                tone: SeverityTone::Critical,
                title_en: format!(
                    "Severe Memory Pressure ({:.1}% used, {:.1} GB free)",
                    ram.used_pct, ram.avail_gb
                ),
                title_ar: format!(
                    "ضغط ذاكرة شديد ({:.1}% مستخدم، {:.1} GB متاحة)",
                    ram.used_pct, ram.avail_gb
                ),
                explanation_en: "Physical RAM is nearly full, forcing Windows to swap data to disk, which can cause slowdowns or game stutters."
                    .to_owned(),
                explanation_ar: "الذاكرة العشوائية شبه ممتلئة مما يضطر Windows لاستخدام القرص، وقد يسبب بطئاً أو تقطيعاً في الألعاب."
                    .to_owned(),
                next_action_en: "Close unused memory-heavy apps or inspect top RAM consumers in Memory (RAM)."
                    .to_owned(),
                next_action_ar: "أغلق البرامج الثقيلة غير المستخدمة أو افحص أكثر التطبيقات استهلاكاً في تبويب الذاكرة."
                    .to_owned(),
                target_tab: ScreenTab::RamDetective,
                target_label_en: "Open RAM →",
                target_label_ar: "فتح الذاكرة ←",
            });
        }

        // 4. SMART predicted failure or genuinely low SSD free capacity (evaluated per-drive
        // so a critically full C: drive is never masked by an empty secondary data drive)
        let any_smart_fail = frame
            .storage_health
            .iter()
            .any(|d| d.predicted_failure.value == Some(true));
        let ssd = evaluate_ssd_drives_dashboard_state(&frame.storage_health);
        let avail_gb = ssd.avail_gb;
        if ssd.is_actionable_warning {
            return Some(PriorityWarning {
                tone: ssd.tone,
                title_en: if any_smart_fail {
                    "Storage Drive SMART Failure Warning".to_owned()
                } else {
                    format!("Low Disk Free Space ({avail_gb} GB remaining)")
                },
                title_ar: if any_smart_fail {
                    "تحذير عطل SMART في قرص التخزين".to_owned()
                } else {
                    format!("مساحة تخزين حرة منخفضة ({avail_gb} GB متبقية)")
                },
                explanation_en: ssd.note_en,
                explanation_ar: ssd.note_ar,
                next_action_en: if any_smart_fail {
                    "Back up critical files immediately and inspect drive details in Disks & SSD."
                        .to_owned()
                } else {
                    "Free space on the system volume to maintain SSD write headroom.".to_owned()
                },
                next_action_ar: if any_smart_fail {
                    "انسخ ملفاتك المهمة فوراً وافحص تفاصيل القرص في تبويب الأقراص.".to_owned()
                } else {
                    "أخلِ مساحة إضافية على قرص النظام للحفاظ على سرعة الكتابة واستقرار التحديثات."
                        .to_owned()
                },
                target_tab: ScreenTab::SsdStorageHealth,
                target_label_en: "Open Disks & SSD →",
                target_label_ar: "فتح الأقراص ←",
            });
        }
    }

    // 5. Fallback to highest-priority active diagnostic finding (e.g., GPU TDR, sustained leak, memory commit)
    let top_finding = findings
        .iter()
        .find(|f| f.status == EvidenceStatus::VerifiedObservation)
        .or_else(|| {
            findings
                .iter()
                .find(|f| f.status == EvidenceStatus::SupportedHypothesis)
        })
        .or_else(|| findings.first())?;

    let (target_tab, target_label_en, target_label_ar) = if top_finding.id.starts_with("gpu-") {
        (ScreenTab::GpuDetective, "Open GPU →", "فتح كارت الشاشة ←")
    } else if top_finding.id.starts_with("mem-") || top_finding.id.starts_with("proc-leak-") {
        (ScreenTab::RamDetective, "Open RAM →", "فتح الذاكرة ←")
    } else if top_finding.id.starts_with("storage-") {
        (
            ScreenTab::SsdStorageHealth,
            "Open Disks & SSD →",
            "فتح الأقراص ←",
        )
    } else {
        (
            ScreenTab::FreezeCrashDetective,
            "Inspect Diagnostics →",
            "فحص التشخيص ←",
        )
    };

    let next_en = top_finding
        .remediation_steps_en
        .first()
        .cloned()
        .unwrap_or_else(|| "Review details in the linked diagnostic tab.".to_owned());
    let next_ar = top_finding
        .remediation_steps_ar
        .first()
        .cloned()
        .unwrap_or_else(|| "راجع التفاصيل في تبويب التشخيص المرتبط.".to_owned());

    Some(PriorityWarning {
        tone: if top_finding.status == EvidenceStatus::VerifiedObservation {
            SeverityTone::Warn
        } else {
            SeverityTone::Info
        },
        title_en: top_finding.title_en.clone(),
        title_ar: top_finding.title_ar.clone(),
        explanation_en: top_finding.root_cause_explanation_en.clone(),
        explanation_ar: top_finding.root_cause_explanation_ar.clone(),
        next_action_en: next_en,
        next_action_ar: next_ar,
        target_tab,
        target_label_en,
        target_label_ar,
    })
}

/// Formats throughput in Mbps cleanly without confusing tiny idle background ticks for zero or noise.
pub fn format_throughput_mbps(val: Option<f64>) -> String {
    match val {
        Some(v) if v.is_finite() && v >= 0.0 => {
            if v >= 100.0 {
                format!("{v:.0} Mbps")
            } else if v >= 10.0 {
                format!("{v:.1} Mbps")
            } else {
                format!("{v:.2} Mbps")
            }
        }
        _ => "N/A".to_owned(),
    }
}

// ----------------------------------------------------------------------------
// 2. Clean Compact Workstation Rendering Helpers
// ----------------------------------------------------------------------------

fn elided_galley(
    ui: &Ui,
    lang: Language,
    logical: &str,
    font: FontId,
    color: Color32,
    max_width: f32,
) -> std::sync::Arc<egui::Galley> {
    let visual = rtl::visual_str(lang, logical);
    let full = ui.fonts(|f| f.layout_no_wrap(visual, font.clone(), color));
    if full.size().x <= max_width || max_width < 28.0 {
        return full;
    }
    let chars: Vec<char> = logical.chars().collect();
    if chars.len() <= 3 {
        return full;
    }
    let mut lo = 1usize;
    let mut hi = chars.len() - 1;
    let mut best = 1usize;
    while lo <= hi {
        let mid = (lo + hi) / 2;
        let cand: String = chars[..mid].iter().collect::<String>() + "…";
        let g = ui.fonts(|f| f.layout_no_wrap(rtl::visual_str(lang, &cand), font.clone(), color));
        if g.size().x <= max_width {
            best = mid;
            lo = mid + 1;
        } else {
            if mid == 0 {
                break;
            }
            hi = mid - 1;
        }
    }
    let cand: String = chars[..best].iter().collect::<String>() + "…";
    ui.fonts(|f| f.layout_no_wrap(rtl::visual_str(lang, &cand), font, color))
}

/// Paints a sleek 24-segment horizontal bar using 4-point closed convex quads (`Shape::convex_polygon`).
/// Compact 7px height keeps cards crisp and modern (Corsair iCUE / NZXT CAM precision style).
fn paint_segmented_bar_24(
    painter: &egui::Painter,
    rect: Rect,
    fraction: Option<f32>,
    active_color: Color32,
    is_rtl: bool,
) {
    const SEGMENTS: usize = 24;
    let gap = 2.0f32;
    let total_gap = gap * (SEGMENTS as f32 - 1.0);
    let seg_w = ((rect.width() - total_gap) / SEGMENTS as f32).max(2.0);
    let lit = match fraction.filter(|v| v.is_finite()) {
        Some(f) => ((f.clamp(0.0, 1.0) * SEGMENTS as f32).round() as usize).min(SEGMENTS),
        None => 0,
    };
    let track_col = if fraction.is_some() {
        Palette::GAUGE_TRACK_INACTIVE
    } else {
        Palette::GAUGE_TRACK_UNAVAILABLE
    };

    for i in 0..SEGMENTS {
        let visual_idx = if is_rtl { SEGMENTS - 1 - i } else { i };
        let x0 = rect.left() + visual_idx as f32 * (seg_w + gap);
        let x1 = (x0 + seg_w).min(rect.right());
        let quad = vec![
            Pos2::new(x0, rect.top()),
            Pos2::new(x1, rect.top()),
            Pos2::new(x1, rect.bottom()),
            Pos2::new(x0, rect.bottom()),
        ];
        let col = if i < lit { active_color } else { track_col };
        painter.add(egui::Shape::convex_polygon(quad, col, Stroke::NONE));
    }
}

fn bar_color_for_tone(tone: SeverityTone) -> Color32 {
    match tone {
        SeverityTone::Ok => Palette::ACCENT_CYAN,
        SeverityTone::Info => Palette::GAUGE_NORMAL_HIGH,
        SeverityTone::Warn => Palette::ACCENT_AMBER,
        SeverityTone::Critical => Palette::ACCENT_ROSE,
        SeverityTone::Neutral => Palette::GAUGE_UNAVAILABLE,
    }
}

fn paint_card_chrome(
    painter: &egui::Painter,
    rect: Rect,
    accent_tone: SeverityTone,
    hovered: bool,
    pressed: bool,
) {
    let accent = accent_tone.color();
    let bg = if pressed {
        Palette::GAUGE_CARD_BG_ACTIVE
    } else if hovered {
        Palette::GAUGE_CARD_BG_HOVER
    } else {
        Palette::GAUGE_CARD_BG
    };
    let border = if pressed {
        accent
    } else if hovered {
        Color32::from_rgb(56, 82, 122)
    } else if matches!(accent_tone, SeverityTone::Critical | SeverityTone::Warn) {
        Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 120)
    } else {
        Palette::BORDER_SUBTLE
    };
    painter.rect(
        rect,
        Rounding::same(10.0),
        bg,
        Stroke::new(if hovered || pressed { 1.3 } else { 1.0 }, border),
    );
    // Subtle top accent line: quiet slate/cyan when healthy, clearly highlighted when Warn/Critical
    let top_alpha = match accent_tone {
        SeverityTone::Critical => 200,
        SeverityTone::Warn => 165,
        _ if hovered => 135,
        _ => 60,
    };
    let top_col = Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), top_alpha);
    painter.line_segment(
        [
            Pos2::new(rect.left() + 12.0, rect.top() + 1.0),
            Pos2::new(rect.right() - 12.0, rect.top() + 1.0),
        ],
        Stroke::new(1.5, top_col),
    );
}

#[allow(clippy::too_many_arguments)]
fn paint_pill_at(
    ui: &Ui,
    painter: &egui::Painter,
    lang: Language,
    text: &str,
    tone: SeverityTone,
    top_y: f32,
    anchor_x: f32,
    align_left: bool,
) -> f32 {
    let col = tone.color();
    let text_col = tone.pill_text_color();
    let font = FontId::new(10.5, egui::FontFamily::Proportional);
    let galley = ui.fonts(|f| f.layout_no_wrap(rtl::visual_str(lang, text), font, text_col));
    let w = galley.size().x + 12.0;
    let h = galley.size().y + 4.0;
    let x = if align_left { anchor_x } else { anchor_x - w };
    let r = Rect::from_min_size(Pos2::new(x, top_y), Vec2::new(w, h));
    painter.rect(
        r,
        Rounding::same(9.0),
        tone.pill_fill(),
        Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), 165),
        ),
    );
    painter.galley(Pos2::new(r.left() + 6.0, r.top() + 2.0), galley, text_col);
    w
}

#[allow(clippy::too_many_arguments)]
fn paint_kv_row(
    ui: &Ui,
    painter: &egui::Painter,
    lang: Language,
    rect: Rect,
    y: f32,
    pad_x: f32,
    label: &str,
    value: &str,
    value_color: Color32,
) {
    let is_rtl = lang == Language::Arabic;
    let inner_w = (rect.width() - pad_x * 2.0).max(80.0);
    let lbl_font = FontId::new(11.5, egui::FontFamily::Proportional);
    let val_font = FontId::new(12.0, egui::FontFamily::Proportional);

    let val_galley = elided_galley(ui, lang, value, val_font, value_color, inner_w * 0.62);
    let lbl_max = (inner_w - val_galley.size().x - 10.0).max(40.0);
    let lbl_galley = elided_galley(ui, lang, label, lbl_font, Palette::TEXT_MUTED, lbl_max);

    let (lbl_x, val_x) = if is_rtl {
        (
            rect.right() - pad_x - lbl_galley.size().x,
            rect.left() + pad_x,
        )
    } else {
        (
            rect.left() + pad_x,
            rect.right() - pad_x - val_galley.size().x,
        )
    };
    painter.galley(Pos2::new(lbl_x, y + 0.5), lbl_galley, Palette::TEXT_MUTED);
    painter.galley(Pos2::new(val_x, y), val_galley, value_color);
}

/// Renders the compact top System Health Summary + at most ONE highest-priority warning card.
/// Returns `(clicked_deep_scan, clicked_games, clicked_warning_tab)`.
pub fn render_overview_health_header(
    ui: &mut Ui,
    lang: Language,
    inventory: Option<&HardwareInventory>,
    safe_mode: bool,
    overview_diag: &PlainLanguageGameDiagnosis,
    top_warning: Option<&PriorityWarning>,
    total_findings: usize,
) -> (bool, bool, Option<ScreenTab>) {
    let is_ar = lang == Language::Arabic;
    let mut run_deep_scan = false;
    let mut open_games = false;
    let mut nav_tab: Option<ScreenTab> = None;

    // 1. Slim top workstation identity strip
    crate::ui::theme::status_strip_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::strong(
                    ui,
                    lang,
                    tr_logical(lang, "System Overview", "النظرة العامة للنظام"),
                    Palette::TEXT_LUMINOUS,
                );
                if let Some(inv) = inventory {
                    ui.separator();
                    rtl::small(
                        ui,
                        lang,
                        &format!("{}  •  {}", inv.hostname, inv.os_version),
                        Palette::TEXT_SECONDARY,
                    );
                    if !inv.motherboard_product.trim().is_empty() {
                        ui.separator();
                        rtl::small(
                            ui,
                            lang,
                            &format!("{} (BIOS {})", inv.motherboard_product, inv.bios_version),
                            Palette::TEXT_MUTED,
                        );
                    }
                }
                ui.separator();
                let elevated = crate::windows::is_process_elevated();
                let (elev_txt, elev_tone) = if elevated {
                    (tr_logical(lang, "Admin", "مسؤول"), SeverityTone::Ok)
                } else {
                    (
                        tr_logical(lang, "Read-Only Standard User", "مستخدم قياسي (قراءة آمنة)"),
                        SeverityTone::Neutral,
                    )
                };
                rtl::pill(ui, lang, elev_tone, elev_txt);
                if safe_mode {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Ok,
                        tr_logical(lang, "Safe Mode: ON", "الوضع الآمن: مفعّل"),
                    );
                }
            });
        });
    });

    ui.add_space(6.0);

    // 2. One prominent System Health Summary + optional ONE highest-priority warning
    let verdict_tone = match overview_diag.verdict {
        PlainDiagnosticVerdict::Healthy => SeverityTone::Ok,
        PlainDiagnosticVerdict::Info => SeverityTone::Info,
        PlainDiagnosticVerdict::Caution => SeverityTone::Warn,
        PlainDiagnosticVerdict::Critical => SeverityTone::Critical,
        PlainDiagnosticVerdict::Insufficient => SeverityTone::Neutral,
    };
    let accent = verdict_tone.color();
    egui::Frame::none()
        .fill(Palette::BG_CARD)
        .stroke(Stroke::new(
            1.0,
            if matches!(
                overview_diag.verdict,
                PlainDiagnosticVerdict::Critical | PlainDiagnosticVerdict::Caution
            ) {
                Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 125)
            } else {
                Palette::BORDER_SUBTLE
            },
        ))
        .rounding(Rounding::same(10.0))
        .inner_margin(egui::Margin::symmetric(12.0, 9.0))
        .show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::strong(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "System Health Interpretation",
                            "التفسير الذكي لحالة النظام",
                        ),
                        Palette::ACCENT_CYAN,
                    );
                    rtl::pill(
                        ui,
                        lang,
                        verdict_tone,
                        tr_logical(lang, &overview_diag.badge_en, &overview_diag.badge_ar),
                    );
                    ui.separator();
                    if rtl::button(ui, lang, tr_logical(lang, "Run Deep Scan", "فحص عميق"))
                        .clicked()
                    {
                        run_deep_scan = true;
                    }
                    if rtl::button(ui, lang, tr_logical(lang, "Games & FPS", "أداء الألعاب"))
                        .clicked()
                    {
                        open_games = true;
                    }
                });

                ui.add_space(3.0);
                rtl::label_colored(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        &overview_diag.what_happening_en,
                        &overview_diag.what_happening_ar,
                    ),
                    Palette::TEXT_PRIMARY,
                );

                // Highest-priority actionable warning (strictly ONE item — plain explanation + next action)
                if let Some(warn) = top_warning {
                    ui.add_space(5.0);
                    let wcol = warn.tone.color();
                    let title_col = match warn.tone {
                        SeverityTone::Critical => Palette::GAUGE_CRITICAL_HIGH,
                        SeverityTone::Warn => Palette::GAUGE_ELEVATED_HIGH,
                        _ => Palette::TEXT_LUMINOUS,
                    };
                    egui::Frame::none()
                        .fill(Color32::from_rgba_unmultiplied(
                            wcol.r(),
                            wcol.g(),
                            wcol.b(),
                            12,
                        ))
                        .stroke(Stroke::new(
                            1.0,
                            Color32::from_rgba_unmultiplied(wcol.r(), wcol.g(), wcol.b(), 110),
                        ))
                        .rounding(Rounding::same(7.0))
                        .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                        .show(ui, |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::row_wrapped(ui, lang, |ui| {
                                    rtl::strong(
                                        ui,
                                        lang,
                                        &format!(
                                            "{}: {}",
                                            tr_logical(lang, "Top Priority", "الأولوية القصوى"),
                                            tr_logical(lang, &warn.title_en, &warn.title_ar)
                                        ),
                                        title_col,
                                    );
                                    if rtl::button(
                                        ui,
                                        lang,
                                        tr_logical(
                                            lang,
                                            warn.target_label_en,
                                            warn.target_label_ar,
                                        ),
                                    )
                                    .clicked()
                                    {
                                        nav_tab = Some(warn.target_tab);
                                    }
                                });
                                rtl::small(
                                    ui,
                                    lang,
                                    tr_logical(lang, &warn.explanation_en, &warn.explanation_ar),
                                    Palette::TEXT_SECONDARY,
                                );
                                let extra_note = if total_findings > 1 {
                                    if is_ar {
                                        format!(
                                            "{}: {}  ({} ملاحظات إضافية بالأسفل)",
                                            tr_logical(lang, "Next action", "الإجراء التالي"),
                                            warn.next_action_ar,
                                            total_findings - 1
                                        )
                                    } else {
                                        format!(
                                            "Next action: {} ({} additional finding(s) in Details)",
                                            warn.next_action_en,
                                            total_findings - 1
                                        )
                                    }
                                } else {
                                    format!(
                                        "{}: {}",
                                        tr_logical(lang, "Next action", "الإجراء التالي"),
                                        tr_logical(
                                            lang,
                                            &warn.next_action_en,
                                            &warn.next_action_ar
                                        )
                                    )
                                };
                                rtl::small(ui, lang, &extra_note, Palette::ACCENT_TEAL);
                            });
                        });
                } else {
                    rtl::small(
                        ui,
                        lang,
                        &format!(
                            "{}: {}",
                            tr_logical(lang, "Next step", "الخطوة التالية"),
                            tr_logical(
                                lang,
                                &overview_diag.next_step_en,
                                &overview_diag.next_step_ar
                            )
                        ),
                        Palette::TEXT_MUTED,
                    );
                }
            });
        });

    (run_deep_scan, open_games, nav_tab)
}

/// Specification for one compact hardware card (CPU, GPU, RAM, SSD) with a sleek 24-segment bar.
pub struct CompactHardwareCardSpec<'a> {
    pub id_source: &'a str,
    pub tag: &'a str,
    pub model: &'a str,
    pub primary_value: &'a str,
    pub primary_caption: &'a str,
    /// Optional quiet semantic state shown as muted trailing text when no warning pill is active.
    pub quiet_status: Option<&'a str>,
    pub bar_fraction: Option<f32>,
    pub bar_tone: SeverityTone,
    pub card_tone: SeverityTone,
    pub badge: Option<(&'a str, SeverityTone)>,
    pub rows: &'a [(&'a str, String, Color32)],
    pub note: Option<(&'a str, Color32)>,
    pub action_label: &'a str,
}

/// Paints a compact hardware card (212px tall) with a 24-segment horizontal bar and full-card click navigation.
pub fn render_compact_hardware_card(
    ui: &mut Ui,
    lang: Language,
    spec: &CompactHardwareCardSpec<'_>,
) -> bool {
    let is_rtl = lang == Language::Arabic;
    let w = ui.available_width().max(220.0);
    let (rect, response) = ui
        .push_id(spec.id_source, |ui| {
            ui.allocate_exact_size(Vec2::new(w, DASHBOARD_CARD_HEIGHT), Sense::click())
        })
        .inner;
    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    if ui.is_rect_visible(rect) {
        let painter = ui.painter_at(rect);
        paint_card_chrome(
            &painter,
            rect,
            spec.card_tone,
            response.hovered(),
            response.is_pointer_button_down_on(),
        );

        let pad_x = 14.0;
        let inner_w = (rect.width() - pad_x * 2.0).max(80.0);
        let top_y = rect.top() + 11.0;

        // Row 1: Category tag + optional concise status badge (ONLY when relevant!),
        // or quiet muted semantic label when healthy so cards stay calm without pill clutter.
        let badge_w = if let Some((b_txt, b_tone)) = spec.badge {
            paint_pill_at(
                ui,
                &painter,
                lang,
                b_txt,
                b_tone,
                top_y - 1.0,
                if is_rtl {
                    rect.left() + pad_x
                } else {
                    rect.right() - pad_x
                },
                is_rtl,
            ) + 8.0
        } else if let Some(q_txt) = spec.quiet_status.filter(|s| !s.trim().is_empty()) {
            let q_font = FontId::new(10.8, egui::FontFamily::Proportional);
            let q_galley =
                elided_galley(ui, lang, q_txt, q_font, Palette::TEXT_MUTED, inner_w * 0.52);
            let q_x = if is_rtl {
                rect.left() + pad_x
            } else {
                rect.right() - pad_x - q_galley.size().x
            };
            let qw = q_galley.size().x + 8.0;
            painter.galley(Pos2::new(q_x, top_y + 0.5), q_galley, Palette::TEXT_MUTED);
            qw
        } else {
            0.0
        };

        let tag_font = FontId::new(11.5, egui::FontFamily::Proportional);
        let tag_galley = elided_galley(
            ui,
            lang,
            spec.tag,
            tag_font,
            Palette::ACCENT_CYAN,
            (inner_w - badge_w).max(60.0),
        );
        let tag_x = if is_rtl {
            rect.right() - pad_x - tag_galley.size().x
        } else {
            rect.left() + pad_x
        };
        painter.galley(Pos2::new(tag_x, top_y), tag_galley, Palette::ACCENT_CYAN);

        // Row 2: Hardware model name
        let model_y = top_y + 18.0;
        let model_font = FontId::new(13.5, egui::FontFamily::Proportional);
        let model_galley = elided_galley(
            ui,
            lang,
            spec.model,
            model_font,
            Palette::TEXT_PRIMARY,
            inner_w,
        );
        let model_x = if is_rtl {
            rect.right() - pad_x - model_galley.size().x
        } else {
            rect.left() + pad_x
        };
        painter.galley(
            Pos2::new(model_x, model_y),
            model_galley,
            Palette::TEXT_PRIMARY,
        );

        // Row 3: Primary metric value (large tabular luminous) + exact standalone caption label
        let hero_y = model_y + 22.0;
        let val_font = FontId::new(24.0, egui::FontFamily::Proportional);
        let val_galley = elided_galley(
            ui,
            lang,
            spec.primary_value,
            val_font,
            Palette::TEXT_LUMINOUS,
            inner_w * 0.56,
        );
        let cap_font = FontId::new(11.5, egui::FontFamily::Proportional);
        let cap_max = (inner_w - val_galley.size().x - 8.0).max(50.0);
        let cap_galley = elided_galley(
            ui,
            lang,
            spec.primary_caption,
            cap_font,
            Palette::TEXT_SECONDARY,
            cap_max,
        );
        let cap_y = hero_y + (val_galley.size().y - cap_galley.size().y).max(0.0) - 3.0;
        let (val_x, cap_x) = if is_rtl {
            (
                rect.right() - pad_x - val_galley.size().x,
                rect.left() + pad_x,
            )
        } else {
            (
                rect.left() + pad_x,
                rect.right() - pad_x - cap_galley.size().x,
            )
        };
        painter.galley(Pos2::new(val_x, hero_y), val_galley, Palette::TEXT_LUMINOUS);
        painter.galley(Pos2::new(cap_x, cap_y), cap_galley, Palette::TEXT_SECONDARY);

        // Row 4: Sleek 24-segment horizontal bar (7px height)
        let bar_y = hero_y + 32.0;
        let bar_rect = Rect::from_min_size(
            Pos2::new(rect.left() + pad_x, bar_y),
            Vec2::new(inner_w, 7.0),
        );
        paint_segmented_bar_24(
            &painter,
            bar_rect,
            spec.bar_fraction,
            bar_color_for_tone(spec.bar_tone),
            is_rtl,
        );

        // Row 5: Clean key-value detail rows
        let mut row_y = bar_y + 16.0;
        for (k, v, col) in spec.rows.iter().take(3) {
            paint_kv_row(ui, &painter, lang, rect, row_y, pad_x, k, v, *col);
            row_y += 18.5;
        }

        // Optional plain-language note row (for RAM pressure or SSD headroom)
        if let Some((note_txt, note_col)) = spec.note {
            let note_y = (rect.bottom() - 42.0).max(row_y + 1.0);
            let note_font = FontId::new(10.8, egui::FontFamily::Proportional);
            let note_galley = elided_galley(ui, lang, note_txt, note_font, note_col, inner_w);
            let note_x = if is_rtl {
                rect.right() - pad_x - note_galley.size().x
            } else {
                rect.left() + pad_x
            };
            painter.galley(Pos2::new(note_x, note_y), note_galley, note_col);
        }

        // Footer divider + subtle action link
        let div_y = rect.bottom() - 25.0;
        painter.line_segment(
            [
                Pos2::new(rect.left() + pad_x, div_y),
                Pos2::new(rect.right() - pad_x, div_y),
            ],
            Stroke::new(1.0, Color32::from_rgb(28, 39, 60)),
        );
        let act_font = FontId::new(11.0, egui::FontFamily::Proportional);
        let act_col = if response.hovered() {
            Palette::ACCENT_TEAL
        } else {
            Palette::ACCENT_CYAN
        };
        let act_galley = elided_galley(ui, lang, spec.action_label, act_font, act_col, inner_w);
        let act_x = if is_rtl {
            rect.left() + pad_x
        } else {
            rect.right() - pad_x - act_galley.size().x
        };
        painter.galley(Pos2::new(act_x, div_y + 6.0), act_galley, act_col);
    }

    response.clicked()
}

/// Renders the compact Gaming card (212px tall) with explicit Live / Last Session / No Data state.
pub fn render_gaming_dashboard_card(
    ui: &mut Ui,
    lang: Language,
    snap: &GamingDashboardSnapshot,
) -> bool {
    let is_rtl = lang == Language::Arabic;
    let w = ui.available_width().max(220.0);
    let (rect, response) = ui
        .push_id("cmd_card_gaming", |ui| {
            ui.allocate_exact_size(Vec2::new(w, DASHBOARD_CARD_HEIGHT), Sense::click())
        })
        .inner;
    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    if ui.is_rect_visible(rect) {
        let painter = ui.painter_at(rect);
        let (state_txt, state_tone) = match snap.state {
            GamingCardState::Live => (tr_logical(lang, "Live", "مباشر"), SeverityTone::Ok),
            GamingCardState::LastSession => (
                tr_logical(lang, "Last Session", "آخر جلسة"),
                SeverityTone::Info,
            ),
            GamingCardState::NoData => (
                tr_logical(lang, "No Data", "لا توجد بيانات"),
                SeverityTone::Neutral,
            ),
        };
        paint_card_chrome(
            &painter,
            rect,
            snap.tone,
            response.hovered(),
            response.is_pointer_button_down_on(),
        );

        let pad_x = 14.0;
        let inner_w = (rect.width() - pad_x * 2.0).max(80.0);
        let top_y = rect.top() + 11.0;

        let badge_w = paint_pill_at(
            ui,
            &painter,
            lang,
            state_txt,
            state_tone,
            top_y - 1.0,
            if is_rtl {
                rect.left() + pad_x
            } else {
                rect.right() - pad_x
            },
            is_rtl,
        ) + 8.0;

        let tag_font = FontId::new(11.5, egui::FontFamily::Proportional);
        let tag_galley = elided_galley(
            ui,
            lang,
            tr_logical(lang, "GAMING", "الألعاب (GAMING)"),
            tag_font,
            Palette::ACCENT_CYAN,
            (inner_w - badge_w).max(60.0),
        );
        let tag_x = if is_rtl {
            rect.right() - pad_x - tag_galley.size().x
        } else {
            rect.left() + pad_x
        };
        painter.galley(Pos2::new(tag_x, top_y), tag_galley, Palette::ACCENT_CYAN);

        // Subtitle: Game name or idle caption
        let model_y = top_y + 18.0;
        let sub_text = snap.game_name.as_deref().unwrap_or_else(|| {
            tr_logical(
                lang,
                "No active or saved game session",
                "لا توجد جلسة لعب نشطة أو محفوظة",
            )
        });
        let model_galley = elided_galley(
            ui,
            lang,
            sub_text,
            FontId::new(13.5, egui::FontFamily::Proportional),
            Palette::TEXT_PRIMARY,
            inner_w,
        );
        let model_x = if is_rtl {
            rect.right() - pad_x - model_galley.size().x
        } else {
            rect.left() + pad_x
        };
        painter.galley(
            Pos2::new(model_x, model_y),
            model_galley,
            Palette::TEXT_PRIMARY,
        );

        // Hero FPS row
        let hero_y = model_y + 22.0;
        let (hero_val, hero_cap) = match snap.state {
            GamingCardState::Live => (
                snap.current_fps
                    .map(|f| format!("{f:.0} FPS"))
                    .unwrap_or_else(|| tr_logical(lang, "N/A", "غير متاح").to_owned()),
                tr_logical(lang, "Current FPS", "الإطارات الحالية"),
            ),
            GamingCardState::LastSession => (
                snap.avg_focused_fps
                    .map(|f| format!("{f:.1} FPS"))
                    .unwrap_or_else(|| tr_logical(lang, "N/A", "غير متاح").to_owned()),
                tr_logical(lang, "Avg Focused FPS", "متوسط اللعب"),
            ),
            GamingCardState::NoData => (
                tr_logical(lang, "N/A", "غير متاح").to_owned(),
                tr_logical(lang, "Focused FPS", "إطارات اللعب"),
            ),
        };
        let val_galley = elided_galley(
            ui,
            lang,
            &hero_val,
            FontId::new(24.0, egui::FontFamily::Proportional),
            Palette::TEXT_LUMINOUS,
            inner_w * 0.56,
        );
        let cap_max = (inner_w - val_galley.size().x - 8.0).max(50.0);
        let cap_galley = elided_galley(
            ui,
            lang,
            hero_cap,
            FontId::new(11.5, egui::FontFamily::Proportional),
            Palette::TEXT_SECONDARY,
            cap_max,
        );
        let cap_y = hero_y + (val_galley.size().y - cap_galley.size().y).max(0.0) - 3.0;
        let (val_x, cap_x) = if is_rtl {
            (
                rect.right() - pad_x - val_galley.size().x,
                rect.left() + pad_x,
            )
        } else {
            (
                rect.left() + pad_x,
                rect.right() - pad_x - cap_galley.size().x,
            )
        };
        painter.galley(Pos2::new(val_x, hero_y), val_galley, Palette::TEXT_LUMINOUS);
        painter.galley(Pos2::new(cap_x, cap_y), cap_galley, Palette::TEXT_SECONDARY);

        // Structured Gaming rows
        let na = tr_logical(lang, "N/A", "غير متاح").to_owned();
        let avg_str = snap
            .avg_focused_fps
            .map(|f| format!("{f:.1} FPS"))
            .unwrap_or_else(|| na.clone());
        let low1_str = snap
            .low_1_pct_fps
            .map(|f| format!("{f:.1} FPS"))
            .unwrap_or_else(|| na.clone());
        let stut_str = snap
            .confirmed_stutters
            .map(|n| format!("{n}"))
            .unwrap_or(na);
        let stut_col = match snap.confirmed_stutters {
            Some(0) => Palette::ACCENT_EMERALD,
            Some(n) if n >= 10 => Palette::ACCENT_AMBER,
            Some(_) => Palette::TEXT_PRIMARY,
            None => Palette::TEXT_MUTED,
        };

        let mut row_y = hero_y + 36.0;
        paint_kv_row(
            ui,
            &painter,
            lang,
            rect,
            row_y,
            pad_x,
            tr_logical(lang, "Avg Focused FPS", "متوسط FPS أثناء اللعب"),
            &avg_str,
            Palette::TEXT_PRIMARY,
        );
        row_y += 18.5;
        paint_kv_row(
            ui,
            &painter,
            lang,
            rect,
            row_y,
            pad_x,
            tr_logical(lang, "1% Low", "أدنى 1%"),
            &low1_str,
            Palette::TEXT_PRIMARY,
        );
        row_y += 18.5;
        paint_kv_row(
            ui,
            &painter,
            lang,
            rect,
            row_y,
            pad_x,
            tr_logical(lang, "Confirmed Stutters", "التقطيع المؤكد"),
            &stut_str,
            stut_col,
        );

        // Evidence-based interpretation note
        let note_y = (rect.bottom() - 42.0).max(row_y + 17.0);
        let note_txt = tr_logical(lang, &snap.interpretation_en, &snap.interpretation_ar);
        let note_galley = elided_galley(
            ui,
            lang,
            note_txt,
            FontId::new(10.8, egui::FontFamily::Proportional),
            Palette::TEXT_SECONDARY,
            inner_w,
        );
        let note_x = if is_rtl {
            rect.right() - pad_x - note_galley.size().x
        } else {
            rect.left() + pad_x
        };
        painter.galley(
            Pos2::new(note_x, note_y),
            note_galley,
            Palette::TEXT_SECONDARY,
        );

        // Footer
        let div_y = rect.bottom() - 25.0;
        painter.line_segment(
            [
                Pos2::new(rect.left() + pad_x, div_y),
                Pos2::new(rect.right() - pad_x, div_y),
            ],
            Stroke::new(1.0, Color32::from_rgb(28, 39, 60)),
        );
        let act_col = if response.hovered() {
            Palette::ACCENT_TEAL
        } else {
            Palette::ACCENT_CYAN
        };
        let act_galley = elided_galley(
            ui,
            lang,
            tr_logical(lang, "Open Games & FPS →", "فتح أداء الألعاب ←"),
            FontId::new(11.0, egui::FontFamily::Proportional),
            act_col,
            inner_w,
        );
        let act_x = if is_rtl {
            rect.left() + pad_x
        } else {
            rect.right() - pad_x - act_galley.size().x
        };
        painter.galley(Pos2::new(act_x, div_y + 6.0), act_galley, act_col);
    }

    response.clicked()
}

/// User actions returned by the compact Network card.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NetworkCardAction {
    pub toggle_ping_opt_in: bool,
    pub run_ping_now: bool,
    pub open_network_settings: bool,
}

/// Renders the compact Safe Network Monitor card (212px tall) with passive live Download/Upload
/// Mbps, Ethernet/Wi-Fi connection type, connection status, and strictly opt-in Ping/Loss controls.
#[allow(clippy::too_many_arguments)]
pub fn render_network_dashboard_card(
    ui: &mut Ui,
    lang: Language,
    sample: Option<&NetworkTelemetrySample>,
    ping_enabled: bool,
    safe_mode: bool,
    ping_target: &str,
    ping_in_flight: bool,
    latest_ping: Option<&PingTestResult>,
    ping_error: Option<&str>,
) -> NetworkCardAction {
    let is_rtl = lang == Language::Arabic;
    let mut action = NetworkCardAction::default();
    let w = ui.available_width().max(220.0);

    let (status_badge, status_tone, card_tone) = match sample {
        Some(s) => match (s.connection_kind, s.status) {
            (NetworkConnectionKind::Ethernet, NetworkConnectionStatus::Connected) => (
                tr_logical(lang, "Ethernet • Connected", "إيثرنت • متصل"),
                SeverityTone::Ok,
                SeverityTone::Ok,
            ),
            (NetworkConnectionKind::WiFi, NetworkConnectionStatus::Connected) => (
                tr_logical(lang, "Wi-Fi • Connected", "واي فاي • متصل"),
                SeverityTone::Ok,
                SeverityTone::Ok,
            ),
            (_, NetworkConnectionStatus::Disconnected) => (
                tr_logical(lang, "Disconnected", "غير متصل"),
                SeverityTone::Warn,
                SeverityTone::Neutral,
            ),
            _ => (
                tr_logical(lang, "Unavailable", "غير متاح"),
                SeverityTone::Neutral,
                SeverityTone::Neutral,
            ),
        },
        None => (
            tr_logical(lang, "Initializing", "جارٍ التهيئة"),
            SeverityTone::Neutral,
            SeverityTone::Neutral,
        ),
    };

    let (rect, _) = ui
        .push_id("cmd_card_network", |ui| {
            ui.allocate_exact_size(Vec2::new(w, DASHBOARD_CARD_HEIGHT), Sense::hover())
        })
        .inner;

    if ui.is_rect_visible(rect) {
        let painter = ui.painter_at(rect);
        paint_card_chrome(&painter, rect, card_tone, false, false);

        let pad_x = 14.0;
        let inner_w = (rect.width() - pad_x * 2.0).max(80.0);
        let top_y = rect.top() + 11.0;

        let badge_w = paint_pill_at(
            ui,
            &painter,
            lang,
            status_badge,
            status_tone,
            top_y - 1.0,
            if is_rtl {
                rect.left() + pad_x
            } else {
                rect.right() - pad_x
            },
            is_rtl,
        ) + 8.0;

        let tag_galley = elided_galley(
            ui,
            lang,
            tr_logical(lang, "NETWORK", "الشبكة (NETWORK)"),
            FontId::new(11.5, egui::FontFamily::Proportional),
            Palette::ACCENT_CYAN,
            (inner_w - badge_w).max(60.0),
        );
        let tag_x = if is_rtl {
            rect.right() - pad_x - tag_galley.size().x
        } else {
            rect.left() + pad_x
        };
        painter.galley(Pos2::new(tag_x, top_y), tag_galley, Palette::ACCENT_CYAN);

        // Adapter line (clean physical adapter name without truncation clutter)
        let model_y = top_y + 18.0;
        let vpn_excluded = sample.is_some_and(|s| s.vpn_or_virtual_excluded);
        let adapter_str = match sample {
            Some(s) => match &s.adapter_name {
                Some(name) => name.clone(),
                None if s.status == NetworkConnectionStatus::Disconnected => tr_logical(
                    lang,
                    "No active Ethernet or Wi-Fi adapter",
                    "لا يوجد محول إيثرنت أو واي فاي متصل",
                )
                .to_owned(),
                None => {
                    tr_logical(lang, "Read-only OS counter", "عداد نظام للقراءة فقط").to_owned()
                }
            },
            None => tr_logical(
                lang,
                "Reading Windows interface counters…",
                "جارٍ قراءة عدادات الشبكة…",
            )
            .to_owned(),
        };
        let model_galley = elided_galley(
            ui,
            lang,
            &adapter_str,
            FontId::new(12.5, egui::FontFamily::Proportional),
            Palette::TEXT_PRIMARY,
            inner_w,
        );
        let model_x = if is_rtl {
            rect.right() - pad_x - model_galley.size().x
        } else {
            rect.left() + pad_x
        };
        painter.galley(
            Pos2::new(model_x, model_y),
            model_galley,
            Palette::TEXT_PRIMARY,
        );

        // Two-column Download / Upload throughput hero strip
        let hero_y = model_y + 21.0;
        let dl_txt = format_throughput_mbps(sample.and_then(|s| s.download_mbps));
        let ul_txt = format_throughput_mbps(sample.and_then(|s| s.upload_mbps));
        let col_w = (inner_w - 8.0) * 0.5;
        let left_box = Rect::from_min_size(
            Pos2::new(rect.left() + pad_x, hero_y),
            Vec2::new(col_w, 42.0),
        );
        let right_box = Rect::from_min_size(
            Pos2::new(rect.left() + pad_x + col_w + 8.0, hero_y),
            Vec2::new(col_w, 42.0),
        );
        let (dl_box, ul_box) = if is_rtl {
            (right_box, left_box)
        } else {
            (left_box, right_box)
        };

        for (box_rect, lbl, val, val_col) in [
            (
                dl_box,
                tr_logical(lang, "↓ Download", "↓ التنزيل"),
                dl_txt.as_str(),
                Palette::ACCENT_CYAN,
            ),
            (
                ul_box,
                tr_logical(lang, "↑ Upload", "↑ الرفع"),
                ul_txt.as_str(),
                Palette::ACCENT_EMERALD,
            ),
        ] {
            painter.rect(
                box_rect,
                Rounding::same(6.0),
                Palette::BG_CARD_ALT,
                Stroke::new(1.0, Color32::from_rgb(32, 46, 72)),
            );
            let l_g = elided_galley(
                ui,
                lang,
                lbl,
                FontId::new(10.5, egui::FontFamily::Proportional),
                Palette::TEXT_MUTED,
                box_rect.width() - 12.0,
            );
            let v_g = elided_galley(
                ui,
                lang,
                val,
                FontId::new(15.5, egui::FontFamily::Proportional),
                val_col,
                box_rect.width() - 12.0,
            );
            let lx = if is_rtl {
                box_rect.right() - 6.0 - l_g.size().x
            } else {
                box_rect.left() + 6.0
            };
            let vx = if is_rtl {
                box_rect.right() - 6.0 - v_g.size().x
            } else {
                box_rect.left() + 6.0
            };
            painter.galley(
                Pos2::new(lx, box_rect.top() + 4.0),
                l_g,
                Palette::TEXT_MUTED,
            );
            painter.galley(Pos2::new(vx, box_rect.top() + 19.0), v_g, val_col);
        }

        // Honest throughput clarification (never confuse actual throughput with max ISP speed)
        let clar_y = hero_y + 47.0;
        let clar_txt = if vpn_excluded {
            tr_logical(
                lang,
                "Live throughput (not maximum ISP plan speed) • VPN excluded",
                "حركة لحظية (ليست سرعة الباقة القصوى) • دون VPN",
            )
        } else {
            tr_logical(
                lang,
                "Live throughput (not maximum ISP plan speed)",
                "حركة الشبكة اللحظية (ليست سرعة الباقة القصوى)",
            )
        };
        let clar_g = elided_galley(
            ui,
            lang,
            clar_txt,
            FontId::new(10.5, egui::FontFamily::Proportional),
            Palette::TEXT_MUTED,
            inner_w,
        );
        let clar_x = if is_rtl {
            rect.right() - pad_x - clar_g.size().x
        } else {
            rect.left() + pad_x
        };
        painter.galley(Pos2::new(clar_x, clar_y), clar_g, Palette::TEXT_MUTED);

        // Optional Ping & Packet-Loss readout row
        let ping_y = clar_y + 17.5;
        let na = tr_logical(lang, "N/A", "غير متاح");
        let (ping_val_str, ping_val_col) = if ping_in_flight {
            (
                tr_logical(lang, "Testing…", "جارٍ الاختبار…").to_owned(),
                Palette::ACCENT_CYAN,
            )
        } else if let Some(res) = latest_ping {
            match res.avg_rtt_ms {
                Some(ms) => (
                    format!("{ms:.0} ms  •  {:.0}%", res.packet_loss_pct),
                    if res.packet_loss_pct > 5.0 || ms >= 150.0 {
                        Palette::ACCENT_AMBER
                    } else {
                        Palette::ACCENT_EMERALD
                    },
                ),
                None => (
                    format!("{na}  •  {:.0}%", res.packet_loss_pct),
                    Palette::TEXT_MUTED,
                ),
            }
        } else {
            (format!("{na}  •  {na}"), Palette::TEXT_MUTED)
        };
        paint_kv_row(
            ui,
            &painter,
            lang,
            rect,
            ping_y,
            pad_x,
            tr_logical(lang, "Ping / Loss (opt-in)", "Ping / الفقد (اختياري)"),
            &ping_val_str,
            ping_val_col,
        );

        // Destination + "not game-server latency" disclaimer OR passive-only status
        let note_y = ping_y + 18.0;
        let target_disp = ping_target_display_label(ping_target);
        let note_str = if let Some(err) = ping_error {
            err.to_owned()
        } else if safe_mode {
            tr_logical(
                lang,
                "Passive only — Safe Mode blocks all outbound probes.",
                "قراءة سلبية فقط — الوضع الآمن يمنع أي اتصال خارجي.",
            )
            .to_owned()
        } else if !ping_enabled {
            tr_logical(
                lang,
                "Passive only — zero outbound traffic until Ping is enabled.",
                "مراقبة سلبية فقط — لا يوجد أي اتصال خارجي ما لم تفعّل Ping.",
            )
            .to_owned()
        } else if lang == Language::Arabic {
            format!("الهدف: {target_disp} — ليس زمن خادم اللعبة")
        } else {
            format!("Target: {target_disp} — not game-server latency")
        };
        let note_col = if ping_error.is_some() {
            Palette::ACCENT_AMBER
        } else {
            Palette::TEXT_MUTED
        };
        let note_g = elided_galley(
            ui,
            lang,
            &note_str,
            FontId::new(10.3, egui::FontFamily::Proportional),
            note_col,
            inner_w,
        );
        let note_x = if is_rtl {
            rect.right() - pad_x - note_g.size().x
        } else {
            rect.left() + pad_x
        };
        painter.galley(Pos2::new(note_x, note_y), note_g, note_col);

        // Footer divider
        let div_y = rect.bottom() - 28.0;
        painter.line_segment(
            [
                Pos2::new(rect.left() + pad_x, div_y),
                Pos2::new(rect.right() - pad_x, div_y),
            ],
            Stroke::new(1.0, Color32::from_rgb(28, 39, 60)),
        );
    }

    // Interactive footer bar overlaid cleanly inside the Network card footer
    let footer_rect = Rect::from_min_max(
        Pos2::new(rect.left() + 12.0, rect.bottom() - 26.0),
        Pos2::new(rect.right() - 12.0, rect.bottom() - 3.0),
    );
    ui.allocate_new_ui(egui::UiBuilder::new().max_rect(footer_rect), |ui| {
        rtl::row_wrapped(ui, lang, |ui| {
            if !safe_mode {
                if !ping_enabled {
                    if ui
                        .small_button(rtl::visual_str(
                            lang,
                            tr_logical(lang, "Enable Ping Test", "تفعيل اختبار Ping"),
                        ))
                        .clicked()
                    {
                        action.toggle_ping_opt_in = true;
                    }
                } else {
                    let run_btn = ui.add_enabled(
                        !ping_in_flight,
                        egui::Button::new(rtl::visual_str(
                            lang,
                            if ping_in_flight {
                                tr_logical(lang, "Testing…", "جارٍ الفحص…")
                            } else {
                                tr_logical(lang, "Run Ping", "اختبار Ping")
                            },
                        ))
                        .small(),
                    );
                    if run_btn.clicked() {
                        action.run_ping_now = true;
                    }
                    if ui
                        .small_button(rtl::visual_str(lang, tr_logical(lang, "Disable", "تعطيل")))
                        .clicked()
                    {
                        action.toggle_ping_opt_in = true;
                    }
                }
            }
            if ui
                .small_button(rtl::visual_str(
                    lang,
                    tr_logical(lang, "Settings", "الإعدادات"),
                ))
                .clicked()
            {
                action.open_network_settings = true;
            }
        });
    });

    action
}
