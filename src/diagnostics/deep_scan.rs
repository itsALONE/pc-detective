//! Read-only six-stage investigation. No benchmark load, registry changes, or driver install.
use crate::collectors::TelemetryFrame;
use crate::settings::Language;
use crate::windows::classify::EventKind;
use crate::windows::WindowsSystemEvent;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeepScanStage {
    pub name: String,
    #[serde(default)]
    pub name_ar: String,
    pub observations: Vec<String>,
    #[serde(default)]
    pub observations_ar: Vec<String>,
    pub limitations: Vec<String>,
    #[serde(default)]
    pub limitations_ar: Vec<String>,
}

impl DeepScanStage {
    pub fn localized_name(&self, lang: Language) -> &str {
        if lang == Language::Arabic && !self.name_ar.is_empty() {
            &self.name_ar
        } else {
            &self.name
        }
    }

    pub fn localized_observations(&self, lang: Language) -> &[String] {
        if lang == Language::Arabic && !self.observations_ar.is_empty() {
            &self.observations_ar
        } else {
            &self.observations
        }
    }

    pub fn localized_limitations(&self, lang: Language) -> &[String] {
        if lang == Language::Arabic && !self.limitations_ar.is_empty() {
            &self.limitations_ar
        } else {
            &self.limitations
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeepScanReport {
    pub generated_at_ms: i64,
    pub stages: Vec<DeepScanStage>,
}

pub fn run_deep_scan(frames: &[TelemetryFrame], events: &[WindowsSystemEvent]) -> DeepScanReport {
    run_deep_scan_with_options(frames, events, false, None)
}

pub fn run_deep_scan_with_options(
    frames: &[TelemetryFrame],
    events: &[WindowsSystemEvent],
    enable_presentmon_import: bool,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> DeepScanReport {
    let is_cancelled =
        || cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire));
    let latest = frames.last();
    let mut stages = Vec::with_capacity(6);
    stages.push(DeepScanStage {
        name: "1. Hardware baseline".into(),
        name_ar: "1. خط الأساس للعتاد".into(),
        observations: latest
            .map(|f| {
                vec![format!(
                    "Last recorded CPU {:.1}% (no CPU model verified in this stage)",
                    f.cpu_total_pct
                )]
            })
            .unwrap_or_default(),
        observations_ar: latest
            .map(|f| {
                vec![format!(
                    "آخر استهلاك مسجل للمعالج CPU {:.1}% (بدون تحقق من طراز المعالج في هذه المرحلة)",
                    f.cpu_total_pct
                )]
            })
            .unwrap_or_default(),
        limitations: if latest.is_none() {
            vec!["No historical telemetry available".into()]
        } else {
            vec!["Sensor availability varies by hardware".into()]
        },
        limitations_ar: if latest.is_none() {
            vec!["لا تتوفر قياسات تاريخية بعد".into()]
        } else {
            vec!["توفر المستشعرات يختلف حسب العتاد".into()]
        },
    });
    if is_cancelled() {
        return DeepScanReport {
            generated_at_ms: chrono::Utc::now().timestamp_millis(),
            stages,
        };
    }
    stages.push(DeepScanStage {
        name: "2. RAM and commit".into(),
        name_ar: "2. الذاكرة العشوائية والالتزام (Commit)".into(),
        observations: latest
            .map(|f| {
                vec![
                    format!("Physical RAM in use {} MiB", f.memory.in_use_physical_mb),
                    format!(
                        "System commit {:?} / {:?} MiB",
                        f.memory.commit_total_mb.value, f.memory.commit_limit_mb.value
                    ),
                ]
            })
            .unwrap_or_default(),
        observations_ar: latest
            .map(|f| {
                let commit_total = f
                    .memory
                    .commit_total_mb
                    .value
                    .map(|v| format!("{v} MiB"))
                    .unwrap_or_else(|| "غير متاح".into());
                let commit_limit = f
                    .memory
                    .commit_limit_mb
                    .value
                    .map(|v| format!("{v} MiB"))
                    .unwrap_or_else(|| "غير متاح".into());
                vec![
                    format!(
                        "الذاكرة الفيزيائية المستخدمة {} MiB",
                        f.memory.in_use_physical_mb
                    ),
                    format!("التزام النظام (Commit): {commit_total} / {commit_limit}"),
                ]
            })
            .unwrap_or_default(),
        limitations: vec!["Memory growth alone is not proof of a leak".into()],
        limitations_ar: vec!["تزايد استهلاك الذاكرة وحده لا يثبت وجود تسريب".into()],
    });
    let storage_err_count = events
        .iter()
        .filter(|e| matches!(e.kind, EventKind::StorageStall | EventKind::StorageError))
        .count();
    stages.push(DeepScanStage {
        name: "3. Storage health and stalls".into(),
        name_ar: "3. صحة التخزين وتوقفات الأقراص".into(),
        observations: vec![format!(
            "Retrieved {} storage error/retry events",
            storage_err_count
        )],
        observations_ar: vec![format!(
            "تم استرداد {storage_err_count} من أحداث أخطاء أو إعادة محاولات التخزين"
        )],
        limitations: vec![
            "SMART device availability/permissions must be checked separately".into(),
        ],
        limitations_ar: vec!["يجب التحقق من توفر قراءات SMART وأذونات الأقراص بشكل منفصل".into()],
    });
    let imported_frames = if enable_presentmon_import {
        Some(super::stutter::analyze_presentmon_csv(
            &crate::settings::app_data_directory()
                .join("imports")
                .join("presentmon.csv"),
        ))
    } else {
        None
    };
    let tdr_count = events
        .iter()
        .filter(|e| e.kind == EventKind::DisplayTimeout)
        .count();
    let mut gpu_obs_en = vec![format!("Retrieved {tdr_count} display timeout events")];
    let mut gpu_obs_ar = vec![format!(
        "تم استرداد {tdr_count} من أحداث توقف أو إعادة ضبط تعريف العرض TDR"
    )];
    if let Some(Ok(result)) = &imported_frames {
        gpu_obs_en.push(format!(
            "Imported {} real frames, median {:.2} ms, p99 {:.2} ms, spikes {}",
            result.frame_count, result.median_ms, result.p99_ms, result.spikes_over_2x_median
        ));
        gpu_obs_ar.push(format!(
            "تم استيراد {} إطار فعلي: الوسيط {:.2} ms، النسبة المئوية P99 {:.2} ms، القفزات {}",
            result.frame_count, result.median_ms, result.p99_ms, result.spikes_over_2x_median
        ));
    }
    stages.push(DeepScanStage {
        name: "4. GPU and display stability".into(),
        name_ar: "4. استقرار البطاقة الرسومية والعرض".into(),
        observations: gpu_obs_en,
        observations_ar: gpu_obs_ar,
        limitations: if enable_presentmon_import {
            vec!["Live ETW capture not implemented: using explicitly enabled optional external PresentMon CSV import".into()]
        } else {
            vec!["Live ETW capture not implemented; optional PresentMon CSV import is disabled by default (opt-in required in Settings; unavailable in Safe Mode)".into()]
        },
        limitations_ar: if enable_presentmon_import {
            vec!["التقاط ETW الحي غير مفعّل هنا: تم الاعتماد على ملف PresentMon CSV الاختياري المفعّل صراحة".into()]
        } else {
            vec!["التقاط ETW الحي غير مفعّل؛ واستيراد ملف PresentMon CSV الاختياري معطل افتراضياً (يتطلب تفعيل من الإعدادات ومتاح خارج الوضع الآمن)".into()]
        },
    });
    if is_cancelled() {
        return DeepScanReport {
            generated_at_ms: chrono::Utc::now().timestamp_millis(),
            stages,
        };
    }
    let unexpected_shutdown_count = events
        .iter()
        .filter(|e| {
            matches!(
                e.kind,
                EventKind::KernelPowerUnclean
                    | EventKind::UnexpectedShutdownLog
                    | EventKind::BugCheckReport
            )
        })
        .count();
    stages.push(DeepScanStage {
        name: "5. Windows reliability".into(),
        name_ar: "5. موثوقية نظام ويندوز".into(),
        observations: vec![
            format!("Retrieved {} relevant events", events.len()),
            format!(
                "Unexpected shutdown indications: {}",
                unexpected_shutdown_count
            ),
        ],
        observations_ar: vec![
            format!("تم استرداد {} من الأحداث ذات الصلة", events.len()),
            format!("مؤشرات إيقاف التشغيل غير المتوقع: {unexpected_shutdown_count}"),
        ],
        limitations: vec![
            "Events in selected channels/IDs only; absence does not rule out faults".into(),
        ],
        limitations_ar: vec![
            "الأحداث من القنوات والمعرّفات المحددة فقط؛ عدم ظهورها لا ينفي وجود أعطال".into(),
        ],
    });
    let findings = super::analyze_system_state(frames, events);
    stages.push(DeepScanStage {
        name: "6. Evidence correlation".into(),
        name_ar: "6. ربط الأدلة والاستنتاج".into(),
        observations: findings.iter().map(|f| f.title_en.clone()).collect(),
        observations_ar: findings.iter().map(|f| f.title_ar.clone()).collect(),
        limitations: vec!["Incident proximity is evidence, not a verified root cause".into()],
        limitations_ar: vec![
            "تزامن الحوادث مع الأعراض دليل مساعد وليس سبباً جذرياً مؤكداً بمفرده".into(),
        ],
    });
    DeepScanReport {
        generated_at_ms: chrono::Utc::now().timestamp_millis(),
        stages,
    }
}
