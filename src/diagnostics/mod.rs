pub mod crash_log;
pub mod deep_scan;
pub mod game_perf;
pub mod memory_pressure;
pub mod stutter;
pub mod stutter_evidence;
pub mod update_checker;
pub mod v7_benchmark;
pub mod v7_health_check;
use crate::collectors::TelemetryFrame;
use crate::windows::classify::EventKind;
use crate::windows::WindowsSystemEvent;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvidenceStatus {
    /// Deterministic observation directly backed by logged hardware/OS fault codes
    VerifiedObservation,
    /// Multi-signal hypothesis supported by temporal correlation
    SupportedHypothesis,
    /// Post-incident symptom without sufficient pre-crash evidence to confirm root cause
    InsufficientEvidence,
}

impl EvidenceStatus {
    pub fn label(&self, lang: crate::settings::Language) -> String {
        use crate::ui::i18n::tr;
        match self {
            EvidenceStatus::VerifiedObservation => {
                tr(lang, "Verified Observation", "ملاحظة موثقة بموجب الأدلة")
            }
            EvidenceStatus::SupportedHypothesis => {
                tr(lang, "Supported Hypothesis", "فرضية مدعومة بمؤشرات متعددة")
            }
            EvidenceStatus::InsufficientEvidence => {
                tr(lang, "Insufficient Evidence", "أدلة غير كافية للجزم بالسبب")
            }
        }
    }
}

pub type FindingTier = EvidenceStatus;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticFinding {
    pub id: String,
    pub title_en: String,
    pub title_ar: String,
    pub status: EvidenceStatus,
    pub facts_observed_en: Vec<String>,
    pub facts_observed_ar: Vec<String>,
    pub root_cause_explanation_en: String,
    pub root_cause_explanation_ar: String,
    pub remediation_steps_en: Vec<String>,
    pub remediation_steps_ar: Vec<String>,
    #[serde(default)]
    pub incident_timestamp_ms: Option<i64>,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub missing_evidence_en: Vec<String>,
    #[serde(default)]
    pub missing_evidence_ar: Vec<String>,
}

impl DiagnosticFinding {
    pub fn tier(&self) -> EvidenceStatus {
        self.status
    }
}

/// Ordinary Least Squares (OLS) linear regression on `(time_minutes, private_mb)`
/// Returns `(slope_mb_per_min, r_squared)`
pub fn compute_ols_slope_and_r2(points: &[(f64, f64)]) -> (f64, f64) {
    let mut n = 0usize;
    let mut sum_x = 0.0;
    let mut sum_y = 0.0;
    let mut sum_xy = 0.0;
    let mut sum_x2 = 0.0;
    let mut sum_y2 = 0.0;

    for &(x, y) in points {
        if !x.is_finite() || !y.is_finite() {
            continue;
        }
        n += 1;
        sum_x += x;
        sum_y += y;
        sum_xy += x * y;
        sum_x2 += x * x;
        sum_y2 += y * y;
    }

    if n < 5 {
        return (0.0, 0.0);
    }
    let nf = n as f64;
    let var_x = nf * sum_x2 - sum_x * sum_x;
    if !var_x.is_finite() || var_x.abs() < 1e-9 {
        return (0.0, 0.0);
    }

    let cov_xy = nf * sum_xy - sum_x * sum_y;
    let slope = cov_xy / var_x;
    if !slope.is_finite() {
        return (0.0, 0.0);
    }
    let var_y = (nf * sum_y2 - sum_y * sum_y).max(0.0);
    let prod = (var_x.max(0.0) * var_y).max(0.0);
    let r_den = prod.sqrt();
    let r2 = if !r_den.is_finite() || r_den.abs() < 1e-9 {
        0.0
    } else {
        let ratio = cov_xy / r_den;
        let sq = ratio * ratio;
        if sq.is_finite() {
            sq.clamp(0.0, 1.0)
        } else {
            0.0
        }
    };

    (slope, r2)
}

/// Evaluates persisted telemetry and Windows Event Logs without overclaiming root causes.
pub fn analyze_system_state(
    frames: &[TelemetryFrame],
    events: &[WindowsSystemEvent],
) -> Vec<DiagnosticFinding> {
    let mut findings = Vec::new();

    // 1. Group and analyze Kernel-Power 41 unclean restart incidents
    let kp_events: Vec<&WindowsSystemEvent> = events
        .iter()
        .filter(|e| e.kind == EventKind::KernelPowerUnclean)
        .collect();

    // Limit to the 3 most recent unclean shutdown incidents to avoid overwhelming repetitive cards
    for kp in kp_events.into_iter().take(3) {
        let nearby_whea = events.iter().find(|e| {
            e.kind == EventKind::WheaFatal
                && e.timestamp_unix_ms <= kp.timestamp_unix_ms
                && (kp.timestamp_unix_ms - e.timestamp_unix_ms) <= 180_000
        });

        let pre_reboot_frame = frames.iter().rev().find(|f| {
            f.timestamp_unix_ms <= kp.timestamp_unix_ms
                && (kp.timestamp_unix_ms - f.timestamp_unix_ms) <= 120_000
        });

        if let Some(whea) = nearby_whea {
            let mut facts_en = vec![
                format!(
                    "Verified Observation: Windows logged fatal hardware error WHEA-Logger ID {} (Record #{})",
                    whea.event_id, whea.record_id
                ),
                format!(
                    "Temporal Correlation: Kernel-Power Event ID 41 was logged {}s after the fatal WHEA record.",
                    (kp.timestamp_unix_ms - whea.timestamp_unix_ms).abs() / 1000
                ),
            ];
            if let Some(f) = pre_reboot_frame {
                facts_en.push(format!(
                    "Pre-Crash Telemetry: Last recorded frame before restart had CPU at {:.1}%, RAM at {} MB, and GPU at {:?}°C.",
                    f.cpu_total_pct, f.memory.in_use_physical_mb, f.gpu.temperature_c.value
                ));
            }

            findings.push(DiagnosticFinding {
                id: format!("whea-kp41-{}", kp.record_id),
                title_en: "Fatal Hardware Exception (WHEA) Preceding Unexpected Reboot".into(),
                title_ar: "خطأ عتادي قاتل في المعالج أو الناقل (WHEA) سبق إعادة التشغيل المفاجئة".into(),
                status: EvidenceStatus::VerifiedObservation,
                facts_observed_en: facts_en,
                facts_observed_ar: vec![
                    format!("ملاحظة مؤكدة: سجل النظام خطأ عتادياً قاتلاً WHEA برقم {}", whea.event_id),
                    "ارتباط زمني: تبع ذلك حدث إعادة التشغيل غير السليمة Kernel-Power 41.".into(),
                ],
                root_cause_explanation_en: "A fatal Machine Check Exception occurred before the restart. While the WHEA event confirms a hardware-level machine check, full payload and minidump analysis is required to identify the exact APIC core ID or bus subsystem.".into(),
                root_cause_explanation_ar: "حدث خطأ عتادي في فحص الآلة قبل إعادة التشغيل. يؤكد حدث WHEA وجود خلل عتادي، ولكن يلزم فحص تفاصيل السجل لمعرفة النواة المتأثرة بالضبط.".into(),
                remediation_steps_en: vec![
                    "Restore BIOS CPU undervolt / Curve Optimizer and memory XMP/EXPO timings to stock defaults.".into(),
                    "Inspect C:\\Windows\\Minidump or LiveKernelReports\\WHEA for the faulting processor APIC ID.".into(),
                ],
                remediation_steps_ar: vec![
                    "استعد إعدادات الفولتية وترددات الذاكرة الافتراضية في البيوس (BIOS).".into(),
                    "افحص ملفات الانهيار في مجلد Minidump لمعرفة رقم النواة المتأثرة.".into(),
                ],
                incident_timestamp_ms: Some(kp.timestamp_unix_ms),
                source: "Microsoft-Windows-WHEA-Logger / Kernel-Power".into(),
                missing_evidence_en: vec![
                    "Processor APIC Core ID from raw WHEA EventData or kernel minidump.".into(),
                ],
                missing_evidence_ar: vec![
                    "رقم النواة المتأثرة من تفاصيل سجل WHEA أو ملف الانهيار الصغير.".into(),
                ],
            });
        } else {
            let mut facts_en = vec![
                format!(
                    "Verified Observation: Kernel-Power Event ID 41 logged at {}",
                    chrono::DateTime::from_timestamp_millis(kp.timestamp_unix_ms)
                        .map(|d| d.to_rfc3339())
                        .unwrap_or_default()
                ),
                format!(
                    "Log Subset Observation: No WHEA-Logger error was present in the retrieved {} event subset within 3 minutes before the restart. (Note: Absence from retrieved subset does not guarantee absence from complete historical logs).",
                    events.len()
                ),
            ];
            if let Some(f) = pre_reboot_frame {
                facts_en.push(format!(
                    "Pre-Shutdown Telemetry: Last recorded sample {:.1}s before reboot recorded CPU at {:.1}% and GPU at {:?}°C.",
                    (kp.timestamp_unix_ms - f.timestamp_unix_ms) as f64 / 1000.0,
                    f.cpu_total_pct,
                    f.gpu.temperature_c.value
                ));
            } else {
                facts_en.push(
                    "Observation Gap: PC Detective X was not active prior to this reboot, so pre-crash sensor state was not captured."
                        .into(),
                );
            }

            findings.push(DiagnosticFinding {
                id: format!("kp41-symptom-{}", kp.record_id),
                title_en: "Unexpected Reboot Detected (Kernel-Power 41 — Root Cause Unconfirmed)".into(),
                title_ar: "تم رصد إعادة تشغيل غير متوقعة (Kernel-Power 41 — السبب غير مؤكد)".into(),
                status: EvidenceStatus::InsufficientEvidence,
                facts_observed_en: facts_en,
                facts_observed_ar: vec![
                    "ملاحظة مؤكدة: تم تسجيل حدث Kernel-Power 41 عند إقلاع النظام بعد إعادة تشغيل غير متوقعة.".into(),
                    "ملاحظة السجل: لم يظهر خطأ WHEA في مجموعة الأحداث المسترجعة قبل إعادة التشغيل.".into(),
                ],
                root_cause_explanation_en: "Kernel-Power 41 is a post-boot symptom, NOT proof of hardware failure or PSU fault. It indicates Windows restarted without first completing a clean shutdown. Possible causes include power interruption, forced physical reset button, or a kernel freeze.".into(),
                root_cause_explanation_ar: "حدث Kernel-Power 41 هو عَرَض يظهر بعد التشغيل وليس دليلاً على عطل بمزود الطاقة. يدل على انقطاع التشغيل قبل الإغلاق النظيف.".into(),
                remediation_steps_en: vec![
                    "Keep PC Detective X active in ECO Mode so telemetry is continuously captured up to the instant of any future incident.".into(),
                    "Verify PSU 24-pin, 8-pin EPS, and GPU PCIe / 12VHPWR power cables are firmly locked.".into(),
                ],
                remediation_steps_ar: vec![
                    "اترك البرنامج يعمل في الوضع الاقتصادي لحفظ القراءات التي تسبق أي انقطاع قادم.".into(),
                    "تحقق من إحكام توصيل كابلات الطاقة للمعالج واللوحة والبطاقة الرسومية.".into(),
                ],
                incident_timestamp_ms: Some(kp.timestamp_unix_ms),
                source: "Microsoft-Windows-Kernel-Power".into(),
                missing_evidence_en: vec![
                    "Kernel crash dump (C:\\Windows\\Minidump) to analyze bugcheck code and stack trace.".into(),
                    "High-resolution power rail telemetry at the millisecond of power loss.".into(),
                ],
                missing_evidence_ar: vec![
                    "ملف انهيار النواة (Minidump) لتحليل كود الخطأ ومسار الاستدعاء.".into(),
                ],
            });
        }
    }

    // 2. Check GPU Driver TDR (Display Event 4101 or nvlddmkm Event 14)
    if let Some(tdr) = events.iter().find(|e| {
        e.kind == EventKind::DisplayTimeout
            || (e.event_id == 14 && e.kind == EventKind::GpuDriverEvent)
    }) {
        findings.push(DiagnosticFinding {
            id: format!("gpu-tdr-{}", tdr.record_id),
            title_en: "Display Driver Timeout Detection & Recovery (TDR Event 4101/14)".into(),
            title_ar: "توقف واسترداد تعريف البطاقة الرسومية (حدث TDR 4101/14)".into(),
            status: EvidenceStatus::SupportedHypothesis,
            facts_observed_en: vec![
                format!(
                    "Verified Observation: Windows logged Display/GPU Event ID {} from provider {}",
                    tdr.event_id, tdr.provider_name
                ),
            ],
            facts_observed_ar: vec![
                format!("ملاحظة مؤكدة: سجل النظام حدث توقف تعريف العرض رقم {}", tdr.event_id),
            ],
            root_cause_explanation_en: "The graphics driver stopped responding to the Windows WDDM scheduler and was reset. Temporal correlation alone does not prove whether a shader deadlock, unstable GPU overclock, or thermal hotspot caused the timeout.".into(),
            root_cause_explanation_ar: "تأخرت البطاقة الرسومية عن الاستجابة لمجدول ويندوز وتمت إعادة تشغيل التعريف. قد يرجع لعدم استقرار كسر السرعة أو خلل بالتعريف.".into(),
            remediation_steps_en: vec![
                "Test with stock GPU core and VRAM clocks, and verify temperatures under stress.".into(),
                "Perform a clean graphics driver installation if TDR events recur.".into(),
            ],
            remediation_steps_ar: vec![
                "اختبر البطاقة الرسومية بالترددات الافتراضية وراقب الحرارة أثناء الضغط.".into(),
                "أعد تثبيت تعريف البطاقة الرسومية بشكل نظيف إذا تكرر الحدث.".into(),
            ],
            incident_timestamp_ms: Some(tdr.timestamp_unix_ms),
            source: tdr.provider_name.clone(),
            missing_evidence_en: vec![
                "PresentMon / D3D frametime trace to isolate render stalls from driver deadlocks.".into(),
            ],
            missing_evidence_ar: vec![
                "بيانات توقيت الإطارات الدقيقة للتمييز بين بطء الرسم وتجمد التعريف.".into(),
            ],
        });
    }

    // 3. Statistical RAM Leak & Commit Pressure Analysis
    if let Some(latest) = frames.last() {
        let mem_assessment = memory_pressure::evaluate_memory_pressure(latest);
        if mem_assessment.pressure_type != memory_pressure::MemoryPressureType::Balanced {
            let status = match mem_assessment.pressure_type {
                memory_pressure::MemoryPressureType::SustainedMemoryExhaustion
                | memory_pressure::MemoryPressureType::CommitLimitPressure
                | memory_pressure::MemoryPressureType::PhysicalMemoryPressure => {
                    EvidenceStatus::VerifiedObservation
                }
                memory_pressure::MemoryPressureType::HardPageFaultPressure
                | memory_pressure::MemoryPressureType::PagingIoPressure => {
                    EvidenceStatus::SupportedHypothesis
                }
                memory_pressure::MemoryPressureType::Balanced => {
                    EvidenceStatus::VerifiedObservation
                }
            };

            findings.push(DiagnosticFinding {
                id: format!("mem-pressure-{:?}", mem_assessment.pressure_type),
                title_en: mem_assessment.title_en,
                title_ar: mem_assessment.title_ar,
                status,
                facts_observed_en: mem_assessment.facts_en,
                facts_observed_ar: mem_assessment.facts_ar,
                root_cause_explanation_en: mem_assessment.short_summary_en,
                root_cause_explanation_ar: mem_assessment.short_summary_ar,
                remediation_steps_en: mem_assessment.remediation_en,
                remediation_steps_ar: mem_assessment.remediation_ar,
                incident_timestamp_ms: Some(latest.timestamp_unix_ms),
                source: "Windows Memory Manager (Performance Counters)".into(),
                missing_evidence_en: mem_assessment.limitations_en,
                missing_evidence_ar: mem_assessment.limitations_ar,
            });
        }

        // 3b. Verified High CPU Package Temperature Warning (e.g. via HWiNFO64 Shared Memory)
        if let Some(cpu_t) = latest
            .cpu_temp_c
            .value
            .filter(|t| t.is_finite() && *t >= 90.0)
        {
            findings.push(DiagnosticFinding {
                id: "cpu-temp-high".into(),
                title_en: format!("Elevated CPU Package Temperature ({cpu_t:.1}°C)"),
                title_ar: format!("ارتفاع حرارة حزمة المعالج ({cpu_t:.1}°C)"),
                status: EvidenceStatus::VerifiedObservation,
                facts_observed_en: vec![
                    format!(
                        "Verified Observation: CPU Package temperature measured at {cpu_t:.1}°C (Source: {}).",
                        latest.cpu_temp_c.source
                    ),
                    format!("CPU total load at sample: {:.1}%.", latest.cpu_total_pct),
                ],
                facts_observed_ar: vec![
                    format!(
                        "ملاحظة مؤكدة: حرارة حزمة المعالج وصلت إلى {cpu_t:.1}°C (المصدر: {}).",
                        latest.cpu_temp_c.source
                    ),
                    format!("استهلاك المعالج الكلي وقت العينة: {:.1}%.", latest.cpu_total_pct),
                ],
                root_cause_explanation_en: "Sustained CPU Package temperatures at or above 90°C can trigger thermal throttling, reducing clock speeds and causing game frame-time spikes.".into(),
                root_cause_explanation_ar: "استمرار حرارة حزمة المعالج عند 90°C فأكثر قد يفعّل الاختناق الحراري ويخفض الترددات ويسبب تقطيعاً في الألعاب.".into(),
                remediation_steps_en: vec![
                    "Check CPU cooler fan/pump speed, radiator dust, and thermal paste contact.".into(),
                    "Inspect per-core load and thermal trend in CPU Detective.".into(),
                ],
                remediation_steps_ar: vec![
                    "تحقق من سرعة مراوح/مضخة المشتت وتنظيف الغبار وتلامس المعجون الحراري.".into(),
                    "راجع توزيع حمل الأنوية واتجاه الحرارة في تبويب المعالج.".into(),
                ],
                incident_timestamp_ms: Some(latest.timestamp_unix_ms),
                source: latest.cpu_temp_c.source.clone(),
                missing_evidence_en: vec![],
                missing_evidence_ar: vec![],
            });
        }

        // 4. Windows RADAR Heuristic Pre-Leak Events (WER 1001)
        for radar in events
            .iter()
            .filter(|e| e.kind == EventKind::RadarPreLeak)
            .take(2)
        {
            findings.push(DiagnosticFinding {
                id: format!("wer-radar-{}", radar.record_id),
                title_en: format!("Windows RADAR Heuristic Memory Diagnostic (Record #{})", radar.record_id),
                title_ar: format!("إشعار RADAR لتشخيص الذاكرة في ويندوز (سجل #{})", radar.record_id),
                status: EvidenceStatus::SupportedHypothesis,
                facts_observed_en: vec![
                    format!("Observed Event: {}", radar.summary),
                    format!("Event Source: Windows Error Reporting (Record #{})", radar.record_id),
                ],
                facts_observed_ar: vec![
                    format!("الحدث المرصود: {}", radar.summary),
                ],
                root_cause_explanation_en: "Windows Resource Exhaustion Detector and Resolver (RADAR) captured a heuristic snapshot of a process crossing working-set/commit thresholds.".into(),
                root_cause_explanation_ar: "قام نظام تشخيص استنفاد الموارد في ويندوز (RADAR) بالتقاط إشعار استباقي لعملية تستهلك قدراً كبيراً من الذاكرة.".into(),
                remediation_steps_en: vec![
                    "Inspect the process in RAM Detective to verify whether Private Commit shows a sustained upward trend or stabilizes.".into(),
                    "No restart required if memory stabilizes under active workload.".into(),
                ],
                remediation_steps_ar: vec![
                    "افحص العملية في تبويب محقق الذاكرة للتأكد مما إذا كانت الذاكرة تتزايد باستمرار أم مستقرة.".into(),
                ],
                incident_timestamp_ms: Some(radar.timestamp_unix_ms),
                source: "Windows Error Reporting (RADAR)".into(),
                missing_evidence_en: vec![
                    "Crucial Limitation: A RADAR event is an automated OS diagnostic heuristic, NOT proof of a software defect or confirmed memory leak.".into(),
                    "Heavy workloads (e.g. Unreal Engine, 3D suites, video editors, compilers) legitimately allocate multi-gigabyte working sets without leaking.".into(),
                    "Confirming a memory leak requires verifying sustained upward growth over 8–15+ minutes without plateauing or attaching an allocation profiler.".into(),
                ],
                missing_evidence_ar: vec![
                    "تنبيه: حدث RADAR هو تشخيص استباقي لنظام ويندوز وليس دليلاً على وجود تسريب أو عيب برمجي مؤكد.".into(),
                    "التطبيقات الثقيلة كألعاب الفيديو ومحركات التصميم تحجز مساحات ضخمة بشكل طبيعي دون تسريب.".into(),
                ],
            });
        }

        for proc in &latest.top_processes {
            match proc.leak_assessment {
                crate::collectors::ProcessLeakAssessment::SustainedGrowth => {
                    findings.push(DiagnosticFinding {
                        id: format!("proc-leak-sustained-{}", proc.pid),
                        title_en: format!(
                            "Sustained Private Memory Growth in {} (PID {})",
                            proc.name, proc.pid
                        ),
                        title_ar: format!(
                            "نمو متواصل في الذاكرة الخاصة للعملية {} (PID {})",
                            proc.name, proc.pid
                        ),
                        status: EvidenceStatus::SupportedHypothesis,
                        facts_observed_en: vec![
                            format!(
                                "Statistical Evidence: Private memory grew steadily at +{:.1} MB/min (OLS R² = {:.3} across {} samples over {:.1} min).",
                                proc.growth_rate_mb_per_min, proc.r_squared, proc.sample_count, proc.observation_duration_mins
                            ),
                            "Observed sustained private memory upward trend exceeding the required 8-minute observation window without plateauing (normal GC/deallocation dips permitted).".into(),
                        ],
                        facts_observed_ar: vec![
                            format!(
                                "دليل إحصائي: تزايدت الذاكرة الخاصة بمعدل +{:.1} ميجابايت/دقيقة (معامل ارتباط R² = {:.3} على مدار {:.1} دقيقة).",
                                proc.growth_rate_mb_per_min, proc.r_squared, proc.observation_duration_mins
                            ),
                            "تم رصد تزايد مستمر لأكثر من 8 دقائق دون استقرار.".into(),
                        ],
                        root_cause_explanation_en: "Prolonged upward private memory trend with high linear coefficient of determination (allowing normal GC/deallocation dips) indicates unreleased heap allocations over time.".into(),
                        root_cause_explanation_ar: "النمو الخطي المتواصل في الذاكرة الخاصة يشير إلى حجز متواصل للذاكرة دون تحريرها على مدار فترة زمنية طويلة.".into(),
                        remediation_steps_en: vec![
                            format!("Restart {} (PID {}) if private commit continues unbounded growth.", proc.name, proc.pid),
                            "Inspect application logs or attach Windows Performance Recorder (WPR) to capture allocation call stacks.".into(),
                        ],
                        remediation_steps_ar: vec![
                            format!("أعد تشغيل العملية {} (PID {}) لتحرير الذاكرة المحجوزة.", proc.name, proc.pid),
                            "استخدم مسجل أداء ويندوز (WPR) لتحديد دالة التخصيص المسببة للتسريب بدقة.".into(),
                        ],
                        incident_timestamp_ms: Some(latest.timestamp_unix_ms),
                        source: "Process Private Bytes (K32GetProcessMemoryInfo)".into(),
                        missing_evidence_en: vec![
                            "Application heap profiler trace (e.g. UMDH or Windows Performance Recorder) to pinpoint leaking call stack.".into(),
                            "Verification that the application is not performing sustained background cache generation or long compute jobs.".into(),
                        ],
                        missing_evidence_ar: vec![
                            "تتبع تفصيلي لأكواد تخصيص الذاكرة داخل البرنامج المعني عبر مكدس الاستدعاءات.".into(),
                            "التحقق من أن التطبيق لا يقوم بعمليات معالجة مستمرة في الخلفية تتطلب ذاكرة إضافية.".into(),
                        ],
                    });
                }
                crate::collectors::ProcessLeakAssessment::SuspectedGrowth => {
                    findings.push(DiagnosticFinding {
                        id: format!("proc-leak-transient-{}", proc.pid),
                        title_en: format!(
                            "Elevated Memory Growth Observed in {} (PID {})",
                            proc.name, proc.pid
                        ),
                        title_ar: format!(
                            "رصد تزايد ملحوظ في ذاكرة العملية {} (PID {})",
                            proc.name, proc.pid
                        ),
                        status: EvidenceStatus::InsufficientEvidence,
                        facts_observed_en: vec![
                            format!(
                                "Short-Term Allocation: Private memory grew at +{:.1} MB/min (OLS R² = {:.3} across {} samples over {:.1} min).",
                                proc.growth_rate_mb_per_min, proc.r_squared, proc.sample_count, proc.observation_duration_mins
                            ),
                            "Crucial Limitation: Transient memory growth during application initialization, level loading, or cache warming is normal and NOT confirmed proof of a leak.".into(),
                        ],
                        facts_observed_ar: vec![
                            format!(
                                "حجز مؤقت للذاكرة: تزايد بمعدل +{:.1} ميجابايت/دقيقة على مدار {:.1} دقيقة.",
                                proc.growth_rate_mb_per_min, proc.observation_duration_mins
                            ),
                            "تنبيه: التزايد أثناء بدء تشغيل التطبيقات أو تحميل المشاريع أمر طبيعي ولا يعد دليلاً مؤكداً على تسريب الذاكرة.".into(),
                        ],
                        root_cause_explanation_en: "Application is actively allocating memory during initialization, project loading, or cache warming. Extended monitoring is required to verify if memory plateaus.".into(),
                        root_cause_explanation_ar: "البرنامج يحجز الذاكرة أثناء مرحلة التهيئة أو تحميل البيانات. يلزم الاستمرار في المراقبة للتحقق من استقرار الذاكرة لاحقاً.".into(),
                        remediation_steps_en: vec![
                            "Continue monitoring to determine if memory levels plateau once loading completes.".into(),
                        ],
                        remediation_steps_ar: vec![
                            "استمر في مراقبة العملية للتأكد من استقرار استهلاك الذاكرة بعد انتهاء التحميل.".into(),
                        ],
                        incident_timestamp_ms: Some(latest.timestamp_unix_ms),
                        source: "Process Private Bytes (K32GetProcessMemoryInfo)".into(),
                        missing_evidence_en: vec![
                            "Sustained observation window (>= 8-15 minutes) to verify whether allocation levels off.".into(),
                        ],
                        missing_evidence_ar: vec![
                            "فترة مراقبة أطول (8-15 دقيقة) للتحقق مما إذا كان حجز الذاكرة سيتوقف.".into(),
                        ],
                    });
                }
                crate::collectors::ProcessLeakAssessment::InsufficientEvidence
                | crate::collectors::ProcessLeakAssessment::Stable => {
                    // Stable or insufficiently observed processes: never flag as a leak!
                }
            }
        }
    }

    // 4. WHEA Corrected Hardware Events (Recoverable machine-check or PCIe AER warnings)
    for event in events
        .iter()
        .filter(|e| e.kind == EventKind::WheaCorrected && e.event_id == 19)
        .take(2)
    {
        findings.push(DiagnosticFinding {
            id: format!("whea19-{}", event.record_id),
            title_en: "Corrected Hardware Error (WHEA-Logger 19)".into(),
            title_ar: "خطأ عتادي مصحح (WHEA 19)".into(),
            status: EvidenceStatus::SupportedHypothesis,
            facts_observed_en: vec![
                "Verified Observation: Windows recorded a corrected hardware machine-check event. The processor hardware corrected the error automatically.".into(),
            ],
            facts_observed_ar: vec![
                "ملاحظة مؤكدة: سجل النظام خطأ عتادياً مصححاً تم تلافيه تلقائياً بواسطة المعالج.".into(),
            ],
            root_cause_explanation_en: "A corrected error indicates that hardware error-correction (ECC or parity) succeeded. It does not cause a crash on its own, but frequent recurrence suggests electrical margin or voltage instability.".into(),
            root_cause_explanation_ar: "الخطأ المصحح يعني نجاح آلية التصحيح العتادية، لكن تكراره بكثرة قد يشير لعدم استقرار الفولتية.".into(),
            remediation_steps_en: vec![
                "Inspect recurrence frequency and WHEA event payload before modifying BIOS settings.".into(),
            ],
            remediation_steps_ar: vec![
                "راجع معدل تكرار الحدث وتفاصيله قبل تعديل إعدادات البيوس.".into(),
            ],
            incident_timestamp_ms: Some(event.timestamp_unix_ms),
            source: "Microsoft-Windows-WHEA-Logger".into(),
            missing_evidence_en: vec![
                "Payload MCi_STATUS register decoding to verify cache hierarchy level.".into(),
            ],
            missing_evidence_ar: vec![
                "تحليل سجل MCi_STATUS لمعرفة مستوى الذاكرة المخبأة المتأثر.".into(),
            ],
        });
    }

    findings
}
