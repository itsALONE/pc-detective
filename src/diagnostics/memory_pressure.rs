//! Evidence-based Memory Pressure Classification and Diagnostic Forensics.
//!
//! Provides distinct scientific classifications for:
//! 1. Physical Memory Pressure (Heavy active working sets in RAM)
//! 2. Commit Limit Pressure (Virtual memory allocation limit saturation)
//! 3. Hard Page Fault Pressure (Measured page-in rate from storage)
//! 4. Paging I/O Pressure (Correlated disk throughput during memory saturation)
//! 5. Sustained Memory Exhaustion (Both RAM and Commit simultaneously exhausted)
//!
//! Never conflates high RAM utilization with commit exhaustion, active paging,
//! or disk thrashing without relevant measurements.

use crate::collectors::TelemetryFrame;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemorySeverity {
    Normal,
    Elevated,
    Warning,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryPressureType {
    /// Both physical RAM capacity and virtual commit limit are simultaneously saturated.
    SustainedMemoryExhaustion,
    /// Virtual memory commit charge is approaching backing capacity (RAM + Pagefile).
    CommitLimitPressure,
    /// High physical memory utilization by active processes (working sets).
    PhysicalMemoryPressure,
    /// Elevated rate of page faults per second.
    HardPageFaultPressure,
    /// Sustained storage throughput during severe memory pressure.
    PagingIoPressure,
    /// Memory metrics within normal operating thresholds.
    Balanced,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryPressureAssessment {
    pub pressure_type: MemoryPressureType,
    pub severity: MemorySeverity,
    pub title_en: String,
    pub title_ar: String,
    pub short_summary_en: String,
    pub short_summary_ar: String,
    pub facts_en: Vec<String>,
    pub facts_ar: Vec<String>,
    pub limitations_en: Vec<String>,
    pub limitations_ar: Vec<String>,
    pub remediation_en: Vec<String>,
    pub remediation_ar: Vec<String>,
}

/// Evaluates telemetry memory metrics without jumping to unsupported conclusions.
pub fn evaluate_memory_pressure(frame: &TelemetryFrame) -> MemoryPressureAssessment {
    let ram_used = frame.memory.in_use_physical_mb;
    let ram_total = frame.memory.total_physical_mb.max(1);
    let ram_avail = frame.memory.available_physical_mb;
    let ram_pct = (ram_used as f32 / ram_total as f32) * 100.0;

    let commit_cur = frame.memory.commit_total_mb.value.unwrap_or(0);
    let commit_lim = frame.memory.commit_limit_mb.value.unwrap_or(0).max(1);
    let commit_pct = (commit_cur as f32 / commit_lim as f32) * 100.0;
    let commit_free_mb = commit_lim.saturating_sub(commit_cur);

    let disk_io_mbps = frame.disk_total_read_mbps + frame.disk_total_write_mbps;
    let page_faults = frame.memory.page_faults_per_sec.value.unwrap_or(0.0);

    // 1. Sustained Memory Exhaustion: Both RAM >= 92% AND Commit >= 90%
    if ram_pct >= 92.0 && commit_pct >= 90.0 {
        return MemoryPressureAssessment {
            pressure_type: MemoryPressureType::SustainedMemoryExhaustion,
            severity: MemorySeverity::Critical,
            title_en: format!(
                "Critical Sustained Memory Exhaustion (RAM {:.1}%, Commit {:.1}%)",
                ram_pct, commit_pct
            ),
            title_ar: format!(
                "استنفاد حرج ومستمر للذاكرة (الفيزيائية {:.1}%، الملتزمة {:.1}%)",
                ram_pct, commit_pct
            ),
            short_summary_en: format!(
                "Both physical RAM and virtual commit backing are simultaneously exhausted ({} MB commit free, {} MB available RAM).",
                commit_free_mb, ram_avail
            ),
            short_summary_ar: format!(
                "تم استنفاد الذاكرة الفيزيائية وحد الالتزام الافتراضي معاً (المتبقي: {} ميجابايت التزام، {} ميجابايت فيزيائي).",
                commit_free_mb, ram_avail
            ),
            facts_en: vec![
                format!("Physical RAM: {} MB used out of {} MB ({:.1}%). Available: {} MB.", ram_used, ram_total, ram_pct, ram_avail),
                format!("System Commit: {} MB committed out of {} MB limit ({:.1}%). Free: {} MB.", commit_cur, commit_lim, commit_pct, commit_free_mb),
            ],
            facts_ar: vec![
                format!("الذاكرة الفيزيائية: {} ميجابايت مستخدمة من أصل {} ميجابايت ({:.1}%). المتاح: {} ميجابايت.", ram_used, ram_total, ram_pct, ram_avail),
                format!("الذاكرة الملتزمة: {} ميجابايت من أصل {} ميجابايت ({:.1}%). المتبقي: {} ميجابايت.", commit_cur, commit_lim, commit_pct, commit_free_mb),
            ],
            limitations_en: vec![
                "Both physical capacity and virtual backing limit are simultaneously saturated.".into(),
                "Applications risk immediate crash upon memory allocation failure (STATUS_COMMITMENT_LIMIT).".into(),
            ],
            limitations_ar: vec![
                "الذاكرة الفيزيائية والافتراضية مشبعتان بالكامل في نفس الوقت.".into(),
            ],
            remediation_en: vec![
                "Inspect top Private Commit consumers in the RAM Detective tab and close unneeded tasks.".into(),
                "Increase the Windows system-managed pagefile size on high-speed NVMe storage.".into(),
            ],
            remediation_ar: vec![
                "أغلق التطبيقات غير الضرورية وافحص العمليات الأكثر استهلاكاً في محقق الذاكرة.".into(),
            ],
        };
    }

    // 2. Commit Limit Pressure: Commit >= 90% (Regardless of physical RAM)
    if commit_pct >= 90.0 || (commit_lim > 4096 && commit_free_mb < 2048) {
        return MemoryPressureAssessment {
            pressure_type: MemoryPressureType::CommitLimitPressure,
            severity: MemorySeverity::Critical,
            title_en: format!(
                "System Commit Limit Saturation ({:.1}% of Commit Limit)",
                commit_pct
            ),
            title_ar: format!(
                "تشبع حد الالتزام الافتراضي للنظام ({:.1}% من الحد الأقصى)",
                commit_pct
            ),
            short_summary_en: format!(
                "Total virtual memory commitments ({:.1}%) are approaching system backing limits ({} MB remaining).",
                commit_pct, commit_free_mb
            ),
            short_summary_ar: format!(
                "اقتربت الذاكرة الافتراضية الملتزمة ({:.1}%) من الحد الأقصى للمتاح (متبقي {} ميجابايت).",
                commit_pct, commit_free_mb
            ),
            facts_en: vec![
                format!("Commit Charge: {} MB used out of {} MB limit ({:.1}%).", commit_cur, commit_lim, commit_pct),
                format!("Physical RAM: {} MB used ({:.1}%), {} MB available.", ram_used, ram_pct, ram_avail),
            ],
            facts_ar: vec![
                format!("الذاكرة الملتزمة: {} ميجابايت من أصل {} ميجابايت ({:.1}%).", commit_cur, commit_lim, commit_pct),
            ],
            limitations_en: vec![
                "Commit charge measures virtual memory allocation guarantees requested by all processes, backed by Physical RAM + Pagefile.".into(),
                "Reaching 100% commit limit triggers allocation failures and out-of-memory crashes regardless of free physical RAM.".into(),
            ],
            limitations_ar: vec![
                "الذاكرة الملتزمة تعبر عن حجوزات العمليات الافتراضية المدعومة بالرام وملف الترحيل.".into(),
            ],
            remediation_en: vec![
                "Review processes with large Private Commit in RAM Detective.".into(),
                "Ensure pagefile is enabled and not locked to a rigid tiny size.".into(),
            ],
            remediation_ar: vec![
                "راجع العمليات ذات الذاكرة الخاصة المرتفعة وتأكد من تفعيل ملف الترحيل التلقائي.".into(),
            ],
        };
    }

    // 3. Physical Memory Working Set Pressure: RAM >= 90% or Available < 2048 MB
    // (Notice: Commit is NOT exhausted!)
    if ram_pct >= 90.0 || ram_avail < 2048 {
        return MemoryPressureAssessment {
            pressure_type: MemoryPressureType::PhysicalMemoryPressure,
            severity: MemorySeverity::Warning,
            title_en: format!(
                "Physical Memory Working-Set Pressure ({:.1}% used, {} MB available)",
                ram_pct, ram_avail
            ),
            title_ar: format!(
                "ضغط على الذاكرة الفيزيائية النشطة ({:.1}% مستخدم، متاح {} ميجابايت)",
                ram_pct, ram_avail
            ),
            short_summary_en: format!(
                "Heavy active working sets are resident in physical RAM. Commit charge remains healthy at {:.1}% ({} MB free).",
                commit_pct, commit_free_mb
            ),
            short_summary_ar: format!(
                "تطبيقات نشطة تشغل مساحة واسعة من الرام، بينما يظل حد الالتزام سليماً بنسبة {:.1}% (متبقي {} ميجابايت).",
                commit_pct, commit_free_mb
            ),
            facts_en: vec![
                format!("Physical RAM: {} MB used out of {} MB ({:.1}%). Available: {} MB.", ram_used, ram_total, ram_pct, ram_avail),
                format!("System Commit: {} MB / {} MB ({:.1}%). Headroom remaining: {} MB.", commit_cur, commit_lim, commit_pct, commit_free_mb),
                format!("Standby / File Cache: {:?} MB (Reclaimable OS cache).", frame.memory.standby_cached_mb.value.unwrap_or(0)),
            ],
            facts_ar: vec![
                format!("الذاكرة الفيزيائية: {} ميجابايت مستخدمة ({:.1}%). المتاح: {} ميجابايت.", ram_used, ram_pct, ram_avail),
                format!("الذاكرة الملتزمة: {:.1}% مع سعة متبقية قدرها {} ميجابايت.", commit_pct, commit_free_mb),
            ],
            limitations_en: vec![
                "Scientific Distinction: High physical RAM usage alone does NOT prove active paging, disk thrashing, or frame stuttering.".into(),
                "Windows intentionally maximizes physical RAM utilization to keep active data in high-speed memory and avoid disk latency.".into(),
                "Demanding workloads (e.g. game engines, 3D renderers, compilation jobs) legitimately hold multi-gigabyte working sets.".into(),
                "Proving disk paging requires measuring hard page fault rates and pagefile disk queue depth.".into(),
            ],
            limitations_ar: vec![
                "استهلاك الرام المرتفع بمفرده لا يعد دليلاً على الترحيل للقرص أو التقطيع.".into(),
                "نظام ويندوز يستغل الذاكرة المتاحة لتسريع الأداء وتفادي القراءة من القرص.".into(),
            ],
            remediation_en: vec![
                "Inspect resident working sets in RAM Detective to verify which processes are actively in memory.".into(),
                "No immediate corrective action is necessary if the system is responsive and commit headroom is ample.".into(),
            ],
            remediation_ar: vec![
                "افحص مساحات العمل في محقق الذاكرة لمعرفة العمليات النشطة، ولا يلزم اتخاذ إجراء إذا كان النظام مستقراً.".into(),
            ],
        };
    }

    // 4. Hard Page Fault Pressure (Elevated page faults during moderate RAM load)
    if page_faults > 1500.0 && ram_pct >= 80.0 {
        return MemoryPressureAssessment {
            pressure_type: MemoryPressureType::HardPageFaultPressure,
            severity: MemorySeverity::Elevated,
            title_en: format!("Elevated Page Fault Activity ({:.0} faults/sec)", page_faults),
            title_ar: format!("نشاط مرتفع في أخطاء الصفحات ({} خطأ/ث)", page_faults),
            short_summary_en: "System is resolving a high frequency of virtual memory address transitions.".into(),
            short_summary_ar: "النظام يعالج معدلاً مرتفعاً من انتقالات عناوين الذاكرة الافتراضية.".into(),
            facts_en: vec![
                format!("Page Fault Rate: {} faults/sec.", page_faults),
                format!("Physical RAM: {:.1}% | Commit: {:.1}%.", ram_pct, commit_pct),
            ],
            facts_ar: vec![
                format!("معدل أخطاء الصفحات: {} خطأ/ثانية.", page_faults),
            ],
            limitations_en: vec![
                "Standard performance counters combine soft faults (satisfied instantly from RAM standby cache) with hard faults.".into(),
                "Only hard faults that read from storage cause observable latency.".into(),
            ],
            limitations_ar: vec![
                "عداد أخطاء الصفحات يجمع بين الأخطاء الخفيفة المسترجعة من الرام والأخطاء الصلبة من القرص.".into(),
            ],
            remediation_en: vec![
                "Monitor pagefile storage I/O activity.".into(),
            ],
            remediation_ar: vec![
                "مراقبة نشاط القرص الحاوي لملف الترحيل.".into(),
            ],
        };
    }

    // 5. Correlated Disk Throughput During Memory Saturation
    if disk_io_mbps > 80.0 && ram_pct >= 85.0 && commit_pct >= 85.0 {
        return MemoryPressureAssessment {
            pressure_type: MemoryPressureType::PagingIoPressure,
            severity: MemorySeverity::Elevated,
            title_en: format!("High Storage I/O Concurrent with High Memory Load ({:.1} MB/s)", disk_io_mbps),
            title_ar: format!("نشاط تخزين مرتفع بالتزامن مع ضغط الذاكرة ({:.1} م/ث)", disk_io_mbps),
            short_summary_en: "Substantial storage throughput observed while system memory is heavily utilized.".into(),
            short_summary_ar: "تم رصد معدل قراءة وكتابة مرتفع على التخزين بالتزامن مع ضغط الذاكرة.".into(),
            facts_en: vec![
                format!("Total Disk Throughput: {:.1} MB/s.", disk_io_mbps),
                format!("Physical RAM: {:.1}% | Commit: {:.1}%.", ram_pct, commit_pct),
            ],
            facts_ar: vec![
                format!("إجمالي تدفق القرص: {:.1} ميجابايت/ثانية.", disk_io_mbps),
            ],
            limitations_en: vec![
                "Disk throughput alone cannot distinguish normal application file reads/writes (e.g. streaming textures or compiling) from pagefile activity without per-file ETW traces.".into(),
            ],
            limitations_ar: vec![
                "لا يمكن الجزم بأن قراءات القرص ناتجة عن الترحيل دون فحص قراءة ملف الترحيل بعينه.".into(),
            ],
            remediation_en: vec![
                "Inspect Process Explorer disk read/write columns to identify the file I/O source.".into(),
            ],
            remediation_ar: vec![
                "افحص أعمدة قراءة وكتابة القرص في مستكشف العمليات لمعرفة العملية المتسببة.".into(),
            ],
        };
    }

    // 6. Normal / Balanced
    MemoryPressureAssessment {
        pressure_type: MemoryPressureType::Balanced,
        severity: MemorySeverity::Normal,
        title_en: format!(
            "Balanced Memory State (RAM {:.1}%, Commit {:.1}%)",
            ram_pct, commit_pct
        ),
        title_ar: format!(
            "حالة الذاكرة متوازنة (الفيزيائية {:.1}%، الملتزمة {:.1}%)",
            ram_pct, commit_pct
        ),
        short_summary_en:
            "Memory allocation is operating within safe physical and virtual commit limits.".into(),
        short_summary_ar: "استهلاك الذاكرة يعمل ضمن الحدود الفيزيائية والافتراضية الآمنة.".into(),
        facts_en: vec![
            format!(
                "Physical RAM: {} MB used out of {} MB ({:.1}%). Available: {} MB.",
                ram_used, ram_total, ram_pct, ram_avail
            ),
            format!(
                "System Commit: {} MB used out of {} MB limit ({:.1}%). Headroom: {} MB.",
                commit_cur, commit_lim, commit_pct, commit_free_mb
            ),
        ],
        facts_ar: vec![
            format!(
                "الذاكرة الفيزيائية: {} ميجابايت مستخدمة ({:.1}%). المتاح: {} ميجابايت.",
                ram_used, ram_pct, ram_avail
            ),
            format!(
                "الذاكرة الملتزمة: {} ميجابايت ({:.1}%). السعة المتبقية: {} ميجابايت.",
                commit_cur, commit_pct, commit_free_mb
            ),
        ],
        limitations_en: Vec::new(),
        limitations_ar: Vec::new(),
        remediation_en: Vec::new(),
        remediation_ar: Vec::new(),
    }
}
