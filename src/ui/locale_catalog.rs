use crate::collectors::ProcessLeakAssessment;
use crate::diagnostics::EvidenceStatus;
use crate::settings::Language;
use crate::ui::i18n::isolate_ltr;
use crate::windows::classify::EventKind;
use crate::windows::{SensorAvailability, WindowsSystemEvent};

macro_rules! define_catalog {
    (
        $(
            $variant:ident => { en: $en:literal, ar: $ar:literal }
        ),* $(,)?
    ) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum TextKey {
            $($variant),*
        }

        impl TextKey {
            pub const ALL: &'static [TextKey] = &[
                $(TextKey::$variant),*
            ];

            pub const fn pair(self) -> (&'static str, &'static str) {
                match self {
                    $(TextKey::$variant => ($en, $ar)),*
                }
            }

            pub const fn en(self) -> &'static str {
                self.pair().0
            }

            pub const fn ar(self) -> &'static str {
                self.pair().1
            }

            pub const fn logical(self, lang: Language) -> &'static str {
                match lang {
                    Language::English => self.pair().0,
                    Language::Arabic => self.pair().1,
                }
            }
        }
    };
}

define_catalog! {
    // Global App Header & Modes
    AppTitle => { en: "PC Detective", ar: "PC Detective" },
    AppSubtitle => { en: "Windows Diagnostics & Crash Forensics Workstation", ar: "محطة تشخيص نظام ويندوز وتحليل الأعطال والأداء" },
    ModeEcoShort => { en: "ECO", ar: "اقتصادي" },
    ModeBalancedShort => { en: "BALANCED", ar: "متوازن" },
    ModeDeepShort => { en: "DEEP", ar: "عميق" },
    ModeEcoFull => { en: "ECO (Low-Overhead / Background)", ar: "ECO (استهلاك منخفض / مراقبة مستمرة في الخلفية)" },
    ModeBalancedFull => { en: "BALANCED (Default)", ar: "BALANCED (الوضع الافتراضي المتوازن)" },
    ModeDeepFull => { en: "DEEP (1-Second Forensic Scan)", ar: "DEEP (مراقبة دقيقة كل ثانية واحدة)" },
    SafeModeLocked => { en: "SAFE MODE (LOCKED)", ar: "الوضع الآمن (مقفل)" },
    SafeModeOn => { en: "SAFE MODE: ON", ar: "الوضع الآمن: مفعل" },
    SafeModeOff => { en: "Safe Mode: Off", ar: "الوضع الآمن: متوقف" },
    SwitchToArabic => { en: "العربية (RTL)", ar: "العربية (RTL)" },
    SwitchToEnglish => { en: "English (LTR)", ar: "English (LTR)" },
    ReadyBanner => {
        en: "Ready — Native Read-Only Windows Telemetry Collector Active",
        ar: "جاهز — جامع قراءات ويندوز الأصيل للقراءة فقط يعمل الآن"
    },
    SafeModeBanner => {
        en: "SAFE MODE ACTIVE — Unprivileged Read-Only Telemetry (Optional Integrations Disabled)",
        ar: "الوضع الآمن مفعل — قياسات للقراءة فقط بدون صلاحيات متقدمة (الميزات الاختيارية معطلة)"
    },

    // All 15 Navigation Tabs
    Tab01CommandCenter => { en: "1. Command Center", ar: "1. مركز القيادة" },
    Tab02LiveMonitor => { en: "2. Live Hardware Monitor", ar: "2. المراقب الحي للعتاد" },
    Tab03CpuDetective => { en: "3. CPU Detective", ar: "3. محقق المعالج" },
    Tab04GpuDetective => { en: "4. GPU Detective", ar: "4. محقق البطاقة الرسومية" },
    Tab05RamDetective => { en: "5. RAM Detective", ar: "5. محقق الذاكرة العشوائية" },
    Tab06StorageHealth => { en: "6. SSD & Storage Health", ar: "6. صحة التخزين والأقراص" },
    Tab07FreezeDetective => { en: "7. Freeze & Crash Detective", ar: "7. محقق التجمد والانهيار" },
    Tab08EventAnalyzer => { en: "8. Windows Event Analyzer", ar: "8. محلل أحداث ويندوز" },
    Tab09ProcessExplorer => { en: "9. Process Explorer", ar: "9. مستكشف العمليات" },
    Tab10BottleneckAnalyzer => { en: "10. Bottleneck Analyzer", ar: "10. محلل عنق الزجاجة" },
    Tab11HistoricalTimeline => { en: "11. System Timeline", ar: "11. الخط الزمني للنظام" },
    Tab12AiAssistant => { en: "12. AI Diagnostic Assistant", ar: "12. المساعد الذكي للتشخيص" },
    Tab13ReportCenter => { en: "13. Professional Report Center", ar: "13. مركز التقارير الاحترافية" },
    Tab14Settings => { en: "14. Settings & Performance", ar: "14. الإعدادات والأداء" },
    Tab15GameDetective => { en: "15. Game Performance & Crashes", ar: "15. محقق أداء الألعاب والأعطال" },
    Tab16EssentialApps => { en: "16. Essential Apps", ar: "16. التطبيقات الأساسية" },

    // Common Labels, Actions & Empty States
    BtnRunDeepScan => { en: "Run 6-Stage Deep Scan", ar: "تشغيل الفحص العميق (6 مراحل)" },
    BtnOpenFreezeDetective => { en: "Structured Incidents Browser", ar: "فتح مستعرض الحوادث التفصيلي" },
    BtnOpenProcessExplorer => { en: "View All in Process Explorer", ar: "عرض الكل في مستكشف العمليات" },
    BtnOpenGameDetective => { en: "Inspect in Game Detective", ar: "فتح في محقق أداء الألعاب" },
    BtnInvestigateFreeze => { en: "Investigate in Freeze Detective", ar: "فحص في محقق التجمد" },
    BtnInvestigateRam => { en: "Investigate in RAM Detective", ar: "فحص في محقق الذاكرة" },
    BtnInvestigateStorage => { en: "Investigate in SSD Detective", ar: "فحص في صحة التخزين" },
    BtnRefreshEvents => { en: "Refresh Event Log", ar: "تحديث سجل الأحداث" },
    BtnCancel => { en: "Cancel", ar: "إلغاء" },
    LabelSearch => { en: "Search:", ar: "بحث:" },
    LabelSortBy => { en: "Sort by:", ar: "ترتيب حسب:" },
    LabelTimeRange => { en: "Time Range:", ar: "المدى الزمني:" },
    LabelSource => { en: "Source:", ar: "المصدر:" },
    LabelAll => { en: "All", ar: "الكل" },
    LabelCopySummary => { en: "Copy Summary", ar: "نسخ الملخص" },
    CopiedToClipboard => { en: "Copied logical summary to clipboard", ar: "تم نسخ الملخص النصي إلى الحافظة" },
    EmptyTelemetryTitle => { en: "Waiting for initial hardware telemetry sample...", ar: "في انتظار أول عينة قياس من النظام..." },
    EmptyTelemetryDetail => {
        en: "The background read-only collector publishes its first frame within 1-2 seconds without blocking UI startup.",
        ar: "يقوم الجامع الخلفي بإرسال أول قراءة للعتاد خلال ثانية إلى ثانيتين دون إبطاء فتح الواجهة."
    },
    EmptyProcessSearch => {
        en: "No processes match the current search filter.",
        ar: "لا توجد عمليات مطابقة لنص البحث الحالي."
    },

    // Screen 1: Command Center
    CmdHeading => { en: "Command Center — Workstation Overview & Live Stability", ar: "مركز القيادة — ملخص محطة العمل والاستقرار الحي" },
    CmdElevationAdmin => { en: "Elevation: Admin (Full)", ar: "الصلاحيات: مسؤول (كاملة)" },
    CmdElevationStandard => { en: "Elevation: Standard User (Read-Only Safe)", ar: "الصلاحيات: مستخدم قياسي (قراءة فقط آمنة)" },
    CmdSafeModeNotice => {
        en: "Safe Mode Guardrails: Cross-process VM handles, PhysicalDrive raw IOCTLs, NVML vendor library, AI network calls, PresentMon CSV import, tray & HKCU autostart are disabled.",
        ar: "قيود الوضع الآمن: تم تعطيل قراءة ذاكرة العمليات الأخرى، وأوامر الأقراص المباشرة، ومكتبة NVML، وطلبات الشبكة للذكاء الاصطناعي، واستيراد PresentMon، والتشغيل التلقائي."
    },
    CmdReadOnlyNotice => {
        en: "Read-Only Guarantee: Zero BIOS, voltage, fan, or overclock modifications, zero kernel drivers, and zero security overrides. Optional Admin elevation only unlocks protected Private Commit and controller SMART queries.",
        ar: "ضمان القراءة فقط: لا تعديلات على البيوس أو الفولتية أو المراوح أو كسر السرعة، ولا تعريفات نواة، ولا تعطيل لحماية النظام. صلاحيات المسؤول اختيارية وتقتصر على قراءة الالتزام الخاص المحمي وبعض أقراص SMART."
    },
    CmdCpuCardTitle => { en: "CPU Total Load", ar: "إجمالي حمل المعالج" },
    CmdGpuCardTitle => { en: "GPU Utilization", ar: "استهلاك البطاقة الرسومية" },
    CmdRamCardTitle => { en: "RAM & Commit Charge", ar: "الذاكرة العشوائية والالتزام" },
    CmdStorageCardTitle => { en: "Storage I/O & Health", ar: "نشاط التخزين والاستقرار" },
    CmdLiveTrendsHeading => { en: "Command Center Live Mini-Telemetry", ar: "مخططات مصغرة للأداء الحي" },
    CmdBlackBoxLabel => { en: "BlackBox Flight Recorder V2", ar: "مسجل الرحلة الأسود BlackBox V2" },
    CmdBlackBoxState => { en: "ACTIVE (4 MB low-latency mmap ring)", ar: "نشط (حلقة ذاكرة 4 ميجابايت منخفضة الكمون)" },
    CmdTopConsumers => { en: "Top Resource Consumers", ar: "أعلى العمليات استهلاكاً للموارد" },
    CmdPrioritizedFindings => { en: "Prioritized Evidence-Based Diagnostic Findings", ar: "النتائج التشخيصية المرتبة حسب قوة الدليل" },
    CmdQuickSummaryHeading => { en: "Stability & Readiness Snapshot", ar: "ملخص الجاهزية والاستقرار" },
    CmdSystemCleanTitle => {
        en: "System Operating Normally — No critical WHEA, TDR, or sustained leaks detected in this window",
        ar: "النظام يعمل باستقرار — لم يتم رصد أخطاء WHEA حرجة أو توقف تعريف GPU أو تسريب ذاكرة متواصل في هذه النافذة"
    },

    // Time window ranges
    Range30Sec => { en: "30 Sec", ar: "30 ثانية" },
    Range1Min => { en: "1 Min", ar: "دقيقة واحدة" },
    Range5Min => { en: "5 Min", ar: "5 دقائق" },
    Range15Min => { en: "15 Min", ar: "15 دقيقة" },
    Range1Hour => { en: "1 Hour", ar: "ساعة واحدة" },
    Range6Hours => { en: "6 Hours", ar: "6 ساعات" },
    Range24Hours => { en: "24 Hours", ar: "24 ساعة" },
    RangeSession => { en: "Entire Session", ar: "كامل الجلسة" },
    RangeAll => { en: "All", ar: "الكل" },
    RangeAllAvailable => { en: "All Available", ar: "كل المتاح" },

    // Screen 2: Live Hardware Monitor
    LiveHeading => { en: "Live Hardware Telemetry Graphs", ar: "الرسوم البيانية الحية لمراقبة العتاد" },
    LiveAutoScroll => { en: "Auto-scroll", ar: "تحريك تلقائي" },
    LiveSeriesCpu => { en: "CPU %", ar: "المعالج %" },
    LiveSeriesRam => { en: "RAM %", ar: "الذاكرة %" },
    LiveSeriesGpu => { en: "GPU %", ar: "الرسوميات %" },
    LiveSeriesDisk => { en: "Disk I/O MB/s", ar: "نشاط القرص MB/s" },
    LiveRecordingGap => { en: "Recording Gap", ar: "فجوة تسجيل" },

    // Screen 3: CPU Detective
    CpuHeading => { en: "CPU Detective — Per-Core Load & Thermal Topology", ar: "محقق المعالج — توزيع حمل الأنوية والحالة الحرارية" },
    CpuPerCoreHeading => { en: "Per-Logical-Processor Load Grid", ar: "شبكة حمل جميع الأنوية والخيوط المنطقية" },
    CpuSensorHonestyNote => {
        en: "Technical Truth: Direct per-core CPU DTS MSR temperatures on Windows require a signed ring-0 kernel driver. Standard user-mode ACPI/components never invent fake temperatures.",
        ar: "دقة علمية: قراءة مستشعرات DTS الحرارية المباشرة لكل نواة في ويندوز تتطلب تعريف نواة، ووضع المستخدم القياسي لا يخترع قراءات حرارية وهمية إطلاقاً."
    },

    // Screen 4: GPU Detective
    GpuHeading => { en: "GPU Detective — Hardware Telemetry & VRAM Analysis", ar: "محقق البطاقة الرسومية — القياسات العتادية وذاكرة الفيديو" },
    GpuCoreUtil => { en: "Core Utilization", ar: "استهلاك النواة" },
    GpuCoreTemp => { en: "Core Temperature", ar: "درجة الحرارة" },
    GpuClock => { en: "Graphics Clock", ar: "تردد النواة" },
    GpuPower => { en: "Board Power", ar: "سحب الطاقة" },
    GpuVramBreakdown => { en: "VRAM Allocation Breakdown", ar: "تفصيل استهلاك ذاكرة الفيديو VRAM" },
    GpuTrendTitle => { en: "Recent GPU Load Trend", ar: "تغيرات حمل البطاقة الرسومية مؤخراً" },
    GpuNoHistoryYet => { en: "GPU history chart will appear after telemetry samples arrive.", ar: "سيظهر مخطط البطاقة الرسومية فور تجمع العينات الحية." },

    // Screen 5: RAM Detective
    RamHeading => { en: "RAM Detective — Commit Pressure & OLS Memory Leak Detection", ar: "محقق الذاكرة — فحص الذاكرة الملتزمة واكتشاف التسريب الإحصائي" },
    RamPhysicalTitle => { en: "Physical Memory", ar: "الذاكرة الفيزيائية (RAM)" },
    RamCommitTitle => { en: "System Commit Charge", ar: "الالتزام الافتراضي للنظام (Commit)" },
    RamCommitHint => { en: "Backed by Physical RAM + Pagefile", ar: "مدعوم بالذاكرة الفيزيائية وملف الترحيل Pagefile" },
    RamStandbyTitle => { en: "Windows Standby Cache", ar: "الذاكرة الاحتياطية (Standby Cache)" },
    RamStandbyHint => {
        en: "Standby list reading requires SystemMemoryListInformation; clean file cache is automatically released on demand and is NOT a memory leak.",
        ar: "قياس قائمة Standby الدقيق يتطلب SystemMemoryListInformation؛ والذاكرة الاحتياطية ليست تسريباً لأن ويندوز يحررها فوراً عند الحاجة."
    },
    RamColPid => { en: "PID", ar: "المعرف PID" },
    RamColName => { en: "Process Name", ar: "اسم العملية" },
    RamColWorkingSet => { en: "Working Set", ar: "مساحة العمل" },
    RamColPrivateCommit => { en: "Private Commit", ar: "الالتزام الخاص" },
    RamColGrowthRate => { en: "OLS Growth Rate", ar: "معدل النمو OLS" },
    RamColR2 => { en: "Fit R²", ar: "معامل R²" },
    RamColSamples => { en: "Samples", ar: "العينات" },
    RamColAssessment => { en: "Diagnostic Assessment", ar: "التقييم التشخيصي" },
    RamWorkflowHeading => { en: "Forensic Memory Pressure & Workload Investigation Workflow", ar: "مسار التحقيق الجنائي لضغط الذاكرة وأحمال العمل" },
    RamCurrentState => { en: "Current State:", ar: "الحالة الراهنة:" },
    RamScientificNote => {
        en: "Scientific Constraint: Short-term allocation bursts during startup or scene loading are normal. Confirmed leak suspicion requires >= 8-15 min upward trend without plateauing.",
        ar: "قيد علمي: التزايد المؤقت أثناء تشغيل البرامج أو تحميل المراحل أمر طبيعي، ولا يرجح التسريب إلا باستمرار النمو الإيجابي لأكثر من 8–15 دقيقة دون استقرار."
    },

    // Screen 6: Storage Health
    StorageHeading => { en: "SSD & Storage Health — Firmware SMART & Process I/O", ar: "صحة الأقراص والتخزين — قراءات SMART ونشاط القراءة والكتابة" },
    StorageActivityLabel => { en: "Process I/O Activity:", ar: "نشاط القرص للعمليات:" },
    StorageDrivesHeading => { en: "Physical Storage Drives & Volumes (Read-Only SMART Telemetry)", ar: "الأقراص ووحدات التخزين (قراءة فقط لمؤشرات SMART)" },
    StorageHealthy => { en: "SMART Healthy", ar: "الحالة سليمة SMART" },
    StorageFailing => { en: "SMART FAILING — Immediate Backup Recommended", ar: "تحذير فشل SMART — ينصح بالنسخ الاحتياطي فوراً" },
    StorageStatusUnavailable => { en: "SMART Status Unavailable", ar: "حالة SMART غير متاحة" },
    StorageEmpty => { en: "No storage drives reported yet.", ar: "لم تصل قراءات الأقراص بعد." },
    StorageTechNote => {
        en: "Technical Note: Standard Windows IOCTL (IOCTL_STORAGE_PREDICT_FAILURE) exposes firmware SMART failure prediction and temperature when controller permissions allow. Extended vendor wear counters require proprietary pass-through drivers; PC Detective never fabricates drive wear percentages.",
        ar: "ملاحظة فنية: يعتمد البرنامج على استعلامات ويندوز القياسية للقراءة فقط (IOCTL_STORAGE_PREDICT_FAILURE) لفحص الحرارة والتنبؤ بالأعطال متى سمحت وحدة التحكم، ولا يخترع نسب تآكل وهمية."
    },

    // Screen 7: Freeze & Crash Detective
    FreezeHeading => { en: "Freeze & Crash Detective — Incident Browser & BlackBox Forensics", ar: "محقق التجمد والانهيار — مستعرض الحوادث والتحليل الجنائي BlackBox" },
    FreezeBlackBoxStatus => { en: "BlackBox Flight Recorder V2 Status", ar: "حالة مسجل الرحلة الأسود BlackBox V2" },
    FreezeRecordingState => { en: "Recording State", ar: "حالة التسجيل" },
    FreezeSessionRecords => { en: "Session Records", ar: "سجلات الجلسة" },
    FreezeCrashRecovery => { en: "Crash Recovery", ar: "استرداد الحوادث" },
    FreezeDatabaseStatus => { en: "Database Status", ar: "حالة قاعدة البيانات" },
    FreezeUncleanDisclaimer => {
        en: "Note: An unclean BlackBox session can result from a forced termination of this app and by itself does NOT prove a Windows OS crash.",
        ar: "تنبيه: عدم إغلاق جلسة BlackBox بنظافة قد ينتج عن إغلاق قسري لهذا البرنامج فقط ولا يثبت بمفرده انهيار نظام ويندوز."
    },
    FreezeDeepScanTitle => { en: "Deep Scan Forensic Results (6 Stages)", ar: "نتائج الفحص الجنائي العميق (6 مراحل)" },
    FreezeBrowserHeading => { en: "Structured Incident Browser", ar: "مستعرض الحوادث التفصيلي" },
    FreezeDetectedIncidents => { en: "Detected Incidents:", ar: "الحوادث المرصودة:" },
    FreezeSelectPrompt => {
        en: "Select an incident from the list to inspect forensic evidence.",
        ar: "اختر حادثاً من القائمة لمعاينة الأدلة والتحليل الجنائي."
    },
    FreezeSectionFacts => { en: "1. Verified Facts & Logged Telemetry", ar: "1. الحقائق المؤكدة والقراءات المسجلة" },
    FreezeSectionRootCause => { en: "2. Forensic Analysis & Root Cause Hypotheses", ar: "2. التحليل الجنائي وفرضيات السبب" },
    FreezeSectionMissing => { en: "3. Evidence Limitations & Missing Data", ar: "3. حدود الأدلة والبيانات المفقودة" },
    FreezeSectionActions => { en: "4. Safe Verification & Recommended Actions", ar: "4. إجراءات التحقق الآمنة الموصى بها" },
    FreezeNoIncidents => {
        en: "No system freeze, TDR, or crash incidents detected in the current analysis window.",
        ar: "لم يتم رصد أي حوادث تجمد أو توقف تعريف GPU أو انهيار نظام في نافذة التحليل الحالية."
    },

    // Screen 8: Windows Event Analyzer
    EventsHeading => { en: "Windows System Event Log Analyzer (Provider-Qualified)", ar: "محلل سجل أحداث ويندوز (تحليل مقيد بالمزود)" },
    EventsSeverity => { en: "Severity:", ar: "مستوى الخطورة:" },
    EventsSeverityCrit => { en: "Critical/Error", ar: "حرج / خطأ" },
    EventsSeverityWarn => { en: "Warning", ar: "تحذير" },
    EventsSeverityInfo => { en: "Info", ar: "معلومات" },
    EventsChannel => { en: "Channel:", ar: "القناة:" },
    EventsGroupBursts => { en: "Group Event Bursts", ar: "تجميع الومضات المتكررة" },
    EventsColRecord => { en: "Record #", ar: "رقم السجل" },
    EventsColKind => { en: "Classification", ar: "التصنيف" },
    EventsColId => { en: "Event ID", ar: "رقم الحدث" },
    EventsColProvider => { en: "Provider", ar: "المزود" },
    EventsColChannel => { en: "Channel", ar: "القناة" },
    EventsColTimestamp => { en: "Timestamp", ar: "الوقت" },
    EventsColSummary => { en: "Summary", ar: "الملخص" },
    EventsColCount => { en: "Count", ar: "التكرار" },
    EventsColWindow => { en: "Time Window", ar: "النطاق الزمني" },
    EventsEmpty => { en: "No Windows events match the active channel, severity, or search filters.", ar: "لا توجد أحداث ويندوز مطابقة لخيارات الفلترة أو البحث الحالية." },
    EventsInspectorFields => { en: "EventData Key/Value Fields:", ar: "حقول بيانات الحدث التفصيلية (EventData):" },

    // Screen 9: Process Explorer
    ProcHeading => { en: "Process Resource Explorer", ar: "مستكشف استهلاك العمليات" },
    ProcFilterLabel => { en: "Filter process:", ar: "تصفية العمليات:" },
    ProcColCpu => { en: "CPU %", ar: "المعالج %" },
    ProcColWorkingSet => { en: "Working Set (MB)", ar: "مساحة العمل (MB)" },
    ProcColPrivate => { en: "Private Bytes (MB)", ar: "الالتزام الخاص (MB)" },
    ProcColRead => { en: "Disk Read (KB/s)", ar: "قراءة القرص (KB/s)" },
    ProcColWrite => { en: "Disk Write (KB/s)", ar: "كتابة القرص (KB/s)" },
    ProcNormNote => {
        en: "Standard Task Manager Normalization: Process CPU % is normalized across all logical processors. On a 32-thread CPU, 3.125% total CPU equals 100% of one logical core.",
        ar: "معايرة مدير المهام القياسية: يتم تقسيم استهلاك المعالج للعملية على إجمالي الأنوية المنطقية؛ في معالج بـ 32 خيطاً تعني نسبة 3.125% إشغال نواة منطقية واحدة بالكامل."
    },

    // Screen 10: Bottleneck Analyzer
    BottleneckHeading => { en: "Performance Bottleneck Analyzer (Multi-Signal)", ar: "محلل عنق الزجاجة للأداء (متعدد الإشارات)" },
    BottleneckIndicators => { en: "Synchronized Resource Pressure Indicators", ar: "مؤشرات الضغط المتزامنة للموارد" },
    BottleneckTotalCpu => { en: "Total CPU Load", ar: "الحمل الكلي للمعالج" },
    BottleneckPeakThread => { en: "Peak Logical Thread", ar: "أعلى خيط منطقي حملاً" },
    BottleneckGpuLoad => { en: "GPU Core Utilization", ar: "استهلاك نواة البطاقة الرسومية" },
    BottleneckCommitPressure => { en: "System Commit Pressure", ar: "ضغط الالتزام الافتراضي" },
    BottleneckDiagnosisHeading => { en: "Evidence-Based Bottleneck & Memory Diagnosis", ar: "التشخيص المبني على الأدلة لعنق الزجاجة والذاكرة" },
    BottleneckGpuBound => {
        en: "GPU Bound: Graphics core utilization is near saturation. Render throughput is GPU-limited.",
        ar: "عنق زجاجة بالبطاقة الرسومية: نواة GPU تقترب من الإشباع الكامل والأداء مقيد بمعالجة الرسوميات."
    },
    BottleneckBalanced => {
        en: "Workload is balanced; no single CPU thread, GPU limit, or memory boundary is persistently saturated.",
        ar: "الحمل متوازن حالياً؛ لا يوجد إشباع مستمر في خيط معالج منفرد أو البطاقة الرسومية أو حدود الذاكرة."
    },
    BottleneckGpuUnknown => {
        en: "GPU utilization is unavailable: full CPU-vs-GPU bottleneck attribution is not possible.",
        ar: "نسبة استخدام البطاقة الرسومية غير متاحة: لا يمكن الجزم بالمقارنة الكاملة بين المعالج والبطاقة الرسومية."
    },
    BottleneckConstraint => {
        en: "Scientific Constraint: Confirming render micro-stutter requires real frame-time data (e.g., opt-in PresentMon CSV in Game Detective). Utilization counters alone show load pressure, not frame pacing.",
        ar: "قيد علمي: إثبات التقطيع الدقيق للإطارات يتطلب قياس زمن الإطارات الفعلي (عبر PresentMon الاختياري في محقق الألعاب)، لأن نسب الحمل وحدها لا تقيس تذبذب الإطارات."
    },

    // Screen 11: Historical Timeline
    HistHeading => { en: "Historical Telemetry Timeline (Synchronized Linked Axes)", ar: "الخط الزمني التاريخي — محاور زمنية مترابطة ومتزامنة" },
    HistShowPlots => { en: "Show Plots:", ar: "إظهار المخططات:" },
    HistPlotCpu => { en: "1. CPU Total Load (%)", ar: "1. الحمل الكلي للمعالج (%)" },
    HistPlotGpu => { en: "2. GPU Core Utilization (%)", ar: "2. استهلاك نواة البطاقة الرسومية (%)" },
    HistPlotRam => { en: "3. Physical RAM Used (MB)", ar: "3. الذاكرة الفيزيائية المستخدمة (MB)" },
    HistPlotCommit => { en: "4. System Commit Charge (MB)", ar: "4. الالتزام الافتراضي للنظام (MB)" },
    HistPlotStorage => { en: "5. Process Storage Throughput (MB/s)", ar: "5. تدفق التخزين للعمليات (MB/s)" },
    HistNoFrames => {
        en: "No historical telemetry frames in the selected window yet.",
        ar: "لا توجد عينات تاريخية في المدى الزمني المحدد بعد."
    },

    // Screen 12: AI Assistant
    AiHeading => { en: "Optional AI Diagnostic Assistant (Offline-Safe & Opt-In Only)", ar: "المساعد الذكي الاختياري لتفسير التشخيص (محلي وآمن)" },
    AiSafeModeBlocked => {
        en: "AI Assistant and all network requests (local & remote HTTPS) are disabled while Safe Mode is active.",
        ar: "المساعد الذكي وكافة اتصالات الشبكة (المحلية والبعيدة HTTPS) معطلة أثناء تفعيل الوضع الآمن."
    },
    AiEnableToggle => {
        en: "Enable Local/Custom AI Explanation Assistant (Never uploads PII without consent)",
        ar: "تفعيل المساعد الذكي لشرح النتائج (لا يرسل بيانات شخصية بدون موافقتك الصريحة)"
    },
    AiDisabledNotice => {
        en: "AI Assistant is disabled by default. All diagnostic engines and freeze correlation run 100% locally offline.",
        ar: "المساعد الذكي معطل افتراضياً؛ جميع محركات التشخيص والربط تعمل محلياً بالكامل دون اتصال."
    },
    AiEndpoint => { en: "AI Endpoint:", ar: "عنوان الخدمة:" },
    AiModel => { en: "Model:", ar: "النموذج:" },
    AiAllowRemote => {
        en: "Allow remote HTTPS AI requests when explicitly authorized (OFF by default)",
        ar: "السماح بطلبات HTTPS البعيدة بعد التفويض الصريح (معطل افتراضياً)"
    },
    AiPrompt => { en: "Prompt:", ar: "السؤال:" },
    AiAskButton => { en: "Ask AI", ar: "اسأل المساعد" },
    AiCancelButton => { en: "Cancel Request", ar: "إلغاء الطلب" },
    AiResponseTitle => { en: "AI Assistant Response", ar: "رد المساعد الذكي" },

    // Screen 13: Report Center
    ReportsHeading => { en: "Professional Forensic Report Center", ar: "مركز التقارير الجنائية الاحترافية" },
    ReportsRedactPii => {
        en: "Redact Hostname, Serials & Process PII Before Export",
        ar: "إخفاء اسم الجهاز والأرقام التسلسلية وبيانات العمليات الخاصة قبل التصدير"
    },
    ReportsExportJson => { en: "Export JSON Forensic Report", ar: "تصدير تقرير JSON" },
    ReportsExportHtml => { en: "Export HTML Forensic Report", ar: "تصدير تقرير HTML" },
    ReportsExportCsv => { en: "Export CSV Telemetry History", ar: "تصدير سجل القياسات CSV" },
    ReportsOpenFolder => { en: "Open Reports Folder", ar: "فتح مجلد التقارير" },
    ReportsPreviewHeading => { en: "Report Metadata Preview (Logical UTF-8 Export)", ar: "معاينة بيانات التقرير (تصدير نصي قياسي سليم الاتجاه)" },

    // Screen 14: Settings & Performance
    SettingsHeading => { en: "Settings, Adaptive Sampling & Self-Overhead Monitor", ar: "الإعدادات ومعدلات أخذ العينات ومراقبة استهلاك البرنامج" },
    SettingsProfilesHeading => { en: "Adaptive Polling & Sampling Profiles", ar: "أوضاع الرصد وتكرار العينات" },
    SettingsSelectProfile => { en: "Select Profile:", ar: "اختر الوضع:" },
    SettingsScaleHeading => { en: "Interface Scaling & Layout", ar: "حجم الواجهة والعرض" },
    SettingsScaleLabel => { en: "Interface Scale:", ar: "مقياس الواجهة:" },
    SettingsScaleCompact => { en: "85% (Compact)", ar: "85% (مدمج)" },
    SettingsScaleDefault => { en: "100% (Default)", ar: "100% (افتراضي)" },
    SettingsScaleLarge => { en: "115% (Large)", ar: "115% (كبير)" },
    SettingsScaleXLarge => { en: "125% (Extra Large)", ar: "125% (كبير جداً)" },
    SettingsV5SafetyHeading => { en: "Safety Mode, Read-Only Guardrails & Optional Capture", ar: "الوضع الآمن وضمانات القراءة فقط والإضافات الاختيارية" },
    SettingsSafeModeLockNotice => {
        en: "Safe Mode is locked ON by startup flag (--safe-mode / PCDX_SAFE_MODE).",
        ar: "الوضع الآمن مقفل على وضع التشغيل عبر معامل الإقلاع (--safe-mode أو PCDX_SAFE_MODE)."
    },
    SettingsSafeModeToggle => {
        en: "Enable Safe Mode (Unprivileged OS telemetry only; blocks raw disk IOCTLs, cross-process VM reads, NVML, AI network, PresentMon CSV, tray & HKCU autostart)",
        ar: "تفعيل الوضع الآمن (قياسات النظام الأساسية فقط؛ يعطل أوامر الأقراص المباشرة وقراءة ذاكرة العمليات وNVML والشبكة وPresentMon وأيقونة الخلفية والإقلاع التلقائي)"
    },
    SettingsPresentMonConsent => {
        en: "Opt-in: Enable PresentMon CSV import for FPS & frametime forensics (reads user-provided CSV files only; OFF by default; NEVER installs software, ETW, or game hooks)",
        ar: "موافقة صريحة: تفعيل استيراد ملفات PresentMon CSV لتحليل الإطارات والـ FPS (يقرأ ملفات يضعها المستخدم فقط؛ معطل افتراضياً ولا يثبت برامج أو يتدخل بالألعاب)"
    },
    SettingsPresentMonLiveConsent => {
        en: "Opt-in: Enable external PresentMon Console live stdout FPS capture (OFF by default; blocked in Safe Mode; uses user-configured external binary only, zero game hooks)",
        ar: "موافقة صريحة: تفعيل الالتقاط الحي للإطارات عبر PresentMon Console الخارجي (معطل افتراضياً؛ محظور في الوضع الآمن؛ يستخدم ملفاً يحدده المستخدم بدون أي حقن بالألعاب)"
    },
    SettingsPresentMonExePathLabel => {
        en: "PresentMon Console Executable (.exe):",
        ar: "مسار ملف PresentMon التنفيذي (.exe):"
    },
    SettingsIntegrationHeading => { en: "Windows System Integration (Explicit Consent Required)", ar: "التكامل مع ويندوز (يتطلب موافقة صريحة)" },
    SettingsMinimizeTray => {
        en: "Minimize to system tray when closing window (keeps monitoring alive; disabled in Safe Mode)",
        ar: "التصغير إلى شريط المهام عند إغلاق النافذة لاستمرار المراقبة (معطل في الوضع الآمن)"
    },
    SettingsAutostart => {
        en: "Start PC Detective with Windows (HKCU Run entry — requires confirmation)",
        ar: "تشغيل البرنامج مع بدء ويندوز (يكتب في سجل HKCU Run فقط بعد تأكيدك الصريح)"
    },
    SettingsConfirmRegistryBtn => { en: "Confirm Registry Change", ar: "تأكيد تعديل سجل النظام" },
    SettingsSuspendMinimized => {
        en: "Suspend UI rendering when minimized (reduces UI CPU usage near zero)",
        ar: "إيقاف رسم الواجهة عند التصغير (يخفض استهلاك المعالج للواجهة إلى الصفر تقريباً)"
    },
    SettingsPrivilegeHeading => { en: "Privilege Scope & Security Boundaries", ar: "نطاق الصلاحيات والحدود الأمنية" },
    SettingsPrivilegeBullet1 => {
        en: "Default Read-Only: Never modifies BIOS/UEFI, CPU/GPU voltages, fan curves, RAM timings, Windows Defender, Secure Boot, services, or installs kernel drivers.",
        ar: "قراءة فقط افتراضياً: لا يغير البيوس أو الفولتية أو المراوح أو تواقيت الذاكرة أو حماية ويندوز أو خدمات النظام ولا يثبت تعريفات نواة."
    },
    SettingsPrivilegeBullet2 => {
        en: "Optional Elevation: Standard user mode is recommended. Elevation only unlocks protected process Private Commit and restricted storage controller SMART IOCTLs.",
        ar: "صلاحيات المسؤول اختيارية: الوضع القياسي كافٍ وآمن؛ الترقية للمسؤول تفتح فقط قراءة الالتزام الخاص لبعض العمليات المحمية وبعض وحدات تحكم SMART."
    },
    SettingsCredHeading => { en: "API Token Security (Windows Credential Manager)", ar: "أمان مفاتيح API (مدير اعتماد ويندوز)" },
    SettingsCredHint => {
        en: "Optional API key (stored in Windows Credential Manager, never written to settings.json):",
        ar: "مفتاح API اختياري (يُحفظ في مدير اعتماد ويندوز Credential Manager ولا يُكتب أبداً في settings.json):"
    },
    SettingsSaveToken => { en: "Save Token Securely", ar: "حفظ المفتاح بأمان" },
    SettingsSelfOverheadHeading => { en: "Measured Application Self-Overhead (Task Manager Parity)", ar: "قياس الاستهلاك الذاتي للبرنامج (مطابق لمدير المهام)" },
    SettingsExitApp => { en: "Exit PC Detective Completely", ar: "إغلاق PC Detective بالكامل" },

    // Screen 15: Game Performance & Crash Detective
    GameHeading => { en: "Game Performance & Crash Detective — Session, Frametime & Fault Forensics", ar: "محقق أداء الألعاب والانهيارات — تتبع الجلسة والإطارات والأعطال" },
    GameSessionSelectorTitle => { en: "1. Game Process Selection & Session Identity", ar: "1. اختيار عملية اللعبة وهوية الجلسة" },
    GameTrackButton => { en: "Track Selected Process", ar: "تتبع العملية المحددة" },
    GameClearSessionButton => { en: "Reset / Clear Session", ar: "إعادة تعيين الجلسة" },
    GameAutoSelectCandidate => { en: "Auto-Select Top Heavy Non-System App", ar: "اختيار أثقل تطبيق تلقائياً" },
    GameNoProcessSelectedTitle => {
        en: "No game process is currently tracked",
        ar: "لم يتم تحديد عملية لعبة للتتبع حالياً"
    },
    GameNoProcessSelectedDetail => {
        en: "Select a running process below (matched by Name + PID + Process Creation Time so PID reuse is never mixed) to begin synchronized game & crash forensics.",
        ar: "اختر عملية نشطة أدناه (تُربط بالاسم وPID ووقت الإنشاء لمنع خلط العمليات) لبدء التحليل المتزامن للأداء والانهيارات."
    },
    GameFrameCaptureTitle => { en: "2. Frame Capture & Pace Analysis (Opt-In Provider)", ar: "2. التقاط الإطارات وتحليل التقطيع (مصدر اختياري بموافقة)" },
    GameFpsUnavailableBanner => {
        en: "FPS data unavailable — capture not enabled",
        ar: "بيانات معدل الإطارات (FPS) غير متاحة — الالتقاط غير مفعل"
    },
    GameFpsUnavailableDetail => {
        en: "PC Detective never derives FPS from CPU/GPU load and never injects into games, installs ETW/drivers, or interferes with anti-cheat. To analyze real frametimes, opt in under Settings (outside Safe Mode) and load a user-captured PresentMon CSV file.",
        ar: "لا يستنتج البرنامج معدل FPS من حمل المعالج أو كرت الشاشة ولا يحقن أي ملفات داخل الألعاب أو يثبت تعريفات أو يتعارض مع أنظمة مكافحة الغش. لتحليل توقيت الإطارات الفعلي، فعّل خيار استيراد PresentMon CSV في الإعدادات وحمّل ملفك."
    },
    GameCsvPathLabel => { en: "PresentMon CSV File Path:", ar: "مسار ملف PresentMon CSV:" },
    GameBtnLoadCsv => { en: "Analyze CSV", ar: "تحليل ملف CSV" },
    GameBtnLoadDefaultCsv => { en: "Load imports/presentmon.csv", ar: "تحميل imports/presentmon.csv" },
    GameConsentDisclosure => {
        en: "Capture Boundary: Passive CSV reading only (max 32 MiB / 250k rows). Zero process hooks, zero overlays, zero background ETW overhead.",
        ar: "نطاق الأمان: قراءة سلبية لملف CSV فقط (بحد أقصى 32 ميجابايت / 250 ألف صف). بدون أي حقن أو تداخل مع اللعبة أو أعباء ETW."
    },
    GameMetricAvgFps => { en: "Average FPS", ar: "متوسط الإطارات FPS" },
    GameMetricCurrentFps => { en: "Current Measured FPS", ar: "الإطارات الحالية FPS" },
    GameMetricOnePctLow => { en: "1% Low FPS", ar: "أدنى 1% FPS" },
    GameMetricZeroOnePctLow => { en: "0.1% Low FPS", ar: "أدنى 0.1% FPS" },
    GameMetricMedianMs => { en: "Median Frametime", ar: "وسيط زمن الإطار" },
    GameMetricP99Ms => { en: "P99 Frametime", ar: "زمن الإطار P99" },
    GameMetricSlowFrames => { en: "Slow Frames", ar: "الإطارات البطيئة" },
    GameMetricStutterSpikes => { en: "Stutter Spikes", ar: "قمم التقطيع الحادة" },
    GameMetricVerifiedDrops => { en: "Verified Display Drops", ar: "إسقاط العرض الموثق" },
    GameMetricDuration => { en: "Session Duration", ar: "مدة الجلسة" },
    GameMetricState => { en: "Process State", ar: "حالة العملية" },
    GameSpikeThresholdsHeading => { en: "Spike & Stutter Thresholds", ar: "إعدادات حدود التقطيع والقفزات" },
    GameSpikeThresholdMinMs => { en: "Min Spike (ms):", ar: "الحد الأدنى للقفزة (ms):" },
    GameSpikeThresholdMult => { en: "Median Mult (x):", ar: "مضاعف الوسيط (x):" },
    GameSpikeThresholdDeltaMs => { en: "Min Delta (ms):", ar: "أقل زيادة عن الوسيط (ms):" },
    GameSpikeResetBtn => { en: "Reset Thresholds", ar: "إعادة ضبط الحدود" },
    GameSpikesCorrelationTitle => { en: "Frame-Time Spikes & Hardware Correlation", ar: "ربط قفزات التقطيع بقراءات العتاد" },
    GameChronTimelineTitle => { en: "Chronological Incident & Telemetry Timeline", ar: "الخط الزمني المتسلسل لحوادث الجلسة" },
    GameNoValidCandidateNote => {
        en: "No genuine running game detected — browsers, wallpaper engines, launchers & utilities are intentionally excluded from Auto-Select.",
        ar: "لم يتم رصد لعبة حقيقية قيد التشغيل — يتم استثناء المتصفحات وبرامج الخلفيات ومشغلات الألعاب والأدوات تلقائياً."
    },
    GameTimelineTitle => { en: "3. Synchronized Game Telemetry & Incident Markers", ar: "3. المخطط المتزامن لعتاد اللعبة وعلامات الحوادث" },
    GameCrashVerdictTitle => { en: "4. Game Crash & Hang Classification", ar: "4. تصنيف انهيار أو تجمد اللعبة" },
    GameInspectorTitle => { en: "5. Incident Telemetry Inspector (Before / During / After)", ar: "5. فاحص لحظة الحادث (قبل / أثناء / بعد)" },
    GameSelectIncidentHint => {
        en: "Select a stutter spike or matched crash/hang/TDR incident to inspect synchronized before/during/after hardware telemetry.",
        ar: "اختر نقطة تقطيع أو حادث انهيار/توقف لمقارنة قراءات العتاد قبل الحادث وأثناءه وبعده."
    },
    GameDistTitle => { en: "Frame-Time Distribution", ar: "توزيع أزمنة الإطارات" },
    GpuTempVramHistoryTitle => { en: "GPU Utilization, Temperature & VRAM History", ar: "سجل استهلاك البطاقة الرسومية وحرارتها وذاكرة VRAM" },
    GameSessionSummaryTitle => { en: "Session Forensic Summary", ar: "الملخص الجنائي للجلسة" },
    GameManualSnapshotTitle => { en: "5. Manual Telemetry Snapshot (Before / During / After)", ar: "5. لقطة قياس يدوية (قبل / أثناء / بعد)" },
    GameConfirmedIncidentTitle => { en: "5. Confirmed Incident Inspector (Before / During / After)", ar: "5. فاحص الحادث المؤكد (قبل / أثناء / بعد)" },
    GameNoIncidentDetected => { en: "No confirmed crash, hang, or GPU reset incident detected", ar: "لم يُرصد أي حادث مؤكد لانهيار أو تجمد أو إعادة ضبط البطاقة الرسومية" },
    GameNoSamplesYet => { en: "No Samples Yet", ar: "لا توجد عينات بعد" },
    GameRecordingGap => { en: "Recording Gap", ar: "فجوة تسجيل" },
    GameUnavailableSensor => { en: "Unavailable Sensor", ar: "مستشعر غير متاح" },
    GameEventSearchScope => { en: "Event-Log Search Scope", ar: "نطاق البحث في سجل الأحداث" },
    GameLiveCaptureSubheading => { en: "Live FPS Capture (Official External PresentMon Console)", ar: "الالتقاط الحي لمعدل الإطارات (مزود PresentMon Console الرسمي الخارجي)" },
    GameLiveCaptureOptInToggle => { en: "Enable Live PresentMon Capture (Opt-in, External Console Stdout, Zero Hooks)", ar: "تفعيل الالتقاط الحي عبر PresentMon (بموافقة صريحة، بدون حقن أو تعريفات نواة)" },
    GameProviderExeLabel => { en: "PresentMon Executable:", ar: "ملف PresentMon التنفيذي:" },
    GameBtnAutoDetectProvider => { en: "Auto-Detect PresentMon", ar: "اكتشاف تلقائي" },
    GameBtnValidateProvider => { en: "Validate Provider", ar: "فحص المزود" },
    GameBtnStartLiveCapture => { en: "Start FPS Capture", ar: "بدء التقاط FPS" },
    GameBtnStopLiveCapture => { en: "Stop FPS Capture", ar: "إيقاف التقاط FPS" },
    GameBtnExportGameReport => { en: "Export Game Performance Report", ar: "تصدير تقرير أداء اللعبة" },
    GameCaptureStatusHeading => { en: "Live Capture Status:", ar: "حالة الالتقاط الحي:" },
    GameOfficialPresentMonSource => {
        en: "Official Intel PresentMon releases (bundled locally & offline-verified, never auto-downloaded): https://github.com/GameTechDev/PresentMon",
        ar: "الإصدار الرسمي لـ Intel PresentMon (مدمج محلياً ومفحوص دون إنترنت، ولا يُحمّل تلقائياً): https://github.com/GameTechDev/PresentMon"
    },
    GameMetricAvgFrameTimeMs => { en: "Avg Frametime", ar: "متوسط زمن الإطار" },
    GameMetricP95Ms => { en: "P95 Frametime", ar: "زمن الإطار P95" },
    GameMetricTotalFrames => { en: "Frames Analyzed", ar: "الإطارات المحللة" },
    GameMetricCaptureDuration => { en: "Capture Duration", ar: "مدة الالتقاط" },
    GameLowFpsMethodologyHeading => { en: "1% Low & 0.1% Low Mathematical Method", ar: "المنهجية الحسابية لأدنى 1% و 0.1%" },
    GameStutterCauseCol => { en: "Correlation Candidate", ar: "مرشح الارتباط العتادي" },
    GameOfflineCsvFallbackSubheading => { en: "Offline PresentMon CSV Import (Always Non-Invasive Fallback)", ar: "استيراد ملف PresentMon CSV دون اتصال (بديل آمن دائم)" },
    GameScopeHeading => { en: "Analysis Scope", ar: "نطاق التحليل" },
    GameStartSegmentBtn => { en: "Start Gameplay Segment", ar: "بدء مقطع اللعب" },
    GameEndSegmentBtn => { en: "End Gameplay Segment", ar: "إنهاء مقطع اللعب" },
    GameResetSegmentBtn => { en: "Reset Segment", ar: "إعادة تعيين المقطع" },
    GameTransitionCooldownNote => {
        en: "First 3.0s after segment start excluded automatically to eliminate alt-tab / transition jitter",
        ar: "يُستبعد أول 3.0 ثانية تلقائياً بعد بدء المقطع لعزل تذبذب تبديل النوافذ والعودة للعبة"
    },
    GameForegroundFocusLabel => { en: "Foreground Focus", ar: "تركيز النافذة" },
    GameInFocus => { en: "Game Focused", ar: "اللعبة في المقدمة" },
    GameOutOfFocus => { en: "Out of Focus / Alt-Tabbed", ar: "خارج التركيز / في الخلفية" },
    GameStutterEpisodesLabel => { en: "Stutter Episodes", ar: "نوبات التقطيع المجمعة" },
    GameRawSlowFramesLabel => { en: "Raw Slow Frames", ar: "الإطارات البطيئة المنفردة" },
    GamePacingRegimeLabel => { en: "Frame Pacing Regime", ar: "نمط استقرار الإطارات" },
    GameMetricWorstMs => { en: "Worst Frametime", ar: "أسوأ زمن إطار" },
    GameTailMeanLabel => { en: "Slowest Tail Mean", ar: "متوسط أبطأ ذيل" },
    GameExternalRamLeaderLabel => { en: "External RAM Leader", ar: "أعلى مستهلك RAM خارجي" },
    GameBundledPresentMonNote => {
        en: "Bundled Official Intel PresentMon 2.6.0 (MIT) — Static x64 PE Verified, Manual Start Only",
        ar: "أداة Intel PresentMon 2.6.0 الرسمية المدمجة (MIT) — متحقق من بصمة PE x64، تشغيل يدوي فقط"
    },
    GameEpisodeInspectorHeading => {
        en: "Correlated Stutter Episodes (Before / During / After Hardware State)",
        ar: "نوبات التقطيع المرتبطة بحالة العتاد (قبل / أثناء / بعد النوبة)"
    },
}

pub fn sensor_status_text(status: SensorAvailability, lang: Language) -> &'static str {
    match (status, lang) {
        (SensorAvailability::Available, Language::English) => "Available",
        (SensorAvailability::Available, Language::Arabic) => "متاح",
        (SensorAvailability::KernelDriverRequired, Language::English) => {
            "Unavailable (Kernel Driver Required)"
        }
        (SensorAvailability::KernelDriverRequired, Language::Arabic) => {
            "غير متاح (يتطلب تعريف نواة آمن)"
        }
        (SensorAvailability::UnsupportedByHardware, Language::English) => "Unsupported by Hardware",
        (SensorAvailability::UnsupportedByHardware, Language::Arabic) => "غير مدعوم من العتاد",
        (SensorAvailability::PermissionRequired, Language::English) => "Permission Required",
        (SensorAvailability::PermissionRequired, Language::Arabic) => "يتطلب صلاحية وصول",
        (SensorAvailability::AdminPrivilegeRequired, Language::English) => {
            "Admin Elevation Optional"
        }
        (SensorAvailability::AdminPrivilegeRequired, Language::Arabic) => {
            "يتطلب صلاحية مسؤول (اختياري)"
        }
        (SensorAvailability::UnsupportedFirmwareInterface, Language::English) => {
            "Unsupported Firmware Interface"
        }
        (SensorAvailability::UnsupportedFirmwareInterface, Language::Arabic) => {
            "واجهة البرامج الثابتة غير مدعومة"
        }
        (SensorAvailability::TemporarilyUnavailable, Language::English) => {
            "Temporarily Unavailable"
        }
        (SensorAvailability::TemporarilyUnavailable, Language::Arabic) => "غير متاح مؤقتاً",
        (SensorAvailability::ApiUnavailable, Language::English) => "OS API Unavailable",
        (SensorAvailability::ApiUnavailable, Language::Arabic) => "واجهة النظام غير متاحة",
        (SensorAvailability::DisabledBySafeMode, Language::English) => "Disabled by Safe Mode",
        (SensorAvailability::DisabledBySafeMode, Language::Arabic) => "معطل في الوضع الآمن",
    }
}

pub fn evidence_status_badge(status: EvidenceStatus, lang: Language) -> &'static str {
    match (status, lang) {
        (EvidenceStatus::VerifiedObservation, Language::English) => "VERIFIED OBSERVATION",
        (EvidenceStatus::VerifiedObservation, Language::Arabic) => "ملاحظة موثقة",
        (EvidenceStatus::SupportedHypothesis, Language::English) => "SUPPORTED HYPOTHESIS",
        (EvidenceStatus::SupportedHypothesis, Language::Arabic) => "فرضية مدعومة",
        (EvidenceStatus::InsufficientEvidence, Language::English) => "INSUFFICIENT EVIDENCE",
        (EvidenceStatus::InsufficientEvidence, Language::Arabic) => "أدلة غير كافية",
    }
}

pub fn leak_assessment_text(
    assessment: ProcessLeakAssessment,
    sample_count: usize,
    mins: f32,
    rate: f64,
    lang: Language,
) -> String {
    match (assessment, lang) {
        (ProcessLeakAssessment::SustainedGrowth, Language::English) => {
            format!("Sustained Growth (+{rate:.1} MB/min, {mins:.1}m)")
        }
        (ProcessLeakAssessment::SustainedGrowth, Language::Arabic) => {
            format!(
                "نمو متواصل متصاعد ({} في {})",
                isolate_ltr(&format!("+{rate:.1} MB/min")),
                isolate_ltr(&format!("{mins:.1}m"))
            )
        }
        (ProcessLeakAssessment::SuspectedGrowth, Language::English) => {
            format!("Transient Growth (Warming/Load, {mins:.1}m)")
        }
        (ProcessLeakAssessment::SuspectedGrowth, Language::Arabic) => {
            format!(
                "تزايد مؤقت أثناء التحميل ({})",
                isolate_ltr(&format!("{mins:.1}m"))
            )
        }
        (ProcessLeakAssessment::Stable, Language::English) => "Stable Memory Allocation".into(),
        (ProcessLeakAssessment::Stable, Language::Arabic) => "استهلاك الذاكرة مستقر".into(),
        (ProcessLeakAssessment::InsufficientEvidence, Language::English) => {
            format!("Monitoring ({sample_count} smp / {mins:.1}m < 3m)")
        }
        (ProcessLeakAssessment::InsufficientEvidence, Language::Arabic) => {
            format!(
                "قيد الرصد ({} عينة / {})",
                isolate_ltr(&sample_count.to_string()),
                isolate_ltr(&format!("{mins:.1}m < 3m"))
            )
        }
    }
}

pub fn event_kind_label(kind: EventKind, lang: Language) -> &'static str {
    match lang {
        Language::English => kind.label(),
        Language::Arabic => match kind {
            EventKind::WheaFatal => "خطأ عتادي حرج WHEA",
            EventKind::WheaCorrected => "خطأ عتادي مصحح WHEA",
            EventKind::WheaUnknown => "سجل WHEA غير محدد الشدة",
            EventKind::KernelPowerUnclean => "انقطاع/إعادة تشغيل Kernel-Power",
            EventKind::UnexpectedShutdownLog => "إيقاف تشغيل غير متوقع",
            EventKind::BugCheckReport => "تقرير توقف النواة Bugcheck",
            EventKind::WerReport => "تقرير أخطاء WER",
            EventKind::RadarPreLeak => "إشعار استباقي RADAR",
            EventKind::ApplicationCrash => "انهيار تطبيق",
            EventKind::ApplicationHang => "توقف استجابة تطبيق",
            EventKind::DisplayTimeout => "توقف واسترداد تعريف العرض TDR",
            EventKind::GpuDriverEvent => "حدث تعريف البطاقة الرسومية",
            EventKind::StorageStall => "تعثر أو إعادة ضبط التخزين",
            EventKind::StorageError => "خطأ قرص أو قراءة",
            EventKind::ResourceExhaustion => "استنفاد الذاكرة الظاهرية",
            EventKind::TpmEvent => "حدث أمان TPM",
            EventKind::WindowsUpdate => "تحديث ويندوز",
            EventKind::Other => "حدث نظام آخر",
        },
    }
}

pub fn event_summary_localized(event: &WindowsSystemEvent, lang: Language) -> String {
    if lang == Language::English {
        return event.summary.clone();
    }
    match event.kind {
        EventKind::WheaFatal => format!(
            "سجل {} خطأً عتادياً قاتلاً (معرف {}) — مراجعة التفاصيل مطلوبة لتحديد الجزء المتأثر.",
            isolate_ltr("WHEA-Logger"),
            isolate_ltr(&event.event_id.to_string())
        ),
        EventKind::WheaCorrected => format!(
            "سجل {} خطأً عتادياً مصححاً (معرف {}) وقد واصل النظام العمل.",
            isolate_ltr("WHEA-Logger"),
            isolate_ltr(&event.event_id.to_string())
        ),
        EventKind::WheaUnknown => format!(
            "سجل {} بحدث رقم {} — يلزم فحص {} لمعرفة الشدة.",
            isolate_ltr("WHEA-Logger"),
            isolate_ltr(&event.event_id.to_string()),
            isolate_ltr("EventData")
        ),
        EventKind::KernelPowerUnclean => format!(
            "حدث {} 41: أعاد النظام التشغيل بدون إغلاق نظيف (لا يكشف السبب الجذري بمفرده).",
            isolate_ltr("Kernel-Power")
        ),
        EventKind::UnexpectedShutdownLog => {
            "سجل الأحداث يشير إلى أن إيقاف التشغيل السابق لم يكن متوقعاً (حدث 6008).".into()
        }
        EventKind::BugCheckReport => {
            "تقرير توقف نظام Bugcheck: أعيد التشغيل بعد خطأ نواة (راجع EventData لكود التوقف)."
                .into()
        }
        EventKind::DisplayTimeout => {
            "توقف تعريف الشاشة عن الاستجابة ثم استرد عافيته (TDR — حدث 4101).".into()
        }
        EventKind::GpuDriverEvent => format!(
            "حدث من تعريف الرسوميات {} (معرف {}) — راجع تفاصيل الحدث.",
            isolate_ltr(&event.provider_name),
            isolate_ltr(&event.event_id.to_string())
        ),
        EventKind::ApplicationCrash => {
            if let Some(app) = event
                .event_data
                .get("Data0")
                .or_else(|| event.event_data.get("AppName"))
            {
                format!("انهيار التطبيق {}", isolate_ltr(app))
            } else {
                "تم تسجيل انهيار تطبيق (Event ID 1000)".into()
            }
        }
        EventKind::ApplicationHang => {
            if let Some(app) = event
                .event_data
                .get("Data0")
                .or_else(|| event.event_data.get("AppName"))
            {
                format!("توقف استجابة التطبيق {}", isolate_ltr(app))
            } else {
                "توقف تطبيق عن الاستجابة (Event ID 1002)".into()
            }
        }
        EventKind::RadarPreLeak => {
            "إشعار RADAR استباقي باستهلاك ذاكرة مرتفع (تقدير أولي وليس دليلاً على تسريب مؤكد).".into()
        }
        EventKind::WerReport => {
            if let Some(name) = event
                .event_data
                .get("Data2")
                .or_else(|| event.event_data.get("EventName"))
            {
                format!("تقرير أخطاء ويندوز: {}", isolate_ltr(name))
            } else {
                "سجل Windows Error Reporting 1001".into()
            }
        }
        EventKind::StorageStall => {
            "وحدة التخزين: إعادة ضبط للجهاز بسبب تأخر استجابة الإدخال/الإخراج (حدث 129).".into()
        }
        EventKind::StorageError => format!(
            "حدث خطأ تخزين من مزود {} رقم {} — راجع تفاصيل القرص.",
            isolate_ltr(&event.provider_name),
            isolate_ltr(&event.event_id.to_string())
        ),
        EventKind::ResourceExhaustion => {
            "أبلغ ويندوز عن انخفاض شديد في الذاكرة الظاهرية (Resource Exhaustion 2004).".into()
        }
        EventKind::TpmEvent => {
            "حدث أمان وحدة النظام الأساسية TPM (ليس خطأ عتادياً من نوع WHEA).".into()
        }
        EventKind::WindowsUpdate => "حدث خدمة تحديثات ويندوز Windows Update.".into(),
        EventKind::Other => format!(
            "حدث من مزود {} (معرف {}) — راجع حقول EventData.",
            isolate_ltr(&event.provider_name),
            isolate_ltr(&event.event_id.to_string())
        ),
    }
}
