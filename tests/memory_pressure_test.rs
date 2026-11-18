use pc_detective_x::{
    collectors::{GpuTelemetry, ProcessTelemetry, SelfResourceMetrics, TelemetryFrame},
    diagnostics::memory_pressure::{evaluate_memory_pressure, MemoryPressureType, MemorySeverity},
    diagnostics::{analyze_system_state, EvidenceStatus},
    windows::classify::{classify, EventKind, WER_PROVIDER},
    windows::{SensorAvailability, SourcedMetric, SystemMemoryDetails, WindowsSystemEvent},
};
use std::collections::BTreeMap;

fn missing<T>() -> SourcedMetric<T> {
    SourcedMetric::unavailable(
        SensorAvailability::ApiUnavailable,
        "test fixture: unavailable",
    )
}

fn build_test_frame(
    ram_in_use_mb: u64,
    ram_total_mb: u64,
    ram_avail_mb: u64,
    commit_cur_mb: Option<u64>,
    commit_lim_mb: Option<u64>,
) -> TelemetryFrame {
    TelemetryFrame {
        timestamp_unix_ms: 1_700_000_000_000,
        uptime_secs: 5000,
        cpu_total_pct: 15.0,
        cpu_per_core_pct: vec![15.0; 32],
        cpu_frequency_mhz: 4800,
        cpu_temp_c: missing(),
        gpu: GpuTelemetry {
            model_name: "Test GPU".into(),
            utilization_pct: missing(),
            temperature_c: missing(),
            vram_used_mb: missing(),
            dxgi_process_vram_mb: missing(),
            vram_total_mb: missing(),
            power_draw_w: missing(),
            core_clock_mhz: missing(),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: ram_total_mb,
            available_physical_mb: ram_avail_mb,
            in_use_physical_mb: ram_in_use_mb,
            standby_cached_mb: SourcedMetric::available(4096, "test"),
            commit_total_mb: commit_cur_mb
                .map(|c| SourcedMetric::available(c, "test"))
                .unwrap_or_else(missing),
            commit_limit_mb: commit_lim_mb
                .map(|l| SourcedMetric::available(l, "test"))
                .unwrap_or_else(missing),
            page_faults_per_sec: SourcedMetric::available(120.0, "test"),
        },
        disk_total_read_mbps: 2.0,
        disk_total_write_mbps: 3.0,
        top_processes: vec![ProcessTelemetry {
            pid: 14208,
            name: "UnrealEditor.exe".into(),
            start_time_secs: 1_699_999_000,
            exe_path: r"C:\Epic\UE_5.4\Engine\Binaries\Win64\UnrealEditor.exe".into(),
            cpu_pct: 6.5,
            working_set_mb: 11800,
            private_bytes_mb: SourcedMetric::available(18700, "test"),
            disk_read_kbps: 100,
            disk_write_kbps: 50,
            growth_rate_mb_per_min: 0.2,
            r_squared: 0.1,
            sample_count: 10,
            observation_duration_mins: 15.0,
            leak_assessment: pc_detective_x::collectors::ProcessLeakAssessment::Stable,
        }],
        storage_health: vec![],
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.15,
            app_working_set_mb: 120.0,
            app_private_mb: 85.0,
            db_size_kb: 400,
            db_writes_total: 150,
            collection_duration_us: 450,
            blackbox_records_total: 100,
            blackbox_session_records: 100,
            blackbox_session_start_ms: 1_700_000_000_000,
            blackbox_last_sample_ms: 1_700_000_000_000,
        },
    }
}

#[test]
fn test_exact_observed_unreal_editor_scenario() {
    // Exact user scenario:
    // Physical RAM: 95.4% used, Available ~1.48 GB (1515 MB out of 32768 MB).
    // System commit: 42.3 GB / 53.0 GB (43315 MB / 54272 MB = 79.8%).
    let frame = build_test_frame(31253, 32768, 1515, Some(43315), Some(54272));

    let assessment = evaluate_memory_pressure(&frame);

    // MUST be PhysicalMemoryPressure, NOT CommitLimitPressure or SustainedMemoryExhaustion
    assert_eq!(
        assessment.pressure_type,
        MemoryPressureType::PhysicalMemoryPressure,
        "79.8% commit charge with 95.4% RAM MUST be classified as PhysicalMemoryPressure"
    );

    assert_eq!(assessment.severity, MemorySeverity::Warning);

    // Title must NOT claim commit exhaustion
    assert!(
        !assessment.title_en.to_lowercase().contains("exhaustion"),
        "Must NOT diagnose 'Commit Exhaustion' at 79.8% commit"
    );
    assert!(
        !assessment
            .short_summary_en
            .to_lowercase()
            .contains("paging to storage"),
        "Must NOT claim paging to storage without hard fault measurements"
    );

    // Limitations must explicitly state that heavy workloads legitimately hold large working sets
    assert!(assessment
        .limitations_en
        .iter()
        .any(|lim| lim.contains("does NOT prove active paging")
            || lim.contains("Demanding workloads")));
}

#[test]
fn test_commit_limit_saturation() {
    // Commit reaches 94.4% (51000 / 54000 MB)
    let frame = build_test_frame(24000, 32768, 8768, Some(51000), Some(54000));
    let assessment = evaluate_memory_pressure(&frame);

    assert_eq!(
        assessment.pressure_type,
        MemoryPressureType::CommitLimitPressure
    );
    assert_eq!(assessment.severity, MemorySeverity::Critical);
    assert!(assessment.title_en.contains("Commit Limit Saturation"));
}

#[test]
fn test_sustained_dual_memory_exhaustion() {
    // Both RAM >= 92% AND Commit >= 90%
    let frame = build_test_frame(31000, 32768, 1768, Some(50000), Some(54000));
    let assessment = evaluate_memory_pressure(&frame);

    assert_eq!(
        assessment.pressure_type,
        MemoryPressureType::SustainedMemoryExhaustion
    );
    assert_eq!(assessment.severity, MemorySeverity::Critical);
}

#[test]
fn test_wer_radar_pre_leak_classification_is_not_leak() {
    let mut data = BTreeMap::new();
    data.insert("Data0".into(), "UnrealEditor.exe".into());
    data.insert("Data1".into(), "5.4.0.0".into());
    data.insert("Data2".into(), "RADAR_PRE_LEAK_64".into());

    let classification = classify(WER_PROVIDER, 1001, "Application", 4, &data);

    assert_eq!(
        classification.kind,
        EventKind::RadarPreLeak,
        "Must classify RADAR_PRE_LEAK_64 as RadarPreLeak"
    );
    assert!(
        classification.summary.contains("UnrealEditor.exe"),
        "Summary must identify the process name"
    );
    assert!(
        classification.summary.contains("NOT confirmed leak"),
        "Summary must explicitly state NOT confirmed leak"
    );

    // Test in diagnostic findings
    let event = WindowsSystemEvent {
        record_id: 88412,
        timestamp_unix_ms: 1_700_000_000_000,
        provider_name: WER_PROVIDER.into(),
        channel: "Application".into(),
        event_id: 1001,
        level: 4,
        kind: EventKind::RadarPreLeak,
        summary: classification.summary,
        provider_guid: None,
        event_data: BTreeMap::new(),
    };

    let frame = build_test_frame(16000, 32768, 16768, Some(20000), Some(54000));
    let findings = analyze_system_state(&[frame], &[event]);

    let radar_finding = findings
        .iter()
        .find(|f| f.id.starts_with("wer-radar-"))
        .expect("Must produce a RADAR finding");

    assert_eq!(
        radar_finding.status,
        EvidenceStatus::SupportedHypothesis,
        "RADAR finding must be SupportedHypothesis, never a confirmed bugcheck or leak"
    );
    assert!(
        radar_finding
            .missing_evidence_en
            .iter()
            .any(|lim| lim.contains("automated OS diagnostic heuristic")),
        "Limitations must clarify that RADAR is an automated heuristic"
    );
}

#[test]
fn test_balanced_memory_state() {
    // RAM 50%, Commit 40%
    let frame = build_test_frame(16384, 32768, 16384, Some(20000), Some(50000));
    let assessment = evaluate_memory_pressure(&frame);

    assert_eq!(assessment.pressure_type, MemoryPressureType::Balanced);
    assert_eq!(assessment.severity, MemorySeverity::Normal);
}
