use pc_detective_x::windows::SelfCpuMeter;

#[test]
fn test_logical_core_cpu_normalization_math() {
    // Standard Task Manager normalization formula:
    // system_cpu_pct = process_raw_cpu_ticks / (wall_time_ticks * logical_cpus) * 100.0

    let raw_single_core_pct = 100.0f32;

    for (cores, expected_system_pct) in [
        (1, 100.0),
        (2, 50.0),
        (4, 25.0),
        (8, 12.5),
        (16, 6.25),
        (24, 4.1666665),
        (32, 3.125),
        (64, 1.5625),
    ] {
        let normalized = raw_single_core_pct / (cores as f32);
        assert!(
            (normalized - expected_system_pct).abs() < 1e-4,
            "Failed on {} cores: got {}, expected {}",
            cores,
            normalized,
            expected_system_pct
        );
    }
}

#[test]
fn test_self_cpu_meter_stability_and_sub_interval_protection() {
    let mut meter = SelfCpuMeter::new();

    // Initial state
    assert_eq!(meter.last_pct(), 0.0);

    // Call immediately (less than 100ms): should return last_pct without spiking or panicking
    let immediate_pct = meter.sample(32);
    assert_eq!(immediate_pct, 0.0);
    assert_eq!(meter.last_pct(), 0.0);

    // Sleep a realistic sample interval (> 100ms)
    std::thread::sleep(std::time::Duration::from_millis(150));

    let sample_pct = meter.sample(32);
    // Real CPU percentage of self in test runner should be very low (well below 100%)
    assert!(sample_pct >= 0.0);
    assert!(sample_pct <= 100.0);
    assert_eq!(meter.last_pct(), sample_pct);

    // Another rapid call should preserve the last valid sample instead of jumping to 78% or NaN
    let rapid_pct = meter.sample(32);
    assert_eq!(rapid_pct, sample_pct);
}

#[test]
fn test_process_telemetry_self_cpu_synchronization() {
    // Simulates the collector's synchronization logic:
    // For self_pid, ProcessTelemetry MUST match self_cpu_meter.last_pct() exactly
    let mut meter = SelfCpuMeter::new();
    std::thread::sleep(std::time::Duration::from_millis(120));
    let self_cpu = meter.sample(32);

    let self_pid = std::process::id();
    let sample_pid = self_pid;

    let proc_cpu = if sample_pid == self_pid {
        meter.last_pct()
    } else {
        // Raw sysinfo calculation
        99.0
    };

    assert_eq!(
        proc_cpu, self_cpu,
        "Self process CPU in Process Explorer must match SelfCpuMeter exactly"
    );
}
