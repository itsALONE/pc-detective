use pc_detective_x::{
    collectors::{GpuTelemetry, SelfResourceMetrics, TelemetryFrame},
    storage::blackbox::BlackBox,
    windows::{SensorAvailability, SourcedMetric, SystemMemoryDetails},
};

fn missing<T>() -> SourcedMetric<T> {
    SourcedMetric::unavailable(
        SensorAvailability::ApiUnavailable,
        "test fixture: unavailable",
    )
}
fn sample(timestamp: i64) -> TelemetryFrame {
    TelemetryFrame {
        timestamp_unix_ms: timestamp,
        uptime_secs: 123,
        cpu_total_pct: 22.5,
        cpu_per_core_pct: vec![20.0],
        cpu_frequency_mhz: 0,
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
            total_physical_mb: 16384,
            available_physical_mb: 8192,
            in_use_physical_mb: 8192,
            standby_cached_mb: missing(),
            commit_total_mb: missing(),
            commit_limit_mb: missing(),
            page_faults_per_sec: missing(),
        },
        disk_total_read_mbps: 0.0,
        disk_total_write_mbps: 0.0,
        top_processes: vec![],
        storage_health: vec![],
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.0,
            app_working_set_mb: 0.0,
            app_private_mb: 0.0,
            db_size_kb: 0,
            db_writes_total: 0,
            collection_duration_us: 0,
            blackbox_records_total: 0,
            blackbox_session_records: 0,
            blackbox_session_start_ms: 0,
            blackbox_last_sample_ms: 0,
        },
    }
}

#[test]
fn journal_recovers_only_unclean_latest_session() {
    let path = std::env::temp_dir().join(format!(
        "pcdx_bb_{}_{}.ring",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    {
        let mut bb = BlackBox::open(&path).unwrap();
        assert!(!bb.previous_session_unclean());
        bb.start_session().unwrap();
        bb.record(&sample(1_000_000)).unwrap();
        bb.record(&sample(1_002_000)).unwrap();
        // Do not call close_cleanly: simulates a killed app without claiming an OS crash.
    }
    {
        let mut bb = BlackBox::open(&path).unwrap();
        let samples = bb.recover_unclean(5);
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[1].timestamp_ms, 1_002_000);
        assert_eq!(samples[1].ram_used_mb, 8192);
        bb.start_session().unwrap();
        bb.close_cleanly().unwrap();
    }
    assert!(!BlackBox::open(&path).unwrap().previous_session_unclean());
    let _ = std::fs::remove_file(path);
}

#[test]
fn test_isolated_subprocess_unclean_termination_recovery() {
    // Check if we are running in the child writer mode
    if std::env::var("PC_DETECTIVE_CHILD_BB_TEST").as_deref() == Ok("1") {
        let path_str = std::env::var("PC_DETECTIVE_BB_PATH").expect("Path required");
        let path = std::path::PathBuf::from(path_str);
        let mut bb = BlackBox::open(&path).expect("open failed");
        bb.start_session().expect("start_session failed");
        bb.record(&sample(1_700_000_000_000))
            .expect("record 1 failed");
        bb.record(&sample(1_700_000_002_000))
            .expect("record 2 failed");
        bb.record(&sample(1_700_000_004_000))
            .expect("record 3 failed");
        // Abruptly terminate process without calling close_cleanly()
        // Simulates an unexpected application termination (SIGKILL / ExitProcess)
        std::process::exit(0);
    }

    // Parent test harness:
    let temp_dir = std::env::temp_dir().join(format!("pcdx_iso_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&temp_dir);
    let bb_file = temp_dir.join("isolated_flight_recorder.ring");

    // Spawn child process using the current test executable
    let current_exe = std::env::current_exe().expect("failed to get current test exe");
    let status = std::process::Command::new(current_exe)
        .arg("--nocapture")
        .arg("test_isolated_subprocess_unclean_termination_recovery")
        .env("PC_DETECTIVE_CHILD_BB_TEST", "1")
        .env("PC_DETECTIVE_BB_PATH", bb_file.to_str().unwrap())
        .status()
        .expect("failed to spawn child test process");

    assert!(status.success(), "child process must exit successfully");

    // Parent verifies that the abrupt termination is identified as an unclean application session
    let mut bb = BlackBox::open(&bb_file).expect("parent failed to open blackbox");
    assert!(
        bb.previous_session_unclean(),
        "Must flag unclean session when process terminated without close_cleanly"
    );

    let recovered = bb.recover_unclean(10);
    assert_eq!(
        recovered.len(),
        3,
        "All 3 pre-termination records must be safely recovered"
    );
    assert_eq!(recovered[0].timestamp_ms, 1_700_000_000_000);
    assert_eq!(recovered[2].timestamp_ms, 1_700_000_004_000);

    // Clean recovery: new session started and cleanly closed
    bb.start_session().expect("start next session");
    bb.close_cleanly().expect("close cleanly");

    let bb_reopened = BlackBox::open(&bb_file).expect("reopen");
    assert!(
        !bb_reopened.previous_session_unclean(),
        "After clean closure, unclean flag must be false"
    );

    let _ = std::fs::remove_file(&bb_file);
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_multistage_subprocess_blackbox_recovery_and_restart() {
    let mode = std::env::var("PC_DETECTIVE_CHILD_STAGE").unwrap_or_default();
    if mode == "1" {
        // Child 1: Starts session, records 4 telemetry frames, and abruptly terminates
        let path_str = std::env::var("PC_DETECTIVE_BB_PATH").expect("Path required");
        let path = std::path::PathBuf::from(path_str);
        let mut bb = BlackBox::open(&path).expect("Child 1 open failed");
        bb.start_session().expect("Child 1 start_session failed");
        bb.record(&sample(1_700_000_100_000)).unwrap();
        bb.record(&sample(1_700_000_102_000)).unwrap();
        bb.record(&sample(1_700_000_104_000)).unwrap();
        bb.record(&sample(1_700_000_106_000)).unwrap();
        // Force abrupt exit without clean close
        std::process::exit(42);
    } else if mode == "2" {
        // Child 2: Restarts after crash.
        // Opens ring buffer, detects unclean termination, recovers all 4 samples,
        // starts a new session, writes 2 samples, and closes cleanly.
        let path_str = std::env::var("PC_DETECTIVE_BB_PATH").expect("Path required");
        let path = std::path::PathBuf::from(path_str);
        let mut bb = BlackBox::open(&path).expect("Child 2 open failed");
        assert!(
            bb.previous_session_unclean(),
            "Child 2 must detect previous unclean session"
        );

        let recovered = bb.recover_unclean(10);
        assert_eq!(
            recovered.len(),
            4,
            "Child 2 must recover all 4 crash records"
        );
        assert_eq!(recovered[0].timestamp_ms, 1_700_000_100_000);
        assert_eq!(recovered[3].timestamp_ms, 1_700_000_106_000);

        bb.start_session().expect("Child 2 start_session failed");
        bb.record(&sample(1_700_000_200_000)).unwrap();
        bb.record(&sample(1_700_000_202_000)).unwrap();
        bb.close_cleanly().expect("Child 2 clean close failed");
        std::process::exit(0);
    } else if mode == "3" {
        // Child 3: Restarts after clean exit.
        // Opens ring buffer, confirms NO unclean session, records a sample, and closes cleanly.
        let path_str = std::env::var("PC_DETECTIVE_BB_PATH").expect("Path required");
        let path = std::path::PathBuf::from(path_str);
        let mut bb = BlackBox::open(&path).expect("Child 3 open failed");
        assert!(
            !bb.previous_session_unclean(),
            "Child 3 must confirm previous session was clean"
        );
        bb.start_session().expect("Child 3 start_session failed");
        bb.record(&sample(1_700_000_300_000)).unwrap();
        bb.close_cleanly().expect("Child 3 clean close failed");
        std::process::exit(0);
    }

    // Parent Harness
    let temp_dir = std::env::temp_dir().join(format!("pcdx_multistage_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&temp_dir);
    let bb_file = temp_dir.join("multistage_flight_recorder.ring");
    let current_exe = std::env::current_exe().expect("current_exe");

    // Stage 1: Run Child 1 (abrupt termination with code 42)
    let s1 = std::process::Command::new(&current_exe)
        .arg("--nocapture")
        .arg("test_multistage_subprocess_blackbox_recovery_and_restart")
        .env("PC_DETECTIVE_CHILD_STAGE", "1")
        .env("PC_DETECTIVE_BB_PATH", bb_file.to_str().unwrap())
        .status()
        .expect("child 1 spawn");
    assert_eq!(
        s1.code(),
        Some(42),
        "Child 1 must simulate abrupt termination (code 42)"
    );

    // Stage 2: Run Child 2 (recovers unclean, writes new session, exits cleanly)
    let s2 = std::process::Command::new(&current_exe)
        .arg("--nocapture")
        .arg("test_multistage_subprocess_blackbox_recovery_and_restart")
        .env("PC_DETECTIVE_CHILD_STAGE", "2")
        .env("PC_DETECTIVE_BB_PATH", bb_file.to_str().unwrap())
        .status()
        .expect("child 2 spawn");
    assert!(
        s2.success(),
        "Child 2 must successfully recover and cleanly close"
    );

    // Stage 3: Run Child 3 (restarts after clean exit, confirms clean state)
    let s3 = std::process::Command::new(&current_exe)
        .arg("--nocapture")
        .arg("test_multistage_subprocess_blackbox_recovery_and_restart")
        .env("PC_DETECTIVE_CHILD_STAGE", "3")
        .env("PC_DETECTIVE_BB_PATH", bb_file.to_str().unwrap())
        .status()
        .expect("child 3 spawn");
    assert!(s3.success(), "Child 3 must confirm clean state on restart");

    let _ = std::fs::remove_file(&bb_file);
    let _ = std::fs::remove_dir_all(&temp_dir);
}
