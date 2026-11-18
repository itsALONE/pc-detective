mod common;

use common::IsolatedDataDirGuard;
use pc_detective_x::collectors::{
    spawn_collector_worker, CollectorCommand, GpuTelemetry, SelfResourceMetrics, TelemetryFrame,
};
use pc_detective_x::settings::{app_data_directory, AppSettings, PerformanceMode};
use pc_detective_x::storage::blackbox::BlackBox;
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::windows::{
    is_process_elevated, query_motherboard_and_bios, query_private_bytes,
    query_recent_windows_events, query_windows_memory_details, SensorAvailability, SourcedMetric,
    SystemMemoryDetails,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn missing_metric<T>() -> SourcedMetric<T> {
    SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "test")
}

fn sample_bb_frame(ts_ms: i64, cpu: f32, ram_used: u64) -> TelemetryFrame {
    TelemetryFrame {
        timestamp_unix_ms: ts_ms,
        uptime_secs: 3600,
        cpu_total_pct: cpu,
        cpu_per_core_pct: vec![cpu; 4],
        cpu_frequency_mhz: 4200,
        cpu_temp_c: missing_metric(),
        gpu: GpuTelemetry {
            model_name: "Test GPU".into(),
            utilization_pct: missing_metric(),
            temperature_c: SourcedMetric::available(55, "test"),
            vram_used_mb: missing_metric(),
            dxgi_process_vram_mb: missing_metric(),
            vram_total_mb: missing_metric(),
            power_draw_w: missing_metric(),
            core_clock_mhz: missing_metric(),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32768,
            available_physical_mb: 32768_u64.saturating_sub(ram_used),
            in_use_physical_mb: ram_used,
            standby_cached_mb: missing_metric(),
            commit_total_mb: SourcedMetric::available(ram_used + 1024, "test"),
            commit_limit_mb: SourcedMetric::available(49152, "test"),
            page_faults_per_sec: missing_metric(),
        },
        disk_total_read_mbps: 0.0,
        disk_total_write_mbps: 0.0,
        top_processes: Vec::new(),
        storage_health: Vec::new(),
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.1,
            app_working_set_mb: 50.0,
            app_private_mb: 40.0,
            db_size_kb: 64,
            db_writes_total: 1,
            collection_duration_us: 100,
            blackbox_records_total: 0,
            blackbox_session_records: 0,
            blackbox_session_start_ms: 0,
            blackbox_last_sample_ms: 0,
        },
    }
}

#[test]
fn test_live_windows_hardware_telemetry() {
    let _iso = IsolatedDataDirGuard::new("hw_live");
    println!("\n=== LIVE WINDOWS HARDWARE TELEMETRY ===");

    // 1. Motherboard & BIOS
    let (vendor, product, bios_ver, bios_date) = query_motherboard_and_bios();
    println!("Motherboard Vendor : {}", vendor);
    println!("Motherboard Product: {}", product);
    println!("BIOS Version       : {}", bios_ver);
    println!("BIOS Release Date  : {}", bios_date);

    // 2. Elevation
    let elevated = is_process_elevated();
    println!("Elevated Admin     : {}", elevated);

    // 3. Memory Details via Win32 GetPerformanceInfo
    let mut sys = sysinfo::System::new_all();
    sys.refresh_memory();
    let mem = query_windows_memory_details(&sys);
    println!("Total Physical RAM : {} MB", mem.total_physical_mb);
    println!("Available RAM      : {} MB", mem.available_physical_mb);
    println!("In-Use RAM         : {} MB", mem.in_use_physical_mb);
    println!(
        "Commit Total       : {:?} MB (Source: {})",
        mem.commit_total_mb.value, mem.commit_total_mb.source
    );
    println!(
        "Commit Limit       : {:?} MB (Source: {})",
        mem.commit_limit_mb.value, mem.commit_limit_mb.source
    );
    assert!(mem.total_physical_mb > 0, "Total physical RAM must be > 0");

    // 4. Windows Event Log Query (System & Application channels)
    let events = query_recent_windows_events(20);
    println!("Recent Events Queried: {} events", events.len());
    for ev in events.iter().take(5) {
        println!(
            "  - Channel: {}, Provider: {}, EventID: {}, RecordID: {}, Summary: {}",
            ev.channel, ev.provider_name, ev.event_id, ev.record_id, ev.summary
        );
    }

    // 5. Private Bytes via K32GetProcessMemoryInfo
    let my_pid = std::process::id();
    let priv_bytes = query_private_bytes(my_pid);
    println!(
        "Self Private Commit: {:?} bytes (Source: {})",
        priv_bytes.value, priv_bytes.source
    );
    assert!(
        priv_bytes.value.is_some(),
        "K32GetProcessMemoryInfo on current process must succeed"
    );

    // 6. DXGI local VRAM
    let dxgi_vram = pc_detective_x::windows::dxgi::process_local_vram_mb();
    println!(
        "DXGI Process-Local VRAM: {:?} MB (Status: {:?}, Source: {})",
        dxgi_vram.value, dxgi_vram.status, dxgi_vram.source
    );

    // 7. Storage query
    let disks = sysinfo::Disks::new_with_refreshed_list();
    println!("Detected Disks: {}", disks.len());
    for disk in disks.iter() {
        let mount = disk.mount_point();
        let phys_num = pc_detective_x::windows::storage_io::volume_disk_number(mount);
        println!(
            "  - Volume: {:?} -> PhysicalDrive: {:?}, Size: {} GB",
            mount,
            phys_num,
            disk.total_space() / (1024 * 1024 * 1024)
        );
        if let Some(num) = phys_num {
            let drive_sensors = pc_detective_x::windows::storage_io::query_drive(num);
            println!(
                "    IOCTL Temperature: {:?} °C, Failure Prediction: {:?}",
                drive_sensors.temperature_c.value, drive_sensors.predicted_failure.value
            );
        }
    }
}

#[test]
fn test_blackbox_recovery_from_real_session() {
    let iso = IsolatedDataDirGuard::new("bb_recovery");
    println!("\n=== BLACKBOX FLIGHT RECORDER RECOVERY (ISOLATED) ===");
    let ring_path = app_data_directory().join("blackbox_flight.ring");
    assert!(
        ring_path.starts_with(iso.path()),
        "BlackBox recovery test must run inside isolated PCDX_DATA_DIR, got {}",
        ring_path.display()
    );

    // Seed an unclean session strictly inside the isolated temp PCDX_DATA_DIR
    {
        let mut writer = BlackBox::open(&ring_path).expect("seed isolated blackbox");
        writer.start_session().expect("start session");
        let base_ms = 1_794_950_000_000_i64;
        for i in 0..5_i64 {
            writer
                .record(&sample_bb_frame(
                    base_ms + i * 1000,
                    22.0 + i as f32,
                    16_384,
                ))
                .expect("record isolated blackbox sample");
        }
        // Drop without close_cleanly() to simulate abrupt exit
    }

    let bb = BlackBox::open(&ring_path).expect("Must open isolated blackbox file");
    let unclean = bb.previous_session_unclean();
    assert!(unclean, "Seeded session must be flagged unclean");
    let recovered = bb.recover_unclean(50);
    assert_eq!(recovered.len(), 5);
    println!(
        "BlackBox isolated file verified at: {}",
        ring_path.display()
    );
    for sample in recovered.iter().take(5) {
        println!(
            "  - Seq #{}: Time={} ms, CPU={:.1}%, RAM={} MB, Commit={:?} MB, GPU Temp={:?}",
            sample.sequence,
            sample.timestamp_ms,
            sample.cpu_pct,
            sample.ram_used_mb,
            sample.commit_mb,
            sample.gpu_temp_c
        );
    }
}

#[test]
fn test_benchmark_modes_eco_balanced_deep() {
    let iso = IsolatedDataDirGuard::new("bench_modes");
    println!("\n=== BENCHMARKING ECO, BALANCED, AND DEEP MODES ===");

    let temp_dir = iso.path();
    let db_path = temp_dir.join("bench_telemetry.redb");
    let store = Arc::new(TelemetryStore::open(&db_path).expect("Open bench DB"));

    for &mode in &[
        PerformanceMode::Eco,
        PerformanceMode::Balanced,
        PerformanceMode::DeepDiagnostic,
    ] {
        let mode_name = match mode {
            PerformanceMode::Eco => "ECO",
            PerformanceMode::Balanced => "BALANCED",
            PerformanceMode::DeepDiagnostic => "DEEP",
        };

        let settings = AppSettings {
            mode,
            ..Default::default()
        };
        // Run with active intervals for this mode
        let intervals = mode.intervals();
        println!(
            "\n--- Mode: {} (Intervals: CPU/RAM/GPU={:?}, Temp={:?}, Disk/Proc={:?}, DB Flush={:?}) ---",
            mode_name,
            intervals.cpu_ram_gpu,
            intervals.temperatures,
            intervals.disk_and_processes,
            intervals.db_flush_batch
        );

        let channels = spawn_collector_worker(settings, Arc::clone(&store));

        let mut samples = Vec::new();
        let start = Instant::now();
        // Benchmark for 8 seconds per mode to capture multiple polling cycles
        let target_duration = Duration::from_secs(8);

        while start.elapsed() < target_duration {
            if let Ok(frame) = channels.frame_rx.recv_timeout(Duration::from_millis(500)) {
                samples.push(frame);
            }
        }

        let _ = channels.cmd_tx.send(CollectorCommand::Shutdown);
        if let Some(h) = channels.worker_handle {
            let _ = h.join();
        }

        println!("Captured {} frames in {:?}", samples.len(), start.elapsed());
        if !samples.is_empty() {
            let avg_app_cpu: f32 = samples
                .iter()
                .map(|s| s.self_overhead.app_cpu_pct)
                .sum::<f32>()
                / samples.len() as f32;
            let last_ws = samples.last().unwrap().self_overhead.app_working_set_mb;
            let last_priv = samples.last().unwrap().self_overhead.app_private_mb;
            let avg_poll_us: f64 = samples
                .iter()
                .map(|s| s.self_overhead.collection_duration_us as f64)
                .sum::<f64>()
                / samples.len() as f64;
            let total_writes = samples.last().unwrap().self_overhead.db_writes_total;
            let db_kb = samples.last().unwrap().self_overhead.db_size_kb;

            println!("  [Measured Results for {}]", mode_name);
            println!("  Frames collected       : {}", samples.len());
            println!("  App CPU overhead (avg) : {:.3} %", avg_app_cpu);
            println!("  App Working Set        : {:.2} MB", last_ws);
            println!("  App Private Commit     : {:.2} MB", last_priv);
            println!("  Telemetry Collection us: {:.1} μs (avg)", avg_poll_us);
            println!("  redb Flushes Total     : {}", total_writes);
            println!("  redb DB Size           : {} KB", db_kb);
        }
    }

    drop(store);
}
