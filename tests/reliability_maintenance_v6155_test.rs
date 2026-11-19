mod common;

use common::IsolatedDataDirGuard;
use crossbeam_channel::bounded;
use pc_detective_x::collectors::{
    GpuTelemetry, ProcessLeakAssessment, ProcessTelemetry, SelfResourceMetrics, TelemetryFrame,
    TrackedGameIdentity,
};
use pc_detective_x::diagnostics::game_perf::{
    correlate_episodes_with_telemetry_and_events, filter_focused_gameplay_samples,
    push_bounded_live_frame, send_live_capture_event_bounded, summarize_frames_with_thresholds,
    summarize_telemetry_slice, FocusTimeline, FrameSample, FrameSpikeThresholds, GameFocusState,
    GameSession, GameTelemetryAggregates, LiveCaptureEvent, LiveCaptureState,
    LivePresentMonCaptureHandle, StreamingFrameAggregator, StutterClassification, StutterEpisode,
    StutterEpisodeKind, StutterSeverity,
};
use pc_detective_x::diagnostics::stutter_evidence::{
    build_session_stutter_diagnosis_summary, DiagnosticCandidateCategory, EvidenceStrength,
};
use pc_detective_x::storage::game_sessions::{
    AsyncCheckpointWriteOutcome, GameSessionStore, RetentionPolicy, SavedSessionStatus,
};
use pc_detective_x::ui::screens_game::{compact_session_telemetry_frame, GameDetectiveState};
use pc_detective_x::windows::{
    SensorAvailability, SourcedMetric, StorageSmartHealth, SystemMemoryDetails,
};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn test_identity() -> TrackedGameIdentity {
    TrackedGameIdentity {
        pid: 29096,
        name: "ROB RUN.exe".to_owned(),
        start_time_secs: 1_795_078_015,
        exe_path: r"C:\Games\RobRun\ROB RUN.exe".to_owned(),
    }
}

fn make_frame(time_s: f64, frame_time_ms: f64, focus_state: GameFocusState) -> FrameSample {
    FrameSample {
        time_s,
        frame_time_ms,
        fps: if frame_time_ms > 0.0 {
            1000.0 / frame_time_ms
        } else {
            0.0
        },
        display_latency_ms: Some(frame_time_ms + 1.2),
        gpu_active_ms: Some(frame_time_ms * 0.7),
        dropped: Some(false),
        application: "ROB RUN.exe".to_owned(),
        process_id: Some(29096),
        present_mode: Some("Hardware: Independent Flip".to_owned()),
        swap_chain_address: Some("0x00007FF812340000".to_owned()),
        displayed_time_ms: Some(frame_time_ms),
        focus_state,
    }
}

fn make_rich_telemetry(
    ts_ms: i64,
    game_id: &TrackedGameIdentity,
    high_ram_pressure: bool,
) -> TelemetryFrame {
    let mut procs = Vec::with_capacity(35);
    procs.push(ProcessTelemetry {
        pid: game_id.pid,
        name: game_id.name.clone(),
        start_time_secs: game_id.start_time_secs,
        exe_path: game_id.exe_path.clone(),
        cpu_pct: 28.5,
        working_set_mb: if high_ram_pressure { 8_400 } else { 4_096 },
        private_bytes_mb: SourcedMetric::available(
            if high_ram_pressure { 10_200 } else { 6_200 },
            "Win32",
        ),
        disk_read_kbps: 120,
        disk_write_kbps: 16,
        growth_rate_mb_per_min: 0.2,
        r_squared: 0.1,
        sample_count: 10,
        observation_duration_mins: 1.0,
        leak_assessment: ProcessLeakAssessment::Stable,
    });
    for p in 1..35_u32 {
        let ws = if p <= 4 {
            // 4 external processes >= 1024 MB (including external RAM leader p=1 @ 3400 MB)
            3_600 - (p as u64 * 200)
        } else {
            950_u64.saturating_sub(p as u64 * 12)
        };
        let cpu = if p == 18 { 37.5 } else { (p % 6) as f32 * 0.6 };
        procs.push(ProcessTelemetry {
            pid: 5000 + p,
            name: format!("background_helper_{p}.exe"),
            start_time_secs: 1_795_000_000 + p as u64,
            exe_path: format!(r"C:\Program Files\VendorApp_{p}\helper_{p}.exe"),
            cpu_pct: cpu,
            working_set_mb: ws,
            private_bytes_mb: SourcedMetric::available(ws + 120, "Win32"),
            disk_read_kbps: 10,
            disk_write_kbps: 5,
            growth_rate_mb_per_min: 0.0,
            r_squared: 0.0,
            sample_count: 10,
            observation_duration_mins: 1.0,
            leak_assessment: ProcessLeakAssessment::Stable,
        });
    }
    let drives: Vec<StorageSmartHealth> = (0..4_u32)
        .map(|d| StorageSmartHealth {
            drive_index: d,
            model: format!("NVMe SSD Drive Model {d}"),
            serial_redacted: format!("VOL-{d}"),
            capacity_gb: 1000,
            used_gb: 520,
            available_gb: 480,
            temperature_c: SourcedMetric::available(39 + d as i32, "SMART"),
            remaining_life_pct: SourcedMetric::available(99, "SMART"),
            predicted_failure: SourcedMetric::available(false, "SMART"),
            unsafe_shutdowns: SourcedMetric::available(2, "SMART"),
            media_errors: SourcedMetric::available(0, "SMART"),
        })
        .collect();

    let (avail_mb, in_use_mb, commit_total, pf) = if high_ram_pressure {
        (
            900_u64,
            31_868_u64,
            52_500_u64,
            SourcedMetric::available(160.0, "PDH"),
        )
    } else {
        (
            14_000_u64,
            18_768_u64,
            21_500_u64,
            SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "Unavailable"),
        )
    };

    TelemetryFrame {
        timestamp_unix_ms: ts_ms,
        uptime_secs: 5400,
        cpu_total_pct: 34.0,
        cpu_per_core_pct: vec![32.0; 16],
        cpu_frequency_mhz: 4850,
        cpu_temp_c: SourcedMetric::unavailable(
            SensorAvailability::KernelDriverRequired,
            "Unavailable",
        ),
        gpu: GpuTelemetry {
            model_name: "NVIDIA GeForce RTX 4070 Ti SUPER".to_owned(),
            utilization_pct: SourcedMetric::available(62, "NVML"),
            temperature_c: SourcedMetric::available(49, "NVML"),
            vram_used_mb: SourcedMetric::available(5400, "NVML"),
            dxgi_process_vram_mb: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "Unavailable",
            ),
            vram_total_mb: SourcedMetric::available(16376, "NVML"),
            power_draw_w: SourcedMetric::available(165.0, "NVML"),
            core_clock_mhz: SourcedMetric::available(2820, "NVML"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32_768,
            available_physical_mb: avail_mb,
            in_use_physical_mb: in_use_mb,
            standby_cached_mb: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "Unavailable",
            ),
            commit_total_mb: SourcedMetric::available(commit_total, "Win32"),
            commit_limit_mb: SourcedMetric::available(56_000, "Win32"),
            page_faults_per_sec: pf,
        },
        disk_total_read_mbps: 12.0,
        disk_total_write_mbps: 3.0,
        top_processes: procs,
        storage_health: drives,
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.2,
            app_working_set_mb: 340.0,
            app_private_mb: 360.0,
            db_size_kb: 8748,
            db_writes_total: 10,
            collection_duration_us: 1500,
            blackbox_records_total: 100,
            blackbox_session_records: 50,
            blackbox_session_start_ms: ts_ms,
            blackbox_last_sample_ms: ts_ms,
        },
    }
}

#[test]
fn test_v6155_presentmon_full_queue_stop_no_deadlock() {
    let target = test_identity();
    let (tx, rx) = bounded::<LiveCaptureEvent>(8);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let dropped_batches = Arc::new(AtomicU64::new(0));
    let dropped_frames = Arc::new(AtomicU64::new(0));

    let sf = Arc::clone(&stop_flag);
    let db = Arc::clone(&dropped_batches);
    let df = Arc::clone(&dropped_frames);
    let worker = std::thread::spawn(move || {
        for batch_idx in 0..400_u64 {
            if sf.load(Ordering::Acquire) {
                break;
            }
            let samples = vec![
                make_frame(batch_idx as f64 * 0.01, 5.5, GameFocusState::Foreground),
                make_frame(
                    batch_idx as f64 * 0.01 + 0.005,
                    5.5,
                    GameFocusState::Foreground,
                ),
            ];
            let ev = LiveCaptureEvent::FramesBatch {
                samples,
                has_dropped_column: true,
                distinct_swap_chains: 1,
                secondary_swapchain_filtered: 0,
                batch_received_unix_ms: 1_795_092_200_000,
            };
            let _ = send_live_capture_event_bounded(&tx, ev, &sf, &db, &df);
        }
    });

    // Wait briefly until the bounded queue saturates and explicit drop counter advances
    let deadline = Instant::now() + Duration::from_secs(2);
    while dropped_batches.load(Ordering::Relaxed) == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        dropped_batches.load(Ordering::Relaxed) > 0,
        "saturated bounded queue must explicitly record dropped batches"
    );

    let mut handle = LivePresentMonCaptureHandle::from_parts_for_test(
        target,
        1_795_092_200_000,
        Arc::clone(&stop_flag),
        Arc::clone(&dropped_batches),
        Arc::clone(&dropped_frames),
        None,
        Some(worker),
        rx,
    );

    let t0 = Instant::now();
    let drained = handle.stop_and_drain();
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "stop_and_drain deadlocked or took too long: {elapsed:?}"
    );
    assert!(
        !drained.is_empty(),
        "queued batches must be drained cleanly on stop"
    );
    let (db_cnt, df_cnt) = handle.dropped_event_counts();
    assert!(db_cnt > 0 && df_cnt >= db_cnt * 2);
}

#[test]
fn test_v6155_presentmon_receiver_drop_and_repeated_start_stop() {
    let total_t0 = Instant::now();
    for cycle in 0..5_u64 {
        let (tx, rx) = bounded::<LiveCaptureEvent>(8);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let db = Arc::new(AtomicU64::new(0));
        let df = Arc::new(AtomicU64::new(0));

        let sf = Arc::clone(&stop_flag);
        let db_w = Arc::clone(&db);
        let df_w = Arc::clone(&df);
        let worker = std::thread::spawn(move || {
            for i in 0..2_000_u64 {
                if sf.load(Ordering::Acquire) {
                    break;
                }
                let ev = LiveCaptureEvent::FramesBatch {
                    samples: vec![make_frame(
                        (i as f64) * 0.005,
                        5.2,
                        GameFocusState::Foreground,
                    )],
                    has_dropped_column: true,
                    distinct_swap_chains: 1,
                    secondary_swapchain_filtered: 0,
                    batch_received_unix_ms: 1_795_092_200_000 + (cycle * 1_000) as i64,
                };
                if !send_live_capture_event_bounded(&tx, ev, &sf, &db_w, &df_w)
                    && sf.load(Ordering::Acquire)
                {
                    break;
                }
            }
        });

        if cycle % 2 == 0 {
            // Simulate abrupt receiver drop before stop
            drop(rx);
            std::thread::sleep(Duration::from_millis(20));
            stop_flag.store(true, Ordering::SeqCst);
            let join_t0 = Instant::now();
            worker.join().expect("worker exit on rx drop");
            assert!(
                join_t0.elapsed() < Duration::from_secs(1),
                "cycle {cycle} hung on receiver drop"
            );
        } else {
            let mut handle = LivePresentMonCaptureHandle::from_parts_for_test(
                test_identity(),
                1_795_092_200_000,
                Arc::clone(&stop_flag),
                db,
                df,
                None,
                Some(worker),
                rx,
            );
            std::thread::sleep(Duration::from_millis(15));
            let t0 = Instant::now();
            handle.stop();
            assert!(
                t0.elapsed() < Duration::from_secs(1),
                "cycle {cycle} stop hung"
            );
        }
    }
    assert!(
        total_t0.elapsed() < Duration::from_secs(3),
        "5 start/stop cycles took {:?}",
        total_t0.elapsed()
    );
}

#[test]
fn test_v6155_presentmon_unexpected_child_exit_and_drain() {
    let (tx, rx) = bounded::<LiveCaptureEvent>(32);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let db = Arc::new(AtomicU64::new(0));
    let df = Arc::new(AtomicU64::new(0));

    let worker = std::thread::spawn(move || {
        for b in 0..3_usize {
            let _ = tx.try_send(LiveCaptureEvent::FramesBatch {
                samples: vec![make_frame(b as f64 * 0.01, 6.0, GameFocusState::Foreground)],
                has_dropped_column: true,
                distinct_swap_chains: 1,
                secondary_swapchain_filtered: 0,
                batch_received_unix_ms: 1_795_092_200_000,
            });
        }
        let _ = tx.try_send(LiveCaptureEvent::ProcessExited {
            final_state: LiveCaptureState::Error,
            detail: "Simulated EOF".to_owned(),
            stderr_tail: String::new(),
        });
    });

    let mut handle = LivePresentMonCaptureHandle::from_parts_for_test(
        test_identity(),
        1_795_092_200_000,
        stop_flag,
        db,
        df,
        None,
        Some(worker),
        rx,
    );

    let t0 = Instant::now();
    std::thread::sleep(Duration::from_millis(20));
    let drained = handle.stop_and_drain();
    assert!(t0.elapsed() < Duration::from_secs(1));
    assert_eq!(drained.len(), 4);
    assert!(matches!(
        drained.last(),
        Some(LiveCaptureEvent::ProcessExited { .. })
    ));
}

#[test]
fn test_v6155_focus_pre_transition_staging_after_ring_eviction() {
    let id = test_identity();
    let base_ms = 1_795_092_200_000_i64;
    let thresholds = FrameSpikeThresholds::default();
    let mut gd = GameDetectiveState {
        live_capture_started_unix_ms: Some(base_ms),
        ..Default::default()
    };
    gd.focus_timeline.reset_for_identity(Some(id.clone()), 1.5);
    gd.focus_timeline.set_capture_anchor_unix_ms(base_ms);
    gd.focus_timeline
        .observe_foreground_pid(&id, true, Some(id.pid), base_ms, Some(base_ms));

    // Feed 36,200 smooth foreground frames (t = 0.0 .. 181.0s) so live_frames (36,000 cap) evicts!
    let mut idx = 0_usize;
    while idx < 36_200 {
        let end = (idx + 200).min(36_200);
        let mut batch: Vec<FrameSample> = (idx..end)
            .map(|i| make_frame(i as f64 * 0.005, 5.0, GameFocusState::Foreground))
            .collect();
        gd.push_live_batch_to_aggregators(&mut batch, true, thresholds);
        for s in batch {
            push_bounded_live_frame(&mut gd.live_frames, s);
        }
        idx = end;
    }

    assert!(
        gd.full_aggregator.frame_count() > gd.live_frames.len(),
        "ring must have evicted"
    );

    // Inject severe 80ms hitch batch right before Alt+Tab (t = 181.10s .. 181.35s) BEFORE Background event arrives
    let mut hitch_batch: Vec<FrameSample> = (0..10)
        .map(|k| {
            make_frame(
                181.10 + (k as f64) * 0.025,
                80.0,
                GameFocusState::Foreground,
            )
        })
        .collect();
    gd.push_live_batch_to_aggregators(&mut hitch_batch, true, thresholds);
    for s in hitch_batch {
        push_bounded_live_frame(&mut gd.live_frames, s);
    }

    // Alt+Tab to external window at t = 181.40s (so 181.10..181.35s falls inside 0.5s pre-transition window!)
    let alt_tab_ms = base_ms + 181_400;
    gd.focus_timeline
        .observe_foreground_pid(&id, true, Some(9999), alt_tab_ms, Some(base_ms));

    // Advance background frames past 183.0s so staged frames mature beyond FOCUSED_STAGING_HOLD_S (0.65s)
    let mut bg_batch: Vec<FrameSample> = (0..120)
        .map(|k| make_frame(181.45 + (k as f64) * 0.02, 33.0, GameFocusState::Foreground))
        .collect();
    gd.push_live_batch_to_aggregators(&mut bg_batch, true, thresholds);
    for s in bg_batch {
        push_bounded_live_frame(&mut gd.live_frames, s);
    }

    gd.flush_mature_focused_staging(thresholds, true);
    gd.recompute_live_summaries_now(thresholds, base_ms + 184_000);

    let focused = gd
        .focused_summary_cache
        .as_ref()
        .expect("focused summary present");
    assert_eq!(
        focused.stutter_episode_count, 0,
        "pre-transition 80ms spikes before Alt+Tab must never contaminate focused_aggregator after ring eviction"
    );
    assert!(
        focused.transition_frames_excluded >= 10,
        "pre-transition hitch frames must be counted under transition_frames_excluded, got {}",
        focused.transition_frames_excluded
    );
    assert!(
        focused.avg_fps > 185.0,
        "focused avg FPS should stay ~200 FPS cleanly, got {:.1}",
        focused.avg_fps
    );
}

#[test]
fn test_v6155_focus_unknown_excluded_when_tracked_but_csv_fallback_preserved() {
    let id = test_identity();
    let base_ms = 1_795_092_200_000_i64;
    let mut tl = FocusTimeline::new_for_identity(id.clone(), 1.0);
    tl.set_capture_anchor_unix_ms(base_ms);

    // 0s..3s Foreground -> 3s..7s Unknown (None / UAC/lock-screen) -> 7s..12s Foreground
    tl.observe_foreground_pid(&id, true, Some(id.pid), base_ms, Some(base_ms));
    tl.observe_foreground_pid(&id, true, None, base_ms + 3_000, Some(base_ms));
    tl.observe_foreground_pid(&id, true, Some(id.pid), base_ms + 7_000, Some(base_ms));

    let mut samples: Vec<FrameSample> = (0..1_200)
        .map(|i| {
            let t = i as f64 * 0.01;
            let ft = if (4.0..=5.0).contains(&t) { 120.0 } else { 5.0 };
            make_frame(t, ft, GameFocusState::Unknown)
        })
        .collect();
    tl.annotate_samples(&mut samples);

    let filtered = filter_focused_gameplay_samples(&samples, Some(&tl), None);
    assert!(
        filtered.unknown_focus_frames > 0,
        "UAC/lock-screen Unknown frames must be excluded rather than treated as Foreground"
    );
    assert!(filtered.excluded_unknown_time_s > 2.5);
    assert!(
        filtered
            .kept_samples
            .iter()
            .all(|s| s.frame_time_ms < 20.0 && s.focus_state == GameFocusState::Foreground),
        "120ms spike during Unknown focus window must NOT pollute Focused Gameplay"
    );

    // Offline CSV without any FocusTimeline must retain Unknown fallback cleanly
    let offline_samples: Vec<FrameSample> = (0..100)
        .map(|i| make_frame(i as f64 * 0.01, 8.0, GameFocusState::Unknown))
        .collect();
    let csv_fallback = filter_focused_gameplay_samples(&offline_samples, None, None);
    assert_eq!(csv_fallback.kept_samples.len(), 100);
    assert_eq!(csv_fallback.unknown_focus_frames, 100);
    assert_eq!(csv_fallback.excluded_unknown_time_s, 0.0);
}

#[test]
fn test_v6155_session_compaction_preserves_correlation_and_shrinks_pcdxs() {
    let _guard = IsolatedDataDirGuard::new("v6155_compaction");
    let id = test_identity();
    let base_ms = 1_795_092_200_000_i64;
    let rich = make_rich_telemetry(base_ms, &id, false);
    let compact = compact_session_telemetry_frame(&rich, Some(&id));

    assert!(compact.storage_health.is_empty());
    assert!(
        compact.top_processes.len() < rich.top_processes.len(),
        "compacted process count {} should be far smaller than {}",
        compact.top_processes.len(),
        rich.top_processes.len()
    );

    let raw_slice = summarize_telemetry_slice(&[&rich], &id).expect("raw slice");
    let cmp_slice = summarize_telemetry_slice(&[&compact], &id).expect("compact slice");
    assert_eq!(
        cmp_slice.external_ram_leader_pid,
        raw_slice.external_ram_leader_pid
    );
    assert_eq!(
        cmp_slice.external_ram_leader_ws_mb,
        raw_slice.external_ram_leader_ws_mb
    );
    assert_eq!(
        cmp_slice.external_cpu_leader_pid,
        raw_slice.external_cpu_leader_pid
    );
    assert_eq!(
        cmp_slice.competing_process_count_mem, 4,
        "all 4 heavy >=1024MB processes must remain counted"
    );
    assert_eq!(cmp_slice.gpu_util_pct, raw_slice.gpu_util_pct);

    // Measure serialized .pcdxs compactness and round-trip store integrity
    let mut gd = GameDetectiveState {
        active_session: Some(GameSession::start(id.clone(), base_ms)),
        ..Default::default()
    };
    for i in 0..1_200_i64 {
        let tf = make_rich_telemetry(base_ms + i * 2_000, &id, false);
        gd.record_telemetry_frame(&tf);
    }
    let rec = gd
        .build_persist_record_with_mode(
            SavedSessionStatus::Completed,
            base_ms + 2_400_000,
            &[],
            &[],
            None,
            false,
            None,
            true,
            true,
        )
        .expect("persist record");
    let store_dir = std::env::temp_dir().join(format!(
        "pcdx_v6155_cmp_{}_{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let policy = RetentionPolicy::default();
    let mut store = GameSessionStore::open(&store_dir, policy, base_ms).unwrap();
    let sid = rec.summary.session_id.clone();

    // Exercise off-thread async encode/write + GUI manifest commit + reload round-trip
    let outcome = GameSessionStore::encode_and_write_checkpoint_off_thread(
        store.root_dir(),
        rec,
        Vec::new(),
        0,
        0,
        policy,
    );
    let summary = match outcome {
        AsyncCheckpointWriteOutcome::Written { summary, .. } => *summary,
        other => panic!("expected Written outcome, got {other:?}"),
    };
    assert!(
        summary.file_size_bytes < 8 * 1024 * 1024,
        "compacted 1,200-frame .pcdxs should stay well under 8 MiB (was ~24 MiB), got {} bytes",
        summary.file_size_bytes
    );
    assert!(store.commit_prewritten_checkpoint(summary, &[]));
    let loaded = store.load_session(&sid).expect("reload committed .pcdxs");
    assert_eq!(loaded.summary.status, SavedSessionStatus::Completed);
    let _ = std::fs::remove_dir_all(&store_dir);
}

#[test]
fn test_v6155_recompute_no_250ms_storm_and_cached_median_accuracy() {
    let thresholds = FrameSpikeThresholds::default();
    let mut pre_samples = Vec::with_capacity(100_000);
    for i in 0..100_000_usize {
        let ft = if i % 499 == 250 {
            92.5
        } else if i % 10 == 0 {
            11.2
        } else {
            5.0 + (i % 5) as f64 * 0.25
        };
        pre_samples.push(make_frame(i as f64 * 0.005, ft, GameFocusState::Foreground));
    }

    let mut agg = StreamingFrameAggregator::new();
    for s in &pre_samples {
        agg.push(s, true, thresholds);
    }
    let agg_sum = agg.summary(thresholds);
    let full_sum = summarize_frames_with_thresholds(&pre_samples, true, thresholds);
    assert_eq!(
        agg_sum.stutter_episode_count, full_sum.stutter_episode_count,
        "cached 64-frame P50 must detect exact same episode count"
    );
    assert!((agg_sum.avg_fps - full_sum.avg_fps).abs() < 0.05);
    assert!(
        (agg_sum.low_1_pct_fps.unwrap() - full_sum.low_1_pct_fps.unwrap()).abs() < 2.0,
        "1% low accuracy preserved: {} vs {}",
        agg_sum.low_1_pct_fps.unwrap(),
        full_sum.low_1_pct_fps.unwrap()
    );

    // Over evicted 36,000-frame ring, repeated recompute_live_summaries_now calls must trigger finalize at most once
    let base_ms = 1_795_092_200_000_i64;
    let mut gd = GameDetectiveState {
        live_capture_started_unix_ms: Some(base_ms),
        live_frames: VecDeque::with_capacity(36_000),
        ..Default::default()
    };
    for (idx, s) in pre_samples.iter().enumerate() {
        gd.full_aggregator.push(s, true, thresholds);
        gd.focused_aggregator.push(s, true, thresholds);
        if idx >= 100_000 - 36_000 {
            gd.live_frames.push_back(s.clone());
        }
    }

    let mut finalize_triggers = 0_usize;
    for tick in 0..20_i64 {
        gd.needs_finalize_current = false;
        gd.recompute_live_summaries_now(thresholds, base_ms + 500_000 + tick * 500);
        if gd.needs_finalize_current {
            finalize_triggers += 1;
        }
    }
    assert_eq!(
        finalize_triggers, 1,
        "existing episodes must not re-trigger needs_finalize_current on every recompute tick"
    );
    if let pc_detective_x::diagnostics::game_perf::FrameCaptureStatus::Available {
        samples, ..
    } = &gd.frame_capture
    {
        assert!(
            samples.len() <= 2_400,
            "evicted live plot slice must stay bounded <= 2400 samples, got {}",
            samples.len()
        );
    } else {
        panic!("expected FrameCaptureStatus::Available");
    }
}

#[test]
fn test_v6155_recommended_next_investigation_matches_dominant_and_avoids_false_safe_mode() {
    let id = test_identity();
    let anchor_ms = 1_795_092_200_000_i64;

    // Part A: Episode #0 has normal hardware margins (UnknownUndetermined), while Episodes #1..#3
    // have corroborated PhysicalRamAndCommitPressure -> summary recommendation MUST reflect RAM!
    let episodes: Vec<StutterEpisode> = (0..4_usize)
        .map(|i| {
            let start = 10.0 + (i as f64) * 30.0;
            StutterEpisode {
                episode_id: i + 1,
                start_time_s: start,
                end_time_s: start + 0.5,
                duration_ms: 500.0,
                local_baseline_ms: 5.5,
                local_baseline_fps: 181.8,
                peak_frame_time_ms: 95.0,
                min_fps_during_episode: 10.5,
                slow_frame_count: 5,
                verified_dropped_frames: 0,
                kind: StutterEpisodeKind::FrameTimeCluster,
                severity: StutterSeverity::Severe,
                drop_ratio_pct: 50.0,
                focus_state: GameFocusState::Foreground,
                classification: StutterClassification::ConfirmedFocusedGameplayStutter,
            }
        })
        .collect();

    let calm_telemetry = |ts_ms: i64, high_ram_pressure: bool| -> TelemetryFrame {
        let mut f = make_rich_telemetry(ts_ms, &id, high_ram_pressure);
        f.top_processes.retain(|p| p.pid == id.pid);
        f
    };

    let mut telemetry = Vec::new();
    for i in 0..4_usize {
        let mid_ms = anchor_ms + ((10.25 + (i as f64) * 30.0) * 1000.0) as i64;
        let high_ram = i > 0; // Ep #0 normal margins; Ep #1..#3 RAM+Commit pressure
        telemetry.push(calm_telemetry(mid_ms - 5_000, false));
        telemetry.push(calm_telemetry(mid_ms - 100, high_ram));
        telemetry.push(calm_telemetry(mid_ms + 100, high_ram));
        telemetry.push(calm_telemetry(mid_ms + 5_000, false));
    }
    telemetry.sort_by_key(|f| f.timestamp_unix_ms);

    let mut frame_sum = summarize_frames_with_thresholds(
        &[
            make_frame(0.0, 5.5, GameFocusState::Foreground),
            make_frame(10.0, 95.0, GameFocusState::Foreground),
        ],
        true,
        FrameSpikeThresholds::default(),
    );
    frame_sum.frame_count = 120;
    let correlated = correlate_episodes_with_telemetry_and_events(
        &episodes,
        &telemetry,
        &[],
        Some(anchor_ms),
        &id,
        false,
    );
    assert_eq!(
        correlated[0].evidence.as_ref().unwrap().primary_category,
        DiagnosticCandidateCategory::UnknownUndetermined
    );
    assert_eq!(
        correlated[1].evidence.as_ref().unwrap().primary_category,
        DiagnosticCandidateCategory::PhysicalRamAndCommitPressure
    );
    let hw = GameTelemetryAggregates::from_telemetry_frames(&telemetry);
    let diag_a = build_session_stutter_diagnosis_summary(&frame_sum, &correlated, &hw, false);
    assert_eq!(
        diag_a.dominant_correlation_category,
        DiagnosticCandidateCategory::PhysicalRamAndCommitPressure
    );
    assert!(
        diag_a.dominant_evidence_strength >= EvidenceStrength::Moderate,
        "expected supported RAM correlation, got {:?}",
        diag_a.dominant_evidence_strength
    );
    assert!(
        diag_a
            .recommended_next_investigation
            .en
            .contains("high-memory background processes"),
        "recommendation must come from dominant PhysicalRamAndCommitPressure, got: {}",
        diag_a.recommended_next_investigation.en
    );

    // Part B: 100% synchronized GPU/RAM telemetry within normal margins across all episodes ->
    // MUST NOT tell the user to check if Safe Mode hid GPU/memory sensors!
    let normal_telemetry: Vec<TelemetryFrame> = (0..4_usize)
        .flat_map(|i| {
            let mid_ms = anchor_ms + ((10.25 + (i as f64) * 30.0) * 1000.0) as i64;
            [
                calm_telemetry(mid_ms - 5_000, false),
                calm_telemetry(mid_ms - 100, false),
                calm_telemetry(mid_ms + 100, false),
                calm_telemetry(mid_ms + 5_000, false),
            ]
        })
        .collect();
    let corr_normal = correlate_episodes_with_telemetry_and_events(
        &episodes,
        &normal_telemetry,
        &[],
        Some(anchor_ms),
        &id,
        false,
    );
    let hw_normal = GameTelemetryAggregates::from_telemetry_frames(&normal_telemetry);
    let mut sum_4 = frame_sum.clone();
    sum_4.stutter_episode_count = 4;
    let diag_b = build_session_stutter_diagnosis_summary(&sum_4, &corr_normal, &hw_normal, false);
    assert_eq!(
        diag_b.dominant_correlation_category,
        DiagnosticCandidateCategory::UnknownUndetermined
    );
    assert!(
        !diag_b
            .recommended_next_investigation
            .en
            .contains("Safe Mode"),
        "false Safe Mode advice when GPU+RAM sensors are 100% present: {}",
        diag_b.recommended_next_investigation.en
    );
    assert!(
        !corr_normal[0]
            .evidence
            .as_ref()
            .unwrap()
            .safe_next_step
            .en
            .contains("Safe Mode"),
        "episode safe_next_step must not claim Safe Mode when sensors are observed: {}",
        corr_normal[0].evidence.as_ref().unwrap().safe_next_step.en
    );
}
