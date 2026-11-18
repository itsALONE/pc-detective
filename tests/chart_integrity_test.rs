#[cfg(test)]
mod tests {
    use pc_detective_x::collectors::{GpuTelemetry, SelfResourceMetrics, TelemetryFrame};
    use pc_detective_x::windows::{SensorAvailability, SourcedMetric, SystemMemoryDetails};

    fn make_frame(ts_ms: i64, cpu: f32, gpu_util: Option<u32>) -> TelemetryFrame {
        TelemetryFrame {
            timestamp_unix_ms: ts_ms,
            uptime_secs: 1000,
            cpu_total_pct: cpu,
            cpu_per_core_pct: vec![cpu],
            cpu_frequency_mhz: 3000,
            cpu_temp_c: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "test",
            ),
            gpu: GpuTelemetry {
                model_name: "Test GPU".into(),
                utilization_pct: gpu_util
                    .map(|u| SourcedMetric::available(u, "test"))
                    .unwrap_or_else(|| {
                        SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "test")
                    }),
                temperature_c: SourcedMetric::unavailable(
                    SensorAvailability::UnsupportedByHardware,
                    "test",
                ),
                vram_used_mb: SourcedMetric::unavailable(
                    SensorAvailability::UnsupportedByHardware,
                    "test",
                ),
                dxgi_process_vram_mb: SourcedMetric::unavailable(
                    SensorAvailability::UnsupportedByHardware,
                    "test",
                ),
                vram_total_mb: SourcedMetric::unavailable(
                    SensorAvailability::UnsupportedByHardware,
                    "test",
                ),
                power_draw_w: SourcedMetric::unavailable(
                    SensorAvailability::UnsupportedByHardware,
                    "test",
                ),
                core_clock_mhz: SourcedMetric::unavailable(
                    SensorAvailability::UnsupportedByHardware,
                    "test",
                ),
            },
            memory: SystemMemoryDetails {
                total_physical_mb: 32768,
                available_physical_mb: 16384,
                in_use_physical_mb: 16384,
                commit_total_mb: SourcedMetric::available(20000, "test"),
                commit_limit_mb: SourcedMetric::available(40000, "test"),
                standby_cached_mb: SourcedMetric::available(5000, "test"),
                page_faults_per_sec: SourcedMetric::unavailable(
                    SensorAvailability::UnsupportedByHardware,
                    "test",
                ),
            },
            disk_total_read_mbps: 0.0,
            disk_total_write_mbps: 0.0,
            top_processes: Vec::new(),
            storage_health: Vec::new(),
            self_overhead: SelfResourceMetrics {
                app_cpu_pct: 0.1,
                app_working_set_mb: 100.0,
                app_private_mb: 50.0,
                db_size_kb: 100,
                db_writes_total: 10,
                collection_duration_us: 500,
                blackbox_records_total: 10,
                blackbox_session_records: 10,
                blackbox_session_start_ms: ts_ms,
                blackbox_last_sample_ms: ts_ms,
            },
        }
    }

    #[test]
    fn test_time_window_filtering() {
        // Create 100 frames spaced by 20 seconds = 2000 seconds (~33 minutes!)
        let t0 = 1_700_000_000_000i64;
        let mut frames = Vec::new();
        for i in 0..100 {
            frames.push(make_frame(
                t0 + (i * 20_000),
                10.0 + (i as f32 % 5.0),
                Some(20),
            ));
        }

        let latest_ts = frames.last().unwrap().timestamp_unix_ms;

        // 1-minute window: only frames within last 60 seconds (60_000 ms)
        let cutoff_1m = latest_ts - 60_000;
        let visible_1m: Vec<&TelemetryFrame> = frames
            .iter()
            .filter(|f| f.timestamp_unix_ms >= cutoff_1m)
            .collect();
        // At 20s per frame, 60s should have at most 4 frames (at T-60s, T-40s, T-20s, T-0s)
        assert!(visible_1m.len() <= 4);
        assert!(visible_1m.first().unwrap().timestamp_unix_ms >= cutoff_1m);

        // 5-minute window: only frames within last 300 seconds (300_000 ms)
        let cutoff_5m = latest_ts - 300_000;
        let visible_5m: Vec<&TelemetryFrame> = frames
            .iter()
            .filter(|f| f.timestamp_unix_ms >= cutoff_5m)
            .collect();
        // At 20s per frame, 300s has ~16 frames, NOT 100 frames (33 minutes)!
        assert!(visible_5m.len() <= 16);
        assert!(visible_5m.first().unwrap().timestamp_unix_ms >= cutoff_5m);

        // Span check: the span of visible_5m must be <= 300 seconds
        let span_sec = (visible_5m.last().unwrap().timestamp_unix_ms
            - visible_5m.first().unwrap().timestamp_unix_ms)
            / 1000;
        assert!(span_sec <= 300, "Span was {} seconds (> 300s)", span_sec);
    }

    #[test]
    fn test_gap_detection_and_discontinuous_segments() {
        let t0 = 1_700_000_000_000i64;
        // Sample 1 at 0s, Sample 2 at 2s, Sample 3 at 4s
        // GAP of 100s!
        // Sample 4 at 104s, Sample 5 at 106s
        // GPU unavailable at Sample 6 (108s)
        // Sample 7 at 110s
        let frames = vec![
            make_frame(t0, 10.0, Some(20)),
            make_frame(t0 + 2_000, 12.0, Some(22)),
            make_frame(t0 + 4_000, 14.0, Some(24)),
            // 100s gap
            make_frame(t0 + 104_000, 15.0, Some(25)),
            make_frame(t0 + 106_000, 16.0, Some(26)),
            make_frame(t0 + 108_000, 17.0, None), // GPU unavailable!
            make_frame(t0 + 110_000, 18.0, Some(28)),
        ];

        // Verify splitting: max expected gap is 6 seconds
        let max_gap_sec = 6.0;

        // Extract CPU segments: should split into 2 segments (before gap and after gap)
        let mut cpu_segments: Vec<Vec<[f64; 2]>> = Vec::new();
        let mut cur_seg = Vec::new();
        let mut prev_t = None;

        for f in &frames {
            let t = f.timestamp_unix_ms as f64 / 1000.0;
            if let Some(pt) = prev_t {
                if t - pt > max_gap_sec && !cur_seg.is_empty() {
                    cpu_segments.push(std::mem::take(&mut cur_seg));
                }
            }
            cur_seg.push([t, f.cpu_total_pct as f64]);
            prev_t = Some(t);
        }
        if !cur_seg.is_empty() {
            cpu_segments.push(cur_seg);
        }

        assert_eq!(
            cpu_segments.len(),
            2,
            "CPU segments should split into 2 across the 100s gap"
        );
        assert_eq!(cpu_segments[0].len(), 3);
        assert_eq!(cpu_segments[1].len(), 4);

        // Extract GPU segments: should split into 3 segments:
        // Segment 1: samples 1..3
        // (gap)
        // Segment 2: samples 4..5
        // (sample 6 missing GPU!)
        // Segment 3: sample 7
        let mut gpu_segments: Vec<Vec<[f64; 2]>> = Vec::new();
        let mut cur_gpu = Vec::new();
        let mut prev_gpu_t = None;

        for f in &frames {
            let t = f.timestamp_unix_ms as f64 / 1000.0;
            if let Some(u) = f.gpu.utilization_pct.value {
                if let Some(pt) = prev_gpu_t {
                    if t - pt > max_gap_sec && !cur_gpu.is_empty() {
                        gpu_segments.push(std::mem::take(&mut cur_gpu));
                    }
                }
                cur_gpu.push([t, u as f64]);
                prev_gpu_t = Some(t);
            } else {
                // Sensor unavailable: break line!
                if !cur_gpu.is_empty() {
                    gpu_segments.push(std::mem::take(&mut cur_gpu));
                }
                prev_gpu_t = None;
            }
        }
        if !cur_gpu.is_empty() {
            gpu_segments.push(cur_gpu);
        }

        assert_eq!(
            gpu_segments.len(),
            3,
            "GPU segments should split into 3 due to time gap AND unavailable sample"
        );
    }

    #[test]
    fn test_synchronized_timeline_bounds_and_event_filtering() {
        use pc_detective_x::ui::charts::compute_synchronized_time_bounds;

        // Simulate latest frame at 18:16:00 (1_700_000_960_000 ms)
        // Earliest frame at 18:15:00 (1_700_000_900_000 ms)
        let t_start = 1_700_000_900_000i64; // 18:15:00
        let t_end = 1_700_000_960_000i64; // 18:16:00
        let frames = vec![
            make_frame(t_start, 25.0, Some(50)),
            make_frame(t_start + 30_000, 30.0, Some(55)),
            make_frame(t_end, 28.0, Some(52)),
        ];

        // 1. Preset 15 Minutes (900 seconds)
        let (min_x, max_x) = compute_synchronized_time_bounds(&frames, Some(900));
        let expected_max = t_end as f64 / 1000.0;
        let expected_min = expected_max - 900.0;

        assert_eq!(max_x, expected_max);
        assert_eq!(min_x, expected_min);
        assert_eq!(max_x - min_x, 900.0);

        // 2. Event filtering:
        // Event A: from 17:00:00 (1_700_000_000_000 ms = 4560 seconds prior)
        let event_a_ts = 1_700_000_000_000_f64 / 1000.0;
        // Event B: incident at 18:15:30 (1_700_000_930_000 ms, within visible window)
        let event_b_ts = 1_700_000_930_000_f64 / 1000.0;

        let events = vec![(event_a_ts, 1001u32), (event_b_ts, 41u32)];

        let visible_incident_events: Vec<(f64, u32)> = events
            .into_iter()
            .filter(|&(t, _)| t >= min_x && t <= max_x)
            .collect();

        // Event A (17:00:00) MUST be excluded so CPU plot bounds do not stretch across hours
        assert_eq!(visible_incident_events.len(), 1);
        assert_eq!(visible_incident_events[0].1, 41);
        assert_eq!(visible_incident_events[0].0, event_b_ts);

        // 3. Preset All Available (None)
        let (all_min_x, all_max_x) = compute_synchronized_time_bounds(&frames, None);
        assert_eq!(all_min_x, t_start as f64 / 1000.0);
        assert_eq!(all_max_x, t_end as f64 / 1000.0);
        assert_eq!(all_max_x - all_min_x, 60.0);

        // 4. Empty frames fallback must provide non-zero duration
        let (empty_min_x, empty_max_x) = compute_synchronized_time_bounds(&[], Some(900));
        assert_eq!(empty_max_x - empty_min_x, 900.0);
    }
}
