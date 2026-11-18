#[cfg(test)]
mod tests {
    use pc_detective_x::diagnostics::compute_ols_slope_and_r2;
    #[test]
    fn test_monotonic_memory_leak_detection() {
        // 50 MB/min steady leak over 6 minutes
        let samples = vec![
            (0.0, 500.0),
            (1.0, 550.0),
            (2.0, 600.0),
            (3.0, 650.0),
            (4.0, 700.0),
            (5.0, 750.0),
        ];
        let (slope, r2) = compute_ols_slope_and_r2(&samples);
        assert!((slope - 50.0).abs() < 1e-5);
        assert!(r2 > 0.999);
    }

    #[test]
    fn test_stable_process_not_flagged_as_leak() {
        let samples = vec![
            (0.0, 1200.0),
            (1.0, 1202.0),
            (2.0, 1199.0),
            (3.0, 1201.0),
            (4.0, 1200.0),
            (5.0, 1200.5),
        ];
        let (slope, _r2) = compute_ols_slope_and_r2(&samples);
        assert!(slope.abs() < 1.0);
    }

    #[test]
    fn test_reliable_memory_leak_detection_categories() {
        use pc_detective_x::collectors::{evaluate_leak_suspicion, ProcessLeakAssessment};

        // Case 1: Short allocation burst during startup (5 samples over 10 seconds)
        // High slope and high R² must NOT trigger a leak warning because observation duration is insufficient.
        let burst = evaluate_leak_suspicion(5, 0.16, 50.0, 0.99);
        assert_eq!(
            burst,
            ProcessLeakAssessment::InsufficientEvidence,
            "5-sample short burst must be InsufficientEvidence"
        );

        // Case 2: 10 samples over 2.5 minutes (< 3.0 min threshold)
        let early = evaluate_leak_suspicion(10, 2.5, 30.0, 0.95);
        assert_eq!(
            early,
            ProcessLeakAssessment::InsufficientEvidence,
            "< 3.0 min monitoring must be InsufficientEvidence"
        );

        // Case 3: Transient warming / project load (15 samples over 5 minutes)
        // Observation duration is between 3 and 8 minutes -> SuspectedGrowth
        let warming = evaluate_leak_suspicion(15, 5.0, 20.0, 0.85);
        assert_eq!(
            warming,
            ProcessLeakAssessment::SuspectedGrowth,
            "5-min warming growth must be SuspectedGrowth (transient), not confirmed leak"
        );

        // Case 4: Sustained monotonic growth (25 samples over 12 minutes, positive slope, high R²)
        let sustained = evaluate_leak_suspicion(25, 12.0, 25.0, 0.92);
        assert_eq!(
            sustained,
            ProcessLeakAssessment::SustainedGrowth,
            "12-min linear growth >= 15 MB/min with R² >= 0.85 must be SustainedGrowth"
        );

        // Case 5: Stable process (low slope, fluctuating R²)
        let stable = evaluate_leak_suspicion(30, 15.0, 0.5, 0.20);
        assert_eq!(
            stable,
            ProcessLeakAssessment::Stable,
            "Stable memory usage must be Stable"
        );
    }

    #[test]
    fn test_simulation_advancing_more_than_10_minutes_in_all_three_modes() {
        use pc_detective_x::collectors::{
            assess_process_memory_trend, record_process_memory_sample, ProcessLeakAssessment,
            MAX_PROCESS_MEMORY_SAMPLES, PROCESS_MEMORY_RETENTION_MINS,
        };
        use pc_detective_x::settings::PerformanceMode;

        // Verify actual disk_and_processes intervals for ECO, BALANCED, and DEEP modes.
        let eco_dt = PerformanceMode::Eco
            .intervals()
            .disk_and_processes
            .as_secs_f64();
        let bal_dt = PerformanceMode::Balanced
            .intervals()
            .disk_and_processes
            .as_secs_f64();
        let deep_dt = PerformanceMode::DeepDiagnostic
            .intervals()
            .disk_and_processes
            .as_secs_f64();
        assert_eq!(eco_dt, 12.0);
        assert_eq!(bal_dt, 5.0);
        assert_eq!(deep_dt, 2.0);

        // Cover all three built-in modes plus 1.0s (DEEP CPU/RAM rate) and 0.5s custom rate.
        let modes = [
            ("ECO", eco_dt),
            ("BALANCED", bal_dt),
            ("DEEP", deep_dt),
            ("DEEP-1s", 1.0),
            ("CUSTOM-500ms", 0.5),
        ];

        for (mode_name, dt_secs) in modes {
            let dt_min = dt_secs / 60.0;
            let total_duration_min = 12.0; // Advance simulated time for 12 minutes (> 10 min)

            // -----------------------------------------------------------------
            // SCENARIO 1: Sustained Growth with non-monotonic GC/free drops
            // Verifies 8-minute SustainedGrowth is reachable in every mode and
            // does NOT require strictly monotonic sample-by-sample growth.
            // -----------------------------------------------------------------
            let mut sustained_history: Vec<(f64, f64)> = Vec::new();
            let mut t = 0.0_f64;
            let mut sample_idx = 0usize;

            while t <= total_duration_min + 1e-6 {
                // Base leak: +20 MB/min with periodic -12 MB GC drops & oscillation
                let mut mem = 200.0 + 20.0 * t + (t * 1.7).sin() * 4.0;
                if sample_idx.is_multiple_of(6) && sample_idx > 0 {
                    mem -= 12.0;
                }
                record_process_memory_sample(
                    &mut sustained_history,
                    t,
                    mem,
                    PROCESS_MEMORY_RETENTION_MINS,
                    MAX_PROCESS_MEMORY_SAMPLES,
                );
                t += dt_min;
                sample_idx += 1;
            }

            let span_mins =
                sustained_history.last().unwrap().0 - sustained_history.first().unwrap().0;
            assert!(
                span_mins >= 11.9,
                "{}: Retained duration must cover 12 minutes (got {:.2} min)",
                mode_name,
                span_mins
            );
            assert!(
                sustained_history.len() <= MAX_PROCESS_MEMORY_SAMPLES,
                "{}: Sample count {} must obey cap {}",
                mode_name,
                sustained_history.len(),
                MAX_PROCESS_MEMORY_SAMPLES
            );

            let (slope, r2, sample_count, duration_mins, assessment) =
                assess_process_memory_trend(&sustained_history);
            assert!(
                duration_mins >= 11.9,
                "{}: Reported duration must cover >= 11.9 min (got {:.2})",
                mode_name,
                duration_mins
            );
            assert_eq!(sample_count, sustained_history.len());
            assert!(
                slope >= 17.5,
                "{}: Slope should be ~20 MB/min (got {:.2})",
                mode_name,
                slope
            );
            assert!(
                r2 >= 0.85,
                "{}: R² must stay high despite GC drops (got {:.3})",
                mode_name,
                r2
            );
            assert_eq!(
                assessment,
                ProcessLeakAssessment::SustainedGrowth,
                "{}: Sustained growth must be detected over 12 minutes",
                mode_name
            );

            // -----------------------------------------------------------------
            // SCENARIO 2a: Short startup burst that plateaus cleanly (minute 0..1 ramp, 1..12 flat)
            // -----------------------------------------------------------------
            let mut startup_history: Vec<(f64, f64)> = Vec::new();
            let mut t = 0.0_f64;
            while t <= total_duration_min + 1e-6 {
                let mem = if t <= 1.0 {
                    100.0 + 800.0 * t
                } else {
                    900.0 + (t * 5.0).sin() * 2.0
                };
                record_process_memory_sample(
                    &mut startup_history,
                    t,
                    mem,
                    PROCESS_MEMORY_RETENTION_MINS,
                    MAX_PROCESS_MEMORY_SAMPLES,
                );
                t += dt_min;
            }
            let (st_slope, st_r2, _, _, st_assessment) =
                assess_process_memory_trend(&startup_history);
            assert_eq!(
                st_assessment,
                ProcessLeakAssessment::Stable,
                "{}: Transient startup spike that plateaus must be Stable (R²={:.2}, slope={:.2})",
                mode_name,
                st_r2,
                st_slope
            );

            // -----------------------------------------------------------------
            // SCENARIO 2b: Multi-minute heavy asset load that plateaus
            // Allocates +750 MB across minutes 0..4.5, then plateaus for 4.5..12.
            // Must NOT be misclassified as SustainedGrowth or SuspectedGrowth.
            // -----------------------------------------------------------------
            let mut heavy_load_history: Vec<(f64, f64)> = Vec::new();
            let mut t = 0.0_f64;
            while t <= total_duration_min + 1e-6 {
                let mem = if t <= 4.5 {
                    250.0 + (750.0 / 4.5) * t
                } else {
                    1000.0 + (t * 3.0).sin() * 3.0
                };
                record_process_memory_sample(
                    &mut heavy_load_history,
                    t,
                    mem,
                    PROCESS_MEMORY_RETENTION_MINS,
                    MAX_PROCESS_MEMORY_SAMPLES,
                );
                t += dt_min;
            }
            let (hl_slope, hl_r2, _, _, hl_assessment) =
                assess_process_memory_trend(&heavy_load_history);
            assert_eq!(
                hl_assessment,
                ProcessLeakAssessment::Stable,
                "{}: Multi-minute loading ramp that plateaus must be Stable (R²={:.2}, slope={:.2})",
                mode_name,
                hl_r2,
                hl_slope
            );
        }
    }

    #[test]
    fn test_bounded_timestamp_retention_window_coverage_and_memory_limits() {
        use pc_detective_x::collectors::{
            assess_process_memory_trend, record_process_memory_sample, ProcessLeakAssessment,
            MAX_PROCESS_MEMORY_SAMPLES, PROCESS_MEMORY_RETENTION_MINS,
        };

        for &(label, dt_secs, total_mins) in &[
            ("1s-30m", 1.0_f64, 30.0_f64),
            ("500ms-25m", 0.5_f64, 25.0_f64),
        ] {
            let mut history: Vec<(f64, f64)> = Vec::new();
            let dt_min = dt_secs / 60.0;
            let total_steps = (total_mins * 60.0 / dt_secs).round() as usize;

            for i in 0..=total_steps {
                let t = i as f64 * dt_min;
                let mut mem = 200.0 + (t * 20.0) + (t * 2.1).sin() * 3.0;
                if i.is_multiple_of(10) && i > 0 {
                    mem -= 6.0;
                }
                record_process_memory_sample(
                    &mut history,
                    t,
                    mem,
                    PROCESS_MEMORY_RETENTION_MINS,
                    MAX_PROCESS_MEMORY_SAMPLES,
                );
            }

            let newest_t = history.last().unwrap().0;
            let oldest_t = history.first().unwrap().0;
            let retained_span = newest_t - oldest_t;

            assert!(
                (newest_t - total_mins).abs() < 1e-6,
                "{}: expected newest_t ~ {}, got {}",
                label,
                total_mins,
                newest_t
            );
            assert!(
                retained_span >= 15.0,
                "{}: retained history must cover >= 15 minutes even after compaction (got {:.2} min)",
                label,
                retained_span
            );
            assert!(
                retained_span <= PROCESS_MEMORY_RETENTION_MINS + dt_min,
                "{}: retained history must stay bounded to ~{} minutes (got {:.2} min)",
                label,
                PROCESS_MEMORY_RETENTION_MINS,
                retained_span
            );
            assert!(
                history.len() <= MAX_PROCESS_MEMORY_SAMPLES,
                "{}: history length {} exceeded hard cap {}",
                label,
                history.len(),
                MAX_PROCESS_MEMORY_SAMPLES
            );

            let mem_bytes = history.len() * std::mem::size_of::<(f64, f64)>();
            assert!(
                mem_bytes <= 10_240,
                "{}: per-process footprint {} bytes exceeded 10 KB",
                label,
                mem_bytes
            );

            // Sustained leak must STILL be detected after timestamp window pruning + compaction!
            let (_, _, _, duration_mins, assessment) = assess_process_memory_trend(&history);
            assert!(duration_mins >= 15.0);
            assert_eq!(
                assessment,
                ProcessLeakAssessment::SustainedGrowth,
                "{}: sustained leak must still be detected after compaction",
                label
            );
        }
    }
}
