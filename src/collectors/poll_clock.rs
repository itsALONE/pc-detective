use std::time::{Duration, Instant};

pub(crate) fn poll_due(last: Option<Instant>, now: Instant, interval: Duration) -> bool {
    last.is_none_or(|last| now.saturating_duration_since(last) >= interval)
}

#[cfg(test)]
mod poll_clock_tests {
    use super::*;

    #[test]
    fn first_and_invalidated_polls_are_due_without_a_clock_history() {
        let now = Instant::now();
        assert!(poll_due(None, now, Duration::MAX));
        assert!(!poll_due(Some(now), now, Duration::from_secs(1)));
        assert!(poll_due(Some(now), now, Duration::ZERO));
    }

    #[test]
    fn polls_respect_the_exact_interval_and_a_stale_clock_sample() {
        let start = Instant::now();
        let interval = Duration::from_secs(2);
        assert!(!poll_due(
            Some(start),
            start + Duration::from_secs(1),
            interval
        ));
        assert!(poll_due(Some(start), start + interval, interval));
        assert!(!poll_due(Some(start + interval), start, interval));
    }

    #[test]
    fn initialization_rescan_and_repeated_initialization_preserve_first_sample_semantics() {
        let t0 = Instant::now();
        let intervals = [
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_secs(5),
            Duration::from_secs(60),
        ];

        for interval in intervals {
            // Initial state: None must trigger immediate first sample without subtracting interval.
            let mut last: Option<Instant> = None;
            assert!(poll_due(last, t0, interval));
            last = Some(t0);

            // Immediately after sampling, not due again until full interval elapses.
            assert!(!poll_due(last, t0, interval));
            assert!(!poll_due(
                last,
                t0 + interval.saturating_sub(Duration::from_nanos(1)),
                interval
            ));
            assert!(poll_due(last, t0 + interval, interval));
            last = Some(t0 + interval);
            assert!(!poll_due(last, t0 + interval, interval));

            // Rescan / RefreshAll invalidates last -> None, forcing immediate sample again.
            last = None;
            assert!(poll_due(last, t0 + interval, interval));
            last = Some(t0 + interval);
            assert!(!poll_due(last, t0 + interval, interval));

            // Repeated re-initialization (e.g. second rescan before any time advances) stays safe.
            last = None;
            assert!(poll_due(last, t0 + interval, interval));
        }
    }

    #[test]
    fn exact_nanosecond_and_duration_boundaries_do_not_overflow() {
        let t0 = Instant::now();
        let one_min = Duration::from_secs(60);
        let just_before = t0 + one_min - Duration::from_nanos(1);
        let exact = t0 + one_min;
        let just_after = t0 + one_min + Duration::from_nanos(1);

        assert!(!poll_due(Some(t0), just_before, one_min));
        assert!(poll_due(Some(t0), exact, one_min));
        assert!(poll_due(Some(t0), just_after, one_min));

        // Backwards / stale clock sample must saturate to 0 rather than panic.
        assert!(!poll_due(Some(just_after), t0, one_min));
        assert!(poll_due(Some(just_after), t0, Duration::ZERO));
        assert!(!poll_due(Some(t0), t0, Duration::MAX));
    }
}
