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
}
