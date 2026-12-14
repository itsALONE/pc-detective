use crate::collectors::TelemetryFrame;
use chrono::{DateTime, Local};

/// Filters a sorted telemetry frame slice to the requested time window ending at the newest frame.
/// If `window_secs` is `None`, the full slice is returned.
pub fn filter_frames_by_window(
    frames: &[TelemetryFrame],
    window_secs: Option<u64>,
) -> &[TelemetryFrame] {
    let Some(last) = frames.last() else {
        return frames;
    };
    match window_secs {
        None => frames,
        Some(secs) => {
            let latest_ts = last.timestamp_unix_ms;
            let delta_ms = secs.saturating_mul(1000).min(i64::MAX as u64) as i64;
            let cutoff_ms = latest_ts.saturating_sub(delta_ms);
            let start_idx = frames.partition_point(|f| f.timestamp_unix_ms < cutoff_ms);
            &frames[start_idx..]
        }
    }
}

/// Extracts contiguous `[timestamp_seconds, value]` polylines.
/// Breaks the line when:
/// 1. The gap between consecutive samples exceeds `max_gap_secs`.
/// 2. The sensor reading is unavailable (`extractor` returns `None`).
///
/// This completely prevents misleading diagonal interpolation lines across gaps or missing telemetry.
pub fn extract_segments<F>(
    frames: &[TelemetryFrame],
    max_gap_secs: f64,
    mut extractor: F,
) -> Vec<Vec<[f64; 2]>>
where
    F: FnMut(&TelemetryFrame) -> Option<f64>,
{
    let mut segments: Vec<Vec<[f64; 2]>> = Vec::new();
    let mut current_segment: Vec<[f64; 2]> = Vec::new();
    let mut last_sample_t: Option<f64> = None;

    for frame in frames {
        let t = frame.timestamp_unix_ms as f64 / 1000.0;
        if let Some(val) = extractor(frame).filter(|v| v.is_finite() && t.is_finite()) {
            if let Some(prev_t) = last_sample_t {
                if (t - prev_t > max_gap_secs || t < prev_t) && !current_segment.is_empty() {
                    segments.push(std::mem::take(&mut current_segment));
                }
            }
            current_segment.push([t, val]);
            last_sample_t = Some(t);
        } else {
            // Unavailable reading: terminate segment so missing data is not connected across
            if !current_segment.is_empty() {
                segments.push(std::mem::take(&mut current_segment));
            }
            last_sample_t = None;
        }
    }

    if !current_segment.is_empty() {
        segments.push(current_segment);
    }

    segments
}

/// Identifies time intervals between consecutive samples that exceed `max_gap_secs`.
/// Used to draw shaded recording gap indicators on timeline graphs.
pub fn detect_time_gaps(frames: &[TelemetryFrame], max_gap_secs: f64) -> Vec<(f64, f64)> {
    let mut gaps = Vec::new();
    if frames.len() < 2 {
        return gaps;
    }

    for i in 1..frames.len() {
        let t_prev = frames[i - 1].timestamp_unix_ms as f64 / 1000.0;
        let t_curr = frames[i].timestamp_unix_ms as f64 / 1000.0;
        if t_curr - t_prev > max_gap_secs {
            gaps.push((t_prev, t_curr));
        }
    }

    gaps
}

/// Formats a Unix timestamp (seconds) into the local Windows time `HH:MM:SS`.
pub fn format_local_timestamp(secs: f64) -> String {
    if !secs.is_finite() {
        return "--:--:--".to_owned();
    }
    let s = secs.floor() as i64;
    DateTime::from_timestamp(s, 0)
        .map(|utc| DateTime::<Local>::from(utc).format("%H:%M:%S").to_string())
        .unwrap_or_else(|| format!("{secs:.0}s"))
}

/// Formats a Unix timestamp (seconds) into compact local date and time `MM-DD HH:MM` for 24h+ axes.
pub fn format_local_short_datetime(secs: f64) -> String {
    if !secs.is_finite() {
        return "--".to_owned();
    }
    let s = secs.floor() as i64;
    DateTime::from_timestamp(s, 0)
        .map(|utc| {
            DateTime::<Local>::from(utc)
                .format("%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_else(|| format!("{secs:.0}s"))
}

/// Formats a Unix timestamp (seconds) into local date and time `YYYY-MM-DD HH:MM:SS`.
pub fn format_local_datetime(secs: f64) -> String {
    if !secs.is_finite() {
        return "--".to_owned();
    }
    let s = secs.floor() as i64;
    DateTime::from_timestamp(s, 0)
        .map(|utc| {
            DateTime::<Local>::from(utc)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| format!("{secs:.0}s"))
}

/// Computes synchronized visible time bounds `[min_x, max_x]` for historical/live plots.
/// If `window_secs` is specified, bounds are `[max_x - window_secs, max_x]`.
/// If `window_secs` is None, bounds span from the earliest frame to the latest frame.
/// If frames is empty, returns fallback bounds around the current Unix epoch time.
pub fn compute_synchronized_time_bounds(
    frames: &[TelemetryFrame],
    window_secs: Option<u64>,
) -> (f64, f64) {
    let (Some(first), Some(last)) = (frames.first(), frames.last()) else {
        let now_s = chrono::Utc::now().timestamp() as f64;
        let span = window_secs.map(|s| s as f64).unwrap_or(900.0);
        return (now_s - span, now_s);
    };

    let newest_s = last.timestamp_unix_ms as f64 / 1000.0;
    let min_s = match window_secs {
        Some(secs) => newest_s - (secs as f64),
        None => first.timestamp_unix_ms as f64 / 1000.0,
    };

    // Guarantee non-zero span to prevent degenerate single-point bounds
    let max_s = if newest_s <= min_s {
        min_s + 60.0
    } else {
        newest_s
    };

    (min_s, max_s)
}

/// Computes a non-negative upper Y-axis bound from `data_max` with top padding and a safe positive floor.
/// Combined with `min_y = 0.0` and zero bottom margin, prevents `egui_plot` from showing negative Y axes.
pub fn compute_non_negative_y_upper(data_max: f64, min_ceil: f64) -> f64 {
    let safe_floor = if min_ceil.is_finite() && min_ceil > 0.0 {
        min_ceil
    } else {
        1.0
    };
    let clean_max = if data_max.is_finite() && data_max > 0.0 {
        data_max
    } else {
        0.0
    };
    (clean_max * 1.08).max(safe_floor)
}

/// Computes synchronized `[min_x, max_x]` bounds across hardware telemetry frames and anchored
/// PresentMon frame samples so valid positive frame curves are never clipped when capture starts
/// or stops independently of hardware telemetry polling.
pub fn compute_synchronized_game_x_bounds(
    telemetry_bounds: Option<(f64, f64)>,
    frame_bounds: Option<(f64, f64)>,
    window_secs: Option<u64>,
) -> (f64, f64) {
    let raw = match (telemetry_bounds, frame_bounds, window_secs) {
        (Some((t_min, t_max)), Some((f_min, f_max)), None) => (t_min.min(f_min), t_max.max(f_max)),
        (Some((_, t_max)), Some((_, f_max)), Some(win_s)) => {
            let max_x = t_max.max(f_max);
            (max_x - (win_s as f64), max_x)
        }
        (Some((t_min, t_max)), None, None) => (t_min, t_max),
        (Some((_, t_max)), None, Some(win_s)) => (t_max - (win_s as f64), t_max),
        (None, Some((f_min, f_max)), None) => (f_min, f_max),
        (None, Some((f_min, f_max)), Some(win_s)) => {
            let span = (win_s as f64).min((f_max - f_min).max(1.0));
            (f_max - span.max(1.0), f_max)
        }
        (None, None, w) => {
            let now_s = chrono::Utc::now().timestamp() as f64;
            let span = w.map(|s| s as f64).unwrap_or(60.0);
            (now_s - span, now_s)
        }
    };
    let min_x = if raw.0.is_finite() { raw.0 } else { 0.0 };
    let max_x = if raw.1.is_finite() && raw.1 > min_x + 0.5 {
        raw.1
    } else {
        min_x + 5.0
    };
    (min_x, max_x)
}
