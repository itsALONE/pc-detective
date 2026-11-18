//! Validated PresentMon CSV ingestion, not live ETW collection.
//! Never synthesizes FPS or stutter samples from CPU/GPU utilization alone.
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StutterResult {
    pub source: String,
    pub frame_count: usize,
    pub p99_ms: f64,
    pub median_ms: f64,
    pub spikes_over_2x_median: usize,
    pub notes: Vec<String>,
}

pub fn analyze_presentmon_csv(path: &Path) -> Result<StutterResult, String> {
    let file_size = fs::metadata(path).map_err(|e| e.to_string())?.len();
    if file_size > 20 * 1024 * 1024 {
        return Err("CSV exceeds 20 MB read-only analysis limit".into());
    }
    let contents = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut lines = contents.lines();
    let header = lines.next().ok_or("Empty CSV")?;
    let headers: Vec<&str> = header
        .split(',')
        .map(|s| s.trim_matches('"').trim())
        .collect();
    let idx = headers
        .iter()
        .position(|h| *h == "MsBetweenPresents")
        .ok_or("Missing MsBetweenPresents: provide actual PresentMon CSV")?;
    let mut values = Vec::new();
    for row in lines.take(150_000) {
        if let Some(part) = row.split(',').nth(idx) {
            if let Ok(v) = part.trim_matches('"').trim().parse::<f64>() {
                if v.is_finite() && v > 0.0 && v < 100_000.0 {
                    values.push(v);
                }
            }
        }
    }
    if values.len() < 30 {
        return Err("At least 30 valid measured frames required".into());
    }
    values.sort_by(|a, b| a.total_cmp(b));
    let n = values.len();
    let median = values[n / 2];
    let p99 = values[((n as f64 * 0.99).ceil() as usize)
        .saturating_sub(1)
        .min(n - 1)];
    let spikes = values.iter().filter(|v| **v > median * 2.0).count();
    Ok(StutterResult {
        source: path.to_string_lossy().into_owned(),
        frame_count: n,
        p99_ms: p99,
        median_ms: median,
        spikes_over_2x_median: spikes,
        notes: vec![
            "Imported external PresentMon CSV, NOT live built-in ETW instrumentation".into(),
            "Frame-duration spikes alone do not identify root cause".into(),
        ],
    })
}
