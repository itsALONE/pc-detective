//! Read-only Windows PDH physical disk response latency & queue depth sampler.
//!
//! Uses unprivileged user-mode Performance Data Helper (`pdh.dll`) English counter
//! queries (`\PhysicalDisk(_Total)\Avg. Disk sec/Transfer` and
//! `\PhysicalDisk(_Total)\Current Disk Queue Length`) without admin rights, drivers,
//! hooks, or disk writes. Never fabricates values when PDH is unavailable.

use crate::windows::SensorAvailability;
use serde::{Deserialize, Serialize};

/// Timestamped physical disk latency and queue-depth observation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskLatencySample {
    pub timestamp_unix_ms: i64,
    /// Average physical disk transfer response time in milliseconds (`Avg. Disk sec/Transfer * 1000`).
    pub avg_response_ms: Option<f64>,
    /// Current physical disk queue length (`Current Disk Queue Length`).
    pub queue_length: Option<f64>,
    pub status: SensorAvailability,
}

impl DiskLatencySample {
    pub fn unavailable(timestamp_unix_ms: i64, status: SensorAvailability) -> Self {
        Self {
            timestamp_unix_ms,
            avg_response_ms: None,
            queue_length: None,
            status,
        }
    }
}

/// Stateful user-mode PDH sampler for physical disk latency and queue depth.
pub struct DiskResponsePdhSampler {
    #[cfg(windows)]
    query: isize,
    #[cfg(windows)]
    latency_counter: isize,
    #[cfg(windows)]
    queue_counter: isize,
    #[cfg(windows)]
    init_attempted: bool,
    #[cfg(windows)]
    primed: bool,
}

impl Default for DiskResponsePdhSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl DiskResponsePdhSampler {
    pub fn new() -> Self {
        Self {
            #[cfg(windows)]
            query: 0,
            #[cfg(windows)]
            latency_counter: 0,
            #[cfg(windows)]
            queue_counter: 0,
            #[cfg(windows)]
            init_attempted: false,
            #[cfg(windows)]
            primed: false,
        }
    }

    #[cfg(windows)]
    fn ensure_initialized(&mut self) -> bool {
        if self.init_attempted {
            return self.query != 0;
        }
        self.init_attempted = true;

        use windows::core::PCWSTR;
        use windows::Win32::System::Performance::{
            PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhOpenQueryW,
        };

        let mut query: isize = 0;
        // ERROR_SUCCESS == 0
        let open_rc = unsafe { PdhOpenQueryW(PCWSTR::null(), 0, &mut query) };
        if open_rc != 0 || query == 0 {
            return false;
        }

        let lat_path: Vec<u16> = "\\PhysicalDisk(_Total)\\Avg. Disk sec/Transfer\0"
            .encode_utf16()
            .collect();
        let queue_path: Vec<u16> = "\\PhysicalDisk(_Total)\\Current Disk Queue Length\0"
            .encode_utf16()
            .collect();

        let mut lat_counter: isize = 0;
        let lat_rc =
            unsafe { PdhAddEnglishCounterW(query, PCWSTR(lat_path.as_ptr()), 0, &mut lat_counter) };

        let mut queue_counter: isize = 0;
        let queue_rc = unsafe {
            PdhAddEnglishCounterW(query, PCWSTR(queue_path.as_ptr()), 0, &mut queue_counter)
        };

        if lat_rc != 0 && queue_rc != 0 {
            unsafe {
                let _ = PdhCloseQuery(query);
            }
            return false;
        }

        self.query = query;
        self.latency_counter = if lat_rc == 0 { lat_counter } else { 0 };
        self.queue_counter = if queue_rc == 0 { queue_counter } else { 0 };

        // Prime baseline snapshot so the first caller poll already has a valid delta if possible.
        if unsafe { PdhCollectQueryData(self.query) } == 0 {
            self.primed = true;
        }
        true
    }

    /// Samples physical disk latency and queue depth once in read-only user mode.
    pub fn sample(&mut self, timestamp_unix_ms: i64, safe_mode: bool) -> DiskLatencySample {
        if safe_mode {
            return DiskLatencySample::unavailable(
                timestamp_unix_ms,
                SensorAvailability::DisabledBySafeMode,
            );
        }

        #[cfg(not(windows))]
        {
            DiskLatencySample::unavailable(timestamp_unix_ms, SensorAvailability::ApiUnavailable)
        }

        #[cfg(windows)]
        {
            if !self.ensure_initialized() {
                return DiskLatencySample::unavailable(
                    timestamp_unix_ms,
                    SensorAvailability::ApiUnavailable,
                );
            }

            use windows::Win32::System::Performance::{
                PdhCollectQueryData, PdhGetFormattedCounterValue, PDH_FMT_COUNTERVALUE,
                PDH_FMT_DOUBLE,
            };

            let rc = unsafe { PdhCollectQueryData(self.query) };
            if rc != 0 {
                return DiskLatencySample::unavailable(
                    timestamp_unix_ms,
                    SensorAvailability::TemporarilyUnavailable,
                );
            }

            let mut avg_response_ms = None;
            if self.latency_counter != 0 {
                let mut val = PDH_FMT_COUNTERVALUE::default();
                let fmt_rc = unsafe {
                    PdhGetFormattedCounterValue(
                        self.latency_counter,
                        PDH_FMT_DOUBLE,
                        None,
                        &mut val,
                    )
                };
                if fmt_rc == 0 && val.CStatus <= 1 {
                    let secs = unsafe { val.Anonymous.doubleValue };
                    if secs.is_finite() && (0.0..600.0).contains(&secs) {
                        avg_response_ms = Some(secs * 1000.0);
                    }
                }
            }

            let mut queue_length = None;
            if self.queue_counter != 0 {
                let mut val = PDH_FMT_COUNTERVALUE::default();
                let fmt_rc = unsafe {
                    PdhGetFormattedCounterValue(self.queue_counter, PDH_FMT_DOUBLE, None, &mut val)
                };
                if fmt_rc == 0 && val.CStatus <= 1 {
                    let q = unsafe { val.Anonymous.doubleValue };
                    if q.is_finite() && (0.0..10_000.0).contains(&q) {
                        queue_length = Some(q);
                    }
                }
            }

            self.primed = true;

            if avg_response_ms.is_some() || queue_length.is_some() {
                DiskLatencySample {
                    timestamp_unix_ms,
                    avg_response_ms,
                    queue_length,
                    status: SensorAvailability::Available,
                }
            } else {
                DiskLatencySample::unavailable(
                    timestamp_unix_ms,
                    SensorAvailability::TemporarilyUnavailable,
                )
            }
        }
    }
}

impl Drop for DiskResponsePdhSampler {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.query != 0 {
            use windows::Win32::System::Performance::PdhCloseQuery;
            unsafe {
                let _ = PdhCloseQuery(self.query);
            }
            self.query = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_latency_sampler_respects_safe_mode() {
        let mut sampler = DiskResponsePdhSampler::new();
        let sample = sampler.sample(1_700_000_000_000, true);
        assert_eq!(sample.status, SensorAvailability::DisabledBySafeMode);
        assert!(sample.avg_response_ms.is_none());
        assert!(sample.queue_length.is_none());
    }

    #[test]
    fn disk_latency_sampler_live_readonly_smoke() {
        let mut sampler = DiskResponsePdhSampler::new();
        let _prime = sampler.sample(1_700_000_000_000, false);
        std::thread::sleep(std::time::Duration::from_millis(60));
        let s = sampler.sample(1_700_000_000_060, false);
        if let Some(ms) = s.avg_response_ms {
            assert!(ms.is_finite() && ms >= 0.0);
        }
        if let Some(q) = s.queue_length {
            assert!(q.is_finite() && q >= 0.0);
        }
        if s.avg_response_ms.is_some() || s.queue_length.is_some() {
            assert_eq!(s.status, SensorAvailability::Available);
        }
    }
}
