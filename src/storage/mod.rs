pub mod blackbox;
pub mod game_sessions;
use crate::collectors::TelemetryFrame;
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use std::path::{Path, PathBuf};

/// Key: Unix Timestamp (ms), Value: Bincode-serialized `TelemetryFrame`
const BLACKBOX_RECOVERY_TABLE: TableDefinition<i64, &[u8]> =
    TableDefinition::new("blackbox_recovered_v1");

const TELEMETRY_TABLE: TableDefinition<i64, &[u8]> = TableDefinition::new("telemetry_history_v3");

/// Hard row ceiling for persisted `telemetry_history_v3` (~2,400 sparse historical frames at
/// 45s+ spacing + 1,200 recent 2-second frames = >30 hours spanning 6h/24h Timeline views while
/// preventing multi-hundred-MB `.redb` bloat).
pub const MAX_TELEMETRY_DB_ROWS: usize = 3_600;

/// Recent high-resolution window preserved at raw 2-second sampling (~40 minutes, 2x the
/// 600-frame Deep Scan / Freeze Detective lookback window).
pub const RECENT_FULL_RES_DB_ROWS: usize = 1_200;

/// Minimum spacing (45 seconds) applied when thinning historical rows older than
/// `RECENT_FULL_RES_DB_ROWS`, allowing the remaining 2,400 row budget under
/// `MAX_TELEMETRY_DB_ROWS` (3,600) to span >30 hours for 6-hour and 24-hour System Timeline views.
pub const HISTORICAL_MIN_SPACING_MS: i64 = 45_000;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TelemetryDbHealth {
    pub file_size_kb: u64,
    pub row_count: usize,
    pub oldest_ts_ms: Option<i64>,
    pub newest_ts_ms: Option<i64>,
    pub coverage_hours: f64,
    pub pruning_pending: bool,
}

pub struct TelemetryStore {
    db: Database,
    path: PathBuf,
}

impl TelemetryStore {
    #[allow(clippy::result_large_err)]
    pub fn open(path: &Path) -> Result<Self, redb::Error> {
        let db = redb::Builder::new()
            .set_cache_size(16 * 1024 * 1024)
            .create(path)?;
        let write_txn = db.begin_write()?;
        {
            let _ = write_txn.open_table(TELEMETRY_TABLE)?;
            let _ = write_txn.open_table(BLACKBOX_RECOVERY_TABLE)?;
        }
        write_txn.commit()?;
        Ok(Self {
            db,
            path: path.to_path_buf(),
        })
    }

    /// Attempts to open the telemetry database, briefly waiting up to `retry_window`
    /// if a previous instance is still releasing its file lock on Windows.
    #[allow(clippy::result_large_err)]
    pub fn open_with_lock_retry(
        path: &Path,
        retry_window: std::time::Duration,
    ) -> Result<Self, redb::Error> {
        let deadline = std::time::Instant::now() + retry_window;
        loop {
            match Self::open(path) {
                Ok(store) => return Ok(store),
                Err(redb::Error::DatabaseAlreadyOpen) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Safely opens the telemetry database with transient lock retry and non-destructive
    /// corruption isolation. Never touches a database locked by another active instance
    /// (`DatabaseAlreadyOpen`); only isolates corrupted files into `.corrupt.<ts>`.
    #[allow(clippy::result_large_err)]
    pub fn open_resilient(
        path: &Path,
        retry_window: std::time::Duration,
    ) -> Result<(Self, Option<String>), redb::Error> {
        match Self::open_with_lock_retry(path, retry_window) {
            Ok(store) => Ok((store, None)),
            Err(redb::Error::DatabaseAlreadyOpen) => Err(redb::Error::DatabaseAlreadyOpen),
            Err(first_err) => {
                // Only isolate structurally damaged files when existing size > 0; never mask lock/permission errors.
                let is_corrupt_like = matches!(
                    first_err,
                    redb::Error::Corrupted(_) | redb::Error::UpgradeRequired(_)
                ) || matches!(
                    &first_err,
                    redb::Error::Io(io_err)
                        if matches!(
                            io_err.kind(),
                            std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof
                        )
                );
                if is_corrupt_like && path.exists() {
                    let ts = chrono::Utc::now().timestamp_millis();
                    let corrupt_name = format!(
                        "{}.corrupt.{ts}",
                        path.file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("telemetry.redb")
                    );
                    let backup_path = path.with_file_name(corrupt_name);
                    if std::fs::rename(path, &backup_path).is_ok() {
                        let store = Self::open(path)?;
                        let note = format!(
                            "Telemetry database required structural recovery ({first_err}); preserved previous file at {}",
                            backup_path.display()
                        );
                        return Ok((store, Some(note)));
                    }
                }
                Err(first_err)
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends a batch of telemetry frames in a single ACID transaction and prunes expired records
    pub fn append_batch(
        &self,
        frames: &[TelemetryFrame],
        retention_hours: u32,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let clamped_hours = retention_hours.clamp(1, 720);
        let reference_now_ms = frames
            .iter()
            .map(|f| f.timestamp_unix_ms)
            .max()
            .unwrap_or_else(|| chrono::Utc::now().timestamp_millis())
            .max(chrono::Utc::now().timestamp_millis());
        let cutoff_ms = reference_now_ms - (clamped_hours as i64 * 3600 * 1000);

        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(TELEMETRY_TABLE)?;
            for frame in frames {
                let trimmed;
                let frame_ref = if frame.top_processes.len() > 20 {
                    trimmed = TelemetryFrame {
                        top_processes: frame.top_processes[..20].to_vec(),
                        ..frame.clone()
                    };
                    &trimmed
                } else {
                    frame
                };
                if let Ok(encoded) = bincode::serialize(frame_ref) {
                    table.insert(frame_ref.timestamp_unix_ms, encoded.as_slice())?;
                }
            }

            // Bounded storage enforcement: remove keys older than retention window
            let mut expired_keys = Vec::new();
            for (k, _) in table.range(..cutoff_ms)?.flatten() {
                expired_keys.push(k.value());
            }
            for k in expired_keys {
                let _ = table.remove(k);
            }

            // Two-tier incremental ceiling enforcement (`<= 256` removals per batch):
            // 1) Preserve the newest `RECENT_FULL_RES_DB_ROWS` (1,200 = ~40m) at raw 2s cadence.
            // 2) Thin older rows toward >= `HISTORICAL_MIN_SPACING_MS` (45s) so up to 2,400
            //    historical anchors span >30h for 6-hour and 24-hour System Timeline views.
            // 3) Fall back to oldest-first removal only if >30h of sparse rows still exceed cap.
            let current_len = table.len()? as usize;
            if current_len > MAX_TELEMETRY_DB_ROWS {
                let target_drop = (current_len - MAX_TELEMETRY_DB_ROWS).min(256);
                let older_bound = current_len.saturating_sub(RECENT_FULL_RES_DB_ROWS);
                let mut keys_to_remove = Vec::with_capacity(target_drop);
                let mut last_kept_ts: Option<i64> = None;

                for (k, _) in table.iter()?.take(older_bound).flatten() {
                    let ts = k.value();
                    if let Some(prev_ts) = last_kept_ts {
                        if ts.saturating_sub(prev_ts) < HISTORICAL_MIN_SPACING_MS {
                            keys_to_remove.push(ts);
                            if keys_to_remove.len() >= target_drop {
                                break;
                            }
                            continue;
                        }
                    }
                    last_kept_ts = Some(ts);
                }

                if keys_to_remove.len() < target_drop {
                    for (k, _) in table.iter()?.flatten() {
                        let ts = k.value();
                        if !keys_to_remove.contains(&ts) {
                            keys_to_remove.push(ts);
                            if keys_to_remove.len() >= target_drop {
                                break;
                            }
                        }
                    }
                }

                for k in keys_to_remove {
                    let _ = table.remove(k);
                }
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Loads persisted telemetry frames within `window_secs` of the latest persisted timestamp
    /// (or all persisted frames up to `MAX_TELEMETRY_DB_ROWS` when `window_secs` is `None`),
    /// ordered oldest-to-newest for 1-hour, 6-hour, and 24-hour System Timeline views.
    pub fn load_timeline_frames(&self, window_secs: Option<u64>) -> Vec<TelemetryFrame> {
        let Ok(read_txn) = self.db.begin_read() else {
            return Vec::new();
        };
        let Ok(table) = read_txn.open_table(TELEMETRY_TABLE) else {
            return Vec::new();
        };
        let latest_ts = table
            .iter()
            .ok()
            .and_then(|mut it| it.next_back())
            .and_then(|r| r.ok())
            .map(|(k, _)| k.value());
        let Some(max_ts) = latest_ts else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(secs) = window_secs {
            let cutoff_ms = max_ts.saturating_sub((secs as i64).saturating_mul(1_000));
            if let Ok(iter) = table.range(cutoff_ms..) {
                for (_, val) in iter.take(MAX_TELEMETRY_DB_ROWS).flatten() {
                    if let Ok(mut frame) = bincode::deserialize::<TelemetryFrame>(val.value()) {
                        frame.top_processes.clear();
                        frame.top_processes.shrink_to_fit();
                        frame.storage_health.clear();
                        frame.storage_health.shrink_to_fit();
                        frame.cpu_per_core_pct.clear();
                        frame.cpu_per_core_pct.shrink_to_fit();
                        out.push(frame);
                    }
                }
            }
        } else if let Ok(iter) = table.iter() {
            for (_, val) in iter.take(MAX_TELEMETRY_DB_ROWS).flatten() {
                if let Ok(mut frame) = bincode::deserialize::<TelemetryFrame>(val.value()) {
                    frame.top_processes.clear();
                    frame.top_processes.shrink_to_fit();
                    frame.storage_health.clear();
                    frame.storage_health.shrink_to_fit();
                    frame.cpu_per_core_pct.clear();
                    frame.cpu_per_core_pct.shrink_to_fit();
                    out.push(frame);
                }
            }
        }
        out
    }

    /// Loads up to `limit` most recent persisted frames (used by Freeze Detective after reboot)
    pub fn load_recent_frames(&self, limit: usize) -> Vec<TelemetryFrame> {
        let Ok(read_txn) = self.db.begin_read() else {
            return Vec::new();
        };
        let Ok(table) = read_txn.open_table(TELEMETRY_TABLE) else {
            return Vec::new();
        };

        let mut out = Vec::with_capacity(limit);
        if let Ok(iter) = table.iter() {
            for (_, val) in iter.rev().take(limit).flatten() {
                if let Ok(frame) = bincode::deserialize::<TelemetryFrame>(val.value()) {
                    out.push(frame);
                }
            }
        }
        out.reverse();
        out
    }

    /// Store compact recovered evidence separately: never inflate it into fake full telemetry frames.
    /// Enforces a hard upper bound of 2,000 rows so repeated restarts never cause unbounded growth.
    pub fn append_recovered_blackbox(
        &self,
        samples: &[blackbox::RecoveredSample],
    ) -> Result<(), Box<dyn std::error::Error>> {
        const MAX_RECOVERY_ROWS: usize = 2_000;
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(BLACKBOX_RECOVERY_TABLE)?;
            for sample in samples {
                let bytes = format!(
                    "{},{},{},{:?},{},{:?}",
                    sample.sequence,
                    sample.timestamp_ms,
                    sample.cpu_pct,
                    sample.gpu_temp_c,
                    sample.ram_used_mb,
                    sample.commit_mb
                );
                table.insert(sample.timestamp_ms, bytes.as_bytes())?;
            }
            let total = table.len()? as usize;
            if total > MAX_RECOVERY_ROWS {
                let drop_count = total - MAX_RECOVERY_ROWS;
                let mut stale_keys = Vec::with_capacity(drop_count);
                for (k, _) in table.iter()?.take(drop_count).flatten() {
                    stale_keys.push(k.value());
                }
                for k in stale_keys {
                    let _ = table.remove(k);
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn file_size_kb(&self) -> u64 {
        std::fs::metadata(&self.path)
            .map(|m| m.len() / 1024)
            .unwrap_or(0)
    }

    /// Read-only health check returning `(file_size_kb, persisted_row_count)` for startup diagnostics.
    pub fn health_stats(&self) -> (u64, usize) {
        let kb = self.file_size_kb();
        let rows = self
            .db
            .begin_read()
            .ok()
            .and_then(|tx| tx.open_table(TELEMETRY_TABLE).ok())
            .and_then(|t| t.len().ok())
            .map(|n| n as usize)
            .unwrap_or(0);
        (kb, rows)
    }

    /// Lightweight O(log N) read-only health check distinguishing physical `.redb` allocation
    /// from logical row count and recorded history span.
    pub fn health_details(&self) -> TelemetryDbHealth {
        let file_size_kb = self.file_size_kb();
        let mut row_count = 0usize;
        let mut oldest_ts_ms = None;
        let mut newest_ts_ms = None;

        if let Ok(tx) = self.db.begin_read() {
            if let Ok(table) = tx.open_table(TELEMETRY_TABLE) {
                row_count = table.len().map(|n| n as usize).unwrap_or(0);
                if let Ok(mut it) = table.iter() {
                    if let Some(Ok((k, _))) = it.next() {
                        oldest_ts_ms = Some(k.value());
                    }
                }
                if let Ok(mut it) = table.iter() {
                    if let Some(Ok((k, _))) = it.next_back() {
                        newest_ts_ms = Some(k.value());
                    }
                }
            }
        }

        let coverage_hours = match (oldest_ts_ms, newest_ts_ms) {
            (Some(a), Some(b)) if b > a => (b - a) as f64 / 3_600_000.0,
            _ => 0.0,
        };

        TelemetryDbHealth {
            file_size_kb,
            row_count,
            oldest_ts_ms,
            newest_ts_ms,
            coverage_hours,
            pruning_pending: row_count > MAX_TELEMETRY_DB_ROWS,
        }
    }
}
