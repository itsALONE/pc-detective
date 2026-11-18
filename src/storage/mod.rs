pub mod blackbox;
pub mod game_sessions;
use crate::collectors::TelemetryFrame;
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use std::path::{Path, PathBuf};

/// Key: Unix Timestamp (ms), Value: Bincode-serialized `TelemetryFrame`
const BLACKBOX_RECOVERY_TABLE: TableDefinition<i64, &[u8]> =
    TableDefinition::new("blackbox_recovered_v1");

const TELEMETRY_TABLE: TableDefinition<i64, &[u8]> = TableDefinition::new("telemetry_history_v3");

/// Hard row ceiling for persisted `telemetry_history_v3` (~2 hours at 2s intervals, 6x the
/// maximum `load_recent_frames(600)` scan window) to prevent multi-hundred-MB `.redb` bloat.
pub const MAX_TELEMETRY_DB_ROWS: usize = 3_600;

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
        let cutoff_ms =
            chrono::Utc::now().timestamp_millis() - (clamped_hours as i64 * 3600 * 1000);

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

            // Incremental row ceiling enforcement so `telemetry.redb` stays compact even if the
            // user configures multi-week retention windows without truncating recent history.
            let current_len = table.len()? as usize;
            if current_len > MAX_TELEMETRY_DB_ROWS {
                let drop_count = (current_len - MAX_TELEMETRY_DB_ROWS).min(256);
                let mut oldest_keys = Vec::with_capacity(drop_count);
                for (k, _) in table.iter()?.take(drop_count).flatten() {
                    oldest_keys.push(k.value());
                }
                for k in oldest_keys {
                    let _ = table.remove(k);
                }
            }
        }
        write_txn.commit()?;
        Ok(())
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
}
