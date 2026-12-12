//! Compact mmap flight recorder. All values originate in a real TelemetryFrame.
//! This ring is NOT an exact freeze timestamp or a guarantee of persistence on sudden power loss.
use crate::collectors::TelemetryFrame;
use memmap2::{MmapMut, MmapOptions};
use std::{fs::OpenOptions, io, path::Path};

pub const FILE_BYTES: usize = 4 * 1024 * 1024;
const HEADER_SIZE: usize = 64;
const RECORD_SIZE: usize = 64;
const CAPACITY: usize = (FILE_BYTES - HEADER_SIZE) / RECORD_SIZE;
const MAGIC: &[u8; 8] = b"PCDXBB01";

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RecoveredSample {
    pub timestamp_ms: i64,
    pub sequence: u64,
    pub cpu_pct: f32,
    pub gpu_temp_c: Option<f32>,
    pub ram_used_mb: u64,
    pub commit_mb: Option<u64>,
}

pub struct BlackBox {
    mmap: MmapMut,
}

fn u64_at(b: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(b[offset..offset + 8].try_into().expect("fixed width"))
}
fn u32_at(b: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(b[offset..offset + 4].try_into().expect("fixed width"))
}
fn checksum(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c_9dc5u32, |h, b| {
        (h ^ (*b as u32)).wrapping_mul(0x0100_0193)
    })
}
impl BlackBox {
    pub fn open(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        if file.metadata()?.len() != FILE_BYTES as u64 {
            file.set_len(FILE_BYTES as u64)?;
        }
        // SAFETY: mapped file remains the same size throughout the map lifetime.
        let mut mmap = unsafe { MmapOptions::new().len(FILE_BYTES).map_mut(&file)? };
        if &mmap[0..8] != MAGIC {
            mmap.fill(0);
            mmap[..8].copy_from_slice(MAGIC);
            mmap[8..12].copy_from_slice(&1u32.to_le_bytes());
            mmap[12] = 1; // Empty freshly initialized journal is clean.
            mmap.flush_range(0, HEADER_SIZE)?;
        }
        Ok(Self { mmap })
    }

    pub fn previous_session_unclean(&self) -> bool {
        self.mmap[12] == 0
    }

    pub fn current_sequence(&self) -> u64 {
        u64_at(&self.mmap, 24)
    }

    pub fn last_sample_ts(&self) -> i64 {
        u64_at(&self.mmap, 32) as i64
    }

    pub fn session_start_ts(&self) -> i64 {
        u64_at(&self.mmap, 16) as i64
    }

    pub fn session_records_count(&self) -> u64 {
        let cur = u64_at(&self.mmap, 24);
        let before = u64_at(&self.mmap, 40);
        cur.saturating_sub(before)
    }

    pub fn capacity(&self) -> usize {
        CAPACITY
    }

    pub fn start_session(&mut self) -> io::Result<()> {
        self.mmap[12] = 0;
        self.mmap[16..24]
            .copy_from_slice(&(chrono::Utc::now().timestamp_millis() as u64).to_le_bytes());
        let sequence_before_session = u64_at(&self.mmap, 24);
        self.mmap[40..48].copy_from_slice(&sequence_before_session.to_le_bytes());
        self.mmap.flush_range(0, HEADER_SIZE)
    }

    /// Writes one bounded 64-byte sample; verifies sample checksum on recovery.
    pub fn record(&mut self, frame: &TelemetryFrame) -> io::Result<()> {
        let mut sequence = u64_at(&self.mmap, 24).wrapping_add(1);
        if sequence == 0 {
            sequence = 1;
        }
        let index = (sequence.wrapping_sub(1) as usize) % CAPACITY;
        let start = HEADER_SIZE + index * RECORD_SIZE;
        let row = &mut self.mmap[start..start + RECORD_SIZE];
        row.fill(0);
        row[..8].copy_from_slice(&sequence.to_le_bytes());
        row[8..16].copy_from_slice(&frame.timestamp_unix_ms.to_le_bytes());
        let cpu_pct = if frame.cpu_total_pct.is_finite() {
            frame.cpu_total_pct
        } else {
            0.0
        };
        row[16..20].copy_from_slice(&cpu_pct.to_le_bytes());
        row[20..24].copy_from_slice(
            &frame
                .gpu
                .temperature_c
                .value
                .map(|x| x as f32)
                .filter(|x| x.is_finite())
                .unwrap_or(f32::NAN)
                .to_le_bytes(),
        );
        row[24..32].copy_from_slice(&frame.memory.in_use_physical_mb.to_le_bytes());
        row[32..40].copy_from_slice(
            &frame
                .memory
                .commit_total_mb
                .value
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        row[40..48].copy_from_slice(&frame.uptime_secs.to_le_bytes());
        let sum = checksum(&row[..60]);
        row[60..64].copy_from_slice(&sum.to_le_bytes());
        self.mmap.flush_range(start, RECORD_SIZE)?;
        self.mmap[24..32].copy_from_slice(&sequence.to_le_bytes());
        self.mmap[32..40].copy_from_slice(&frame.timestamp_unix_ms.to_le_bytes());
        self.mmap.flush_range(0, HEADER_SIZE)
    }

    pub fn recover_unclean(&self, limit: usize) -> Vec<RecoveredSample> {
        if !self.previous_session_unclean() {
            return Vec::new();
        }
        let max_seq = u64_at(&self.mmap, 24);
        if max_seq == 0 || limit == 0 {
            return Vec::new();
        }
        let min_seq = max_seq
            .saturating_sub(CAPACITY as u64)
            .saturating_add(1)
            .max(u64_at(&self.mmap, 40).saturating_add(1))
            .max(max_seq.saturating_sub(limit as u64).saturating_add(1));
        let mut out = Vec::new();
        for sequence in min_seq..=max_seq {
            if out.len() >= limit {
                break;
            }
            let index = (sequence.wrapping_sub(1) as usize) % CAPACITY;
            let start = HEADER_SIZE + index * RECORD_SIZE;
            let row = &self.mmap[start..start + RECORD_SIZE];
            if u64_at(row, 0) != sequence || u32_at(row, 60) != checksum(&row[..60]) {
                continue;
            }
            let cpu_raw = f32::from_le_bytes(row[16..20].try_into().expect("fixed"));
            let gpu = f32::from_le_bytes(row[20..24].try_into().expect("fixed"));
            let commit = u64_at(row, 32);
            out.push(RecoveredSample {
                sequence,
                timestamp_ms: i64::from_le_bytes(row[8..16].try_into().expect("fixed")),
                cpu_pct: if cpu_raw.is_finite() { cpu_raw } else { 0.0 },
                gpu_temp_c: if gpu.is_finite() { Some(gpu) } else { None },
                ram_used_mb: u64_at(row, 24),
                commit_mb: if commit == u64::MAX {
                    None
                } else {
                    Some(commit)
                },
            });
        }
        out
    }
    pub fn close_cleanly(&mut self) -> io::Result<()> {
        self.mmap[12] = 1;
        self.mmap.flush_range(0, HEADER_SIZE)
    }
}
