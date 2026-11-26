//! Read only the compatibility fields of an existing RC3 ExportReportBundle.
//! Cached facts are kept outside the live Scan used to prepare a preview.
use serde::{Deserialize, Serialize};
use std::io::Read;

#[derive(Deserialize, Serialize)]
pub struct DiagnosticBaseline {
    pub generated_at_utc: String,
    pub inventory: Hardware,
}
#[derive(Deserialize, Serialize)]
pub struct Hardware {
    pub os_version: String,
    pub cpu_brand: String,
    pub physical_cores: usize,
    pub logical_cores: usize,
}
pub fn baseline(reader: impl Read) -> Result<DiagnosticBaseline, String> {
    const LIMIT: usize = 16 * 1024 * 1024;
    let mut data = Vec::new();
    reader
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() > LIMIT {
        return Err("diagnostic report exceeds 16 MiB".into());
    }
    serde_json::from_slice(&data).map_err(|e| e.to_string())
}
