#![allow(dead_code)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

static PCDX_ENV_LOCK: Mutex<()> = Mutex::new(());

/// Process-safe RAII guard isolating `PCDX_DATA_DIR` to a dedicated temporary folder
/// for the lifetime of a test, guaranteeing no test reads or mutates `%LOCALAPPDATA%\PCDetectiveX\data`.
pub struct IsolatedDataDirGuard {
    _lock: MutexGuard<'static, ()>,
    dir: PathBuf,
    prev_env: Option<OsString>,
}

impl IsolatedDataDirGuard {
    pub fn new(prefix: &str) -> Self {
        let lock = PCDX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev_env = std::env::var_os("PCDX_DATA_DIR");
        let unique = format!(
            "pcdx_iso_{prefix}_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let dir = std::env::temp_dir().join(unique);
        let _ = fs::create_dir_all(&dir);
        std::env::set_var("PCDX_DATA_DIR", &dir);
        Self {
            _lock: lock,
            dir,
            prev_env,
        }
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for IsolatedDataDirGuard {
    fn drop(&mut self) {
        match self.prev_env.take() {
            Some(v) if !v.is_empty() => std::env::set_var("PCDX_DATA_DIR", v),
            _ => std::env::remove_var("PCDX_DATA_DIR"),
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}
