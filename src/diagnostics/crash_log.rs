use std::backtrace::Backtrace;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, Once, OnceLock};

#[derive(Debug, Clone, Default)]
pub struct CrashBreadcrumbs {
    pub active_tab: String,
    pub active_subpage: String,
    pub language: String,
    pub view_mode: String,
    pub safe_mode: bool,
    pub compare_session_a_id: Option<String>,
    pub compare_session_b_id: Option<String>,
    pub viewed_saved_session_id: Option<String>,
}

static BREADCRUMBS: OnceLock<Mutex<CrashBreadcrumbs>> = OnceLock::new();
static HOOK_ONCE: Once = Once::new();

fn store() -> &'static Mutex<CrashBreadcrumbs> {
    BREADCRUMBS.get_or_init(|| Mutex::new(CrashBreadcrumbs::default()))
}

/// Records the latest UI navigation / compare state cleanly without blocking rendering.
pub fn update_crash_breadcrumbs(snapshot: CrashBreadcrumbs) {
    if let Ok(mut guard) = store().try_lock() {
        *guard = snapshot;
    }
}

pub fn current_crash_breadcrumbs() -> CrashBreadcrumbs {
    store().try_lock().map(|g| g.clone()).unwrap_or_default()
}

/// Formats and writes a diagnostic crash log under `<data_dir>/logs/last_panic.log`
/// plus a bounded timestamped archive copy.
pub fn write_crash_report_to_dir(
    data_dir: &Path,
    panic_msg: &str,
    location: Option<&str>,
    backtrace_str: &str,
) -> std::io::Result<PathBuf> {
    let logs_dir = data_dir.join("logs");
    fs::create_dir_all(&logs_dir)?;

    let crumbs = current_crash_breadcrumbs();
    let now_utc = chrono::Utc::now();
    let report = format!(
        "PC DETECTIVE X — Crash / Panic Report\n\
         Timestamp (UTC): {}\n\
         Location: {}\n\
         Message: {}\n\
         \n\
         UI State Breadcrumbs:\n\
         - Active Tab: {}\n\
         - Active Subpage: {}\n\
         - Language: {}\n\
         - View Mode: {}\n\
         - Safe Mode: {}\n\
         - Compare Session A ID: {}\n\
         - Compare Session B ID: {}\n\
         - Viewed Archive Session ID: {}\n\
         \n\
         Backtrace:\n\
         {}\n",
        now_utc.to_rfc3339(),
        location.unwrap_or("<unknown>"),
        panic_msg,
        if crumbs.active_tab.is_empty() {
            "<unset>"
        } else {
            &crumbs.active_tab
        },
        if crumbs.active_subpage.is_empty() {
            "<unset>"
        } else {
            &crumbs.active_subpage
        },
        if crumbs.language.is_empty() {
            "<unset>"
        } else {
            &crumbs.language
        },
        if crumbs.view_mode.is_empty() {
            "<unset>"
        } else {
            &crumbs.view_mode
        },
        crumbs.safe_mode,
        crumbs.compare_session_a_id.as_deref().unwrap_or("<none>"),
        crumbs.compare_session_b_id.as_deref().unwrap_or("<none>"),
        crumbs
            .viewed_saved_session_id
            .as_deref()
            .unwrap_or("<none>"),
        backtrace_str
    );

    let last_path = logs_dir.join("last_panic.log");
    fs::write(&last_path, &report)?;

    let ts_name = format!("panic_{}.log", now_utc.timestamp_millis());
    let _ = fs::write(logs_dir.join(&ts_name), &report);

    // Keep at most the 5 newest timestamped panic logs to prevent unbounded growth
    if let Ok(rd) = fs::read_dir(&logs_dir) {
        let mut archives: Vec<(std::time::SystemTime, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                let name = p.file_name()?.to_str()?;
                if name.starts_with("panic_") && name.ends_with(".log") {
                    let mtime = e.metadata().ok()?.modified().ok()?;
                    Some((mtime, p))
                } else {
                    None
                }
            })
            .collect();
        archives.sort_by(|a, b| b.0.cmp(&a.0));
        for (_, old) in archives.into_iter().skip(5) {
            let _ = fs::remove_file(old);
        }
    }

    Ok(last_path)
}

/// Installs an idempotent panic hook that writes local diagnostics before process termination.
pub fn install_panic_hook() {
    HOOK_ONCE.call_once(|| {
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
                (*s).to_owned()
            } else if let Some(s) = info.payload().downcast_ref::<String>() {
                s.clone()
            } else {
                "Unknown panic payload".to_owned()
            };
            let loc = info
                .location()
                .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()));
            let bt = Backtrace::force_capture();
            let bt_text = format!("{bt}");
            let data_dir = crate::settings::app_data_directory();
            if let Ok(path) = write_crash_report_to_dir(&data_dir, &msg, loc.as_deref(), &bt_text) {
                tracing::error!(
                    panic_log = %path.display(),
                    location = loc.as_deref().unwrap_or("<unknown>"),
                    "Unhandled panic captured: {msg}"
                );
            }
            default_hook(info);
        }));
    });
}
