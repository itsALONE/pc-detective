#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use pc_detective_x::{app::PcDetectiveApp, storage, ui, windows as pcdx_win};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

/// Lightweight non-blocking eframe startup notice that auto-closes cleanly after `auto_close_secs`
/// so a locked/inaccessible database or dual launch can NEVER hang the process indefinitely.
fn show_non_blocking_startup_notice(title: &str, message: &str, auto_close_secs: u64) {
    if pcdx_win::is_non_interactive_launch() {
        return;
    }
    let title_owned = title.to_owned();
    let msg_owned = message.to_owned();
    let deadline = Instant::now() + Duration::from_secs(auto_close_secs.max(2));
    let (plan, _) = pcdx_win::graphics::discover_graphics_backend_plan();
    let wgpu_options = plan
        .first()
        .map(pcdx_win::graphics::build_wgpu_configuration)
        .unwrap_or_default();
    let mut notice_viewport = egui::ViewportBuilder::default()
        .with_title(title_owned.clone())
        .with_inner_size([520.0, 210.0])
        .with_resizable(false);
    if let Some(icon) = pcdx_win::startup_tray::load_egui_window_icon() {
        notice_viewport = notice_viewport.with_icon(Arc::new(icon));
    }
    let opts = eframe::NativeOptions {
        viewport: notice_viewport,
        persist_window: false,
        persistence_path: None,
        wgpu_options,
        ..Default::default()
    };

    struct NoticeApp {
        message: String,
        deadline: Instant,
    }
    impl eframe::App for NoticeApp {
        fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
            let remaining = self
                .deadline
                .saturating_duration_since(Instant::now())
                .as_secs();
            if Instant::now() >= self.deadline {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
            ctx.request_repaint_after(Duration::from_millis(250));
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.add_space(6.0);
                ui.heading("PC Detective");
                ui.add_space(8.0);
                ui.label(&self.message);
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui.button("Close / إغلاق").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    ui.small(format!("Auto-closing in {remaining}s..."));
                });
            });
        }
    }

    if let Err(err) = eframe::run_native(
        &title_owned,
        opts,
        Box::new(move |cc| {
            ui::configure_workstation_theme_and_fonts(&cc.egui_ctx);
            Ok(Box::new(NoticeApp {
                message: msg_owned,
                deadline,
            }))
        }),
    ) {
        warn!("Startup notice UI failed to initialize ({err}); falling back to native dialog.");
        pcdx_win::show_error_box(title, message);
    }
}

fn main() -> eframe::Result<()> {
    #[cfg(target_os = "windows")]
    unsafe {
        let _ = windows::Win32::System::LibraryLoader::SetDefaultDllDirectories(
            windows::Win32::System::LibraryLoader::LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
    }
    let startup_instant = Instant::now();
    pc_detective_x::diagnostics::crash_log::install_panic_hook();

    if let Some(enable_broker) = std::env::args().find_map(|arg| match arg.as_str() {
        "--enable-authorized-thermal-broker" => Some(true),
        "--disable-thermal-broker-config" => Some(false),
        _ => None,
    }) {
        let data_dir = pc_detective_x::settings::app_data_directory();
        match pc_detective_x::settings::AppSettings::configure_authorized_thermal_broker(
            enable_broker,
        ) {
            Ok(_) => {
                let msg = if enable_broker {
                    "Installer opt-in merged: native_thermal_broker_enabled=true (unrelated settings preserved)."
                } else {
                    "Uninstaller config update merged: native_thermal_broker_enabled=false (unrelated settings preserved)."
                };
                pcdx_win::write_startup_diagnostic_log(&data_dir, "INFO", msg);
                std::process::exit(0);
            }
            Err(e) => {
                let msg = format!(
                    "Failed updating authorized thermal broker configuration (enable={enable_broker}): {e}"
                );
                eprintln!("{msg}");
                pcdx_win::write_startup_diagnostic_log(&data_dir, "ERROR", &msg);
                std::process::exit(2);
            }
        }
    }

    let cli_safe_mode = std::env::args().any(|arg| arg == "--safe-mode" || arg == "--safe")
        || matches!(
            std::env::var("PCDX_SAFE_MODE").as_deref(),
            Ok("1" | "true" | "TRUE" | "yes" | "YES")
        );
    let cli_start_minimized =
        pc_detective_x::settings::parse_start_minimized_from_args(std::env::args())
            && !cli_safe_mode
            && std::env::var("PCDX_SCREENSHOT_BMP").is_err();
    let app_window_icon = pcdx_win::startup_tray::load_egui_window_icon().map(Arc::new);

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    info!(
        safe_mode = cli_safe_mode,
        "Initializing PC Detective Native Rust Engine..."
    );

    let data_dir = pc_detective_x::settings::app_data_directory();
    if let Err(e) = std::fs::create_dir_all(&data_dir) {
        let msg = format!(
            "Unable to initialize application data directory ({}):\n{e}",
            data_dir.display()
        );
        error!("{msg}");
        eprintln!("{msg}");
        show_non_blocking_startup_notice("PC Detective", &msg, 8);
        std::process::exit(2);
    }
    let db_path = data_dir.join("telemetry.redb");

    let init_size = if let Ok(raw) = std::env::var("PCDX_WINDOW_SIZE") {
        let mut parts = raw.trim().split('x');
        if let (Some(w), Some(h)) = (
            parts.next().and_then(|s| s.parse::<f32>().ok()),
            parts.next().and_then(|s| s.parse::<f32>().ok()),
        ) {
            [w.clamp(1100.0, 3840.0), h.clamp(680.0, 2160.0)]
        } else {
            [1440.0, 900.0]
        }
    } else if std::env::var("PCDX_DEMO_TAB15").is_ok() {
        [1560.0, 960.0]
    } else {
        [1440.0, 900.0]
    };
    let storage = match storage::TelemetryStore::open_resilient(
        &db_path,
        Duration::from_millis(600),
    ) {
        Ok((s, recovery_note)) => {
            if let Some(note) = recovery_note {
                warn!("{note}");
                pcdx_win::write_startup_diagnostic_log(&data_dir, "WARN", &note);
            }
            Arc::new(s)
        }
        Err(e) => {
            // Most common cause: another PC DETECTIVE X instance owns the database.
            let is_locked = matches!(e, redb::Error::DatabaseAlreadyOpen);
            let msg = if is_locked {
                "PC Detective is already running (telemetry database lock held by an active instance). Switched to existing window when available."
                    .to_string()
            } else {
                format!(
                    "Could not open telemetry database ({}):\n{e}",
                    db_path.display()
                )
            };
            error!("{msg}");
            pcdx_win::write_startup_diagnostic_log(
                &data_dir,
                if is_locked { "WARN" } else { "ERROR" },
                &msg,
            );
            let activated = if is_locked {
                pcdx_win::bring_existing_window_to_front("PC Detective")
            } else {
                false
            };
            if !activated {
                show_non_blocking_startup_notice("PC Detective", &msg, 6);
            }
            std::process::exit(2);
        }
    };

    let (backend_plan, probe_notes) = pcdx_win::graphics::discover_graphics_backend_plan();
    for note in &probe_notes {
        info!("{note}");
        pcdx_win::write_startup_diagnostic_log(&data_dir, "INFO", note);
    }

    let mut failures: Vec<(String, String)> = Vec::new();
    for (idx, attempt) in backend_plan.iter().enumerate() {
        let attempt_num = idx + 1;
        let total_attempts = backend_plan.len();
        info!(
            attempt = attempt_num,
            total = total_attempts,
            backend = attempt.label,
            software_fallback = attempt.is_software_fallback,
            "Launching GUI with graphics backend candidate..."
        );

        let mut main_viewport = egui::ViewportBuilder::default()
            .with_title("PC Detective — Windows Diagnostics, FPS Forensics & Safe Optimizer")
            .with_inner_size(init_size)
            .with_min_inner_size([1100.0, 680.0]);
        if let Some(ref icon) = app_window_icon {
            main_viewport = main_viewport.with_icon(Arc::clone(icon));
        }
        if cli_start_minimized {
            main_viewport = main_viewport.with_visible(false).with_active(false);
        }
        let native_options = eframe::NativeOptions {
            viewport: main_viewport,
            persist_window: false,
            persistence_path: None,
            wgpu_options: pcdx_win::graphics::build_wgpu_configuration(attempt),
            // Reactive mode: egui only repaints on input or explicit request_repaint_after
            ..Default::default()
        };

        let storage_for_run = Arc::clone(&storage);
        let data_dir_for_run = data_dir.clone();
        let app_started = Arc::new(AtomicBool::new(false));
        let app_started_flag = Arc::clone(&app_started);

        match eframe::run_native(
            "PC Detective",
            native_options,
            Box::new(move |cc| {
                app_started_flag.store(true, Ordering::Release);
                if let Some(render_state) = &cc.wgpu_render_state {
                    let info_summary = pcdx_win::graphics::format_active_adapter_summary(
                        &render_state.adapter.get_info(),
                    );
                    info!("{info_summary}");
                    pcdx_win::write_startup_diagnostic_log(
                        &data_dir_for_run,
                        "INFO",
                        &info_summary,
                    );
                } else {
                    warn!("eframe started without wgpu_render_state metadata.");
                }
                ui::configure_workstation_theme_and_fonts(&cc.egui_ctx);
                Ok(Box::new(PcDetectiveApp::new_with_options(
                    cc,
                    storage_for_run,
                    startup_instant.elapsed(),
                    cli_safe_mode,
                )))
            }),
        ) {
            Ok(()) => return Ok(()),
            Err(err) => {
                if app_started.load(Ordering::Acquire) {
                    let msg = format!(
                        "PC Detective exited with a graphics/runtime error after launch: {err}"
                    );
                    error!("{msg}");
                    pcdx_win::write_startup_diagnostic_log(&data_dir, "ERROR", &msg);
                    return Err(err);
                }
                let err_str = err.to_string();
                let warn_msg = format!(
                    "Graphics backend '{}' failed during initialization ({attempt_num}/{total_attempts}): {err_str}",
                    attempt.label
                );
                warn!("{warn_msg}");
                pcdx_win::write_startup_diagnostic_log(&data_dir, "WARN", &warn_msg);
                failures.push((attempt.label.to_string(), err_str));
            }
        }
    }

    let fatal_msg = pcdx_win::graphics::format_graphics_init_failure_message(&failures, &data_dir);
    error!("{fatal_msg}");
    pcdx_win::write_startup_diagnostic_log(&data_dir, "ERROR", &fatal_msg);
    pcdx_win::show_error_box("PC Detective — Graphics Initialization Failed", &fatal_msg);
    std::process::exit(1);
}
