#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use pc_detective_x::{app::PcDetectiveApp, storage, ui, windows as pcdx_win};
use std::sync::Arc;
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
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(title_owned.clone())
            .with_inner_size([520.0, 210.0])
            .with_resizable(false),
        persist_window: false,
        persistence_path: None,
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
                ui.heading("PC DETECTIVE X");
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

    let _ = eframe::run_native(
        &title_owned,
        opts,
        Box::new(move |cc| {
            ui::configure_workstation_theme_and_fonts(&cc.egui_ctx);
            Ok(Box::new(NoticeApp {
                message: msg_owned,
                deadline,
            }))
        }),
    );
}

fn main() -> eframe::Result<()> {
    let startup_instant = Instant::now();
    pc_detective_x::diagnostics::crash_log::install_panic_hook();
    let cli_safe_mode = std::env::args().any(|arg| arg == "--safe-mode" || arg == "--safe")
        || matches!(
            std::env::var("PCDX_SAFE_MODE").as_deref(),
            Ok("1" | "true" | "TRUE" | "yes" | "YES")
        );

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    info!(
        safe_mode = cli_safe_mode,
        "Initializing PC DETECTIVE X Native Rust Engine..."
    );

    let data_dir = pc_detective_x::settings::app_data_directory();
    if let Err(e) = std::fs::create_dir_all(&data_dir) {
        let msg = format!(
            "Unable to initialize application data directory ({}):\n{e}",
            data_dir.display()
        );
        error!("{msg}");
        eprintln!("{msg}");
        show_non_blocking_startup_notice("PC DETECTIVE X", &msg, 8);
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
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("PC DETECTIVE X — Native Windows Hardware & Freeze Forensics")
            .with_inner_size(init_size)
            .with_min_inner_size([1100.0, 680.0]),
        persist_window: false,
        persistence_path: None,
        // Reactive mode: egui only repaints on input or explicit request_repaint_after
        ..Default::default()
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
                "PC DETECTIVE X is already running (telemetry database lock held by an active instance). Switched to existing window when available."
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
                pcdx_win::bring_existing_window_to_front("PC DETECTIVE X")
            } else {
                false
            };
            if !activated {
                show_non_blocking_startup_notice("PC DETECTIVE X", &msg, 6);
            }
            std::process::exit(2);
        }
    };

    eframe::run_native(
        "PC DETECTIVE X",
        native_options,
        Box::new(move |cc| {
            ui::configure_workstation_theme_and_fonts(&cc.egui_ctx);
            Ok(Box::new(PcDetectiveApp::new_with_options(
                cc,
                storage,
                startup_instant.elapsed(),
                cli_safe_mode,
            )))
        }),
    )
}
