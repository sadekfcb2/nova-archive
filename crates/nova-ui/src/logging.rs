use nova_core::{NovaError, NovaResult};
use nova_formats::all_capabilities;
use nova_platform::{app_data_dir, current_process_memory};
use std::fs;
use std::path::{Path, PathBuf};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::prelude::*;

pub struct LoggingHandle {
    pub log_dir: PathBuf,
    _guard: Option<WorkerGuard>,
}

/// Initialize structured tracing logging writing daily rolling log files to Windows AppData.
/// Passwords are never logged (`SecretPassword` redacts itself in `Debug`).
pub fn init_logging() -> LoggingHandle {
    let log_dir = app_data_dir().join("logs");
    let _ = fs::create_dir_all(&log_dir);

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,nova_engine=info,nova_extract=info,nova_compress=info,nova_queue=info,nova_security=warn"));

    let file_appender = tracing_appender::rolling::daily(&log_dir, "nova-archive.log");
    let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);

    let file_layer = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_target(true)
        .with_writer(non_blocking);

    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(file_layer)
        .try_init();

    tracing::info!(log_dir = %log_dir.display(), "NOVA Archive logging initialized");

    LoggingHandle {
        log_dir,
        _guard: Some(guard),
    }
}

/// Export diagnostic report + recent log file contents into a single shareable file.
pub fn export_diagnostic_bundle(log_dir: &Path, destination: &Path) -> NovaResult<()> {
    let mem = current_process_memory();
    let mut bundle = String::new();
    bundle.push_str("=== NOVA ARCHIVE DIAGNOSTIC REPORT ===\n");
    bundle.push_str(&format!("Generated UTC: {}\n", chrono::Utc::now().to_rfc3339()));
    bundle.push_str(&format!("Version: {}\n", env!("CARGO_PKG_VERSION")));
    bundle.push_str(&format!(
        "Working Set: {} bytes | Peak Working Set: {} bytes\n",
        mem.working_set_bytes, mem.peak_working_set_bytes
    ));
    bundle.push_str(&format!(
        "Logical CPUs: {}\n\n",
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    ));

    bundle.push_str("--- Format Capabilities ---\n");
    for cap in all_capabilities() {
        bundle.push_str(&format!(
            "{:10} | {:18} | R={} W={} | {}\n",
            cap.format.display_name(),
            cap.support_level.as_str(),
            cap.can_read,
            cap.can_write,
            cap.limitations
        ));
    }

    bundle.push_str("\n--- Recent Log Files ---\n");
    if let Ok(entries) = fs::read_dir(log_dir) {
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        for log_file in files.into_iter().rev().take(3) {
            bundle.push_str(&format!("\n>>> {} <<<\n", log_file.display()));
            if let Ok(text) = fs::read_to_string(&log_file) {
                let tail: String = text
                    .lines()
                    .rev()
                    .take(250)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join("\n");
                bundle.push_str(&tail);
                bundle.push('\n');
            }
        }
    }

    fs::write(destination, bundle)
        .map_err(|e| NovaError::from_io_with_path(e, destination.display().to_string()))?;
    Ok(())
}
