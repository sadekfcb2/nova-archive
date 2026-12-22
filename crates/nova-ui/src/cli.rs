use nova_compress::{CompressionRequest, create_archive};
use nova_core::{
    ArchiveFormat, CompressionLevel, CompressionMethodChoice, EncryptionMethod, OverwritePolicy,
    SecretPassword, SecurityLimits,
};
use nova_engine::{OperationCallbacks, OperationControl};
use nova_extract::{DestinationMode, ExtractionRequest, inspect_archive, run_extraction, test_archive};
use nova_formats::detect_by_extension;
use nova_platform::current_process_memory;
use std::path::PathBuf;

/// Launch intent parsed from command-line arguments (Windows Explorer verbs or headless CLI).
#[derive(Debug, Clone)]
pub enum LaunchAction {
    /// Launch GUI normally on Home view.
    GuiNormal,
    /// Launch GUI and immediately open an archive in the Archive Browser.
    GuiOpenArchive(PathBuf),
    /// Launch GUI and open Extract wizard prefilled with an archive.
    GuiExtractDialog(PathBuf),
    /// Launch GUI and enqueue Extract Here.
    GuiExtractHere(PathBuf),
    /// Launch GUI and enqueue Extract to New Archive Folder.
    GuiExtractFolder(PathBuf),
    /// Launch GUI and enqueue Integrity Test for an archive.
    GuiTestArchive(PathBuf),
    /// Launch GUI and open Compress wizard prefilled with one or more source paths.
    GuiAddToArchive(Vec<PathBuf>),
    /// Launch GUI and enqueue Compress to ZIP or 7Z for one or more source paths.
    GuiCompress { sources: Vec<PathBuf>, format: ArchiveFormat },
    /// Execute a headless CLI action and exit with code (0 = clean, 1 = error).
    CliHandled(i32),
}

pub fn parse_and_handle_cli() -> LaunchAction {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return LaunchAction::GuiNormal;
    }

    match args[0].as_str() {
        "--help" | "-h" => {
            print_help();
            return LaunchAction::CliHandled(0);
        }
        "--version" | "-V" => {
            println!("NOVA Archive v{}", env!("CARGO_PKG_VERSION"));
            return LaunchAction::CliHandled(0);
        }
        "--open" if args.len() >= 2 => {
            return LaunchAction::GuiOpenArchive(PathBuf::from(&args[1]));
        }
        "--extract-dialog" if args.len() >= 2 => {
            return LaunchAction::GuiExtractDialog(PathBuf::from(&args[1]));
        }
        "--extract-here" if args.len() >= 2 => {
            return LaunchAction::GuiExtractHere(PathBuf::from(&args[1]));
        }
        "--extract-folder" if args.len() >= 2 => {
            return LaunchAction::GuiExtractFolder(PathBuf::from(&args[1]));
        }
        "--test" if args.len() >= 2 => {
            return LaunchAction::GuiTestArchive(PathBuf::from(&args[1]));
        }
        "--add-to-archive" if args.len() >= 2 => {
            let sources = args[1..].iter().map(PathBuf::from).collect();
            return LaunchAction::GuiAddToArchive(sources);
        }
        "--compress-zip" if args.len() >= 2 => {
            let sources = args[1..].iter().map(PathBuf::from).collect();
            return LaunchAction::GuiCompress {
                sources,
                format: ArchiveFormat::Zip,
            };
        }
        "--compress-7z" if args.len() >= 2 => {
            let sources = args[1..].iter().map(PathBuf::from).collect();
            return LaunchAction::GuiCompress {
                sources,
                format: ArchiveFormat::SevenZ,
            };
        }
        "--install-shell" => {
            let code = match std::env::current_exe()
                .map_err(nova_core::NovaError::Io)
                .and_then(|exe| nova_platform::install_context_menu(&exe))
            {
                Ok(()) => {
                    println!("Installed NOVA Archive HKCU context menu.");
                    0
                }
                Err(e) => {
                    eprintln!("Failed to install context menu: {e}");
                    1
                }
            };
            return LaunchAction::CliHandled(code);
        }
        "--uninstall-shell" => {
            let code = match nova_platform::uninstall_context_menu() {
                Ok(()) => {
                    println!("Removed NOVA Archive HKCU context menu.");
                    0
                }
                Err(e) => {
                    eprintln!("Failed to remove context menu: {e}");
                    1
                }
            };
            return LaunchAction::CliHandled(code);
        }
        "--cli-list" if args.len() >= 2 => {
            let path = PathBuf::from(&args[1]);
            let pw = flag_value(&args, "--password").map(SecretPassword::new);
            let code = match inspect_archive(&path, pw.as_ref()) {
                Ok((meta, entries)) => {
                    println!(
                        "Archive: {} | Format: {} | Entries: {} | Uncompressed: {} B",
                        meta.path, meta.format, meta.entry_count, meta.total_uncompressed_size
                    );
                    for e in entries {
                        println!(
                            "  {:10} {:>12} B  {}",
                            e.compression_method, e.uncompressed_size, e.path
                        );
                    }
                    0
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    1
                }
            };
            return LaunchAction::CliHandled(code);
        }
        "--cli-extract" if args.len() >= 3 => {
            let archive = PathBuf::from(&args[1]);
            let dest = PathBuf::from(&args[2]);
            let pw = flag_value(&args, "--password").map(SecretPassword::new);
            let threads = flag_value(&args, "--threads")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(4);
            let buffer_kib = flag_value(&args, "--buffer-kib")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(128);
            let json_out = args.iter().any(|a| a == "--json");

            let mut req = ExtractionRequest::new(&archive, DestinationMode::SelectedFolder(dest));
            req.overwrite_policy = OverwritePolicy::Overwrite;
            req.worker_threads = threads;
            req.buffer_size = buffer_kib * 1024;
            let cbs = OperationCallbacks {
                password: pw,
                ..Default::default()
            };
            let code = match run_extraction(&req, &cbs, &OperationControl::default()) {
                Ok(rep) => {
                    if json_out {
                        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                    } else {
                        println!(
                            "{} | duration_ms={} | peak_ram_bytes={}",
                            rep.summary_line(),
                            rep.duration_ms,
                            rep.peak_memory_bytes
                        );
                    }
                    if rep.is_clean() { 0 } else { 2 }
                }
                Err(e) => {
                    eprintln!("Extraction failed: {e}");
                    1
                }
            };
            return LaunchAction::CliHandled(code);
        }
        "--cli-test" if args.len() >= 2 => {
            let archive = PathBuf::from(&args[1]);
            let pw = flag_value(&args, "--password").map(SecretPassword::new);
            let code = match test_archive(
                &archive,
                pw,
                SecurityLimits::default(),
                &OperationControl::default(),
            ) {
                Ok(rep) => {
                    println!(
                        "{} | duration_ms={} | peak_ram_bytes={}",
                        rep.summary_line(),
                        rep.duration_ms,
                        rep.peak_memory_bytes
                    );
                    if rep.is_clean() { 0 } else { 2 }
                }
                Err(e) => {
                    eprintln!("Verification failed: {e}");
                    1
                }
            };
            return LaunchAction::CliHandled(code);
        }
        "--cli-compress" if args.len() >= 3 => {
            let output = PathBuf::from(&args[1]);
            let source = PathBuf::from(&args[2]);
            let format = flag_value(&args, "--format")
                .and_then(|s| parse_format_str(&s))
                .or_else(|| detect_by_extension(&output))
                .unwrap_or(ArchiveFormat::Zip);
            let level = flag_value(&args, "--level")
                .map(|s| parse_level_str(&s))
                .unwrap_or(CompressionLevel::Normal);
            let threads = flag_value(&args, "--threads")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(4);
            let pw = flag_value(&args, "--password").map(SecretPassword::new);
            let solid = !args.iter().any(|a| a == "--no-solid");
            let overwrite = args.iter().any(|a| a == "--overwrite");
            let json_out = args.iter().any(|a| a == "--json");

            let mut req = CompressionRequest::new(vec![source], &output, format);
            req.level = level;
            req.method = CompressionMethodChoice::Auto;
            req.solid = solid;
            req.worker_threads = threads;
            req.allow_overwrite = overwrite;
            if let Some(p) = pw {
                req.encryption = EncryptionMethod::Aes256;
                req.password = Some(p);
            }

            let code = match create_archive(
                &req,
                &OperationCallbacks::default(),
                &OperationControl::default(),
            ) {
                Ok(res) => {
                    let mem = current_process_memory();
                    if json_out {
                        let obj = serde_json::json!({
                            "format": res.format.display_name(),
                            "files_archived": res.files_archived,
                            "total_input_bytes": res.total_input_bytes,
                            "total_output_bytes": res.total_output_bytes,
                            "duration_ms": res.duration_ms,
                            "peak_memory_bytes": res.peak_memory_bytes.max(mem.peak_working_set_bytes),
                        });
                        println!("{}", serde_json::to_string_pretty(&obj).unwrap_or_default());
                    } else {
                        println!(
                            "Created {} | files={} | in={} B | out={} B | duration_ms={} | peak_ram_bytes={}",
                            output.display(),
                            res.files_archived,
                            res.total_input_bytes,
                            res.total_output_bytes,
                            res.duration_ms,
                            res.peak_memory_bytes.max(mem.peak_working_set_bytes)
                        );
                    }
                    0
                }
                Err(e) => {
                    eprintln!("Compression failed: {e}");
                    1
                }
            };
            return LaunchAction::CliHandled(code);
        }
        other => {
            // Double-clicking an associated archive passes its path as arg[0].
            let p = PathBuf::from(other);
            if p.exists() {
                return LaunchAction::GuiOpenArchive(p);
            }
        }
    }

    LaunchAction::GuiNormal
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn parse_format_str(s: &str) -> Option<ArchiveFormat> {
    match s.to_ascii_lowercase().as_str() {
        "zip" => Some(ArchiveFormat::Zip),
        "7z" => Some(ArchiveFormat::SevenZ),
        "tar" => Some(ArchiveFormat::Tar),
        "tar.gz" | "tgz" => Some(ArchiveFormat::TarGz),
        "tar.bz2" | "tbz2" => Some(ArchiveFormat::TarBz2),
        "tar.xz" | "txz" => Some(ArchiveFormat::TarXz),
        "tar.zst" | "tzst" => Some(ArchiveFormat::TarZst),
        "gz" | "gzip" => Some(ArchiveFormat::Gzip),
        "bz2" | "bzip2" => Some(ArchiveFormat::Bzip2),
        "xz" => Some(ArchiveFormat::Xz),
        "zst" | "zstd" => Some(ArchiveFormat::Zstd),
        "lzma" => Some(ArchiveFormat::Lzma),
        "cab" => Some(ArchiveFormat::Cab),
        "cpio" => Some(ArchiveFormat::Cpio),
        _ => None,
    }
}

fn parse_level_str(s: &str) -> CompressionLevel {
    match s.to_ascii_lowercase().as_str() {
        "store" | "0" => CompressionLevel::Store,
        "fastest" | "1" => CompressionLevel::Fastest,
        "fast" | "3" => CompressionLevel::Fast,
        "max" | "maximum" | "7" | "8" => CompressionLevel::Maximum,
        "ultra" | "9" => CompressionLevel::Ultra,
        _ => CompressionLevel::Normal,
    }
}

fn print_help() {
    println!(
        "NOVA Archive v{} — High-Performance Rust Archive Manager

GUI & Explorer Shell Verbs:
  nova-archive.exe [archive_path]
  nova-archive.exe --open <archive>
  nova-archive.exe --extract-here <archive>
  nova-archive.exe --extract-folder <archive>
  nova-archive.exe --compress-zip <source>
  nova-archive.exe --compress-7z <source>
  nova-archive.exe --install-shell | --uninstall-shell

Headless CLI (Automation & Reproducible Benchmarks):
  nova-archive.exe --cli-list <archive> [--password <pw>]
  nova-archive.exe --cli-test <archive> [--password <pw>]
  nova-archive.exe --cli-extract <archive> <dest_dir> [--password <pw>] [--threads N] [--buffer-kib K] [--json]
  nova-archive.exe --cli-compress <output_archive> <source_path> [--format zip|7z|tar.zst|...] [--level store|fastest|fast|normal|maximum|ultra] [--threads N] [--overwrite] [--json]",
        env!("CARGO_PKG_VERSION")
    );
}
