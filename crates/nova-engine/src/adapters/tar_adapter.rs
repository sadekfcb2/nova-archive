use crate::sink::{
    ActiveEntryWriter, PreparedSink, ProgressTracker, StickyOverwriteState,
    create_validated_directory, stream_reader_into_sink,
};
use crate::traits::{ExtractionPlan, OperationCallbacks, OperationControl};
use chrono::DateTime;
use nova_core::{ArchiveEntry, ArchiveFormat, ArchiveMetadata, EntryKind, NovaError, NovaResult};
use nova_integrity::{EntryVerificationRecord, IntegrityReport};
use nova_platform::{current_process_memory, to_extended_length_path};
use nova_security::ExtractionGuard;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::Path;
use std::time::Instant;

fn open_tar_decoder(path: &Path, format: ArchiveFormat) -> NovaResult<Box<dyn Read>> {
    let file = File::open(to_extended_length_path(path))
        .map_err(|e| NovaError::from_io_with_path(e, path.display().to_string()))?;
    let buffered = BufReader::with_capacity(128 * 1024, file);
    match format {
        ArchiveFormat::Tar => Ok(Box::new(buffered)),
        ArchiveFormat::TarGz => Ok(Box::new(flate2::read::MultiGzDecoder::new(buffered))),
        ArchiveFormat::TarBz2 => Ok(Box::new(bzip2::read::MultiBzDecoder::new(buffered))),
        ArchiveFormat::TarXz => Ok(Box::new(lzma_rust2::XzReader::new(buffered, true))),
        ArchiveFormat::TarZst => {
            let dec = zstd::stream::read::Decoder::new(buffered).map_err(|e| {
                NovaError::DamagedHeader {
                    details: format!("Invalid Zstandard stream: {e}"),
                }
            })?;
            Ok(Box::new(dec))
        }
        _ => Err(NovaError::UnsupportedFormat {
            details: format!("Format {format} is not a TAR container"),
        }),
    }
}

pub fn inspect_tar(
    path: &Path,
    format: ArchiveFormat,
) -> NovaResult<(ArchiveMetadata, Vec<ArchiveEntry>)> {
    let file_size = fs::metadata(to_extended_length_path(path))
        .map(|m| m.len())
        .unwrap_or(0);
    let decoder = open_tar_decoder(path, format)?;
    let mut archive = tar::Archive::new(decoder);

    let mut entries = Vec::new();
    let mut total_uncompressed = 0u64;

    let iter = archive.entries().map_err(|e| NovaError::DamagedHeader {
        details: e.to_string(),
    })?;

    for (idx, item) in iter.enumerate() {
        let entry = item.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                NovaError::TruncatedArchive {
                    entry: None,
                    details: e.to_string(),
                }
            } else {
                NovaError::DamagedHeader {
                    details: e.to_string(),
                }
            }
        })?;
        let header = entry.header();
        let entry_path = entry
            .path()
            .map_err(|e| NovaError::DamagedHeader {
                details: e.to_string(),
            })?
            .to_string_lossy()
            .into_owned();
        let kind = tar_entry_kind(header.entry_type());
        let size = header.size().unwrap_or(0);
        let modified = header
            .mtime()
            .ok()
            .and_then(|t| DateTime::from_timestamp(t as i64, 0));
        let link_target = entry
            .link_name()
            .ok()
            .flatten()
            .map(|p| p.to_string_lossy().into_owned());

        total_uncompressed = total_uncompressed.saturating_add(size);

        entries.push(ArchiveEntry {
            index: idx,
            path: entry_path,
            kind,
            uncompressed_size: size,
            compressed_size: None,
            modified,
            crc32: None,
            expected_checksum_hex: None,
            checksum_algorithm: Some("TAR-Header".to_string()),
            compression_method: format.display_name().to_string(),
            is_encrypted: false,
            is_solid: format != ArchiveFormat::Tar,
            link_target,
            attributes: header.mode().ok(),
        });
    }

    let meta = ArchiveMetadata {
        path: path.display().to_string(),
        format,
        file_size,
        entry_count: entries.len(),
        total_uncompressed_size: total_uncompressed,
        total_compressed_size: file_size,
        is_solid: format != ArchiveFormat::Tar,
        is_encrypted: false,
        is_multi_volume: false,
        has_recovery_record: false,
        engine_name: format!("tar 0.4 ({})", format.display_name()),
    };
    Ok((meta, entries))
}

pub fn extract_tar(
    plan: &ExtractionPlan,
    format: ArchiveFormat,
    callbacks: &OperationCallbacks,
    control: &OperationControl,
) -> NovaResult<IntegrityReport> {
    let start = Instant::now();
    let op_name = if plan.test_only { "test" } else { "extract" };
    let mut report = IntegrityReport::new(
        plan.archive_path.display().to_string(),
        format,
        op_name,
    );
    report.is_solid_archive = format != ArchiveFormat::Tar;

    let decoder = open_tar_decoder(&plan.archive_path, format)?;
    let mut archive = tar::Archive::new(decoder);

    let mut guard = ExtractionGuard::new(plan.security_limits.clone());
    let mut overwrite_state = StickyOverwriteState::new(plan.overwrite_policy);
    let mut progress = ProgressTracker::new(None, None, callbacks.clone());
    let mut buf = vec![0u8; plan.buffer_size.clamp(32 * 1024, 2 * 1024 * 1024)];

    let iter = archive.entries().map_err(|e| NovaError::DamagedHeader {
        details: e.to_string(),
    })?;

    for item in iter {
        if control.check_state().is_err() {
            report.cancelled = true;
            break;
        }

        let entry = match item {
            Ok(e) => e,
            Err(e) => {
                let err = if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    NovaError::TruncatedArchive {
                        entry: None,
                        details: e.to_string(),
                    }
                } else {
                    NovaError::DecompressionFailed {
                        entry: plan.archive_path.display().to_string(),
                        details: e.to_string(),
                    }
                };
                report.push(EntryVerificationRecord::from_error(
                    plan.archive_path.display().to_string(),
                    &err,
                    0,
                ));
                break;
            }
        };

        let header = entry.header();
        let entry_name = match entry.path() {
            Ok(p) => p.to_string_lossy().into_owned(),
            Err(e) => {
                let err = NovaError::DamagedHeader {
                    details: e.to_string(),
                };
                report.push(EntryVerificationRecord::from_error("<invalid-path>", &err, 0));
                if !plan.continue_on_error {
                    break;
                }
                continue;
            }
        };

        if !plan.matches_selection(&entry_name) {
            continue;
        }

        let kind = tar_entry_kind(header.entry_type());
        let declared_size = header.size().unwrap_or(0);
        let modified = header
            .mtime()
            .ok()
            .and_then(|t| DateTime::from_timestamp(t as i64, 0));

        progress.set_entry(&entry_name);

        if kind == EntryKind::Directory {
            if let Err(err) = create_validated_directory(&entry_name, plan, &mut guard) {
                report.push(EntryVerificationRecord::from_error(&entry_name, &err, 0));
                if !plan.continue_on_error {
                    break;
                }
            }
            continue;
        }

        let prepared = ActiveEntryWriter::prepare(
            &entry_name,
            kind,
            declared_size,
            None,
            modified,
            None,
            None,
            plan,
            &mut guard,
            &mut overwrite_state,
            callbacks,
        );

        let mut sink = match prepared {
            Ok(PreparedSink::SkipExisting(rec)) => {
                report.push(rec);
                progress.finish_file();
                continue;
            }
            Ok(PreparedSink::Active(w)) => w,
            Err(NovaError::Cancelled) => {
                report.cancelled = true;
                break;
            }
            Err(err) => {
                report.push(EntryVerificationRecord::from_error(&entry_name, &err, 0));
                if !plan.continue_on_error {
                    break;
                }
                continue;
            }
        };

        match stream_reader_into_sink(
            entry,
            &mut sink,
            &mut buf,
            &mut guard,
            control,
            &mut progress,
            &entry_name,
        ) {
            Ok(()) => match sink.finish_and_verify() {
                Ok(rec) => {
                    report.push(rec);
                    progress.finish_file();
                    if callbacks.stream_factory.is_some() {
                        break;
                    }
                }
                Err(err) => {
                    report.push(EntryVerificationRecord::from_error(&entry_name, &err, 0));
                    if !plan.continue_on_error {
                        break;
                    }
                }
            },
            Err(NovaError::Cancelled) => {
                sink.abort();
                report.cancelled = true;
                break;
            }
            Err(err) => {
                let bytes = sink.bytes_written();
                sink.abort();
                report.push(EntryVerificationRecord::from_error(&entry_name, &err, bytes));
                // Compressed TAR stream corruption invalidates the rest of the stream.
                if format != ArchiveFormat::Tar || !plan.continue_on_error {
                    break;
                }
            }
        }
    }

    progress.emit(true);
    let mem = current_process_memory();
    report.finalize(start.elapsed().as_millis() as u64, mem.peak_working_set_bytes);
    Ok(report)
}

fn tar_entry_kind(ty: tar::EntryType) -> EntryKind {
    match ty {
        tar::EntryType::Directory => EntryKind::Directory,
        tar::EntryType::Symlink => EntryKind::Symlink,
        tar::EntryType::Link => EntryKind::Hardlink,
        tar::EntryType::Regular | tar::EntryType::Continuous => EntryKind::File,
        _ => EntryKind::Other,
    }
}
