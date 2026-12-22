use crate::sink::{
    ActiveEntryWriter, PreparedSink, ProgressTracker, StickyOverwriteState,
    create_validated_directory, stream_reader_into_sink,
};
use crate::traits::{ExtractionPlan, OperationCallbacks, OperationControl};
use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use nova_core::{
    ArchiveEntry, ArchiveFormat, ArchiveMetadata, EntryKind, NovaError, NovaResult, SecretPassword,
};
use nova_integrity::{
    ChecksumAlgorithm, ChecksumValue, EntryVerificationRecord, IntegrityReport,
};
use nova_platform::{current_process_memory, to_extended_length_path};
use nova_security::ExtractionGuard;
use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;
use std::time::Instant;
use zip::ZipArchive;
use zip::result::ZipError;

pub fn inspect_zip(
    path: &Path,
    _password: Option<&SecretPassword>,
) -> NovaResult<(ArchiveMetadata, Vec<ArchiveEntry>)> {
    let file_size = fs::metadata(to_extended_length_path(path))
        .map(|m| m.len())
        .unwrap_or(0);
    let file = File::open(to_extended_length_path(path))
        .map_err(|e| NovaError::from_io_with_path(e, path.display().to_string()))?;
    let mut archive = ZipArchive::new(BufReader::with_capacity(64 * 1024, file))
        .map_err(|e| map_zip_err(e, ""))?;

    let mut entries = Vec::with_capacity(archive.len());
    let mut total_uncompressed = 0u64;
    let mut total_compressed = 0u64;
    let mut any_encrypted = false;

    for i in 0..archive.len() {
        let entry = archive.by_index_raw(i).map_err(|e| map_zip_err(e, ""))?;
        let name = entry
            .name()
            .map_err(|e| map_zip_err(e, ""))?
            .into_owned();
        let kind = if entry.is_dir() {
            EntryKind::Directory
        } else if entry.is_symlink() {
            EntryKind::Symlink
        } else {
            EntryKind::File
        };
        let uncompressed = entry.size();
        let compressed = entry.compressed_size();
        let encrypted = entry.encrypted();
        if encrypted {
            any_encrypted = true;
        }
        total_uncompressed = total_uncompressed.saturating_add(uncompressed);
        total_compressed = total_compressed.saturating_add(compressed);

        let modified = entry.last_modified().and_then(zip_datetime_to_utc);
        let crc = entry.crc32();

        entries.push(ArchiveEntry {
            index: i,
            path: name,
            kind,
            uncompressed_size: uncompressed,
            compressed_size: Some(compressed),
            modified,
            crc32: Some(crc),
            expected_checksum_hex: Some(format!("{crc:08x}")),
            checksum_algorithm: Some("CRC32".to_string()),
            compression_method: format!("{:?}", entry.compression()),
            is_encrypted: encrypted,
            is_solid: false,
            link_target: None,
            attributes: entry.unix_mode(),
        });
    }

    let meta = ArchiveMetadata {
        path: path.display().to_string(),
        format: ArchiveFormat::Zip,
        file_size,
        entry_count: entries.len(),
        total_uncompressed_size: total_uncompressed,
        total_compressed_size: total_compressed,
        is_solid: false,
        is_encrypted: any_encrypted,
        is_multi_volume: false,
        has_recovery_record: false,
        engine_name: "zip 9.10 (zlib-rs)".to_string(),
    };
    Ok((meta, entries))
}

pub fn extract_zip(
    plan: &ExtractionPlan,
    callbacks: &OperationCallbacks,
    control: &OperationControl,
) -> NovaResult<IntegrityReport> {
    let start = Instant::now();
    let op_name = if plan.test_only { "test" } else { "extract" };
    let mut report = IntegrityReport::new(
        plan.archive_path.display().to_string(),
        ArchiveFormat::Zip,
        op_name,
    );

    let file = File::open(to_extended_length_path(&plan.archive_path))
        .map_err(|e| NovaError::from_io_with_path(e, plan.archive_path.display().to_string()))?;
    let mut archive = ZipArchive::new(BufReader::with_capacity(64 * 1024, file))
        .map_err(|e| map_zip_err(e, ""))?;

    // Compute progress totals from Central Directory without touching payloads.
    // Fast O(1) index lookup when streaming a single exact entry (e.g. direct drag-out),
    // avoiding an unnecessary full scan over large ZIP central directories.
    let single_fast_idx = if callbacks.stream_factory.is_some() {
        plan.selected_entries
            .as_ref()
            .filter(|s| s.len() == 1)
            .and_then(|s| s.iter().next())
            .and_then(|name| {
                archive
                    .index_for_name(name)
                    .or_else(|| archive.index_for_name(&name.replace('\\', "/")))
            })
    } else {
        None
    };

    let mut total_files = 0u64;
    let mut total_bytes = 0u64;
    let indices: Vec<usize> = if let Some(idx) = single_fast_idx {
        if let Ok(raw) = archive.by_index_raw(idx) {
            total_files = 1;
            total_bytes = raw.size();
        }
        vec![idx]
    } else {
        for i in 0..archive.len() {
            if let Ok(raw) = archive.by_index_raw(i) {
                if let Ok(name) = raw.name() {
                    if !raw.is_dir() && plan.matches_selection(&name) {
                        total_files += 1;
                        total_bytes = total_bytes.saturating_add(raw.size());
                    }
                }
            }
        }
        (0..archive.len()).collect()
    };

    let mut guard = ExtractionGuard::new(plan.security_limits.clone());
    let mut overwrite_state = StickyOverwriteState::new(plan.overwrite_policy);
    let mut progress = ProgressTracker::new(Some(total_files), Some(total_bytes), callbacks.clone());
    let mut buf = vec![0u8; plan.buffer_size.clamp(32 * 1024, 2 * 1024 * 1024)];

    for i in indices {
        if control.check_state().is_err() {
            report.cancelled = true;
            break;
        }

        // Peek entry header metadata first so we can check selection, symlinks, and encryption cleanly.
        let (entry_name, kind, declared_size, compressed_size, modified, expected_crc, is_encrypted) = {
            let raw = match archive.by_index_raw(i) {
                Ok(r) => r,
                Err(e) => {
                    let err = map_zip_err(e, &format!("entry#{i}"));
                    report.push(EntryVerificationRecord::from_error(
                        format!("entry#{i}"),
                        &err,
                        0,
                    ));
                    if !plan.continue_on_error {
                        break;
                    }
                    continue;
                }
            };
            let name = match raw.name() {
                Ok(n) => n.into_owned(),
                Err(e) => {
                    let err = map_zip_err(e, &format!("entry#{i}"));
                    report.push(EntryVerificationRecord::from_error(
                        format!("entry#{i}"),
                        &err,
                        0,
                    ));
                    continue;
                }
            };
            let kind = if raw.is_dir() {
                EntryKind::Directory
            } else if raw.is_symlink() {
                EntryKind::Symlink
            } else {
                EntryKind::File
            };
            (
                name,
                kind,
                raw.size(),
                Some(raw.compressed_size()),
                raw.last_modified().and_then(zip_datetime_to_utc),
                raw.crc32(),
                raw.encrypted(),
            )
        };

        if !plan.matches_selection(&entry_name) {
            continue;
        }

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

        // Open entry (decrypting if encrypted).
        let open_res = if is_encrypted {
            match callbacks.password.as_ref() {
                Some(pw) => archive
                    .by_index_decrypt(i, pw.expose().as_bytes())
                    .map_err(|e| map_zip_err(e, &entry_name)),
                None => Err(NovaError::PasswordRequired {
                    entry: entry_name.clone(),
                }),
            }
        } else {
            archive.by_index(i).map_err(|e| map_zip_err(e, &entry_name))
        };

        let entry_reader = match open_res {
            Ok(r) => r,
            Err(err) => {
                report.push(EntryVerificationRecord::from_error(&entry_name, &err, 0));
                if !plan.continue_on_error {
                    break;
                }
                continue;
            }
        };

        // Note: WinZip AE-2 encrypted entries store CRC32 = 0 in the header and rely on AES HMAC-SHA1-80
        // verified by `zip 9.10` during streaming; only compare CRC32 when non-zero or unencrypted.
        let expected_checksum = if is_encrypted && expected_crc == 0 {
            None
        } else {
            Some(ChecksumValue::crc32(expected_crc))
        };
        let checksum_alg = expected_checksum.as_ref().map(|_| ChecksumAlgorithm::Crc32);

        let prepared = ActiveEntryWriter::prepare(
            &entry_name,
            kind,
            declared_size,
            compressed_size,
            modified,
            expected_checksum,
            checksum_alg,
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

        let stream_res = stream_reader_into_sink(
            entry_reader,
            &mut sink,
            &mut buf,
            &mut guard,
            control,
            &mut progress,
            &entry_name,
        );

        match stream_res {
            Ok(()) => match sink.finish_and_verify() {
                Ok(rec) => {
                    report.push(rec);
                    progress.finish_file();
                    if callbacks.stream_factory.is_some()
                        || (plan.selected_entries.is_some()
                            && progress.files_completed >= total_files)
                    {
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
            Err(NovaError::InvalidChecksum { .. }) => {
                // Let `finish_and_verify` produce the exact expected vs calculated CRC32 mismatch!
                let bytes = sink.bytes_written();
                match sink.finish_and_verify() {
                    Ok(rec) => report.push(rec),
                    Err(crc_err) => {
                        report.push(EntryVerificationRecord::from_error(
                            &entry_name,
                            &crc_err,
                            bytes,
                        ));
                    }
                }
                if !plan.continue_on_error {
                    break;
                }
            }
            Err(err) => {
                let bytes = sink.bytes_written();
                sink.abort();
                report.push(EntryVerificationRecord::from_error(&entry_name, &err, bytes));
                if !plan.continue_on_error {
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

fn zip_datetime_to_utc(dt: zip::DateTime) -> Option<DateTime<Utc>> {
    let date = NaiveDate::from_ymd_opt(
        i32::from(dt.year()),
        u32::from(dt.month()),
        u32::from(dt.day()),
    )?;
    let time = NaiveTime::from_hms_opt(
        u32::from(dt.hour()),
        u32::from(dt.minute()),
        u32::from(dt.second()),
    )?;
    Some(DateTime::from_naive_utc_and_offset(
        NaiveDateTime::new(date, time),
        Utc,
    ))
}

fn map_zip_err(err: ZipError, entry: &str) -> NovaError {
    match err {
        ZipError::InvalidArchive(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("header") || lower.contains("central directory") {
                NovaError::DamagedHeader {
                    details: msg.to_string(),
                }
            } else {
                NovaError::InvalidArchiveStructure {
                    details: msg.to_string(),
                }
            }
        }
        ZipError::UnsupportedArchive(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("password") || lower.contains("encrypt") || lower.contains("aes") {
                if lower.contains("password required") {
                    NovaError::PasswordRequired {
                        entry: entry.to_string(),
                    }
                } else {
                    NovaError::UnsupportedEncryption {
                        entry: entry.to_string(),
                        scheme: msg.to_string(),
                    }
                }
            } else {
                NovaError::UnsupportedCompressionMethod {
                    entry: entry.to_string(),
                    method: msg.to_string(),
                }
            }
        }
        ZipError::InvalidPassword => NovaError::WrongPassword {
            entry: entry.to_string(),
        },
        ZipError::FileNotFound => NovaError::InvalidArchiveStructure {
            details: format!("Entry '{entry}' not found in ZIP archive"),
        },
        ZipError::Io(e) => {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                NovaError::TruncatedArchive {
                    entry: (!entry.is_empty()).then(|| entry.to_string()),
                    details: e.to_string(),
                }
            } else {
                NovaError::Io(e)
            }
        }
        other => NovaError::DecompressionFailed {
            entry: entry.to_string(),
            details: other.to_string(),
        },
    }
}
