use crate::sink::{
    ActiveEntryWriter, PreparedSink, ProgressTracker, StickyOverwriteState,
    create_validated_directory, stream_reader_into_sink,
};
use crate::traits::{ExtractionPlan, OperationCallbacks, OperationControl};
use nova_core::{ArchiveEntry, ArchiveFormat, ArchiveMetadata, EntryKind, NovaError, NovaResult};
use nova_integrity::{
    ChecksumAlgorithm, ChecksumValue, EntryVerificationRecord, IntegrityReport,
};
use nova_platform::{current_process_memory, to_extended_length_path};
use nova_security::ExtractionGuard;
use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;
use std::time::Instant;

pub fn inspect_lzh(path: &Path) -> NovaResult<(ArchiveMetadata, Vec<ArchiveEntry>)> {
    let ext_path = to_extended_length_path(path);
    let file_size = fs::metadata(&ext_path).map(|m| m.len()).unwrap_or(0);
    let file = File::open(&ext_path)
        .map_err(|e| NovaError::from_io_with_path(e, path.display().to_string()))?;
    let mut lha = delharc::LhaDecodeReader::new(BufReader::with_capacity(64 * 1024, file))
        .map_err(|e| NovaError::DamagedHeader {
            details: format!("Invalid LZH/LHA archive: {e}"),
        })?;

    let mut entries = Vec::new();
    let mut total_uncompressed = 0u64;
    let mut total_compressed = 0u64;
    let mut idx = 0usize;

    loop {
        let hdr = lha.header();
        let name = hdr.parse_pathname().to_string_lossy().replace('\\', "/");
        let kind = if hdr.is_directory() {
            EntryKind::Directory
        } else {
            EntryKind::File
        };
        let uncompressed = hdr.original_size;
        let compressed = hdr.compressed_size;
        let crc16 = hdr.file_crc;
        let method = String::from_utf8_lossy(&hdr.compression).into_owned();

        total_uncompressed = total_uncompressed.saturating_add(uncompressed);
        total_compressed = total_compressed.saturating_add(compressed);

        entries.push(ArchiveEntry {
            index: idx,
            path: name,
            kind,
            uncompressed_size: uncompressed,
            compressed_size: Some(compressed),
            modified: None,
            crc32: None,
            expected_checksum_hex: Some(format!("{crc16:04x}")),
            checksum_algorithm: Some("CRC16-ARC".to_string()),
            compression_method: method,
            is_encrypted: false,
            is_solid: false,
            link_target: None,
            attributes: None,
        });
        idx += 1;

        match lha.next_file() {
            Ok(true) => continue,
            Ok(false) => break,
            Err(e) => {
                return Err(NovaError::DamagedHeader {
                    details: format!("Error reading next LZH header: {e}"),
                });
            }
        }
    }

    let meta = ArchiveMetadata {
        path: path.display().to_string(),
        format: ArchiveFormat::Lzh,
        file_size,
        entry_count: entries.len(),
        total_uncompressed_size: total_uncompressed,
        total_compressed_size: total_compressed,
        is_solid: false,
        is_encrypted: false,
        is_multi_volume: false,
        has_recovery_record: false,
        engine_name: "delharc 0.8 (Pure Rust)".to_string(),
    };
    Ok((meta, entries))
}

pub fn extract_lzh(
    plan: &ExtractionPlan,
    callbacks: &OperationCallbacks,
    control: &OperationControl,
) -> NovaResult<IntegrityReport> {
    let start = Instant::now();
    let op_name = if plan.test_only { "test" } else { "extract" };
    let mut report = IntegrityReport::new(
        plan.archive_path.display().to_string(),
        ArchiveFormat::Lzh,
        op_name,
    );

    let ext_path = to_extended_length_path(&plan.archive_path);
    let file = File::open(&ext_path)
        .map_err(|e| NovaError::from_io_with_path(e, plan.archive_path.display().to_string()))?;
    let mut lha = delharc::LhaDecodeReader::new(BufReader::with_capacity(64 * 1024, file))
        .map_err(|e| NovaError::DamagedHeader {
            details: format!("Invalid LZH/LHA archive: {e}"),
        })?;

    let mut guard = ExtractionGuard::new(plan.security_limits.clone());
    let mut overwrite_state = StickyOverwriteState::new(plan.overwrite_policy);
    let mut progress = ProgressTracker::new(None, None, callbacks.clone());
    let mut buf = vec![0u8; plan.buffer_size.clamp(32 * 1024, 2 * 1024 * 1024)];

    loop {
        if control.check_state().is_err() {
            report.cancelled = true;
            break;
        }
        let hdr = lha.header();
        let entry_name = hdr.parse_pathname().to_string_lossy().replace('\\', "/");
        let kind = if hdr.is_directory() {
            EntryKind::Directory
        } else {
            EntryKind::File
        };
        let declared_size = hdr.original_size;
        let compressed_size = Some(hdr.compressed_size);
        let expected_crc16 = hdr.file_crc;
        let method = String::from_utf8_lossy(&hdr.compression).into_owned();
        let supported = lha.is_decoder_supported();

        if plan.matches_selection(&entry_name) {
            progress.set_entry(&entry_name);

            if kind == EntryKind::Directory {
                if let Err(err) = create_validated_directory(&entry_name, plan, &mut guard) {
                    report.push(EntryVerificationRecord::from_error(&entry_name, &err, 0));
                    if !plan.continue_on_error {
                        break;
                    }
                }
            } else if !supported {
                let err = NovaError::UnsupportedCompressionMethod {
                    entry: entry_name.clone(),
                    method,
                };
                report.push(EntryVerificationRecord::from_error(&entry_name, &err, 0));
                if !plan.continue_on_error {
                    break;
                }
            } else {
                let prepared = ActiveEntryWriter::prepare(
                    &entry_name,
                    kind,
                    declared_size,
                    compressed_size,
                    None,
                    Some(ChecksumValue::crc16_arc(expected_crc16)),
                    Some(ChecksumAlgorithm::Crc16Arc),
                    plan,
                    &mut guard,
                    &mut overwrite_state,
                    callbacks,
                );

                match prepared {
                    Ok(PreparedSink::SkipExisting(rec)) => {
                        report.push(rec);
                        progress.finish_file();
                    }
                    Ok(PreparedSink::Active(mut sink)) => {
                        match stream_reader_into_sink(
                            &mut lha,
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
                                }
                                Err(err) => {
                                    report.push(EntryVerificationRecord::from_error(
                                        &entry_name,
                                        &err,
                                        0,
                                    ));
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
                                report.push(EntryVerificationRecord::from_error(
                                    &entry_name,
                                    &err,
                                    bytes,
                                ));
                                if !plan.continue_on_error {
                                    break;
                                }
                            }
                        }
                    }
                    Err(NovaError::Cancelled) => {
                        report.cancelled = true;
                        break;
                    }
                    Err(err) => {
                        report.push(EntryVerificationRecord::from_error(&entry_name, &err, 0));
                        if !plan.continue_on_error {
                            break;
                        }
                    }
                }
            }
        }

        match lha.next_file() {
            Ok(true) => continue,
            Ok(false) => break,
            Err(e) => {
                let err = NovaError::DamagedHeader {
                    details: format!("LZH next_file failed: {e}"),
                };
                report.push(EntryVerificationRecord::from_error(
                    plan.archive_path.display().to_string(),
                    &err,
                    0,
                ));
                break;
            }
        }
    }

    progress.emit(true);
    let mem = current_process_memory();
    report.finalize(start.elapsed().as_millis() as u64, mem.peak_working_set_bytes);
    Ok(report)
}
