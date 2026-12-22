use crate::sink::{
    ActiveEntryWriter, PreparedSink, ProgressTracker, StickyOverwriteState,
    stream_reader_into_sink,
};
use crate::traits::{ExtractionPlan, OperationCallbacks, OperationControl};
use nova_core::{ArchiveEntry, ArchiveFormat, ArchiveMetadata, EntryKind, NovaError, NovaResult};
use nova_formats::single_stream_output_name;
use nova_integrity::{EntryIntegrityStatus, EntryVerificationRecord, IntegrityReport};
use nova_platform::{current_process_memory, to_extended_length_path};
use nova_security::ExtractionGuard;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::Path;
use std::time::Instant;

pub fn inspect_single_stream(
    path: &Path,
    format: ArchiveFormat,
) -> NovaResult<(ArchiveMetadata, Vec<ArchiveEntry>)> {
    let ext_path = to_extended_length_path(path);
    let file_size = fs::metadata(&ext_path).map(|m| m.len()).unwrap_or(0);
    let inner_name = single_stream_output_name(path);

    let checksum_alg = match format {
        ArchiveFormat::Gzip => Some("CRC32 (GZIP)".to_string()),
        ArchiveFormat::Bzip2 => Some("CRC32 (BZip2)".to_string()),
        ArchiveFormat::Xz => Some("CRC64-XZ / SHA-256".to_string()),
        ArchiveFormat::Zstd => Some("XXH64 (Zstd)".to_string()),
        ArchiveFormat::Lzma => None,
        _ => None,
    };

    let entry = ArchiveEntry {
        index: 0,
        path: inner_name,
        kind: EntryKind::File,
        uncompressed_size: 0,
        compressed_size: Some(file_size),
        modified: None,
        crc32: None,
        expected_checksum_hex: None,
        checksum_algorithm: checksum_alg,
        compression_method: format.display_name().to_string(),
        is_encrypted: false,
        is_solid: false,
        link_target: None,
        attributes: None,
    };

    let meta = ArchiveMetadata {
        path: path.display().to_string(),
        format,
        file_size,
        entry_count: 1,
        total_uncompressed_size: 0,
        total_compressed_size: file_size,
        is_solid: false,
        is_encrypted: false,
        is_multi_volume: false,
        has_recovery_record: false,
        engine_name: format!("NOVA Stream ({})", format.display_name()),
    };
    Ok((meta, vec![entry]))
}

pub fn extract_single_stream(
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

    let ext_path = to_extended_length_path(&plan.archive_path);
    let comp_size = fs::metadata(&ext_path).map(|m| m.len()).ok();
    let file = File::open(&ext_path)
        .map_err(|e| NovaError::from_io_with_path(e, plan.archive_path.display().to_string()))?;
    let buffered = BufReader::with_capacity(128 * 1024, file);

    let entry_name = single_stream_output_name(&plan.archive_path);
    if !plan.matches_selection(&entry_name) {
        let mem = current_process_memory();
        report.finalize(start.elapsed().as_millis() as u64, mem.peak_working_set_bytes);
        return Ok(report);
    }

    let decoder: Box<dyn Read> = match format {
        ArchiveFormat::Gzip => Box::new(flate2::read::MultiGzDecoder::new(buffered)),
        ArchiveFormat::Bzip2 => Box::new(bzip2::read::MultiBzDecoder::new(buffered)),
        ArchiveFormat::Xz => Box::new(lzma_rust2::XzReader::new(buffered, true)),
        ArchiveFormat::Zstd => Box::new(zstd::stream::read::Decoder::new(buffered).map_err(|e| {
            NovaError::DamagedHeader {
                details: format!("Invalid Zstd frame: {e}"),
            }
        })?),
        ArchiveFormat::Lzma => Box::new(
            lzma_rust2::LzmaReader::new_mem_limit(buffered, 256 * 1024 * 1024, None).map_err(
                |e| NovaError::DamagedHeader {
                    details: format!("Invalid LZMA stream header: {e}"),
                },
            )?,
        ),
        _ => {
            return Err(NovaError::UnsupportedFormat {
                details: format!("Not a single-file compressed format: {format}"),
            });
        }
    };

    let mut guard = ExtractionGuard::new(plan.security_limits.clone());
    let mut overwrite_state = StickyOverwriteState::new(plan.overwrite_policy);
    let mut progress = ProgressTracker::new(Some(1), None, callbacks.clone());
    progress.set_entry(&entry_name);

    let mut sink = match ActiveEntryWriter::prepare(
        &entry_name,
        EntryKind::File,
        0,
        comp_size,
        None,
        None,
        None,
        plan,
        &mut guard,
        &mut overwrite_state,
        callbacks,
    ) {
        Ok(PreparedSink::SkipExisting(rec)) => {
            report.push(rec);
            let mem = current_process_memory();
            report.finalize(start.elapsed().as_millis() as u64, mem.peak_working_set_bytes);
            return Ok(report);
        }
        Ok(PreparedSink::Active(w)) => w,
        Err(NovaError::Cancelled) => {
            report.cancelled = true;
            let mem = current_process_memory();
            report.finalize(start.elapsed().as_millis() as u64, mem.peak_working_set_bytes);
            return Ok(report);
        }
        Err(err) => {
            report.push(EntryVerificationRecord::from_error(&entry_name, &err, 0));
            let mem = current_process_memory();
            report.finalize(start.elapsed().as_millis() as u64, mem.peak_working_set_bytes);
            return Ok(report);
        }
    };

    let mut buf = vec![0u8; plan.buffer_size.clamp(32 * 1024, 2 * 1024 * 1024)];
    match stream_reader_into_sink(
        decoder,
        &mut sink,
        &mut buf,
        &mut guard,
        control,
        &mut progress,
        &entry_name,
    ) {
        Ok(()) => match sink.finish_and_verify() {
            Ok(mut rec) => {
                // GZIP, BZip2, XZ, and Zstd decoders verify their container checksums during decoding!
                if format != ArchiveFormat::Lzma {
                    rec.status = EntryIntegrityStatus::Verified;
                    rec.algorithm = Some(match format {
                        ArchiveFormat::Gzip => "CRC32 (GZIP)".to_string(),
                        ArchiveFormat::Bzip2 => "CRC32 (BZip2)".to_string(),
                        ArchiveFormat::Xz => "CRC64-XZ".to_string(),
                        ArchiveFormat::Zstd => "XXH64 (Zstd)".to_string(),
                        _ => "Stream".to_string(),
                    });
                }
                report.push(rec);
                progress.finish_file();
            }
            Err(err) => report.push(EntryVerificationRecord::from_error(&entry_name, &err, 0)),
        },
        Err(NovaError::Cancelled) => {
            sink.abort();
            report.cancelled = true;
        }
        Err(err) => {
            let bytes = sink.bytes_written();
            sink.abort();
            report.push(EntryVerificationRecord::from_error(&entry_name, &err, bytes));
        }
    }

    progress.emit(true);
    let mem = current_process_memory();
    report.finalize(start.elapsed().as_millis() as u64, mem.peak_working_set_bytes);
    Ok(report)
}
