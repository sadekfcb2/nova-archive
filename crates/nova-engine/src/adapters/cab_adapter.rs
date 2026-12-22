use crate::sink::{
    ActiveEntryWriter, PreparedSink, ProgressTracker, StickyOverwriteState,
    stream_reader_into_sink,
};
use crate::traits::{ExtractionPlan, OperationCallbacks, OperationControl};
use nova_core::{ArchiveEntry, ArchiveFormat, ArchiveMetadata, EntryKind, NovaError, NovaResult};
use nova_integrity::{EntryVerificationRecord, IntegrityReport};
use nova_platform::{current_process_memory, to_extended_length_path};
use nova_security::ExtractionGuard;
use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;
use std::time::Instant;

pub fn inspect_cab(path: &Path) -> NovaResult<(ArchiveMetadata, Vec<ArchiveEntry>)> {
    let ext_path = to_extended_length_path(path);
    let file_size = fs::metadata(&ext_path).map(|m| m.len()).unwrap_or(0);
    let file = File::open(&ext_path)
        .map_err(|e| NovaError::from_io_with_path(e, path.display().to_string()))?;
    let cabinet = cab::Cabinet::new(BufReader::with_capacity(64 * 1024, file)).map_err(|e| {
        NovaError::DamagedHeader {
            details: format!("Invalid CAB archive: {e}"),
        }
    })?;

    let mut entries = Vec::new();
    let mut total_uncompressed = 0u64;
    let mut idx = 0usize;

    for folder in cabinet.folder_entries() {
        let method = format!("{:?}", folder.compression_type());
        for fe in folder.file_entries() {
            let size = u64::from(fe.uncompressed_size());
            total_uncompressed = total_uncompressed.saturating_add(size);
            entries.push(ArchiveEntry {
                index: idx,
                path: fe.name().replace('\\', "/"),
                kind: EntryKind::File,
                uncompressed_size: size,
                compressed_size: None,
                modified: None,
                crc32: None,
                expected_checksum_hex: None,
                checksum_algorithm: Some("CAB-Block".to_string()),
                compression_method: method.clone(),
                is_encrypted: false,
                is_solid: true,
                link_target: None,
                attributes: None,
            });
            idx += 1;
        }
    }

    let meta = ArchiveMetadata {
        path: path.display().to_string(),
        format: ArchiveFormat::Cab,
        file_size,
        entry_count: entries.len(),
        total_uncompressed_size: total_uncompressed,
        total_compressed_size: file_size,
        is_solid: true,
        is_encrypted: false,
        is_multi_volume: false,
        has_recovery_record: false,
        engine_name: "cab 0.6 (Pure Rust)".to_string(),
    };
    Ok((meta, entries))
}

pub fn extract_cab(
    plan: &ExtractionPlan,
    callbacks: &OperationCallbacks,
    control: &OperationControl,
) -> NovaResult<IntegrityReport> {
    let start = Instant::now();
    let op_name = if plan.test_only { "test" } else { "extract" };
    let mut report = IntegrityReport::new(
        plan.archive_path.display().to_string(),
        ArchiveFormat::Cab,
        op_name,
    );
    report.is_solid_archive = true;

    let ext_path = to_extended_length_path(&plan.archive_path);
    let file = File::open(&ext_path)
        .map_err(|e| NovaError::from_io_with_path(e, plan.archive_path.display().to_string()))?;
    let mut cabinet = cab::Cabinet::new(BufReader::with_capacity(64 * 1024, file)).map_err(|e| {
        NovaError::DamagedHeader {
            details: format!("Invalid CAB archive: {e}"),
        }
    })?;

    let mut targets: Vec<(String, String, u64)> = Vec::new();
    let mut total_bytes = 0u64;
    for folder in cabinet.folder_entries() {
        for fe in folder.file_entries() {
            let raw_name = fe.name().to_string();
            let norm_name = raw_name.replace('\\', "/");
            if plan.matches_selection(&norm_name) {
                let sz = u64::from(fe.uncompressed_size());
                total_bytes = total_bytes.saturating_add(sz);
                targets.push((raw_name, norm_name, sz));
            }
        }
    }

    let mut guard = ExtractionGuard::new(plan.security_limits.clone());
    let mut overwrite_state = StickyOverwriteState::new(plan.overwrite_policy);
    let mut progress = ProgressTracker::new(
        Some(targets.len() as u64),
        Some(total_bytes),
        callbacks.clone(),
    );
    let mut buf = vec![0u8; plan.buffer_size.clamp(32 * 1024, 2 * 1024 * 1024)];

    for (raw_name, norm_name, declared_size) in targets {
        if control.check_state().is_err() {
            report.cancelled = true;
            break;
        }
        progress.set_entry(&norm_name);

        let reader = match cabinet.read_file(&raw_name) {
            Ok(r) => r,
            Err(e) => {
                let err = NovaError::DecompressionFailed {
                    entry: norm_name.clone(),
                    details: e.to_string(),
                };
                report.push(EntryVerificationRecord::from_error(&norm_name, &err, 0));
                if !plan.continue_on_error {
                    break;
                }
                continue;
            }
        };

        let mut sink = match ActiveEntryWriter::prepare(
            &norm_name,
            EntryKind::File,
            declared_size,
            None,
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
                progress.finish_file();
                continue;
            }
            Ok(PreparedSink::Active(w)) => w,
            Err(NovaError::Cancelled) => {
                report.cancelled = true;
                break;
            }
            Err(err) => {
                report.push(EntryVerificationRecord::from_error(&norm_name, &err, 0));
                if !plan.continue_on_error {
                    break;
                }
                continue;
            }
        };

        match stream_reader_into_sink(
            reader,
            &mut sink,
            &mut buf,
            &mut guard,
            control,
            &mut progress,
            &norm_name,
        ) {
            Ok(()) => match sink.finish_and_verify() {
                Ok(rec) => {
                    report.push(rec);
                    progress.finish_file();
                }
                Err(err) => report.push(EntryVerificationRecord::from_error(&norm_name, &err, 0)),
            },
            Err(NovaError::Cancelled) => {
                sink.abort();
                report.cancelled = true;
                break;
            }
            Err(err) => {
                let bytes = sink.bytes_written();
                sink.abort();
                report.push(EntryVerificationRecord::from_error(&norm_name, &err, bytes));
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
