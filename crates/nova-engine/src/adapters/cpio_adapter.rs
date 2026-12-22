use crate::sink::{
    ActiveEntryWriter, PreparedSink, ProgressTracker, StickyOverwriteState,
    create_validated_directory,
};
use crate::traits::{ExtractionPlan, OperationCallbacks, OperationControl};
use nova_core::{ArchiveEntry, ArchiveFormat, ArchiveMetadata, EntryKind, NovaError, NovaResult};
use nova_formats::StreamingCpioReader;
use nova_integrity::{
    ChecksumAlgorithm, ChecksumValue, EntryVerificationRecord, IntegrityReport,
};
use nova_platform::{current_process_memory, to_extended_length_path};
use nova_security::ExtractionGuard;
use std::fs::{self, File};
use std::io::{self, BufReader, Write};
use std::path::Path;
use std::time::Instant;

pub fn inspect_cpio(path: &Path) -> NovaResult<(ArchiveMetadata, Vec<ArchiveEntry>)> {
    let ext_path = to_extended_length_path(path);
    let file_size = fs::metadata(&ext_path).map(|m| m.len()).unwrap_or(0);
    let file = File::open(&ext_path)
        .map_err(|e| NovaError::from_io_with_path(e, path.display().to_string()))?;
    let mut reader = StreamingCpioReader::new(BufReader::with_capacity(64 * 1024, file));

    let mut entries = Vec::new();
    let mut total_uncompressed = 0u64;
    let mut idx = 0usize;

    while let Some(hdr) = reader.next_header()? {
        total_uncompressed = total_uncompressed.saturating_add(hdr.size);
        entries.push(ArchiveEntry {
            index: idx,
            path: hdr.path,
            kind: hdr.kind,
            uncompressed_size: hdr.size,
            compressed_size: Some(hdr.size),
            modified: hdr.modified,
            crc32: None,
            expected_checksum_hex: hdr.expected_checksum.map(|c| format!("{c:08x}")),
            checksum_algorithm: hdr
                .expected_checksum
                .map(|_| "CPIO-SUM32".to_string()),
            compression_method: format!("CPIO ({:?})", hdr.variant),
            is_encrypted: false,
            is_solid: false,
            link_target: None,
            attributes: Some(hdr.mode),
        });
        idx += 1;
    }

    let meta = ArchiveMetadata {
        path: path.display().to_string(),
        format: ArchiveFormat::Cpio,
        file_size,
        entry_count: entries.len(),
        total_uncompressed_size: total_uncompressed,
        total_compressed_size: file_size,
        is_solid: false,
        is_encrypted: false,
        is_multi_volume: false,
        has_recovery_record: false,
        engine_name: "NOVA Streaming CPIO".to_string(),
    };
    Ok((meta, entries))
}

pub fn extract_cpio(
    plan: &ExtractionPlan,
    callbacks: &OperationCallbacks,
    control: &OperationControl,
) -> NovaResult<IntegrityReport> {
    let start = Instant::now();
    let op_name = if plan.test_only { "test" } else { "extract" };
    let mut report = IntegrityReport::new(
        plan.archive_path.display().to_string(),
        ArchiveFormat::Cpio,
        op_name,
    );

    let ext_path = to_extended_length_path(&plan.archive_path);
    let file = File::open(&ext_path)
        .map_err(|e| NovaError::from_io_with_path(e, plan.archive_path.display().to_string()))?;
    let mut reader = StreamingCpioReader::new(BufReader::with_capacity(64 * 1024, file));

    let mut guard = ExtractionGuard::new(plan.security_limits.clone());
    let mut overwrite_state = StickyOverwriteState::new(plan.overwrite_policy);
    let mut progress = ProgressTracker::new(None, None, callbacks.clone());
    let mut buf = vec![0u8; plan.buffer_size.clamp(32 * 1024, 2 * 1024 * 1024)];

    while let Some(hdr) = reader.next_header()? {
        if control.check_state().is_err() {
            report.cancelled = true;
            break;
        }
        if !plan.matches_selection(&hdr.path) {
            continue;
        }
        progress.set_entry(&hdr.path);

        if hdr.kind == EntryKind::Directory {
            if let Err(err) = create_validated_directory(&hdr.path, plan, &mut guard) {
                report.push(EntryVerificationRecord::from_error(&hdr.path, &err, 0));
                if !plan.continue_on_error {
                    break;
                }
            }
            continue;
        }

        let expected = hdr.expected_checksum.map(ChecksumValue::cpio_sum32);
        let alg = expected.as_ref().map(|_| ChecksumAlgorithm::CpioSum32);

        let mut sink = match ActiveEntryWriter::prepare(
            &hdr.path,
            hdr.kind,
            hdr.size,
            Some(hdr.size),
            hdr.modified,
            expected,
            alg,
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
                report.push(EntryVerificationRecord::from_error(&hdr.path, &err, 0));
                if !plan.continue_on_error {
                    break;
                }
                continue;
            }
        };

        let mut bridge = CpioBridge {
            sink: &mut sink,
            guard: &mut guard,
            control,
            progress: &mut progress,
            last_err: None,
        };
        let copy_res = reader.copy_current_payload(&mut bridge, &mut buf);
        let bridge_err = bridge.last_err.take();

        match (bridge_err, copy_res) {
            (Some(NovaError::Cancelled), _) | (_, Err(NovaError::Cancelled)) => {
                sink.abort();
                report.cancelled = true;
                break;
            }
            (Some(err), _) | (None, Err(err)) => {
                let bytes = sink.bytes_written();
                sink.abort();
                report.push(EntryVerificationRecord::from_error(&hdr.path, &err, bytes));
                if !plan.continue_on_error {
                    break;
                }
            }
            (None, Ok(_)) => match sink.finish_and_verify() {
                Ok(rec) => {
                    report.push(rec);
                    progress.finish_file();
                }
                Err(err) => {
                    report.push(EntryVerificationRecord::from_error(&hdr.path, &err, 0));
                    if !plan.continue_on_error {
                        break;
                    }
                }
            },
        }
    }

    progress.emit(true);
    let mem = current_process_memory();
    report.finalize(start.elapsed().as_millis() as u64, mem.peak_working_set_bytes);
    Ok(report)
}

struct CpioBridge<'a> {
    sink: &'a mut ActiveEntryWriter,
    guard: &'a mut ExtractionGuard,
    control: &'a OperationControl,
    progress: &'a mut ProgressTracker,
    last_err: Option<NovaError>,
}

impl Write for CpioBridge<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Err(err) = self
            .sink
            .write_chunk(buf, self.guard, self.control, self.progress)
        {
            let msg = err.to_string();
            self.last_err = Some(err);
            return Err(io::Error::new(io::ErrorKind::Other, msg));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
