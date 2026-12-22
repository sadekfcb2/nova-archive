use crate::sink::{
    ActiveEntryWriter, PreparedSink, ProgressTracker, StickyOverwriteState,
    create_validated_directory,
};
use crate::traits::{ExtractionPlan, OperationCallbacks, OperationControl};
use nova_core::{ArchiveEntry, ArchiveFormat, ArchiveMetadata, EntryKind, NovaError, NovaResult};
use nova_formats::StreamingArjReader;
use nova_integrity::{
    ChecksumAlgorithm, ChecksumValue, EntryVerificationRecord, IntegrityReport,
};
use nova_platform::{current_process_memory, to_extended_length_path};
use nova_security::ExtractionGuard;
use std::fs::{self, File};
use std::io::{self, BufReader, Write};
use std::path::Path;
use std::time::Instant;

pub fn inspect_arj(path: &Path) -> NovaResult<(ArchiveMetadata, Vec<ArchiveEntry>)> {
    let ext_path = to_extended_length_path(path);
    let file_size = fs::metadata(&ext_path).map(|m| m.len()).unwrap_or(0);
    let file = File::open(&ext_path)
        .map_err(|e| NovaError::from_io_with_path(e, path.display().to_string()))?;
    let mut reader = StreamingArjReader::new(BufReader::with_capacity(64 * 1024, file));

    let mut entries = Vec::new();
    let mut total_uncompressed = 0u64;
    let mut total_compressed = 0u64;
    let mut any_encrypted = false;
    let mut idx = 0usize;

    while let Some(hdr) = reader.next_entry()? {
        if hdr.is_encrypted {
            any_encrypted = true;
        }
        total_uncompressed = total_uncompressed.saturating_add(hdr.uncompressed_size);
        total_compressed = total_compressed.saturating_add(hdr.compressed_size);
        entries.push(ArchiveEntry {
            index: idx,
            path: hdr.path.replace('\\', "/"),
            kind: hdr.kind,
            uncompressed_size: hdr.uncompressed_size,
            compressed_size: Some(hdr.compressed_size),
            modified: None,
            crc32: Some(hdr.expected_crc32),
            expected_checksum_hex: Some(format!("{:08x}", hdr.expected_crc32)),
            checksum_algorithm: Some("CRC32".to_string()),
            compression_method: format!("ARJ-Method-{}", hdr.method),
            is_encrypted: hdr.is_encrypted,
            is_solid: false,
            link_target: None,
            attributes: None,
        });
        idx += 1;
    }

    let meta = ArchiveMetadata {
        path: path.display().to_string(),
        format: ArchiveFormat::Arj,
        file_size,
        entry_count: entries.len(),
        total_uncompressed_size: total_uncompressed,
        total_compressed_size: total_compressed,
        is_solid: false,
        is_encrypted: any_encrypted,
        is_multi_volume: false,
        has_recovery_record: false,
        engine_name: "NOVA Native ARJ Reader".to_string(),
    };
    Ok((meta, entries))
}

pub fn extract_arj(
    plan: &ExtractionPlan,
    callbacks: &OperationCallbacks,
    control: &OperationControl,
) -> NovaResult<IntegrityReport> {
    let start = Instant::now();
    let op_name = if plan.test_only { "test" } else { "extract" };
    let mut report = IntegrityReport::new(
        plan.archive_path.display().to_string(),
        ArchiveFormat::Arj,
        op_name,
    );

    let ext_path = to_extended_length_path(&plan.archive_path);
    let file = File::open(&ext_path)
        .map_err(|e| NovaError::from_io_with_path(e, plan.archive_path.display().to_string()))?;
    let mut reader = StreamingArjReader::new(BufReader::with_capacity(64 * 1024, file));

    let mut guard = ExtractionGuard::new(plan.security_limits.clone());
    let mut overwrite_state = StickyOverwriteState::new(plan.overwrite_policy);
    let mut progress = ProgressTracker::new(None, None, callbacks.clone());
    let mut buf = vec![0u8; plan.buffer_size.clamp(32 * 1024, 2 * 1024 * 1024)];

    while let Some(hdr) = reader.next_entry()? {
        if control.check_state().is_err() {
            report.cancelled = true;
            break;
        }
        let norm_name = hdr.path.replace('\\', "/");
        if !plan.matches_selection(&norm_name) {
            continue;
        }
        progress.set_entry(&norm_name);

        if hdr.kind == EntryKind::Directory {
            if let Err(err) = create_validated_directory(&norm_name, plan, &mut guard) {
                report.push(EntryVerificationRecord::from_error(&norm_name, &err, 0));
                if !plan.continue_on_error {
                    break;
                }
            }
            continue;
        }

        let mut sink = match ActiveEntryWriter::prepare(
            &norm_name,
            hdr.kind,
            hdr.uncompressed_size,
            Some(hdr.compressed_size),
            None,
            Some(ChecksumValue::crc32(hdr.expected_crc32)),
            Some(ChecksumAlgorithm::Crc32),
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

        let mut bridge = CallbackSinkBridge {
            sink: &mut sink,
            guard: &mut guard,
            control,
            progress: &mut progress,
            last_err: None,
        };
        let res = reader.extract_current(&mut bridge, &mut buf);
        let bridge_err = bridge.last_err.take();

        match (bridge_err, res) {
            (Some(NovaError::Cancelled), _) | (_, Err(NovaError::Cancelled)) => {
                sink.abort();
                report.cancelled = true;
                break;
            }
            (Some(err), _) | (None, Err(err)) => {
                let bytes = sink.bytes_written();
                sink.abort();
                report.push(EntryVerificationRecord::from_error(&norm_name, &err, bytes));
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
                    report.push(EntryVerificationRecord::from_error(&norm_name, &err, 0));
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

struct CallbackSinkBridge<'a> {
    sink: &'a mut ActiveEntryWriter,
    guard: &'a mut ExtractionGuard,
    control: &'a OperationControl,
    progress: &'a mut ProgressTracker,
    last_err: Option<NovaError>,
}

impl Write for CallbackSinkBridge<'_> {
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
