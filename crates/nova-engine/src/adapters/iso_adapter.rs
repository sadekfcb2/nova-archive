use crate::sink::{
    ActiveEntryWriter, PreparedSink, ProgressTracker, StickyOverwriteState,
    create_validated_directory, stream_reader_into_sink,
};
use crate::traits::{ExtractionPlan, OperationCallbacks, OperationControl};
use hadris_fs::sync::Volume;
use hadris_fs::{FileType, MountOptions, OpenOptions};
use hadris_iso::sync::IsoFs;
use hadris_storage::BlockSize;
use hadris_storage::host::FileDevice;
use nova_core::{ArchiveEntry, ArchiveFormat, ArchiveMetadata, EntryKind, NovaError, NovaResult};
use nova_integrity::{EntryVerificationRecord, IntegrityReport};
use nova_platform::{current_process_memory, to_extended_length_path};
use nova_security::ExtractionGuard;
use std::fs;
use std::path::Path;
use std::time::Instant;

fn open_iso_volume(path: &Path) -> NovaResult<Volume<IsoFs<FileDevice>>> {
    let ext_path = to_extended_length_path(path);
    let dev = FileDevice::open_with_block_size(&ext_path, BlockSize::new(2048).unwrap()).map_err(
        |e| NovaError::DamagedHeader {
            details: format!("Cannot open ISO block device: {e}"),
        },
    )?;
    let isofs = IsoFs::mount(dev, MountOptions::new()).map_err(|e| NovaError::DamagedHeader {
        details: format!("Invalid or unsupported ISO 9660 image: {e}"),
    })?;
    Ok(Volume::new(isofs))
}

pub fn inspect_iso(path: &Path) -> NovaResult<(ArchiveMetadata, Vec<ArchiveEntry>)> {
    let ext_path = to_extended_length_path(path);
    let file_size = fs::metadata(&ext_path).map(|m| m.len()).unwrap_or(0);
    let vol = open_iso_volume(path)?;

    let mut entries = Vec::new();
    let mut total_uncompressed = 0u64;
    let mut walk = vol.walk("/").map_err(|e| NovaError::DamagedHeader {
        details: format!("Cannot walk ISO directory tree: {e}"),
    })?;

    let mut idx = 0usize;
    while let Some(item_res) = walk.next() {
        let item = item_res.map_err(|e| NovaError::DamagedHeader {
            details: format!("Error reading ISO directory entry: {e}"),
        })?;
        let raw_path = String::from_utf8_lossy(item.path()).into_owned();
        let rel = raw_path.trim_start_matches('/').to_string();
        if rel.is_empty() {
            continue;
        }
        let ftype = item.entry().file_type();
        let kind = match ftype {
            FileType::Dir => EntryKind::Directory,
            FileType::Symlink => EntryKind::Symlink,
            FileType::File => EntryKind::File,
            _ => EntryKind::Other,
        };
        let size = vol
            .metadata(item.path())
            .map(|m| m.len())
            .unwrap_or(0);
        if kind == EntryKind::File {
            total_uncompressed = total_uncompressed.saturating_add(size);
        }

        entries.push(ArchiveEntry {
            index: idx,
            path: rel,
            kind,
            uncompressed_size: size,
            compressed_size: Some(size),
            modified: None,
            crc32: None,
            expected_checksum_hex: None,
            checksum_algorithm: None,
            compression_method: "ISO 9660".to_string(),
            is_encrypted: false,
            is_solid: false,
            link_target: None,
            attributes: None,
        });
        idx += 1;
    }

    let meta = ArchiveMetadata {
        path: path.display().to_string(),
        format: ArchiveFormat::Iso,
        file_size,
        entry_count: entries.len(),
        total_uncompressed_size: total_uncompressed,
        total_compressed_size: file_size,
        is_solid: false,
        is_encrypted: false,
        is_multi_volume: false,
        has_recovery_record: false,
        engine_name: "hadris-iso (Pure Rust ISO 9660/Joliet/Rock Ridge)".to_string(),
    };
    Ok((meta, entries))
}

pub fn extract_iso(
    plan: &ExtractionPlan,
    callbacks: &OperationCallbacks,
    control: &OperationControl,
) -> NovaResult<IntegrityReport> {
    let start = Instant::now();
    let op_name = if plan.test_only { "test" } else { "extract" };
    let mut report = IntegrityReport::new(
        plan.archive_path.display().to_string(),
        ArchiveFormat::Iso,
        op_name,
    );

    let vol = open_iso_volume(&plan.archive_path)?;
    let mut items: Vec<(Vec<u8>, String, EntryKind, u64)> = Vec::new();
    let mut total_files = 0u64;
    let mut total_bytes = 0u64;

    {
        let mut walk = vol.walk("/").map_err(|e| NovaError::DamagedHeader {
            details: format!("Cannot walk ISO image: {e}"),
        })?;
        while let Some(item_res) = walk.next() {
            let item = item_res.map_err(|e| NovaError::DamagedHeader {
                details: format!("ISO directory read error: {e}"),
            })?;
            let path_bytes = item.path().to_vec();
            let rel = String::from_utf8_lossy(&path_bytes)
                .trim_start_matches('/')
                .to_string();
            if rel.is_empty() || !plan.matches_selection(&rel) {
                continue;
            }
            let kind = match item.entry().file_type() {
                FileType::Dir => EntryKind::Directory,
                FileType::Symlink => EntryKind::Symlink,
                FileType::File => EntryKind::File,
                _ => EntryKind::Other,
            };
            let size = vol.metadata(&path_bytes).map(|m| m.len()).unwrap_or(0);
            if kind == EntryKind::File {
                total_files += 1;
                total_bytes = total_bytes.saturating_add(size);
            }
            items.push((path_bytes, rel, kind, size));
        }
    }

    let mut guard = ExtractionGuard::new(plan.security_limits.clone());
    let mut overwrite_state = StickyOverwriteState::new(plan.overwrite_policy);
    let mut progress = ProgressTracker::new(Some(total_files), Some(total_bytes), callbacks.clone());
    let mut buf = vec![0u8; plan.buffer_size.clamp(32 * 1024, 2 * 1024 * 1024)];

    for (raw_path, rel, kind, size) in items {
        if control.check_state().is_err() {
            report.cancelled = true;
            break;
        }
        progress.set_entry(&rel);

        if kind == EntryKind::Directory {
            if let Err(err) = create_validated_directory(&rel, plan, &mut guard) {
                report.push(EntryVerificationRecord::from_error(&rel, &err, 0));
                if !plan.continue_on_error {
                    break;
                }
            }
            continue;
        }

        let file = match vol.open(&raw_path, OpenOptions::new().read()) {
            Ok(f) => f,
            Err(e) => {
                let err = NovaError::DecompressionFailed {
                    entry: rel.clone(),
                    details: e.to_string(),
                };
                report.push(EntryVerificationRecord::from_error(&rel, &err, 0));
                if !plan.continue_on_error {
                    break;
                }
                continue;
            }
        };

        let mut sink = match ActiveEntryWriter::prepare(
            &rel,
            kind,
            size,
            Some(size),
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
                report.push(EntryVerificationRecord::from_error(&rel, &err, 0));
                if !plan.continue_on_error {
                    break;
                }
                continue;
            }
        };

        match stream_reader_into_sink(
            file,
            &mut sink,
            &mut buf,
            &mut guard,
            control,
            &mut progress,
            &rel,
        ) {
            Ok(()) => match sink.finish_and_verify() {
                Ok(rec) => {
                    report.push(rec);
                    progress.finish_file();
                }
                Err(err) => report.push(EntryVerificationRecord::from_error(&rel, &err, 0)),
            },
            Err(NovaError::Cancelled) => {
                sink.abort();
                report.cancelled = true;
                break;
            }
            Err(err) => {
                let bytes = sink.bytes_written();
                sink.abort();
                report.push(EntryVerificationRecord::from_error(&rel, &err, bytes));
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
