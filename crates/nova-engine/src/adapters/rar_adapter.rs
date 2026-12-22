use crate::sink::{
    ActiveEntryWriter, PreparedSink, ProgressTracker, StickyOverwriteState,
    create_validated_directory,
};
use crate::traits::{ExtractionPlan, OperationCallbacks, OperationControl};
use chrono::DateTime;
use nova_core::{
    ArchiveEntry, ArchiveFormat, ArchiveMetadata, EntryKind, NovaError, NovaResult, SecretPassword,
};
use nova_integrity::{
    ChecksumAlgorithm, ChecksumValue, EntryVerificationRecord, IntegrityReport,
};
use nova_platform::{current_process_memory, to_extended_length_path};
use nova_security::ExtractionGuard;
use parking_lot::Mutex;
use rars::read_session::ReadSession;
use rars::{ArchiveFamily, ArchiveReadOptions, ErrorKind, ExtractedEntryMeta, ReadCancellation};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

pub fn inspect_rar(
    path: &Path,
    password: Option<&SecretPassword>,
) -> NovaResult<(ArchiveMetadata, Vec<ArchiveEntry>)> {
    let ext_path = to_extended_length_path(path);
    let file_size = fs::metadata(&ext_path).map(|m| m.len()).unwrap_or(0);

    let pw_bytes = password.map(|p| p.expose().as_bytes());
    let opts = ArchiveReadOptions::with_optional_password(pw_bytes);
    let archive = ReadSession::new(opts)
        .read_path(&ext_path)
        .map_err(|e| map_rars_err(&e, ""))?;

    let format = match archive.family() {
        ArchiveFamily::Rar50Plus => ArchiveFormat::Rar5,
        _ => ArchiveFormat::Rar,
    };

    let mut entries = Vec::new();
    let mut total_uncompressed = 0u64;
    let mut total_compressed = 0u64;
    let mut any_solid = false;
    let mut any_encrypted = false;
    let mut any_multivol = false;

    for (idx, m) in archive.members().enumerate() {
        let name = m.meta.name_lossy();
        let kind = if m.meta.is_directory {
            EntryKind::Directory
        } else if m.meta.is_redirection {
            EntryKind::Symlink
        } else {
            EntryKind::File
        };
        if m.is_solid() {
            any_solid = true;
        }
        if m.meta.is_encrypted {
            any_encrypted = true;
        }
        if m.meta.is_split_before || m.meta.is_split_after {
            any_multivol = true;
        }

        total_uncompressed = total_uncompressed.saturating_add(m.meta.unpacked_size);
        total_compressed = total_compressed.saturating_add(m.meta.packed_size);

        let crc = m.crc32();
        let modified = m
            .times()
            .ok()
            .and_then(|t| t.modified)
            .and_then(|ts| DateTime::from_timestamp(ts.unix_seconds(), 0));

        entries.push(ArchiveEntry {
            index: idx,
            path: name,
            kind,
            uncompressed_size: m.meta.unpacked_size,
            compressed_size: Some(m.meta.packed_size),
            modified,
            crc32: crc,
            expected_checksum_hex: crc.map(|c| format!("{c:08x}")),
            checksum_algorithm: crc.map(|_| "CRC32".to_string()),
            compression_method: if m.meta.is_stored {
                "Store".to_string()
            } else {
                format.display_name().to_string()
            },
            is_encrypted: m.meta.is_encrypted,
            is_solid: m.is_solid(),
            link_target: None,
            attributes: Some(m.meta.file_attr as u32),
        });
    }

    let meta = ArchiveMetadata {
        path: path.display().to_string(),
        format,
        file_size,
        entry_count: entries.len(),
        total_uncompressed_size: total_uncompressed,
        total_compressed_size: total_compressed,
        is_solid: any_solid,
        is_encrypted: any_encrypted,
        is_multi_volume: any_multivol,
        has_recovery_record: archive.has_recovery_record(),
        engine_name: "rars 0.13 (Pure Rust Apache-2.0)".to_string(),
    };
    Ok((meta, entries))
}

#[derive(Clone)]
struct MemberHint {
    unpacked_size: u64,
    packed_size: u64,
    crc32: Option<u32>,
    is_redirection: bool,
    is_encrypted: bool,
}

pub fn extract_rar(
    plan: &ExtractionPlan,
    callbacks: &OperationCallbacks,
    control: &OperationControl,
) -> NovaResult<IntegrityReport> {
    let start = Instant::now();
    let ext_path = to_extended_length_path(&plan.archive_path);
    let pw_bytes = callbacks.password.as_ref().map(|p| p.expose().as_bytes());
    let rar_cancel = ReadCancellation::new();

    let open_opts = ArchiveReadOptions::with_optional_password(pw_bytes)
        .with_cancellation(&rar_cancel)
        .with_max_member_output_bytes(plan.security_limits.max_single_file_bytes)
        .with_max_total_output_bytes(plan.security_limits.max_total_extracted_bytes)
        .with_threads(plan.worker_threads.max(1));

    let archive = ReadSession::new(open_opts)
        .read_path(&ext_path)
        .map_err(|e| map_rars_err(&e, ""))?;

    let format = match archive.family() {
        ArchiveFamily::Rar50Plus => ArchiveFormat::Rar5,
        _ => ArchiveFormat::Rar,
    };

    let op_name = if plan.test_only { "test" } else { "extract" };
    let mut report = IntegrityReport::new(
        plan.archive_path.display().to_string(),
        format,
        op_name,
    );

    // Discover multi-volume sibling parts if this archive is split across volumes.
    let volume_paths = discover_rar_volumes(&plan.archive_path);
    let mut volumes = Vec::new();
    let mut is_multivol = false;
    if volume_paths.len() > 1 {
        is_multivol = true;
        let mut session = ReadSession::continuing(
            &archive,
            ArchiveReadOptions::with_optional_password(pw_bytes).with_cancellation(&rar_cancel),
        );
        volumes.push(archive);
        for vp in volume_paths.iter().skip(1) {
            match session.read_path(to_extended_length_path(vp)) {
                Ok(v) => volumes.push(v),
                Err(e) => {
                    let err = NovaError::MissingVolume {
                        volume: format!("{} ({e})", vp.display()),
                    };
                    report.push(EntryVerificationRecord::from_error(
                        vp.display().to_string(),
                        &err,
                        0,
                    ));
                    let mem = current_process_memory();
                    report.finalize(start.elapsed().as_millis() as u64, mem.peak_working_set_bytes);
                    return Ok(report);
                }
            }
        }
    } else {
        let missing_next = archive.members().any(|m| m.meta.is_split_after);
        if missing_next {
            let err = NovaError::MissingVolume {
                volume: format!(
                    "Continuation volume missing after '{}'",
                    plan.archive_path.display()
                ),
            };
            report.push(EntryVerificationRecord::from_error(
                plan.archive_path.display().to_string(),
                &err,
                0,
            ));
            let mem = current_process_memory();
            report.finalize(start.elapsed().as_millis() as u64, mem.peak_working_set_bytes);
            return Ok(report);
        }
        volumes.push(archive);
    }

    let mut total_files = 0u64;
    let mut total_bytes = 0u64;
    let mut any_solid = false;
    let mut hints: HashMap<String, MemberHint> = HashMap::new();
    for v in &volumes {
        for m in v.members() {
            if m.is_solid() {
                any_solid = true;
            }
            let name = m.meta.name_lossy();
            if !m.meta.is_directory {
                if !m.meta.is_split_before && plan.matches_selection(&name) {
                    total_files += 1;
                    total_bytes = total_bytes.saturating_add(m.meta.unpacked_size);
                }
                let entry_hint = hints.entry(name).or_insert(MemberHint {
                    unpacked_size: m.meta.unpacked_size,
                    packed_size: 0,
                    crc32: None,
                    is_redirection: m.meta.is_redirection,
                    is_encrypted: m.meta.is_encrypted,
                });
                entry_hint.packed_size = entry_hint.packed_size.saturating_add(m.meta.packed_size);
                // In multi-volume RAR, only the final segment (`!is_split_after`) carries the full-file CRC32;
                // earlier split segments carry only the partial slice CRC32!
                if !m.meta.is_split_after {
                    entry_hint.crc32 = m.crc32();
                }
            }
        }
    }
    report.is_solid_archive = any_solid;

    let state = Arc::new(Mutex::new(RarExtractState {
        plan: plan.clone(),
        callbacks: callbacks.clone(),
        control: control.clone(),
        guard: ExtractionGuard::new(plan.security_limits.clone()),
        overwrite_state: StickyOverwriteState::new(plan.overwrite_policy),
        progress: ProgressTracker::new(Some(total_files), Some(total_bytes), callbacks.clone()),
        report,
        recorded_error: false,
        stream_target_completed: false,
    }));

    let extract_opts = ArchiveReadOptions::with_optional_password(pw_bytes)
        .with_cancellation(&rar_cancel)
        .with_max_member_output_bytes(plan.security_limits.max_single_file_bytes)
        .with_max_total_output_bytes(plan.security_limits.max_total_extracted_bytes)
        .with_threads(plan.worker_threads.max(1));

    let open_sink = |meta: &ExtractedEntryMeta| -> rars::Result<Box<dyn Write>> {
        if control.is_cancelled() {
            rar_cancel.cancel();
            return Err(rars::Error::from(io::Error::new(
                io::ErrorKind::Interrupted,
                "Cancelled",
            )));
        }
        let name = meta.name_lossy();
        let mut st = state.lock();
        if st.stream_target_completed {
            rar_cancel.cancel();
            return Err(rars::Error::from(io::Error::new(
                io::ErrorKind::Interrupted,
                "Selected extraction completed",
            )));
        }

        if !st.plan.matches_selection(&name) {
            return Ok(Box::new(io::sink()));
        }

        if meta.is_directory {
            let plan_clone = st.plan.clone();
            if let Err(err) = create_validated_directory(&name, &plan_clone, &mut st.guard) {
                st.report
                    .push(EntryVerificationRecord::from_error(&name, &err, 0));
                if !st.plan.continue_on_error {
                    st.recorded_error = true;
                    return Err(rars::Error::from(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        err.to_string(),
                    )));
                }
            }
            return Ok(Box::new(io::sink()));
        }

        st.progress.set_entry(&name);

        let hint = hints.get(&name);
        let kind = if hint.map(|h| h.is_redirection).unwrap_or(false) {
            EntryKind::Symlink
        } else {
            EntryKind::File
        };
        let modified = meta
            .modified
            .and_then(|ts| DateTime::from_timestamp(ts.unix_seconds(), 0));
        // RAR5 encrypted entries store a MAC-authenticated CRC32 verified internally by `rars`
        // (not a raw plaintext CRC32); avoid false mismatch against plaintext CRC32 on encrypted RAR5.
        let is_rar5_encrypted = format == ArchiveFormat::Rar5
            && hint.map(|h| h.is_encrypted).unwrap_or(false);
        let expected_checksum = if is_rar5_encrypted {
            None
        } else {
            hint.and_then(|h| h.crc32).map(ChecksumValue::crc32)
        };
        let checksum_alg = expected_checksum.as_ref().map(|_| ChecksumAlgorithm::Crc32);

        let plan_clone = st.plan.clone();
        let callbacks_clone = st.callbacks.clone();
        let RarExtractState {
            ref mut guard,
            ref mut overwrite_state,
            ..
        } = *st;

        match ActiveEntryWriter::prepare(
            &name,
            kind,
            hint.map(|h| h.unpacked_size).unwrap_or(0),
            hint.map(|h| h.packed_size),
            modified,
            expected_checksum,
            checksum_alg,
            &plan_clone,
            guard,
            overwrite_state,
            &callbacks_clone,
        ) {
            Ok(PreparedSink::SkipExisting(rec)) => {
                st.report.push(rec);
                st.progress.finish_file();
                Ok(Box::new(io::sink()))
            }
            Ok(PreparedSink::Active(writer)) => Ok(Box::new(RarEntrySink {
                writer: Some(writer),
                state: Arc::clone(&state),
                entry_name: name,
                rar_cancel: &rar_cancel as *const ReadCancellation,
                errored: false,
            })),
            Err(NovaError::Cancelled) => {
                st.report.cancelled = true;
                rar_cancel.cancel();
                Err(rars::Error::from(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Cancelled",
                )))
            }
            Err(err) => {
                st.report
                    .push(EntryVerificationRecord::from_error(&name, &err, 0));
                if !st.plan.continue_on_error {
                    st.recorded_error = true;
                    return Err(rars::Error::from(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        err.to_string(),
                    )));
                }
                Ok(Box::new(io::sink()))
            }
        }
    };

    let res = if is_multivol {
        rars::extract_volumes_to_with_options(&volumes, extract_opts, open_sink)
    } else {
        volumes[0].extract_to_with_options(extract_opts, open_sink)
    };

    let mut st = state.lock();
    if let Err(err) = res {
        if !st.stream_target_completed {
            let mapped = map_rars_err(&err, &st.progress.current_entry);
            match mapped {
                NovaError::Cancelled => st.report.cancelled = true,
                other => {
                    if !st.recorded_error {
                        let target = if st.progress.current_entry.is_empty() {
                            plan.archive_path.display().to_string()
                        } else {
                            st.progress.current_entry.clone()
                        };
                        st.report
                            .push(EntryVerificationRecord::from_error(target, &other, 0));
                    }
                }
            }
        }
    }

    st.progress.emit(true);
    let mem = current_process_memory();
    st.report
        .finalize(start.elapsed().as_millis() as u64, mem.peak_working_set_bytes);
    Ok(st.report.clone())
}

/// Attempt recovery of a damaged RAR archive that contains an embedded RAR recovery record (Section 6).
pub fn repair_rar_archive(input_path: &Path, output_path: &Path) -> NovaResult<String> {
    let archive = ReadSession::new(ArchiveReadOptions::new())
        .read_path(to_extended_length_path(input_path))
        .map_err(|e| map_rars_err(&e, ""))?;
    if !archive.has_recovery_record() {
        return Err(NovaError::UnsupportedFormat {
            details: "This RAR archive does not contain a recovery record".into(),
        });
    }
    let report = archive
        .repair_recovery_to_path_with_options(
            &to_extended_length_path(output_path),
            ArchiveReadOptions::new(),
        )
        .map_err(|e| map_rars_err(&e, ""))?;
    Ok(format!("Recovery succeeded: {report:?}"))
}

struct RarExtractState {
    plan: ExtractionPlan,
    callbacks: OperationCallbacks,
    control: OperationControl,
    guard: ExtractionGuard,
    overwrite_state: StickyOverwriteState,
    progress: ProgressTracker,
    report: IntegrityReport,
    recorded_error: bool,
    stream_target_completed: bool,
}

struct RarEntrySink {
    writer: Option<ActiveEntryWriter>,
    state: Arc<Mutex<RarExtractState>>,
    entry_name: String,
    rar_cancel: *const ReadCancellation,
    errored: bool,
}

impl Write for RarEntrySink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut st = self.state.lock();
        if st.control.check_state().is_err() {
            // SAFETY: `rar_cancel` lives on the stack of `extract_rar`, strictly outliving this sink.
            unsafe {
                (*self.rar_cancel).cancel();
            }
            st.report.cancelled = true;
            self.errored = true;
            if let Some(w) = self.writer.take() {
                w.abort();
            }
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Cancelled"));
        }

        let Some(ref mut writer) = self.writer else {
            return Ok(buf.len());
        };
        let RarExtractState {
            ref mut guard,
            ref control,
            ref mut progress,
            ..
        } = *st;

        match writer.write_chunk(buf, guard, control, progress) {
            Ok(()) => Ok(buf.len()),
            Err(err) => {
                self.errored = true;
                st.recorded_error = true;
                let bytes = writer.bytes_written();
                if let Some(w) = self.writer.take() {
                    w.abort();
                }
                st.report.push(EntryVerificationRecord::from_error(
                    &self.entry_name,
                    &err,
                    bytes,
                ));
                Err(io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for RarEntrySink {
    fn drop(&mut self) {
        if let Some(writer) = self.writer.take() {
            if self.errored {
                writer.abort();
                return;
            }
            let mut st = self.state.lock();
            match writer.finish_and_verify() {
                Ok(rec) => {
                    st.report.push(rec);
                    st.progress.finish_file();
                    if st.callbacks.stream_factory.is_some()
                        || (st.plan.selected_entries.is_some()
                            && st
                                .progress
                                .total_files
                                .map(|t| st.progress.files_completed >= t)
                                .unwrap_or(false))
                    {
                        st.stream_target_completed = true;
                        // SAFETY: `rar_cancel` lives on the stack of `extract_rar`, strictly outliving this sink.
                        unsafe {
                            (*self.rar_cancel).cancel();
                        }
                    }
                }
                Err(err) => {
                    st.recorded_error = true;
                    st.report
                        .push(EntryVerificationRecord::from_error(&self.entry_name, &err, 0));
                    if st.callbacks.stream_factory.is_some() {
                        // SAFETY: `rar_cancel` lives on the stack of `extract_rar`, strictly outliving this sink.
                        unsafe {
                            (*self.rar_cancel).cancel();
                        }
                    }
                }
            }
        }
    }
}

/// Discover multi-volume RAR files (`foo.part1.rar`, `foo.part01.rar`, `foo.r00`..`r99`).
fn discover_rar_volumes(first_path: &Path) -> Vec<PathBuf> {
    let mut parts = vec![first_path.to_path_buf()];
    let Some(parent) = first_path.parent() else {
        return parts;
    };
    let Some(fname) = first_path.file_name().and_then(|s| s.to_str()) else {
        return parts;
    };
    let lower = fname.to_ascii_lowercase();

    if let Some(idx) = lower.rfind(".part") {
        if lower.ends_with(".rar") {
            let prefix = &fname[..idx + 5];
            let digits = &fname[idx + 5..fname.len() - 4];
            if let Ok(start_num) = digits.parse::<u32>() {
                let width = digits.len();
                let mut n = start_num + 1;
                loop {
                    let candidate = parent.join(format!("{prefix}{n:0width$}.rar"));
                    if candidate.exists() {
                        parts.push(candidate);
                        n += 1;
                    } else {
                        break;
                    }
                }
                return parts;
            }
        }
    }

    if lower.ends_with(".rar") {
        let stem = &fname[..fname.len() - 4];
        for n in 0u32..1000 {
            let candidate = parent.join(format!("{stem}.r{n:02}"));
            if candidate.exists() {
                parts.push(candidate);
            } else {
                break;
            }
        }
    }
    parts
}

fn map_rars_err(err: &rars::Error, entry: &str) -> NovaError {
    match err.kind() {
        ErrorKind::Cancelled => NovaError::Cancelled,
        ErrorKind::BadPassword => NovaError::WrongPassword {
            entry: entry.to_string(),
        },
        ErrorKind::PasswordRequired => NovaError::PasswordRequired {
            entry: entry.to_string(),
        },
        ErrorKind::ChecksumMismatch => NovaError::InvalidChecksum {
            entry: entry.to_string(),
            details: err.to_string(),
        },
        ErrorKind::UnsafePath | ErrorKind::ResourceLimit => NovaError::SecurityViolation {
            entry: entry.to_string(),
            reason: err.to_string(),
        },
        ErrorKind::UnsupportedFormat => NovaError::UnsupportedFormat {
            details: err.to_string(),
        },
        ErrorKind::UnsupportedFeature => NovaError::UnsupportedCompressionMethod {
            entry: entry.to_string(),
            method: err.to_string(),
        },
        ErrorKind::InvalidArchive => {
            let msg = err.to_string();
            if msg.to_ascii_lowercase().contains("trunc")
                || msg.to_ascii_lowercase().contains("eof")
                || msg.to_ascii_lowercase().contains("short")
            {
                NovaError::TruncatedArchive {
                    entry: (!entry.is_empty()).then(|| entry.to_string()),
                    details: msg,
                }
            } else {
                NovaError::DamagedHeader { details: msg }
            }
        }
        _ => NovaError::DecompressionFailed {
            entry: entry.to_string(),
            details: err.to_string(),
        },
    }
}
