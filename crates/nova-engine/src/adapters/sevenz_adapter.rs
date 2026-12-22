use crate::sink::{
    ActiveEntryWriter, PreparedSink, ProgressTracker, StickyOverwriteState,
    create_validated_directory,
};
use crate::traits::{ExtractionPlan, OperationCallbacks, OperationControl};
use chrono::{DateTime, Utc};
use nova_core::{
    ArchiveEntry, ArchiveFormat, ArchiveMetadata, EntryKind, NovaError, NovaResult, SecretPassword,
};
use nova_integrity::{
    ChecksumAlgorithm, ChecksumValue, EntryVerificationRecord, IntegrityReport,
};
use nova_platform::{current_process_memory, to_extended_length_path};
use nova_security::ExtractionGuard;
use parking_lot::Mutex;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use zesven::read::{Archive, Entry, ExtractDestination};
use zesven::streaming::{StreamingArchive, StreamingConfig};
use zesven::{Error as ZesvenError, Password};

pub fn inspect_7z(
    path: &Path,
    password: Option<&SecretPassword>,
) -> NovaResult<(ArchiveMetadata, Vec<ArchiveEntry>)> {
    let ext_path = to_extended_length_path(path);
    let file_size = fs::metadata(&ext_path).map(|m| m.len()).unwrap_or(0);

    let has_password = password.is_some();
    let archive = match password {
        Some(pw) => Archive::open_path_with_password(&ext_path, Password::new(pw.expose())),
        None => Archive::open_path(&ext_path),
    }
    .map_err(|e| map_zesven_open_err(e, has_password))?;

    let info = archive.info();
    let is_solid = info.is_solid;
    let is_multivol = archive.is_multivolume();
    let mut entries = Vec::with_capacity(archive.len());
    let mut total_uncompressed = 0u64;
    let mut any_encrypted = info.has_encrypted_header || info.has_encrypted_entries;

    for (idx, e) in archive.entries().iter().enumerate() {
        let kind = if e.is_directory {
            EntryKind::Directory
        } else if e.is_symlink {
            EntryKind::Symlink
        } else {
            EntryKind::File
        };
        if e.is_encrypted {
            any_encrypted = true;
        }
        total_uncompressed = total_uncompressed.saturating_add(e.size);
        let modified = e.modified().map(DateTime::<Utc>::from);

        entries.push(ArchiveEntry {
            index: idx,
            path: e.path.as_str().to_string(),
            kind,
            uncompressed_size: e.size,
            compressed_size: None,
            modified,
            crc32: e.crc32,
            expected_checksum_hex: e.crc32.map(|c| format!("{c:08x}")),
            checksum_algorithm: e.crc32.map(|_| "CRC32".to_string()),
            compression_method: "7z".to_string(),
            is_encrypted: e.is_encrypted,
            is_solid,
            link_target: None,
            attributes: e.attributes,
        });
    }

    let meta = ArchiveMetadata {
        path: path.display().to_string(),
        format: ArchiveFormat::SevenZ,
        file_size,
        entry_count: entries.len(),
        total_uncompressed_size: total_uncompressed,
        total_compressed_size: file_size,
        is_solid,
        is_encrypted: any_encrypted,
        is_multi_volume: is_multivol,
        has_recovery_record: false,
        engine_name: "zesven 3.2 (Pure Rust)".to_string(),
    };
    Ok((meta, entries))
}

pub fn extract_7z(
    plan: &ExtractionPlan,
    callbacks: &OperationCallbacks,
    control: &OperationControl,
) -> NovaResult<IntegrityReport> {
    let ext_path = to_extended_length_path(&plan.archive_path);
    // Multi-volume `.7z.001` uses `Archive` multi-volume reader; standard single-file 7z
    // uses `StreamingArchive` for true O(N) single-pass solid-block streaming extraction!
    let lower_name = plan
        .archive_path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if !lower_name.contains(".7z.") {
        return extract_7z_streaming_single_pass(plan, callbacks, control, &ext_path);
    }

    let start = Instant::now();
    let op_name = if plan.test_only { "test" } else { "extract" };
    let mut report = IntegrityReport::new(
        plan.archive_path.display().to_string(),
        ArchiveFormat::SevenZ,
        op_name,
    );

    let has_password = callbacks.password.is_some();
    let mut archive = match callbacks.password.as_ref() {
        Some(pw) => Archive::open_path_with_password(&ext_path, Password::new(pw.expose())),
        None => Archive::open_path(&ext_path),
    }
    .map_err(|e| map_zesven_open_err(e, has_password))?;

    let is_solid = archive.info().is_solid;
    report.is_solid_archive = is_solid;

    let mut total_files = 0u64;
    let mut total_bytes = 0u64;
    for e in archive.entries() {
        if !e.is_directory && plan.matches_selection(e.path.as_str()) {
            total_files += 1;
            total_bytes = total_bytes.saturating_add(e.size);
        }
    }

    let state = Arc::new(Mutex::new(SevenZState {
        plan: plan.clone(),
        callbacks: callbacks.clone(),
        control: control.clone(),
        guard: ExtractionGuard::new(plan.security_limits.clone()),
        overwrite_state: StickyOverwriteState::new(plan.overwrite_policy),
        progress: ProgressTracker::new(Some(total_files), Some(total_bytes), callbacks.clone()),
        report,
        current_writer: None,
        current_error: None,
        solid_block_failed_cause: None,
    }));

    let mut dest = NovaSevenZDestination {
        state: Arc::clone(&state),
        is_solid,
    };

    let extract_res = archive.extract_to_destination(&mut dest);

    let mut locked = state.lock();
    if let Some(w) = locked.current_writer.take() {
        w.abort();
    }

    if let Err(zerr) = extract_res {
        let mapped = map_zesven_err(zerr, &locked.progress.current_entry);
        match mapped {
            NovaError::Cancelled => locked.report.cancelled = true,
            other => {
                // Only record top-level error if it wasn't already captured as a per-entry record.
                let already_recorded = locked.current_error.take().is_some();
                if !already_recorded {
                    let entry_name = if locked.progress.current_entry.is_empty() {
                        plan.archive_path.display().to_string()
                    } else {
                        locked.progress.current_entry.clone()
                    };
                    locked.report.push(EntryVerificationRecord::from_error(
                        entry_name, &other, 0,
                    ));
                }
            }
        }
    }

    locked.progress.emit(true);
    let mem = current_process_memory();
    locked
        .report
        .finalize(start.elapsed().as_millis() as u64, mem.peak_working_set_bytes);
    Ok(locked.report.clone())
}

/// Single-pass O(N) solid-aware streaming 7z extractor using `zesven::streaming::StreamingArchive`.
/// Avoids O(N^2) solid-block re-decompression on multi-file solid archives.
fn extract_7z_streaming_single_pass(
    plan: &ExtractionPlan,
    callbacks: &OperationCallbacks,
    control: &OperationControl,
    ext_path: &Path,
) -> NovaResult<IntegrityReport> {
    let start = Instant::now();
    let op_name = if plan.test_only { "test" } else { "extract" };
    let mut report = IntegrityReport::new(
        plan.archive_path.display().to_string(),
        ArchiveFormat::SevenZ,
        op_name,
    );

    let has_password = callbacks.password.is_some();
    let pw = match callbacks.password.as_ref() {
        Some(p) => Password::new(p.expose()),
        None => Password::new(""),
    };
    let buf_size = plan.buffer_size.clamp(32 * 1024, 2 * 1024 * 1024);
    let sconfig = StreamingConfig::new()
        .read_buffer_size(buf_size)
        .max_memory_buffer(64 * 1024 * 1024)
        .verify_crc(true);

    let mut archive = StreamingArchive::open_path_with_config(ext_path, pw, sconfig)
        .map_err(|e| map_zesven_open_err(e, has_password))?;

    let is_solid = archive.is_solid();
    report.is_solid_archive = is_solid;

    let mut total_files = 0u64;
    let mut total_bytes = 0u64;
    for e in archive.entries_list() {
        if !e.is_directory && plan.matches_selection(e.path.as_str()) {
            total_files += 1;
            total_bytes = total_bytes.saturating_add(e.size);
        }
    }

    let mut guard = ExtractionGuard::new(plan.security_limits.clone());
    let mut overwrite_state = StickyOverwriteState::new(plan.overwrite_policy);
    let mut progress = ProgressTracker::new(Some(total_files), Some(total_bytes), callbacks.clone());
    let mut buf = vec![0u8; buf_size];
    let mut solid_failed_cause: Option<String> = None;

    let mut iter = archive
        .entries()
        .map_err(|e| map_zesven_open_err(e, has_password))?;

    while let Some(next_res) = iter.next() {
        if control.check_state().is_err() {
            report.cancelled = true;
            break;
        }
        let entry = match next_res {
            Ok(se) => se.entry().clone(),
            Err(e) => {
                let err = map_zesven_err(e, &progress.current_entry);
                report.push(EntryVerificationRecord::from_error(
                    plan.archive_path.display().to_string(),
                    &err,
                    0,
                ));
                break;
            }
        };

        let path = entry.path.as_str().to_string();
        if !plan.matches_selection(&path) {
            // Advance past unselected entry in solid stream without allocating.
            while iter.current_entry_remaining() > 0 {
                if control.check_state().is_err() {
                    report.cancelled = true;
                    break;
                }
                match iter.read_entry_data(&mut buf) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            if report.cancelled {
                break;
            }
            continue;
        }

        progress.set_entry(&path);

        if entry.is_directory {
            if let Err(err) = create_validated_directory(&path, plan, &mut guard) {
                report.push(EntryVerificationRecord::from_error(&path, &err, 0));
                if !plan.continue_on_error {
                    break;
                }
            }
            continue;
        }

        if let Some(ref cause) = solid_failed_cause {
            let err = NovaError::SolidDependencyFailed {
                entry: path.clone(),
                cause: cause.clone(),
            };
            report.push(EntryVerificationRecord::from_error(&path, &err, 0));
            continue;
        }

        let kind = if entry.is_symlink {
            EntryKind::Symlink
        } else {
            EntryKind::File
        };
        let modified = entry.modified().map(DateTime::<Utc>::from);
        let expected_checksum = entry.crc32.map(ChecksumValue::crc32);
        let checksum_alg = expected_checksum.as_ref().map(|_| ChecksumAlgorithm::Crc32);

        let mut sink = match ActiveEntryWriter::prepare(
            &path,
            kind,
            entry.size,
            None,
            modified,
            expected_checksum,
            checksum_alg,
            plan,
            &mut guard,
            &mut overwrite_state,
            callbacks,
        ) {
            Ok(PreparedSink::SkipExisting(rec)) => {
                report.push(rec);
                progress.finish_file();
                while iter.current_entry_remaining() > 0 {
                    if iter.read_entry_data(&mut buf).unwrap_or(0) == 0 {
                        break;
                    }
                }
                continue;
            }
            Ok(PreparedSink::Active(w)) => w,
            Err(NovaError::Cancelled) => {
                report.cancelled = true;
                break;
            }
            Err(err) => {
                report.push(EntryVerificationRecord::from_error(&path, &err, 0));
                if !plan.continue_on_error {
                    break;
                }
                continue;
            }
        };

        let mut stream_err: Option<NovaError> = None;
        loop {
            if control.check_state().is_err() {
                stream_err = Some(NovaError::Cancelled);
                break;
            }
            match iter.read_entry_data(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Err(err) = sink.write_chunk(&buf[..n], &mut guard, control, &mut progress) {
                        stream_err = Some(err);
                        break;
                    }
                }
                Err(e) => {
                    let msg = e.to_string();
                    let lower = msg.to_ascii_lowercase();
                    let mapped = if has_password
                        && (lower.contains("password") || e.kind() == io::ErrorKind::InvalidData)
                    {
                        NovaError::WrongPassword {
                            entry: path.clone(),
                        }
                    } else if lower.contains("crc") || lower.contains("checksum") {
                        NovaError::InvalidChecksum {
                            entry: path.clone(),
                            details: msg,
                        }
                    } else if e.kind() == io::ErrorKind::UnexpectedEof {
                        NovaError::TruncatedArchive {
                            entry: Some(path.clone()),
                            details: msg,
                        }
                    } else {
                        NovaError::DecompressionFailed {
                            entry: path.clone(),
                            details: msg,
                        }
                    };
                    stream_err = Some(mapped);
                    break;
                }
            }
        }

        match stream_err {
            None => match sink.finish_and_verify() {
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
                    if is_solid {
                        solid_failed_cause = Some(err.to_string());
                    }
                    report.push(EntryVerificationRecord::from_error(&path, &err, 0));
                    if !plan.continue_on_error {
                        break;
                    }
                }
            },
            Some(NovaError::Cancelled) => {
                sink.abort();
                report.cancelled = true;
                break;
            }
            Some(err) => {
                let bytes = sink.bytes_written();
                sink.abort();
                if is_solid {
                    solid_failed_cause = Some(err.to_string());
                }
                report.push(EntryVerificationRecord::from_error(&path, &err, bytes));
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

struct SevenZState {
    plan: ExtractionPlan,
    callbacks: OperationCallbacks,
    control: OperationControl,
    guard: ExtractionGuard,
    overwrite_state: StickyOverwriteState,
    progress: ProgressTracker,
    report: IntegrityReport,
    current_writer: Option<ActiveEntryWriter>,
    current_error: Option<String>,
    solid_block_failed_cause: Option<String>,
}

struct NovaSevenZDestination {
    state: Arc<Mutex<SevenZState>>,
    is_solid: bool,
}

struct StreamingBridgeWriter {
    state: Arc<Mutex<SevenZState>>,
    discard: bool,
}

impl Write for StreamingBridgeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut st = self.state.lock();
        if let Err(err) = st.control.check_state() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, err.to_string()));
        }
        if self.discard {
            return Ok(buf.len());
        }
        // Take writer temporarily to avoid overlapping mutable borrows inside `st`.
        if let Some(mut writer) = st.current_writer.take() {
            let SevenZState {
                ref mut guard,
                ref control,
                ref mut progress,
                ..
            } = *st;
            let res = writer.write_chunk(buf, guard, control, progress);
            st.current_writer = Some(writer);
            match res {
                Ok(()) => Ok(buf.len()),
                Err(err) => {
                    let msg = err.to_string();
                    st.current_error = Some(msg.clone());
                    let entry_name = st.progress.current_entry.clone();
                    let bytes = st.current_writer.as_ref().map(|w| w.bytes_written()).unwrap_or(0);
                    if let Some(w) = st.current_writer.take() {
                        w.abort();
                    }
                    st.report
                        .push(EntryVerificationRecord::from_error(entry_name, &err, bytes));
                    Err(io::Error::new(io::ErrorKind::Other, msg))
                }
            }
        } else {
            Ok(buf.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ExtractDestination for NovaSevenZDestination {
    fn on_directory(&mut self, entry: &Entry) -> zesven::Result<()> {
        let mut st = self.state.lock();
        if st.control.check_state().is_err() {
            st.report.cancelled = true;
            return Err(ZesvenError::Io(io::Error::new(
                io::ErrorKind::Interrupted,
                "Cancelled",
            )));
        }
        let path = entry.path.as_str();
        if !st.plan.matches_selection(path) {
            return Ok(());
        }
        let plan = st.plan.clone();
        if let Err(err) = create_validated_directory(path, &plan, &mut st.guard) {
            st.report
                .push(EntryVerificationRecord::from_error(path, &err, 0));
            if !st.plan.continue_on_error {
                return Err(ZesvenError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    err.to_string(),
                )));
            }
        }
        Ok(())
    }

    fn create_writer(&mut self, entry: &Entry) -> zesven::Result<Box<dyn Write + Send>> {
        let mut st = self.state.lock();
        if st.control.check_state().is_err() {
            st.report.cancelled = true;
            return Err(ZesvenError::Io(io::Error::new(
                io::ErrorKind::Interrupted,
                "Cancelled",
            )));
        }
        let path = entry.path.as_str().to_string();
        if !st.plan.matches_selection(&path) {
            return Ok(Box::new(StreamingBridgeWriter {
                state: Arc::clone(&self.state),
                discard: true,
            }));
        }

        st.progress.set_entry(&path);

        if let Some(ref cause) = st.solid_block_failed_cause {
            let err = NovaError::SolidDependencyFailed {
                entry: path.clone(),
                cause: cause.clone(),
            };
            st.report
                .push(EntryVerificationRecord::from_error(&path, &err, 0));
            return Ok(Box::new(StreamingBridgeWriter {
                state: Arc::clone(&self.state),
                discard: true,
            }));
        }

        let kind = if entry.is_symlink {
            EntryKind::Symlink
        } else {
            EntryKind::File
        };
        let modified = entry.modified().map(DateTime::<Utc>::from);
        let expected_checksum = entry.crc32.map(ChecksumValue::crc32);
        let checksum_alg = expected_checksum.as_ref().map(|_| ChecksumAlgorithm::Crc32);

        let plan = st.plan.clone();
        let callbacks = st.callbacks.clone();
        let SevenZState {
            ref mut guard,
            ref mut overwrite_state,
            ..
        } = *st;

        match ActiveEntryWriter::prepare(
            &path,
            kind,
            entry.size,
            None,
            modified,
            expected_checksum,
            checksum_alg,
            &plan,
            guard,
            overwrite_state,
            &callbacks,
        ) {
            Ok(PreparedSink::SkipExisting(rec)) => {
                st.report.push(rec);
                st.progress.finish_file();
                Ok(Box::new(StreamingBridgeWriter {
                    state: Arc::clone(&self.state),
                    discard: true,
                }))
            }
            Ok(PreparedSink::Active(w)) => {
                st.current_writer = Some(w);
                Ok(Box::new(StreamingBridgeWriter {
                    state: Arc::clone(&self.state),
                    discard: false,
                }))
            }
            Err(NovaError::Cancelled) => {
                st.report.cancelled = true;
                Err(ZesvenError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Cancelled",
                )))
            }
            Err(err) => {
                st.report
                    .push(EntryVerificationRecord::from_error(&path, &err, 0));
                if !st.plan.continue_on_error {
                    st.current_error = Some(err.to_string());
                    return Err(ZesvenError::Io(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        err.to_string(),
                    )));
                }
                Ok(Box::new(StreamingBridgeWriter {
                    state: Arc::clone(&self.state),
                    discard: true,
                }))
            }
        }
    }

    fn on_complete(&mut self, entry: &Entry, success: bool) -> zesven::Result<()> {
        let mut st = self.state.lock();
        let path = entry.path.as_str().to_string();
        let Some(writer) = st.current_writer.take() else {
            return Ok(());
        };

        if !success {
            let bytes = writer.bytes_written();
            writer.abort();
            let err = NovaError::DecompressionFailed {
                entry: path.clone(),
                details: "7z stream decompression failed".into(),
            };
            if self.is_solid {
                st.solid_block_failed_cause = Some(format!("failure at '{path}'"));
            }
            st.report
                .push(EntryVerificationRecord::from_error(&path, &err, bytes));
            return Ok(());
        }

        match writer.finish_and_verify() {
            Ok(rec) => {
                st.report.push(rec);
                st.progress.finish_file();
            }
            Err(err) => {
                if self.is_solid {
                    st.solid_block_failed_cause = Some(err.to_string());
                }
                st.report
                    .push(EntryVerificationRecord::from_error(&path, &err, 0));
                if !st.plan.continue_on_error {
                    st.current_error = Some(err.to_string());
                    return Err(ZesvenError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        err.to_string(),
                    )));
                }
            }
        }
        Ok(())
    }
}

fn map_zesven_open_err(err: ZesvenError, supplied_password: bool) -> NovaError {
    if supplied_password {
        // Opening a header-encrypted 7z with the wrong password decrypts the encoded header
        // into random bytes, which surfaces as `CorruptHeader`, `InvalidFormat`, `CryptoError`,
        // or `Io` (InvalidData / UnexpectedEof / Other) during header LZMA decoding.
        match &err {
            ZesvenError::WrongPassword { .. }
            | ZesvenError::PasswordRequired
            | ZesvenError::CryptoError(_)
            | ZesvenError::CorruptHeader { .. }
            | ZesvenError::InvalidFormat(_) => {
                return NovaError::WrongPassword {
                    entry: String::new(),
                };
            }
            ZesvenError::Io(io_err)
                if !matches!(
                    io_err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
            {
                return NovaError::WrongPassword {
                    entry: String::new(),
                };
            }
            _ => {}
        }
    }
    map_zesven_err(err, "")
}

fn map_zesven_err(err: ZesvenError, entry: &str) -> NovaError {
    match err {
        ZesvenError::Cancelled => NovaError::Cancelled,
        ZesvenError::WrongPassword { entry_name, .. } => NovaError::WrongPassword {
            entry: entry_name.unwrap_or_else(|| entry.to_string()),
        },
        ZesvenError::PasswordRequired => NovaError::PasswordRequired {
            entry: entry.to_string(),
        },
        ZesvenError::CryptoError(details) => {
            let lower = details.to_ascii_lowercase();
            if lower.contains("password") || lower.contains("padding") || lower.contains("decrypt")
            {
                NovaError::WrongPassword {
                    entry: entry.to_string(),
                }
            } else {
                NovaError::UnsupportedEncryption {
                    entry: entry.to_string(),
                    scheme: details,
                }
            }
        }
        ZesvenError::CrcMismatch {
            entry_name,
            expected,
            actual,
            ..
        } => NovaError::CrcMismatch {
            entry: entry_name.unwrap_or_else(|| entry.to_string()),
            algorithm: "CRC32".to_string(),
            expected: format!("{expected:08x}"),
            actual: format!("{actual:08x}"),
        },
        ZesvenError::CorruptHeader { reason, .. } => NovaError::DamagedHeader { details: reason },
        ZesvenError::InvalidFormat(msg) => NovaError::InvalidArchiveStructure { details: msg },
        ZesvenError::UnsupportedMethod { method_id } => NovaError::UnsupportedCompressionMethod {
            entry: entry.to_string(),
            method: format!("7z method 0x{method_id:x}"),
        },
        ZesvenError::UnsupportedFeature { feature } => NovaError::UnsupportedCompressionMethod {
            entry: entry.to_string(),
            method: feature.to_string(),
        },
        ZesvenError::PathTraversal { path, .. }
        | ZesvenError::SymlinkRejected { path, .. } => NovaError::SecurityViolation {
            entry: path,
            reason: "Blocked unsafe 7z entry".into(),
        },
        ZesvenError::ResourceLimitExceeded(reason) => NovaError::SecurityViolation {
            entry: entry.to_string(),
            reason,
        },
        ZesvenError::IncompleteArchive { expected, found } => NovaError::MissingVolume {
            volume: format!("expected {expected} volumes, found {found}"),
        },
        ZesvenError::Io(e) => {
            if e.kind() == io::ErrorKind::Interrupted {
                NovaError::Cancelled
            } else if e.kind() == io::ErrorKind::UnexpectedEof {
                NovaError::TruncatedArchive {
                    entry: (!entry.is_empty()).then(|| entry.to_string()),
                    details: e.to_string(),
                }
            } else {
                NovaError::Io(e)
            }
        }
        other => {
            let msg = other.to_string();
            let lower = msg.to_ascii_lowercase();
            if lower.contains("missing") && lower.contains("volume") {
                NovaError::MissingVolume { volume: msg }
            } else if lower.contains("symlink") || lower.contains("traversal") {
                NovaError::SecurityViolation {
                    entry: entry.to_string(),
                    reason: msg,
                }
            } else {
                NovaError::DecompressionFailed {
                    entry: entry.to_string(),
                    details: msg,
                }
            }
        }
    }
}
