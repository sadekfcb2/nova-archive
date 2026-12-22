use crate::traits::{ConflictResolution, ExtractionPlan, OperationCallbacks, OperationControl};
use chrono::{DateTime, Utc};
use nova_core::{EntryKind, NovaError, NovaResult, OperationProgress, OverwritePolicy};
use nova_integrity::{
    ChecksumAlgorithm, ChecksumHasher, ChecksumValue, EntryIntegrityStatus,
    EntryVerificationRecord,
};
use nova_platform::to_extended_length_path;
use nova_security::{ExtractionGuard, validate_archive_entry_path};
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static ATOMIC_SEQ: AtomicU64 = AtomicU64::new(1);

/// Sticky overwrite state across a single extraction run (supports "Overwrite All" / "Skip All").
#[derive(Debug, Clone)]
pub struct StickyOverwriteState {
    pub effective_policy: OverwritePolicy,
}

impl StickyOverwriteState {
    pub fn new(initial: OverwritePolicy) -> Self {
        Self {
            effective_policy: initial,
        }
    }
}

/// Shared progress tracker throttled cleanly so UI callbacks never become a bottleneck.
pub struct ProgressTracker {
    started: Instant,
    last_emit: Instant,
    pub total_files: Option<u64>,
    pub total_bytes: Option<u64>,
    pub files_completed: u64,
    pub bytes_processed: u64,
    pub current_entry: String,
    callbacks: OperationCallbacks,
}

impl ProgressTracker {
    pub fn new(
        total_files: Option<u64>,
        total_bytes: Option<u64>,
        callbacks: OperationCallbacks,
    ) -> Self {
        let now = Instant::now();
        Self {
            started: now,
            last_emit: now,
            total_files,
            total_bytes,
            files_completed: 0,
            bytes_processed: 0,
            current_entry: String::new(),
            callbacks,
        }
    }

    pub fn set_entry(&mut self, name: impl Into<String>) {
        self.current_entry = name.into();
        self.emit(true);
    }

    pub fn add_bytes(&mut self, delta: u64) {
        self.bytes_processed = self.bytes_processed.saturating_add(delta);
        self.emit(false);
    }

    pub fn finish_file(&mut self) {
        self.files_completed += 1;
        self.emit(true);
    }

    pub fn emit(&mut self, force: bool) {
        let Some(ref cb) = self.callbacks.on_progress else {
            return;
        };
        let now = Instant::now();
        if !force && now.duration_since(self.last_emit).as_millis() < 50 {
            return;
        }
        self.last_emit = now;
        let elapsed_ms = self.started.elapsed().as_millis() as u64;
        let throughput = if elapsed_ms > 0 {
            (self.bytes_processed.saturating_mul(1000)) / elapsed_ms
        } else {
            0
        };
        let eta = match (self.total_bytes, throughput) {
            (Some(total), rate) if rate > 0 && total > self.bytes_processed => {
                Some(((total - self.bytes_processed).saturating_mul(1000)) / rate)
            }
            _ => None,
        };
        cb(OperationProgress {
            current_entry: self.current_entry.clone(),
            files_completed: self.files_completed,
            total_files: self.total_files,
            bytes_processed: self.bytes_processed,
            total_bytes: self.total_bytes,
            compressed_bytes: 0,
            elapsed_ms,
            estimated_remaining_ms: eta,
            throughput_bytes_per_sec: throughput,
        });
    }
}

/// Prepared direct-to-destination streaming file sink combining:
/// 1. `nova-security` path & bomb enforcement,
/// 2. Overwrite policy resolution (including unique rename),
/// 3. Optional same-volume atomic temp file + rename,
/// 4. Inline single-pass `ChecksumHasher` (zero extra disk reads or copies),
/// 5. Cooperative pause/resume + instant cancellation with guaranteed partial-file cleanup.
pub enum PreparedSink {
    SkipExisting(EntryVerificationRecord),
    Active(ActiveEntryWriter),
}

pub struct ActiveEntryWriter {
    entry_path: String,
    final_path: Option<PathBuf>,
    temp_path: Option<PathBuf>,
    writer: Option<BufWriter<File>>,
    custom_writer: Option<Box<dyn Write + Send>>,
    hasher: Option<ChecksumHasher>,
    expected_checksum: Option<ChecksumValue>,
    compressed_size: Option<u64>,
    modified: Option<DateTime<Utc>>,
    bytes_written: u64,
    test_only: bool,
    keep_corrupted_output: bool,
    finished: bool,
}

impl ActiveEntryWriter {
    pub fn prepare(
        entry_path: &str,
        kind: EntryKind,
        declared_size: u64,
        compressed_size: Option<u64>,
        modified: Option<DateTime<Utc>>,
        expected_checksum: Option<ChecksumValue>,
        checksum_algorithm: Option<ChecksumAlgorithm>,
        plan: &ExtractionPlan,
        guard: &mut ExtractionGuard,
        overwrite_state: &mut StickyOverwriteState,
        callbacks: &OperationCallbacks,
    ) -> NovaResult<PreparedSink> {
        // 1. Validate path security BEFORE touching the filesystem (even in test_only/stream mode!).
        let virtual_target = plan.test_only || callbacks.stream_factory.is_some();
        let dest_root = if virtual_target {
            Path::new("nova_virtual_root")
        } else {
            plan.destination_dir.as_path()
        };
        let validated = validate_archive_entry_path(dest_root, entry_path, guard.limits())?;
        if let Some(ref warn) = validated.warning {
            tracing::warn!(entry = %entry_path, warning = %warn, "Suspicious archive entry filename");
        }

        // 2. Validate header limits, symlinks/hardlinks, bomb ratio, and free disk space.
        guard.check_entry_header(
            entry_path,
            kind,
            declared_size,
            compressed_size,
            dest_root,
        )?;

        let hasher = checksum_algorithm.map(ChecksumHasher::new);

        if plan.test_only {
            return Ok(PreparedSink::Active(ActiveEntryWriter {
                entry_path: entry_path.to_string(),
                final_path: None,
                temp_path: None,
                writer: None,
                custom_writer: None,
                hasher,
                expected_checksum,
                compressed_size,
                modified,
                bytes_written: 0,
                test_only: true,
                keep_corrupted_output: false,
                finished: false,
            }));
        }

        if let Some(ref factory) = callbacks.stream_factory {
            let custom = factory(entry_path)?;
            return Ok(PreparedSink::Active(ActiveEntryWriter {
                entry_path: entry_path.to_string(),
                final_path: None,
                temp_path: None,
                writer: None,
                custom_writer: Some(custom),
                hasher,
                expected_checksum,
                compressed_size,
                modified,
                bytes_written: 0,
                test_only: true,
                keep_corrupted_output: false,
                finished: false,
            }));
        }

        // 3. Resolve destination path & overwrite policy.
        let mut final_path = validated.full_destination;
        let ext_final = to_extended_length_path(&final_path);
        if ext_final.exists() {
            match resolve_conflict(
                entry_path,
                &final_path,
                overwrite_state,
                callbacks,
            )? {
                ResolvedTarget::UsePath(p) => final_path = p,
                ResolvedTarget::Skip => {
                    return Ok(PreparedSink::SkipExisting(EntryVerificationRecord {
                        entry_path: entry_path.to_string(),
                        status: EntryIntegrityStatus::SkippedExisting,
                        algorithm: checksum_algorithm.map(|a| a.name().to_string()),
                        expected_checksum: expected_checksum.map(|c| c.hex),
                        calculated_checksum: None,
                        bytes_processed: 0,
                        error_category: None,
                        error_message: None,
                        output_retained: true,
                    }));
                }
            }
        }

        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(to_extended_length_path(parent))
                .map_err(|e| NovaError::from_io_with_path(e, parent.display().to_string()))?;
        }

        // 4. Open direct destination file OR same-volume sibling atomic temp file.
        let (write_path, temp_path) = if plan.atomic_writes {
            let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let file_name = final_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".to_string());
            let tmp = final_path.with_file_name(format!(".{file_name}.nova.tmp.{pid}.{seq}"));
            (tmp.clone(), Some(tmp))
        } else {
            (final_path.clone(), None)
        };

        let file = File::create(to_extended_length_path(&write_path))
            .map_err(|e| NovaError::from_io_with_path(e, write_path.display().to_string()))?;
        let buf_cap = plan.buffer_size.clamp(32 * 1024, 2 * 1024 * 1024);

        Ok(PreparedSink::Active(ActiveEntryWriter {
            entry_path: entry_path.to_string(),
            final_path: Some(final_path),
            temp_path,
            writer: Some(BufWriter::with_capacity(buf_cap, file)),
            custom_writer: None,
            hasher,
            expected_checksum,
            compressed_size,
            modified,
            bytes_written: 0,
            test_only: false,
            keep_corrupted_output: plan.keep_corrupted_output,
            finished: false,
        }))
    }

    pub fn write_chunk(
        &mut self,
        data: &[u8],
        guard: &mut ExtractionGuard,
        control: &OperationControl,
        progress: &mut ProgressTracker,
    ) -> NovaResult<()> {
        control.check_state()?;
        if data.is_empty() {
            return Ok(());
        }

        guard.record_streamed_bytes(
            &self.entry_path,
            self.bytes_written,
            data.len() as u64,
            self.compressed_size,
        )?;

        if let Some(ref mut w) = self.writer {
            if let Err(e) = w.write_all(data) {
                let target = self
                    .temp_path
                    .as_ref()
                    .or(self.final_path.as_ref())
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| self.entry_path.clone());
                return Err(NovaError::from_io_with_path(e, target));
            }
        }
        if let Some(ref mut cw) = self.custom_writer {
            if let Err(e) = cw.write_all(data) {
                if e.kind() == io::ErrorKind::BrokenPipe || e.kind() == io::ErrorKind::Interrupted {
                    return Err(NovaError::Cancelled);
                }
                return Err(NovaError::from_io_with_path(e, self.entry_path.clone()));
            }
        }
        if let Some(ref mut h) = self.hasher {
            h.update(data);
        }
        self.bytes_written += data.len() as u64;
        progress.add_bytes(data.len() as u64);
        Ok(())
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Flush, verify checksum against expected value, commit atomic rename if enabled, and set mtime.
    pub fn finish_and_verify(mut self) -> NovaResult<EntryVerificationRecord> {
        self.finished = true;
        if let Some(mut w) = self.writer.take() {
            let target = self
                .temp_path
                .as_ref()
                .or(self.final_path.as_ref())
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| self.entry_path.clone());
            w.flush()
                .map_err(|e| NovaError::from_io_with_path(e, &target))?;
            drop(w);
        }
        if let Some(mut cw) = self.custom_writer.take() {
            let _ = cw.flush();
            drop(cw);
        }

        let calculated = self.hasher.take().map(ChecksumHasher::finalize);
        let expected_checksum = self.expected_checksum.take();

        if let (Some(expected), Some(actual)) = (&expected_checksum, &calculated) {
            if !actual.matches(expected) {
                if !self.test_only && !self.keep_corrupted_output {
                    self.cleanup_files();
                } else if !self.test_only {
                    self.commit_temp_if_any()?;
                }
                return Err(NovaError::CrcMismatch {
                    entry: self.entry_path.clone(),
                    algorithm: expected.algorithm.name().to_string(),
                    expected: expected.hex.clone(),
                    actual: actual.hex.clone(),
                });
            }
        }

        if !self.test_only {
            self.commit_temp_if_any()?;
            if let (Some(final_path), Some(mtime)) = (&self.final_path, self.modified) {
                let sys_time: std::time::SystemTime = mtime.into();
                if let Ok(f) = fs::OpenOptions::new()
                    .write(true)
                    .open(to_extended_length_path(final_path))
                {
                    let _ = f.set_modified(sys_time);
                }
            }
        }

        let status = if expected_checksum.is_some() && calculated.is_some() {
            EntryIntegrityStatus::Verified
        } else {
            EntryIntegrityStatus::UnverifiedNoChecksum
        };

        Ok(EntryVerificationRecord {
            entry_path: self.entry_path.clone(),
            status,
            algorithm: calculated.as_ref().map(|c| c.algorithm.name().to_string()),
            expected_checksum: expected_checksum.as_ref().map(|c| c.hex.clone()),
            calculated_checksum: calculated.map(|c| c.hex),
            bytes_processed: self.bytes_written,
            error_category: None,
            error_message: None,
            output_retained: !self.test_only,
        })
    }

    /// Cleanly abort and remove any partial or temporary file from disk.
    pub fn abort(mut self) {
        self.finished = true;
        self.writer = None;
        self.custom_writer = None;
        if !self.test_only {
            self.cleanup_files();
        }
    }

    fn commit_temp_if_any(&mut self) -> NovaResult<()> {
        if let (Some(tmp), Some(dest)) = (self.temp_path.take(), &self.final_path) {
            let ext_tmp = to_extended_length_path(&tmp);
            let ext_dest = to_extended_length_path(dest);
            // On Windows, fs::rename fails if target exists; remove existing first when replacing.
            if ext_dest.exists() {
                let _ = fs::remove_file(&ext_dest);
            }
            fs::rename(&ext_tmp, &ext_dest)
                .map_err(|e| NovaError::from_io_with_path(e, dest.display().to_string()))?;
        }
        Ok(())
    }

    fn cleanup_files(&mut self) {
        if let Some(tmp) = self.temp_path.take() {
            let _ = fs::remove_file(to_extended_length_path(&tmp));
        } else if let Some(dest) = self.final_path.take() {
            let _ = fs::remove_file(to_extended_length_path(&dest));
        }
    }
}

impl Drop for ActiveEntryWriter {
    fn drop(&mut self) {
        // Guarantee partial/temp output is removed if dropped abnormally (panic, early return, cancel).
        if !self.finished && !self.test_only {
            self.writer = None;
            self.cleanup_files();
        }
    }
}

/// Create a validated directory entry safely inside `plan.destination_dir`.
pub fn create_validated_directory(
    entry_path: &str,
    plan: &ExtractionPlan,
    guard: &mut ExtractionGuard,
) -> NovaResult<()> {
    let dest_root = if plan.test_only {
        Path::new("nova_test_virtual_root")
    } else {
        plan.destination_dir.as_path()
    };
    let validated = validate_archive_entry_path(dest_root, entry_path, guard.limits())?;
    guard.check_entry_header(entry_path, EntryKind::Directory, 0, Some(0), dest_root)?;
    if !plan.test_only && !plan.destination_dir.as_os_str().is_empty() {
        fs::create_dir_all(to_extended_length_path(&validated.full_destination)).map_err(|e| {
            NovaError::from_io_with_path(e, validated.full_destination.display().to_string())
        })?;
    }
    Ok(())
}

/// Stream from any `Read` into an `ActiveEntryWriter` using a bounded caller buffer.
pub fn stream_reader_into_sink<R: io::Read>(
    mut reader: R,
    sink: &mut ActiveEntryWriter,
    buf: &mut [u8],
    guard: &mut ExtractionGuard,
    control: &OperationControl,
    progress: &mut ProgressTracker,
    entry_name: &str,
) -> NovaResult<()> {
    loop {
        control.check_state()?;
        match reader.read(buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                sink.write_chunk(&buf[..n], guard, control, progress)?;
            }
            Err(e) => {
                let msg = e.to_string();
                let lower = msg.to_ascii_lowercase();
                if lower.contains("crc") || lower.contains("checksum") {
                    return Err(NovaError::InvalidChecksum {
                        entry: entry_name.to_string(),
                        details: msg,
                    });
                } else if e.kind() == io::ErrorKind::UnexpectedEof {
                    return Err(NovaError::TruncatedArchive {
                        entry: Some(entry_name.to_string()),
                        details: msg,
                    });
                } else {
                    return Err(NovaError::DecompressionFailed {
                        entry: entry_name.to_string(),
                        details: msg,
                    });
                }
            }
        }
    }
}

enum ResolvedTarget {
    UsePath(PathBuf),
    Skip,
}

fn resolve_conflict(
    entry_path: &str,
    existing_path: &Path,
    state: &mut StickyOverwriteState,
    callbacks: &OperationCallbacks,
) -> NovaResult<ResolvedTarget> {
    match state.effective_policy {
        OverwritePolicy::Overwrite => Ok(ResolvedTarget::UsePath(existing_path.to_path_buf())),
        OverwritePolicy::Skip => Ok(ResolvedTarget::Skip),
        OverwritePolicy::Rename => Ok(ResolvedTarget::UsePath(generate_unique_rename(existing_path))),
        OverwritePolicy::Error => Err(NovaError::FileAlreadyExists {
            path: existing_path.display().to_string(),
        }),
        OverwritePolicy::Ask => {
            if let Some(ref cb) = callbacks.on_conflict {
                match cb(entry_path, existing_path) {
                    ConflictResolution::Overwrite => {
                        Ok(ResolvedTarget::UsePath(existing_path.to_path_buf()))
                    }
                    ConflictResolution::OverwriteAll => {
                        state.effective_policy = OverwritePolicy::Overwrite;
                        Ok(ResolvedTarget::UsePath(existing_path.to_path_buf()))
                    }
                    ConflictResolution::Skip => Ok(ResolvedTarget::Skip),
                    ConflictResolution::SkipAll => {
                        state.effective_policy = OverwritePolicy::Skip;
                        Ok(ResolvedTarget::Skip)
                    }
                    ConflictResolution::Rename => {
                        Ok(ResolvedTarget::UsePath(generate_unique_rename(existing_path)))
                    }
                    ConflictResolution::Cancel => Err(NovaError::Cancelled),
                }
            } else {
                // Safe non-interactive fallback when no conflict callback is attached: never clobber silently.
                Err(NovaError::FileAlreadyExists {
                    path: existing_path.display().to_string(),
                })
            }
        }
    }
}

pub fn generate_unique_rename(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let ext = path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();

    for i in 1u32..100_000 {
        let candidate = parent.join(format!("{stem} ({i}){ext}"));
        if !to_extended_length_path(&candidate).exists() {
            return candidate;
        }
    }
    parent.join(format!("{stem} (copy){ext}"))
}
