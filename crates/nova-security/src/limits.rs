use nova_core::{EntryKind, NovaError, NovaResult, SecurityLimits};
use nova_platform::available_disk_space;
use std::io::{self, Write};
use std::path::Path;

/// Stateful security guard enforced continuously during archive extraction to block
/// archive bombs, deceptive headers, symlink/hardlink attacks, and disk exhaustion.
#[derive(Debug, Clone)]
pub struct ExtractionGuard {
    limits: SecurityLimits,
    entries_seen: usize,
    total_bytes_extracted: u64,
}

impl ExtractionGuard {
    pub fn new(limits: SecurityLimits) -> Self {
        Self {
            limits,
            entries_seen: 0,
            total_bytes_extracted: 0,
        }
    }

    pub fn limits(&self) -> &SecurityLimits {
        &self.limits
    }

    pub fn total_bytes_extracted(&self) -> u64 {
        self.total_bytes_extracted
    }

    /// Validate an archive entry's metadata before opening or writing its output file.
    pub fn check_entry_header(
        &mut self,
        entry_path: &str,
        kind: EntryKind,
        declared_uncompressed: u64,
        declared_compressed: Option<u64>,
        dest_root: &Path,
    ) -> NovaResult<()> {
        self.entries_seen += 1;
        if self.entries_seen > self.limits.max_entry_count {
            return Err(NovaError::SecurityViolation {
                entry: entry_path.to_string(),
                reason: format!(
                    "Archive entry count exceeds maximum allowed limit ({})",
                    self.limits.max_entry_count
                ),
            });
        }

        if kind == EntryKind::Symlink && self.limits.block_symlinks {
            return Err(NovaError::SecurityViolation {
                entry: entry_path.to_string(),
                reason: "Symbolic links inside archives are blocked by security policy".to_string(),
            });
        }

        if kind == EntryKind::Hardlink && self.limits.block_hardlinks {
            return Err(NovaError::SecurityViolation {
                entry: entry_path.to_string(),
                reason: "Hard links inside archives are blocked by security policy".to_string(),
            });
        }

        if declared_uncompressed > self.limits.max_single_file_bytes {
            return Err(NovaError::SecurityViolation {
                entry: entry_path.to_string(),
                reason: format!(
                    "Declared file size ({declared_uncompressed} B) exceeds single-file limit ({} B)",
                    self.limits.max_single_file_bytes
                ),
            });
        }

        if self
            .total_bytes_extracted
            .saturating_add(declared_uncompressed)
            > self.limits.max_total_extracted_bytes
        {
            return Err(NovaError::SecurityViolation {
                entry: entry_path.to_string(),
                reason: format!(
                    "Archive extraction would exceed total size limit ({} B)",
                    self.limits.max_total_extracted_bytes
                ),
            });
        }

        self.check_ratio(entry_path, declared_uncompressed, declared_compressed)?;

        if self.limits.check_disk_space && declared_uncompressed > 0 {
            if let Some(avail) = available_disk_space(dest_root) {
                if declared_uncompressed > avail {
                    return Err(NovaError::InsufficientDiskSpace {
                        required_bytes: declared_uncompressed,
                        available_bytes: avail,
                    });
                }
            }
        }

        Ok(())
    }

    /// Record streamed decompressed bytes incrementally so lying headers cannot bypass bomb limits.
    pub fn record_streamed_bytes(
        &mut self,
        entry_path: &str,
        entry_bytes_so_far: u64,
        delta: u64,
        compressed_size: Option<u64>,
    ) -> NovaResult<()> {
        let new_entry_total = entry_bytes_so_far.saturating_add(delta);
        if new_entry_total > self.limits.max_single_file_bytes {
            return Err(NovaError::SecurityViolation {
                entry: entry_path.to_string(),
                reason: format!(
                    "Streamed file size ({new_entry_total} B) exceeded single-file limit ({} B)",
                    self.limits.max_single_file_bytes
                ),
            });
        }

        self.total_bytes_extracted = self.total_bytes_extracted.saturating_add(delta);
        if self.total_bytes_extracted > self.limits.max_total_extracted_bytes {
            return Err(NovaError::SecurityViolation {
                entry: entry_path.to_string(),
                reason: format!(
                    "Cumulative extracted bytes ({}) exceeded total extraction limit ({} B)",
                    self.total_bytes_extracted, self.limits.max_total_extracted_bytes
                ),
            });
        }

        self.check_ratio(entry_path, new_entry_total, compressed_size)?;
        Ok(())
    }

    fn check_ratio(
        &self,
        entry_path: &str,
        uncompressed_bytes: u64,
        compressed_bytes: Option<u64>,
    ) -> NovaResult<()> {
        if uncompressed_bytes < self.limits.ratio_check_min_bytes {
            return Ok(());
        }
        if let Some(comp) = compressed_bytes {
            let denom = comp.max(1) as f64;
            let ratio = uncompressed_bytes as f64 / denom;
            if ratio > self.limits.max_compression_ratio {
                return Err(NovaError::SecurityViolation {
                    entry: entry_path.to_string(),
                    reason: format!(
                        "Archive bomb detected: expansion ratio {ratio:.1}x exceeds limit {:.1}x",
                        self.limits.max_compression_ratio
                    ),
                });
            }
        }
        Ok(())
    }
}

/// Streaming writer adapter enforcing `ExtractionGuard` byte-by-byte during extraction.
pub struct GuardedWriter<'a, W: Write> {
    inner: W,
    guard: &'a mut ExtractionGuard,
    entry_path: String,
    compressed_size: Option<u64>,
    entry_bytes: u64,
    violation: Option<NovaError>,
}

impl<'a, W: Write> GuardedWriter<'a, W> {
    pub fn new(
        inner: W,
        guard: &'a mut ExtractionGuard,
        entry_path: impl Into<String>,
        compressed_size: Option<u64>,
    ) -> Self {
        Self {
            inner,
            guard,
            entry_path: entry_path.into(),
            compressed_size,
            entry_bytes: 0,
            violation: None,
        }
    }

    pub fn take_violation(&mut self) -> Option<NovaError> {
        self.violation.take()
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for GuardedWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Err(err) = self.guard.record_streamed_bytes(
            &self.entry_path,
            self.entry_bytes,
            buf.len() as u64,
            self.compressed_size,
        ) {
            let msg = err.to_string();
            self.violation = Some(err);
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
        }
        let n = self.inner.write(buf)?;
        self.entry_bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nova_core::ErrorCategory;
    use tempfile::tempdir;

    #[test]
    fn blocks_archive_bomb_ratio_mid_stream() {
        let tmp = tempdir().unwrap();
        let limits = SecurityLimits {
            max_compression_ratio: 50.0,
            ratio_check_min_bytes: 1024 * 1024,
            check_disk_space: false,
            ..Default::default()
        };
        let mut guard = ExtractionGuard::new(limits);
        // Header claims tiny size (deceptive!) with compressed size 1024 bytes.
        guard
            .check_entry_header("bomb.bin", EntryKind::File, 1024, Some(1024), tmp.path())
            .unwrap();

        let mut sink = io::sink();
        let mut gw = GuardedWriter::new(&mut sink, &mut guard, "bomb.bin", Some(1024));
        let zeros = vec![0u8; 256 * 1024];
        let mut tripped = false;
        for _ in 0..8 {
            if gw.write_all(&zeros).is_err() {
                tripped = true;
                break;
            }
        }
        assert!(tripped, "archive bomb must trip ratio guard during stream");
        let err = gw.take_violation().expect("stored security violation");
        assert_eq!(err.category(), ErrorCategory::SecurityViolation);
    }

    #[test]
    fn blocks_symlinks_and_excessive_entry_counts() {
        let tmp = tempdir().unwrap();
        let limits = SecurityLimits {
            max_entry_count: 2,
            check_disk_space: false,
            ..Default::default()
        };
        let mut guard = ExtractionGuard::new(limits);
        assert_eq!(
            guard
                .check_entry_header("link", EntryKind::Symlink, 0, None, tmp.path())
                .unwrap_err()
                .category(),
            ErrorCategory::SecurityViolation
        );
        guard
            .check_entry_header("ok.txt", EntryKind::File, 10, Some(10), tmp.path())
            .unwrap();
        assert_eq!(
            guard
                .check_entry_header("too_many.txt", EntryKind::File, 10, Some(10), tmp.path())
                .unwrap_err()
                .category(),
            ErrorCategory::SecurityViolation
        );
    }
}
