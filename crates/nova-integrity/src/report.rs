use chrono::{DateTime, Utc};
use nova_core::{ArchiveFormat, ErrorCategory, NovaError};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryIntegrityStatus {
    /// Checksum matched expected archive value.
    Verified,
    /// Extracted cleanly, but archive format/entry carries no payload checksum.
    UnverifiedNoChecksum,
    /// Calculated checksum differed from expected archive checksum.
    CrcMismatch,
    /// Decompression, truncation, or structural corruption occurred.
    Corrupted,
    /// Entry skipped due to overwrite policy.
    SkippedExisting,
    /// Entry could not be recovered because a prior file in the same solid block failed.
    BlockedBySolidFailure,
    /// Blocked by `nova-security` before writing to disk.
    SecurityRejected,
    /// Wrong password or unsupported encryption.
    DecryptionFailed,
    /// Other I/O or system failure.
    Failed,
}

impl EntryIntegrityStatus {
    pub fn is_ok(&self) -> bool {
        matches!(
            self,
            Self::Verified | Self::UnverifiedNoChecksum | Self::SkippedExisting
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryVerificationRecord {
    pub entry_path: String,
    pub status: EntryIntegrityStatus,
    pub algorithm: Option<String>,
    pub expected_checksum: Option<String>,
    pub calculated_checksum: Option<String>,
    pub bytes_processed: u64,
    pub error_category: Option<ErrorCategory>,
    pub error_message: Option<String>,
    pub output_retained: bool,
}

impl EntryVerificationRecord {
    pub fn from_error(entry_path: impl Into<String>, err: &NovaError, bytes_processed: u64) -> Self {
        let category = err.category();
        let (status, algorithm, expected, calculated) = match err {
            NovaError::CrcMismatch {
                algorithm,
                expected,
                actual,
                ..
            } => (
                EntryIntegrityStatus::CrcMismatch,
                Some(algorithm.clone()),
                Some(expected.clone()),
                Some(actual.clone()),
            ),
            NovaError::WrongPassword { .. }
            | NovaError::PasswordRequired { .. }
            | NovaError::UnsupportedEncryption { .. } => {
                (EntryIntegrityStatus::DecryptionFailed, None, None, None)
            }
            NovaError::SecurityViolation { .. } => {
                (EntryIntegrityStatus::SecurityRejected, None, None, None)
            }
            NovaError::SolidDependencyFailed { .. } => (
                EntryIntegrityStatus::BlockedBySolidFailure,
                None,
                None,
                None,
            ),
            NovaError::DecompressionFailed { .. }
            | NovaError::TruncatedArchive { .. }
            | NovaError::DamagedHeader { .. }
            | NovaError::InvalidArchiveStructure { .. }
            | NovaError::InvalidChecksum { .. } => {
                (EntryIntegrityStatus::Corrupted, None, None, None)
            }
            _ => (EntryIntegrityStatus::Failed, None, None, None),
        };

        Self {
            entry_path: entry_path.into(),
            status,
            algorithm,
            expected_checksum: expected,
            calculated_checksum: calculated,
            bytes_processed,
            error_category: Some(category),
            error_message: Some(err.to_string()),
            output_retained: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityReport {
    pub id: String,
    pub archive_path: String,
    pub format: ArchiveFormat,
    pub operation: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub peak_memory_bytes: u64,
    pub total_entries: usize,
    pub verified_count: usize,
    pub unverified_count: usize,
    pub skipped_count: usize,
    pub corrupted_count: usize,
    pub security_rejected_count: usize,
    pub failed_count: usize,
    pub cancelled: bool,
    pub is_solid_archive: bool,
    pub entries: Vec<EntryVerificationRecord>,
}

impl IntegrityReport {
    pub fn new(archive_path: impl Into<String>, format: ArchiveFormat, operation: impl Into<String>) -> Self {
        let now = Utc::now();
        Self {
            id: format!("rep-{}", now.timestamp_nanos_opt().unwrap_or(0)),
            archive_path: archive_path.into(),
            format,
            operation: operation.into(),
            started_at: now,
            finished_at: now,
            duration_ms: 0,
            peak_memory_bytes: 0,
            total_entries: 0,
            verified_count: 0,
            unverified_count: 0,
            skipped_count: 0,
            corrupted_count: 0,
            security_rejected_count: 0,
            failed_count: 0,
            cancelled: false,
            is_solid_archive: false,
            entries: Vec::new(),
        }
    }

    pub fn push(&mut self, record: EntryVerificationRecord) {
        self.total_entries += 1;
        match record.status {
            EntryIntegrityStatus::Verified => self.verified_count += 1,
            EntryIntegrityStatus::UnverifiedNoChecksum => self.unverified_count += 1,
            EntryIntegrityStatus::SkippedExisting => self.skipped_count += 1,
            EntryIntegrityStatus::CrcMismatch | EntryIntegrityStatus::Corrupted => {
                self.corrupted_count += 1;
            }
            EntryIntegrityStatus::SecurityRejected => self.security_rejected_count += 1,
            EntryIntegrityStatus::BlockedBySolidFailure
            | EntryIntegrityStatus::DecryptionFailed
            | EntryIntegrityStatus::Failed => self.failed_count += 1,
        }
        self.entries.push(record);
    }

    pub fn finalize(&mut self, duration_ms: u64, peak_memory_bytes: u64) {
        self.finished_at = Utc::now();
        self.duration_ms = duration_ms;
        self.peak_memory_bytes = peak_memory_bytes;
    }

    pub fn is_clean(&self) -> bool {
        !self.cancelled
            && self.corrupted_count == 0
            && self.security_rejected_count == 0
            && self.failed_count == 0
    }

    pub fn summary_line(&self) -> String {
        format!(
            "{} | total={} verified={} unverified={} corrupted={} security_blocked={} failed={} cancelled={}",
            self.format,
            self.total_entries,
            self.verified_count,
            self.unverified_count,
            self.corrupted_count,
            self.security_rejected_count,
            self.failed_count,
            self.cancelled
        )
    }
}
