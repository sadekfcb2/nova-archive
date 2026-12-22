use crate::i18n::{Language, TextKey, tr};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical classification of every failure mode in NOVA Archive (Section 6 & 17).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorCategory {
    CrcMismatch,
    InvalidChecksum,
    WrongPassword,
    UnsupportedEncryption,
    DecompressionFailed,
    TruncatedArchive,
    InvalidArchiveStructure,
    MissingVolume,
    DamagedHeader,
    DiskWriteFailed,
    InsufficientDiskSpace,
    PermissionDenied,
    FileAlreadyExists,
    UnsupportedCompressionMethod,
    UnsupportedFormat,
    SecurityViolation,
    SolidDependencyFailed,
    Cancelled,
    Io,
    Storage,
    Internal,
}

/// Actionable user-facing representation of any `NovaError` (Section 17).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserFacingError {
    pub category: ErrorCategory,
    pub title: String,
    pub explanation: String,
    pub affected_file: Option<String>,
    pub technical_details: String,
    pub suggested_action: String,
}

#[derive(Debug, Error)]
pub enum NovaError {
    #[error("CRC mismatch for '{entry}': expected {expected}, calculated {actual}")]
    CrcMismatch {
        entry: String,
        algorithm: String,
        expected: String,
        actual: String,
    },

    #[error("Invalid checksum for '{entry}': {details}")]
    InvalidChecksum { entry: String, details: String },

    #[error("Wrong password for archive or entry '{entry}'")]
    WrongPassword { entry: String },

    #[error("Password required for encrypted archive or entry '{entry}'")]
    PasswordRequired { entry: String },

    #[error("Unsupported encryption scheme '{scheme}' in '{entry}'")]
    UnsupportedEncryption { entry: String, scheme: String },

    #[error("Decompression failed for '{entry}': {details}")]
    DecompressionFailed { entry: String, details: String },

    #[error("Archive appears truncated: {details}")]
    TruncatedArchive {
        entry: Option<String>,
        details: String,
    },

    #[error("Invalid archive structure: {details}")]
    InvalidArchiveStructure { details: String },

    #[error("Missing archive volume: {volume}")]
    MissingVolume { volume: String },

    #[error("Damaged archive header: {details}")]
    DamagedHeader { details: String },

    #[error("Disk write failed for '{path}': {details}")]
    DiskWriteFailed { path: String, details: String },

    #[error("Insufficient disk space on destination volume: required {required_bytes} bytes, available {available_bytes} bytes")]
    InsufficientDiskSpace {
        required_bytes: u64,
        available_bytes: u64,
    },

    #[error("Permission denied accessing '{path}': {details}")]
    PermissionDenied { path: String, details: String },

    #[error("Destination file already exists: '{path}'")]
    FileAlreadyExists { path: String },

    #[error("Unsupported compression method '{method}' for entry '{entry}'")]
    UnsupportedCompressionMethod { entry: String, method: String },

    #[error("Unsupported archive format or operation: {details}")]
    UnsupportedFormat { details: String },

    #[error("Security policy rejected entry '{entry}': {reason}")]
    SecurityViolation { entry: String, reason: String },

    #[error("Cannot recover entry '{entry}' because an earlier entry in the same solid block failed: {cause}")]
    SolidDependencyFailed { entry: String, cause: String },

    #[error("Operation was cancelled by user")]
    Cancelled,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Database/storage error: {0}")]
    Storage(String),

    #[error("Internal error: {0}")]
    Internal(String),
}

pub type NovaResult<T> = Result<T, NovaError>;

impl NovaError {
    pub fn category(&self) -> ErrorCategory {
        match self {
            Self::CrcMismatch { .. } => ErrorCategory::CrcMismatch,
            Self::InvalidChecksum { .. } => ErrorCategory::InvalidChecksum,
            Self::WrongPassword { .. } | Self::PasswordRequired { .. } => {
                ErrorCategory::WrongPassword
            }
            Self::UnsupportedEncryption { .. } => ErrorCategory::UnsupportedEncryption,
            Self::DecompressionFailed { .. } => ErrorCategory::DecompressionFailed,
            Self::TruncatedArchive { .. } => ErrorCategory::TruncatedArchive,
            Self::InvalidArchiveStructure { .. } => ErrorCategory::InvalidArchiveStructure,
            Self::MissingVolume { .. } => ErrorCategory::MissingVolume,
            Self::DamagedHeader { .. } => ErrorCategory::DamagedHeader,
            Self::DiskWriteFailed { .. } => ErrorCategory::DiskWriteFailed,
            Self::InsufficientDiskSpace { .. } => ErrorCategory::InsufficientDiskSpace,
            Self::PermissionDenied { .. } => ErrorCategory::PermissionDenied,
            Self::FileAlreadyExists { .. } => ErrorCategory::FileAlreadyExists,
            Self::UnsupportedCompressionMethod { .. } => {
                ErrorCategory::UnsupportedCompressionMethod
            }
            Self::UnsupportedFormat { .. } => ErrorCategory::UnsupportedFormat,
            Self::SecurityViolation { .. } => ErrorCategory::SecurityViolation,
            Self::SolidDependencyFailed { .. } => ErrorCategory::SolidDependencyFailed,
            Self::Cancelled => ErrorCategory::Cancelled,
            Self::Io(e) => classify_io_error(e),
            Self::Storage(_) => ErrorCategory::Storage,
            Self::Internal(_) => ErrorCategory::Internal,
        }
    }

    pub fn affected_file(&self) -> Option<&str> {
        match self {
            Self::CrcMismatch { entry, .. }
            | Self::InvalidChecksum { entry, .. }
            | Self::WrongPassword { entry }
            | Self::PasswordRequired { entry }
            | Self::UnsupportedEncryption { entry, .. }
            | Self::DecompressionFailed { entry, .. }
            | Self::UnsupportedCompressionMethod { entry, .. }
            | Self::SecurityViolation { entry, .. }
            | Self::SolidDependencyFailed { entry, .. } => Some(entry.as_str()),
            Self::TruncatedArchive { entry, .. } => entry.as_deref(),
            Self::MissingVolume { volume } => Some(volume.as_str()),
            Self::DiskWriteFailed { path, .. }
            | Self::PermissionDenied { path, .. }
            | Self::FileAlreadyExists { path } => Some(path.as_str()),
            _ => None,
        }
    }

    /// Classify an `std::io::Error` into a richer `NovaError` with path context.
    pub fn from_io_with_path(err: std::io::Error, path: impl Into<String>) -> Self {
        let path_str = path.into();
        match err.kind() {
            std::io::ErrorKind::PermissionDenied => Self::PermissionDenied {
                path: path_str,
                details: err.to_string(),
            },
            std::io::ErrorKind::AlreadyExists => Self::FileAlreadyExists { path: path_str },
            std::io::ErrorKind::UnexpectedEof => Self::TruncatedArchive {
                entry: Some(path_str),
                details: err.to_string(),
            },
            std::io::ErrorKind::StorageFull => Self::InsufficientDiskSpace {
                required_bytes: 0,
                available_bytes: 0,
            },
            _ => {
                // Windows ERROR_DISK_FULL (112) or ERROR_HANDLE_DISK_FULL (39)
                if matches!(err.raw_os_error(), Some(112) | Some(39)) {
                    Self::InsufficientDiskSpace {
                        required_bytes: 0,
                        available_bytes: 0,
                    }
                } else {
                    Self::DiskWriteFailed {
                        path: path_str,
                        details: err.to_string(),
                    }
                }
            }
        }
    }

    /// Convert to a localized, user-friendly explanation with suggested next action.
    pub fn to_user_facing(&self, lang: Language) -> UserFacingError {
        let category = self.category();
        let (title_key, explain_key, action_key) = match category {
            ErrorCategory::CrcMismatch | ErrorCategory::InvalidChecksum => (
                TextKey::ErrIntegrityTitle,
                TextKey::ErrIntegrityExplain,
                TextKey::ErrIntegrityAction,
            ),
            ErrorCategory::WrongPassword => (
                TextKey::ErrPasswordTitle,
                TextKey::ErrPasswordExplain,
                TextKey::ErrPasswordAction,
            ),
            ErrorCategory::UnsupportedEncryption => (
                TextKey::ErrUnsupportedEncryptionTitle,
                TextKey::ErrUnsupportedEncryptionExplain,
                TextKey::ErrUnsupportedEncryptionAction,
            ),
            ErrorCategory::TruncatedArchive | ErrorCategory::DamagedHeader => (
                TextKey::ErrDamagedArchiveTitle,
                TextKey::ErrDamagedArchiveExplain,
                TextKey::ErrDamagedArchiveAction,
            ),
            ErrorCategory::MissingVolume => (
                TextKey::ErrMissingVolumeTitle,
                TextKey::ErrMissingVolumeExplain,
                TextKey::ErrMissingVolumeAction,
            ),
            ErrorCategory::InsufficientDiskSpace => (
                TextKey::ErrDiskSpaceTitle,
                TextKey::ErrDiskSpaceExplain,
                TextKey::ErrDiskSpaceAction,
            ),
            ErrorCategory::PermissionDenied => (
                TextKey::ErrPermissionTitle,
                TextKey::ErrPermissionExplain,
                TextKey::ErrPermissionAction,
            ),
            ErrorCategory::SecurityViolation => (
                TextKey::ErrSecurityTitle,
                TextKey::ErrSecurityExplain,
                TextKey::ErrSecurityAction,
            ),
            ErrorCategory::Cancelled => (
                TextKey::ErrCancelledTitle,
                TextKey::ErrCancelledExplain,
                TextKey::ErrCancelledAction,
            ),
            ErrorCategory::SolidDependencyFailed => (
                TextKey::ErrSolidDepTitle,
                TextKey::ErrSolidDepExplain,
                TextKey::ErrSolidDepAction,
            ),
            _ => (
                TextKey::ErrGenericTitle,
                TextKey::ErrGenericExplain,
                TextKey::ErrGenericAction,
            ),
        };

        UserFacingError {
            category,
            title: tr(lang, title_key).to_string(),
            explanation: tr(lang, explain_key).to_string(),
            affected_file: self.affected_file().map(ToString::to_string),
            technical_details: self.to_string(),
            suggested_action: tr(lang, action_key).to_string(),
        }
    }
}

fn classify_io_error(err: &std::io::Error) -> ErrorCategory {
    match err.kind() {
        std::io::ErrorKind::PermissionDenied => ErrorCategory::PermissionDenied,
        std::io::ErrorKind::AlreadyExists => ErrorCategory::FileAlreadyExists,
        std::io::ErrorKind::UnexpectedEof => ErrorCategory::TruncatedArchive,
        std::io::ErrorKind::StorageFull => ErrorCategory::InsufficientDiskSpace,
        _ if matches!(err.raw_os_error(), Some(112) | Some(39)) => {
            ErrorCategory::InsufficientDiskSpace
        }
        _ => ErrorCategory::Io,
    }
}
