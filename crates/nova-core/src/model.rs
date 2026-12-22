use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

/// Wrapper for passwords that zeroes memory on drop and redacts Debug/Display output.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretPassword(Zeroizing<String>);

impl SecretPassword {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretPassword([REDACTED])")
    }
}

/// Every archive format known to NOVA Archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArchiveFormat {
    Zip,
    SevenZ,
    Rar,
    Rar5,
    Tar,
    TarGz,
    TarBz2,
    TarXz,
    TarZst,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
    Lzma,
    Cab,
    Iso,
    Wim,
    Arj,
    Lzh,
    Cpio,
}

impl ArchiveFormat {
    pub fn all() -> &'static [ArchiveFormat] {
        &[
            Self::Zip,
            Self::SevenZ,
            Self::Rar,
            Self::Rar5,
            Self::Tar,
            Self::TarGz,
            Self::TarBz2,
            Self::TarXz,
            Self::TarZst,
            Self::Gzip,
            Self::Bzip2,
            Self::Xz,
            Self::Zstd,
            Self::Lzma,
            Self::Cab,
            Self::Iso,
            Self::Wim,
            Self::Arj,
            Self::Lzh,
            Self::Cpio,
        ]
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Zip => "ZIP",
            Self::SevenZ => "7Z",
            Self::Rar => "RAR (v1-v4)",
            Self::Rar5 => "RAR5",
            Self::Tar => "TAR",
            Self::TarGz => "TAR.GZ",
            Self::TarBz2 => "TAR.BZ2",
            Self::TarXz => "TAR.XZ",
            Self::TarZst => "TAR.ZST",
            Self::Gzip => "GZIP",
            Self::Bzip2 => "BZIP2",
            Self::Xz => "XZ",
            Self::Zstd => "ZST",
            Self::Lzma => "LZMA",
            Self::Cab => "CAB",
            Self::Iso => "ISO",
            Self::Wim => "WIM",
            Self::Arj => "ARJ",
            Self::Lzh => "LZH / LHA",
            Self::Cpio => "CPIO",
        }
    }

    pub fn default_extension(&self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::SevenZ => "7z",
            Self::Rar | Self::Rar5 => "rar",
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
            Self::TarBz2 => "tar.bz2",
            Self::TarXz => "tar.xz",
            Self::TarZst => "tar.zst",
            Self::Gzip => "gz",
            Self::Bzip2 => "bz2",
            Self::Xz => "xz",
            Self::Zstd => "zst",
            Self::Lzma => "lzma",
            Self::Cab => "cab",
            Self::Iso => "iso",
            Self::Wim => "wim",
            Self::Arj => "arj",
            Self::Lzh => "lzh",
            Self::Cpio => "cpio",
        }
    }

    pub fn is_single_file_stream(&self) -> bool {
        matches!(
            self,
            Self::Gzip | Self::Bzip2 | Self::Xz | Self::Zstd | Self::Lzma
        )
    }
}

impl fmt::Display for ArchiveFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

/// Honest support classification required by Section 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SupportLevel {
    FullySupported,
    PartiallySupported,
    ExtractionOnly,
    CreationOnly,
    Unsupported,
}

impl SupportLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FullySupported => "Fully Supported",
            Self::PartiallySupported => "Partially Supported",
            Self::ExtractionOnly => "Extraction Only",
            Self::CreationOnly => "Creation Only",
            Self::Unsupported => "Unsupported",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FormatCapability {
    pub format: ArchiveFormat,
    pub support_level: SupportLevel,
    pub can_read: bool,
    pub can_write: bool,
    pub supports_encryption_read: bool,
    pub supports_encryption_write: bool,
    pub supports_multi_volume_read: bool,
    pub supports_multi_volume_write: bool,
    pub supports_solid: bool,
    pub supports_streaming: bool,
    pub supports_pause_resume: bool,
    pub checksum_algorithms: &'static [&'static str],
    pub compression_methods: &'static [&'static str],
    pub limitations: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    Hardlink,
    Other,
}

/// Metadata for a single entry inside an archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveEntry {
    pub index: usize,
    pub path: String,
    pub kind: EntryKind,
    pub uncompressed_size: u64,
    pub compressed_size: Option<u64>,
    pub modified: Option<DateTime<Utc>>,
    pub crc32: Option<u32>,
    pub expected_checksum_hex: Option<String>,
    pub checksum_algorithm: Option<String>,
    pub compression_method: String,
    pub is_encrypted: bool,
    pub is_solid: bool,
    pub link_target: Option<String>,
    pub attributes: Option<u32>,
}

impl ArchiveEntry {
    pub fn compression_ratio_percent(&self) -> Option<f64> {
        let compressed = self.compressed_size?;
        if self.uncompressed_size == 0 {
            return Some(0.0);
        }
        let saved = 1.0 - (compressed as f64 / self.uncompressed_size as f64);
        Some((saved * 100.0).clamp(-100.0, 100.0))
    }

    pub fn file_name(&self) -> &str {
        self.path
            .trim_end_matches('/')
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&self.path)
    }

    pub fn file_extension(&self) -> &str {
        if self.kind == EntryKind::Directory {
            return "Folder";
        }
        let name = self.file_name();
        match name.rsplit_once('.') {
            Some((_, ext)) if !ext.is_empty() => ext,
            _ => "File",
        }
    }
}

/// Metadata summary for an opened archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveMetadata {
    pub path: String,
    pub format: ArchiveFormat,
    pub file_size: u64,
    pub entry_count: usize,
    pub total_uncompressed_size: u64,
    pub total_compressed_size: u64,
    pub is_solid: bool,
    pub is_encrypted: bool,
    pub is_multi_volume: bool,
    pub has_recovery_record: bool,
    pub engine_name: String,
}

/// Consistent compression level UI enum mapped cleanly per format (Section 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CompressionLevel {
    Store,
    Fastest,
    Fast,
    #[default]
    Normal,
    Maximum,
    Ultra,
}

impl CompressionLevel {
    pub fn as_deflate_level(&self) -> u32 {
        match self {
            Self::Store => 0,
            Self::Fastest => 1,
            Self::Fast => 3,
            Self::Normal => 6,
            Self::Maximum => 8,
            Self::Ultra => 9,
        }
    }

    pub fn as_zstd_level(&self) -> i32 {
        match self {
            Self::Store => 0,
            Self::Fastest => 1,
            Self::Fast => 3,
            Self::Normal => 6,
            Self::Maximum => 12,
            Self::Ultra => 19,
        }
    }

    pub fn as_lzma_preset(&self) -> u32 {
        match self {
            Self::Store => 0,
            Self::Fastest => 1,
            Self::Fast => 3,
            Self::Normal => 5,
            Self::Maximum => 7,
            Self::Ultra => 9,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CompressionMethodChoice {
    #[default]
    Auto,
    Store,
    Deflate,
    Bzip2,
    Lzma,
    Lzma2,
    Zstd,
    Ppmd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum EncryptionMethod {
    #[default]
    None,
    Aes256,
    Aes128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum OverwritePolicy {
    Overwrite,
    #[default]
    Ask,
    Skip,
    Rename,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PerformanceMode {
    Eco,
    #[default]
    Balanced,
    Maximum,
}

impl PerformanceMode {
    pub fn recommended_worker_threads(&self, logical_cores: usize) -> usize {
        let cores = logical_cores.max(1);
        match self {
            Self::Eco => 1,
            Self::Balanced => (cores / 2).clamp(1, 8),
            Self::Maximum => cores.saturating_sub(1).max(1),
        }
    }

    pub fn max_concurrent_tasks(&self) -> usize {
        match self {
            Self::Eco => 1,
            Self::Balanced => 2,
            Self::Maximum => 4,
        }
    }

    pub fn buffer_size_bytes(&self) -> usize {
        match self {
            Self::Eco => 64 * 1024,      // 64 KiB
            Self::Balanced => 128 * 1024, // 128 KiB
            Self::Maximum => 256 * 1024,  // 256 KiB
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ThemeMode {
    #[default]
    System,
    Dark,
    Light,
}

/// Real-time progress snapshot emitted during extraction, compression, or verification.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OperationProgress {
    pub current_entry: String,
    pub files_completed: u64,
    pub total_files: Option<u64>,
    pub bytes_processed: u64,
    pub total_bytes: Option<u64>,
    pub compressed_bytes: u64,
    pub elapsed_ms: u64,
    pub estimated_remaining_ms: Option<u64>,
    pub throughput_bytes_per_sec: u64,
}

impl OperationProgress {
    pub fn fraction(&self) -> f32 {
        if let Some(total) = self.total_bytes
            && total > 0
        {
            return (self.bytes_processed as f64 / total as f64).clamp(0.0, 1.0) as f32;
        }
        if let Some(total_f) = self.total_files
            && total_f > 0
        {
            return (self.files_completed as f64 / total_f as f64).clamp(0.0, 1.0) as f32;
        }
        0.0
    }
}
