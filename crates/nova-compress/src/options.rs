use nova_core::{
    ArchiveFormat, CompressionLevel, CompressionMethodChoice, EncryptionMethod, SecretPassword,
    SecurityLimits,
};
use std::path::PathBuf;

/// Full archive creation specification (Section 7).
#[derive(Debug, Clone)]
pub struct CompressionRequest {
    pub sources: Vec<PathBuf>,
    pub output_path: PathBuf,
    pub format: ArchiveFormat,
    pub level: CompressionLevel,
    pub method: CompressionMethodChoice,
    /// Enable solid compression where the format supports it (7Z).
    pub solid: bool,
    /// Optional dictionary size hint in bytes where supported (7Z / XZ).
    pub dictionary_size_bytes: Option<u32>,
    /// Number of worker threads for multithreaded encoders (7Z, ZST, XZ).
    pub worker_threads: usize,
    /// Optional split volume size in bytes (supported for ZIP and 7Z).
    pub split_volume_bytes: Option<u64>,
    pub encryption: EncryptionMethod,
    pub encrypt_headers: bool,
    pub password: Option<SecretPassword>,
    /// Never overwrite an existing archive without explicit authorization!
    pub allow_overwrite: bool,
    /// Automatically verify the created archive after finalizing.
    pub test_after_creation: bool,
    /// Streaming read/write buffer size in bytes (bounded 32 KiB..2 MiB).
    pub buffer_size: usize,
    pub security_limits_for_verify: SecurityLimits,
}

impl CompressionRequest {
    pub fn new(
        sources: Vec<PathBuf>,
        output_path: impl Into<PathBuf>,
        format: ArchiveFormat,
    ) -> Self {
        Self {
            sources,
            output_path: output_path.into(),
            format,
            level: CompressionLevel::Normal,
            method: CompressionMethodChoice::Auto,
            solid: true,
            dictionary_size_bytes: None,
            worker_threads: 4,
            split_volume_bytes: None,
            encryption: EncryptionMethod::None,
            encrypt_headers: false,
            password: None,
            allow_overwrite: false,
            test_after_creation: false,
            buffer_size: 128 * 1024,
            security_limits_for_verify: SecurityLimits::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompressionResult {
    pub output_paths: Vec<PathBuf>,
    pub format: ArchiveFormat,
    pub files_archived: u64,
    pub total_input_bytes: u64,
    pub total_output_bytes: u64,
    pub duration_ms: u64,
    pub peak_memory_bytes: u64,
    pub verified_clean: Option<bool>,
}

impl CompressionResult {
    pub fn compression_ratio_percent(&self) -> f64 {
        if self.total_input_bytes == 0 {
            return 0.0;
        }
        let saved = 1.0 - (self.total_output_bytes as f64 / self.total_input_bytes as f64);
        (saved * 100.0).clamp(-100.0, 100.0)
    }
}
