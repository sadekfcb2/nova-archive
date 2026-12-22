use crate::i18n::Language;
use crate::model::{OverwritePolicy, PerformanceMode, ThemeMode};
use serde::{Deserialize, Serialize};

/// Configurable security boundaries for safe extraction (Section 10).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityLimits {
    /// Maximum total uncompressed bytes extracted from a single archive (default: 32 GiB).
    pub max_total_extracted_bytes: u64,
    /// Maximum size of any single extracted file (default: 16 GiB).
    pub max_single_file_bytes: u64,
    /// Maximum number of archive entries allowed (default: 250,000).
    pub max_entry_count: usize,
    /// Maximum directory nesting depth (default: 64).
    pub max_nesting_depth: usize,
    /// Maximum suspicious expansion ratio for entries >= 1 MiB (default: 200x).
    pub max_compression_ratio: f64,
    /// Minimum uncompressed bytes before checking compression ratio (avoids false positives on tiny zero files).
    pub ratio_check_min_bytes: u64,
    /// Reject symbolic links inside archives (default: true).
    pub block_symlinks: bool,
    /// Reject hardlinks inside archives (default: true).
    pub block_hardlinks: bool,
    /// Verify available free space on destination volume before writing (default: true).
    pub check_disk_space: bool,
    /// Warn on suspicious double-extension or script-like filenames (default: true).
    pub warn_suspicious_names: bool,
}

impl Default for SecurityLimits {
    fn default() -> Self {
        Self {
            max_total_extracted_bytes: 32 * 1024 * 1024 * 1024, // 32 GiB
            max_single_file_bytes: 16 * 1024 * 1024 * 1024,     // 16 GiB
            max_entry_count: 250_000,
            max_nesting_depth: 64,
            max_compression_ratio: 200.0,
            ratio_check_min_bytes: 1024 * 1024, // 1 MiB
            block_symlinks: true,
            block_hardlinks: true,
            check_disk_space: true,
            warn_suspicious_names: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneralConfig {
    pub default_extract_dir: String,
    pub default_compress_dir: String,
    pub overwrite_policy: OverwritePolicy,
    pub remember_recent_archives: bool,
    pub max_recent_archives: usize,
    pub open_destination_after_extract: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            default_extract_dir: String::new(),
            default_compress_dir: String::new(),
            overwrite_policy: OverwritePolicy::Ask,
            remember_recent_archives: true,
            max_recent_archives: 25,
            open_destination_after_extract: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceConfig {
    pub mode: PerformanceMode,
    /// 0 means automatic based on PerformanceMode + CPU core count.
    pub max_workers: usize,
    /// Streaming I/O buffer size in KiB (bounded between 32 KiB and 2048 KiB).
    pub buffer_size_kib: usize,
    /// Use same-volume atomic temp file + rename for extracted files.
    pub atomic_writes: bool,
}

impl Default for PerformanceConfig {
    fn default() -> Self {
        Self {
            mode: PerformanceMode::Balanced,
            max_workers: 0,
            buffer_size_kib: 128,
            atomic_writes: false,
        }
    }
}

impl PerformanceConfig {
    pub fn effective_buffer_bytes(&self) -> usize {
        if self.buffer_size_kib == 0 {
            self.mode.buffer_size_bytes()
        } else {
            (self.buffer_size_kib.clamp(32, 2048)) * 1024
        }
    }

    pub fn effective_workers(&self, logical_cores: usize) -> usize {
        if self.max_workers == 0 {
            self.mode.recommended_worker_threads(logical_cores)
        } else {
            self.max_workers.clamp(1, logical_cores.max(1))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityConfig {
    pub verify_during_extraction: bool,
    pub test_after_creation: bool,
    pub keep_corrupted_output: bool,
    pub retain_reports_count: usize,
}

impl Default for IntegrityConfig {
    fn default() -> Self {
        Self {
            verify_during_extraction: true,
            test_after_creation: true,
            keep_corrupted_output: false,
            retain_reports_count: 100,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppearanceConfig {
    pub theme: ThemeMode,
    pub language: Language,
    pub ui_scale_percent: u32,
}

impl Default for AppearanceConfig {
    fn default() -> Self {
        Self {
            theme: ThemeMode::System,
            language: Language::En,
            ui_scale_percent: 100,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IntegrationConfig {
    pub context_menu_enabled: bool,
    pub associated_extensions: Vec<String>,
    pub notifications_enabled: bool,
}

/// Complete persisted application configuration (Section 13).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppConfig {
    pub general: GeneralConfig,
    pub performance: PerformanceConfig,
    pub integrity: IntegrityConfig,
    pub security: SecurityLimits,
    pub appearance: AppearanceConfig,
    pub integration: IntegrationConfig,
}
