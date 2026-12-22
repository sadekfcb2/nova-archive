use crate::adapters::{
    arj_adapter, cab_adapter, cpio_adapter, iso_adapter, lzh_adapter, rar_adapter, sevenz_adapter,
    stream_adapter, tar_adapter, zip_adapter,
};
use crate::traits::{ExtractionPlan, OperationCallbacks, OperationControl};
use nova_core::{
    ArchiveEntry, ArchiveFormat, ArchiveMetadata, NovaError, NovaResult, SecretPassword,
};
use nova_formats::{detect_format, format_capability};
use nova_integrity::IntegrityReport;
use std::path::Path;

/// Central engine dispatcher selecting the appropriate format adapter while enforcing
/// honest format capabilities.
pub struct EngineRegistry;

impl EngineRegistry {
    /// Detect format, open archive, and inspect metadata + entry list without extracting payloads.
    pub fn inspect(
        path: &Path,
        password: Option<&SecretPassword>,
    ) -> NovaResult<(ArchiveMetadata, Vec<ArchiveEntry>)> {
        let format = detect_format(path)?;
        tracing::info!(path = %path.display(), format = %format, "Inspecting archive");
        match format {
            ArchiveFormat::Zip => zip_adapter::inspect_zip(path, password),
            ArchiveFormat::SevenZ => sevenz_adapter::inspect_7z(path, password),
            ArchiveFormat::Rar | ArchiveFormat::Rar5 => rar_adapter::inspect_rar(path, password),
            ArchiveFormat::Tar
            | ArchiveFormat::TarGz
            | ArchiveFormat::TarBz2
            | ArchiveFormat::TarXz
            | ArchiveFormat::TarZst => tar_adapter::inspect_tar(path, format),
            ArchiveFormat::Gzip
            | ArchiveFormat::Bzip2
            | ArchiveFormat::Xz
            | ArchiveFormat::Zstd
            | ArchiveFormat::Lzma => stream_adapter::inspect_single_stream(path, format),
            ArchiveFormat::Cab => cab_adapter::inspect_cab(path),
            ArchiveFormat::Iso => iso_adapter::inspect_iso(path),
            ArchiveFormat::Lzh => lzh_adapter::inspect_lzh(path),
            ArchiveFormat::Arj => arj_adapter::inspect_arj(path),
            ArchiveFormat::Cpio => cpio_adapter::inspect_cpio(path),
            ArchiveFormat::Wim => Err(NovaError::UnsupportedFormat {
                details: format_capability(ArchiveFormat::Wim).limitations.to_string(),
            }),
        }
    }

    /// Execute direct-to-destination streaming extraction (or archive test when `plan.test_only`).
    pub fn extract(
        plan: &ExtractionPlan,
        callbacks: &OperationCallbacks,
        control: &OperationControl,
    ) -> NovaResult<IntegrityReport> {
        let format = match plan.format_override {
            Some(f) => f,
            None => detect_format(&plan.archive_path)?,
        };
        tracing::info!(
            path = %plan.archive_path.display(),
            format = %format,
            test_only = plan.test_only,
            "Executing archive extraction/verification"
        );
        match format {
            ArchiveFormat::Zip => zip_adapter::extract_zip(plan, callbacks, control),
            ArchiveFormat::SevenZ => sevenz_adapter::extract_7z(plan, callbacks, control),
            ArchiveFormat::Rar | ArchiveFormat::Rar5 => {
                rar_adapter::extract_rar(plan, callbacks, control)
            }
            ArchiveFormat::Tar
            | ArchiveFormat::TarGz
            | ArchiveFormat::TarBz2
            | ArchiveFormat::TarXz
            | ArchiveFormat::TarZst => tar_adapter::extract_tar(plan, format, callbacks, control),
            ArchiveFormat::Gzip
            | ArchiveFormat::Bzip2
            | ArchiveFormat::Xz
            | ArchiveFormat::Zstd
            | ArchiveFormat::Lzma => {
                stream_adapter::extract_single_stream(plan, format, callbacks, control)
            }
            ArchiveFormat::Cab => cab_adapter::extract_cab(plan, callbacks, control),
            ArchiveFormat::Iso => iso_adapter::extract_iso(plan, callbacks, control),
            ArchiveFormat::Lzh => lzh_adapter::extract_lzh(plan, callbacks, control),
            ArchiveFormat::Arj => arj_adapter::extract_arj(plan, callbacks, control),
            ArchiveFormat::Cpio => cpio_adapter::extract_cpio(plan, callbacks, control),
            ArchiveFormat::Wim => Err(NovaError::UnsupportedFormat {
                details: format_capability(ArchiveFormat::Wim).limitations.to_string(),
            }),
        }
    }

    /// Stream a single archive entry directly into an arbitrary `Write + Send` sink
    /// (zero temporary files, bounded RAM, full `nova-security` & checksum verification).
    pub fn stream_entry_to_writer(
        archive_path: &Path,
        entry_path: &str,
        password: Option<SecretPassword>,
        security_limits: nova_core::SecurityLimits,
        writer: Box<dyn std::io::Write + Send>,
        control: &OperationControl,
    ) -> NovaResult<IntegrityReport> {
        let mut selected = std::collections::HashSet::new();
        selected.insert(entry_path.to_string());

        let mut plan = ExtractionPlan::extract_all(archive_path, std::path::PathBuf::new());
        plan.selected_entries = Some(selected);
        plan.continue_on_error = false;
        plan.security_limits = security_limits;
        plan.security_limits.check_disk_space = false; // Destination managed by caller/Explorer

        let slot = std::sync::Arc::new(parking_lot::Mutex::new(Some(writer)));
        let factory: crate::StreamFactory = std::sync::Arc::new(move |name: &str| {
            slot.lock().take().ok_or_else(|| NovaError::Internal(format!(
                "Stream sink already consumed before entry '{name}'"
            )))
        });

        let callbacks = OperationCallbacks {
            on_progress: None,
            on_conflict: None,
            stream_factory: Some(factory),
            password,
        };

        Self::extract(&plan, &callbacks, control)
    }

    /// Attempt to repair a damaged RAR/RAR5 archive using its embedded recovery record.
    pub fn repair_rar(input_path: &Path, output_path: &Path) -> NovaResult<String> {
        rar_adapter::repair_rar_archive(input_path, output_path)
    }

    /// Check whether a given format's adapter supports safe cooperative pause/resume.
    pub fn supports_pause_resume(path: &Path) -> bool {
        detect_format(path)
            .map(|f| format_capability(f).supports_pause_resume)
            .unwrap_or(false)
    }
}
