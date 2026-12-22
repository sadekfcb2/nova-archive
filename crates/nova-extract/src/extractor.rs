use nova_core::{
    ArchiveEntry, ArchiveMetadata, NovaResult, OverwritePolicy, SecretPassword, SecurityLimits,
};
use nova_engine::{EngineRegistry, ExtractionPlan, OperationCallbacks, OperationControl};
use nova_integrity::IntegrityReport;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// High-level extraction modes required by Section 5.
#[derive(Debug, Clone)]
pub enum DestinationMode {
    /// Extract directly into the archive's parent directory.
    ExtractHere,
    /// Extract into an explicitly chosen folder.
    SelectedFolder(PathBuf),
    /// Extract into a new subfolder named after the archive stem inside `parent_dir`
    /// (or the archive's parent directory if `parent_dir` is `None`).
    NewArchiveFolder(Option<PathBuf>),
    /// Test archive integrity without writing any files to disk.
    TestOnly,
}

#[derive(Debug, Clone)]
pub struct ExtractionRequest {
    pub archive_path: PathBuf,
    pub destination: DestinationMode,
    pub selected_entries: Option<HashSet<String>>,
    pub overwrite_policy: OverwritePolicy,
    pub atomic_writes: bool,
    pub keep_corrupted_output: bool,
    pub continue_on_error: bool,
    pub buffer_size: usize,
    pub security_limits: SecurityLimits,
    pub worker_threads: usize,
}

impl ExtractionRequest {
    pub fn new(archive_path: impl Into<PathBuf>, destination: DestinationMode) -> Self {
        Self {
            archive_path: archive_path.into(),
            destination,
            selected_entries: None,
            overwrite_policy: OverwritePolicy::Overwrite,
            atomic_writes: false,
            keep_corrupted_output: false,
            continue_on_error: true,
            buffer_size: 128 * 1024,
            security_limits: SecurityLimits::default(),
            worker_threads: 2,
        }
    }

    pub fn resolve_destination_dir(&self) -> PathBuf {
        match &self.destination {
            DestinationMode::ExtractHere => self
                .archive_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from(".")),
            DestinationMode::SelectedFolder(dir) => dir.clone(),
            DestinationMode::NewArchiveFolder(base) => {
                let parent = base
                    .clone()
                    .or_else(|| self.archive_path.parent().map(Path::to_path_buf))
                    .unwrap_or_else(|| PathBuf::from("."));
                let folder_name = archive_stem_name(&self.archive_path);
                parent.join(folder_name)
            }
            DestinationMode::TestOnly => PathBuf::new(),
        }
    }
}

/// Inspect an archive's metadata and entries without reading or extracting payloads.
pub fn inspect_archive(
    archive_path: &Path,
    password: Option<&SecretPassword>,
) -> NovaResult<(ArchiveMetadata, Vec<ArchiveEntry>)> {
    EngineRegistry::inspect(archive_path, password)
}

/// Execute any extraction or test request via NOVA's direct-to-destination streaming engine.
pub fn run_extraction(
    request: &ExtractionRequest,
    callbacks: &OperationCallbacks,
    control: &OperationControl,
) -> NovaResult<IntegrityReport> {
    let dest_dir = request.resolve_destination_dir();
    let test_only = matches!(request.destination, DestinationMode::TestOnly);

    let plan = ExtractionPlan {
        archive_path: request.archive_path.clone(),
        format_override: None,
        destination_dir: dest_dir,
        selected_entries: request.selected_entries.clone(),
        test_only,
        overwrite_policy: request.overwrite_policy,
        atomic_writes: request.atomic_writes,
        keep_corrupted_output: request.keep_corrupted_output,
        continue_on_error: request.continue_on_error,
        buffer_size: request.buffer_size,
        security_limits: request.security_limits.clone(),
        worker_threads: request.worker_threads,
    };

    EngineRegistry::extract(&plan, callbacks, control)
}

/// Convenience helper: test an archive's integrity without writing anything to disk.
pub fn test_archive(
    archive_path: &Path,
    password: Option<SecretPassword>,
    security_limits: SecurityLimits,
    control: &OperationControl,
) -> NovaResult<IntegrityReport> {
    let mut req = ExtractionRequest::new(archive_path, DestinationMode::TestOnly);
    req.security_limits = security_limits;
    let callbacks = OperationCallbacks {
        password,
        ..Default::default()
    };
    run_extraction(&req, &callbacks, control)
}

/// Attempt recovery of a damaged RAR/RAR5 archive that carries an embedded recovery record.
pub fn repair_rar(archive_path: &Path, repaired_output: &Path) -> NovaResult<String> {
    EngineRegistry::repair_rar(archive_path, repaired_output)
}

/// Strip compound archive extensions (`.tar.gz`, `.tar.zst`, etc.) cleanly for "Extract to folder".
pub fn archive_stem_name(archive_path: &Path) -> String {
    let fname = archive_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "extracted".to_string());
    let lower = fname.to_ascii_lowercase();
    for compound in [".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar.zstd"] {
        if lower.ends_with(compound) && fname.len() > compound.len() {
            return fname[..fname.len() - compound.len()].to_string();
        }
    }
    archive_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "extracted".to_string())
}
