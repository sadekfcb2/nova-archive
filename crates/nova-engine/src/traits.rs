use nova_core::{
    ArchiveFormat, NovaError, NovaResult, OperationProgress, OverwritePolicy, SecretPassword,
    SecurityLimits,
};
use parking_lot::{Condvar, Mutex};
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Decision returned by interactive overwrite conflict prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictResolution {
    Overwrite,
    OverwriteAll,
    Skip,
    SkipAll,
    Rename,
    Cancel,
}

/// Cooperative cancellation & genuine pause/resume control shared across task queue and adapters.
#[derive(Debug, Clone)]
pub struct OperationControl {
    cancelled: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    pause_gate: Arc<(Mutex<bool>, Condvar)>,
    supports_pause: bool,
}

impl Default for OperationControl {
    fn default() -> Self {
        Self::new(true)
    }
}

impl OperationControl {
    pub fn new(supports_pause: bool) -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            paused: Arc::new(AtomicBool::new(false)),
            pause_gate: Arc::new((Mutex::new(false), Condvar::new())),
            supports_pause,
        }
    }

    pub fn supports_pause(&self) -> bool {
        self.supports_pause
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        let (lock, cvar) = &*self.pause_gate;
        let mut paused = lock.lock();
        *paused = false;
        self.paused.store(false, Ordering::SeqCst);
        cvar.notify_all();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn pause(&self) -> bool {
        if !self.supports_pause {
            return false;
        }
        let (lock, _) = &*self.pause_gate;
        let mut paused = lock.lock();
        *paused = true;
        self.paused.store(true, Ordering::SeqCst);
        true
    }

    pub fn resume(&self) {
        let (lock, cvar) = &*self.pause_gate;
        let mut paused = lock.lock();
        *paused = false;
        self.paused.store(false, Ordering::SeqCst);
        cvar.notify_all();
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    /// Check cancellation and block cooperatively if paused. Must be invoked at every stream chunk.
    pub fn check_state(&self) -> NovaResult<()> {
        if self.is_cancelled() {
            return Err(NovaError::Cancelled);
        }
        if self.supports_pause && self.paused.load(Ordering::Acquire) {
            let (lock, cvar) = &*self.pause_gate;
            let mut paused = lock.lock();
            while *paused && !self.is_cancelled() {
                cvar.wait(&mut paused);
            }
            if self.is_cancelled() {
                return Err(NovaError::Cancelled);
            }
        }
        Ok(())
    }
}

pub type ProgressCallback = Arc<dyn Fn(OperationProgress) + Send + Sync>;
pub type ConflictCallback = Arc<dyn Fn(&str, &Path) -> ConflictResolution + Send + Sync>;
pub type StreamFactory = Arc<dyn Fn(&str) -> NovaResult<Box<dyn Write + Send>> + Send + Sync>;

#[derive(Clone, Default)]
pub struct OperationCallbacks {
    pub on_progress: Option<ProgressCallback>,
    pub on_conflict: Option<ConflictCallback>,
    /// Optional direct-stream sink (used e.g. for Windows OLE drag-out `IStream` transfer)
    /// that receives decompressed bytes directly without writing temporary files on disk.
    pub stream_factory: Option<StreamFactory>,
    pub password: Option<SecretPassword>,
}

/// Complete specification of an extraction or archive-test run.
#[derive(Debug, Clone)]
pub struct ExtractionPlan {
    pub archive_path: PathBuf,
    pub format_override: Option<ArchiveFormat>,
    pub destination_dir: PathBuf,
    /// If `Some`, only entries matching an exact path or folder prefix in this set are extracted.
    pub selected_entries: Option<HashSet<String>>,
    /// If `true`, decompress and verify every checksum to `io::sink()` without creating output files.
    pub test_only: bool,
    pub overwrite_policy: OverwritePolicy,
    /// When enabled, write to a same-volume `.nova.tmp.*` sibling, verify, then atomically rename.
    pub atomic_writes: bool,
    pub keep_corrupted_output: bool,
    pub continue_on_error: bool,
    pub buffer_size: usize,
    pub security_limits: SecurityLimits,
    pub worker_threads: usize,
}

impl ExtractionPlan {
    pub fn extract_all(archive_path: impl Into<PathBuf>, destination_dir: impl Into<PathBuf>) -> Self {
        Self {
            archive_path: archive_path.into(),
            format_override: None,
            destination_dir: destination_dir.into(),
            selected_entries: None,
            test_only: false,
            overwrite_policy: OverwritePolicy::Overwrite,
            atomic_writes: false,
            keep_corrupted_output: false,
            continue_on_error: true,
            buffer_size: 128 * 1024,
            security_limits: SecurityLimits::default(),
            worker_threads: 2,
        }
    }

    pub fn test_archive(archive_path: impl Into<PathBuf>) -> Self {
        let mut plan = Self::extract_all(archive_path, PathBuf::new());
        plan.test_only = true;
        plan
    }

    pub fn matches_selection(&self, entry_path: &str) -> bool {
        let Some(ref selected) = self.selected_entries else {
            return true;
        };
        let norm = entry_path.replace('\\', "/");
        let norm_trimmed = norm.trim_end_matches('/');
        for sel in selected {
            let s = sel.replace('\\', "/");
            let s_trimmed = s.trim_end_matches('/');
            if norm_trimmed == s_trimmed {
                return true;
            }
            if !s_trimmed.is_empty()
                && norm_trimmed.starts_with(s_trimmed)
                && norm_trimmed.as_bytes().get(s_trimmed.len()) == Some(&b'/')
            {
                return true;
            }
        }
        false
    }
}
