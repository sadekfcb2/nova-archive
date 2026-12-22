use chrono::{DateTime, Utc};
use nova_compress::{CompressionRequest, CompressionResult, create_archive};
use nova_core::{
    Language, NovaError, OperationProgress, PerformanceMode, SecretPassword, SecurityLimits,
    UserFacingError,
};
use nova_engine::{EngineRegistry, OperationCallbacks, OperationControl};
use nova_extract::{DestinationMode, ExtractionRequest, repair_rar, run_extraction};
use nova_integrity::IntegrityReport;
use nova_platform::{current_process_memory, set_worker_thread_eco_mode};
use nova_storage::{NovaDatabase, TaskHistoryRecord};
use parking_lot::{Condvar, Mutex};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;

static TASK_ID_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
pub enum TaskPriority {
    Low = 0,
    #[default]
    Normal = 1,
    High = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaskState {
    Queued,
    Running,
    Paused,
    Completed,
    CompletedWithWarnings,
    Failed,
    Cancelled,
}

impl TaskState {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed
                | Self::CompletedWithWarnings
                | Self::Failed
                | Self::Cancelled
        )
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Queued => "Queued",
            Self::Running => "Running",
            Self::Paused => "Paused",
            Self::Completed => "Completed",
            Self::CompletedWithWarnings => "Completed with Warnings",
            Self::Failed => "Failed",
            Self::Cancelled => "Cancelled",
        }
    }
}

#[derive(Debug, Clone)]
pub enum TaskPayload {
    Extract {
        request: ExtractionRequest,
        password: Option<SecretPassword>,
    },
    Compress {
        request: CompressionRequest,
    },
    Test {
        archive_path: PathBuf,
        password: Option<SecretPassword>,
        security_limits: SecurityLimits,
    },
    RepairRar {
        input_path: PathBuf,
        output_path: PathBuf,
    },
}

impl TaskPayload {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Extract { .. } => "Extract",
            Self::Compress { .. } => "Compress",
            Self::Test { .. } => "Verify",
            Self::RepairRar { .. } => "Repair RAR",
        }
    }

    pub fn source_display(&self) -> String {
        match self {
            Self::Extract { request, .. } => request.archive_path.display().to_string(),
            Self::Compress { request } => {
                if request.sources.len() == 1 {
                    request.sources[0].display().to_string()
                } else {
                    format!("{} items", request.sources.len())
                }
            }
            Self::Test { archive_path, .. } => archive_path.display().to_string(),
            Self::RepairRar { input_path, .. } => input_path.display().to_string(),
        }
    }

    pub fn destination_display(&self) -> String {
        match self {
            Self::Extract { request, .. } => request.resolve_destination_dir().display().to_string(),
            Self::Compress { request } => request.output_path.display().to_string(),
            Self::Test { .. } => "Integrity Verification".to_string(),
            Self::RepairRar { output_path, .. } => output_path.display().to_string(),
        }
    }

    pub fn supports_pause(&self) -> bool {
        match self {
            Self::Extract { request, .. } => EngineRegistry::supports_pause_resume(&request.archive_path),
            Self::Test { archive_path, .. } => EngineRegistry::supports_pause_resume(archive_path),
            Self::Compress { .. } => true,
            Self::RepairRar { .. } => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TaskSnapshot {
    pub id: String,
    pub label: String,
    pub kind_name: String,
    pub source_path: String,
    pub destination_path: String,
    pub priority: TaskPriority,
    pub state: TaskState,
    pub supports_pause: bool,
    pub progress: OperationProgress,
    pub peak_memory_bytes: u64,
    pub report: Option<IntegrityReport>,
    pub compression_result: Option<CompressionResult>,
    pub error_summary: Option<String>,
    pub user_error: Option<UserFacingError>,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
}

struct ManagedTask {
    snapshot: TaskSnapshot,
    payload: TaskPayload,
    control: OperationControl,
}

type ChangeListener = Arc<dyn Fn() + Send + Sync>;

struct QueueInner {
    tasks: Vec<ManagedTask>,
    pending_ids: VecDeque<String>,
    running_count: usize,
    performance_mode: PerformanceMode,
    language: Language,
    retain_reports_count: usize,
    shutting_down: bool,
}

/// Priority-scheduled, bounded-concurrency task manager with genuine pause/resume,
/// cancellation cleanup, performance modes, telemetry, and SQLite history persistence (Section 9).
pub struct TaskManager {
    inner: Arc<(Mutex<QueueInner>, Condvar)>,
    db: Option<Arc<NovaDatabase>>,
    on_change: Arc<Mutex<Option<ChangeListener>>>,
    alive: Arc<AtomicBool>,
    workers: Mutex<Vec<thread::JoinHandle<()>>>,
}

impl TaskManager {
    pub fn new(
        db: Option<Arc<NovaDatabase>>,
        performance_mode: PerformanceMode,
        language: Language,
        retain_reports_count: usize,
    ) -> Arc<Self> {
        let inner = Arc::new((
            Mutex::new(QueueInner {
                tasks: Vec::new(),
                pending_ids: VecDeque::new(),
                running_count: 0,
                performance_mode,
                language,
                retain_reports_count,
                shutting_down: false,
            }),
            Condvar::new(),
        ));

        let mgr = Arc::new(Self {
            inner,
            db,
            on_change: Arc::new(Mutex::new(None)),
            alive: Arc::new(AtomicBool::new(true)),
            workers: Mutex::new(Vec::new()),
        });

        // Spawn fixed bounded worker pool (max 4; active concurrency dynamically gated by PerformanceMode).
        let mut handles = Vec::with_capacity(4);
        for worker_idx in 0..4 {
            let mgr_clone = Arc::clone(&mgr);
            let handle = thread::Builder::new()
                .name(format!("nova-worker-{worker_idx}"))
                .spawn(move || mgr_clone.worker_loop())
                .expect("spawn nova worker thread");
            handles.push(handle);
        }
        *mgr.workers.lock() = handles;
        mgr
    }

    pub fn set_change_listener(&self, listener: ChangeListener) {
        *self.on_change.lock() = Some(listener);
    }

    fn notify_change(&self) {
        if let Some(ref cb) = *self.on_change.lock() {
            cb();
        }
    }

    pub fn set_performance_mode(&self, mode: PerformanceMode) {
        let (lock, cvar) = &*self.inner;
        {
            let mut st = lock.lock();
            st.performance_mode = mode;
        }
        cvar.notify_all();
        self.notify_change();
    }

    pub fn set_language(&self, lang: Language) {
        let (lock, _) = &*self.inner;
        lock.lock().language = lang;
    }

    /// Submit a new archive task with priority ordering (`High` > `Normal` > `Low`).
    pub fn enqueue(
        &self,
        label: impl Into<String>,
        payload: TaskPayload,
        priority: TaskPriority,
    ) -> String {
        let seq = TASK_ID_SEQ.fetch_add(1, Ordering::Relaxed);
        let id = format!("task-{seq}");
        let supports_pause = payload.supports_pause();
        let snapshot = TaskSnapshot {
            id: id.clone(),
            label: label.into(),
            kind_name: payload.kind_name().to_string(),
            source_path: payload.source_display(),
            destination_path: payload.destination_display(),
            priority,
            state: TaskState::Queued,
            supports_pause,
            progress: OperationProgress::default(),
            peak_memory_bytes: 0,
            report: None,
            compression_result: None,
            error_summary: None,
            user_error: None,
            created_at: Utc::now(),
            started_at: None,
            finished_at: None,
        };

        let task = ManagedTask {
            snapshot,
            payload,
            control: OperationControl::new(supports_pause),
        };

        let (lock, cvar) = &*self.inner;
        {
            let mut st = lock.lock();
            st.tasks.push(task);
            // Insert by priority (High before Normal before Low, FIFO within same priority).
            let insert_pos = st
                .pending_ids
                .iter()
                .position(|pid| {
                    st.tasks
                        .iter()
                        .find(|t| &t.snapshot.id == pid)
                        .map(|t| t.snapshot.priority < priority)
                        .unwrap_or(false)
                })
                .unwrap_or(st.pending_ids.len());
            st.pending_ids.insert(insert_pos, id.clone());
        }
        cvar.notify_one();
        self.notify_change();
        id
    }

    /// Pause a task ONLY if its engine genuinely supports safe pause/resume (Section 9).
    pub fn pause(&self, task_id: &str) -> bool {
        let (lock, _) = &*self.inner;
        let mut st = lock.lock();
        if let Some(task) = st.tasks.iter_mut().find(|t| t.snapshot.id == task_id) {
            if task.snapshot.state == TaskState::Running && task.control.pause() {
                task.snapshot.state = TaskState::Paused;
                drop(st);
                self.notify_change();
                return true;
            }
        }
        false
    }

    pub fn resume(&self, task_id: &str) -> bool {
        let (lock, _) = &*self.inner;
        let mut st = lock.lock();
        if let Some(task) = st.tasks.iter_mut().find(|t| t.snapshot.id == task_id) {
            if task.snapshot.state == TaskState::Paused {
                task.control.resume();
                task.snapshot.state = TaskState::Running;
                drop(st);
                self.notify_change();
                return true;
            }
        }
        false
    }

    pub fn cancel(&self, task_id: &str) -> bool {
        let (lock, cvar) = &*self.inner;
        let mut st = lock.lock();
        if let Some(task) = st.tasks.iter_mut().find(|t| t.snapshot.id == task_id) {
            if !task.snapshot.state.is_terminal() {
                task.control.cancel();
                if task.snapshot.state == TaskState::Queued {
                    task.snapshot.state = TaskState::Cancelled;
                    task.snapshot.finished_at = Some(Utc::now());
                    st.pending_ids.retain(|id| id != task_id);
                }
                drop(st);
                cvar.notify_all();
                self.notify_change();
                return true;
            }
        }
        false
    }

    /// Retry a previously failed, cancelled, or warning task by re-enqueuing a fresh clone.
    pub fn retry(&self, task_id: &str) -> Option<String> {
        let (label, payload, priority) = {
            let (lock, _) = &*self.inner;
            let st = lock.lock();
            let task = st.tasks.iter().find(|t| t.snapshot.id == task_id)?;
            if !task.snapshot.state.is_terminal() {
                return None;
            }
            (
                task.snapshot.label.clone(),
                task.payload.clone(),
                task.snapshot.priority,
            )
        };
        Some(self.enqueue(label, payload, priority))
    }

    pub fn remove_completed(&self, task_id: &str) -> bool {
        let (lock, _) = &*self.inner;
        let mut st = lock.lock();
        let before = st.tasks.len();
        st.tasks
            .retain(|t| !(t.snapshot.id == task_id && t.snapshot.state.is_terminal()));
        let removed = st.tasks.len() < before;
        drop(st);
        if removed {
            self.notify_change();
        }
        removed
    }

    pub fn clear_completed(&self) {
        let (lock, _) = &*self.inner;
        {
            let mut st = lock.lock();
            st.tasks.retain(|t| !t.snapshot.state.is_terminal());
        }
        if let Some(ref db) = self.db {
            let _ = db.clear_task_history();
        }
        self.notify_change();
    }

    pub fn snapshots(&self) -> Vec<TaskSnapshot> {
        let (lock, _) = &*self.inner;
        lock.lock()
            .tasks
            .iter()
            .map(|t| t.snapshot.clone())
            .rev()
            .collect()
    }

    pub fn get_snapshot(&self, task_id: &str) -> Option<TaskSnapshot> {
        let (lock, _) = &*self.inner;
        lock.lock()
            .tasks
            .iter()
            .find(|t| t.snapshot.id == task_id)
            .map(|t| t.snapshot.clone())
    }

    pub fn active_count(&self) -> usize {
        let (lock, _) = &*self.inner;
        let st = lock.lock();
        st.running_count + st.pending_ids.len()
    }

    pub fn shutdown(&self) {
        self.alive.store(false, Ordering::SeqCst);
        let (lock, cvar) = &*self.inner;
        {
            let mut st = lock.lock();
            st.shutting_down = true;
            for t in &st.tasks {
                if !t.snapshot.state.is_terminal() {
                    t.control.cancel();
                }
            }
        }
        cvar.notify_all();
        let mut handles = self.workers.lock();
        for h in handles.drain(..) {
            let _ = h.join();
        }
    }

    fn worker_loop(self: Arc<Self>) {
        let (lock, cvar) = &*self.inner;
        loop {
            let (task_id, payload, control, mode, lang, retain_reports) = {
                let mut st = lock.lock();
                loop {
                    if st.shutting_down {
                        return;
                    }
                    let max_conc = st.performance_mode.max_concurrent_tasks();
                    if st.running_count < max_conc && !st.pending_ids.is_empty() {
                        let next_id = st.pending_ids.pop_front().unwrap();
                        if let Some(task) = st.tasks.iter_mut().find(|t| t.snapshot.id == next_id) {
                            if task.control.is_cancelled() {
                                task.snapshot.state = TaskState::Cancelled;
                                task.snapshot.finished_at = Some(Utc::now());
                                continue;
                            }
                            task.snapshot.state = TaskState::Running;
                            task.snapshot.started_at = Some(Utc::now());
                            let payload = task.payload.clone();
                            let control = task.control.clone();
                            st.running_count += 1;
                            break (
                                next_id,
                                payload,
                                control,
                                st.performance_mode,
                                st.language,
                                st.retain_reports_count,
                            );
                        }
                    }
                    cvar.wait(&mut st);
                }
            };

            self.notify_change();
            set_worker_thread_eco_mode(mode == PerformanceMode::Eco);

            let logical_cores = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4);
            let workers_for_task = mode.recommended_worker_threads(logical_cores);

            // Wire live progress callback back into TaskSnapshot.
            let inner_for_cb = Arc::clone(&self.inner);
            let task_id_for_cb = task_id.clone();
            let on_change_for_cb = Arc::clone(&self.on_change);
            let progress_cb = Arc::new(move |prog: OperationProgress| {
                let (l, _) = &*inner_for_cb;
                let mem = current_process_memory();
                if let Some(task) = l
                    .lock()
                    .tasks
                    .iter_mut()
                    .find(|t| t.snapshot.id == task_id_for_cb)
                {
                    task.snapshot.progress = prog;
                    task.snapshot.peak_memory_bytes =
                        task.snapshot.peak_memory_bytes.max(mem.peak_working_set_bytes);
                }
                if let Some(ref cb) = *on_change_for_cb.lock() {
                    cb();
                }
            });

            let outcome = execute_task(payload, workers_for_task, mode, progress_cb, &control);

            let mem_end = current_process_memory();
            let finished_at = Utc::now();

            let (history_rec, report_to_save) = {
                let mut st = lock.lock();
                st.running_count = st.running_count.saturating_sub(1);
                let mut hist = None;
                let mut rep_save = None;

                if let Some(task) = st.tasks.iter_mut().find(|t| t.snapshot.id == task_id) {
                    task.snapshot.finished_at = Some(finished_at);
                    task.snapshot.peak_memory_bytes = task
                        .snapshot
                        .peak_memory_bytes
                        .max(mem_end.peak_working_set_bytes);

                    match outcome {
                        TaskOutcome::Report(rep) => {
                            if rep.cancelled {
                                task.snapshot.state = TaskState::Cancelled;
                            } else if rep.is_clean() {
                                task.snapshot.state = TaskState::Completed;
                            } else {
                                task.snapshot.state = TaskState::CompletedWithWarnings;
                                task.snapshot.error_summary = Some(rep.summary_line());
                            }
                            task.snapshot.progress.elapsed_ms = rep.duration_ms;
                            task.snapshot.progress.files_completed =
                                (rep.verified_count + rep.unverified_count + rep.skipped_count) as u64;
                            rep_save = Some(rep.clone());
                            task.snapshot.report = Some(rep);
                        }
                        TaskOutcome::Compressed(res) => {
                            task.snapshot.state = TaskState::Completed;
                            task.snapshot.progress.elapsed_ms = res.duration_ms;
                            task.snapshot.progress.files_completed = res.files_archived;
                            task.snapshot.progress.bytes_processed = res.total_input_bytes;
                            task.snapshot.progress.compressed_bytes = res.total_output_bytes;
                            task.snapshot.compression_result = Some(res);
                        }
                        TaskOutcome::Message(msg) => {
                            task.snapshot.state = TaskState::Completed;
                            task.snapshot.error_summary = Some(msg);
                        }
                        TaskOutcome::Failed(err) => {
                            if matches!(err, NovaError::Cancelled) {
                                task.snapshot.state = TaskState::Cancelled;
                            } else {
                                task.snapshot.state = TaskState::Failed;
                            }
                            task.snapshot.error_summary = Some(err.to_string());
                            task.snapshot.user_error = Some(err.to_user_facing(lang));
                        }
                    }

                    hist = Some(TaskHistoryRecord {
                        id: task.snapshot.id.clone(),
                        kind: task.snapshot.kind_name.clone(),
                        source_path: task.snapshot.source_path.clone(),
                        destination_path: task.snapshot.destination_path.clone(),
                        status: task.snapshot.state.label().to_string(),
                        files_completed: task.snapshot.progress.files_completed,
                        bytes_processed: task.snapshot.progress.bytes_processed,
                        duration_ms: task.snapshot.progress.elapsed_ms,
                        peak_memory_bytes: task.snapshot.peak_memory_bytes,
                        error_summary: task.snapshot.error_summary.clone(),
                        created_at: task.snapshot.created_at,
                        finished_at,
                    });
                }
                (hist, rep_save)
            };

            if let Some(ref db) = self.db {
                if let Some(h) = history_rec {
                    let _ = db.record_task_history(&h);
                }
                if let Some(r) = report_to_save {
                    let _ = db.save_integrity_report(&r, retain_reports);
                }
            }

            set_worker_thread_eco_mode(false);
            cvar.notify_all();
            self.notify_change();
        }
    }
}

enum TaskOutcome {
    Report(IntegrityReport),
    Compressed(CompressionResult),
    Message(String),
    Failed(NovaError),
}

fn execute_task(
    payload: TaskPayload,
    worker_threads: usize,
    mode: PerformanceMode,
    progress_cb: Arc<dyn Fn(OperationProgress) + Send + Sync>,
    control: &OperationControl,
) -> TaskOutcome {
    match payload {
        TaskPayload::Extract {
            mut request,
            password,
        } => {
            request.worker_threads = worker_threads;
            if request.buffer_size == 0 {
                request.buffer_size = mode.buffer_size_bytes();
            }
            let cbs = OperationCallbacks {
                on_progress: Some(progress_cb),
                on_conflict: None,
                stream_factory: None,
                password,
            };
            match run_extraction(&request, &cbs, control) {
                Ok(rep) => TaskOutcome::Report(rep),
                Err(err) => TaskOutcome::Failed(err),
            }
        }
        TaskPayload::Compress { mut request } => {
            request.worker_threads = worker_threads;
            if request.buffer_size == 0 {
                request.buffer_size = mode.buffer_size_bytes();
            }
            let cbs = OperationCallbacks {
                on_progress: Some(progress_cb),
                on_conflict: None,
                stream_factory: None,
                password: request.password.clone(),
            };
            match create_archive(&request, &cbs, control) {
                Ok(res) => TaskOutcome::Compressed(res),
                Err(err) => TaskOutcome::Failed(err),
            }
        }
        TaskPayload::Test {
            archive_path,
            password,
            security_limits,
        } => {
            let mut req = ExtractionRequest::new(archive_path, DestinationMode::TestOnly);
            req.security_limits = security_limits;
            req.worker_threads = worker_threads;
            req.buffer_size = mode.buffer_size_bytes();
            let cbs = OperationCallbacks {
                on_progress: Some(progress_cb),
                on_conflict: None,
                stream_factory: None,
                password,
            };
            match run_extraction(&req, &cbs, control) {
                Ok(rep) => TaskOutcome::Report(rep),
                Err(err) => TaskOutcome::Failed(err),
            }
        }
        TaskPayload::RepairRar {
            input_path,
            output_path,
        } => match repair_rar(&input_path, &output_path) {
            Ok(msg) => TaskOutcome::Message(msg),
            Err(err) => TaskOutcome::Failed(err),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nova_core::ArchiveFormat;
    use std::fs;
    use std::time::Duration;
    use tempfile::tempdir;

    #[test]
    fn schedules_compress_and_test_and_persists_to_sqlite() {
        let tmp = tempdir().unwrap();
        let db = Arc::new(NovaDatabase::open(tmp.path().join("queue.db")).unwrap());
        let src = tmp.path().join("note.txt");
        fs::write(&src, b"NOVA Task Queue end-to-end test!").unwrap();
        let out_zip = tmp.path().join("queued.zip");

        let mgr = TaskManager::new(Some(Arc::clone(&db)), PerformanceMode::Balanced, Language::En, 50);
        let req = CompressionRequest::new(vec![src], &out_zip, ArchiveFormat::Zip);
        let tid = mgr.enqueue("Compress queued.zip", TaskPayload::Compress { request: req }, TaskPriority::High);

        // Wait up to 5 seconds for completion.
        for _ in 0..100 {
            if let Some(snap) = mgr.get_snapshot(&tid) {
                if snap.state.is_terminal() {
                    assert_eq!(snap.state, TaskState::Completed);
                    break;
                }
            }
            thread::sleep(Duration::from_millis(50));
        }

        assert!(out_zip.exists());

        // Enqueue integrity verification task.
        let vid = mgr.enqueue(
            "Verify queued.zip",
            TaskPayload::Test {
                archive_path: out_zip,
                password: None,
                security_limits: SecurityLimits::default(),
            },
            TaskPriority::Normal,
        );
        for _ in 0..100 {
            if let Some(snap) = mgr.get_snapshot(&vid) {
                if snap.state.is_terminal() {
                    assert_eq!(snap.state, TaskState::Completed);
                    assert!(snap.report.as_ref().unwrap().is_clean());
                    break;
                }
            }
            thread::sleep(Duration::from_millis(50));
        }

        assert!(db.list_task_history(10).unwrap().len() >= 2);
        assert_eq!(db.list_integrity_reports(10).unwrap().len(), 1);
        mgr.shutdown();
    }
}
