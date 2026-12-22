use chrono::{DateTime, Utc};
use nova_core::{AppConfig, ArchiveFormat, NovaError, NovaResult};
use nova_integrity::IntegrityReport;
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const CURRENT_SCHEMA_VERSION: i32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecentArchiveRecord {
    pub path: String,
    pub format: String,
    pub size_bytes: u64,
    pub entry_count: usize,
    pub last_opened_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskHistoryRecord {
    pub id: String,
    pub kind: String,
    pub source_path: String,
    pub destination_path: String,
    pub status: String,
    pub files_completed: u64,
    pub bytes_processed: u64,
    pub duration_ms: u64,
    pub peak_memory_bytes: u64,
    pub error_summary: Option<String>,
    pub created_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityReportSummary {
    pub id: String,
    pub archive_path: String,
    pub format: String,
    pub operation: String,
    pub is_clean: bool,
    pub verified_count: usize,
    pub corrupted_count: usize,
    pub security_rejected_count: usize,
    pub failed_count: usize,
    pub duration_ms: u64,
    pub peak_memory_bytes: u64,
    pub created_at: DateTime<Utc>,
}

/// Thread-safe SQLite database for NOVA Archive settings, recent archives, task history,
/// and integrity reports (Section 15). Never stores archive passwords.
pub struct NovaDatabase {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl NovaDatabase {
    /// Open or create the database at `path`, running versioned migrations and automatically
    /// backing up + rebuilding if the database file is corrupted.
    pub fn open(path: impl AsRef<Path>) -> NovaResult<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    NovaError::Storage(format!("Failed to create storage directory: {e}"))
                })?;
            }
        }

        let conn = match open_and_check(&path) {
            Ok(c) => c,
            Err(err) => {
                tracing::error!(path = %path.display(), error = %err, "Database corrupted; backing up and rebuilding fresh DB");
                if path.exists() {
                    let backup = path.with_extension(format!(
                        "db.corrupt.{}.bak",
                        Utc::now().timestamp()
                    ));
                    let _ = fs::rename(&path, &backup);
                    // Clean up stale WAL/SHM sidecar files if present
                    let _ = fs::remove_file(format!("{}-wal", path.display()));
                    let _ = fs::remove_file(format!("{}-shm", path.display()));
                }
                open_and_check(&path).map_err(|e| {
                    NovaError::Storage(format!("Failed to initialize fresh SQLite DB: {e}"))
                })?
            }
        };

        let db = Self {
            path,
            conn: Mutex::new(conn),
        };
        db.run_migrations()?;
        Ok(db)
    }

    pub fn open_default() -> NovaResult<Self> {
        let dir = nova_platform::app_data_dir();
        Self::open(dir.join("nova_archive.db"))
    }

    pub fn db_path(&self) -> &Path {
        &self.path
    }

    fn run_migrations(&self) -> NovaResult<()> {
        let conn = self.conn.lock();
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            );
            ",
        )
        .map_err(|e| NovaError::Storage(format!("Migration bootstrap failed: {e}")))?;

        let current: i32 = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);

        if current < 1 {
            conn.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS recent_archives (
                    path TEXT PRIMARY KEY,
                    format TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    entry_count INTEGER NOT NULL,
                    last_opened_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_recent_opened ON recent_archives(last_opened_at DESC);

                CREATE TABLE IF NOT EXISTS task_history (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    source_path TEXT NOT NULL,
                    destination_path TEXT NOT NULL,
                    status TEXT NOT NULL,
                    files_completed INTEGER NOT NULL,
                    bytes_processed INTEGER NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    peak_memory_bytes INTEGER NOT NULL,
                    error_summary TEXT,
                    created_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_task_finished ON task_history(finished_at DESC);

                CREATE TABLE IF NOT EXISTS integrity_reports (
                    id TEXT PRIMARY KEY,
                    archive_path TEXT NOT NULL,
                    format TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    is_clean INTEGER NOT NULL,
                    verified_count INTEGER NOT NULL,
                    corrupted_count INTEGER NOT NULL,
                    security_rejected_count INTEGER NOT NULL,
                    failed_count INTEGER NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    peak_memory_bytes INTEGER NOT NULL,
                    report_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_reports_created ON integrity_reports(created_at DESC);
                ",
            )
            .map_err(|e| NovaError::Storage(format!("Migration v1 failed: {e}")))?;

            conn.execute(
                "INSERT OR REPLACE INTO schema_migrations(version, applied_at) VALUES (?1, ?2)",
                params![CURRENT_SCHEMA_VERSION, Utc::now().to_rfc3339()],
            )
            .map_err(|e| NovaError::Storage(format!("Failed recording migration v1: {e}")))?;
        }

        Ok(())
    }

    // --- Settings ---

    pub fn load_config(&self) -> NovaResult<AppConfig> {
        let conn = self.conn.lock();
        let raw: Option<String> = conn
            .query_row(
                "SELECT value_json FROM app_settings WHERE key = 'app_config'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| NovaError::Storage(format!("Failed reading config: {e}")))?;

        match raw {
            Some(json) => serde_json::from_str(&json)
                .map_err(|e| NovaError::Storage(format!("Corrupt config JSON: {e}"))),
            None => Ok(AppConfig::default()),
        }
    }

    pub fn save_config(&self, config: &AppConfig) -> NovaResult<()> {
        let json = serde_json::to_string_pretty(config)
            .map_err(|e| NovaError::Storage(format!("Failed serializing config: {e}")))?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT OR REPLACE INTO app_settings(key, value_json, updated_at) VALUES ('app_config', ?1, ?2)",
            params![json, Utc::now().to_rfc3339()],
        )
        .map_err(|e| NovaError::Storage(format!("Failed saving config: {e}")))?;
        Ok(())
    }

    // --- Recent Archives ---

    pub fn record_recent_archive(
        &self,
        path: &str,
        format: ArchiveFormat,
        size_bytes: u64,
        entry_count: usize,
        max_keep: usize,
    ) -> NovaResult<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT OR REPLACE INTO recent_archives(path, format, size_bytes, entry_count, last_opened_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                path,
                format.display_name(),
                size_bytes as i64,
                entry_count as i64,
                Utc::now().to_rfc3339()
            ],
        )
        .map_err(|e| NovaError::Storage(format!("Failed saving recent archive: {e}")))?;

        let keep = max_keep.max(1) as i64;
        let _ = conn.execute(
            "DELETE FROM recent_archives WHERE path NOT IN (
                SELECT path FROM recent_archives ORDER BY last_opened_at DESC LIMIT ?1
            )",
            params![keep],
        );
        Ok(())
    }

    pub fn list_recent_archives(&self, limit: usize) -> NovaResult<Vec<RecentArchiveRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT path, format, size_bytes, entry_count, last_opened_at
                 FROM recent_archives ORDER BY last_opened_at DESC LIMIT ?1",
            )
            .map_err(|e| NovaError::Storage(e.to_string()))?;

        let rows = stmt
            .query_map(params![limit as i64], |row| {
                let ts: String = row.get(4)?;
                let parsed = DateTime::parse_from_rfc3339(&ts)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now());
                Ok(RecentArchiveRecord {
                    path: row.get(0)?,
                    format: row.get(1)?,
                    size_bytes: row.get::<_, i64>(2)?.max(0) as u64,
                    entry_count: row.get::<_, i64>(3)?.max(0) as usize,
                    last_opened_at: parsed,
                })
            })
            .map_err(|e| NovaError::Storage(e.to_string()))?;

        let mut out = Vec::new();
        for r in rows {
            if let Ok(rec) = r {
                out.push(rec);
            }
        }
        Ok(out)
    }

    pub fn clear_recent_archives(&self) -> NovaResult<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM recent_archives", [])
            .map_err(|e| NovaError::Storage(e.to_string()))?;
        Ok(())
    }

    // --- Task History ---

    pub fn record_task_history(&self, rec: &TaskHistoryRecord) -> NovaResult<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT OR REPLACE INTO task_history
             (id, kind, source_path, destination_path, status, files_completed, bytes_processed,
              duration_ms, peak_memory_bytes, error_summary, created_at, finished_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                rec.id,
                rec.kind,
                rec.source_path,
                rec.destination_path,
                rec.status,
                rec.files_completed as i64,
                rec.bytes_processed as i64,
                rec.duration_ms as i64,
                rec.peak_memory_bytes as i64,
                rec.error_summary,
                rec.created_at.to_rfc3339(),
                rec.finished_at.to_rfc3339(),
            ],
        )
        .map_err(|e| NovaError::Storage(format!("Failed recording task history: {e}")))?;
        Ok(())
    }

    pub fn list_task_history(&self, limit: usize) -> NovaResult<Vec<TaskHistoryRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, kind, source_path, destination_path, status, files_completed,
                        bytes_processed, duration_ms, peak_memory_bytes, error_summary,
                        created_at, finished_at
                 FROM task_history ORDER BY finished_at DESC LIMIT ?1",
            )
            .map_err(|e| NovaError::Storage(e.to_string()))?;

        let rows = stmt
            .query_map(params![limit as i64], |row| {
                let c_str: String = row.get(10)?;
                let f_str: String = row.get(11)?;
                Ok(TaskHistoryRecord {
                    id: row.get(0)?,
                    kind: row.get(1)?,
                    source_path: row.get(2)?,
                    destination_path: row.get(3)?,
                    status: row.get(4)?,
                    files_completed: row.get::<_, i64>(5)?.max(0) as u64,
                    bytes_processed: row.get::<_, i64>(6)?.max(0) as u64,
                    duration_ms: row.get::<_, i64>(7)?.max(0) as u64,
                    peak_memory_bytes: row.get::<_, i64>(8)?.max(0) as u64,
                    error_summary: row.get(9)?,
                    created_at: DateTime::parse_from_rfc3339(&c_str)
                        .map(|d| d.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now()),
                    finished_at: DateTime::parse_from_rfc3339(&f_str)
                        .map(|d| d.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now()),
                })
            })
            .map_err(|e| NovaError::Storage(e.to_string()))?;

        let mut out = Vec::new();
        for r in rows {
            if let Ok(rec) = r {
                out.push(rec);
            }
        }
        Ok(out)
    }

    pub fn clear_task_history(&self) -> NovaResult<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM task_history", [])
            .map_err(|e| NovaError::Storage(e.to_string()))?;
        Ok(())
    }

    // --- Integrity Reports ---

    pub fn save_integrity_report(&self, report: &IntegrityReport, max_keep: usize) -> NovaResult<()> {
        let json = serde_json::to_string(report)
            .map_err(|e| NovaError::Storage(format!("Failed serializing integrity report: {e}")))?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT OR REPLACE INTO integrity_reports
             (id, archive_path, format, operation, is_clean, verified_count, corrupted_count,
              security_rejected_count, failed_count, duration_ms, peak_memory_bytes, report_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                report.id,
                report.archive_path,
                report.format.display_name(),
                report.operation,
                if report.is_clean() { 1i64 } else { 0i64 },
                report.verified_count as i64,
                report.corrupted_count as i64,
                report.security_rejected_count as i64,
                report.failed_count as i64,
                report.duration_ms as i64,
                report.peak_memory_bytes as i64,
                json,
                report.finished_at.to_rfc3339(),
            ],
        )
        .map_err(|e| NovaError::Storage(format!("Failed saving integrity report: {e}")))?;

        let keep = max_keep.max(1) as i64;
        let _ = conn.execute(
            "DELETE FROM integrity_reports WHERE id NOT IN (
                SELECT id FROM integrity_reports ORDER BY created_at DESC LIMIT ?1
            )",
            params![keep],
        );
        Ok(())
    }

    pub fn list_integrity_reports(&self, limit: usize) -> NovaResult<Vec<IntegrityReportSummary>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, archive_path, format, operation, is_clean, verified_count,
                        corrupted_count, security_rejected_count, failed_count,
                        duration_ms, peak_memory_bytes, created_at
                 FROM integrity_reports ORDER BY created_at DESC LIMIT ?1",
            )
            .map_err(|e| NovaError::Storage(e.to_string()))?;

        let rows = stmt
            .query_map(params![limit as i64], |row| {
                let ts: String = row.get(11)?;
                Ok(IntegrityReportSummary {
                    id: row.get(0)?,
                    archive_path: row.get(1)?,
                    format: row.get(2)?,
                    operation: row.get(3)?,
                    is_clean: row.get::<_, i64>(4)? != 0,
                    verified_count: row.get::<_, i64>(5)?.max(0) as usize,
                    corrupted_count: row.get::<_, i64>(6)?.max(0) as usize,
                    security_rejected_count: row.get::<_, i64>(7)?.max(0) as usize,
                    failed_count: row.get::<_, i64>(8)?.max(0) as usize,
                    duration_ms: row.get::<_, i64>(9)?.max(0) as u64,
                    peak_memory_bytes: row.get::<_, i64>(10)?.max(0) as u64,
                    created_at: DateTime::parse_from_rfc3339(&ts)
                        .map(|d| d.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now()),
                })
            })
            .map_err(|e| NovaError::Storage(e.to_string()))?;

        let mut out = Vec::new();
        for r in rows {
            if let Ok(rec) = r {
                out.push(rec);
            }
        }
        Ok(out)
    }

    pub fn get_integrity_report(&self, id: &str) -> NovaResult<Option<IntegrityReport>> {
        let conn = self.conn.lock();
        let raw: Option<String> = conn
            .query_row(
                "SELECT report_json FROM integrity_reports WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| NovaError::Storage(e.to_string()))?;

        match raw {
            Some(json) => serde_json::from_str(&json)
                .map(Some)
                .map_err(|e| NovaError::Storage(format!("Invalid stored report JSON: {e}"))),
            None => Ok(None),
        }
    }

    pub fn clear_integrity_reports(&self) -> NovaResult<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM integrity_reports", [])
            .map_err(|e| NovaError::Storage(e.to_string()))?;
        Ok(())
    }
}

fn open_and_check(path: &Path) -> Result<Connection, rusqlite::Error> {
    let conn = Connection::open(path)?;
    let check: String = conn.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
    if !check.eq_ignore_ascii_case("ok") {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nova_core::{Language, PerformanceMode};
    use tempfile::tempdir;

    #[test]
    fn persists_config_recent_history_and_reports() {
        let tmp = tempdir().unwrap();
        let db_path = tmp.path().join("nova.db");
        let db = NovaDatabase::open(&db_path).unwrap();

        let mut cfg = AppConfig::default();
        cfg.appearance.language = Language::Ar;
        cfg.performance.mode = PerformanceMode::Eco;
        db.save_config(&cfg).unwrap();

        let loaded = db.load_config().unwrap();
        assert_eq!(loaded.appearance.language, Language::Ar);
        assert_eq!(loaded.performance.mode, PerformanceMode::Eco);

        db.record_recent_archive("C:\\demo.zip", ArchiveFormat::Zip, 1024, 5, 10)
            .unwrap();
        assert_eq!(db.list_recent_archives(10).unwrap().len(), 1);

        let rep = IntegrityReport::new("C:\\demo.zip", ArchiveFormat::Zip, "test");
        db.save_integrity_report(&rep, 10).unwrap();
        assert_eq!(db.list_integrity_reports(10).unwrap().len(), 1);
        assert!(db.get_integrity_report(&rep.id).unwrap().is_some());
    }

    #[test]
    fn recovers_gracefully_from_corrupt_sqlite_file() {
        let tmp = tempdir().unwrap();
        let db_path = tmp.path().join("corrupt.db");
        fs::write(&db_path, b"NOT A SQLITE DATABASE AT ALL - CORRUPTED BYTES").unwrap();

        let db = NovaDatabase::open(&db_path).expect("should backup & rebuild corrupt DB");
        let cfg = db.load_config().unwrap();
        assert_eq!(cfg.appearance.language, Language::En);
    }
}
