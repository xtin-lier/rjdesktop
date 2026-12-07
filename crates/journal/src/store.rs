use crate::atomic::{sha256_hex, validate_safe_id};
use crate::error::JournalError;
use crate::types::{
    JournalEntry, JournalVerifyReport, NewJournalEntry, OutboxRecord, RunRecord,
    SupervisorRunStateRecord, TaskRecord, WriteLockRecord, JOURNAL_SCHEMA_VERSION,
};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Thread-safe SQLite + append-only JSONL file journal store.
pub struct SqliteFileJournalStore {
    base_dir: PathBuf,
    db_path: PathBuf,
    journal_dir: PathBuf,
    conn: Mutex<Connection>,
}

impl SqliteFileJournalStore {
    /// Open or initialize the SQLite database (`state.db`) and file journal directory (`journal/`)
    /// under `base_dir` (e.g., `<workspace>/.rjdesktop/<account_id>/`).
    pub fn open(base_dir: impl AsRef<Path>) -> Result<Self, JournalError> {
        Self::open_with_app_version(base_dir, None, false)
    }

    /// Open or migrate the SQLite database for a specific `app_version`.
    /// When `inject_migration_failure` is true, simulates a mid-migration failure after mutating
    /// `schema_version` so callers can exercise synchronized snapshot rollback (P1-34).
    pub fn open_with_app_version(
        base_dir: impl AsRef<Path>,
        app_version: Option<&str>,
        inject_migration_failure: bool,
    ) -> Result<Self, JournalError> {
        let base_dir = base_dir.as_ref().to_path_buf();
        let journal_dir = base_dir.join("journal");
        fs::create_dir_all(&journal_dir)?;

        let db_path = base_dir.join("state.db");
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;
            ",
        )?;

        let existing_schema_version = Self::read_existing_schema_version(&conn);
        if let Some(ver) = existing_schema_version {
            if ver > JOURNAL_SCHEMA_VERSION {
                return Err(JournalError::IntegrityFailed {
                    path: db_path.display().to_string(),
                    reason: format!(
                        "incompatible future database schema_version {ver} > {JOURNAL_SCHEMA_VERSION}"
                    ),
                });
            }
        }

        Self::init_schema(&conn)?;

        if let Some(ver) = existing_schema_version {
            if ver < JOURNAL_SCHEMA_VERSION {
                // Simulate or execute forward schema migration inside a transaction.
                conn.execute_batch("BEGIN IMMEDIATE;")?;
                conn.execute(
                    "UPDATE schema_meta SET value = ?1 WHERE key = 'schema_version'",
                    params![JOURNAL_SCHEMA_VERSION.to_string()],
                )?;
                if inject_migration_failure {
                    let _ = conn.execute_batch("COMMIT;");
                    return Err(JournalError::IntegrityFailed {
                        path: db_path.display().to_string(),
                        reason: "injected mid-migration failure during schema upgrade".to_string(),
                    });
                }
                conn.execute_batch("COMMIT;")?;
            } else if inject_migration_failure {
                // Even when schema_version is unchanged (e.g. app version upgrade), allow testing
                // migration failure + rollback when `inject_migration_failure` is requested.
                conn.execute(
                    "UPDATE schema_meta SET value = '999' WHERE key = 'schema_version'",
                    [],
                )?;
                return Err(JournalError::IntegrityFailed {
                    path: db_path.display().to_string(),
                    reason: "injected mid-migration failure during app upgrade".to_string(),
                });
            }
        } else if inject_migration_failure {
            return Err(JournalError::IntegrityFailed {
                path: db_path.display().to_string(),
                reason: "injected mid-migration failure during initial DB migration".to_string(),
            });
        }

        if let Some(app_ver) = app_version.map(str::trim).filter(|s| !s.is_empty()) {
            conn.execute(
                "INSERT INTO schema_meta (key, value) VALUES ('app_version', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![app_ver],
            )?;
        }

        Ok(Self {
            base_dir,
            db_path,
            journal_dir,
            conn: Mutex::new(conn),
        })
    }

    fn read_existing_schema_version(conn: &Connection) -> Option<u32> {
        let has_meta: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_meta')",
                [],
                |row| row.get(0),
            )
            .ok()?;
        if !has_meta {
            return None;
        }
        let raw: String = conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .ok()?;
        raw.trim().parse::<u32>().ok()
    }

    fn init_schema(conn: &Connection) -> Result<(), JournalError> {
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS schema_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tasks (
                task_id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                account_id TEXT NOT NULL,
                title TEXT NOT NULL,
                mode TEXT NOT NULL,
                state TEXT NOT NULL,
                active_run_id TEXT,
                write_lock_owner TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_tasks_project_state
                ON tasks (project_id, state);

            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                state TEXT NOT NULL,
                stop_reason TEXT,
                outcome_unknown_reason TEXT,
                pid INTEGER,
                process_start_time TEXT,
                has_external_side_effects INTEGER NOT NULL DEFAULT 0,
                started_at TEXT NOT NULL,
                ended_at TEXT,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (task_id) REFERENCES tasks(task_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_runs_task_state
                ON runs (task_id, state);

            CREATE TABLE IF NOT EXISTS write_locks (
                resource_key TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                run_id TEXT,
                reason TEXT NOT NULL,
                acquired_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS supervisor_run_states (
                run_id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                resource_key TEXT,
                stop_outcome TEXT NOT NULL,
                stop_reason TEXT,
                write_lock_held INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS journal_entries (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT NOT NULL,
                run_id TEXT,
                kind TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_journal_task_seq
                ON journal_entries (task_id, seq);

            CREATE TABLE IF NOT EXISTS outbox (
                outbox_id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                endpoint TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            ",
        )?;

        conn.execute(
            "INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('schema_version', ?1)",
            params![JOURNAL_SCHEMA_VERSION.to_string()],
        )?;

        Ok(())
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn journal_file_path(&self, task_id: &str) -> Result<PathBuf, JournalError> {
        validate_safe_id(task_id)?;
        Ok(self.journal_dir.join(format!("{task_id}.jsonl")))
    }

    pub fn schema_version(&self) -> Result<u32, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let val: String = conn.query_row(
            "SELECT value FROM schema_meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )?;
        val.parse::<u32>()
            .map_err(|e| JournalError::IntegrityFailed {
                path: self.db_path.display().to_string(),
                reason: format!("invalid schema_version: {e}"),
            })
    }

    pub fn app_version(&self) -> Result<Option<String>, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        conn.query_row(
            "SELECT value FROM schema_meta WHERE key = 'app_version'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    /// Flush SQLite WAL frames into the main database file (used before upgrade snapshots).
    pub fn checkpoint_wal(&self) -> Result<(), JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    pub fn upsert_task(&self, task: &TaskRecord) -> Result<(), JournalError> {
        validate_safe_id(&task.task_id)?;
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        conn.execute(
            "
            INSERT INTO tasks (
                task_id, project_id, account_id, title, mode, state,
                active_run_id, write_lock_owner, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ON CONFLICT(task_id) DO UPDATE SET
                project_id = excluded.project_id,
                account_id = excluded.account_id,
                title = excluded.title,
                mode = excluded.mode,
                state = excluded.state,
                active_run_id = excluded.active_run_id,
                write_lock_owner = excluded.write_lock_owner,
                updated_at = excluded.updated_at
            ",
            params![
                task.task_id,
                task.project_id,
                task.account_id,
                task.title,
                task.mode,
                task.state,
                task.active_run_id,
                task.write_lock_owner,
                task.created_at,
                task.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_task(&self, task_id: &str) -> Result<Option<TaskRecord>, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        conn.query_row(
            "
            SELECT task_id, project_id, account_id, title, mode, state,
                   active_run_id, write_lock_owner, created_at, updated_at
            FROM tasks WHERE task_id = ?1
            ",
            params![task_id],
            map_task_row,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_tasks_by_project(&self, project_id: &str) -> Result<Vec<TaskRecord>, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "
            SELECT task_id, project_id, account_id, title, mode, state,
                   active_run_id, write_lock_owner, created_at, updated_at
            FROM tasks WHERE project_id = ?1
            ORDER BY updated_at DESC
            ",
        )?;
        let rows = stmt.query_map(params![project_id], map_task_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_all_tasks(&self) -> Result<Vec<TaskRecord>, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "
            SELECT task_id, project_id, account_id, title, mode, state,
                   active_run_id, write_lock_owner, created_at, updated_at
            FROM tasks ORDER BY created_at ASC
            ",
        )?;
        let rows = stmt.query_map([], map_task_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn upsert_run(&self, run: &RunRecord) -> Result<(), JournalError> {
        validate_safe_id(&run.run_id)?;
        validate_safe_id(&run.task_id)?;
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        conn.execute(
            "
            INSERT INTO runs (
                run_id, task_id, state, stop_reason, outcome_unknown_reason,
                pid, process_start_time, has_external_side_effects,
                started_at, ended_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            ON CONFLICT(run_id) DO UPDATE SET
                state = excluded.state,
                stop_reason = excluded.stop_reason,
                outcome_unknown_reason = excluded.outcome_unknown_reason,
                pid = excluded.pid,
                process_start_time = excluded.process_start_time,
                has_external_side_effects = excluded.has_external_side_effects,
                ended_at = excluded.ended_at,
                updated_at = excluded.updated_at
            ",
            params![
                run.run_id,
                run.task_id,
                run.state,
                run.stop_reason,
                run.outcome_unknown_reason,
                run.pid.map(i64::from),
                run.process_start_time,
                i32::from(run.has_external_side_effects),
                run.started_at,
                run.ended_at,
                run.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_run(&self, run_id: &str) -> Result<Option<RunRecord>, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        conn.query_row(
            "
            SELECT run_id, task_id, state, stop_reason, outcome_unknown_reason,
                   pid, process_start_time, has_external_side_effects,
                   started_at, ended_at, updated_at
            FROM runs WHERE run_id = ?1
            ",
            params![run_id],
            map_run_row,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_runs_for_task(&self, task_id: &str) -> Result<Vec<RunRecord>, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "
            SELECT run_id, task_id, state, stop_reason, outcome_unknown_reason,
                   pid, process_start_time, has_external_side_effects,
                   started_at, ended_at, updated_at
            FROM runs WHERE task_id = ?1
            ORDER BY started_at ASC
            ",
        )?;
        let rows = stmt.query_map(params![task_id], map_run_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Acquires a write lock on `resource_key` for `(task_id, run_id)`.
    /// Re-entry by the exact same `(task_id, run_id)` is allowed and returns `Ok(false)`
    /// (already held without modifying the existing owner). Any conflict with another task
    /// or another Run of the same task is rejected without overwriting ownership.
    pub fn acquire_write_lock_tracking(
        &self,
        lock: &WriteLockRecord,
    ) -> Result<bool, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        Self::acquire_lock_on(&conn, lock)
    }

    fn acquire_lock_on(
        conn: &rusqlite::Connection,
        lock: &WriteLockRecord,
    ) -> Result<bool, JournalError> {
        let existing: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT task_id, run_id FROM write_locks WHERE resource_key = ?1",
                params![lock.resource_key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        if let Some((held_by_task, held_by_run)) = existing {
            if held_by_task != lock.task_id || held_by_run != lock.run_id {
                return Err(JournalError::WriteLockConflict {
                    resource_key: lock.resource_key.clone(),
                    held_by_task_id: held_by_task,
                });
            }
            return Ok(false);
        }

        conn.execute(
            "INSERT INTO write_locks (resource_key, task_id, run_id, reason, acquired_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![lock.resource_key, lock.task_id, lock.run_id, lock.reason, lock.acquired_at],
        )?;
        Ok(true)
    }

    /// Atomically takes (or re-enters) the write lock and records the Run's supervisor state
    /// in one `Immediate` SQLite transaction, eliminating any coordinator hand-over window
    /// between taking the lock and writing `"running"` (P2-54).
    pub fn acquire_write_lock_and_record_state(
        &self,
        lock: &WriteLockRecord,
        rec: &SupervisorRunStateRecord,
    ) -> Result<bool, JournalError> {
        validate_safe_id(&rec.run_id)?;
        validate_safe_id(&rec.task_id)?;
        if lock.task_id != rec.task_id || lock.run_id.as_deref() != Some(rec.run_id.as_str()) {
            return Err(JournalError::InvalidIdentifier(
                "write lock and supervisor run state task_id/run_id mismatch".into(),
            ));
        }
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let newly_acquired = Self::acquire_lock_on(&tx, lock)?;
        Self::upsert_run_state_on(&tx, rec)?;
        tx.commit()?;
        Ok(newly_acquired)
    }

    pub fn acquire_write_lock(&self, lock: &WriteLockRecord) -> Result<(), JournalError> {
        self.acquire_write_lock_tracking(lock).map(|_| ())
    }

    /// Coordinator-only same-task hand-over (P1-15, Scheme C):
    /// Atomically acquires an unlocked resource or transfers a same-task lock from an older
    /// Run ONLY IF that holder Run has never been started in `supervisor_run_states` or its
    /// recorded `stop_outcome` is confirmed stopped (`exited_cleanly` / `terminated`).
    pub fn acquire_or_transfer_write_lock(
        &self,
        lock: &WriteLockRecord,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT task_id, run_id FROM write_locks WHERE resource_key = ?1",
                params![lock.resource_key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        match existing {
            None => {
                tx.execute(
                    "INSERT INTO write_locks (resource_key, task_id, run_id, reason, acquired_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![lock.resource_key, lock.task_id, lock.run_id, lock.reason, lock.acquired_at],
                )?;
            }
            Some((held_by_task, held_by_run)) => {
                if held_by_task != lock.task_id {
                    return Err(JournalError::WriteLockConflict {
                        resource_key: lock.resource_key.clone(),
                        held_by_task_id: held_by_task,
                    });
                }
                if held_by_run == lock.run_id {
                    tx.commit()?;
                    return Ok(());
                }
                let Some(holder_run_id) = held_by_run else {
                    return Err(JournalError::WriteLockConflict {
                        resource_key: lock.resource_key.clone(),
                        held_by_task_id: held_by_task,
                    });
                };
                let holder_outcome: Option<String> = tx
                    .query_row(
                        "SELECT stop_outcome FROM supervisor_run_states WHERE run_id = ?1",
                        params![holder_run_id],
                        |row| row.get(0),
                    )
                    .optional()?;
                let handoff_allowed = match holder_outcome.as_deref() {
                    None => true,
                    Some("exited_cleanly" | "terminated") => true,
                    Some(_) => false,
                };
                if !handoff_allowed {
                    return Err(JournalError::WriteLockConflict {
                        resource_key: lock.resource_key.clone(),
                        held_by_task_id: held_by_task,
                    });
                }
                let updated = tx.execute(
                    "UPDATE write_locks SET run_id = ?1, reason = ?2, acquired_at = ?3 WHERE resource_key = ?4 AND task_id = ?5 AND run_id = ?6",
                    params![
                        lock.run_id,
                        lock.reason,
                        lock.acquired_at,
                        lock.resource_key,
                        lock.task_id,
                        holder_run_id,
                    ],
                )?;
                if updated != 1 {
                    return Err(JournalError::WriteLockConflict {
                        resource_key: lock.resource_key.clone(),
                        held_by_task_id: held_by_task,
                    });
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn release_write_locks_for_task(&self, task_id: &str) -> Result<usize, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let count = conn.execute(
            "DELETE FROM write_locks WHERE task_id = ?1",
            params![task_id],
        )?;
        Ok(count)
    }

    pub fn release_write_locks_for_run(&self, run_id: &str) -> Result<usize, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let count = conn.execute("DELETE FROM write_locks WHERE run_id = ?1", params![run_id])?;
        Ok(count)
    }

    pub fn release_write_lock_for_run_resource(
        &self,
        run_id: &str,
        resource_key: &str,
    ) -> Result<usize, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let count = conn.execute(
            "DELETE FROM write_locks WHERE run_id = ?1 AND resource_key = ?2",
            params![run_id, resource_key],
        )?;
        Ok(count)
    }

    /// Atomically writes the manual release audit entry (SQLite + JSONL), updates
    /// `supervisor_run_states`, and releases the Run's write lock inside a single SQLite
    /// transaction (P2-47). If writing/syncing the JSONL audit file fails, the transaction
    /// rolls back so the lock is never released without an audit record.
    pub fn manual_release_write_lock_atomic(
        &self,
        run_id: &str,
        state: &SupervisorRunStateRecord,
        new_entry: NewJournalEntry,
    ) -> Result<JournalEntry, JournalError> {
        validate_safe_id(run_id)?;
        validate_safe_id(&state.task_id)?;
        validate_safe_id(&new_entry.task_id)?;

        let payload_json = serde_json::to_string(&new_entry.payload)?;
        let payload_sha256 = sha256_hex(payload_json.as_bytes());
        let created_at = Utc::now().to_rfc3339();

        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction()?;
        tx.execute(
            "
            INSERT INTO journal_entries (task_id, run_id, kind, payload_json, payload_sha256, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ",
            params![
                new_entry.task_id,
                new_entry.run_id,
                new_entry.kind,
                payload_json,
                payload_sha256,
                created_at,
            ],
        )?;
        let seq =
            u64::try_from(tx.last_insert_rowid()).map_err(|_| JournalError::IntegrityFailed {
                path: self.db_path.display().to_string(),
                reason: "negative sqlite rowid".into(),
            })?;

        tx.execute(
            "
            INSERT INTO supervisor_run_states (
                run_id, task_id, resource_key, stop_outcome, stop_reason, write_lock_held, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(run_id) DO UPDATE SET
                task_id = excluded.task_id,
                resource_key = excluded.resource_key,
                stop_outcome = excluded.stop_outcome,
                stop_reason = excluded.stop_reason,
                write_lock_held = excluded.write_lock_held,
                updated_at = excluded.updated_at
            ",
            params![
                state.run_id,
                state.task_id,
                state.resource_key,
                state.stop_outcome,
                state.stop_reason,
                i32::from(state.write_lock_held),
                state.updated_at,
            ],
        )?;

        tx.execute("DELETE FROM write_locks WHERE run_id = ?1", params![run_id])?;

        let entry = JournalEntry {
            seq,
            task_id: new_entry.task_id.clone(),
            run_id: new_entry.run_id,
            kind: new_entry.kind,
            payload: new_entry.payload,
            payload_sha256,
            created_at,
        };

        let journal_path = self.journal_file_path(&entry.task_id)?;
        let line = serde_json::to_string(&entry)?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&journal_path)?;
        writeln!(file, "{line}")?;
        file.sync_all()?;

        tx.commit()?;
        Ok(entry)
    }

    pub fn upsert_supervisor_run_state(
        &self,
        rec: &SupervisorRunStateRecord,
    ) -> Result<(), JournalError> {
        validate_safe_id(&rec.run_id)?;
        validate_safe_id(&rec.task_id)?;
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        Self::upsert_run_state_on(&conn, rec)
    }

    fn upsert_run_state_on(
        conn: &rusqlite::Connection,
        rec: &SupervisorRunStateRecord,
    ) -> Result<(), JournalError> {
        conn.execute(
            "
            INSERT INTO supervisor_run_states (
                run_id, task_id, resource_key, stop_outcome, stop_reason, write_lock_held, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(run_id) DO UPDATE SET
                task_id = excluded.task_id,
                resource_key = excluded.resource_key,
                stop_outcome = excluded.stop_outcome,
                stop_reason = excluded.stop_reason,
                write_lock_held = excluded.write_lock_held,
                updated_at = excluded.updated_at
            ",
            params![
                rec.run_id,
                rec.task_id,
                rec.resource_key,
                rec.stop_outcome,
                rec.stop_reason,
                i32::from(rec.write_lock_held),
                rec.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn list_supervisor_run_states(
        &self,
    ) -> Result<Vec<SupervisorRunStateRecord>, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT run_id, task_id, resource_key, stop_outcome, stop_reason, write_lock_held, updated_at FROM supervisor_run_states",
        )?;
        let rows = stmt.query_map([], |row| {
            let held: i32 = row.get(5)?;
            Ok(SupervisorRunStateRecord {
                run_id: row.get(0)?,
                task_id: row.get(1)?,
                resource_key: row.get(2)?,
                stop_outcome: row.get(3)?,
                stop_reason: row.get(4)?,
                write_lock_held: held != 0,
                updated_at: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_write_locks_for_task(
        &self,
        task_id: &str,
    ) -> Result<Vec<WriteLockRecord>, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT resource_key, task_id, run_id, reason, acquired_at FROM write_locks WHERE task_id = ?1",
        )?;
        let rows = stmt.query_map(params![task_id], |row| {
            Ok(WriteLockRecord {
                resource_key: row.get(0)?,
                task_id: row.get(1)?,
                run_id: row.get(2)?,
                reason: row.get(3)?,
                acquired_at: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_all_write_locks(&self) -> Result<Vec<WriteLockRecord>, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT resource_key, task_id, run_id, reason, acquired_at FROM write_locks ORDER BY acquired_at ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(WriteLockRecord {
                resource_key: row.get(0)?,
                task_id: row.get(1)?,
                run_id: row.get(2)?,
                reason: row.get(3)?,
                acquired_at: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Append an event to both SQLite (`journal_entries`) and the per-task JSONL file journal.
    pub fn append_entry(&self, new_entry: NewJournalEntry) -> Result<JournalEntry, JournalError> {
        validate_safe_id(&new_entry.task_id)?;
        let payload_json = serde_json::to_string(&new_entry.payload)?;
        let payload_sha256 = sha256_hex(payload_json.as_bytes());
        let created_at = Utc::now().to_rfc3339();

        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        conn.execute(
            "
            INSERT INTO journal_entries (task_id, run_id, kind, payload_json, payload_sha256, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ",
            params![
                new_entry.task_id,
                new_entry.run_id,
                new_entry.kind,
                payload_json,
                payload_sha256,
                created_at,
            ],
        )?;
        let seq =
            u64::try_from(conn.last_insert_rowid()).map_err(|_| JournalError::IntegrityFailed {
                path: self.db_path.display().to_string(),
                reason: "negative sqlite rowid".into(),
            })?;

        let entry = JournalEntry {
            seq,
            task_id: new_entry.task_id.clone(),
            run_id: new_entry.run_id,
            kind: new_entry.kind,
            payload: new_entry.payload,
            payload_sha256,
            created_at,
        };

        let journal_path = self.journal_file_path(&entry.task_id)?;
        let line = serde_json::to_string(&entry)?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&journal_path)?;
        writeln!(file, "{line}")?;
        file.sync_all()?;

        Ok(entry)
    }

    pub fn read_task_journal(&self, task_id: &str) -> Result<Vec<JournalEntry>, JournalError> {
        validate_safe_id(task_id)?;
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "
            SELECT seq, task_id, run_id, kind, payload_json, payload_sha256, created_at
            FROM journal_entries
            WHERE task_id = ?1
            ORDER BY seq ASC
            ",
        )?;
        let rows = stmt.query_map(params![task_id], |row| {
            let seq_i64: i64 = row.get(0)?;
            let payload_json: String = row.get(4)?;
            Ok((
                seq_i64,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
                payload_json,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
            ))
        })?;

        let mut entries = Vec::new();
        for row in rows {
            let (seq_i64, task_id, run_id, kind, payload_json, payload_sha256, created_at) = row?;
            let payload: serde_json::Value = serde_json::from_str(&payload_json)?;
            let seq = u64::try_from(seq_i64).unwrap_or(0);
            entries.push(JournalEntry {
                seq,
                task_id,
                run_id,
                kind,
                payload,
                payload_sha256,
                created_at,
            });
        }
        Ok(entries)
    }

    /// Verify the per-task JSONL file journal line by line: valid JSON, matching SHA-256,
    /// and strictly increasing `seq` values.
    pub fn verify_file_journal(&self, task_id: &str) -> Result<JournalVerifyReport, JournalError> {
        let path = self.journal_file_path(task_id)?;
        if !path.exists() {
            return Ok(JournalVerifyReport {
                task_id: task_id.to_string(),
                entries_checked: 0,
                valid: true,
                corruption_reason: None,
            });
        }

        let file = OpenOptions::new().read(true).open(&path)?;
        let reader = BufReader::new(file);
        let mut checked = 0usize;
        let mut last_seq = 0u64;

        for (idx, line_res) in reader.lines().enumerate() {
            let line_num = idx + 1;
            let line = match line_res {
                Ok(l) => l,
                Err(e) => {
                    return Ok(JournalVerifyReport {
                        task_id: task_id.to_string(),
                        entries_checked: checked,
                        valid: false,
                        corruption_reason: Some(format!("line {line_num} read error: {e}")),
                    });
                }
            };
            if line.trim().is_empty() {
                continue;
            }
            let entry: JournalEntry = match serde_json::from_str(&line) {
                Ok(e) => e,
                Err(e) => {
                    return Ok(JournalVerifyReport {
                        task_id: task_id.to_string(),
                        entries_checked: checked,
                        valid: false,
                        corruption_reason: Some(format!("line {line_num} invalid JSON: {e}")),
                    });
                }
            };
            if entry.task_id != task_id {
                return Ok(JournalVerifyReport {
                    task_id: task_id.to_string(),
                    entries_checked: checked,
                    valid: false,
                    corruption_reason: Some(format!(
                        "line {line_num} task_id mismatch: {}",
                        entry.task_id
                    )),
                });
            }
            if entry.seq <= last_seq {
                return Ok(JournalVerifyReport {
                    task_id: task_id.to_string(),
                    entries_checked: checked,
                    valid: false,
                    corruption_reason: Some(format!(
                        "line {line_num} non-monotonic seq {} after {}",
                        entry.seq, last_seq
                    )),
                });
            }
            let serialized_payload = serde_json::to_string(&entry.payload)?;
            let actual_hash = sha256_hex(serialized_payload.as_bytes());
            if actual_hash != entry.payload_sha256 {
                return Ok(JournalVerifyReport {
                    task_id: task_id.to_string(),
                    entries_checked: checked,
                    valid: false,
                    corruption_reason: Some(format!("line {line_num} payload sha256 mismatch")),
                });
            }
            last_seq = entry.seq;
            checked += 1;
        }

        Ok(JournalVerifyReport {
            task_id: task_id.to_string(),
            entries_checked: checked,
            valid: true,
            corruption_reason: None,
        })
    }

    /// Enqueue an idempotent cloud-sync outbox item (01 §10).
    pub fn enqueue_outbox(
        &self,
        outbox_id: &str,
        idempotency_key: &str,
        endpoint: &str,
        payload: serde_json::Value,
    ) -> Result<OutboxRecord, JournalError> {
        let payload_json = serde_json::to_string(&payload)?;
        let payload_sha256 = sha256_hex(payload_json.as_bytes());
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        conn.execute(
            "
            INSERT OR IGNORE INTO outbox (
                outbox_id, idempotency_key, endpoint, payload_json, payload_sha256,
                status, attempts, last_error, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending', 0, NULL, ?6, ?7)
            ",
            params![
                outbox_id,
                idempotency_key,
                endpoint,
                payload_json,
                payload_sha256,
                now,
                now,
            ],
        )?;

        conn.query_row(
            "
            SELECT outbox_id, idempotency_key, endpoint, payload_json, payload_sha256,
                   status, attempts, last_error, created_at, updated_at
            FROM outbox WHERE idempotency_key = ?1
            ",
            params![idempotency_key],
            |row| {
                let raw: String = row.get(3)?;
                let parsed: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        3,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
                Ok(OutboxRecord {
                    outbox_id: row.get(0)?,
                    idempotency_key: row.get(1)?,
                    endpoint: row.get(2)?,
                    payload: parsed,
                    payload_sha256: row.get(4)?,
                    status: row.get(5)?,
                    attempts: u32::try_from(row.get::<_, i64>(6)?).unwrap_or(0),
                    last_error: row.get(7)?,
                    created_at: row.get(8)?,
                    updated_at: row.get(9)?,
                })
            },
        )
        .map_err(Into::into)
    }

    /// Lists all outbox items ordered by creation time.
    pub fn list_outbox(&self) -> Result<Vec<OutboxRecord>, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "
            SELECT outbox_id, idempotency_key, endpoint, payload_json, payload_sha256,
                   status, attempts, last_error, created_at, updated_at
            FROM outbox ORDER BY rowid ASC
            ",
        )?;
        let rows = stmt.query_map([], |row| {
            let raw: String = row.get(3)?;
            let parsed: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    3,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?;
            Ok(OutboxRecord {
                outbox_id: row.get(0)?,
                idempotency_key: row.get(1)?,
                endpoint: row.get(2)?,
                payload: parsed,
                payload_sha256: row.get(4)?,
                status: row.get(5)?,
                attempts: u32::try_from(row.get::<_, i64>(6)?).unwrap_or(0),
                last_error: row.get(7)?,
                created_at: row.get(8)?,
                updated_at: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn force_drop_outbox_for_test(&self) -> Result<(), JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        conn.execute("DROP TABLE IF EXISTS outbox", [])?;
        Ok(())
    }
}

fn map_task_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TaskRecord> {
    Ok(TaskRecord {
        task_id: row.get(0)?,
        project_id: row.get(1)?,
        account_id: row.get(2)?,
        title: row.get(3)?,
        mode: row.get(4)?,
        state: row.get(5)?,
        active_run_id: row.get(6)?,
        write_lock_owner: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

fn map_run_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RunRecord> {
    let pid_opt: Option<i64> = row.get(5)?;
    let side_effects: i32 = row.get(7)?;
    Ok(RunRecord {
        run_id: row.get(0)?,
        task_id: row.get(1)?,
        state: row.get(2)?,
        stop_reason: row.get(3)?,
        outcome_unknown_reason: row.get(4)?,
        pid: pid_opt.and_then(|v| u32::try_from(v).ok()),
        process_start_time: row.get(6)?,
        has_external_side_effects: side_effects != 0,
        started_at: row.get(8)?,
        ended_at: row.get(9)?,
        updated_at: row.get(10)?,
    })
}
