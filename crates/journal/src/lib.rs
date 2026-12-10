//! Journal boundary: local SQLite + file journal, atomic writes, and integrity verification.

pub mod atomic;
pub mod error;
pub mod store;
pub mod types;

pub use atomic::{atomic_write_verified, sha256_hex, validate_safe_id};
pub use error::JournalError;
pub use store::SqliteFileJournalStore;
pub use types::{
    JournalEntry, JournalVerifyReport, NewJournalEntry, OutboxRecord, RunRecord,
    SupervisorRunStateRecord, TaskRecord, WriteLockRecord, JOURNAL_SCHEMA_VERSION,
};

pub trait Journal: Send + Sync {
    fn append(&self, entry: NewJournalEntry) -> Result<JournalEntry, JournalError>;
}

impl Journal for SqliteFileJournalStore {
    fn append(&self, entry: NewJournalEntry) -> Result<JournalEntry, JournalError> {
        self.append_entry(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::io::Write;
    use tempfile::TempDir;

    fn sample_task(task_id: &str) -> TaskRecord {
        TaskRecord {
            task_id: task_id.to_string(),
            project_id: "proj-demo-1".to_string(),
            account_id: "acc-demo-1".to_string(),
            title: "Test Task".to_string(),
            mode: "research".to_string(),
            state: "draft".to_string(),
            active_run_id: None,
            write_lock_owner: None,
            created_at: "2026-11-28T00:00:00Z".to_string(),
            updated_at: "2026-11-28T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn sqlite_and_file_journal_dual_write_and_verify() {
        let dir = TempDir::new().unwrap();
        let store = SqliteFileJournalStore::open(dir.path()).unwrap();
        assert_eq!(store.schema_version().unwrap(), JOURNAL_SCHEMA_VERSION);

        store.upsert_task(&sample_task("task-1")).unwrap();
        let e1 = store
            .append(NewJournalEntry {
                task_id: "task-1".into(),
                run_id: None,
                kind: "task_created".into(),
                payload: json!({"title": "Test Task"}),
            })
            .unwrap();
        let e2 = store
            .append(NewJournalEntry {
                task_id: "task-1".into(),
                run_id: Some("run-1".into()),
                kind: "run_started".into(),
                payload: json!({"pid": 12345}),
            })
            .unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.seq, 2);

        let entries = store.read_task_journal("task-1").unwrap();
        assert_eq!(entries.len(), 2);

        let report = store.verify_file_journal("task-1").unwrap();
        assert!(report.valid);
        assert_eq!(report.entries_checked, 2);

        store.checkpoint_wal().unwrap();
    }

    #[test]
    fn file_journal_detects_corrupted_tail_or_tampered_payload() {
        let dir = TempDir::new().unwrap();
        let store = SqliteFileJournalStore::open(dir.path()).unwrap();
        store
            .append(NewJournalEntry {
                task_id: "task-corrupt".into(),
                run_id: None,
                kind: "task_created".into(),
                payload: json!({"ok": true}),
            })
            .unwrap();

        let path = store.journal_file_path("task-corrupt").unwrap();
        let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(f, "{{\"seq\": 2, \"truncated\":").unwrap();

        let report = store.verify_file_journal("task-corrupt").unwrap();
        assert!(!report.valid);
        assert!(report
            .corruption_reason
            .as_deref()
            .unwrap_or_default()
            .contains("invalid JSON"));
    }

    #[test]
    fn atomic_write_verified_writes_and_checks_hash() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("nested").join("artifact.json");
        let content = b"{\"hello\":\"world\"}";
        let hash = atomic_write_verified(&target, content).unwrap();
        assert_eq!(hash, sha256_hex(content));
        assert_eq!(fs::read(&target).unwrap(), content);
    }

    #[test]
    fn outbox_is_idempotent_by_key() {
        let dir = TempDir::new().unwrap();
        let store = SqliteFileJournalStore::open(dir.path()).unwrap();
        let first = store
            .enqueue_outbox("ob-1", "idem-1", "/desktop/v1/artifacts", json!({"v": 1}))
            .unwrap();
        let second = store
            .enqueue_outbox("ob-2", "idem-1", "/desktop/v1/artifacts", json!({"v": 2}))
            .unwrap();
        assert_eq!(first.outbox_id, second.outbox_id);
        assert_eq!(second.payload, json!({"v": 1}));
    }
}
