use thiserror::Error;

#[derive(Debug, Error)]
pub enum JournalError {
    #[error("journal I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("invalid identifier: {0}")]
    InvalidIdentifier(String),
    #[error("journal lock poisoned")]
    LockPoisoned,
    #[error("integrity check failed for {path}: {reason}")]
    IntegrityFailed { path: String, reason: String },
    #[error("task not found: {0}")]
    TaskNotFound(String),
    #[error("run not found: {0}")]
    RunNotFound(String),
    #[error("write lock conflict on {resource_key}, held by task {held_by_task_id}")]
    WriteLockConflict {
        resource_key: String,
        held_by_task_id: String,
    },
}
