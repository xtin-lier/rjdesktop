use thiserror::Error;

#[derive(Debug, Error)]
pub enum SupervisorError {
    #[error("process termination outcome unknown; write lock retained: {0}")]
    OutcomeUnknown(String),

    #[error("spawn failed: {0}")]
    SpawnFailed(String),

    #[error("run not found: {0}")]
    RunNotFound(String),

    #[error("run already registered: {0}")]
    AlreadyRunning(String),

    #[error("invalid supervisor state for run {run_id}: {reason}")]
    InvalidState { run_id: String, reason: String },

    #[error("cleanup failed: {0}")]
    CleanupFailed(String),

    #[error("cleanup deferred: {0}")]
    CleanupDeferred(String),

    #[error("write lock conflict: {0}")]
    WriteLockConflict(String),

    #[error("controlled-point recheck failed at {path}: {reason}")]
    ControlledPointViolation { path: String, reason: String },

    #[error("env-runtime error: {0}")]
    EnvRuntime(#[from] rj_env_runtime::EnvRuntimeError),

    #[error("journal error: {0}")]
    Journal(#[from] rj_journal::JournalError),
}
