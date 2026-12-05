use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EnvRuntimeError {
    #[error("invalid identifier '{0}': must be non-empty ASCII alphanumeric, '-' or '_'")]
    InvalidId(String),

    #[error("run directory already exists for '{0}'; duplicate run preparation is rejected")]
    DuplicateRunId(String),

    #[error("virtual home initialization failed: {0}")]
    InitFailed(String),

    #[error("IPC socket path exceeds {max_bytes} bytes ({actual_bytes} bytes): {path}")]
    SocketPathTooLong {
        path: PathBuf,
        actual_bytes: usize,
        max_bytes: usize,
    },

    #[error("path exceeds platform limit ({max_chars} chars, got {actual_chars}): {path}")]
    PathTooLong {
        path: PathBuf,
        actual_chars: usize,
        max_chars: usize,
    },

    #[error(
        "cannot delete run directory '{run_id}' before child processes are reaped via waitpid"
    )]
    ProcessNotReaped { run_id: String },

    #[error("forbidden environment variable override rejected: {0}")]
    ForbiddenEnvVar(String),

    #[error("io error at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}
