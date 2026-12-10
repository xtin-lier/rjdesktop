use thiserror::Error;

#[derive(Debug, Error)]
pub enum KnowledgeError {
    #[error("unauthenticated: missing bearer token for knowledge request")]
    Unauthenticated,

    #[error("knowledge capability denied (403): {0}")]
    CapabilityDenied(String),

    #[error("cross-project knowledge access forbidden: expected {expected}, got {actual}")]
    CrossProjectForbidden { expected: String, actual: String },

    #[error("knowledge snapshot mismatch (never mix commits): {0}")]
    SnapshotMismatch(String),

    #[error("unsupported graph template: {0}")]
    UnsupportedGraphTemplate(String),

    #[error("snippet quota exceeded: {0}")]
    QuotaExceeded(String),

    #[error("sequential or overlapping snippet traversal blocked: {0}")]
    SequentialOrOverlappingBlocked(String),

    #[error("unassociable file change conservatively rejected: {0}")]
    UnassociableRewriteBlocked(String),

    #[error("snippet access suspended: {0}")]
    SnippetSuspended(String),

    #[error("evidence has no source snippet payload: {0}")]
    NoSnippetPayload(String),

    #[error("invalid knowledge input: {0}")]
    InvalidInput(String),

    #[error("cloud knowledge request failed (HTTP {status}): {detail}")]
    CloudHttp { status: u16, detail: String },

    #[error("knowledge network error: {0}")]
    Network(String),

    #[error("knowledge storage I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("knowledge journal error: {0}")]
    Journal(#[from] rj_journal::JournalError),

    #[error("knowledge serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}
