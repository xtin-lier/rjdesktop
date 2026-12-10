use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Structured reason recorded when an IPC peer or slot connection is rejected (A09).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RejectionReason {
    PeerCredentialInvalid(String),
    PeerLineageMismatch(String),
    InvalidShimExecutable(String),
    InvalidOrConsumedNonce(String),
    SlotAlreadyBound,
    MalformedAuthFrame(String),
}

#[derive(Debug, Error)]
pub enum ToolBrokerError {
    #[error("MCP slot nonce already consumed or invalid")]
    InvalidSlotNonce,
    #[error("tool lease expired or revoked")]
    LeaseExpiredOrRevoked,
    #[error("tool lease TTL {ttl_secs}s exceeds 300s maximum (or is zero)")]
    LeaseTtlExceedsMax { ttl_secs: u64 },
    #[error("unapproved tool list hash mismatch: expected {expected}, got {actual}")]
    ToolListHashMismatch { expected: String, actual: String },
    #[error("peer rejected: {0:?}")]
    PeerRejected(RejectionReason),
    #[error("run '{0}' is not registered in ToolBroker")]
    RunNotFound(String),
    #[error("run '{0}' is already registered in ToolBroker")]
    RunAlreadyRegistered(String),
    #[error("invalid slot configuration: {0}")]
    InvalidConfig(String),
    #[error("run supervisor error: {0}")]
    Supervisor(#[from] rj_run_supervisor::SupervisorError),
    #[error("env runtime error: {0}")]
    EnvRuntime(#[from] rj_env_runtime::EnvRuntimeError),
    #[error("controlled egress error: {0}")]
    Egress(#[from] rj_egress_proxy::EgressError),
    #[error("browser bridge error: {0}")]
    Browser(#[from] rj_browser_bridge::BrowserBridgeError),
    #[error("computer use error: {0}")]
    ComputerUse(#[from] rj_computer_use::ComputerUseError),
    #[error("knowledge error: {0}")]
    Knowledge(#[from] rj_knowledge::KnowledgeError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
