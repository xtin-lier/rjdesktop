use thiserror::Error;

use crate::types::ApprovalMode;

#[derive(Debug, Error)]
pub enum ApprovalError {
    #[error("approval mode {requested:?} exceeds project ceiling {ceiling:?}")]
    ExceedsProjectCeiling {
        requested: ApprovalMode,
        ceiling: ApprovalMode,
    },

    #[error("task not registered in approval service: {0}")]
    TaskNotFound(String),

    #[error("run not registered in approval service: {0}")]
    RunNotFound(String),

    #[error("human confirmation required: {reason}")]
    HumanConfirmationRequired {
        confirmation_id: String,
        reason: String,
    },

    #[error("invalid or already-consumed human confirmation: {0}")]
    InvalidConfirmation(String),

    #[error("action denied by effective capability or sandbox policy: {0}")]
    CapabilityDenied(String),

    #[error("runtime tighten failed to restart/recover CLI run {run_id}: {reason}")]
    RuntimeTightenRestartFailed { run_id: String, reason: String },

    #[error("internal approval state lock poisoned")]
    StatePoisoned,
}
