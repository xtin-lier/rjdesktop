use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ComputerUseError {
    #[error("computer use capability is not enabled for this role/project")]
    CapabilityDisabled,

    #[error("visual computer use is unavailable: model does not support vision")]
    VisionNotSupportedByModel,

    #[error("OS system authorization missing ({permission}): {guidance}")]
    SystemAuthorizationMissing {
        permission: String,
        guidance: String,
    },

    #[error("screen minimization policy blocked capture: {0}")]
    ScreenMinimizationBlocked(String),

    #[error("excluded sensitive window cannot be inspected or captured: {0}")]
    ExcludedWindowBlocked(String),

    #[error(
        "computer use write operation '{action}' requires explicit per-action human confirmation"
    )]
    HumanConfirmationRequired { action: String },

    #[error("human confirmation is invalid, expired, consumed, or mismatched: {0}")]
    InvalidConfirmation(String),

    #[error("typed text blocked by sensitive-content policy: {0}")]
    SensitiveInputBlocked(String),

    #[error("computer use run '{0}' is not configured")]
    RunNotConfigured(String),

    #[error("OS execution error: {0}")]
    ExecutionFailed(String),
}
