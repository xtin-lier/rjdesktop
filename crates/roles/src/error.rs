use thiserror::Error;

#[derive(Debug, Error)]
pub enum RoleError {
    #[error("role not found: {0}")]
    RoleNotFound(String),

    #[error("role version not found: {0}")]
    VersionNotFound(String),

    #[error("role '{0}' is read-only ({1}); fork it as a personal role to edit")]
    ReadOnlyRole(String, String),

    #[error(
        "inherited '调研类' (research_class) tag cannot be cleared in a personal copy; only admin approval may alter it"
    )]
    CannotClearInheritedResearchClass,

    #[error("06 §8 rule violation: {0}")]
    DualLayerRuleViolation(String),

    #[error("CLI '{cli}' is incompatible with role '{role_id}': {reason}")]
    IncompatibleCli {
        role_id: String,
        cli: String,
        reason: String,
    },

    #[error("model '{model_id}' does not satisfy role '{role_id}' requirements: {reason}")]
    ModelRequirementMismatch {
        role_id: String,
        model_id: String,
        reason: String,
    },

    #[error("mode config validation error: {0}")]
    ModeConfigInvalid(String),

    #[error("mode config revision changed while session was empty (old={old_revision}, new={new_revision}); user confirmation required before sending")]
    ModeConfigRefreshConfirmationRequired {
        old_revision: String,
        new_revision: String,
    },

    #[error("mode config revision '{0}' is already frozen for this task and cannot be silently replaced")]
    ModeConfigAlreadyFrozen(String),

    #[error("model '{0}' is emergency-disabled; task is paused without silent model substitution")]
    ModelEmergencyDisabledPaused(String),

    #[error("invalid AI-generated local role: {0}")]
    AiGeneratedSanitizationError(String),

    #[error("skill '{skill_id}@{version}' is not in locked skill sources (P2-75)")]
    UnverifiedSkillSource { skill_id: String, version: String },

    #[error("skill '{skill_id}@{version}' SHA-256 mismatch: expected {expected}, actual {actual}")]
    SkillHashMismatch {
        skill_id: String,
        version: String,
        expected: String,
        actual: String,
    },

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("cloud request failed: {0}")]
    Cloud(String),
}
