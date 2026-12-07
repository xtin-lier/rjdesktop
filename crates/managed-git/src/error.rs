use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ManagedGitError {
    #[error("authentication required")]
    Unauthenticated,

    #[error("arbitrary GitLab host input rejected; '{0}' is not a cloud-registered instance")]
    UnknownGitLabInstance(String),

    #[error("credential not found for account '{account_id}' and target '{target_id}'")]
    CredentialNotFound {
        account_id: String,
        target_id: String,
    },

    #[error("credential invalidated ({reason}); user must update token in App Settings")]
    CredentialInvalidated { reason: String },

    #[error("cross-account or cross-instance credential access denied: {0}")]
    CrossAccountOrInstanceDenied(String),

    #[error("OS credential store error: {0}")]
    CredentialStore(String),

    #[error("capability permission denied: {0}")]
    PermissionDenied(String),

    #[error("human confirmation required for repository write: {0}")]
    HumanConfirmationRequired(String),

    #[error("bundled git component missing or unverified (PATH fallback forbidden): {0}")]
    BundledGitMissing(String),

    #[error("unsupported git version ({found}); git >= 2.31.0 is required")]
    UnsupportedGitVersion { found: String },

    #[error("unsafe repository git config rejected at '{path}': {reason}")]
    UnsafeGitConfig { path: PathBuf, reason: String },

    #[error("invalid or non-HTTPS repository URL: {0}")]
    InvalidHttpsUrl(String),

    #[error("HTTP redirect or protocol downgrade blocked: {0}")]
    RedirectOrDowngradeBlocked(String),

    #[error("dirty worktree detected at '{0}'; refusing to overwrite uncommitted changes")]
    DirtyWorktree(PathBuf),

    #[error("repository file lock conflict on '{path}': held by {holder}")]
    RepoFileLockConflict { path: PathBuf, holder: String },

    #[error("peer credential check failed: {0}")]
    PeerCredentialInvalid(String),

    #[error("askpass process lineage rejected: {0}")]
    LineageRejected(String),

    #[error("invalid, expired, revoked, or already consumed askpass grant: {0}")]
    InvalidOrConsumedGrant(String),

    #[error("managed git command failed (exit={code:?}): {stderr}")]
    GitCommandFailed { code: Option<i32>, stderr: String },

    #[error("stop outcome unknown while revoking managed git process; write lock held: {0}")]
    StopOutcomeUnknown(String),

    #[error("supervisor error: {0}")]
    Supervisor(#[from] rj_run_supervisor::SupervisorError),

    #[error("approval error: {0}")]
    Approval(#[from] rj_approval::ApprovalError),

    #[error("env runtime error: {0}")]
    EnvRuntime(#[from] rj_env_runtime::EnvRuntimeError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
