//! Managed Git & OS Credential Store boundary (01 §6, D04, A05).

pub mod config;
pub mod credentials;
pub mod error;
pub mod ipc;
pub mod lock;
pub mod service;

pub use config::{
    preflight_check_repo_git_config, verify_git_version, ManagedGitHardening, MIN_GIT_MAJOR,
    MIN_GIT_MINOR,
};
pub use credentials::{
    ArtifactAuthScheme, ArtifactCredentialManager, ArtifactRegistryKind, ArtifactRegistryStatus,
    CredentialStore, GitLabCredentialManager, GitLabInstanceRegistration, GitLabTokenStatus,
    LocalDeleteOutcome, MemoryCredentialStore, OsCredentialStore, RegisteredArtifactRegistry,
    SecretString,
};
pub use error::ManagedGitError;
pub use lock::{cleanup_stale_repo_lock, RepoFileLock, RepoLockMetadata};
pub use service::{
    resolve_default_askpass_binary, resolve_default_deny_binary, CheckoutOrFetchRequest,
    GitRunOutput, ManagedGitAuditEvent, ManagedGitAuditKind, ManagedGitService, PushRequest,
    RepositoryAction, RepositoryCheckoutGrant, WorktreeCheckpointCommit, WorktreeCreateRequest,
    DEFAULT_GRANT_TTL_SECS,
};
