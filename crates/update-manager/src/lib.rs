//! UpdateManager boundary: runtime manifest self-check, pre-upgrade consistent SQLite
//! snapshots (online backup + integrity_check), N-1 compatibility checks, and synchronized
//! runtime + database rollback (A13).

pub mod runtime_manifest;
pub mod snapshot;
pub mod upgrade;

pub use runtime_manifest::{
    bundle_tree_hash_call_count, compute_tree_sha256, default_embedded_runtime_manifest,
    discover_bundled_runtime_root, host_target_id, resolve_bundled_component,
    validate_relative_subpath, verify_bundled_runtime, verify_component_entrypoint_only,
    BundleIntegrityRecord, ComponentCheckStatus, PlatformComponentSpec, RuntimeComponentSpec,
    RuntimeManifest, RuntimeSelfCheckReport, VerifiedComponentSnapshot, VerifyMode,
    ALL_SUPPORTED_TARGETS, BUNDLE_INTEGRITY_FILENAME, TARGET_MACOS_ARM64, TARGET_MACOS_X86_64,
    TARGET_WINDOWS_X64,
};
pub use snapshot::{
    create_consistent_sqlite_snapshot, read_sqlite_app_version, read_sqlite_schema_versions,
    restore_sqlite_snapshot, sha256_file, verify_sqlite_integrity, SnapshotFault,
    SqliteSnapshotMetadata,
};
pub use upgrade::{
    apply_upgrade_with_probes, ensure_runtime_dir_isolated_from_user_data,
    extract_zip_archive_safely, parse_semver, recover_pending_upgrade,
    run_pre_migration_snapshot_and_open, validate_n_minus_1_compatibility,
    verify_downloaded_release_artifact, verify_downloaded_release_metadata, DiskSpaceProbe,
    FaultInjection, FileLockChecker, NMinus1CompatibilityPolicy, OsDiskSpaceProbe,
    OsFileLockChecker, RecoveryOutcome, ReleaseArtifactSpec, ReleaseManifest, UpgradeOutcome,
    UpgradePhase, UpgradeRequest, UpgradeStateRecord,
};

use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("release signature verification failed")]
    SignatureInvalid,
    #[error("runtime manifest invalid: {0}")]
    ManifestInvalid(String),
    #[error("active runs ({0}) must stop before upgrading")]
    ActiveRunsPresent(usize),
    #[error("incompatible upgrade: {reason}")]
    IncompatibleUpgrade { reason: String },
    #[error("app_runtime_dir '{runtime_dir}' overlaps protected user directory '{user_dir}'")]
    ProtectedUserPathOverlap {
        runtime_dir: String,
        user_dir: String,
    },
    #[error("insufficient disk space: required {required_bytes} bytes, available {available_bytes} bytes")]
    InsufficientDiskSpace {
        required_bytes: u64,
        available_bytes: u64,
    },
    #[error("file is locked ({path}): {reason}")]
    FileLocked { path: String, reason: String },
    #[error("sqlite snapshot failed: {0}")]
    SnapshotFailed(String),
    #[error("sqlite snapshot integrity_check failed: {0}")]
    SnapshotIntegrityFailed(String),
    #[error("upgrade failed at {phase} and rolled back runtime + DB: {reason}")]
    UpgradeRolledBack { phase: String, reason: String },
    #[error("rollback failed: {0}")]
    RollbackFailed(String),
    #[error("simulated crash: {0}")]
    SimulatedCrash(String),
    #[error("I/O error at {path}: {message}")]
    Io { path: String, message: String },
}

pub trait UpdateManager: Send + Sync {
    fn check_for_update(&self) -> Result<Option<ReleaseManifest>, UpdateError>;
}

#[derive(Debug, Default)]
pub struct LocalUpdateManager {
    pending_release: Option<ReleaseManifest>,
}

impl LocalUpdateManager {
    pub fn new(pending_release: Option<ReleaseManifest>) -> Self {
        Self { pending_release }
    }

    pub fn apply_upgrade<F>(
        &self,
        req: &UpgradeRequest<'_>,
        migrate_db: F,
    ) -> Result<UpgradeOutcome, UpdateError>
    where
        F: FnOnce(&Path) -> Result<(), String>,
    {
        apply_upgrade_with_probes(req, &OsDiskSpaceProbe, &OsFileLockChecker, migrate_db)
    }

    pub fn recover_on_startup(&self, staging_dir: &Path) -> Result<RecoveryOutcome, UpdateError> {
        recover_pending_upgrade(staging_dir)
    }
}

impl UpdateManager for LocalUpdateManager {
    fn check_for_update(&self) -> Result<Option<ReleaseManifest>, UpdateError> {
        Ok(self.pending_release.clone())
    }
}
