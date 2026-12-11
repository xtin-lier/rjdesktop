use std::collections::BTreeMap;
#[cfg(windows)]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use chrono::Utc;
use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::snapshot::{
    create_consistent_sqlite_snapshot, read_sqlite_app_version, read_sqlite_schema_versions,
    restore_sqlite_snapshot, sha256_file, verify_sqlite_integrity, SnapshotFault,
    SqliteSnapshotMetadata,
};
use crate::UpdateError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseArtifactSpec {
    pub platform: String,
    #[serde(default)]
    pub filename: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub signing_status: String,
    #[serde(default)]
    pub signature: Option<String>,
    pub download_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub version: String,
    pub min_compatible_version: String,
    #[serde(default = "default_schema_ver")]
    pub target_schema_version: u32,
    #[serde(default = "default_schema_ver")]
    pub min_compatible_schema_version: u32,
    #[serde(default = "default_schema_ver")]
    pub rollback_compatible_schema_version: u32,
    #[serde(default = "default_min_rollback_app_ver")]
    pub min_rollback_app_version: String,
    #[serde(default)]
    pub required_free_bytes: u64,
    #[serde(default)]
    pub runtime_manifest_sha256: Option<String>,
    #[serde(default)]
    pub platforms: Vec<String>,
    #[serde(default)]
    pub artifacts: BTreeMap<String, ReleaseArtifactSpec>,
}

fn default_schema_ver() -> u32 {
    1
}

fn default_min_rollback_app_ver() -> String {
    "0.1.0".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NMinus1CompatibilityPolicy {
    pub max_supported_schema_version: u32,
    pub min_config_schema_version: u32,
    pub max_config_schema_version: u32,
}

impl Default for NMinus1CompatibilityPolicy {
    fn default() -> Self {
        Self {
            max_supported_schema_version: 1,
            min_config_schema_version: 1,
            max_config_schema_version: 1,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpgradePhase {
    Snapshotted,
    BackingUpRuntime,
    ReplacingRuntime,
    MigratingDb,
    RollingBack,
    Completed,
    RolledBack,
    AbortedBeforeApply,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpgradeStateRecord {
    pub upgrade_id: String,
    pub phase: UpgradePhase,
    pub from_version: String,
    pub to_version: String,
    pub app_runtime_dir: PathBuf,
    pub runtime_backup_path: PathBuf,
    pub db_path: PathBuf,
    pub snapshot_meta: SqliteSnapshotMetadata,
    pub error_reason: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultInjection {
    None,
    Snapshot(SnapshotFault),
    InsufficientDiskSpace { available_bytes: u64 },
    FileLocked { path: PathBuf },
    FailDuringRuntimeReplace,
    FailMidMigration,
    CrashDuringRollbackBeforeRestore,
    CrashDuringRollbackAfterRuntimeRestore,
}

pub trait DiskSpaceProbe: Send + Sync {
    fn available_bytes(&self, path: &Path) -> Result<u64, UpdateError>;
}

#[derive(Debug, Default)]
pub struct OsDiskSpaceProbe;

impl DiskSpaceProbe for OsDiskSpaceProbe {
    fn available_bytes(&self, path: &Path) -> Result<u64, UpdateError> {
        let probe_dir = if path.exists() {
            path.to_path_buf()
        } else {
            path.parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        };
        #[cfg(unix)]
        {
            let output = Command::new("df")
                .arg("-Pk")
                .arg(&probe_dir)
                .output()
                .map_err(|e| UpdateError::Io {
                    path: probe_dir.display().to_string(),
                    message: format!("df failed: {e}"),
                })?;
            if !output.status.success() {
                return Err(UpdateError::Io {
                    path: probe_dir.display().to_string(),
                    message: format!("df exited with {}", output.status),
                });
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            if let Some(line) = stdout.lines().nth(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4 {
                    if let Ok(kb) = cols[3].parse::<u64>() {
                        return Ok(kb.saturating_mul(1024));
                    }
                }
            }
            Err(UpdateError::Io {
                path: probe_dir.display().to_string(),
                message: "unable to parse df available blocks".into(),
            })
        }
        #[cfg(windows)]
        {
            let canon = probe_dir
                .canonicalize()
                .unwrap_or_else(|_| probe_dir.clone());
            let drive = canon
                .to_string_lossy()
                .trim_start_matches(r"\\?\")
                .chars()
                .next()
                .unwrap_or('C');
            let script = format!("(Get-PSDrive -Name '{drive}').Free");
            let output = {
                let _spawn_guard = rj_env_runtime::acquire_windows_child_spawn_lock();
                Command::new("powershell")
                    .args(["-NoProfile", "-Command", &script])
                    .output()
            }
            .map_err(|e| UpdateError::Io {
                path: probe_dir.display().to_string(),
                message: format!("powershell Get-PSDrive failed: {e}"),
            })?;
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            stdout.parse::<u64>().map_err(|e| UpdateError::Io {
                path: probe_dir.display().to_string(),
                message: format!("parse free bytes '{stdout}': {e}"),
            })
        }
    }
}

pub trait FileLockChecker: Send + Sync {
    fn verify_unlocked(&self, app_runtime_dir: &Path, db_path: &Path) -> Result<(), UpdateError>;
}

#[derive(Debug, Default)]
pub struct OsFileLockChecker;

impl FileLockChecker for OsFileLockChecker {
    fn verify_unlocked(&self, app_runtime_dir: &Path, db_path: &Path) -> Result<(), UpdateError> {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;

            let check_exclusive = |p: &Path| -> Result<(), UpdateError> {
                if !p.is_file() {
                    return Ok(());
                }
                match OpenOptions::new()
                    .read(true)
                    .write(true)
                    .share_mode(0)
                    .open(p)
                {
                    Ok(_) => Ok(()),
                    Err(e) => {
                        let code = e.raw_os_error().unwrap_or_default();
                        if code == 32
                            || code == 33
                            || e.kind() == std::io::ErrorKind::PermissionDenied
                        {
                            Err(UpdateError::FileLocked {
                                path: p.display().to_string(),
                                reason: format!("Windows file lock / sharing violation: {e}"),
                            })
                        } else {
                            Err(UpdateError::Io {
                                path: p.display().to_string(),
                                message: e.to_string(),
                            })
                        }
                    }
                }
            };

            if app_runtime_dir.is_dir() {
                let mut stack = vec![app_runtime_dir.to_path_buf()];
                while let Some(dir) = stack.pop() {
                    for entry in fs::read_dir(&dir).map_err(|e| UpdateError::Io {
                        path: dir.display().to_string(),
                        message: e.to_string(),
                    })? {
                        let entry = entry.map_err(|e| UpdateError::Io {
                            path: dir.display().to_string(),
                            message: e.to_string(),
                        })?;
                        let p = entry.path();
                        if p.is_dir() {
                            stack.push(p);
                        } else if p.is_file() {
                            check_exclusive(&p)?;
                        }
                    }
                }
            }
            check_exclusive(db_path)?;
        }
        #[cfg(not(windows))]
        {
            let _ = (app_runtime_dir, db_path);
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct UpgradeRequest<'a> {
    pub current_app_version: &'a str,
    pub release: &'a ReleaseManifest,
    pub n_minus_1_policy: &'a NMinus1CompatibilityPolicy,
    pub app_runtime_dir: &'a Path,
    pub staged_new_runtime_dir: &'a Path,
    pub db_path: &'a Path,
    pub config_path: Option<&'a Path>,
    pub journal_dir: Option<&'a Path>,
    pub protected_user_dirs: &'a [&'a Path],
    pub staging_dir: &'a Path,
    pub active_run_count: usize,
    pub fault: FaultInjection,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeOutcome {
    pub upgrade_id: String,
    pub from_version: String,
    pub to_version: String,
    pub snapshot_meta: SqliteSnapshotMetadata,
    pub final_phase: UpgradePhase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryOutcome {
    NoPendingUpgrade,
    CleanedBeforeApply {
        upgrade_id: String,
    },
    RolledBackToNMinus1 {
        upgrade_id: String,
        from_version: String,
    },
}

pub fn parse_semver(v: &str) -> Result<(u64, u64, u64), UpdateError> {
    let trimmed = v.trim().trim_start_matches('v');
    let core = trimmed.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return Err(UpdateError::IncompatibleUpgrade {
            reason: format!("invalid semver '{v}'"),
        });
    }
    let major = parts[0]
        .parse::<u64>()
        .map_err(|_| UpdateError::IncompatibleUpgrade {
            reason: format!("invalid semver major in '{v}'"),
        })?;
    let minor = parts[1]
        .parse::<u64>()
        .map_err(|_| UpdateError::IncompatibleUpgrade {
            reason: format!("invalid semver minor in '{v}'"),
        })?;
    let patch = parts[2]
        .parse::<u64>()
        .map_err(|_| UpdateError::IncompatibleUpgrade {
            reason: format!("invalid semver patch in '{v}'"),
        })?;
    Ok((major, minor, patch))
}

/// Validates both N-1 -> N forward compatibility AND the rollback path compatibility BEFORE upgrading.
pub fn validate_n_minus_1_compatibility(
    current_app_version: &str,
    current_schema_version: u32,
    config_path: Option<&Path>,
    release: &ReleaseManifest,
    n_minus_1_policy: &NMinus1CompatibilityPolicy,
) -> Result<(), UpdateError> {
    let cur = parse_semver(current_app_version)?;
    let min_compat = parse_semver(&release.min_compatible_version)?;
    let target = parse_semver(&release.version)?;
    let min_rb = parse_semver(&release.min_rollback_app_version)?;

    if cur < min_compat {
        return Err(UpdateError::IncompatibleUpgrade {
            reason: format!(
                "current version {current_app_version} is older than min_compatible_version {}",
                release.min_compatible_version
            ),
        });
    }
    if cur > target {
        return Err(UpdateError::IncompatibleUpgrade {
            reason: format!(
                "current version {current_app_version} is newer than target release {}",
                release.version
            ),
        });
    }
    if current_schema_version < release.min_compatible_schema_version
        || current_schema_version > release.target_schema_version
    {
        return Err(UpdateError::IncompatibleUpgrade {
            reason: format!(
                "current DB schema_version {current_schema_version} is outside supported range [{}, {}]",
                release.min_compatible_schema_version, release.target_schema_version
            ),
        });
    }

    // Rollback-path compatibility check: ensure N-1 can cleanly reopen its pre-upgrade snapshot.
    if cur < min_rb {
        return Err(UpdateError::IncompatibleUpgrade {
            reason: format!(
                "rollback compatibility rejected: current N-1 version {current_app_version} < min_rollback_app_version {}",
                release.min_rollback_app_version
            ),
        });
    }
    if current_schema_version < release.rollback_compatible_schema_version
        || current_schema_version > n_minus_1_policy.max_supported_schema_version
    {
        return Err(UpdateError::IncompatibleUpgrade {
            reason: format!(
                "rollback compatibility rejected: N-1 schema_version {current_schema_version} incompatible with rollback policy (required >= {}, N-1 max <= {})",
                release.rollback_compatible_schema_version,
                n_minus_1_policy.max_supported_schema_version
            ),
        });
    }

    if let Some(cfg_path) = config_path {
        if cfg_path.exists() {
            let raw =
                fs::read_to_string(cfg_path).map_err(|e| UpdateError::IncompatibleUpgrade {
                    reason: format!("unable to read N-1 config '{}': {e}", cfg_path.display()),
                })?;
            let val: serde_json::Value =
                serde_json::from_str(&raw).map_err(|e| UpdateError::IncompatibleUpgrade {
                    reason: format!("invalid N-1 config JSON '{}': {e}", cfg_path.display()),
                })?;
            if let Some(cfg_ver) = val.get("schema_version").and_then(|v| v.as_u64()) {
                let cfg_ver = u32::try_from(cfg_ver).unwrap_or(u32::MAX);
                if cfg_ver < n_minus_1_policy.min_config_schema_version
                    || cfg_ver > n_minus_1_policy.max_config_schema_version
                {
                    return Err(UpdateError::IncompatibleUpgrade {
                        reason: format!(
                            "N-1 config schema_version {cfg_ver} incompatible with supported range [{}, {}]",
                            n_minus_1_policy.min_config_schema_version,
                            n_minus_1_policy.max_config_schema_version
                        ),
                    });
                }
            }
        }
    }

    Ok(())
}

fn normalize_path(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    let na = normalize_path(a);
    let nb = normalize_path(b);
    na.starts_with(&nb) || nb.starts_with(&na)
}

pub fn ensure_runtime_dir_isolated_from_user_data(
    app_runtime_dir: &Path,
    protected_user_dirs: &[&Path],
) -> Result<(), UpdateError> {
    for &user_dir in protected_user_dirs {
        if paths_overlap(app_runtime_dir, user_dir) {
            return Err(UpdateError::ProtectedUserPathOverlap {
                runtime_dir: app_runtime_dir.display().to_string(),
                user_dir: user_dir.display().to_string(),
            });
        }
    }
    Ok(())
}

fn copy_dir_contents(src: &Path, dst: &Path) -> Result<(), UpdateError> {
    fs::create_dir_all(dst).map_err(|e| UpdateError::Io {
        path: dst.display().to_string(),
        message: e.to_string(),
    })?;
    for entry in fs::read_dir(src).map_err(|e| UpdateError::Io {
        path: src.display().to_string(),
        message: e.to_string(),
    })? {
        let entry = entry.map_err(|e| UpdateError::Io {
            path: src.display().to_string(),
            message: e.to_string(),
        })?;
        let s = entry.path();
        let d = dst.join(entry.file_name());
        let ft = entry.file_type().map_err(|e| UpdateError::Io {
            path: s.display().to_string(),
            message: e.to_string(),
        })?;
        if ft.is_dir() {
            copy_dir_contents(&s, &d)?;
        } else {
            fs::copy(&s, &d).map_err(|e| UpdateError::Io {
                path: d.display().to_string(),
                message: e.to_string(),
            })?;
        }
    }
    Ok(())
}

fn replace_dir_from_source(src: &Path, target: &Path) -> Result<(), UpdateError> {
    let parent = target.parent().ok_or_else(|| UpdateError::Io {
        path: target.display().to_string(),
        message: "runtime dir has no parent".into(),
    })?;
    fs::create_dir_all(parent).map_err(|e| UpdateError::Io {
        path: parent.display().to_string(),
        message: e.to_string(),
    })?;
    let temp_target = parent.join(format!(".runtime-swap-{}", Uuid::new_v4().simple()));
    copy_dir_contents(src, &temp_target)?;
    if target.exists() {
        fs::remove_dir_all(target).map_err(|e| {
            let _ = fs::remove_dir_all(&temp_target);
            UpdateError::Io {
                path: target.display().to_string(),
                message: e.to_string(),
            }
        })?;
    }
    fs::rename(&temp_target, target).map_err(|e| UpdateError::Io {
        path: target.display().to_string(),
        message: e.to_string(),
    })?;
    Ok(())
}

fn write_upgrade_state(staging_dir: &Path, state: &UpgradeStateRecord) -> Result<(), UpdateError> {
    fs::create_dir_all(staging_dir).map_err(|e| UpdateError::Io {
        path: staging_dir.display().to_string(),
        message: e.to_string(),
    })?;
    let path = staging_dir.join("upgrade-state.json");
    let tmp = staging_dir.join("upgrade-state.json.tmp");
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| UpdateError::SnapshotFailed(format!("serialize upgrade state: {e}")))?;
    {
        let mut f = File::create(&tmp).map_err(|e| UpdateError::Io {
            path: tmp.display().to_string(),
            message: e.to_string(),
        })?;
        f.write_all(&bytes).map_err(|e| UpdateError::Io {
            path: tmp.display().to_string(),
            message: e.to_string(),
        })?;
        f.sync_all().map_err(|e| UpdateError::Io {
            path: tmp.display().to_string(),
            message: e.to_string(),
        })?;
    }
    fs::rename(&tmp, &path).map_err(|e| UpdateError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    Ok(())
}

fn execute_synchronized_rollback(
    staging_dir: &Path,
    state: &mut UpgradeStateRecord,
    reason: &str,
    crash_fault: FaultInjection,
) -> Result<(), UpdateError> {
    state.phase = UpgradePhase::RollingBack;
    state.error_reason = Some(reason.to_string());
    state.updated_at = Utc::now().to_rfc3339();
    write_upgrade_state(staging_dir, state)?;

    if crash_fault == FaultInjection::CrashDuringRollbackBeforeRestore {
        return Err(UpdateError::SimulatedCrash(
            "simulated crash during rollback before runtime/DB restore".into(),
        ));
    }

    // Step 1: Restore N-1 runtime/binaries (when a runtime backup was taken).
    if !state.runtime_backup_path.as_os_str().is_empty()
        && state.runtime_backup_path.is_dir()
        && state.runtime_backup_path != state.app_runtime_dir
    {
        replace_dir_from_source(&state.runtime_backup_path, &state.app_runtime_dir)?;
    }

    if crash_fault == FaultInjection::CrashDuringRollbackAfterRuntimeRestore {
        return Err(UpdateError::SimulatedCrash(
            "simulated crash during rollback after runtime restore, before DB restore".into(),
        ));
    }

    // Step 2: Synchronously restore SQLite DB from pre-upgrade consistent snapshot.
    restore_sqlite_snapshot(&state.snapshot_meta, &state.db_path)?;

    // Verify any recorded journal files were never modified or deleted.
    if let Some(parent) = state.db_path.parent() {
        let j_dir = parent.join("journal");
        for (name, expected_sha) in &state.snapshot_meta.journal_file_sha256s {
            let jp = j_dir.join(name);
            let actual_sha = sha256_file(&jp)?;
            if actual_sha != *expected_sha {
                return Err(UpdateError::RollbackFailed(format!(
                    "journal file '{}' modified during upgrade/rollback",
                    jp.display()
                )));
            }
        }
    }

    state.phase = UpgradePhase::RolledBack;
    state.updated_at = Utc::now().to_rfc3339();
    write_upgrade_state(staging_dir, state)?;
    Ok(())
}

/// Applies an upgrade atomically with preflight checks (N-1 compatibility, path isolation,
/// disk space, file locks), pre-upgrade SQLite online backup snapshot, DB migration, and
/// synchronized runtime+DB rollback on failure.
pub fn apply_upgrade_with_probes<F>(
    req: &UpgradeRequest<'_>,
    disk_probe: &dyn DiskSpaceProbe,
    lock_checker: &dyn FileLockChecker,
    migrate_db: F,
) -> Result<UpgradeOutcome, UpdateError>
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    if req.active_run_count > 0 {
        return Err(UpdateError::ActiveRunsPresent(req.active_run_count));
    }
    ensure_runtime_dir_isolated_from_user_data(req.app_runtime_dir, req.protected_user_dirs)?;

    if !req.staged_new_runtime_dir.is_dir() {
        return Err(UpdateError::Io {
            path: req.staged_new_runtime_dir.display().to_string(),
            message: "staged new runtime directory does not exist".into(),
        });
    }

    // Verify source DB integrity & N-1 compatibility BEFORE modifying anything.
    verify_sqlite_integrity(req.db_path)?;
    let (current_schema_version, _) = crate::snapshot::read_sqlite_schema_versions(req.db_path)?;
    validate_n_minus_1_compatibility(
        req.current_app_version,
        current_schema_version,
        req.config_path,
        req.release,
        req.n_minus_1_policy,
    )?;

    // Disk space preflight.
    let available = match &req.fault {
        FaultInjection::InsufficientDiskSpace { available_bytes } => *available_bytes,
        _ => disk_probe.available_bytes(req.staging_dir)?,
    };
    if available < req.release.required_free_bytes {
        return Err(UpdateError::InsufficientDiskSpace {
            required_bytes: req.release.required_free_bytes,
            available_bytes: available,
        });
    }

    // File lock preflight (especially Windows sharing violations).
    if let FaultInjection::FileLocked { path } = &req.fault {
        return Err(UpdateError::FileLocked {
            path: path.display().to_string(),
            reason: "injected file lock conflict".into(),
        });
    }
    lock_checker.verify_unlocked(req.app_runtime_dir, req.db_path)?;

    // 1. Create consistent SQLite snapshot (via online backup API, including WAL frames).
    let snap_fault = match req.fault {
        FaultInjection::Snapshot(sf) => sf,
        _ => SnapshotFault::None,
    };
    let upgrade_id = format!("upg-{}", Uuid::new_v4().simple());
    let upg_dir = req.staging_dir.join(&upgrade_id);
    let snapshot_dir = upg_dir.join("snapshot");
    let snapshot_meta = create_consistent_sqlite_snapshot(
        req.db_path,
        &snapshot_dir,
        req.current_app_version,
        req.journal_dir,
        snap_fault,
    )?;

    // 2. Back up N-1 runtime directory.
    let runtime_backup_path = upg_dir.join("runtime-n-1");
    let mut state = UpgradeStateRecord {
        upgrade_id: upgrade_id.clone(),
        phase: UpgradePhase::BackingUpRuntime,
        from_version: req.current_app_version.to_string(),
        to_version: req.release.version.clone(),
        app_runtime_dir: req.app_runtime_dir.to_path_buf(),
        runtime_backup_path: runtime_backup_path.clone(),
        db_path: req.db_path.to_path_buf(),
        snapshot_meta: snapshot_meta.clone(),
        error_reason: None,
        updated_at: Utc::now().to_rfc3339(),
    };
    write_upgrade_state(req.staging_dir, &state)?;
    copy_dir_contents(req.app_runtime_dir, &runtime_backup_path)?;

    // 3. Replace app_runtime_dir with staged new runtime.
    state.phase = UpgradePhase::ReplacingRuntime;
    state.updated_at = Utc::now().to_rfc3339();
    write_upgrade_state(req.staging_dir, &state)?;

    let replace_res = if req.fault == FaultInjection::FailDuringRuntimeReplace {
        Err(UpdateError::Io {
            path: req.app_runtime_dir.display().to_string(),
            message: "injected failure during runtime replacement".into(),
        })
    } else {
        replace_dir_from_source(req.staged_new_runtime_dir, req.app_runtime_dir)
    };
    if let Err(err) = replace_res {
        let msg = err.to_string();
        execute_synchronized_rollback(req.staging_dir, &mut state, &msg, req.fault.clone())?;
        return Err(UpdateError::UpgradeRolledBack {
            reason: msg,
            phase: "replacing_runtime".into(),
        });
    }

    // 4. Run DB migration; on failure, roll back BOTH runtime AND DB synchronously.
    state.phase = UpgradePhase::MigratingDb;
    state.updated_at = Utc::now().to_rfc3339();
    write_upgrade_state(req.staging_dir, &state)?;

    let mig_res = if req.fault == FaultInjection::FailMidMigration {
        Err("injected failure mid-migration".to_string())
    } else {
        migrate_db(req.db_path).and_then(|()| {
            verify_sqlite_integrity(req.db_path)
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    };

    if let Err(err_msg) = mig_res {
        execute_synchronized_rollback(req.staging_dir, &mut state, &err_msg, req.fault.clone())?;
        return Err(UpdateError::UpgradeRolledBack {
            reason: err_msg,
            phase: "migrating_db".into(),
        });
    }

    state.phase = UpgradePhase::Completed;
    state.updated_at = Utc::now().to_rfc3339();
    write_upgrade_state(req.staging_dir, &state)?;

    Ok(UpgradeOutcome {
        upgrade_id,
        from_version: req.current_app_version.to_string(),
        to_version: req.release.version.clone(),
        snapshot_meta,
        final_phase: UpgradePhase::Completed,
    })
}

/// Recovers any interrupted upgrade or rollback on next startup (A13).
pub fn recover_pending_upgrade(staging_dir: &Path) -> Result<RecoveryOutcome, UpdateError> {
    let state_path = staging_dir.join("upgrade-state.json");
    if !state_path.is_file() {
        return Ok(RecoveryOutcome::NoPendingUpgrade);
    }
    let raw = fs::read_to_string(&state_path).map_err(|e| UpdateError::Io {
        path: state_path.display().to_string(),
        message: e.to_string(),
    })?;
    let mut state: UpgradeStateRecord = serde_json::from_str(&raw)
        .map_err(|e| UpdateError::RollbackFailed(format!("corrupted upgrade-state.json: {e}")))?;

    match state.phase {
        UpgradePhase::Completed | UpgradePhase::RolledBack | UpgradePhase::AbortedBeforeApply => {
            Ok(RecoveryOutcome::NoPendingUpgrade)
        }
        UpgradePhase::Snapshotted | UpgradePhase::BackingUpRuntime => {
            state.phase = UpgradePhase::AbortedBeforeApply;
            state.error_reason = Some("aborted incomplete pre-apply staging on startup".into());
            state.updated_at = Utc::now().to_rfc3339();
            write_upgrade_state(staging_dir, &state)?;
            Ok(RecoveryOutcome::CleanedBeforeApply {
                upgrade_id: state.upgrade_id,
            })
        }
        UpgradePhase::ReplacingRuntime | UpgradePhase::MigratingDb | UpgradePhase::RollingBack => {
            let reason = state
                .error_reason
                .clone()
                .unwrap_or_else(|| "recovering interrupted upgrade/rollback on startup".into());
            execute_synchronized_rollback(staging_dir, &mut state, &reason, FaultInjection::None)?;
            Ok(RecoveryOutcome::RolledBackToNMinus1 {
                upgrade_id: state.upgrade_id,
                from_version: state.from_version,
            })
        }
    }
}

/// First-launch DB migration guard (P1-34 / 01 §11):
/// Before opening/migrating an existing SQLite database on startup, checks whether the DB schema
/// version or recorded `app_version` differs from the running binary. If so, takes a WAL-consistent
/// SQLite online-backup snapshot (with `PRAGMA integrity_check` and journal SHA-256s), persists
/// `upgrade-state.json` (`MigratingDb`), runs `open_and_migrate`, and on any error synchronously
/// restores the database from the pre-migration snapshot.
pub fn run_pre_migration_snapshot_and_open<T, F>(
    db_path: &Path,
    journal_dir: Option<&Path>,
    staging_dir: &Path,
    current_app_version: &str,
    target_schema_version: u32,
    open_and_migrate: F,
) -> Result<(T, Option<SqliteSnapshotMetadata>), UpdateError>
where
    F: FnOnce() -> Result<T, String>,
{
    if !db_path.is_file() {
        let out = open_and_migrate().map_err(UpdateError::SnapshotFailed)?;
        return Ok((out, None));
    }

    verify_sqlite_integrity(db_path)?;
    let (db_schema_version, _) = read_sqlite_schema_versions(db_path)?;
    let prev_app_version = read_sqlite_app_version(db_path)?;

    let needs_snapshot = db_schema_version != target_schema_version
        || prev_app_version.as_deref() != Some(current_app_version);

    if !needs_snapshot {
        let out = open_and_migrate().map_err(UpdateError::SnapshotFailed)?;
        return Ok((out, None));
    }

    let from_ver = prev_app_version
        .clone()
        .unwrap_or_else(|| format!("schema-v{db_schema_version}"));
    let upgrade_id = format!("firstlaunch-{}", Uuid::new_v4().simple());
    let upg_dir = staging_dir.join(&upgrade_id);
    let snapshot_dir = upg_dir.join("snapshot");
    let snapshot_meta = create_consistent_sqlite_snapshot(
        db_path,
        &snapshot_dir,
        &from_ver,
        journal_dir,
        SnapshotFault::None,
    )?;

    let mut state = UpgradeStateRecord {
        upgrade_id,
        phase: UpgradePhase::MigratingDb,
        from_version: from_ver,
        to_version: current_app_version.to_string(),
        app_runtime_dir: PathBuf::new(),
        runtime_backup_path: PathBuf::new(),
        db_path: db_path.to_path_buf(),
        snapshot_meta: snapshot_meta.clone(),
        error_reason: None,
        updated_at: Utc::now().to_rfc3339(),
    };
    write_upgrade_state(staging_dir, &state)?;

    match open_and_migrate() {
        Ok(val) => {
            if let Err(err) = verify_sqlite_integrity(db_path) {
                // Release the newly opened DB handle before rollback removes WAL/SHM and renames over db_path (Windows sharing lock).
                drop(val);
                let msg = err.to_string();
                execute_synchronized_rollback(staging_dir, &mut state, &msg, FaultInjection::None)?;
                return Err(UpdateError::UpgradeRolledBack {
                    phase: "first_launch_post_migration_integrity".into(),
                    reason: msg,
                });
            }
            state.phase = UpgradePhase::Completed;
            state.updated_at = Utc::now().to_rfc3339();
            write_upgrade_state(staging_dir, &state)?;
            Ok((val, Some(snapshot_meta)))
        }
        Err(err_msg) => {
            execute_synchronized_rollback(staging_dir, &mut state, &err_msg, FaultInjection::None)?;
            Err(UpdateError::UpgradeRolledBack {
                phase: "first_launch_migrating_db".into(),
                reason: err_msg,
            })
        }
    }
}

/// Verifies a downloaded release artifact's platform, exact byte size, and SHA-256 digest
/// without requiring the entire payload to be buffered in memory (P1-34, P2-108).
pub fn verify_downloaded_release_metadata(
    spec: &ReleaseArtifactSpec,
    expected_platform: &str,
    actual_size_bytes: u64,
    actual_sha256: &str,
) -> Result<(), UpdateError> {
    if spec.platform != expected_platform {
        return Err(UpdateError::IncompatibleUpgrade {
            reason: format!(
                "release artifact platform mismatch: expected '{expected_platform}', got '{}'",
                spec.platform
            ),
        });
    }
    if spec.size_bytes == 0 || actual_size_bytes != spec.size_bytes {
        return Err(UpdateError::ManifestInvalid(format!(
            "release artifact size mismatch for '{}': expected {} bytes, got {} bytes",
            spec.filename, spec.size_bytes, actual_size_bytes
        )));
    }
    if !actual_sha256.eq_ignore_ascii_case(&spec.sha256) {
        return Err(UpdateError::ManifestInvalid(format!(
            "release artifact sha256 mismatch for '{}': expected {}, got {actual_sha256}",
            spec.filename, spec.sha256
        )));
    }
    Ok(())
}

/// Verifies a downloaded release payload against expected platform, exact byte size, and SHA-256 (01 §11, P1-34).
pub fn verify_downloaded_release_artifact(
    spec: &ReleaseArtifactSpec,
    expected_platform: &str,
    bytes: &[u8],
) -> Result<(), UpdateError> {
    let actual_sha = hex::encode(Sha256::digest(bytes));
    verify_downloaded_release_metadata(spec, expected_platform, bytes.len() as u64, &actual_sha)
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    buf.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    buf.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn validate_safe_zip_relpath(raw: &str) -> Result<PathBuf, UpdateError> {
    if raw.contains('\0') {
        return Err(UpdateError::ManifestInvalid(
            "archive entry path contains NUL byte".into(),
        ));
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(UpdateError::ManifestInvalid(format!(
            "archive contains disallowed absolute path '{raw}'"
        )));
    }
    if normalized.len() >= 2 && normalized.as_bytes()[1] == b':' {
        return Err(UpdateError::ManifestInvalid(format!(
            "archive contains disallowed drive prefix '{raw}'"
        )));
    }
    let mut out = PathBuf::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(UpdateError::ManifestInvalid(format!(
                "archive contains disallowed path traversal '{raw}'"
            )));
        }
        out.push(seg);
    }
    if out.as_os_str().is_empty() {
        return Err(UpdateError::ManifestInvalid(format!(
            "archive contains empty path '{raw}'"
        )));
    }
    Ok(out)
}

/// Safely extracts a ZIP archive into `dest_dir`, rejecting path traversal (`..`), absolute/drive
/// paths, Unix symlinks, compression bombs, and CRC-32 mismatches.
pub fn extract_zip_archive_safely(
    bytes: &[u8],
    dest_dir: &Path,
    max_entries: usize,
    max_uncompressed_bytes: usize,
    max_compression_ratio: usize,
) -> Result<Vec<String>, UpdateError> {
    let min_start = bytes.len().saturating_sub(65557);
    let mut eocd_off = None;
    if bytes.len() >= 22 {
        let mut i = bytes.len() - 22;
        loop {
            if read_u32_le(bytes, i) == Some(0x06054b50) {
                eocd_off = Some(i);
                break;
            }
            if i == min_start {
                break;
            }
            i -= 1;
        }
    }
    let eocd = eocd_off.ok_or_else(|| {
        UpdateError::ManifestInvalid("invalid ZIP archive: EOCD header not found".into())
    })?;
    let total_entries = read_u16_le(bytes, eocd + 10).unwrap_or(0) as usize;
    let cd_size = read_u32_le(bytes, eocd + 12).unwrap_or(0) as usize;
    let cd_offset = read_u32_le(bytes, eocd + 16).unwrap_or(0) as usize;
    if total_entries > max_entries {
        return Err(UpdateError::ManifestInvalid(format!(
            "ZIP entry count {total_entries} exceeds limit {max_entries}"
        )));
    }
    if cd_offset.saturating_add(cd_size) > bytes.len() {
        return Err(UpdateError::ManifestInvalid(
            "invalid ZIP archive: central directory out of bounds".into(),
        ));
    }

    fs::create_dir_all(dest_dir).map_err(|e| UpdateError::Io {
        path: dest_dir.display().to_string(),
        message: e.to_string(),
    })?;
    let mut extracted = Vec::new();
    let mut total_uncompressed: usize = 0;
    let mut pos = cd_offset;

    for _ in 0..total_entries {
        if read_u32_le(bytes, pos) != Some(0x02014b50) {
            return Err(UpdateError::ManifestInvalid(
                "invalid ZIP central directory entry header".into(),
            ));
        }
        let method = read_u16_le(bytes, pos + 10).unwrap_or(0);
        let crc_expected = read_u32_le(bytes, pos + 16).unwrap_or(0);
        let comp_size = read_u32_le(bytes, pos + 20).unwrap_or(0) as usize;
        let uncomp_size = read_u32_le(bytes, pos + 24).unwrap_or(0) as usize;
        let fname_len = read_u16_le(bytes, pos + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(bytes, pos + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(bytes, pos + 32).unwrap_or(0) as usize;
        let external_attr = read_u32_le(bytes, pos + 38).unwrap_or(0);
        let local_off = read_u32_le(bytes, pos + 42).unwrap_or(0) as usize;

        let name_start = pos + 46;
        let name_end = name_start + fname_len;
        let name_bytes = bytes.get(name_start..name_end).ok_or_else(|| {
            UpdateError::ManifestInvalid("ZIP entry filename out of bounds".into())
        })?;
        let raw_name = String::from_utf8_lossy(name_bytes).to_string();
        pos = name_end + extra_len + comment_len;

        let unix_mode = (external_attr >> 16) & 0o170000;
        if unix_mode == 0o120000 {
            return Err(UpdateError::ManifestInvalid(format!(
                "ZIP symlink entry forbidden: '{raw_name}'"
            )));
        }

        if raw_name.ends_with('/') {
            let rel = validate_safe_zip_relpath(raw_name.trim_end_matches('/'))?;
            let dir_path = dest_dir.join(rel);
            fs::create_dir_all(&dir_path).map_err(|e| UpdateError::Io {
                path: dir_path.display().to_string(),
                message: e.to_string(),
            })?;
            continue;
        }

        let rel = validate_safe_zip_relpath(&raw_name)?;
        if uncomp_size > max_uncompressed_bytes
            || total_uncompressed.saturating_add(uncomp_size) > max_uncompressed_bytes
        {
            return Err(UpdateError::ManifestInvalid(format!(
                "ZIP decompressed size exceeds limit ({max_uncompressed_bytes} bytes)"
            )));
        }
        if comp_size > 0 && uncomp_size / comp_size > max_compression_ratio {
            return Err(UpdateError::ManifestInvalid(format!(
                "ZIP compression ratio exceeds {max_compression_ratio}x for '{raw_name}'"
            )));
        }

        if read_u32_le(bytes, local_off) != Some(0x04034b50) {
            return Err(UpdateError::ManifestInvalid(format!(
                "invalid ZIP local file header for '{raw_name}'"
            )));
        }
        let l_fname_len = read_u16_le(bytes, local_off + 26).unwrap_or(0) as usize;
        let l_extra_len = read_u16_le(bytes, local_off + 28).unwrap_or(0) as usize;
        let data_start = local_off + 30 + l_fname_len + l_extra_len;
        let data_end = data_start + comp_size;
        let comp_slice = bytes.get(data_start..data_end).ok_or_else(|| {
            UpdateError::ManifestInvalid(format!("ZIP payload out of bounds for '{raw_name}'"))
        })?;

        let decompressed = match method {
            0 => comp_slice.to_vec(),
            8 => {
                let mut decoder =
                    DeflateDecoder::new(comp_slice).take((max_uncompressed_bytes + 1) as u64);
                let mut buf = Vec::new();
                decoder.read_to_end(&mut buf).map_err(|e| {
                    UpdateError::ManifestInvalid(format!(
                        "ZIP deflate failed for '{raw_name}': {e}"
                    ))
                })?;
                if buf.len() > max_uncompressed_bytes {
                    return Err(UpdateError::ManifestInvalid(
                        "ZIP actual decompressed stream exceeds limit".into(),
                    ));
                }
                buf
            }
            other => {
                return Err(UpdateError::ManifestInvalid(format!(
                    "unsupported ZIP compression method {other} for '{raw_name}'"
                )));
            }
        };

        total_uncompressed = total_uncompressed.saturating_add(decompressed.len());
        if total_uncompressed > max_uncompressed_bytes {
            return Err(UpdateError::ManifestInvalid(format!(
                "ZIP total decompressed size exceeds limit ({max_uncompressed_bytes} bytes)"
            )));
        }
        let mut crc = crc32fast::Hasher::new();
        crc.update(&decompressed);
        if crc.finalize() != crc_expected {
            return Err(UpdateError::ManifestInvalid(format!(
                "ZIP CRC-32 mismatch for '{raw_name}'"
            )));
        }

        let target_path = dest_dir.join(&rel);
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent).map_err(|e| UpdateError::Io {
                path: parent.display().to_string(),
                message: e.to_string(),
            })?;
        }
        fs::write(&target_path, &decompressed).map_err(|e| UpdateError::Io {
            path: target_path.display().to_string(),
            message: e.to_string(),
        })?;
        extracted.push(rel.to_string_lossy().replace('\\', "/"));
    }

    Ok(extracted)
}
