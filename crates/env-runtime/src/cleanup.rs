use crate::error::EnvRuntimeError;
use crate::layout::remove_dir_if_exists;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Process liveness state reported by `RunProcessProbe` during orphan cleanup.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RunProcessStatus {
    Exited,
    StillAlive,
    Unknown,
}

/// Abstracts OS process inspection so `cleanup_orphan_run_dirs` never force-deletes
/// directories whose associated processes might still be running.
pub trait RunProcessProbe: Send + Sync {
    fn probe_run_dir(&self, dir_name: &str, dir_path: &Path) -> RunProcessStatus;
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrphanCleanupReport {
    pub removed: Vec<PathBuf>,
    pub preserved_active: Vec<PathBuf>,
    pub preserved_with_warning: Vec<OrphanWarning>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrphanWarning {
    pub path: PathBuf,
    pub dir_name: String,
    pub status: RunProcessStatus,
    pub reason: String,
}

/// Scans `runs_root` and `short_tmp_base` for orphan directories not belonging to `active_ids`.
///
/// Per 06 §15.1:
/// - Active Run directories are always preserved.
/// - Non-active directories are removed ONLY when `probe` confirms `RunProcessStatus::Exited`.
/// - If process status is `StillAlive` or `Unknown`, the directory is preserved with a warning.
pub fn cleanup_orphan_run_dirs(
    runs_root: &Path,
    short_tmp_base: &Path,
    active_run_ids: &HashSet<String>,
    active_short_ids: &HashSet<String>,
    probe: &dyn RunProcessProbe,
) -> Result<OrphanCleanupReport, EnvRuntimeError> {
    let mut report = OrphanCleanupReport::default();

    scan_dir(runs_root, active_run_ids, probe, &mut report)?;
    scan_dir(short_tmp_base, active_short_ids, probe, &mut report)?;

    Ok(report)
}

fn scan_dir(
    root: &Path,
    active_ids: &HashSet<String>,
    probe: &dyn RunProcessProbe,
    report: &mut OrphanCleanupReport,
) -> Result<(), EnvRuntimeError> {
    if !root.is_dir() {
        return Ok(());
    }

    let entries = fs::read_dir(root).map_err(|source| EnvRuntimeError::Io {
        path: root.to_path_buf(),
        source,
    })?;

    for entry_res in entries {
        let entry = entry_res.map_err(|source| EnvRuntimeError::Io {
            path: root.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|source| EnvRuntimeError::Io {
            path: path.clone(),
            source,
        })?;
        if !file_type.is_dir() {
            continue;
        }

        let dir_name = entry.file_name().to_string_lossy().into_owned();
        if active_ids.contains(&dir_name) {
            report.preserved_active.push(path);
            continue;
        }

        match probe.probe_run_dir(&dir_name, &path) {
            RunProcessStatus::Exited => {
                remove_dir_if_exists(&path)?;
                report.removed.push(path);
            }
            status @ (RunProcessStatus::StillAlive | RunProcessStatus::Unknown) => {
                let reason = match status {
                    RunProcessStatus::StillAlive => {
                        "associated process is still alive; refusing to delete".to_string()
                    }
                    RunProcessStatus::Unknown => {
                        "cannot confirm process exit status; preserving orphan directory"
                            .to_string()
                    }
                    RunProcessStatus::Exited => unreachable!(),
                };
                report.preserved_with_warning.push(OrphanWarning {
                    path,
                    dir_name,
                    status,
                    reason,
                });
            }
        }
    }

    Ok(())
}
