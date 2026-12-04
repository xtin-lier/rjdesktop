//! Workspace binding, `.rjdesktop/owner.json`, and authorized project directory management.

use rj_auth::AuthorizedProject;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

pub const OWNER_SCHEMA_VERSION: u32 = 1;
pub const LOCAL_BINDING_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum WorkspaceError {
    #[error("workspace owner mismatch: expected account {expected}, found {actual}")]
    OwnerMismatch { expected: String, actual: String },
    #[error("workspace directory ownership is unknown (non-empty directory without owner.json); refusing automatic claim")]
    UnknownOwnership,
    #[error("corrupted owner.json: {0}")]
    CorruptedOwner(String),
    #[error("workspace not bound")]
    NotBound,
    #[error("invalid workspace path: {0}")]
    InvalidPath(String),
    #[error("network paths are not allowed as workspace root: {0}")]
    NetworkPathNotAllowed(String),
    #[error("workspace path is not writable: {0}")]
    NotWritable(String),
    #[error("project {0} is not in the authorized project list")]
    UnauthorizedProject(String),
    #[error("invalid identifier for path segment: {0}")]
    InvalidIdentifier(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceOwner {
    pub schema_version: u32,
    pub account_id: String,
    pub bound_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceBinding {
    pub root_path: PathBuf,
    pub owner: WorkspaceOwner,
    pub account_state_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalProjectMetadata {
    pub project_id: String,
    pub name: String,
    pub account_id: String,
    pub local_binding_version: u32,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalProjectDir {
    pub project_id: String,
    pub name: String,
    pub project_dir: PathBuf,
    pub materials_dir: PathBuf,
    pub artifacts_dir: PathBuf,
    pub tasks_dir: PathBuf,
    pub knowledge_cache_dir: PathBuf,
}

pub trait WorkspaceManager: Send + Sync {
    fn bind_or_open(
        &self,
        root: &Path,
        account_id: &str,
    ) -> Result<WorkspaceBinding, WorkspaceError>;
    fn verify_owner(&self, expected_account_id: &str) -> Result<WorkspaceBinding, WorkspaceError>;
}

/// Default filesystem-backed workspace manager.
#[derive(Debug, Default)]
pub struct LocalWorkspaceManager {
    current: std::sync::RwLock<Option<WorkspaceBinding>>,
}

impl LocalWorkspaceManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn current_binding(&self) -> Result<WorkspaceBinding, WorkspaceError> {
        let guard = self
            .current
            .read()
            .map_err(|_| WorkspaceError::InvalidPath("workspace lock poisoned".into()))?;
        guard.clone().ok_or(WorkspaceError::NotBound)
    }

    pub fn clear_binding(&self) {
        if let Ok(mut guard) = self.current.write() {
            *guard = None;
        }
    }

    /// Initialize or open an authorized project directory inside the bound workspace.
    /// Does NOT create `repos/` or clone until entering Dev/Ops mode (01 §2, §6).
    pub fn open_authorized_project(
        &self,
        expected_account_id: &str,
        authorized_projects: &[AuthorizedProject],
        project_id: &str,
    ) -> Result<LocalProjectDir, WorkspaceError> {
        let binding = self.verify_owner(expected_account_id)?;
        let project = authorized_projects
            .iter()
            .find(|p| p.project_id == project_id)
            .ok_or_else(|| WorkspaceError::UnauthorizedProject(project_id.to_string()))?;

        validate_safe_id(&project.project_id)?;

        let projects_root = binding.root_path.join("projects");
        fs::create_dir_all(&projects_root)?;

        let project_dir =
            resolve_or_create_project_dir(&projects_root, &project.project_id, &project.name)?;
        let materials_dir = project_dir.join("materials");
        let artifacts_dir = project_dir.join("artifacts");
        let tasks_dir = project_dir.join("tasks");
        let knowledge_cache_dir = project_dir.join("knowledge-cache");

        fs::create_dir_all(&materials_dir)?;
        fs::create_dir_all(&artifacts_dir)?;
        fs::create_dir_all(&tasks_dir)?;
        fs::create_dir_all(&knowledge_cache_dir)?;

        let meta = LocalProjectMetadata {
            project_id: project.project_id.clone(),
            name: project.name.clone(),
            account_id: expected_account_id.to_string(),
            local_binding_version: LOCAL_BINDING_VERSION,
            updated_at: chrono::Utc::now().to_rfc3339(),
        };
        atomic_write_json(&project_dir.join("project.json"), &meta)?;

        Ok(LocalProjectDir {
            project_id: project.project_id.clone(),
            name: project.name.clone(),
            project_dir,
            materials_dir,
            artifacts_dir,
            tasks_dir,
            knowledge_cache_dir,
        })
    }
}

impl WorkspaceManager for LocalWorkspaceManager {
    fn bind_or_open(
        &self,
        root: &Path,
        account_id: &str,
    ) -> Result<WorkspaceBinding, WorkspaceError> {
        validate_safe_id(account_id)?;
        let canonical = normalize_and_check_writable(root)?;

        let rj_dir = canonical.join(".rjdesktop");
        let owner_path = rj_dir.join("owner.json");

        let owner = if owner_path.exists() {
            let raw = fs::read_to_string(&owner_path)?;
            let parsed: WorkspaceOwner = serde_json::from_str(&raw)
                .map_err(|e| WorkspaceError::CorruptedOwner(e.to_string()))?;
            if parsed.account_id != account_id {
                return Err(WorkspaceError::OwnerMismatch {
                    expected: account_id.to_string(),
                    actual: parsed.account_id,
                });
            }
            parsed
        } else {
            // Refuse to automatically claim non-empty directories without owner.json (01 §2).
            if !is_directory_claimable(&canonical)? {
                return Err(WorkspaceError::UnknownOwnership);
            }
            fs::create_dir_all(&rj_dir)?;
            let new_owner = WorkspaceOwner {
                schema_version: OWNER_SCHEMA_VERSION,
                account_id: account_id.to_string(),
                bound_at: chrono::Utc::now().to_rfc3339(),
            };
            atomic_write_json(&owner_path, &new_owner)?;
            new_owner
        };

        let account_state_dir = rj_dir.join(account_id);
        fs::create_dir_all(&account_state_dir)?;
        fs::create_dir_all(canonical.join("projects"))?;

        let binding = WorkspaceBinding {
            root_path: canonical,
            owner,
            account_state_dir,
        };

        let mut guard = self
            .current
            .write()
            .map_err(|_| WorkspaceError::InvalidPath("workspace lock poisoned".into()))?;
        *guard = Some(binding.clone());

        Ok(binding)
    }

    fn verify_owner(&self, expected_account_id: &str) -> Result<WorkspaceBinding, WorkspaceError> {
        let binding = self.current_binding()?;
        let owner_path = binding.root_path.join(".rjdesktop").join("owner.json");
        if !owner_path.exists() {
            return Err(WorkspaceError::NotBound);
        }
        let raw = fs::read_to_string(&owner_path)?;
        let owner: WorkspaceOwner = serde_json::from_str(&raw)
            .map_err(|e| WorkspaceError::CorruptedOwner(e.to_string()))?;
        if owner.account_id != expected_account_id {
            return Err(WorkspaceError::OwnerMismatch {
                expected: expected_account_id.to_string(),
                actual: owner.account_id,
            });
        }
        Ok(binding)
    }
}

fn strip_windows_verbatim_drive_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            let bytes = s.as_bytes();
            if bytes.starts_with(br"\\?\")
                && bytes.len() >= 6
                && bytes[4].is_ascii_alphabetic()
                && bytes[5] == b':'
            {
                return PathBuf::from(&s[4..]);
            }
        }
    }
    path
}

fn is_network_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw.starts_with(r"\\?\UNC\") || (raw.starts_with(r"\\") && !raw.starts_with(r"\\?\"))
}

fn normalize_and_check_writable(root: &Path) -> Result<PathBuf, WorkspaceError> {
    if is_network_path(root) {
        return Err(WorkspaceError::NetworkPathNotAllowed(
            root.display().to_string(),
        ));
    }
    if !root.exists() {
        return Err(WorkspaceError::InvalidPath(format!(
            "directory does not exist: {}",
            root.display()
        )));
    }
    if !root.is_dir() {
        return Err(WorkspaceError::InvalidPath(format!(
            "path is not a directory: {}",
            root.display()
        )));
    }

    let canonical = fs::canonicalize(root)?;
    if is_network_path(&canonical) {
        return Err(WorkspaceError::NetworkPathNotAllowed(
            canonical.display().to_string(),
        ));
    }
    let canonical = strip_windows_verbatim_drive_prefix(canonical);

    // Probe write permission
    let probe = canonical.join(format!(".rjdesktop-probe-{}", Uuid::new_v4()));
    let mut f = File::create(&probe).map_err(|e| WorkspaceError::NotWritable(e.to_string()))?;
    f.write_all(b"probe")
        .and_then(|_| f.sync_all())
        .map_err(|e| WorkspaceError::NotWritable(e.to_string()))?;
    drop(f);
    let _ = fs::remove_file(&probe);

    Ok(canonical)
}

fn is_directory_claimable(dir: &Path) -> Result<bool, WorkspaceError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        // Ignore macOS Finder metadata if present
        if name_str == ".DS_Store" {
            continue;
        }
        return Ok(false);
    }
    Ok(true)
}

fn validate_safe_id(id: &str) -> Result<(), WorkspaceError> {
    if id.is_empty()
        || id.contains('/')
        || id.contains('\\')
        || id.contains("..")
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(WorkspaceError::InvalidIdentifier(id.to_string()));
    }
    Ok(())
}

fn slugify(name: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "project".to_string()
    } else {
        trimmed
    }
}

fn resolve_or_create_project_dir(
    projects_root: &Path,
    project_id: &str,
    name: &str,
) -> Result<PathBuf, WorkspaceError> {
    let prefix = format!("{project_id}-");
    if projects_root.exists() {
        for entry in fs::read_dir(projects_root)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                if let Some(fname) = path.file_name().and_then(|s| s.to_str()) {
                    if fname == project_id || fname.starts_with(&prefix) {
                        return Ok(path);
                    }
                }
            }
        }
    }
    let dir_name = format!("{project_id}-{}", slugify(name));
    let target = projects_root.join(dir_name);
    fs::create_dir_all(&target)?;
    Ok(target)
}

fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), WorkspaceError> {
    let parent = path
        .parent()
        .ok_or_else(|| WorkspaceError::InvalidPath("missing parent directory".into()))?;
    let tmp = parent.join(format!(".tmp-{}.json", Uuid::new_v4()));
    let bytes =
        serde_json::to_vec_pretty(value).map_err(|e| WorkspaceError::InvalidPath(e.to_string()))?;
    {
        let mut f = File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rj-ws-test-{name}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_project(id: &str, name: &str) -> AuthorizedProject {
        AuthorizedProject {
            project_id: id.into(),
            name: name.into(),
            capabilities: vec!["knowledge.search".into()],
            approval_mode_ceiling: "auto".into(),
            external_network_enabled: false,
            gitlab_instance_id: None,
            canonical_repo_https_url: None,
        }
    }

    #[test]
    fn bind_writes_owner_json_and_blocks_other_account() {
        let root = temp_dir("owner");
        let mgr = LocalWorkspaceManager::new();

        let binding = mgr.bind_or_open(&root, "acc-demo-1").unwrap();
        assert!(binding.root_path.join(".rjdesktop/owner.json").exists());
        assert!(binding.account_state_dir.exists());

        // Same account succeeds
        let mgr2 = LocalWorkspaceManager::new();
        assert!(mgr2.bind_or_open(&root, "acc-demo-1").is_ok());

        // Different account is rejected
        let err = mgr2.bind_or_open(&root, "acc-demo-2").unwrap_err();
        assert!(matches!(err, WorkspaceError::OwnerMismatch { .. }));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn non_empty_directory_without_owner_is_rejected() {
        let root = temp_dir("unknown");
        fs::write(root.join("stray-file.txt"), b"data").unwrap();

        let mgr = LocalWorkspaceManager::new();
        let err = mgr.bind_or_open(&root, "acc-demo-1").unwrap_err();
        assert!(matches!(err, WorkspaceError::UnknownOwnership));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn authorized_project_creates_subdirs_without_repos_and_blocks_forged_id() {
        let root = temp_dir("proj");
        let mgr = LocalWorkspaceManager::new();
        mgr.bind_or_open(&root, "acc-demo-1").unwrap();

        let authorized = vec![sample_project("proj-demo-1", "Demo Project")];
        let local = mgr
            .open_authorized_project("acc-demo-1", &authorized, "proj-demo-1")
            .unwrap();

        assert!(local.project_dir.join("project.json").exists());
        assert!(local.materials_dir.exists());
        assert!(local.artifacts_dir.exists());
        assert!(local.tasks_dir.exists());
        assert!(local.knowledge_cache_dir.exists());
        assert!(!local.project_dir.join("repos").exists());

        // Forged project ID must be rejected
        let err = mgr
            .open_authorized_project("acc-demo-1", &authorized, "proj-forged-999")
            .unwrap_err();
        assert!(matches!(err, WorkspaceError::UnauthorizedProject(_)));

        let _ = fs::remove_dir_all(&root);
    }
}
