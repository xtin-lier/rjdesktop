use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rj_approval::{ApprovalAction, ApprovalService, HumanActionConfirmation};
use rj_run_supervisor::{
    read_process_start_time, verify_pid_lineage_to_anchor, LocalRunSupervisor, ProcessStopResult,
    RunSupervisor, SupervisedProcess,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::config::{preflight_check_repo_git_config, verify_git_version, ManagedGitHardening};
use crate::credentials::{
    GitLabCredentialManager, GitLabTokenStatus, LocalDeleteOutcome, SecretString,
};
use crate::error::ManagedGitError;
use crate::ipc::{
    constant_time_eq, verify_controlled_askpass_executable, write_restricted_nonce_file,
};
use crate::lock::RepoFileLock;

pub const DEFAULT_GRANT_TTL_SECS: i64 = 60;
pub const ALLOWED_GIT_INTERMEDIATE_BINARIES: &[&str] =
    &["git-remote-https", "git-remote-http", "git"];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryAction {
    Checkout,
    Write,
}

impl RepositoryAction {
    pub fn required_capability(self) -> &'static str {
        match self {
            Self::Checkout => "repository.checkout",
            Self::Write => "repository.write",
        }
    }
}

/// Short-lived repository authorization grant (01 §6, §10, A05).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepositoryCheckoutGrant {
    pub grant_id: String,
    pub account_id: String,
    pub project_id: String,
    pub run_id: String,
    pub gitlab_instance_id: String,
    pub canonical_repo_https_url: String,
    pub ref_name: String,
    pub action: RepositoryAction,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ManagedGitAuditKind {
    GrantAuthorized,
    AskpassAllow,
    AskpassRejected,
    PreflightRejected,
    RedirectOrDowngradeBlocked,
    CredentialInvalidated,
    CredentialRevoked,
    WorktreeCreated,
    CheckpointCommitted,
    CheckpointIntegrated,
    PushCompleted,
    StopOutcomeUnknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManagedGitAuditEvent {
    pub event_id: String,
    pub timestamp: DateTime<Utc>,
    pub kind: ManagedGitAuditKind,
    pub account_id: String,
    pub project_id: Option<String>,
    pub run_id: Option<String>,
    pub gitlab_instance_id: Option<String>,
    pub peer_pid: Option<u32>,
    pub detail: String,
}

struct ActiveGrantState {
    grant: RepositoryCheckoutGrant,
    one_time_nonce: String,
    nonce_file: PathBuf,
    ipc_endpoint: String,
    consumed: bool,
    revoked: bool,
    managed_git_pid: Option<u32>,
    managed_git_start_time: Option<String>,
    run_registered_in_supervisor: bool,
    standalone_process: Arc<Mutex<Option<SupervisedProcess>>>,
    stop_signal: Arc<AtomicBool>,
}

/// Resolves the compiled native `rj-git-askpass` binary adjacent to the current executable
/// or in Cargo `target/{debug,release}`.
pub fn resolve_default_askpass_binary() -> PathBuf {
    resolve_sibling_binary("rj-git-askpass")
}

/// Resolves the compiled native `rj-git-deny` binary adjacent to the current executable
/// or in Cargo `target/{debug,release}`.
pub fn resolve_default_deny_binary() -> PathBuf {
    resolve_sibling_binary("rj-git-deny")
}

fn resolve_sibling_binary(base: &str) -> PathBuf {
    let exe_name = if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    };
    if let Ok(cur) = std::env::current_exe() {
        for anc in cur.ancestors().skip(1).take(7) {
            for cand in [
                anc.join(&exe_name),
                anc.join("debug").join(&exe_name),
                anc.join("release").join(&exe_name),
                anc.join("target/debug").join(&exe_name),
            ] {
                if cand.is_file() {
                    return cand;
                }
            }
        }
    }
    PathBuf::from(exe_name)
}

#[derive(Debug, Clone)]
pub struct CheckoutOrFetchRequest {
    pub grant: RepositoryCheckoutGrant,
    pub granted_capabilities: BTreeSet<String>,
    pub repo_dir: PathBuf,
    pub lock_path: PathBuf,
    pub task_id: String,
    pub allow_approved_submodules: bool,
}

#[derive(Debug, Clone)]
pub struct WorktreeCreateRequest {
    pub task_id: String,
    pub run_id: String,
    pub repo_dir: PathBuf,
    pub lock_path: PathBuf,
    pub worktree_dir: PathBuf,
    pub expected_commit_hash: String,
    pub expected_tree_hash: Option<String>,
    pub allow_approved_submodules: bool,
}

#[derive(Debug, Clone)]
pub struct PushRequest {
    pub grant: RepositoryCheckoutGrant,
    pub granted_capabilities: BTreeSet<String>,
    pub repo_dir: PathBuf,
    pub lock_path: PathBuf,
    pub task_id: String,
    pub local_ref: String,
    pub remote_branch: String,
    pub human_confirmation: Option<HumanActionConfirmation>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorktreeCheckpointCommit {
    pub head_commit_sha: String,
    pub tree_hash: String,
    pub diff_patch: String,
    pub diff_sha256: String,
    pub changed_files: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct GitRunOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub managed_git_pid: u32,
}

/// Manages controlled Git operations, OS-backed credentials, single-use `GIT_ASKPASS` IPC,
/// multi-hop lineage checks, pre-flight config sanitization, and OS file locks (01 §6, A05).
pub struct ManagedGitService {
    credentials: Arc<GitLabCredentialManager>,
    supervisor: Arc<LocalRunSupervisor>,
    approval_service: Option<Arc<ApprovalService>>,
    git_binary: RwLock<Option<PathBuf>>,
    askpass_binary: PathBuf,
    deny_binary: PathBuf,
    ipc_base_dir: PathBuf,
    require_code_signature: bool,
    extra_ssl_cainfo: RwLock<Option<PathBuf>>,
    active_grants: Arc<Mutex<BTreeMap<String, Arc<Mutex<ActiveGrantState>>>>>,
    audit_events: Arc<Mutex<Vec<ManagedGitAuditEvent>>>,
}

impl ManagedGitService {
    pub fn new(
        credentials: Arc<GitLabCredentialManager>,
        supervisor: Arc<LocalRunSupervisor>,
        approval_service: Option<Arc<ApprovalService>>,
        askpass_binary: PathBuf,
        deny_binary: PathBuf,
        ipc_base_dir: PathBuf,
    ) -> Self {
        Self {
            credentials,
            supervisor,
            approval_service,
            git_binary: RwLock::new(None),
            askpass_binary,
            deny_binary,
            ipc_base_dir,
            require_code_signature: false,
            extra_ssl_cainfo: RwLock::new(None),
            active_grants: Arc::new(Mutex::new(BTreeMap::new())),
            audit_events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn with_git_binary(self, git_binary: PathBuf) -> Self {
        self.set_git_binary(Some(git_binary));
        self
    }

    pub fn set_git_binary(&self, git_binary: Option<PathBuf>) {
        if let Ok(mut g) = self.git_binary.write() {
            *g = git_binary;
        }
    }

    /// Resolves the strictly bundled Git binary path (never falls back to global `PATH`, P1-35).
    pub fn resolve_git_binary(&self) -> Result<PathBuf, ManagedGitError> {
        let guard = self.git_binary.read().map_err(|_| {
            ManagedGitError::BundledGitMissing("git_binary lock poisoned".to_string())
        })?;
        let Some(ref path) = *guard else {
            return Err(ManagedGitError::BundledGitMissing(
                "未配置随包 Git 可执行文件路径（禁止回退系统 PATH）".to_string(),
            ));
        };
        if !path.is_absolute() {
            return Err(ManagedGitError::BundledGitMissing(format!(
                "受管 Git 禁止使用相对路径 '{}'（防止静默走系统 PATH）",
                path.display()
            )));
        }
        if !path.is_file() {
            return Err(ManagedGitError::BundledGitMissing(format!(
                "随包 Git 可执行文件不存在：{}",
                path.display()
            )));
        }
        Ok(path.clone())
    }

    pub fn with_require_code_signature(mut self, required: bool) -> Self {
        self.require_code_signature = required;
        self
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_test_ssl_cainfo(&self, ca_path: Option<PathBuf>) {
        if let Ok(mut g) = self.extra_ssl_cainfo.write() {
            *g = ca_path;
        }
    }

    pub fn credentials(&self) -> &Arc<GitLabCredentialManager> {
        &self.credentials
    }

    pub fn approval_service(&self) -> Option<&Arc<ApprovalService>> {
        self.approval_service.as_ref()
    }

    pub fn audit_events(&self) -> Vec<ManagedGitAuditEvent> {
        self.audit_events
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &self,
        kind: ManagedGitAuditKind,
        account_id: &str,
        project_id: Option<&str>,
        run_id: Option<&str>,
        gitlab_instance_id: Option<&str>,
        peer_pid: Option<u32>,
        detail: impl Into<String>,
    ) {
        if let Ok(mut g) = self.audit_events.lock() {
            g.push(ManagedGitAuditEvent {
                event_id: Uuid::new_v4().to_string(),
                timestamp: Utc::now(),
                kind,
                account_id: account_id.to_string(),
                project_id: project_id.map(str::to_string),
                run_id: run_id.map(str::to_string),
                gitlab_instance_id: gitlab_instance_id.map(str::to_string),
                peer_pid,
                detail: detail.into(),
            });
        }
    }

    /// Replaces or sets a personal GitLab token in OS store and revokes any active grants/Git
    /// processes for that account so stale IPC authorizations cannot survive replacement.
    pub fn set_gitlab_token(
        &self,
        account_id: &str,
        gitlab_instance_id: &str,
        token: SecretString,
    ) -> Result<GitLabTokenStatus, ManagedGitError> {
        self.revoke_account_credentials(account_id)?;
        self.credentials
            .set_token(account_id, gitlab_instance_id, token)
    }

    /// Deletes a local GitLab token from OS store, revokes pending grants, and stops active Git
    /// processes for that account (holds write lock and fails if stop outcome is unknown).
    pub fn delete_gitlab_token(
        &self,
        account_id: &str,
        gitlab_instance_id: &str,
    ) -> Result<LocalDeleteOutcome, ManagedGitError> {
        self.revoke_account_credentials(account_id)?;
        self.credentials
            .delete_token(account_id, gitlab_instance_id)
    }

    /// Revokes all unconsumed IPC grants for `account_id`, cleans up their listeners/nonce files,
    /// and stops any active managed Git processes belonging to `account_id`.
    pub fn revoke_account_credentials(&self, account_id: &str) -> Result<(), ManagedGitError> {
        self.revoke_grants_matching(|g| g.account_id == account_id, "account credential revoked")
    }

    /// Revokes all unconsumed IPC grants for `project_id` or `run_id` and stops active Git processes.
    pub fn revoke_project_or_run(
        &self,
        project_id: Option<&str>,
        run_id: Option<&str>,
    ) -> Result<(), ManagedGitError> {
        self.revoke_grants_matching(
            |g| {
                project_id.is_some_and(|p| g.project_id == p)
                    || run_id.is_some_and(|r| g.run_id == r)
            },
            "project or run authorization revoked",
        )
    }

    fn revoke_grants_matching<F>(&self, pred: F, reason: &str) -> Result<(), ManagedGitError>
    where
        F: Fn(&RepositoryCheckoutGrant) -> bool,
    {
        let targets: Vec<Arc<Mutex<ActiveGrantState>>> = {
            let guard = self.active_grants.lock().map_err(|_| {
                ManagedGitError::InvalidOrConsumedGrant("active_grants lock poisoned".into())
            })?;
            guard
                .values()
                .filter(|arc| arc.lock().map(|s| pred(&s.grant)).unwrap_or(false))
                .cloned()
                .collect()
        };

        let mut unknown_stops = Vec::new();
        for state_arc in targets {
            let (account_id, project_id, run_id, instance_id, in_sup, standalone_arc) = {
                let mut st = match state_arc.lock() {
                    Ok(g) => g,
                    Err(_) => continue,
                };
                st.revoked = true;
                st.stop_signal.store(true, Ordering::SeqCst);
                let _ = fs::remove_file(&st.nonce_file);
                #[cfg(unix)]
                {
                    let _ = fs::remove_file(&st.ipc_endpoint);
                }
                (
                    st.grant.account_id.clone(),
                    st.grant.project_id.clone(),
                    st.grant.run_id.clone(),
                    st.grant.gitlab_instance_id.clone(),
                    st.run_registered_in_supervisor,
                    st.standalone_process.clone(),
                )
            };

            self.record_audit(
                ManagedGitAuditKind::CredentialRevoked,
                &account_id,
                Some(&project_id),
                Some(&run_id),
                Some(&instance_id),
                None,
                reason,
            );

            if in_sup {
                match self.supervisor.stop_run(&run_id) {
                    Ok(out) if out.is_unknown() => {
                        unknown_stops.push(format!("run {run_id}: stop outcome unknown"));
                    }
                    Err(e) => {
                        unknown_stops.push(format!("run {run_id}: {e}"));
                    }
                    Ok(_) => {}
                }
            }
            if let Ok(mut proc_guard) = standalone_arc.lock() {
                if let Some(mut proc) = proc_guard.take() {
                    if let ProcessStopResult::OutcomeUnknown { reason: r, .. } =
                        proc.stop_and_reap(&[], Duration::from_millis(500))
                    {
                        unknown_stops.push(format!("standalone git pid {}: {r}", proc.pid()));
                    }
                }
            };
        }

        if !unknown_stops.is_empty() {
            let msg = unknown_stops.join("; ");
            self.record_audit(
                ManagedGitAuditKind::StopOutcomeUnknown,
                "system",
                None,
                None,
                None,
                None,
                &msg,
            );
            return Err(ManagedGitError::StopOutcomeUnknown(msg));
        }
        Ok(())
    }

    /// Validates grant binding, capability, registered GitLab HTTPS URL, and (for Write) human
    /// confirmation bound to the exact `(remote, target_ref, commit_sha)`.
    pub fn validate_grant_binding(
        &self,
        grant: &RepositoryCheckoutGrant,
        expected_action: RepositoryAction,
        granted_capabilities: &BTreeSet<String>,
        human_confirmation: Option<&HumanActionConfirmation>,
        push_target: Option<(&str, &str)>,
    ) -> Result<Url, ManagedGitError> {
        if grant.expires_at <= Utc::now() {
            return Err(ManagedGitError::InvalidOrConsumedGrant(
                "repository grant expired".into(),
            ));
        }
        if grant.action != expected_action {
            return Err(ManagedGitError::PermissionDenied(format!(
                "grant action '{:?}' cannot be used for '{:?}'",
                grant.action, expected_action
            )));
        }
        let req_cap = expected_action.required_capability();
        if !granted_capabilities.contains(req_cap) {
            return Err(ManagedGitError::PermissionDenied(format!(
                "missing capability '{req_cap}' (saving a PAT does not grant project permissions)"
            )));
        }

        let inst = self
            .credentials
            .get_registered_instance(&grant.gitlab_instance_id)?;
        let canonical_url = inst.validate_repo_https_url(&grant.canonical_repo_https_url)?;

        if expected_action == RepositoryAction::Write {
            let (target_ref, commit_sha) = push_target.ok_or_else(|| {
                ManagedGitError::PermissionDenied(
                    "repository.write push requires validated target ref and commit SHA".into(),
                )
            })?;
            if target_ref != grant.ref_name {
                return Err(ManagedGitError::PermissionDenied(format!(
                    "push target ref '{target_ref}' does not match grant ref '{}'",
                    grant.ref_name
                )));
            }
            let approval = self.approval_service.as_ref().ok_or_else(|| {
                ManagedGitError::HumanConfirmationRequired(
                    "ApprovalService is required for repository.write push".into(),
                )
            })?;
            let action = ApprovalAction::RepositoryPush {
                remote: grant.canonical_repo_https_url.clone(),
                target_ref: target_ref.to_string(),
                commit_sha: commit_sha.to_string(),
            };
            let conf = human_confirmation.ok_or_else(|| {
                ManagedGitError::HumanConfirmationRequired(
                    "repository.write push always requires single-use human confirmation".into(),
                )
            })?;
            approval.consume_human_confirmation(&grant.run_id, &conf.confirmation_id, &action)?;
        }

        Ok(canonical_url)
    }

    /// Resolves `local_ref` in `repo_dir` to a full commit SHA (40 or 64 hex chars),
    /// rejecting empty refs, `+` force prefixes, `:` refspec separators, wildcards,
    /// whitespace/multiple refspecs, and option-like prefixes.
    pub fn resolve_local_commit_sha(
        &self,
        repo_dir: &Path,
        local_ref: &str,
    ) -> Result<String, ManagedGitError> {
        validate_local_ref_input(local_ref)?;
        let hardening_dir = self
            .ipc_base_dir
            .join(format!("revparse-{}", Uuid::new_v4().simple()));
        let hardening = ManagedGitHardening::prepare(&hardening_dir, self.deny_binary.clone())?;
        let spec = format!("{local_ref}^{{commit}}");
        let res = self.run_local_hardened_git(
            &hardening,
            &[
                "-C",
                &repo_dir.to_string_lossy(),
                "rev-parse",
                "--verify",
                "--end-of-options",
                &spec,
            ],
        );
        let _ = fs::remove_dir_all(&hardening_dir);
        let sha = res?.trim().to_ascii_lowercase();
        if !matches!(sha.len(), 40 | 64) || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(ManagedGitError::GitCommandFailed {
                code: Some(1),
                stderr: format!(
                    "resolved local_ref '{local_ref}' is not a valid commit SHA: '{sha}'"
                ),
            });
        }
        Ok(sha)
    }

    /// Normalizes `remote_branch` to `refs/heads/<name>`, enforces exact match with
    /// `grant.ref_name`, resolves `local_ref` to a commit SHA, and builds the
    /// `ApprovalAction::RepositoryPush` for human confirmation preview.
    pub fn prepare_push_approval_action(
        &self,
        req: &PushRequest,
    ) -> Result<(ApprovalAction, String, String), ManagedGitError> {
        let target_ref =
            normalize_and_validate_remote_branch(&req.remote_branch, &req.grant.ref_name)?;
        let commit_sha = self.resolve_local_commit_sha(&req.repo_dir, &req.local_ref)?;
        let action = ApprovalAction::RepositoryPush {
            remote: req.grant.canonical_repo_https_url.clone(),
            target_ref: target_ref.clone(),
            commit_sha: commit_sha.clone(),
        };
        Ok((action, target_ref, commit_sha))
    }

    /// Builds `ManagedGitHardening` env overrides (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL`,
    /// `GIT_TERMINAL_PROMPT=0`, `GIT_CONFIG_COUNT` safety items) for injecting into CLI isolated
    /// environments so CLI Shell direct `git` cannot be hijacked by `.git/config` (01 §6, A05).
    pub fn prepare_cli_git_hardening_env(
        &self,
        base_dir: &Path,
    ) -> Result<BTreeMap<String, String>, ManagedGitError> {
        let hardening = ManagedGitHardening::prepare(base_dir, self.deny_binary.clone())?;
        Ok(hardening.build_env_overrides())
    }

    /// Clones or fetches a repository over HTTPS using single-use `GIT_ASKPASS` IPC, preflight
    /// `.git/config` checks, OS file lock, dirty-tree protection, and `--no-recurse-submodules`.
    pub async fn checkout_or_fetch(
        &self,
        req: CheckoutOrFetchRequest,
    ) -> Result<GitRunOutput, ManagedGitError> {
        let git_bin = self.resolve_git_binary()?;
        verify_git_version(&git_bin)?;
        let _lock = RepoFileLock::acquire(&req.lock_path, &req.task_id, &req.grant.run_id)?;

        let git_exists = req.repo_dir.join(".git").exists();
        if git_exists {
            if let Err(e) =
                preflight_check_repo_git_config(&req.repo_dir, req.allow_approved_submodules)
            {
                self.record_audit(
                    ManagedGitAuditKind::PreflightRejected,
                    &req.grant.account_id,
                    Some(&req.grant.project_id),
                    Some(&req.grant.run_id),
                    Some(&req.grant.gitlab_instance_id),
                    None,
                    e.to_string(),
                );
                return Err(e);
            }
            self.ensure_worktree_clean(&req.repo_dir)?;
        }

        let canonical_url = self.validate_grant_binding(
            &req.grant,
            RepositoryAction::Checkout,
            &req.granted_capabilities,
            None,
            None,
        )?;

        let args: Vec<String> = if git_exists {
            let mut v = vec![
                "-C".to_string(),
                req.repo_dir.to_string_lossy().into_owned(),
                "fetch".to_string(),
            ];
            if !req.allow_approved_submodules {
                v.push("--no-recurse-submodules".to_string());
            }
            v.push(canonical_url.to_string());
            v.push(req.grant.ref_name.clone());
            v
        } else {
            if let Some(parent) = req.repo_dir.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut v = vec!["clone".to_string()];
            if !req.allow_approved_submodules {
                v.push("--no-recurse-submodules".to_string());
            }
            v.push("--branch".to_string());
            v.push(req.grant.ref_name.clone());
            v.push(canonical_url.to_string());
            v.push(req.repo_dir.to_string_lossy().into_owned());
            v
        };

        let out = self
            .execute_authenticated_git(req.grant.clone(), &req.task_id, &args)
            .await?;

        if let Err(e) =
            preflight_check_repo_git_config(&req.repo_dir, req.allow_approved_submodules)
        {
            self.record_audit(
                ManagedGitAuditKind::PreflightRejected,
                &req.grant.account_id,
                Some(&req.grant.project_id),
                Some(&req.grant.run_id),
                Some(&req.grant.gitlab_instance_id),
                None,
                e.to_string(),
            );
            return Err(e);
        }

        Ok(out)
    }

    /// Creates an independent detached worktree at `worktrees/<task-id>/<role>/` from an exact
    /// verified commit hash (and optional tree hash), rejecting dirty trees and unsafe configs.
    pub fn create_independent_worktree(
        &self,
        req: WorktreeCreateRequest,
    ) -> Result<(String, String), ManagedGitError> {
        let git_bin = self.resolve_git_binary()?;
        verify_git_version(&git_bin)?;
        let _lock = RepoFileLock::acquire(&req.lock_path, &req.task_id, &req.run_id)?;
        preflight_check_repo_git_config(&req.repo_dir, req.allow_approved_submodules)?;
        self.ensure_worktree_clean(&req.repo_dir)?;
        if req.worktree_dir.exists() {
            return Err(ManagedGitError::DirtyWorktree(req.worktree_dir));
        }
        if let Some(parent) = req.worktree_dir.parent() {
            fs::create_dir_all(parent)?;
        }

        let hardening_dir = self
            .ipc_base_dir
            .join(format!("wt-hardening-{}", Uuid::new_v4().simple()));
        let hardening = ManagedGitHardening::prepare(&hardening_dir, self.deny_binary.clone())?;

        let commit_out = self.run_local_hardened_git(
            &hardening,
            &[
                "-C",
                &req.repo_dir.to_string_lossy(),
                "rev-parse",
                "--verify",
                &format!("{}^{{commit}}", req.expected_commit_hash),
            ],
        )?;
        let resolved_commit = commit_out.trim().to_string();
        if resolved_commit != req.expected_commit_hash {
            let _ = fs::remove_dir_all(&hardening_dir);
            return Err(ManagedGitError::GitCommandFailed {
                code: Some(1),
                stderr: format!(
                    "resolved commit '{resolved_commit}' != expected '{}'",
                    req.expected_commit_hash
                ),
            });
        }

        let add_res = self.run_local_hardened_git(
            &hardening,
            &[
                "-C",
                &req.repo_dir.to_string_lossy(),
                "worktree",
                "add",
                "--detach",
                &req.worktree_dir.to_string_lossy(),
                &resolved_commit,
            ],
        );
        if let Err(e) = add_res {
            let _ = fs::remove_dir_all(&hardening_dir);
            return Err(e);
        }

        let wt_commit = self
            .run_local_hardened_git(
                &hardening,
                &[
                    "-C",
                    &req.worktree_dir.to_string_lossy(),
                    "rev-parse",
                    "HEAD",
                ],
            )?
            .trim()
            .to_string();
        let wt_tree = self
            .run_local_hardened_git(
                &hardening,
                &[
                    "-C",
                    &req.worktree_dir.to_string_lossy(),
                    "rev-parse",
                    "HEAD^{tree}",
                ],
            )?
            .trim()
            .to_string();
        let _ = fs::remove_dir_all(&hardening_dir);

        if wt_commit != req.expected_commit_hash {
            return Err(ManagedGitError::GitCommandFailed {
                code: Some(1),
                stderr: format!(
                    "worktree HEAD '{wt_commit}' != expected '{}'",
                    req.expected_commit_hash
                ),
            });
        }
        if let Some(exp_tree) = &req.expected_tree_hash {
            if &wt_tree != exp_tree {
                return Err(ManagedGitError::GitCommandFailed {
                    code: Some(1),
                    stderr: format!("worktree tree '{wt_tree}' != expected '{exp_tree}'"),
                });
            }
        }

        self.record_audit(
            ManagedGitAuditKind::WorktreeCreated,
            "local",
            None,
            Some(&req.run_id),
            None,
            None,
            format!(
                "worktree '{}' created at commit {wt_commit} tree {wt_tree}",
                req.worktree_dir.display()
            ),
        );
        Ok((wt_commit, wt_tree))
    }

    /// Reads the current `HEAD` commit SHA and tree hash under hardened Git config.
    pub fn read_head_commit_and_tree(
        &self,
        repo_dir: &Path,
    ) -> Result<(String, String), ManagedGitError> {
        let git_bin = self.resolve_git_binary()?;
        verify_git_version(&git_bin)?;
        let hardening_dir = self
            .ipc_base_dir
            .join(format!("head-read-{}", Uuid::new_v4().simple()));
        let hardening = ManagedGitHardening::prepare(&hardening_dir, self.deny_binary.clone())?;
        let res = (|| {
            let head = self
                .run_local_hardened_git(
                    &hardening,
                    &[
                        "-C",
                        &repo_dir.to_string_lossy(),
                        "rev-parse",
                        "--verify",
                        "HEAD^{commit}",
                    ],
                )?
                .trim()
                .to_ascii_lowercase();
            let tree = self
                .run_local_hardened_git(
                    &hardening,
                    &[
                        "-C",
                        &repo_dir.to_string_lossy(),
                        "rev-parse",
                        "--verify",
                        "HEAD^{tree}",
                    ],
                )?
                .trim()
                .to_ascii_lowercase();
            Ok((head, tree))
        })();
        let _ = fs::remove_dir_all(&hardening_dir);
        res
    }

    /// Stages and commits worktree changes under OS file lock & hardened Git (never uses global
    /// `.gitconfig` or repo hooks), returning an immutable commit + tree hash + diff snapshot.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_worktree_checkpoint(
        &self,
        repo_dir: &Path,
        lock_path: &Path,
        worktree_dir: &Path,
        task_id: &str,
        run_id: &str,
        base_commit_sha: &str,
        author_name: &str,
        author_email: &str,
        commit_message: &str,
    ) -> Result<WorktreeCheckpointCommit, ManagedGitError> {
        let git_bin = self.resolve_git_binary()?;
        verify_git_version(&git_bin)?;
        let _lock = RepoFileLock::acquire(lock_path, task_id, run_id)?;
        preflight_check_repo_git_config(repo_dir, false)?;
        preflight_check_repo_git_config(worktree_dir, false)?;

        let hardening_dir = self
            .ipc_base_dir
            .join(format!("wt-commit-{}", Uuid::new_v4().simple()));
        let hardening = ManagedGitHardening::prepare(&hardening_dir, self.deny_binary.clone())?;
        let res = (|| {
            let wt_str = worktree_dir.to_string_lossy().into_owned();
            let status = self.run_local_hardened_git(
                &hardening,
                &[
                    "-C",
                    &wt_str,
                    "status",
                    "--porcelain",
                    "--untracked-files=all",
                ],
            )?;
            if !status.trim().is_empty() {
                self.run_local_hardened_git(&hardening, &["-C", &wt_str, "add", "-A"])?;
                let name_cfg = format!("user.name={author_name}");
                let email_cfg = format!("user.email={author_email}");
                self.run_local_hardened_git(
                    &hardening,
                    &[
                        "-C",
                        &wt_str,
                        "-c",
                        &name_cfg,
                        "-c",
                        &email_cfg,
                        "commit",
                        "-m",
                        commit_message,
                    ],
                )?;
            }

            let head_commit_sha = self
                .run_local_hardened_git(
                    &hardening,
                    &["-C", &wt_str, "rev-parse", "--verify", "HEAD^{commit}"],
                )?
                .trim()
                .to_ascii_lowercase();
            let tree_hash = self
                .run_local_hardened_git(
                    &hardening,
                    &["-C", &wt_str, "rev-parse", "--verify", "HEAD^{tree}"],
                )?
                .trim()
                .to_ascii_lowercase();
            let diff_patch = self.run_local_hardened_git(
                &hardening,
                &[
                    "-C",
                    &wt_str,
                    "diff",
                    "--no-ext-diff",
                    "--binary",
                    base_commit_sha,
                    &head_commit_sha,
                ],
            )?;
            let changed_raw = self.run_local_hardened_git(
                &hardening,
                &[
                    "-C",
                    &wt_str,
                    "diff",
                    "--no-ext-diff",
                    "--name-only",
                    base_commit_sha,
                    &head_commit_sha,
                ],
            )?;
            let changed_files: Vec<String> = changed_raw
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            let mut hasher = Sha256::new();
            hasher.update(diff_patch.as_bytes());
            let diff_sha256 = format!("{:x}", hasher.finalize());

            Ok(WorktreeCheckpointCommit {
                head_commit_sha,
                tree_hash,
                diff_patch,
                diff_sha256,
                changed_files,
            })
        })();
        let _ = fs::remove_dir_all(&hardening_dir);

        if let Ok(ref ckpt) = res {
            self.record_audit(
                ManagedGitAuditKind::CheckpointCommitted,
                "local",
                None,
                Some(run_id),
                None,
                None,
                format!(
                    "checkpoint commit {} tree {} ({} files)",
                    ckpt.head_commit_sha,
                    ckpt.tree_hash,
                    ckpt.changed_files.len()
                ),
            );
        }
        res
    }

    /// Reads the exact immutable diff & changed file list between `base_commit_sha` and
    /// `head_commit_sha` from the shared repository object store (used for blind review).
    pub fn read_checkpoint_diff(
        &self,
        repo_dir: &Path,
        base_commit_sha: &str,
        head_commit_sha: &str,
    ) -> Result<(String, Vec<String>), ManagedGitError> {
        let git_bin = self.resolve_git_binary()?;
        verify_git_version(&git_bin)?;
        preflight_check_repo_git_config(repo_dir, false)?;
        let hardening_dir = self
            .ipc_base_dir
            .join(format!("ckpt-diff-{}", Uuid::new_v4().simple()));
        let hardening = ManagedGitHardening::prepare(&hardening_dir, self.deny_binary.clone())?;
        let res = (|| {
            let repo_str = repo_dir.to_string_lossy().into_owned();
            let patch = self.run_local_hardened_git(
                &hardening,
                &[
                    "-C",
                    &repo_str,
                    "diff",
                    "--no-ext-diff",
                    "--binary",
                    base_commit_sha,
                    head_commit_sha,
                ],
            )?;
            let names_raw = self.run_local_hardened_git(
                &hardening,
                &[
                    "-C",
                    &repo_str,
                    "diff",
                    "--no-ext-diff",
                    "--name-only",
                    base_commit_sha,
                    head_commit_sha,
                ],
            )?;
            let files = names_raw
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            Ok((patch, files))
        })();
        let _ = fs::remove_dir_all(&hardening_dir);
        res
    }

    /// Removes an existing independent worktree under OS file lock so a subsequent test/review
    /// round can materialize a clean worktree at the latest checkpoint commit & tree hash.
    pub fn remove_worktree(
        &self,
        repo_dir: &Path,
        lock_path: &Path,
        task_id: &str,
        run_id: &str,
        worktree_dir: &Path,
    ) -> Result<(), ManagedGitError> {
        if !worktree_dir.exists() {
            return Ok(());
        }
        let git_bin = self.resolve_git_binary()?;
        verify_git_version(&git_bin)?;
        let _lock = RepoFileLock::acquire(lock_path, task_id, run_id)?;
        let hardening_dir = self
            .ipc_base_dir
            .join(format!("wt-rm-{}", Uuid::new_v4().simple()));
        let hardening = ManagedGitHardening::prepare(&hardening_dir, self.deny_binary.clone())?;
        let _ = self.run_local_hardened_git(
            &hardening,
            &[
                "-C",
                &repo_dir.to_string_lossy(),
                "worktree",
                "remove",
                "--force",
                &worktree_dir.to_string_lossy(),
            ],
        );
        let _ = self.run_local_hardened_git(
            &hardening,
            &["-C", &repo_dir.to_string_lossy(), "worktree", "prune"],
        );
        let _ = fs::remove_dir_all(&hardening_dir);
        if worktree_dir.exists() {
            let _ = fs::remove_dir_all(worktree_dir);
        }
        Ok(())
    }

    /// Single integration entry point (01 §4, 03 §2): verifies `expected_commit_sha` and
    /// `expected_tree_hash` under `RepoFileLock` and updates `refs/heads/<branch_name>`.
    /// Callers MUST run `ControlledPointMonitor::recheck(..., PreIntegrate)` before invoking.
    #[allow(clippy::too_many_arguments)]
    pub fn integrate_checkpoint_to_branch(
        &self,
        repo_dir: &Path,
        lock_path: &Path,
        task_id: &str,
        run_id: &str,
        branch_name: &str,
        expected_commit_sha: &str,
        expected_tree_hash: &str,
    ) -> Result<String, ManagedGitError> {
        let git_bin = self.resolve_git_binary()?;
        verify_git_version(&git_bin)?;
        let normalized_branch = normalize_and_validate_remote_branch(
            branch_name,
            &if branch_name.starts_with("refs/heads/") {
                branch_name.to_string()
            } else {
                format!("refs/heads/{branch_name}")
            },
        )?;
        let _lock = RepoFileLock::acquire(lock_path, task_id, run_id)?;
        preflight_check_repo_git_config(repo_dir, false)?;
        self.ensure_worktree_clean(repo_dir)?;

        let hardening_dir = self
            .ipc_base_dir
            .join(format!("wt-int-{}", Uuid::new_v4().simple()));
        let hardening = ManagedGitHardening::prepare(&hardening_dir, self.deny_binary.clone())?;
        let res = (|| {
            let repo_str = repo_dir.to_string_lossy().into_owned();
            let resolved_commit = self
                .run_local_hardened_git(
                    &hardening,
                    &[
                        "-C",
                        &repo_str,
                        "rev-parse",
                        "--verify",
                        &format!("{expected_commit_sha}^{{commit}}"),
                    ],
                )?
                .trim()
                .to_ascii_lowercase();
            if resolved_commit != expected_commit_sha {
                return Err(ManagedGitError::GitCommandFailed {
                    code: Some(1),
                    stderr: format!(
                        "integration commit mismatch: '{resolved_commit}' != '{expected_commit_sha}'"
                    ),
                });
            }
            let resolved_tree = self
                .run_local_hardened_git(
                    &hardening,
                    &[
                        "-C",
                        &repo_str,
                        "rev-parse",
                        "--verify",
                        &format!("{expected_commit_sha}^{{tree}}"),
                    ],
                )?
                .trim()
                .to_ascii_lowercase();
            if resolved_tree != expected_tree_hash {
                return Err(ManagedGitError::GitCommandFailed {
                    code: Some(1),
                    stderr: format!(
                        "integration tree hash mismatch: '{resolved_tree}' != '{expected_tree_hash}'"
                    ),
                });
            }
            self.run_local_hardened_git(
                &hardening,
                &[
                    "-C",
                    &repo_str,
                    "update-ref",
                    &normalized_branch,
                    &resolved_commit,
                ],
            )?;
            Ok(normalized_branch.clone())
        })();
        let _ = fs::remove_dir_all(&hardening_dir);

        if let Ok(ref target_ref) = res {
            self.record_audit(
                ManagedGitAuditKind::CheckpointIntegrated,
                "local",
                None,
                Some(run_id),
                None,
                None,
                format!("integrated commit {expected_commit_sha} (tree {expected_tree_hash}) into {target_ref}"),
            );
        }
        res
    }

    /// Pushes a branch using a `RepositoryAction::Write` grant and single-use human confirmation
    /// bound to the exact normalized `refs/heads/<name>` target and resolved local commit SHA.
    pub async fn push_branch(&self, req: PushRequest) -> Result<GitRunOutput, ManagedGitError> {
        let git_bin = self.resolve_git_binary()?;
        verify_git_version(&git_bin)?;
        let _lock = RepoFileLock::acquire(&req.lock_path, &req.task_id, &req.grant.run_id)?;
        preflight_check_repo_git_config(&req.repo_dir, false)?;

        let target_ref =
            normalize_and_validate_remote_branch(&req.remote_branch, &req.grant.ref_name)?;
        let commit_sha = self.resolve_local_commit_sha(&req.repo_dir, &req.local_ref)?;

        let canonical_url = self.validate_grant_binding(
            &req.grant,
            RepositoryAction::Write,
            &req.granted_capabilities,
            req.human_confirmation.as_ref(),
            Some((&target_ref, &commit_sha)),
        )?;

        let refspec = format!("{commit_sha}:{target_ref}");
        let args = vec![
            "-C".to_string(),
            req.repo_dir.to_string_lossy().into_owned(),
            "push".to_string(),
            "--".to_string(),
            canonical_url.to_string(),
            refspec,
        ];
        let out = self
            .execute_authenticated_git(req.grant.clone(), &req.task_id, &args)
            .await?;

        self.record_audit(
            ManagedGitAuditKind::PushCompleted,
            &req.grant.account_id,
            Some(&req.grant.project_id),
            Some(&req.grant.run_id),
            Some(&req.grant.gitlab_instance_id),
            None,
            format!("pushed {commit_sha} to {target_ref}"),
        );
        Ok(out)
    }

    fn ensure_worktree_clean(&self, repo_dir: &Path) -> Result<(), ManagedGitError> {
        let hardening_dir = self
            .ipc_base_dir
            .join(format!("clean-check-{}", Uuid::new_v4().simple()));
        let hardening = ManagedGitHardening::prepare(&hardening_dir, self.deny_binary.clone())?;
        let status = self.run_local_hardened_git(
            &hardening,
            &[
                "-C",
                &repo_dir.to_string_lossy(),
                "status",
                "--porcelain",
                "--untracked-files=normal",
            ],
        );
        let _ = fs::remove_dir_all(&hardening_dir);
        let out = status?;
        if !out.trim().is_empty() {
            return Err(ManagedGitError::DirtyWorktree(repo_dir.to_path_buf()));
        }
        Ok(())
    }

    fn run_local_hardened_git(
        &self,
        hardening: &ManagedGitHardening,
        args: &[&str],
    ) -> Result<String, ManagedGitError> {
        let git_bin = self.resolve_git_binary()?;
        let mut cmd = Command::new(&git_bin);
        cmd.env_clear();
        for (k, v) in rj_env_runtime::read_host_minimal_system_env() {
            cmd.env(k, v);
        }
        if let Some(git_dir) = git_bin.parent() {
            let cur_path = rj_env_runtime::read_host_minimal_system_env()
                .get("PATH")
                .cloned()
                .unwrap_or_default();
            let sep = if cfg!(windows) { ";" } else { ":" };
            let new_path = if cur_path.is_empty() {
                git_dir.display().to_string()
            } else {
                format!("{}{sep}{cur_path}", git_dir.display())
            };
            cmd.env("PATH", new_path);
        }
        for (k, v) in hardening.build_env_overrides() {
            cmd.env(k, v);
        }
        for arg in hardening.build_cli_c_args() {
            cmd.arg(arg);
        }
        cmd.args(args);
        let out = {
            #[cfg(windows)]
            let _spawn_guard = rj_env_runtime::acquire_windows_child_spawn_lock();
            cmd.output()
        }?;
        if !out.status.success() {
            return Err(ManagedGitError::GitCommandFailed {
                code: out.status.code(),
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Executes an authenticated `git` command with single-use `GIT_ASKPASS` IPC, OS peer
    /// credential verification, multi-hop lineage check, and automatic cleanup.
    pub async fn execute_authenticated_git(
        &self,
        grant: RepositoryCheckoutGrant,
        _task_id: &str,
        git_args: &[String],
    ) -> Result<GitRunOutput, ManagedGitError> {
        // Double-check token existence before spawning git (never leaks secret to CLI env).
        let _ = self
            .credentials
            .load_valid_token(&grant.account_id, &grant.gitlab_instance_id)?;
        let inst = self
            .credentials
            .get_registered_instance(&grant.gitlab_instance_id)?;

        self.record_audit(
            ManagedGitAuditKind::GrantAuthorized,
            &grant.account_id,
            Some(&grant.project_id),
            Some(&grant.run_id),
            Some(&grant.gitlab_instance_id),
            None,
            format!("grant {} authorized for {:?}", grant.grant_id, grant.action),
        );

        let hardening_dir = self
            .ipc_base_dir
            .join(format!("git-hard-{}", Uuid::new_v4().simple()));
        let hardening = ManagedGitHardening::prepare(&hardening_dir, self.deny_binary.clone())?;
        let ipc_dir = self
            .ipc_base_dir
            .join(format!("g{}", &Uuid::new_v4().simple().to_string()[..8]));
        fs::create_dir_all(&ipc_dir)?;

        let one_time_nonce = Uuid::new_v4().simple().to_string();
        let nonce_file = write_restricted_nonce_file(&ipc_dir, &one_time_nonce)?;

        #[cfg(unix)]
        let (ipc_endpoint, listener) = {
            let (sock_path, l) = crate::ipc::create_single_use_uds_listener(&ipc_dir)?;
            (sock_path.to_string_lossy().into_owned(), l)
        };
        #[cfg(windows)]
        let (ipc_endpoint, first_pipe_server) =
            crate::ipc::create_single_use_named_pipe(&grant.run_id)?;

        let stop_signal = Arc::new(AtomicBool::new(false));
        let standalone_proc = Arc::new(Mutex::new(None));
        let state_arc = Arc::new(Mutex::new(ActiveGrantState {
            grant: grant.clone(),
            one_time_nonce: one_time_nonce.clone(),
            nonce_file: nonce_file.clone(),
            ipc_endpoint: ipc_endpoint.clone(),
            consumed: false,
            revoked: false,
            managed_git_pid: None,
            managed_git_start_time: None,
            run_registered_in_supervisor: false,
            standalone_process: standalone_proc.clone(),
            stop_signal: stop_signal.clone(),
        }));

        {
            let mut g = self.active_grants.lock().map_err(|_| {
                ManagedGitError::InvalidOrConsumedGrant("active_grants lock poisoned".into())
            })?;
            g.insert(grant.grant_id.clone(), state_arc.clone());
        }

        let git_bin = self.resolve_git_binary()?;
        verify_git_version(&git_bin)?;
        let build_git_cmd = || {
            let mut c = Command::new(&git_bin);
            c.env_clear();
            let minimal_env = rj_env_runtime::read_host_minimal_system_env();
            for (k, v) in &minimal_env {
                c.env(k, v);
            }
            if let Some(git_dir) = git_bin.parent() {
                let cur_path = minimal_env.get("PATH").cloned().unwrap_or_default();
                let sep = if cfg!(windows) { ";" } else { ":" };
                let new_path = if cur_path.is_empty() {
                    git_dir.display().to_string()
                } else {
                    format!("{}{sep}{cur_path}", git_dir.display())
                };
                c.env("PATH", new_path);
            }
            for (k, v) in hardening.build_env_overrides() {
                c.env(k, v);
            }
            let has_test_ca = if let Ok(Some(ca)) = self.extra_ssl_cainfo.read().map(|g| g.clone())
            {
                c.env("GIT_SSL_CAINFO", ca);
                true
            } else {
                false
            };
            c.env("GIT_ASKPASS", &self.askpass_binary);
            c.env("RJ_GIT_IPC_ENDPOINT", &ipc_endpoint);
            c.env("RJ_GIT_NONCE_FILE", &nonce_file);
            c.env("RJ_GIT_EXPECTED_ORIGIN", inst.canonical_origin());
            for arg in hardening.build_cli_c_args() {
                c.arg(arg);
            }
            #[cfg(windows)]
            if has_test_ca {
                // Localhost test CA cannot pass Windows SChannel CRL/OCSP checks when
                // GIT_CONFIG_NOSYSTEM=1 disables system gitconfig; use Git for Windows'
                // bundled OpenSSL backend so GIT_SSL_CAINFO is verified cleanly.
                c.env("GIT_SSL_BACKEND", "openssl");
                c.arg("-c").arg("http.sslBackend=openssl");
            }
            #[cfg(not(windows))]
            let _ = has_test_ca;
            for arg in git_args {
                c.arg(arg);
            }
            c
        };

        // Build hardened git Command (never includes PAT or nonce value in env).
        let mut cmd = build_git_cmd();
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let (git_pid, in_supervisor, mut stdio_handles) = match self
            .supervisor
            .spawn_managed_root_with_stdio(&grant.run_id, cmd)
        {
            Ok((pid, stdio)) => (pid, true, stdio),
            Err(rj_run_supervisor::SupervisorError::RunNotFound(_)) => {
                // Rebuild command cleanly for standalone SupervisedProcess (RunSupervisor still
                // isolates session / Windows Job Object KILL_ON_JOB_CLOSE and holds Child handle).
                let cmd2 = build_git_cmd();
                let mut proc = SupervisedProcess::spawn(cmd2)?;
                let pid = proc.pid();
                let stdio = proc.take_stdio();
                if let Ok(mut g) = standalone_proc.lock() {
                    *g = Some(proc);
                }
                (pid, false, stdio)
            }
            Err(e) => {
                self.cleanup_grant_resources(&grant.grant_id, &state_arc, &ipc_dir, &hardening_dir);
                return Err(ManagedGitError::Supervisor(e));
            }
        };

        let git_start_time = read_process_start_time(git_pid);
        {
            if let Ok(mut st) = state_arc.lock() {
                st.managed_git_pid = Some(git_pid);
                st.managed_git_start_time = git_start_time;
                st.run_registered_in_supervisor = in_supervisor;
            }
        }

        // Spawn stdout/stderr readers so pipes never deadlock.
        let stdout_task = tokio::task::spawn_blocking(move || {
            use std::io::Read;
            let mut s = String::new();
            if let Some(mut out) = stdio_handles.1.take() {
                let _ = out.read_to_string(&mut s);
            }
            s
        });
        let stderr_task = tokio::task::spawn_blocking(move || {
            use std::io::Read;
            let mut s = String::new();
            if let Some(mut err) = stdio_handles.2.take() {
                let _ = err.read_to_string(&mut s);
            }
            s
        });

        // Spawn single-use IPC handler task.
        let svc_credentials = self.credentials.clone();
        let svc_supervisor = self.supervisor.clone();
        let svc_audit = self.audit_events.clone();
        let svc_askpass = self.askpass_binary.clone();
        let svc_require_sig = self.require_code_signature;
        let ipc_state = state_arc.clone();

        #[cfg(unix)]
        let ipc_task = tokio::spawn(async move {
            run_unix_ipc_loop(
                listener,
                ipc_state,
                svc_credentials,
                svc_supervisor,
                svc_audit,
                svc_askpass,
                svc_require_sig,
            )
            .await;
        });

        #[cfg(windows)]
        let ipc_task = tokio::spawn(async move {
            run_windows_ipc_loop(
                first_pipe_server,
                ipc_state,
                svc_credentials,
                svc_supervisor,
                svc_audit,
                svc_askpass,
                svc_require_sig,
            )
            .await;
        });

        // Wait for git stdout/stderr EOF (which happens after git finishes), THEN waitpid/reap
        // so the git process is NEVER reaped prior to IPC peer & lineage verification!
        let stdout_str = stdout_task.await.unwrap_or_default();
        let stderr_str = stderr_task.await.unwrap_or_default();

        stop_signal.store(true, Ordering::SeqCst);
        let _ = tokio::time::timeout(Duration::from_secs(2), ipc_task).await;

        let exit_code = if in_supervisor {
            let mut code = None;
            for _ in 0..50 {
                match self
                    .supervisor
                    .try_wait_managed_root(&grant.run_id, git_pid)
                {
                    Ok(Some(st)) => {
                        code = st.code();
                        break;
                    }
                    Ok(None) => tokio::time::sleep(Duration::from_millis(20)).await,
                    Err(_) => break,
                }
            }
            code
        } else if let Ok(mut g) = standalone_proc.lock() {
            if let Some(mut proc) = g.take() {
                proc.wait_reap().ok().flatten()
            } else {
                None
            }
        } else {
            None
        };

        self.cleanup_grant_resources(&grant.grant_id, &state_arc, &ipc_dir, &hardening_dir);

        if exit_code != Some(0) {
            let lower_err = stderr_str.to_ascii_lowercase();
            if lower_err.contains("authentication failed")
                || lower_err.contains("http basic: access denied")
                || lower_err.contains("the requested url returned error: 401")
                || lower_err.contains("the requested url returned error: 403")
            {
                let _ = self.credentials.mark_invalidated(
                    &grant.account_id,
                    &grant.gitlab_instance_id,
                    "GitLab rejected authentication (401/403); user must update PAT",
                );
                self.record_audit(
                    ManagedGitAuditKind::CredentialInvalidated,
                    &grant.account_id,
                    Some(&grant.project_id),
                    Some(&grant.run_id),
                    Some(&grant.gitlab_instance_id),
                    Some(git_pid),
                    "GitLab authentication failed; token marked invalidated without fallback",
                );
                return Err(ManagedGitError::CredentialInvalidated {
                    reason: stderr_str.trim().to_string(),
                });
            }
            if lower_err.contains("redirect")
                || lower_err.contains("301")
                || lower_err.contains("302")
                || lower_err.contains("307")
                || lower_err.contains("308")
            {
                self.record_audit(
                    ManagedGitAuditKind::RedirectOrDowngradeBlocked,
                    &grant.account_id,
                    Some(&grant.project_id),
                    Some(&grant.run_id),
                    Some(&grant.gitlab_instance_id),
                    Some(git_pid),
                    stderr_str.trim(),
                );
                return Err(ManagedGitError::RedirectOrDowngradeBlocked(
                    stderr_str.trim().to_string(),
                ));
            }
            return Err(ManagedGitError::GitCommandFailed {
                code: exit_code,
                stderr: stderr_str.trim().to_string(),
            });
        }

        Ok(GitRunOutput {
            exit_code,
            stdout: stdout_str,
            stderr: stderr_str,
            managed_git_pid: git_pid,
        })
    }

    fn cleanup_grant_resources(
        &self,
        grant_id: &str,
        state_arc: &Arc<Mutex<ActiveGrantState>>,
        ipc_dir: &Path,
        hardening_dir: &Path,
    ) {
        if let Ok(mut g) = self.active_grants.lock() {
            g.remove(grant_id);
        }
        if let Ok(st) = state_arc.lock() {
            st.stop_signal.store(true, Ordering::SeqCst);
            let _ = fs::remove_file(&st.nonce_file);
            #[cfg(unix)]
            {
                let _ = fs::remove_file(&st.ipc_endpoint);
            }
        }
        let _ = fs::remove_dir_all(ipc_dir);
        let _ = fs::remove_dir_all(hardening_dir);
    }

    /// Directly exercises peer+lineage+grant verification for an external IPC client test
    /// (used in tests to verify cross-grant / multi-hop / shell-wrapper rejections).
    pub fn verify_ipc_request_for_grant(
        &self,
        grant_id: &str,
        peer_pid: u32,
        peer_exe: Option<&str>,
        nonce: &str,
        prompt_kind: &str,
        target_url: &str,
    ) -> Result<(), ManagedGitError> {
        let state_arc = {
            let g = self.active_grants.lock().map_err(|_| {
                ManagedGitError::InvalidOrConsumedGrant("active_grants lock poisoned".into())
            })?;
            g.get(grant_id).cloned().ok_or_else(|| {
                ManagedGitError::InvalidOrConsumedGrant(format!("unknown grant '{grant_id}'"))
            })?
        };
        let mut res = handle_ipc_request_payload(
            &state_arc,
            &self.credentials,
            &self.supervisor,
            &self.audit_events,
            &self.askpass_binary,
            self.require_code_signature,
            peer_pid,
            peer_exe,
            nonce,
            prompt_kind,
            target_url,
        );
        if let Ok(ref mut sec) = res {
            sec.zeroize();
        }
        res.map(|_| ())
    }
}

#[cfg(unix)]
async fn run_unix_ipc_loop(
    listener: tokio::net::UnixListener,
    state_arc: Arc<Mutex<ActiveGrantState>>,
    credentials: Arc<GitLabCredentialManager>,
    supervisor: Arc<LocalRunSupervisor>,
    audit: Arc<Mutex<Vec<ManagedGitAuditEvent>>>,
    askpass_binary: PathBuf,
    require_code_signature: bool,
) {
    loop {
        if state_arc
            .lock()
            .map(|s| s.stop_signal.load(Ordering::SeqCst) || s.consumed || s.revoked)
            .unwrap_or(true)
        {
            break;
        }
        let accept_res = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
        let Ok(Ok((stream, _))) = accept_res else {
            continue;
        };
        crate::ipc::set_unix_stream_cloexec(&stream);

        let peer = match crate::ipc::extract_unix_peer_credentials(&stream) {
            Ok(p) => p,
            Err(e) => {
                push_audit_static(
                    &audit,
                    ManagedGitAuditKind::AskpassRejected,
                    "unknown",
                    None,
                    None,
                    None,
                    None,
                    e.to_string(),
                );
                continue;
            }
        };

        let consumed = serve_single_ipc_stream(
            stream,
            peer.pid,
            peer.exe_path.as_deref(),
            &state_arc,
            &credentials,
            &supervisor,
            &audit,
            &askpass_binary,
            require_code_signature,
        )
        .await;
        if consumed {
            break;
        }
    }
}

#[cfg(windows)]
async fn run_windows_ipc_loop(
    server: tokio::net::windows::named_pipe::NamedPipeServer,
    state_arc: Arc<Mutex<ActiveGrantState>>,
    credentials: Arc<GitLabCredentialManager>,
    supervisor: Arc<LocalRunSupervisor>,
    audit: Arc<Mutex<Vec<ManagedGitAuditEvent>>>,
    askpass_binary: PathBuf,
    require_code_signature: bool,
) {
    loop {
        if state_arc
            .lock()
            .map(|s| s.stop_signal.load(Ordering::SeqCst) || s.consumed || s.revoked)
            .unwrap_or(true)
        {
            break;
        }
        let conn_res = tokio::time::timeout(Duration::from_millis(100), server.connect()).await;
        let Ok(Ok(())) = conn_res else {
            continue;
        };
        let peer = match crate::ipc::extract_windows_peer_credentials(&server) {
            Ok(p) => p,
            Err(e) => {
                push_audit_static(
                    &audit,
                    ManagedGitAuditKind::AskpassRejected,
                    "unknown",
                    None,
                    None,
                    None,
                    None,
                    e.to_string(),
                );
                let _ = server.disconnect();
                continue;
            }
        };
        let consumed = serve_single_ipc_stream(
            server,
            peer.pid,
            peer.exe_path.as_deref(),
            &state_arc,
            &credentials,
            &supervisor,
            &audit,
            &askpass_binary,
            require_code_signature,
        )
        .await;
        let _ = consumed;
        break;
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_single_ipc_stream<S>(
    stream: S,
    peer_pid: u32,
    peer_exe: Option<&str>,
    state_arc: &Arc<Mutex<ActiveGrantState>>,
    credentials: &Arc<GitLabCredentialManager>,
    supervisor: &Arc<LocalRunSupervisor>,
    audit: &Arc<Mutex<Vec<ManagedGitAuditEvent>>>,
    askpass_binary: &Path,
    require_code_signature: bool,
) -> bool
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut lines = BufReader::new(reader).lines();
    let Ok(Ok(Some(line))) = tokio::time::timeout(Duration::from_secs(3), lines.next_line()).await
    else {
        return false;
    };
    let Ok(req) = serde_json::from_str::<serde_json::Value>(&line) else {
        let _ = writer
            .write_all(b"{\"ok\":false,\"error\":\"invalid JSON\"}\n")
            .await;
        return false;
    };
    let nonce = req.get("nonce").and_then(|v| v.as_str()).unwrap_or("");
    let prompt_kind = req
        .get("prompt_kind")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let target_url = req.get("target_url").and_then(|v| v.as_str()).unwrap_or("");

    match handle_ipc_request_payload(
        state_arc,
        credentials,
        supervisor,
        audit,
        askpass_binary,
        require_code_signature,
        peer_pid,
        peer_exe,
        nonce,
        prompt_kind,
        target_url,
    ) {
        Ok(mut secret) => {
            let mut payload = serde_json::json!({ "ok": true, "token": secret }).to_string();
            secret.zeroize();
            payload.push('\n');
            let _ = writer.write_all(payload.as_bytes()).await;
            let _ = writer.flush().await;
            payload.zeroize();
            true
        }
        Err(err) => {
            let payload = serde_json::json!({ "ok": false, "error": err.to_string() }).to_string();
            let _ = writer.write_all(format!("{payload}\n").as_bytes()).await;
            let _ = writer.flush().await;
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_ipc_request_payload(
    state_arc: &Arc<Mutex<ActiveGrantState>>,
    credentials: &Arc<GitLabCredentialManager>,
    supervisor: &Arc<LocalRunSupervisor>,
    audit: &Arc<Mutex<Vec<ManagedGitAuditEvent>>>,
    askpass_binary: &Path,
    require_code_signature: bool,
    peer_pid: u32,
    peer_exe: Option<&str>,
    nonce: &str,
    prompt_kind: &str,
    target_url: &str,
) -> Result<String, ManagedGitError> {
    if !prompt_kind.eq_ignore_ascii_case("password") {
        return Err(ManagedGitError::InvalidOrConsumedGrant(format!(
            "only password prompts may consume PAT grant (got '{prompt_kind}')"
        )));
    }

    // 1. Verify controlled native askpass executable (rejects shell wrappers & foreign binaries).
    if let Err(e) =
        verify_controlled_askpass_executable(peer_exe, askpass_binary, require_code_signature)
    {
        push_audit_static(
            audit,
            ManagedGitAuditKind::AskpassRejected,
            "unknown",
            None,
            None,
            None,
            Some(peer_pid),
            e.to_string(),
        );
        return Err(e);
    }

    // 2. Snapshot grant state without consuming yet (unauthorized attempts must not burn valid slot).
    let (grant, expected_nonce, nonce_file, ipc_endpoint, git_pid_opt, git_start_opt, in_sup) = {
        let st = state_arc.lock().map_err(|_| {
            ManagedGitError::InvalidOrConsumedGrant("grant state lock poisoned".into())
        })?;
        if st.revoked {
            return Err(ManagedGitError::InvalidOrConsumedGrant(
                "IPC grant has been revoked".into(),
            ));
        }
        if st.consumed {
            return Err(ManagedGitError::InvalidOrConsumedGrant(
                "IPC grant already consumed (second password request rejected)".into(),
            ));
        }
        if st.grant.expires_at <= Utc::now() {
            return Err(ManagedGitError::InvalidOrConsumedGrant(
                "IPC grant expired".into(),
            ));
        }
        (
            st.grant.clone(),
            st.one_time_nonce.clone(),
            st.nonce_file.clone(),
            st.ipc_endpoint.clone(),
            st.managed_git_pid,
            st.managed_git_start_time.clone(),
            st.run_registered_in_supervisor,
        )
    };

    // 3. Verify multi-hop ancestor lineage: `askpass -> [git-remote-https] -> managed git`.
    let git_pid = git_pid_opt
        .ok_or_else(|| ManagedGitError::LineageRejected("managed git pid not yet bound".into()))?;
    let lineage_res = if in_sup {
        supervisor.verify_descendant_chain_to_root(
            &grant.run_id,
            git_pid,
            peer_pid,
            4,
            ALLOWED_GIT_INTERMEDIATE_BINARIES,
        )
    } else {
        let tok = git_start_opt.as_deref().ok_or_else(|| {
            ManagedGitError::LineageRejected("standalone managed git start time missing".into())
        })?;
        verify_pid_lineage_to_anchor(
            &grant.run_id,
            git_pid,
            tok,
            peer_pid,
            4,
            ALLOWED_GIT_INTERMEDIATE_BINARIES,
        )
    };
    if let Err(e) = lineage_res {
        let err = ManagedGitError::LineageRejected(e.to_string());
        push_audit_static(
            audit,
            ManagedGitAuditKind::AskpassRejected,
            &grant.account_id,
            Some(&grant.project_id),
            Some(&grant.run_id),
            Some(&grant.gitlab_instance_id),
            Some(peer_pid),
            err.to_string(),
        );
        return Err(err);
    }

    // 4. Verify single-use nonce in constant time.
    if !constant_time_eq(nonce, &expected_nonce) {
        let err = ManagedGitError::InvalidOrConsumedGrant("invalid one-time nonce".into());
        push_audit_static(
            audit,
            ManagedGitAuditKind::AskpassRejected,
            &grant.account_id,
            Some(&grant.project_id),
            Some(&grant.run_id),
            Some(&grant.gitlab_instance_id),
            Some(peer_pid),
            err.to_string(),
        );
        return Err(err);
    }

    // 5. Double-check HTTPS canonical instance & repo path (when provided by prompt) BEFORE issuing PAT.
    let inst = credentials.get_registered_instance(&grant.gitlab_instance_id)?;
    let parsed_prompt = inst.validate_askpass_prompt_url(target_url)?;
    let parsed_grant = inst.validate_repo_https_url(&grant.canonical_repo_https_url)?;
    if !parsed_prompt.path().trim_matches('/').is_empty()
        && !prompt_path_matches_grant(parsed_prompt.path(), parsed_grant.path())
    {
        let err = ManagedGitError::CrossAccountOrInstanceDenied(format!(
            "prompt path '{}' does not match authorized repo '{}'",
            parsed_prompt.path(),
            parsed_grant.path()
        ));
        push_audit_static(
            audit,
            ManagedGitAuditKind::AskpassRejected,
            &grant.account_id,
            Some(&grant.project_id),
            Some(&grant.run_id),
            Some(&grant.gitlab_instance_id),
            Some(peer_pid),
            err.to_string(),
        );
        return Err(err);
    }

    // 6. Atomically mark consumed & remove listener/nonce file BEFORE returning PAT.
    {
        let mut st = state_arc.lock().map_err(|_| {
            ManagedGitError::InvalidOrConsumedGrant("grant state lock poisoned".into())
        })?;
        if st.revoked || st.consumed {
            return Err(ManagedGitError::InvalidOrConsumedGrant(
                "IPC grant already consumed or revoked".into(),
            ));
        }
        st.consumed = true;
    }
    let _ = fs::remove_file(&nonce_file);
    #[cfg(unix)]
    {
        let _ = fs::remove_file(&ipc_endpoint);
    }
    #[cfg(windows)]
    {
        let _ = ipc_endpoint;
    }

    let secret = credentials.load_valid_token(&grant.account_id, &grant.gitlab_instance_id)?;
    push_audit_static(
        audit,
        ManagedGitAuditKind::AskpassAllow,
        &grant.account_id,
        Some(&grant.project_id),
        Some(&grant.run_id),
        Some(&grant.gitlab_instance_id),
        Some(peer_pid),
        format!(
            "issued single-use PAT over IPC for grant {} ({:?})",
            grant.grant_id, grant.action
        ),
    );
    Ok(secret.expose().to_string())
}

fn validate_local_ref_input(local_ref: &str) -> Result<(), ManagedGitError> {
    if local_ref.is_empty() {
        return Err(ManagedGitError::PermissionDenied(
            "empty local_ref (e.g. ':ref' remote deletion) is forbidden".into(),
        ));
    }
    if local_ref.starts_with('+') {
        return Err(ManagedGitError::PermissionDenied(
            "force-push '+' prefix in local_ref is forbidden".into(),
        ));
    }
    if local_ref.starts_with('-') {
        return Err(ManagedGitError::PermissionDenied(
            "option-like '-' prefix in local_ref is forbidden".into(),
        ));
    }
    if local_ref
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ':' | '*' | '?' | '[' | '\\'))
    {
        return Err(ManagedGitError::PermissionDenied(format!(
            "invalid characters or multi-refspec/wildcard in local_ref '{local_ref}'"
        )));
    }
    Ok(())
}

fn normalize_and_validate_remote_branch(
    remote_branch: &str,
    grant_ref_name: &str,
) -> Result<String, ManagedGitError> {
    if remote_branch.is_empty() || grant_ref_name.is_empty() {
        return Err(ManagedGitError::PermissionDenied(
            "remote_branch and grant.ref_name must be non-empty".into(),
        ));
    }
    if remote_branch.starts_with('+') || remote_branch.starts_with('-') {
        return Err(ManagedGitError::PermissionDenied(
            "force-push '+' or option '-' prefix in remote_branch is forbidden".into(),
        ));
    }
    if remote_branch
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ':' | '*' | '?' | '[' | '\\'))
        || remote_branch.contains("..")
        || remote_branch.contains("@{")
        || remote_branch.contains("//")
        || remote_branch.ends_with('/')
        || remote_branch.ends_with(".lock")
    {
        return Err(ManagedGitError::PermissionDenied(format!(
            "invalid ref format, wildcard, or multiple refspecs in remote_branch '{remote_branch}'"
        )));
    }

    let normalized = if remote_branch.starts_with("refs/heads/") {
        remote_branch.to_string()
    } else if remote_branch.starts_with("refs/") || remote_branch.starts_with('/') {
        return Err(ManagedGitError::PermissionDenied(format!(
            "remote_branch '{remote_branch}' must normalize to refs/heads/<name>"
        )));
    } else {
        format!("refs/heads/{remote_branch}")
    };

    if normalized == "refs/heads/"
        || normalized
            .split('/')
            .any(|seg| seg.is_empty() || seg.starts_with('.') || seg.ends_with('.'))
    {
        return Err(ManagedGitError::PermissionDenied(format!(
            "invalid branch name in remote_branch '{remote_branch}'"
        )));
    }

    if !grant_ref_name.starts_with("refs/heads/") || normalized != grant_ref_name {
        return Err(ManagedGitError::PermissionDenied(format!(
            "normalized push target '{normalized}' does not match grant.ref_name '{grant_ref_name}'"
        )));
    }
    Ok(normalized)
}

fn prompt_path_matches_grant(prompt_path: &str, grant_path: &str) -> bool {
    let p = prompt_path.trim_end_matches('/').trim_end_matches(".git");
    let g = grant_path.trim_end_matches('/').trim_end_matches(".git");
    p == g || p.starts_with(&format!("{g}/"))
}

#[allow(clippy::too_many_arguments)]
fn push_audit_static(
    audit: &Arc<Mutex<Vec<ManagedGitAuditEvent>>>,
    kind: ManagedGitAuditKind,
    account_id: &str,
    project_id: Option<&str>,
    run_id: Option<&str>,
    gitlab_instance_id: Option<&str>,
    peer_pid: Option<u32>,
    detail: impl Into<String>,
) {
    if let Ok(mut g) = audit.lock() {
        g.push(ManagedGitAuditEvent {
            event_id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            kind,
            account_id: account_id.to_string(),
            project_id: project_id.map(str::to_string),
            run_id: run_id.map(str::to_string),
            gitlab_instance_id: gitlab_instance_id.map(str::to_string),
            peer_pid,
            detail: detail.into(),
        });
    }
}
