//! Tauri 2 desktop host with narrow typed IPC commands and strict auth gate (01 §2, §6, §8).

use rj_auth::{
    AuthClient, AuthError, AuthManager, AuthorizedProject, InMemoryTokenStore, OidcConfig,
    PendingLogin, SessionIdentity,
};
use rj_managed_git::{
    resolve_default_askpass_binary, resolve_default_deny_binary, ArtifactCredentialManager,
    ArtifactRegistryStatus, CredentialStore, GitLabCredentialManager, GitLabInstanceRegistration,
    GitLabTokenStatus, LocalDeleteOutcome, ManagedGitService, OsCredentialStore, SecretString,
};
use rj_run_supervisor::LocalRunSupervisor;
use rj_workspace::{LocalProjectDir, LocalWorkspaceManager, WorkspaceBinding, WorkspaceManager};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tauri::State;

pub struct AppState {
    pub auth: Arc<AuthManager>,
    pub workspace: Arc<LocalWorkspaceManager>,
    pub authorized_projects: RwLock<Vec<AuthorizedProject>>,
    pub active_project: RwLock<Option<LocalProjectDir>>,
    pub pending_login: tokio::sync::Mutex<Option<PendingLogin>>,
    pub git_credentials: Arc<GitLabCredentialManager>,
    pub artifact_credentials: Arc<ArtifactCredentialManager>,
    pub managed_git: Arc<ManagedGitService>,
}

impl AppState {
    pub fn new() -> Result<Self, AuthError> {
        Self::with_credential_store(Arc::new(OsCredentialStore::new()))
    }

    pub fn with_credential_store(cred_store: Arc<dyn CredentialStore>) -> Result<Self, AuthError> {
        let store = Arc::new(InMemoryTokenStore::default());
        let auth = Arc::new(AuthManager::new(OidcConfig::default(), store)?);
        let git_credentials = Arc::new(GitLabCredentialManager::new(cred_store.clone()));
        let artifact_credentials = Arc::new(ArtifactCredentialManager::new(cred_store));
        let supervisor = Arc::new(LocalRunSupervisor::new());
        let ipc_base = std::env::temp_dir().join("rj-git-ipc");
        let managed_git = Arc::new(ManagedGitService::new(
            git_credentials.clone(),
            supervisor,
            None,
            resolve_default_askpass_binary(),
            resolve_default_deny_binary(),
            ipc_base,
        ));
        Ok(Self {
            auth,
            workspace: Arc::new(LocalWorkspaceManager::new()),
            authorized_projects: RwLock::new(Vec::new()),
            active_project: RwLock::new(None),
            pending_login: tokio::sync::Mutex::new(None),
            git_credentials,
            artifact_credentials,
            managed_git,
        })
    }

    pub fn sync_bootstrap_gitlab_instances(&self) -> Result<(), String> {
        let instances = self
            .auth
            .bootstrap_gitlab_instances()
            .into_iter()
            .map(|m| GitLabInstanceRegistration {
                gitlab_instance_id: m.gitlab_instance_id,
                canonical_https_host: m.canonical_https_host,
                port: m.port,
            })
            .collect();
        self.git_credentials
            .sync_registered_instances(instances)
            .map_err(|e| e.to_string())
    }

    pub fn get_gitlab_token_statuses_inner(&self) -> Result<Vec<GitLabTokenStatus>, String> {
        let identity = self.require_identity()?;
        self.git_credentials
            .list_statuses(&identity.account_id)
            .map_err(|e| e.to_string())
    }

    pub fn set_gitlab_token_inner(
        &self,
        gitlab_instance_id: &str,
        token: String,
    ) -> Result<GitLabTokenStatus, String> {
        let identity = self.require_identity()?;
        let secret = SecretString::new(token).map_err(|e| e.to_string())?;
        self.managed_git
            .set_gitlab_token(&identity.account_id, gitlab_instance_id, secret)
            .map_err(|e| e.to_string())
    }

    pub fn delete_gitlab_token_inner(
        &self,
        gitlab_instance_id: &str,
    ) -> Result<LocalDeleteOutcome, String> {
        let identity = self.require_identity()?;
        self.managed_git
            .delete_gitlab_token(&identity.account_id, gitlab_instance_id)
            .map_err(|e| e.to_string())
    }

    pub fn get_artifact_registry_statuses_inner(
        &self,
    ) -> Result<Vec<ArtifactRegistryStatus>, String> {
        let identity = self.require_identity()?;
        self.artifact_credentials
            .list_statuses(&identity.account_id)
            .map_err(|e| e.to_string())
    }

    pub fn set_artifact_registry_credential_inner(
        &self,
        registry_id: &str,
        secret: String,
    ) -> Result<ArtifactRegistryStatus, String> {
        let identity = self.require_identity()?;
        let sec = SecretString::new(secret).map_err(|e| e.to_string())?;
        self.artifact_credentials
            .set_credential(&identity.account_id, registry_id, sec)
            .map_err(|e| e.to_string())
    }

    pub fn delete_artifact_registry_credential_inner(
        &self,
        registry_id: &str,
    ) -> Result<bool, String> {
        let identity = self.require_identity()?;
        self.artifact_credentials
            .delete_credential(&identity.account_id, registry_id)
            .map_err(|e| e.to_string())
    }

    pub fn require_identity(&self) -> Result<SessionIdentity, String> {
        self.auth.current_identity().map_err(|e| e.to_string())
    }

    pub fn select_workspace_inner(
        &self,
        path: &str,
        create_if_missing: bool,
    ) -> Result<WorkspaceBinding, String> {
        let identity = self.require_identity()?;
        let target = PathBuf::from(path);
        if create_if_missing && !target.exists() {
            std::fs::create_dir_all(&target).map_err(|e| e.to_string())?;
        }
        self.workspace
            .bind_or_open(&target, &identity.account_id)
            .map_err(|e| e.to_string())
    }

    pub fn open_authorized_project_inner(
        &self,
        project_id: &str,
    ) -> Result<LocalProjectDir, String> {
        let identity = self.require_identity()?;
        let projects = self
            .authorized_projects
            .read()
            .map_err(|_| "project cache lock poisoned".to_string())?
            .clone();
        let dir = self
            .workspace
            .open_authorized_project(&identity.account_id, &projects, project_id)
            .map_err(|e| e.to_string())?;
        if let Ok(mut guard) = self.active_project.write() {
            *guard = Some(dir.clone());
        }
        Ok(dir)
    }

    pub fn logout_inner(&self) -> Result<(), String> {
        let prev_account = self.auth.current_identity().ok().map(|i| i.account_id);
        if let Some(acc) = prev_account {
            let _ = self.managed_git.revoke_account_credentials(&acc);
        }
        self.auth.logout().map_err(|e| e.to_string())?;
        self.workspace.clear_binding();
        if let Ok(mut guard) = self.authorized_projects.write() {
            guard.clear();
        }
        if let Ok(mut guard) = self.active_project.write() {
            *guard = None;
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub struct RuntimeStatus {
    pub version: &'static str,
    pub authenticated: bool,
    pub identity: Option<SessionIdentity>,
    pub cloud_base_url: String,
}

#[derive(Debug, Serialize)]
pub struct NetworkDiagnostics {
    pub ok: bool,
    pub cloud_base_url: String,
    pub issuer: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct LoginStartResult {
    pub authorize_url: String,
    pub browser_opened: bool,
}

#[derive(Debug, Serialize)]
pub struct WorkspaceStateView {
    pub binding: Option<WorkspaceBinding>,
    pub active_project: Option<LocalProjectDir>,
}

#[tauri::command]
fn get_runtime_status(state: State<'_, AppState>) -> RuntimeStatus {
    let identity = state.auth.current_identity().ok();
    RuntimeStatus {
        version: env!("CARGO_PKG_VERSION"),
        authenticated: identity.is_some(),
        identity,
        cloud_base_url: state.auth.config().cloud_base_url,
    }
}

#[tauri::command]
fn set_cloud_base_url(state: State<'_, AppState>, url: String) -> Result<(), String> {
    if state.auth.is_logged_in() {
        return Err("cannot change cloud_base_url while logged in".to_string());
    }
    state
        .auth
        .set_cloud_base_url(url)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn check_network_diagnostics(
    state: State<'_, AppState>,
) -> Result<NetworkDiagnostics, String> {
    let cloud_base_url = state.auth.config().cloud_base_url;
    match state.auth.check_network_diagnostics().await {
        Ok(disc) => Ok(NetworkDiagnostics {
            ok: true,
            cloud_base_url,
            issuer: Some(disc.issuer),
            authorization_endpoint: Some(disc.authorization_endpoint),
            error: None,
        }),
        Err(err) => Ok(NetworkDiagnostics {
            ok: false,
            cloud_base_url,
            issuer: None,
            authorization_endpoint: None,
            error: Some(err.to_string()),
        }),
    }
}

#[tauri::command]
async fn start_oidc_login(state: State<'_, AppState>) -> Result<LoginStartResult, String> {
    let pending = state.auth.begin_login().await.map_err(|e| e.to_string())?;
    let authorize_url = pending.authorize_url.clone();
    {
        let mut guard = state.pending_login.lock().await;
        *guard = Some(pending);
    }
    let browser_opened = open::that(&authorize_url).is_ok();
    Ok(LoginStartResult {
        authorize_url,
        browser_opened,
    })
}

#[tauri::command]
async fn complete_oidc_login(state: State<'_, AppState>) -> Result<SessionIdentity, String> {
    let pending = {
        let mut guard = state.pending_login.lock().await;
        guard
            .take()
            .ok_or_else(|| "no pending login session".to_string())?
    };
    let identity = state
        .auth
        .complete_login(pending, Duration::from_secs(180))
        .await
        .map_err(|e| e.to_string())?;
    state.sync_bootstrap_gitlab_instances()?;
    Ok(identity)
}

#[tauri::command]
fn logout(state: State<'_, AppState>) -> Result<(), String> {
    state.logout_inner()
}

#[tauri::command]
fn select_workspace(
    state: State<'_, AppState>,
    path: String,
    create_if_missing: bool,
) -> Result<WorkspaceBinding, String> {
    state.select_workspace_inner(&path, create_if_missing)
}

#[tauri::command]
fn get_workspace_state(state: State<'_, AppState>) -> Result<WorkspaceStateView, String> {
    let identity = state.require_identity()?;
    let binding = match state.workspace.verify_owner(&identity.account_id) {
        Ok(b) => Some(b),
        Err(rj_workspace::WorkspaceError::NotBound) => None,
        Err(e) => return Err(e.to_string()),
    };
    let active_project = state
        .active_project
        .read()
        .map_err(|_| "active project lock poisoned".to_string())?
        .clone();
    Ok(WorkspaceStateView {
        binding,
        active_project,
    })
}

#[tauri::command]
async fn list_authorized_projects(
    state: State<'_, AppState>,
) -> Result<Vec<AuthorizedProject>, String> {
    let _ = state.require_identity()?;
    let projects = state
        .auth
        .fetch_authorized_projects()
        .await
        .map_err(|e| e.to_string())?;
    if let Ok(mut guard) = state.authorized_projects.write() {
        *guard = projects.clone();
    }
    Ok(projects)
}

#[tauri::command]
fn open_authorized_project(
    state: State<'_, AppState>,
    project_id: String,
) -> Result<LocalProjectDir, String> {
    state.open_authorized_project_inner(&project_id)
}

#[tauri::command]
fn get_gitlab_token_statuses(state: State<'_, AppState>) -> Result<Vec<GitLabTokenStatus>, String> {
    state.get_gitlab_token_statuses_inner()
}

#[tauri::command]
fn set_gitlab_token(
    state: State<'_, AppState>,
    gitlab_instance_id: String,
    token: String,
) -> Result<GitLabTokenStatus, String> {
    state.set_gitlab_token_inner(&gitlab_instance_id, token)
}

#[tauri::command]
fn delete_gitlab_token(
    state: State<'_, AppState>,
    gitlab_instance_id: String,
) -> Result<LocalDeleteOutcome, String> {
    state.delete_gitlab_token_inner(&gitlab_instance_id)
}

#[tauri::command]
fn get_artifact_registry_statuses(
    state: State<'_, AppState>,
) -> Result<Vec<ArtifactRegistryStatus>, String> {
    state.get_artifact_registry_statuses_inner()
}

#[tauri::command]
fn set_artifact_registry_credential(
    state: State<'_, AppState>,
    registry_id: String,
    secret: String,
) -> Result<ArtifactRegistryStatus, String> {
    state.set_artifact_registry_credential_inner(&registry_id, secret)
}

#[tauri::command]
fn delete_artifact_registry_credential(
    state: State<'_, AppState>,
    registry_id: String,
) -> Result<bool, String> {
    state.delete_artifact_registry_credential_inner(&registry_id)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = AppState::new().expect("failed to initialize AppState");
    tauri::Builder::default()
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            get_runtime_status,
            set_cloud_base_url,
            check_network_diagnostics,
            start_oidc_login,
            complete_oidc_login,
            logout,
            select_workspace,
            get_workspace_state,
            list_authorized_projects,
            open_authorized_project,
            get_gitlab_token_statuses,
            set_gitlab_token,
            delete_gitlab_token,
            get_artifact_registry_statuses,
            set_artifact_registry_credential,
            delete_artifact_registry_credential
        ])
        .run(tauri::generate_context!())
        .expect("error while running RJDeskTop tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;
    use rj_auth::SecretTokens;
    use uuid::Uuid;

    fn sample_identity(account_id: &str) -> SessionIdentity {
        SessionIdentity {
            user_id: format!("user-{account_id}"),
            account_id: account_id.to_string(),
            display_name: format!("User {account_id}"),
            capabilities: vec!["knowledge.search".into()],
        }
    }

    fn sample_tokens() -> SecretTokens {
        SecretTokens {
            access_token: "mock-at".into(),
            refresh_token: None,
            id_token: None,
        }
    }

    #[test]
    fn unauthenticated_gate_blocks_workspace_and_project_actions() {
        let store = Arc::new(rj_managed_git::MemoryCredentialStore::new());
        let state = AppState::with_credential_store(store).unwrap();
        assert!(state.require_identity().is_err());
        assert!(state
            .select_workspace_inner("/tmp/nonexistent", false)
            .is_err());
        assert!(state.open_authorized_project_inner("proj-demo-1").is_err());
        assert!(state.get_gitlab_token_statuses_inner().is_err());
        assert!(state
            .set_gitlab_token_inner("gitlab-corp", "glpat-unauth".into())
            .is_err());
        assert!(state.delete_gitlab_token_inner("gitlab-corp").is_err());
        assert!(state.get_artifact_registry_statuses_inner().is_err());
    }

    #[test]
    fn authenticated_workspace_and_project_isolation_flow() {
        let store = Arc::new(rj_managed_git::MemoryCredentialStore::new());
        let state = AppState::with_credential_store(store).unwrap();
        let ws_dir = std::env::temp_dir().join(format!("rj-app-test-{}", Uuid::new_v4()));

        // Login as acc-demo-1
        state
            .auth
            .set_test_session(sample_identity("acc-demo-1"), sample_tokens())
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-demo-1".into(),
                name: "Demo Project".into(),
                capabilities: vec!["knowledge.search".into()],
                approval_mode_ceiling: "auto".into(),
                external_network_enabled: true,
                gitlab_instance_id: None,
                canonical_repo_https_url: None,
            }];
        }

        let binding = state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        assert!(binding.root_path.join(".rjdesktop/owner.json").exists());

        let proj = state.open_authorized_project_inner("proj-demo-1").unwrap();
        assert!(proj.project_dir.join("project.json").exists());
        assert!(state.open_authorized_project_inner("proj-forged").is_err());

        // Logout clears state and second account cannot reuse acc-demo-1 workspace
        state.logout_inner().unwrap();
        assert!(state.require_identity().is_err());

        state
            .auth
            .set_test_session(sample_identity("acc-demo-2"), sample_tokens())
            .unwrap();
        let err = state
            .select_workspace_inner(ws_dir.to_str().unwrap(), false)
            .unwrap_err();
        assert!(err.contains("mismatch"));

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[test]
    fn app_settings_gitlab_token_rejects_arbitrary_host_isolates_accounts_and_never_echoes() {
        let store = Arc::new(rj_managed_git::MemoryCredentialStore::new());
        let state = AppState::with_credential_store(store).unwrap();
        state
            .git_credentials
            .sync_registered_instances(vec![GitLabInstanceRegistration {
                gitlab_instance_id: "gitlab-corp".into(),
                canonical_https_host: "gitlab.example.internal".into(),
                port: 443,
            }])
            .unwrap();

        state
            .auth
            .set_test_session(sample_identity("acc-demo-1"), sample_tokens())
            .unwrap();

        // Arbitrary unregistered host / instance id is rejected.
        assert!(state
            .set_gitlab_token_inner("gitlab.evil.example", "glpat-secret-123".into())
            .is_err());

        // Registered instance succeeds; returned JSON never echoes the PAT.
        let status = state
            .set_gitlab_token_inner("gitlab-corp", "glpat-secret-123".into())
            .unwrap();
        assert!(status.configured);
        let serialized = serde_json::to_string(&status).unwrap();
        assert!(!serialized.contains("glpat-secret-123"));

        // Second RJ account does not see acc-demo-1's token.
        state.logout_inner().unwrap();
        state
            .auth
            .set_test_session(sample_identity("acc-demo-2"), sample_tokens())
            .unwrap();
        let acc2_statuses = state.get_gitlab_token_statuses_inner().unwrap();
        assert_eq!(acc2_statuses.len(), 1);
        assert!(!acc2_statuses[0].configured);

        // Local delete for acc-demo-1 does not claim remote GitLab revocation.
        state.logout_inner().unwrap();
        state
            .auth
            .set_test_session(sample_identity("acc-demo-1"), sample_tokens())
            .unwrap();
        let del = state.delete_gitlab_token_inner("gitlab-corp").unwrap();
        assert!(del.deleted_from_os_store);
        assert!(!del.remotely_revoked_on_gitlab);
    }
}
