//! Tauri 2 desktop host with narrow typed IPC commands and strict auth gate (01 §2, §6, §8).

pub mod task_session;

use chrono::Utc;
use rj_agent_adapter::CliEngine;
use rj_approval::{ApprovalMode, ApprovalService};
use rj_artifact_store::{
    AcceptArtifactInput, AcceptanceActorType, AcceptanceDecision, ArtifactBundleView, ArtifactDiff,
    ArtifactProducer, ArtifactTable, CreateArtifactVersionInput, EvidenceGap, ExportFormat,
    ExportResult, InputArtifactRef, LocalArtifactStore, ReviewFinding, ReviewStatus,
    SharedArtifactReceipt, SourceCitation, SubmitReviewInput,
};
use rj_auth::{
    AuthClient, AuthError, AuthManager, AuthorizedProject, InMemoryTokenStore, OidcConfig,
    PendingLogin, SessionIdentity,
};
use rj_coordinator::{recover_on_startup, ConservativeProbe, PersistentCoordinator};
use rj_egress_proxy::EgressProxyService;
use rj_journal::SqliteFileJournalStore;
use rj_knowledge::{
    scrub_summary_for_read_only, CachedControlledLink, EvidenceType, GraphQueryRequest,
    GraphQueryResponse, KnowledgeAuthContext, KnowledgeClient, KnowledgeOverview,
    KnowledgeSearchRequest, KnowledgeSearchResponse, KnowledgeSnippetRequest,
    KnowledgeSnippetResponse, LocalKnowledgeStore, SnippetAccessChannel,
};
use rj_managed_git::{
    resolve_default_askpass_binary, resolve_default_deny_binary, ArtifactCredentialManager,
    ArtifactRegistryStatus, CredentialStore, GitLabCredentialManager, GitLabInstanceRegistration,
    GitLabTokenStatus, LocalDeleteOutcome, ManagedGitService, OsCredentialStore, SecretString,
};
use rj_roles::{
    compute_effective_capabilities, default_mode_config, default_model_catalog,
    fetch_mode_config_from_cloud, preview_role_for_cli, validate_mode_config, CliConversionPreview,
    CliPlatformCapabilities, DraftSendCheck, EffectiveRoleCapabilities, LocalRoleStore, ModeConfig,
    ModelCatalogEntry, ProjectCapabilityContext, RoleBundle, RoleConvertContext,
    RoleVersionContent, TaskMode, WritableRootsContext,
};
use rj_run_supervisor::LocalRunSupervisor;
use rj_tool_broker::ToolBrokerService;
use rj_workspace::{LocalProjectDir, LocalWorkspaceManager, WorkspaceBinding, WorkspaceManager};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use task_session::{
    build_controlled_link_policy, build_participants, build_session_view,
    check_draft_send_mode_config, compute_permission_prompts, compute_vision_deliveries,
    default_catalog_or_cached, ensure_task_registered_in_approval,
    freeze_and_launch_coordinator_run, generate_auto_title, link_fetch_request,
    list_project_materials, load_project_task_sessions, new_draft_task_session,
    record_session_journal_event, register_task_run_in_approval, resolve_latest_mode_config,
    save_task_session_file, sha256_link_url, stage_attachment_bytes,
    validate_references_for_project, AttachmentKind, DraftModeCheckView, SendTaskMessageOutcome,
    SendTaskMessageRequest, StagedAttachment, StoredTaskSession, TaskSessionView, TimelineEvent,
};
use tauri::State;
use uuid::Uuid;

pub struct AppState {
    pub auth: Arc<AuthManager>,
    pub workspace: Arc<LocalWorkspaceManager>,
    pub authorized_projects: RwLock<Vec<AuthorizedProject>>,
    pub active_project: RwLock<Option<LocalProjectDir>>,
    pub pending_login: tokio::sync::Mutex<Option<PendingLogin>>,
    pub git_credentials: Arc<GitLabCredentialManager>,
    pub artifact_credentials: Arc<ArtifactCredentialManager>,
    pub approval: Arc<ApprovalService>,
    pub egress_proxy: Arc<EgressProxyService>,
    pub tool_broker: Arc<ToolBrokerService>,
    pub supervisor: Arc<LocalRunSupervisor>,
    pub managed_git: Arc<ManagedGitService>,
    pub knowledge: Arc<KnowledgeClient>,
    pub artifacts: LocalArtifactStore,
    pub roles: RwLock<LocalRoleStore>,
    pub mode_config: RwLock<Option<ModeConfig>>,
    pub model_catalog: RwLock<Vec<ModelCatalogEntry>>,
    pub journal_store: RwLock<Option<Arc<SqliteFileJournalStore>>>,
    pub coordinator: RwLock<Option<Arc<PersistentCoordinator>>>,
    pub task_sessions: RwLock<BTreeMap<String, StoredTaskSession>>,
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
        let approval = Arc::new(ApprovalService::new());
        let egress_proxy = Arc::new(EgressProxyService::new());
        let knowledge = Arc::new(KnowledgeClient::new());
        let tool_broker = Arc::new(
            ToolBrokerService::new(approval.clone())
                .with_egress_proxy(egress_proxy.clone())
                .with_knowledge_client(knowledge.clone()),
        );
        let supervisor = Arc::new(LocalRunSupervisor::new());
        let ipc_base = std::env::temp_dir().join("rj-git-ipc");
        let managed_git = Arc::new(ManagedGitService::new(
            git_credentials.clone(),
            supervisor.clone(),
            Some(approval.clone()),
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
            approval,
            egress_proxy,
            tool_broker,
            supervisor,
            managed_git,
            knowledge,
            artifacts: LocalArtifactStore::new(),
            roles: RwLock::new(LocalRoleStore::in_memory()),
            mode_config: RwLock::new(None),
            model_catalog: RwLock::new(default_model_catalog()),
            journal_store: RwLock::new(None),
            coordinator: RwLock::new(None),
            task_sessions: RwLock::new(BTreeMap::new()),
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
        let binding = self
            .workspace
            .bind_or_open(&target, &identity.account_id)
            .map_err(|e| e.to_string())?;
        if let Ok(store) =
            LocalRoleStore::open_for_account(&binding.root_path, &identity.account_id)
        {
            if let Ok(mut guard) = self.roles.write() {
                *guard = store;
            }
        }
        let journal = Arc::new(
            SqliteFileJournalStore::open(&binding.account_state_dir).map_err(|e| e.to_string())?,
        );
        let _ = recover_on_startup(&journal, &ConservativeProbe);
        let coord = Arc::new(PersistentCoordinator::new(journal.clone()));
        coord.attach_approval_service(&self.approval);
        if let Ok(mut guard) = self.journal_store.write() {
            *guard = Some(journal);
        }
        if let Ok(mut guard) = self.coordinator.write() {
            *guard = Some(coord);
        }
        Ok(binding)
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
        let project_ctx = self.active_project_capability_context()?;
        if project_ctx.project_id != dir.project_id {
            return Err("项目能力上下文与当前已打开项目不一致".to_string());
        }
        let loaded = load_project_task_sessions(&dir, &identity.account_id);
        let journal_opt = self.journal_store.read().ok().and_then(|g| g.clone());
        if let Ok(mut sessions) = self.task_sessions.write() {
            sessions.retain(|_, s| {
                s.account_id == identity.account_id && s.project_id == dir.project_id
            });
            for s in loaded {
                let _ = ensure_task_registered_in_approval(&self.approval, &s, &project_ctx);
                if let Some(j) = &journal_opt {
                    if j.get_task(&s.task_id).ok().flatten().is_none() {
                        let _ = j.upsert_task(&rj_journal::TaskRecord {
                            task_id: s.task_id.clone(),
                            project_id: s.project_id.clone(),
                            account_id: s.account_id.clone(),
                            title: s.title.clone(),
                            mode: s.mode.as_str().to_string(),
                            state: s.state.clone(),
                            active_run_id: s.active_run_id.clone(),
                            write_lock_owner: None,
                            created_at: s.created_at.clone(),
                            updated_at: s.updated_at.clone(),
                        });
                    }
                }
                sessions.insert(s.task_id.clone(), s);
            }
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
        if let Ok(mut guard) = self.roles.write() {
            *guard = LocalRoleStore::in_memory();
        }
        if let Ok(mut guard) = self.mode_config.write() {
            *guard = None;
        }
        if let Ok(mut guard) = self.model_catalog.write() {
            *guard = default_model_catalog();
        }
        if let Ok(mut guard) = self.coordinator.write() {
            *guard = None;
        }
        if let Ok(mut guard) = self.journal_store.write() {
            *guard = None;
        }
        if let Ok(mut guard) = self.task_sessions.write() {
            guard.clear();
        }
        Ok(())
    }

    pub fn list_roles_inner(&self) -> Result<Vec<RoleBundle>, String> {
        let _ = self.require_identity()?;
        let guard = self
            .roles
            .read()
            .map_err(|_| "role store lock poisoned".to_string())?;
        Ok(guard.all_roles())
    }

    pub fn get_role_inner(&self, role_id: &str) -> Result<RoleBundle, String> {
        let _ = self.require_identity()?;
        let guard = self
            .roles
            .read()
            .map_err(|_| "role store lock poisoned".to_string())?;
        guard
            .get_role(role_id)
            .ok_or_else(|| format!("role not found: {role_id}"))
    }

    pub fn fork_role_inner(
        &self,
        role_id: &str,
        new_name: Option<String>,
    ) -> Result<RoleBundle, String> {
        let identity = self.require_identity()?;
        let mut guard = self
            .roles
            .write()
            .map_err(|_| "role store lock poisoned".to_string())?;
        guard
            .fork_and_save(role_id, &identity.display_name, new_name.as_deref())
            .map_err(|e| e.to_string())
    }

    pub fn save_personal_role_inner(
        &self,
        role_id: &str,
        content: RoleVersionContent,
        next_version: &str,
    ) -> Result<RoleBundle, String> {
        let _ = self.require_identity()?;
        let mut guard = self
            .roles
            .write()
            .map_err(|_| "role store lock poisoned".to_string())?;
        guard
            .update_and_save(role_id, content, next_version)
            .map_err(|e| e.to_string())
    }

    pub fn active_project_capability_context(&self) -> Result<ProjectCapabilityContext, String> {
        let active_dir = self
            .active_project
            .read()
            .map_err(|_| "active project lock poisoned".to_string())?
            .clone()
            .ok_or_else(|| "请先打开一个已授权项目".to_string())?;
        let authorized = self
            .authorized_projects
            .read()
            .map_err(|_| "authorized projects lock poisoned".to_string())?
            .clone();

        let matched = authorized
            .iter()
            .find(|p| p.project_id == active_dir.project_id)
            .ok_or_else(|| format!("项目 '{}' 未获授权或已被撤权", active_dir.project_id))?;

        if matched.project_id != active_dir.project_id {
            return Err("授权项目标识与当前打开项目不一致".to_string());
        }

        let writable_roots = WritableRootsContext {
            artifacts_dir: Some(active_dir.artifacts_dir),
            tests_dir: Some(active_dir.tasks_dir.join("tests")),
            worktree_dir: Some(active_dir.project_dir.join("repos")),
            protected_skill_roots: vec![],
        };

        Ok(ProjectCapabilityContext {
            project_id: active_dir.project_id,
            granted_capabilities: matched.capabilities.iter().cloned().collect(),
            external_network_enabled: matched.external_network_enabled,
            has_local_source_repo: matched.canonical_repo_https_url.is_some(),
            approval_ceiling: ApprovalMode::from_api_str(&matched.approval_mode_ceiling)
                .unwrap_or(ApprovalMode::Manual),
            writable_roots,
        })
    }

    pub fn compute_role_effective_view_inner(
        &self,
        role_id: &str,
        cli: CliEngine,
        mode: TaskMode,
        has_local_code: bool,
    ) -> Result<RoleEffectiveView, String> {
        let role = self.get_role_inner(role_id)?;
        let project = self.active_project_capability_context()?;
        let platform = CliPlatformCapabilities::default();
        let effective = compute_effective_capabilities(
            &role.version,
            &project,
            mode,
            cli,
            has_local_code,
            &platform,
        );

        let cwd = project
            .writable_roots
            .worktree_dir
            .clone()
            .or_else(|| project.writable_roots.artifacts_dir.clone())
            .unwrap_or_else(|| PathBuf::from("."));
        let ctx = RoleConvertContext {
            task_id: "preview-task".into(),
            run_id: "preview-run".into(),
            agent_id: role.definition.role_id.clone(),
            cwd,
            project_root: None,
            workspace_root: None,
            worktree_path: project.writable_roots.worktree_dir.clone(),
            model_catalog_id: "ark-code-latest".into(),
            broker_base_url: "http://127.0.0.1:0/v1".into(),
            broker_run_secret: "preview-only".into(),
            approval_mode: ApprovalMode::Auto,
            shim_command_path: PathBuf::from("rj-mcp-shim"),
            project,
            task_mode: mode,
            has_local_code,
            cli_platform: platform,
            prompt_variables: BTreeMap::new(),
            cli_binary: None,
        };

        let previews = vec![
            preview_role_for_cli(&role, CliEngine::Hermes, &ctx),
            preview_role_for_cli(&role, CliEngine::OpenCode, &ctx),
            preview_role_for_cli(&role, CliEngine::Codex, &ctx),
        ];

        Ok(RoleEffectiveView {
            effective,
            previews,
        })
    }

    fn require_active_project_and_coord(
        &self,
    ) -> Result<
        (
            SessionIdentity,
            LocalProjectDir,
            Arc<PersistentCoordinator>,
            AuthorizedProject,
        ),
        String,
    > {
        let identity = self.require_identity()?;
        let dir = self
            .active_project
            .read()
            .map_err(|_| "active project lock poisoned".to_string())?
            .clone()
            .ok_or_else(|| "请先打开一个已授权项目".to_string())?;
        let coord = self
            .coordinator
            .read()
            .map_err(|_| "coordinator lock poisoned".to_string())?
            .clone()
            .ok_or_else(|| "请先绑定本地 workspace".to_string())?;
        let auth_proj = self
            .authorized_projects
            .read()
            .map_err(|_| "authorized projects lock poisoned".to_string())?
            .iter()
            .find(|p| p.project_id == dir.project_id)
            .cloned()
            .ok_or_else(|| format!("项目 '{}' 未获授权或已被撤权", dir.project_id))?;
        Ok((identity, dir, coord, auth_proj))
    }

    /// Refreshes cached authorized projects and enforces immediate revocation if the currently
    /// opened project is no longer authorized (01 §6, 06 §6.3, A12).
    pub fn apply_authorized_projects_refresh(
        &self,
        projects: Vec<AuthorizedProject>,
    ) -> Result<(), String> {
        {
            let mut guard = self
                .authorized_projects
                .write()
                .map_err(|_| "authorized projects lock poisoned".to_string())?;
            *guard = projects.clone();
        }

        let active_dir = self
            .active_project
            .read()
            .map_err(|_| "active project lock poisoned".to_string())?
            .clone();
        let Some(revoked_dir) =
            active_dir.filter(|d| !projects.iter().any(|p| p.project_id == d.project_id))
        else {
            return Ok(());
        };

        if let Ok(mut guard) = self.active_project.write() {
            *guard = None;
        }

        let journal_opt = self.journal_store.read().ok().and_then(|g| g.clone());
        let mut revoked_task_ids = Vec::new();
        let now = Utc::now().to_rfc3339();

        if let Ok(mut sessions) = self.task_sessions.write() {
            for s in sessions.values_mut() {
                if s.project_id != revoked_dir.project_id {
                    continue;
                }
                let detached_runs = self.approval.revoke_task(&s.task_id);
                for rid in &detached_runs {
                    self.tool_broker.stop_run(rid);
                }
                let old_run = s.active_run_id.take();
                if let Some(ref rid) = old_run {
                    self.tool_broker.stop_run(rid);
                }
                if !matches!(
                    s.state.as_str(),
                    "succeeded" | "failed" | "cancelled" | "outcome_unknown"
                ) {
                    s.state = "cancelled".to_string();
                }
                s.updated_at = now.clone();
                s.timeline.push(TimelineEvent {
                    event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
                    kind: "blocked".into(),
                    timestamp: now.clone(),
                    actor_role_id: None,
                    actor_role_name: None,
                    actor_cli: None,
                    text: format!(
                        "项目 '{}' 授权已被撤销，当前任务已冻结并撤销审批注册",
                        revoked_dir.project_id
                    ),
                    attachments: Vec::new(),
                    references: Vec::new(),
                    vision_deliveries: Vec::new(),
                    approval_mode: None,
                });
                let _ = save_task_session_file(&revoked_dir, s);
                if let Some(j) = &journal_opt {
                    let _ = record_session_journal_event(
                        j,
                        &s.task_id,
                        old_run.as_deref(),
                        "project_access_revoked",
                        json!({
                            "project_id": revoked_dir.project_id,
                            "detached_runs": detached_runs,
                            "state": s.state,
                        }),
                    );
                }
                revoked_task_ids.push(s.task_id.clone());
            }
        }

        if revoked_task_ids.is_empty() {
            if let Some(j) = &journal_opt {
                let marker_id = format!("proj-{}", revoked_dir.project_id);
                if rj_journal::validate_safe_id(&marker_id).is_ok() {
                    let _ = record_session_journal_event(
                        j,
                        &marker_id,
                        None,
                        "project_access_revoked",
                        json!({
                            "project_id": revoked_dir.project_id,
                            "detached_runs": Vec::<String>::new(),
                        }),
                    );
                }
            }
        }

        Ok(())
    }

    fn roles_map(&self) -> Result<BTreeMap<String, RoleBundle>, String> {
        Ok(self
            .list_roles_inner()?
            .into_iter()
            .map(|r| (r.definition.role_id.clone(), r))
            .collect())
    }

    fn current_catalog(&self) -> Vec<ModelCatalogEntry> {
        let guard = self
            .model_catalog
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        default_catalog_or_cached(&guard)
    }

    fn gitlab_pat_status_for_project(
        &self,
        account_id: &str,
        auth_proj: Option<&AuthorizedProject>,
    ) -> (bool, bool) {
        let Some(p) = auth_proj else {
            return (false, false);
        };
        let requires = p.gitlab_instance_id.is_some() || p.canonical_repo_https_url.is_some();
        if !requires {
            return (false, false);
        }
        let statuses = self
            .git_credentials
            .list_statuses(account_id)
            .unwrap_or_default();
        let has_valid = if let Some(inst_id) = &p.gitlab_instance_id {
            statuses
                .iter()
                .any(|s| s.gitlab_instance_id == *inst_id && s.configured && !s.invalidated)
        } else {
            statuses.iter().any(|s| s.configured && !s.invalidated)
        };
        (has_valid, true)
    }

    pub fn knowledge_auth_context_for(
        &self,
        identity: &SessionIdentity,
        dir: &LocalProjectDir,
        project_ctx: &ProjectCapabilityContext,
    ) -> Result<(KnowledgeAuthContext, LocalKnowledgeStore), String> {
        let mut acc_caps: BTreeSet<String> = identity.capabilities.iter().cloned().collect();
        if acc_caps.contains("knowledge.search") {
            acc_caps.insert("knowledge.read".into());
        }
        let mut proj_caps: BTreeSet<String> = project_ctx.granted_capabilities.clone();
        if proj_caps.contains("knowledge.search") {
            proj_caps.insert("knowledge.read".into());
        }
        let effective_capabilities: BTreeSet<String> =
            acc_caps.intersection(&proj_caps).cloned().collect();
        let bearer_token = self.auth.bearer_token().unwrap_or_default();
        let ctx = KnowledgeAuthContext {
            cloud_base_url: self.auth.config().cloud_base_url,
            bearer_token,
            account_id: identity.account_id.clone(),
            project_id: dir.project_id.clone(),
            effective_capabilities,
        };
        let store =
            LocalKnowledgeStore::open(&dir.knowledge_cache_dir).map_err(|e| e.to_string())?;
        Ok((ctx, store))
    }

    fn current_project_tasks(
        &self,
        identity: &SessionIdentity,
        dir: &LocalProjectDir,
    ) -> Vec<StoredTaskSession> {
        let mut list: Vec<StoredTaskSession> = self
            .task_sessions
            .read()
            .map(|guard| {
                guard
                    .values()
                    .filter(|s| {
                        s.account_id == identity.account_id && s.project_id == dir.project_id
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        list.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        list
    }

    fn build_view_for_session(
        &self,
        session: &StoredTaskSession,
        identity: &SessionIdentity,
        dir: &LocalProjectDir,
        auth_proj: &AuthorizedProject,
    ) -> Result<TaskSessionView, String> {
        let roles_by_id = self.roles_map()?;
        let catalog = self.current_catalog();
        let project_ctx = self.active_project_capability_context()?;
        if project_ctx.project_id != dir.project_id {
            return Err("项目能力上下文与当前已打开项目不一致".to_string());
        }
        let (has_pat, req_pat) =
            self.gitlab_pat_status_for_project(&identity.account_id, Some(auth_proj));
        let (kn_ctx, _) = self.knowledge_auth_context_for(identity, dir, &project_ctx)?;
        let other_tasks = self.current_project_tasks(identity, dir);
        Ok(build_session_view(
            session,
            &roles_by_id,
            &catalog,
            &project_ctx,
            dir,
            &self.approval,
            has_pat,
            req_pat,
            &other_tasks,
            kn_ctx.can_read_knowledge(),
        ))
    }

    fn get_owned_session(
        &self,
        task_id: &str,
        identity: &SessionIdentity,
        dir: &LocalProjectDir,
    ) -> Result<StoredTaskSession, String> {
        let guard = self
            .task_sessions
            .read()
            .map_err(|_| "task session lock poisoned".to_string())?;
        let s = guard
            .get(task_id)
            .cloned()
            .ok_or_else(|| format!("任务会话不存在：{task_id}"))?;
        if s.account_id != identity.account_id || s.project_id != dir.project_id {
            return Err("无权访问其他账号或项目的任务会话".to_string());
        }
        Ok(s)
    }

    fn persist_session(
        &self,
        dir: &LocalProjectDir,
        session: &StoredTaskSession,
    ) -> Result<(), String> {
        save_task_session_file(dir, session)?;
        let mut guard = self
            .task_sessions
            .write()
            .map_err(|_| "task session lock poisoned".to_string())?;
        guard.insert(session.task_id.clone(), session.clone());
        Ok(())
    }

    pub fn list_task_sessions_inner(
        &self,
        project_id: Option<&str>,
    ) -> Result<Vec<TaskSessionView>, String> {
        let (identity, dir, _coord, auth_proj) = self.require_active_project_and_coord()?;
        if let Some(pid) = project_id {
            if pid != dir.project_id {
                return Err("请求的项目与当前已打开项目不一致".to_string());
            }
        }
        let mut list: Vec<StoredTaskSession> = {
            let guard = self
                .task_sessions
                .read()
                .map_err(|_| "task session lock poisoned".to_string())?;
            guard
                .values()
                .filter(|s| s.account_id == identity.account_id && s.project_id == dir.project_id)
                .cloned()
                .collect()
        };
        list.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        list.into_iter()
            .map(|s| self.build_view_for_session(&s, &identity, &dir, &auth_proj))
            .collect()
    }

    pub fn create_task_session_inner(
        &self,
        mode: TaskMode,
        initial_config_override: Option<ModeConfig>,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        if project_ctx.project_id != dir.project_id {
            return Err("项目能力上下文与当前已打开项目不一致".to_string());
        }
        let config = match initial_config_override {
            Some(c) => c,
            None => self
                .mode_config
                .read()
                .ok()
                .and_then(|g| g.clone())
                .filter(|c| c.project_id == dir.project_id)
                .unwrap_or_else(|| default_mode_config(&dir.project_id)),
        };

        let session = new_draft_task_session(
            &dir.project_id,
            &identity.account_id,
            mode,
            &config,
            project_ctx.has_local_source_repo,
            project_ctx.approval_ceiling,
        )?;

        // Persist Draft task into coordinator + SQLite/file journal (does NOT spawn any CLI process).
        coord
            .create_task(
                &session.task_id,
                &session.project_id,
                &session.account_id,
                &session.title,
                session.mode.as_str(),
            )
            .map_err(|e| e.to_string())?;
        ensure_task_registered_in_approval(&self.approval, &session, &project_ctx)
            .map_err(|e| e.to_string())?;
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub fn get_task_session_inner(&self, task_id: &str) -> Result<TaskSessionView, String> {
        let (identity, dir, _coord, auth_proj) = self.require_active_project_and_coord()?;
        let session = self.get_owned_session(task_id, &identity, &dir)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub fn rename_task_session_inner(
        &self,
        task_id: &str,
        title: &str,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let trimmed = title.trim();
        if trimmed.is_empty() {
            return Err("任务标题不能为空".to_string());
        }
        if trimmed.chars().count() > 80 {
            return Err("任务标题不能超过 80 字符".to_string());
        }
        let mut session = self.get_owned_session(task_id, &identity, &dir)?;
        session.title = trimmed.to_string();
        session.title_edited = true;
        session.title_auto = false;
        session.updated_at = Utc::now().to_rfc3339();

        if let Some(mut rec) = coord.store().get_task(task_id).map_err(|e| e.to_string())? {
            rec.title = session.title.clone();
            rec.updated_at = session.updated_at.clone();
            coord.store().upsert_task(&rec).map_err(|e| e.to_string())?;
        }
        let _ = record_session_journal_event(
            coord.store(),
            task_id,
            session.active_run_id.as_deref(),
            "task_renamed",
            json!({ "title": session.title }),
        );
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub fn switch_task_approval_mode_inner(
        &self,
        task_id: &str,
        mode: ApprovalMode,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, _coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        if project_ctx.project_id != dir.project_id {
            return Err("项目能力上下文与当前已打开项目不一致".to_string());
        }
        let mut session = self.get_owned_session(task_id, &identity, &dir)?;
        ensure_task_registered_in_approval(&self.approval, &session, &project_ctx)
            .map_err(|e| e.to_string())?;
        let outcome = self
            .approval
            .switch_task_mode(
                task_id,
                mode,
                &identity.account_id,
                "switched from task session toolbar",
            )
            .map_err(|e| e.to_string())?;

        session.approval_mode = outcome.to_mode;
        session.updated_at = Utc::now().to_rfc3339();
        let mode_label = match outcome.to_mode {
            ApprovalMode::Manual => "手动审批",
            ApprovalMode::Auto => "自动审批",
            ApprovalMode::FullAccess => "完全权限",
        };
        session.timeline.push(TimelineEvent {
            event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
            kind: "perm".into(),
            timestamp: session.updated_at.clone(),
            actor_role_id: None,
            actor_role_name: None,
            actor_cli: None,
            text: format!("审批模式切换为「{mode_label}」，从下一个动作开始生效"),
            attachments: Vec::new(),
            references: Vec::new(),
            vision_deliveries: Vec::new(),
            approval_mode: Some(outcome.to_mode),
        });
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub fn stage_task_attachment_inner(
        &self,
        task_id: &str,
        kind: AttachmentKind,
        filename: &str,
        bytes: &[u8],
        mime_type: Option<String>,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let mut session = self.get_owned_session(task_id, &identity, &dir)?;
        let staged = stage_attachment_bytes(&dir, task_id, kind, filename, bytes, mime_type)?;
        session.staged_attachments.push(staged.clone());
        session.updated_at = Utc::now().to_rfc3339();
        let _ = record_session_journal_event(
            coord.store(),
            task_id,
            session.active_run_id.as_deref(),
            "attachment_staged",
            json!({
                "attachment_id": staged.attachment_id,
                "kind": staged.kind,
                "name": staged.name,
                "stored_path": staged.stored_path,
            }),
        );
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub async fn attach_task_link_inner(
        &self,
        task_id: &str,
        url: &str,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        if project_ctx.project_id != dir.project_id {
            return Err("项目能力上下文与当前已打开项目不一致".to_string());
        }
        let mut session = self.get_owned_session(task_id, &identity, &dir)?;
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return Err("链接地址不能为空".to_string());
        }
        if !project_ctx.external_network_enabled {
            return Err("本项目已关闭外网，链接不会被抓取".to_string());
        }
        let policy = build_controlled_link_policy(&project_ctx, session.mode);
        let resp = self
            .tool_broker
            .controlled_fetch_link_attachment(&policy, link_fetch_request(trimmed))
            .await
            .map_err(|e| format!("受控链接抓取被拦截或失败：{e}"))?;

        let body_text = String::from_utf8_lossy(&resp.body);
        let line_count = body_text.lines().count() as u32;
        let preview_raw: String = body_text.chars().take(240).collect();
        let governance_summary = scrub_summary_for_read_only(preview_raw.trim());
        let body_sha256 = rj_journal::sha256_hex(&resp.body);
        let attachment_id = format!("att-{}", &Uuid::new_v4().simple().to_string()[..10]);
        let fetched_at = Utc::now().to_rfc3339();

        let att = StagedAttachment {
            attachment_id: attachment_id.clone(),
            kind: AttachmentKind::Link,
            name: resp.final_url.clone(),
            stored_path: None,
            url: Some(resp.final_url.clone()),
            size_bytes: resp.body.len() as u64,
            mime_type: resp
                .content_type
                .clone()
                .or_else(|| Some("text/html".into())),
            sha256: Some(sha256_link_url(trimmed)),
            fetch_status: Some(format!("HTTP {} · 已受控抓取并缓存", resp.status)),
        };

        // Wire controlled link attachment into project `knowledge-cache/links/` (step 20).
        if let Ok(kn_store) = LocalKnowledgeStore::open(&dir.knowledge_cache_dir) {
            let _ = kn_store.record_controlled_link(CachedControlledLink {
                attachment_id: attachment_id.clone(),
                project_id: dir.project_id.clone(),
                task_id: task_id.to_string(),
                run_id: session.active_run_id.clone(),
                original_url: trimmed.to_string(),
                final_url: resp.final_url,
                status: resp.status,
                content_type: resp.content_type,
                body_sha256,
                byte_size: resp.body.len() as u64,
                line_count,
                governance_summary: if governance_summary.is_empty() {
                    format!("HTTP {} 响应正文（{} bytes）", resp.status, resp.body.len())
                } else {
                    governance_summary
                },
                fetched_at,
            });
        }

        session.staged_attachments.push(att.clone());
        session.updated_at = Utc::now().to_rfc3339();
        let _ = record_session_journal_event(
            coord.store(),
            task_id,
            session.active_run_id.as_deref(),
            "link_attachment_fetched",
            json!({
                "attachment_id": att.attachment_id,
                "url": att.url,
                "status": att.fetch_status,
            }),
        );
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub fn remove_task_attachment_inner(
        &self,
        task_id: &str,
        attachment_id: &str,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, _coord, auth_proj) = self.require_active_project_and_coord()?;
        let mut session = self.get_owned_session(task_id, &identity, &dir)?;
        session
            .staged_attachments
            .retain(|a| a.attachment_id != attachment_id);
        session.updated_at = Utc::now().to_rfc3339();
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub fn check_draft_mode_config_inner(
        &self,
        task_id: &str,
        latest_config: ModeConfig,
    ) -> Result<DraftModeCheckView, String> {
        let (identity, dir, _coord, auth_proj) = self.require_active_project_and_coord()?;
        let mut session = self.get_owned_session(task_id, &identity, &dir)?;
        let (changed, notice) = match check_draft_send_mode_config(&mut session, &latest_config) {
            DraftSendCheck::RequiresUserConfirmation(n) => {
                session.updated_at = Utc::now().to_rfc3339();
                self.persist_session(&dir, &session)?;
                (true, Some(n))
            }
            DraftSendCheck::Ready { .. } => (false, None),
        };
        let view = self.build_view_for_session(&session, &identity, &dir, &auth_proj)?;
        Ok(DraftModeCheckView {
            changed,
            notice,
            session: view,
        })
    }

    pub fn send_task_message_inner(
        &self,
        req: SendTaskMessageRequest,
        latest_config_override: Option<ModeConfig>,
    ) -> Result<SendTaskMessageOutcome, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        if project_ctx.project_id != dir.project_id {
            return Err("项目能力上下文与当前已打开项目不一致".to_string());
        }
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;

        if matches!(
            session.state.as_str(),
            "cancelled" | "succeeded" | "failed" | "outcome_unknown"
        ) {
            return Err(format!(
                "任务当前状态为 {}，无法继续发送消息",
                session.state
            ));
        }

        let clean_text = req.text.trim();
        if clean_text.is_empty()
            && session.staged_attachments.is_empty()
            && req.slash_command.is_none()
        {
            return Err("请输入任务内容或添加附件后再发送".to_string());
        }

        // 1. Check draft-period mode_config updates before launching first Run (06 §5.1 / §14).
        if session.state == "draft" {
            let latest_cfg = latest_config_override.unwrap_or_else(|| {
                self.mode_config
                    .read()
                    .ok()
                    .and_then(|g| g.clone())
                    .filter(|c| c.project_id == dir.project_id)
                    .unwrap_or_else(|| default_mode_config(&dir.project_id))
            });
            if let DraftSendCheck::RequiresUserConfirmation(notice) =
                check_draft_send_mode_config(&mut session, &latest_cfg)
            {
                if !req.confirm_mode_config_update {
                    session.updated_at = Utc::now().to_rfc3339();
                    self.persist_session(&dir, &session)?;
                    let view =
                        self.build_view_for_session(&session, &identity, &dir, &auth_proj)?;
                    return Ok(SendTaskMessageOutcome {
                        status: "requires_mode_config_confirmation".into(),
                        mode_config_notice: Some(notice.clone()),
                        warning_message: Some(notice.summary),
                        blocking_reasons: Vec::new(),
                        session: view,
                        registered_run_id: None,
                    });
                }
            }
        }

        let roles_by_id = self.roles_map()?;
        let catalog = self.current_catalog();
        let assignments = session
            .mode_config_session
            .frozen_assignments
            .as_deref()
            .unwrap_or(&session.mode_config_session.current_assignments);
        let participants = build_participants(
            assignments,
            &roles_by_id,
            &catalog,
            &project_ctx,
            session.mode,
            session.has_local_code,
        );

        // Resolve target role if `@角色` was specified.
        let target_participant = if let Some(target_id) = &req.target_role_id {
            participants
                .iter()
                .find(|p| p.role_id == *target_id)
                .ok_or_else(|| format!("目标角色 '{target_id}' 不在本任务参与者中"))?
                .clone()
        } else {
            participants
                .first()
                .cloned()
                .ok_or_else(|| "当前任务没有可用的参与角色".to_string())?
        };

        // 2. Validate `@` references against current account + active project ACL ∩ target role capabilities (A18).
        let materials = list_project_materials(&dir);
        let (knowledge_auth, knowledge_store) =
            self.knowledge_auth_context_for(&identity, &dir, &project_ctx)?;
        let project_tasks = self.current_project_tasks(&identity, &dir);
        let ref_delivery_notes = validate_references_for_project(
            &session,
            &req.references,
            &participants,
            &materials,
            &dir,
            Some(&target_participant),
            &knowledge_auth,
            &project_tasks,
        )?;
        if session.pinned_knowledge_snapshot_id.is_none() {
            if let Some(snap_id) = knowledge_store
                .pinned_task_snapshot(&session.task_id)
                .ok()
                .flatten()
                .or_else(|| {
                    knowledge_store
                        .cached_snapshot()
                        .ok()
                        .flatten()
                        .map(|s| s.knowledge_snapshot_id)
                })
            {
                let _ = knowledge_store.pin_task_snapshot(&session.task_id, &snap_id);
                session.pinned_knowledge_snapshot_id = Some(snap_id);
            }
        }

        // 3. Enforce permission/credential prompts (06 §14 item 5).
        let (has_pat, req_pat) =
            self.gitlab_pat_status_for_project(&identity.account_id, Some(&auth_proj));
        let approval_warning = self
            .approval
            .active_warning_for_task(&session.task_id)
            .ok()
            .flatten();
        let prompts = compute_permission_prompts(
            &session,
            &participants,
            &project_ctx,
            has_pat,
            req_pat,
            approval_warning.as_deref(),
        );
        let blocking: Vec<String> = prompts
            .iter()
            .filter(|p| {
                p.severity == "blocking" && !(p.read_only_allowed && req.read_only_diagnosis)
            })
            .map(|p| p.message.clone())
            .collect();
        if !blocking.is_empty() {
            let view = self.build_view_for_session(&session, &identity, &dir, &auth_proj)?;
            return Ok(SendTaskMessageOutcome {
                status: "blocked".into(),
                mode_config_notice: None,
                warning_message: Some(blocking.join("；")),
                blocking_reasons: blocking,
                session: view,
                registered_run_id: None,
            });
        }

        // 4. Image vision routing check (06 §14 item 3, A18).
        let (vision_deliveries, any_can_see) =
            compute_vision_deliveries(&session.staged_attachments, &participants);
        if session
            .staged_attachments
            .iter()
            .any(|a| a.kind == AttachmentKind::Img)
            && !any_can_see
            && !req.acknowledge_no_vision
        {
            let view = self.build_view_for_session(&session, &identity, &dir, &auth_proj)?;
            return Ok(SendTaskMessageOutcome {
                status: "requires_no_vision_confirmation".into(),
                mode_config_notice: None,
                warning_message: Some(
                    "当前任务没有支持视觉输入的角色/模型，图片将仅以占位文字传递；是否仍要发送？"
                        .into(),
                ),
                blocking_reasons: Vec::new(),
                session: view,
                registered_run_id: None,
            });
        }

        // 5. Auto-name locally on first send if user hasn't edited title (06 §14 item 4).
        let was_draft = session.state == "draft";
        if was_draft && !session.title_edited {
            session.title = generate_auto_title(clean_text, &session.staged_attachments);
            session.title_auto = true;
            if let Some(mut rec) = coord
                .store()
                .get_task(&session.task_id)
                .map_err(|e| e.to_string())?
            {
                rec.title = session.title.clone();
                rec.updated_at = Utc::now().to_rfc3339();
                coord.store().upsert_task(&rec).map_err(|e| e.to_string())?;
            }
            let _ = record_session_journal_event(
                coord.store(),
                &session.task_id,
                None,
                "task_auto_named",
                json!({ "title": session.title }),
            );
        }

        if !was_draft {
            session
                .mode_config_session
                .resolve_for_subsequent_run(None, &catalog)
                .map_err(|e| e.to_string())?;
        }

        // 6. Freeze mode_config_revision, start coordinator Run, and register Run in ApprovalService
        // BEFORE any ToolBroker activation/authorization (review-16-r3 & step-17 wiring contract).
        let run_id = freeze_and_launch_coordinator_run(&coord, &mut session, &catalog)?;
        register_task_run_in_approval(
            &self.approval,
            &session,
            &project_ctx,
            &target_participant,
            &run_id,
        )?;
        self.tool_broker.set_run_egress_policy(
            &run_id,
            build_controlled_link_policy(&project_ctx, session.mode),
        );

        let sent_attachments = std::mem::take(&mut session.staged_attachments);
        let now = Utc::now().to_rfc3339();
        let display_text = if !clean_text.is_empty() {
            clean_text.to_string()
        } else if let Some(cmd) = &req.slash_command {
            cmd.clone()
        } else {
            "（见附件）".to_string()
        };

        session.timeline.push(TimelineEvent {
            event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
            kind: "user".into(),
            timestamp: now.clone(),
            actor_role_id: None,
            actor_role_name: Some(identity.display_name.clone()),
            actor_cli: None,
            text: display_text.clone(),
            attachments: sent_attachments,
            references: req.references.clone(),
            vision_deliveries: vision_deliveries.clone(),
            approval_mode: None,
        });

        let frozen_rev = session
            .mode_config_session
            .frozen_revision
            .clone()
            .unwrap_or_else(|| session.mode_config_session.latest_revision.clone());
        let ro_note = if req.read_only_diagnosis {
            "（只读诊断模式：不触发源码取码或部署）"
        } else {
            ""
        };
        let target_note = if req.target_role_id.is_some() {
            format!("已按 @{} 定向路由；", target_participant.role_name)
        } else {
            String::new()
        };
        let ref_note = if ref_delivery_notes.is_empty() {
            String::new()
        } else {
            format!("（{}）", ref_delivery_notes.join("；"))
        };
        session.timeline.push(TimelineEvent {
            event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
            kind: "agent".into(),
            timestamp: now,
            actor_role_id: Some(target_participant.role_id.clone()),
            actor_role_name: Some(target_participant.role_name.clone()),
            actor_cli: Some(target_participant.cli),
            text: format!(
                "{target_note}Run `{run_id}` 已在 ApprovalService 与 ToolBroker 门控就绪（配置冻结 {frozen_rev}，模型 {}）{ro_note}{ref_note}。完整模式执行闭环将在第 22–24 步接入。",
                target_participant.model_id
            ),
            attachments: Vec::new(),
            references: Vec::new(),
            vision_deliveries,
            approval_mode: Some(session.approval_mode),
        });

        let _ = record_session_journal_event(
            coord.store(),
            &session.task_id,
            Some(&run_id),
            "task_message_sent",
            json!({
                "target_role_id": target_participant.role_id,
                "frozen_revision": frozen_rev,
                "read_only_diagnosis": req.read_only_diagnosis,
            }),
        );

        self.persist_session(&dir, &session)?;
        let view = self.build_view_for_session(&session, &identity, &dir, &auth_proj)?;
        Ok(SendTaskMessageOutcome {
            status: "sent".into(),
            mode_config_notice: None,
            warning_message: None,
            blocking_reasons: Vec::new(),
            session: view,
            registered_run_id: Some(run_id),
        })
    }

    pub fn pause_task_session_inner(&self, task_id: &str) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let mut session = self.get_owned_session(task_id, &identity, &dir)?;
        let rec = coord
            .pause_task(task_id, "user_requested_pause")
            .map_err(|e| e.to_string())?;
        session.state = rec.state;
        session.updated_at = Utc::now().to_rfc3339();
        session.timeline.push(TimelineEvent {
            event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
            kind: "status".into(),
            timestamp: session.updated_at.clone(),
            actor_role_id: None,
            actor_role_name: None,
            actor_cli: None,
            text: "已请求暂停：当前步骤结束后暂停（保留会话与暂停上下文）".into(),
            attachments: Vec::new(),
            references: Vec::new(),
            vision_deliveries: Vec::new(),
            approval_mode: None,
        });
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub fn stop_task_session_inner(
        &self,
        task_id: &str,
        confirmed_stopped: bool,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let mut session = self.get_owned_session(task_id, &identity, &dir)?;
        let reason = if confirmed_stopped {
            "user_requested_stop_confirmed"
        } else {
            "user_requested_stop_unconfirmed"
        };
        let rec = coord
            .stop_task(task_id, confirmed_stopped, reason)
            .map_err(|e| e.to_string())?;
        if confirmed_stopped {
            if let Some(old_run) = session.active_run_id.take() {
                self.approval.detach_run(&old_run);
                self.tool_broker.stop_run(&old_run);
            }
        }
        session.state = rec.state;
        session.updated_at = Utc::now().to_rfc3339();
        session.timeline.push(TimelineEvent {
            event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
            kind: if confirmed_stopped {
                "status"
            } else {
                "blocked"
            }
            .into(),
            timestamp: session.updated_at.clone(),
            actor_role_id: None,
            actor_role_name: None,
            actor_cli: None,
            text: if confirmed_stopped {
                "任务已停止并确认全部子进程退出".into()
            } else {
                "停止待核实：状态保留为 outcome_unknown，写锁继续持有直至核实".into()
            },
            attachments: Vec::new(),
            references: Vec::new(),
            vision_deliveries: Vec::new(),
            approval_mode: None,
        });
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub fn list_project_artifacts_inner(&self) -> Result<Vec<ArtifactBundleView>, String> {
        let (_identity, dir, _coord, _auth_proj) = self.require_active_project_and_coord()?;
        self.artifacts
            .list_project_bundles(&dir.artifacts_dir, &dir.project_id)
            .map_err(|e| e.to_string())
    }

    pub fn get_artifact_bundle_inner(
        &self,
        artifact_id: &str,
    ) -> Result<ArtifactBundleView, String> {
        let (_identity, dir, _coord, _auth_proj) = self.require_active_project_and_coord()?;
        self.artifacts
            .get_bundle(&dir.artifacts_dir, &dir.project_id, artifact_id)
            .map_err(|e| e.to_string())
    }

    pub fn create_task_artifact_version_inner(
        &self,
        req: CreateTaskArtifactRequest,
    ) -> Result<ArtifactBundleView, String> {
        let (identity, dir, coord, _auth_proj) = self.require_active_project_and_coord()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
        if session.state == "draft" {
            return Err("空会话尚未启动，请先发送任务消息后再生成成果".to_string());
        }
        let producer = ArtifactProducer {
            actor_type: "human".into(),
            role_id: identity.account_id.clone(),
            role_name: identity.display_name.clone(),
            cli: None,
            model_id: None,
            upstream_resolved_model: None,
            run_id: None,
        };

        let ver = self
            .artifacts
            .create_version(
                &dir.artifacts_dir,
                CreateArtifactVersionInput {
                    artifact_id: req.artifact_id,
                    project_id: dir.project_id.clone(),
                    task_id: session.task_id.clone(),
                    account_id: identity.account_id.clone(),
                    kind: req.kind,
                    format: "markdown".into(),
                    title: req.title,
                    summary: req.summary,
                    body_markdown: req.body_markdown,
                    tables: req.tables,
                    citations: req.citations,
                    evidence_gaps: req.evidence_gaps,
                    input_versions: req.input_versions,
                    producer,
                },
            )
            .map_err(|e| e.to_string())?;

        session.updated_at = Utc::now().to_rfc3339();
        session.timeline.push(TimelineEvent {
            event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
            kind: "artifact".into(),
            timestamp: session.updated_at.clone(),
            actor_role_id: None,
            actor_role_name: Some(ver.producer.role_name.clone()),
            actor_cli: None,
            text: format!(
                "已生成成果「{}」v{}（sha256: {}，引用 {} 条，证据缺口 {} 项）",
                ver.title,
                ver.version,
                ver.content_sha256.chars().take(12).collect::<String>(),
                ver.citations.len(),
                ver.evidence_gaps.len()
            ),
            attachments: Vec::new(),
            references: Vec::new(),
            vision_deliveries: Vec::new(),
            approval_mode: None,
        });
        let _ = record_session_journal_event(
            coord.store(),
            &session.task_id,
            session.active_run_id.as_deref(),
            "artifact_version_created",
            json!({
                "artifact_id": ver.artifact_id,
                "version": ver.version,
                "content_sha256": ver.content_sha256,
            }),
        );
        self.persist_session(&dir, &session)?;
        self.artifacts
            .get_bundle(&dir.artifacts_dir, &dir.project_id, &ver.artifact_id)
            .map_err(|e| e.to_string())
    }

    pub fn submit_artifact_review_inner(
        &self,
        req: SubmitTaskArtifactReviewRequest,
    ) -> Result<ArtifactBundleView, String> {
        let (identity, dir, coord, _auth_proj) = self.require_active_project_and_coord()?;
        let _ver = self
            .artifacts
            .load_version(&dir.artifacts_dir, &req.artifact_id, req.artifact_version)
            .map_err(|e| e.to_string())?;
        if _ver.project_id != dir.project_id {
            return Err("无权审查其他项目的成果".to_string());
        }
        let reviewer_type = req.reviewer_type.unwrap_or_else(|| "human".to_string());
        let (reviewer_id, reviewer_name) = if reviewer_type == "human" {
            (identity.account_id.clone(), identity.display_name.clone())
        } else {
            (
                req.reviewer_id.unwrap_or_else(|| "r-reviewer".into()),
                req.reviewer_name.unwrap_or_else(|| "审查员".into()),
            )
        };
        let review = self
            .artifacts
            .add_review(
                &dir.artifacts_dir,
                SubmitReviewInput {
                    artifact_id: req.artifact_id.clone(),
                    artifact_version: req.artifact_version,
                    reviewer_type,
                    reviewer_id,
                    reviewer_name,
                    cli: req.cli,
                    model_id: req.model_id,
                    status: req.status,
                    findings: req.findings,
                    summary: req.summary,
                },
            )
            .map_err(|e| e.to_string())?;
        let _ = record_session_journal_event(
            coord.store(),
            &_ver.task_id,
            None,
            "artifact_reviewed",
            json!({
                "review_id": review.review_id,
                "artifact_id": review.artifact_id,
                "artifact_version": review.artifact_version,
                "status": review.status,
            }),
        );
        self.artifacts
            .get_bundle(&dir.artifacts_dir, &dir.project_id, &req.artifact_id)
            .map_err(|e| e.to_string())
    }

    pub fn resolve_artifact_finding_inner(
        &self,
        artifact_id: &str,
        review_id: &str,
        finding_id: &str,
    ) -> Result<ArtifactBundleView, String> {
        let (_identity, dir, _coord, _auth_proj) = self.require_active_project_and_coord()?;
        self.artifacts
            .resolve_review_finding(&dir.artifacts_dir, artifact_id, review_id, finding_id)
            .map_err(|e| e.to_string())?;
        self.artifacts
            .get_bundle(&dir.artifacts_dir, &dir.project_id, artifact_id)
            .map_err(|e| e.to_string())
    }

    pub fn diff_artifact_versions_inner(
        &self,
        artifact_id: &str,
        from_version: u32,
        to_version: u32,
    ) -> Result<ArtifactDiff, String> {
        let (_identity, dir, _coord, _auth_proj) = self.require_active_project_and_coord()?;
        self.artifacts
            .diff_versions(
                &dir.artifacts_dir,
                &dir.project_id,
                artifact_id,
                from_version,
                to_version,
            )
            .map_err(|e| e.to_string())
    }

    async fn post_cloud_sync_json(
        &self,
        endpoint: &str,
        payload: &serde_json::Value,
    ) -> Result<CloudSyncOutcome, String> {
        let base_url = self.auth.config().cloud_base_url;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| e.to_string())?;
        let mut http_req = client
            .post(format!("{}{}", base_url.trim_end_matches('/'), endpoint))
            .json(payload);
        if let Ok(tok) = self.auth.bearer_token() {
            http_req = http_req.bearer_auth(tok);
        }

        match http_req.send().await {
            Err(err) => Ok(CloudSyncOutcome::TransientOffline(err.to_string())),
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    let val = resp
                        .json::<serde_json::Value>()
                        .await
                        .map_err(|e| format!("云端返回无效 JSON 响应：{e}"))?;
                    Ok(CloudSyncOutcome::Synced(val))
                } else if status.is_server_error() {
                    Ok(CloudSyncOutcome::TransientOffline(format!(
                        "HTTP {}",
                        status.as_u16()
                    )))
                } else {
                    let raw = resp.text().await.unwrap_or_default();
                    let reason = extract_cloud_error_reason(status.as_u16(), &raw);
                    Ok(CloudSyncOutcome::Rejected {
                        status: status.as_u16(),
                        reason,
                    })
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_cloud_rejection(
        &self,
        coord: &PersistentCoordinator,
        identity: &SessionIdentity,
        dir: &LocalProjectDir,
        task_id: &str,
        journal_kind: &str,
        action_label: &str,
        artifact_id: &str,
        artifact_title: &str,
        version: u32,
        status: u16,
        reason: &str,
    ) {
        let _ = record_session_journal_event(
            coord.store(),
            task_id,
            None,
            journal_kind,
            json!({
                "artifact_id": artifact_id,
                "version": version,
                "http_status": status,
                "reason": reason,
            }),
        );
        if let Ok(mut session) = self.get_owned_session(task_id, identity, dir) {
            session.updated_at = Utc::now().to_rfc3339();
            session.timeline.push(TimelineEvent {
                event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
                kind: "blocked".into(),
                timestamp: session.updated_at.clone(),
                actor_role_id: None,
                actor_role_name: Some(identity.display_name.clone()),
                actor_cli: None,
                text: format!(
                    "云端拒绝{action_label}「{artifact_title} v{version}」（HTTP {status}）：{reason}"
                ),
                attachments: Vec::new(),
                references: Vec::new(),
                vision_deliveries: Vec::new(),
                approval_mode: None,
            });
            let _ = self.persist_session(dir, &session);
        }
    }

    pub async fn accept_artifact_version_inner(
        &self,
        req: AcceptTaskArtifactRequest,
    ) -> Result<ArtifactBundleView, String> {
        let (identity, dir, coord, _auth_proj) = self.require_active_project_and_coord()?;
        let ver = self
            .artifacts
            .load_version(&dir.artifacts_dir, &req.artifact_id, req.artifact_version)
            .map_err(|e| e.to_string())?;
        if ver.project_id != dir.project_id {
            return Err("无权接受其他项目的成果".to_string());
        }

        // Reject any spoofed agent actor type.
        if req.actor_type.as_deref() == Some("agent") {
            return Err("Agent 不能代为提交真人接受记录（01 §4）".to_string());
        }

        let decision = req.decision;
        let accept_input = AcceptArtifactInput {
            project_id: dir.project_id.clone(),
            artifact_id: req.artifact_id.clone(),
            artifact_version: req.artifact_version,
            actor_account_id: identity.account_id.clone(),
            actor_display_name: identity.display_name.clone(),
            actor_type: AcceptanceActorType::Human,
            decision,
            comment: req.comment.clone(),
        };
        self.artifacts
            .precheck_acceptance(&dir.artifacts_dir, &accept_input)
            .map_err(|e| e.to_string())?;

        let decision_str = match decision {
            AcceptanceDecision::Accepted => "accepted",
            AcceptanceDecision::Rejected => "rejected",
        };
        let payload = json!({
            "project_id": dir.project_id,
            "artifact_id": req.artifact_id,
            "artifact_version": req.artifact_version,
            "decision": decision_str,
            "comment": req.comment,
        });

        let (cloud_acceptance_id, cloud_synced, offline_reason) = match self
            .post_cloud_sync_json("/desktop/v1/acceptances", &payload)
            .await?
        {
            CloudSyncOutcome::Synced(val) => {
                let id = val
                    .get("acceptance_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "云端接受响应缺少 acceptance_id".to_string())?;
                (Some(id.to_string()), true, None)
            }
            CloudSyncOutcome::TransientOffline(reason) => {
                let _ = coord.store().enqueue_outbox(
                    &format!("ob-{}", &Uuid::new_v4().simple().to_string()[..10]),
                    &format!(
                        "accept:{}:{}:v{}:{}",
                        dir.project_id, req.artifact_id, req.artifact_version, identity.account_id
                    ),
                    "/desktop/v1/acceptances",
                    payload,
                );
                (None, false, Some(reason))
            }
            CloudSyncOutcome::Rejected { status, reason } => {
                self.record_cloud_rejection(
                    &coord,
                    &identity,
                    &dir,
                    &ver.task_id,
                    "artifact_accept_cloud_rejected",
                    "接受成果",
                    &ver.artifact_id,
                    &ver.title,
                    ver.version,
                    status,
                    &reason,
                );
                return Err(format!(
                    "云端拒绝接受成果「{} v{}」（HTTP {status}）：{reason}",
                    ver.title, ver.version
                ));
            }
        };

        let recorded = self
            .artifacts
            .accept_version(
                &dir.artifacts_dir,
                accept_input,
                cloud_acceptance_id,
                cloud_synced,
            )
            .map_err(|e| e.to_string())?;

        let _ = record_session_journal_event(
            coord.store(),
            &ver.task_id,
            None,
            "artifact_accepted",
            json!({
                "acceptance_id": recorded.acceptance_id,
                "artifact_id": recorded.artifact_id,
                "artifact_version": recorded.artifact_version,
                "artifact_sha256": recorded.artifact_sha256,
                "actor_account_id": recorded.actor_account_id,
                "decision": decision_str,
                "cloud_synced": recorded.cloud_synced,
                "offline_reason": offline_reason,
            }),
        );

        if let Ok(mut session) = self.get_owned_session(&ver.task_id, &identity, &dir) {
            session.updated_at = Utc::now().to_rfc3339();
            session.timeline.push(TimelineEvent {
                event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
                kind: "status".into(),
                timestamp: session.updated_at.clone(),
                actor_role_id: None,
                actor_role_name: Some(identity.display_name.clone()),
                actor_cli: None,
                text: format!(
                    "{} {}了「{} v{}」（不等于生产发布许可）",
                    identity.display_name,
                    if decision == AcceptanceDecision::Accepted {
                        "接受"
                    } else {
                        "退回"
                    },
                    ver.title,
                    ver.version
                ),
                attachments: Vec::new(),
                references: Vec::new(),
                vision_deliveries: Vec::new(),
                approval_mode: None,
            });
            let _ = self.persist_session(&dir, &session);
        }

        self.artifacts
            .get_bundle(&dir.artifacts_dir, &dir.project_id, &req.artifact_id)
            .map_err(|e| e.to_string())
    }

    pub fn export_artifact_version_inner(
        &self,
        artifact_id: &str,
        version: u32,
        format: ExportFormat,
    ) -> Result<ExportResult, String> {
        let (_identity, dir, coord, _auth_proj) = self.require_active_project_and_coord()?;
        let res = self
            .artifacts
            .export_version(
                &dir.artifacts_dir,
                &dir.project_id,
                artifact_id,
                version,
                format,
                None,
            )
            .map_err(|e| e.to_string())?;
        let ver = self
            .artifacts
            .load_version(&dir.artifacts_dir, artifact_id, version)
            .map_err(|e| e.to_string())?;
        let _ = record_session_journal_event(
            coord.store(),
            &ver.task_id,
            None,
            "artifact_exported",
            json!({
                "artifact_id": res.artifact_id,
                "version": res.version,
                "format": res.format,
                "file_path": res.file_path,
                "sha256": res.sha256,
            }),
        );
        Ok(res)
    }

    pub async fn share_artifact_version_inner(
        &self,
        artifact_id: &str,
        version: u32,
    ) -> Result<ArtifactBundleView, String> {
        let (identity, dir, coord, _auth_proj) = self.require_active_project_and_coord()?;
        let ver = self
            .artifacts
            .load_version(&dir.artifacts_dir, artifact_id, version)
            .map_err(|e| e.to_string())?;
        if ver.project_id != dir.project_id {
            return Err("无权共享其他项目的成果".to_string());
        }

        let idempotency_key = format!(
            "share:{}:{}:v{}:{}",
            dir.project_id, ver.artifact_id, ver.version, ver.content_sha256
        );
        let payload = json!({
            "project_id": dir.project_id,
            "task_id": ver.task_id,
            "artifact_id": ver.artifact_id,
            "version": ver.version,
            "content_sha256": ver.content_sha256,
            "idempotency_key": idempotency_key,
            "title": ver.title,
            "kind": ver.kind,
        });

        let (cloud_synced, verified_sha, status_message, offline_reason) = match self
            .post_cloud_sync_json("/desktop/v1/artifacts", &payload)
            .await?
        {
            CloudSyncOutcome::Synced(val) => {
                let remote_sha = val
                    .get("verified_sha256")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&ver.content_sha256)
                    .to_string();
                if remote_sha != ver.content_sha256 {
                    return Err(format!(
                        "云端校验 sha256 不一致：expected {}, got {}",
                        ver.content_sha256, remote_sha
                    ));
                }
                (
                    true,
                    remote_sha,
                    "已显式上传并经云端校验 SHA-256（未自动同步其他本地材料或任务日志）"
                        .to_string(),
                    None,
                )
            }
            CloudSyncOutcome::TransientOffline(reason) => {
                let _ = coord.store().enqueue_outbox(
                    &format!("ob-{}", &Uuid::new_v4().simple().to_string()[..10]),
                    &idempotency_key,
                    "/desktop/v1/artifacts",
                    payload,
                );
                (
                    false,
                    ver.content_sha256.clone(),
                    "云端暂不可达，已写入本地 Outbox 幂等队列等待同步".to_string(),
                    Some(reason),
                )
            }
            CloudSyncOutcome::Rejected { status, reason } => {
                self.record_cloud_rejection(
                    &coord,
                    &identity,
                    &dir,
                    &ver.task_id,
                    "artifact_share_cloud_rejected",
                    "共享成果",
                    &ver.artifact_id,
                    &ver.title,
                    ver.version,
                    status,
                    &reason,
                );
                return Err(format!(
                    "云端拒绝共享成果「{} v{}」（HTTP {status}）：{reason}",
                    ver.title, ver.version
                ));
            }
        };

        let receipt = SharedArtifactReceipt {
            share_id: format!("shr-{}", &Uuid::new_v4().simple().to_string()[..10]),
            project_id: dir.project_id.clone(),
            artifact_id: ver.artifact_id.clone(),
            artifact_version: ver.version,
            content_sha256: ver.content_sha256.clone(),
            verified_sha256: verified_sha,
            idempotency_key,
            shared_by_account_id: identity.account_id.clone(),
            shared_at: Utc::now().to_rfc3339(),
            cloud_synced,
            status_message: status_message.clone(),
        };
        self.artifacts
            .record_share(
                &dir.artifacts_dir,
                &dir.project_id,
                artifact_id,
                version,
                receipt,
            )
            .map_err(|e| e.to_string())?;

        let _ = record_session_journal_event(
            coord.store(),
            &ver.task_id,
            None,
            "artifact_shared",
            json!({
                "artifact_id": ver.artifact_id,
                "version": ver.version,
                "content_sha256": ver.content_sha256,
                "cloud_synced": cloud_synced,
                "offline_reason": offline_reason,
            }),
        );

        if let Ok(mut session) = self.get_owned_session(&ver.task_id, &identity, &dir) {
            session.updated_at = Utc::now().to_rfc3339();
            session.timeline.push(TimelineEvent {
                event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
                kind: "status".into(),
                timestamp: session.updated_at.clone(),
                actor_role_id: None,
                actor_role_name: Some(identity.display_name.clone()),
                actor_cli: None,
                text: format!(
                    "已显式共享成果「{} v{}」：{}",
                    ver.title, ver.version, status_message
                ),
                attachments: Vec::new(),
                references: Vec::new(),
                vision_deliveries: Vec::new(),
                approval_mode: None,
            });
            let _ = self.persist_session(&dir, &session);
        }

        self.artifacts
            .get_bundle(&dir.artifacts_dir, &dir.project_id, artifact_id)
            .map_err(|e| e.to_string())
    }

    pub fn get_knowledge_overview_inner(&self) -> Result<KnowledgeOverview, String> {
        let (identity, dir, _coord, _auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        if project_ctx.project_id != dir.project_id {
            return Err("项目能力上下文与当前已打开项目不一致".to_string());
        }
        let (kn_ctx, store) = self.knowledge_auth_context_for(&identity, &dir, &project_ctx)?;
        self.knowledge
            .build_cached_overview(&kn_ctx, &store)
            .map_err(|e| e.to_string())
    }

    pub async fn search_project_knowledge_inner(
        &self,
        query: String,
        evidence_types: Vec<EvidenceType>,
        knowledge_snapshot_id: Option<String>,
        limit: Option<u32>,
        task_id: Option<String>,
    ) -> Result<KnowledgeSearchResponse, String> {
        let (identity, dir, coord, _auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        if project_ctx.project_id != dir.project_id {
            return Err("项目能力上下文与当前已打开项目不一致".to_string());
        }
        let (kn_ctx, store) = self.knowledge_auth_context_for(&identity, &dir, &project_ctx)?;
        let req = KnowledgeSearchRequest {
            project_id: dir.project_id.clone(),
            knowledge_snapshot_id,
            evidence_types,
            query,
            limit: limit.unwrap_or(20),
            run_id: None,
        };
        let res = self
            .knowledge
            .search(&kn_ctx, Some(&store), req, task_id.as_deref())
            .await
            .map_err(|e| e.to_string())?;
        if let Some(tid) = task_id.as_deref() {
            if let Ok(mut session) = self.get_owned_session(tid, &identity, &dir) {
                if session.pinned_knowledge_snapshot_id.is_none() {
                    session.pinned_knowledge_snapshot_id =
                        Some(res.snapshot.knowledge_snapshot_id.clone());
                    let _ = self.persist_session(&dir, &session);
                }
            }
            let _ = record_session_journal_event(
                coord.store(),
                tid,
                None,
                "knowledge_searched",
                json!({
                    "snapshot_id": res.snapshot.knowledge_snapshot_id,
                    "hits_count": res.hits.len(),
                }),
            );
        }
        Ok(res)
    }

    pub async fn query_project_graph_inner(
        &self,
        template_id: String,
        knowledge_snapshot_id: Option<String>,
        max_depth: Option<u32>,
        max_rows: Option<u32>,
        task_id: Option<String>,
    ) -> Result<GraphQueryResponse, String> {
        let (identity, dir, _coord, _auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        if project_ctx.project_id != dir.project_id {
            return Err("项目能力上下文与当前已打开项目不一致".to_string());
        }
        let (kn_ctx, store) = self.knowledge_auth_context_for(&identity, &dir, &project_ctx)?;
        let req = GraphQueryRequest {
            project_id: dir.project_id.clone(),
            template_id,
            knowledge_snapshot_id,
            params: BTreeMap::new(),
            max_depth: max_depth.unwrap_or(2),
            max_rows: max_rows.unwrap_or(50),
        };
        self.knowledge
            .graph_query(&kn_ctx, Some(&store), req, task_id.as_deref())
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn fetch_knowledge_snippet_inner(
        &self,
        evidence_id: String,
        knowledge_snapshot_id: String,
        purpose: String,
        accessed_via: Option<SnippetAccessChannel>,
        task_id: Option<String>,
        run_id: Option<String>,
    ) -> Result<KnowledgeSnippetResponse, String> {
        let (identity, dir, coord, _auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        if project_ctx.project_id != dir.project_id {
            return Err("项目能力上下文与当前已打开项目不一致".to_string());
        }
        let (kn_ctx, store) = self.knowledge_auth_context_for(&identity, &dir, &project_ctx)?;
        let channel = accessed_via.unwrap_or(SnippetAccessChannel::EvidenceViewer);
        let req = KnowledgeSnippetRequest {
            project_id: dir.project_id.clone(),
            knowledge_snapshot_id: knowledge_snapshot_id.clone(),
            evidence_id: evidence_id.clone(),
            purpose: purpose.clone(),
            run_id: run_id.clone(),
            accessed_via: Some(channel.as_str().to_string()),
        };
        let res = self
            .knowledge
            .fetch_snippet(&kn_ctx, Some(&store), req, channel, task_id.as_deref())
            .await
            .map_err(|e| e.to_string())?;
        if let Some(tid) = task_id.as_deref() {
            let _ = record_session_journal_event(
                coord.store(),
                tid,
                run_id.as_deref(),
                "knowledge_snippet_fetched",
                json!({
                    "evidence_id": evidence_id,
                    "snapshot_id": knowledge_snapshot_id,
                    "line_count": res.line_count,
                    "byte_count": res.byte_count,
                    "accessed_via": channel.as_str(),
                    "purpose": purpose,
                }),
            );
        }
        Ok(res)
    }

    pub fn pin_task_knowledge_snapshot_inner(
        &self,
        task_id: &str,
        knowledge_snapshot_id: &str,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let mut session = self.get_owned_session(task_id, &identity, &dir)?;
        let store =
            LocalKnowledgeStore::open(&dir.knowledge_cache_dir).map_err(|e| e.to_string())?;
        let pinned = store
            .pin_task_snapshot(task_id, knowledge_snapshot_id)
            .map_err(|e| e.to_string())?;
        session.pinned_knowledge_snapshot_id = Some(pinned.clone());
        session.updated_at = Utc::now().to_rfc3339();
        let _ = record_session_journal_event(
            coord.store(),
            task_id,
            session.active_run_id.as_deref(),
            "knowledge_snapshot_pinned",
            json!({ "knowledge_snapshot_id": pinned }),
        );
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }
}

enum CloudSyncOutcome {
    Synced(serde_json::Value),
    TransientOffline(String),
    Rejected { status: u16, reason: String },
}

fn extract_cloud_error_reason(status: u16, raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
        for key in ["detail", "message", "error", "reason"] {
            if let Some(s) = val.get(key).and_then(|v| v.as_str()) {
                let s = s.trim();
                if !s.is_empty() {
                    return s.to_string();
                }
            }
        }
    }
    if trimmed.is_empty() {
        format!("HTTP {status}")
    } else {
        trimmed.chars().take(240).collect()
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateTaskArtifactRequest {
    pub task_id: String,
    pub artifact_id: Option<String>,
    pub kind: String,
    pub title: String,
    pub summary: String,
    pub body_markdown: String,
    #[serde(default)]
    pub tables: Vec<ArtifactTable>,
    #[serde(default)]
    pub citations: Vec<SourceCitation>,
    #[serde(default)]
    pub evidence_gaps: Vec<EvidenceGap>,
    #[serde(default)]
    pub input_versions: Vec<InputArtifactRef>,
    pub producer_role_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SubmitTaskArtifactReviewRequest {
    pub artifact_id: String,
    pub artifact_version: u32,
    pub reviewer_type: Option<String>,
    pub reviewer_id: Option<String>,
    pub reviewer_name: Option<String>,
    pub cli: Option<String>,
    pub model_id: Option<String>,
    pub status: ReviewStatus,
    #[serde(default)]
    pub findings: Vec<ReviewFinding>,
    pub summary: String,
}

#[derive(Debug, Deserialize)]
pub struct AcceptTaskArtifactRequest {
    pub artifact_id: String,
    pub artifact_version: u32,
    pub actor_type: Option<String>,
    pub decision: AcceptanceDecision,
    pub comment: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RoleEffectiveView {
    pub effective: EffectiveRoleCapabilities,
    pub previews: Vec<CliConversionPreview>,
}

#[derive(Debug, Serialize)]
pub struct ModeConfigView {
    pub config: ModeConfig,
    pub diversity_warnings: Vec<String>,
    pub from_cloud: bool,
    pub cloud_error: Option<String>,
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
    state.apply_authorized_projects_refresh(projects.clone())?;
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

#[tauri::command]
fn list_roles(state: State<'_, AppState>) -> Result<Vec<RoleBundle>, String> {
    state.list_roles_inner()
}

#[tauri::command]
fn get_role_detail(state: State<'_, AppState>, role_id: String) -> Result<RoleBundle, String> {
    state.get_role_inner(&role_id)
}

#[tauri::command]
fn fork_role_as_personal(
    state: State<'_, AppState>,
    role_id: String,
    new_name: Option<String>,
) -> Result<RoleBundle, String> {
    state.fork_role_inner(&role_id, new_name)
}

#[tauri::command]
fn save_personal_role(
    state: State<'_, AppState>,
    role_id: String,
    content: RoleVersionContent,
    next_version: String,
) -> Result<RoleBundle, String> {
    state.save_personal_role_inner(&role_id, content, &next_version)
}

#[tauri::command]
fn compute_role_effective_view(
    state: State<'_, AppState>,
    role_id: String,
    cli: CliEngine,
    mode: TaskMode,
    has_local_code: bool,
) -> Result<RoleEffectiveView, String> {
    state.compute_role_effective_view_inner(&role_id, cli, mode, has_local_code)
}

#[tauri::command]
async fn fetch_project_mode_config(
    state: State<'_, AppState>,
    project_id: String,
) -> Result<ModeConfigView, String> {
    let _ = state.require_identity()?;
    let base_url = state.auth.config().cloud_base_url;
    let (config, from_cloud, cloud_error) =
        match fetch_mode_config_from_cloud(&base_url, None, &project_id).await {
            Ok(cfg) => (cfg, true, None),
            Err(err) => (
                default_mode_config(&project_id),
                false,
                Some(err.to_string()),
            ),
        };
    if let Ok(mut guard) = state.mode_config.write() {
        *guard = Some(config.clone());
    }
    let roles_by_id: BTreeMap<String, RoleBundle> = state
        .list_roles_inner()?
        .into_iter()
        .map(|r| (r.definition.role_id.clone(), r))
        .collect();
    let project_ctx = state.active_project_capability_context()?;
    if project_ctx.project_id != project_id {
        return Err("请求的项目与当前已打开项目不一致".to_string());
    }
    let diversity_warnings = validate_mode_config(
        &config,
        &roles_by_id,
        &state.current_catalog(),
        &project_ctx,
        &CliPlatformCapabilities::default(),
    )
    .unwrap_or_else(|_| config.diversity_warnings.clone());

    Ok(ModeConfigView {
        config,
        diversity_warnings,
        from_cloud,
        cloud_error,
    })
}

#[tauri::command]
fn list_task_sessions(
    state: State<'_, AppState>,
    project_id: Option<String>,
) -> Result<Vec<TaskSessionView>, String> {
    state.list_task_sessions_inner(project_id.as_deref())
}

#[tauri::command]
async fn create_task_session(
    state: State<'_, AppState>,
    mode: TaskMode,
) -> Result<TaskSessionView, String> {
    let _ = state.require_identity()?;
    let active_dir = state
        .active_project
        .read()
        .map_err(|_| "active project lock poisoned".to_string())?
        .clone()
        .ok_or_else(|| "请先打开一个已授权项目".to_string())?;
    let base_url = state.auth.config().cloud_base_url;
    let cached = state.mode_config.read().ok().and_then(|g| g.clone());
    let latest =
        resolve_latest_mode_config(&base_url, cached.as_ref(), &active_dir.project_id).await;
    if let Ok(mut guard) = state.mode_config.write() {
        *guard = Some(latest.clone());
    }
    state.create_task_session_inner(mode, Some(latest))
}

#[tauri::command]
fn get_task_session(
    state: State<'_, AppState>,
    task_id: String,
) -> Result<TaskSessionView, String> {
    state.get_task_session_inner(&task_id)
}

#[tauri::command]
fn rename_task_session(
    state: State<'_, AppState>,
    task_id: String,
    title: String,
) -> Result<TaskSessionView, String> {
    state.rename_task_session_inner(&task_id, &title)
}

#[tauri::command]
fn switch_task_approval_mode(
    state: State<'_, AppState>,
    task_id: String,
    mode: ApprovalMode,
) -> Result<TaskSessionView, String> {
    state.switch_task_approval_mode_inner(&task_id, mode)
}

#[tauri::command]
fn stage_task_attachment(
    state: State<'_, AppState>,
    task_id: String,
    kind: AttachmentKind,
    filename: String,
    bytes: Vec<u8>,
    mime_type: Option<String>,
) -> Result<TaskSessionView, String> {
    state.stage_task_attachment_inner(&task_id, kind, &filename, &bytes, mime_type)
}

#[tauri::command]
async fn attach_task_link(
    state: State<'_, AppState>,
    task_id: String,
    url: String,
) -> Result<TaskSessionView, String> {
    state.attach_task_link_inner(&task_id, &url).await
}

#[tauri::command]
fn remove_task_attachment(
    state: State<'_, AppState>,
    task_id: String,
    attachment_id: String,
) -> Result<TaskSessionView, String> {
    state.remove_task_attachment_inner(&task_id, &attachment_id)
}

#[tauri::command]
async fn check_draft_mode_config(
    state: State<'_, AppState>,
    task_id: String,
) -> Result<DraftModeCheckView, String> {
    let _ = state.require_identity()?;
    let active_dir = state
        .active_project
        .read()
        .map_err(|_| "active project lock poisoned".to_string())?
        .clone()
        .ok_or_else(|| "请先打开一个已授权项目".to_string())?;
    let base_url = state.auth.config().cloud_base_url;
    let cached = state.mode_config.read().ok().and_then(|g| g.clone());
    let latest =
        resolve_latest_mode_config(&base_url, cached.as_ref(), &active_dir.project_id).await;
    if let Ok(mut guard) = state.mode_config.write() {
        *guard = Some(latest.clone());
    }
    state.check_draft_mode_config_inner(&task_id, latest)
}

#[tauri::command]
async fn send_task_message(
    state: State<'_, AppState>,
    request: SendTaskMessageRequest,
) -> Result<SendTaskMessageOutcome, String> {
    let _ = state.require_identity()?;
    let active_dir = state
        .active_project
        .read()
        .map_err(|_| "active project lock poisoned".to_string())?
        .clone()
        .ok_or_else(|| "请先打开一个已授权项目".to_string())?;
    let base_url = state.auth.config().cloud_base_url;
    let cached = state.mode_config.read().ok().and_then(|g| g.clone());
    let latest =
        resolve_latest_mode_config(&base_url, cached.as_ref(), &active_dir.project_id).await;
    if let Ok(mut guard) = state.mode_config.write() {
        *guard = Some(latest.clone());
    }
    state.send_task_message_inner(request, Some(latest))
}

#[tauri::command]
fn pause_task_session(
    state: State<'_, AppState>,
    task_id: String,
) -> Result<TaskSessionView, String> {
    state.pause_task_session_inner(&task_id)
}

#[tauri::command]
fn stop_task_session(
    state: State<'_, AppState>,
    task_id: String,
    confirmed_stopped: bool,
) -> Result<TaskSessionView, String> {
    state.stop_task_session_inner(&task_id, confirmed_stopped)
}

#[tauri::command]
fn list_project_artifacts(state: State<'_, AppState>) -> Result<Vec<ArtifactBundleView>, String> {
    state.list_project_artifacts_inner()
}

#[tauri::command]
fn get_artifact_bundle(
    state: State<'_, AppState>,
    artifact_id: String,
) -> Result<ArtifactBundleView, String> {
    state.get_artifact_bundle_inner(&artifact_id)
}

#[tauri::command]
fn create_task_artifact_version(
    state: State<'_, AppState>,
    request: CreateTaskArtifactRequest,
) -> Result<ArtifactBundleView, String> {
    state.create_task_artifact_version_inner(request)
}

#[tauri::command]
fn submit_artifact_review(
    state: State<'_, AppState>,
    request: SubmitTaskArtifactReviewRequest,
) -> Result<ArtifactBundleView, String> {
    state.submit_artifact_review_inner(request)
}

#[tauri::command]
fn resolve_artifact_finding(
    state: State<'_, AppState>,
    artifact_id: String,
    review_id: String,
    finding_id: String,
) -> Result<ArtifactBundleView, String> {
    state.resolve_artifact_finding_inner(&artifact_id, &review_id, &finding_id)
}

#[tauri::command]
fn diff_artifact_versions(
    state: State<'_, AppState>,
    artifact_id: String,
    from_version: u32,
    to_version: u32,
) -> Result<ArtifactDiff, String> {
    state.diff_artifact_versions_inner(&artifact_id, from_version, to_version)
}

#[tauri::command]
async fn accept_artifact_version(
    state: State<'_, AppState>,
    request: AcceptTaskArtifactRequest,
) -> Result<ArtifactBundleView, String> {
    state.accept_artifact_version_inner(request).await
}

#[tauri::command]
fn export_artifact_version(
    state: State<'_, AppState>,
    artifact_id: String,
    version: u32,
    format: ExportFormat,
) -> Result<ExportResult, String> {
    state.export_artifact_version_inner(&artifact_id, version, format)
}

#[tauri::command]
async fn share_artifact_version(
    state: State<'_, AppState>,
    artifact_id: String,
    version: u32,
) -> Result<ArtifactBundleView, String> {
    state
        .share_artifact_version_inner(&artifact_id, version)
        .await
}

#[tauri::command]
fn get_knowledge_overview(state: State<'_, AppState>) -> Result<KnowledgeOverview, String> {
    state.get_knowledge_overview_inner()
}

#[tauri::command]
async fn search_project_knowledge(
    state: State<'_, AppState>,
    query: String,
    evidence_types: Option<Vec<EvidenceType>>,
    knowledge_snapshot_id: Option<String>,
    limit: Option<u32>,
    task_id: Option<String>,
) -> Result<KnowledgeSearchResponse, String> {
    state
        .search_project_knowledge_inner(
            query,
            evidence_types.unwrap_or_default(),
            knowledge_snapshot_id,
            limit,
            task_id,
        )
        .await
}

#[tauri::command]
async fn query_project_graph(
    state: State<'_, AppState>,
    template_id: String,
    knowledge_snapshot_id: Option<String>,
    max_depth: Option<u32>,
    max_rows: Option<u32>,
    task_id: Option<String>,
) -> Result<GraphQueryResponse, String> {
    state
        .query_project_graph_inner(
            template_id,
            knowledge_snapshot_id,
            max_depth,
            max_rows,
            task_id,
        )
        .await
}

#[tauri::command]
async fn fetch_knowledge_snippet(
    state: State<'_, AppState>,
    evidence_id: String,
    knowledge_snapshot_id: String,
    purpose: String,
    accessed_via: Option<SnippetAccessChannel>,
    task_id: Option<String>,
    run_id: Option<String>,
) -> Result<KnowledgeSnippetResponse, String> {
    state
        .fetch_knowledge_snippet_inner(
            evidence_id,
            knowledge_snapshot_id,
            purpose,
            accessed_via,
            task_id,
            run_id,
        )
        .await
}

#[tauri::command]
fn pin_task_knowledge_snapshot(
    state: State<'_, AppState>,
    task_id: String,
    knowledge_snapshot_id: String,
) -> Result<TaskSessionView, String> {
    state.pin_task_knowledge_snapshot_inner(&task_id, &knowledge_snapshot_id)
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
            delete_artifact_registry_credential,
            list_roles,
            get_role_detail,
            fork_role_as_personal,
            save_personal_role,
            compute_role_effective_view,
            fetch_project_mode_config,
            list_task_sessions,
            create_task_session,
            get_task_session,
            rename_task_session,
            switch_task_approval_mode,
            stage_task_attachment,
            attach_task_link,
            remove_task_attachment,
            check_draft_mode_config,
            send_task_message,
            pause_task_session,
            stop_task_session,
            list_project_artifacts,
            get_artifact_bundle,
            create_task_artifact_version,
            submit_artifact_review,
            resolve_artifact_finding,
            diff_artifact_versions,
            accept_artifact_version,
            export_artifact_version,
            share_artifact_version,
            get_knowledge_overview,
            search_project_knowledge,
            query_project_graph,
            fetch_knowledge_snippet,
            pin_task_knowledge_snapshot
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

    #[test]
    fn role_editor_backend_enforces_auth_gate_inheritance_and_effective_capabilities() {
        let store = Arc::new(rj_managed_git::MemoryCredentialStore::new());
        let state = AppState::with_credential_store(store).unwrap();
        let ws_dir = std::env::temp_dir().join(format!("rj-role-app-{}", Uuid::new_v4()));

        // Unauthenticated gate blocks role operations.
        assert!(state.list_roles_inner().is_err());
        assert!(state.fork_role_inner("r-researcher", None).is_err());

        state
            .auth
            .set_test_session(sample_identity("acc-demo-1"), sample_tokens())
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-restricted".into(),
                name: "Restricted Project".into(),
                capabilities: vec!["knowledge.search".into()],
                approval_mode_ceiling: "manual".into(),
                external_network_enabled: false,
                gitlab_instance_id: None,
                canonical_repo_https_url: None,
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        state
            .open_authorized_project_inner("proj-restricted")
            .unwrap();

        let roles = state.list_roles_inner().unwrap();
        assert!(roles.iter().any(|r| r.definition.role_id == "r-researcher"));

        // Fork research-class role -> inherits `is_research_class` and blocks clearing it.
        let forked = state
            .fork_role_inner("r-researcher", Some("个人调研".into()))
            .unwrap();
        assert!(forked.version.content.meta.is_research_class);
        let mut tampered = forked.version.content.clone();
        tampered.meta.is_research_class = false;
        assert!(state
            .save_personal_role_inner(&forked.definition.role_id, tampered, "0.2.0")
            .is_err());

        // Effective capability view blocks `web.search` when project external_network_enabled = false,
        // and blocks `Hermes` in `Ops` mode.
        let view = state
            .compute_role_effective_view_inner(
                &forked.definition.role_id,
                CliEngine::Hermes,
                TaskMode::Research,
                false,
            )
            .unwrap();
        assert!(view.effective.compatible);
        assert!(view
            .effective
            .capability_decisions
            .iter()
            .any(|d| d.capability == "web.search" && !d.granted));

        let ops_view = state
            .compute_role_effective_view_inner(
                &forked.definition.role_id,
                CliEngine::Hermes,
                TaskMode::Ops,
                true,
            )
            .unwrap();
        assert!(!ops_view.effective.compatible);

        // Logout clears role store; acc-demo-2 cannot see acc-demo-1's personal fork.
        state.logout_inner().unwrap();
        state
            .auth
            .set_test_session(sample_identity("acc-demo-2"), sample_tokens())
            .unwrap();
        let acc2_roles = state.list_roles_inner().unwrap();
        assert!(!acc2_roles
            .iter()
            .any(|r| r.definition.role_id == forked.definition.role_id));

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[tokio::test]
    async fn task_session_a18_empty_draft_auto_naming_attachments_and_run_registration() {
        let store = Arc::new(rj_managed_git::MemoryCredentialStore::new());
        let state = AppState::with_credential_store(store).unwrap();
        let ws_dir = std::env::temp_dir().join(format!("rj-task-app-{}", Uuid::new_v4()));

        // Shared Arc<ApprovalService> wiring across ToolBrokerService and ManagedGitService (review-16-r3).
        assert!(Arc::ptr_eq(
            &state.approval,
            state.tool_broker.approval_service().unwrap()
        ));
        assert!(Arc::ptr_eq(
            &state.approval,
            state.managed_git.approval_service().unwrap()
        ));

        // Unauthenticated gate blocks task session operations.
        assert!(state.list_task_sessions_inner(None).is_err());
        assert!(state
            .create_task_session_inner(TaskMode::Research, None)
            .is_err());

        // Login and bind workspace + open authorized project.
        state
            .auth
            .set_test_session(sample_identity("acc-demo-1"), sample_tokens())
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![
                AuthorizedProject {
                    project_id: "proj-demo-1".into(),
                    name: "Demo Project".into(),
                    capabilities: vec![
                        "knowledge.search".into(),
                        "knowledge.read".into(),
                        "web.search".into(),
                        "repository.checkout".into(),
                    ],
                    approval_mode_ceiling: "auto".into(),
                    external_network_enabled: true,
                    gitlab_instance_id: Some("gitlab-corp".into()),
                    canonical_repo_https_url: Some(
                        "https://gitlab.example.internal/rj/demo.git".into(),
                    ),
                },
                AuthorizedProject {
                    project_id: "proj-offline".into(),
                    name: "Offline Project".into(),
                    capabilities: vec!["knowledge.read".into()],
                    approval_mode_ceiling: "manual".into(),
                    external_network_enabled: false,
                    gitlab_instance_id: None,
                    canonical_repo_https_url: None,
                },
            ];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        let proj_dir = state.open_authorized_project_inner("proj-demo-1").unwrap();

        // 1. New task creates empty Draft session: no process, no quota consumed.
        let draft = state
            .create_task_session_inner(TaskMode::Research, None)
            .unwrap();
        assert_eq!(draft.state, "draft");
        assert_eq!(draft.title, "新任务");
        assert!(!draft.title_auto);
        assert!(!draft.process_spawned);
        assert!(!draft.model_quota_consumed);
        assert!(draft.mode_config_session.frozen_revision.is_none());
        assert!(draft.slash_commands.iter().all(|c| c.group == "命令"));

        // 2. Document staging copies file into `materials/` and exposes `@资料`.
        let staged_doc = state
            .stage_task_attachment_inner(
                &draft.task_id,
                AttachmentKind::Doc,
                "访谈纪要.md",
                b"# Interview Notes\nkey finding".as_slice(),
                Some("text/markdown".into()),
            )
            .unwrap();
        assert_eq!(staged_doc.staged_attachments.len(), 1);
        let mat_name = staged_doc.staged_attachments[0].name.clone();
        assert!(proj_dir.materials_dir.join(&mat_name).is_file());
        assert!(staged_doc.project_materials.contains(&mat_name));
        assert!(staged_doc
            .mention_items
            .iter()
            .any(|m| m.group == "资料" && m.label == mat_name));

        // Cross-project or traversal `@资料` reference is rejected.
        let bad_ref = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft.task_id.clone(),
                    text: "请分析".into(),
                    target_role_id: None,
                    references: vec![task_session::TaskReferenceChip {
                        kind: "file".into(),
                        id: "../secret.txt".into(),
                        label: "secret.txt".into(),
                    }],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .unwrap_err();
        assert!(bad_ref.contains("非法资料引用路径"));

        // 3. Approval mode ceiling check & journal audit persistence.
        let ceil_err = state
            .switch_task_approval_mode_inner(&draft.task_id, ApprovalMode::FullAccess)
            .unwrap_err();
        assert!(ceil_err.contains("ceiling") || ceil_err.contains("exceed"));
        let switched = state
            .switch_task_approval_mode_inner(&draft.task_id, ApprovalMode::Manual)
            .unwrap();
        assert_eq!(switched.approval_mode, ApprovalMode::Manual);
        {
            let j_guard = state.journal_store.read().unwrap();
            let journal = j_guard.as_ref().unwrap();
            let entries = journal.read_task_journal(&draft.task_id).unwrap();
            assert!(entries.iter().any(|e| e.kind == "approval_mode_switched"));
            assert!(entries
                .iter()
                .any(|e| e.kind == "approval_mode_switch_rejected"));
        }

        // 4. Draft mode_config update triggers confirmation before first send; confirm freezes revision.
        let mut updated_mc = default_mode_config("proj-demo-1");
        updated_mc.mode_config_revision = "mc-rev-2".into();
        let prompt_cfg = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft.task_id.clone(),
                    text: "整理访谈纪要输出调研报告。附带后续计划。".into(),
                    target_role_id: None,
                    references: vec![task_session::TaskReferenceChip {
                        kind: "file".into(),
                        id: mat_name.clone(),
                        label: mat_name,
                    }],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                Some(updated_mc.clone()),
            )
            .unwrap();
        assert_eq!(prompt_cfg.status, "requires_mode_config_confirmation");
        assert_eq!(
            prompt_cfg.mode_config_notice.unwrap().new_revision,
            "mc-rev-2"
        );

        let sent = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft.task_id.clone(),
                    text: "整理访谈纪要输出调研报告。附带后续计划。".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: true,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                Some(updated_mc),
            )
            .unwrap();
        assert_eq!(sent.status, "sent");
        assert_eq!(sent.session.title, "整理访谈纪要输出调研报告");
        assert!(sent.session.title_auto);
        assert_eq!(
            sent.session.mode_config_session.frozen_revision.as_deref(),
            Some("mc-rev-2")
        );

        // 5. Run registration & ToolBroker fail-closed vs registered allow.
        let unregistered_deny = state.tool_broker.check_tool_call_authorization(
            "run-unregistered-xyz",
            "knowledge",
            "rj_knowledge_search",
            &json!({}),
        );
        assert_eq!(unregistered_deny.unwrap_err().0, -32003);

        let run_id = sent.registered_run_id.expect("run_id must be registered");
        let mut meta = BTreeMap::new();
        meta.insert(
            "knowledge.rj_knowledge_search".to_string(),
            rj_tool_broker::ToolApprovalMetadata {
                required_capability: Some("knowledge.read".to_string()),
                ..Default::default()
            },
        );
        state
            .tool_broker
            .set_run_tool_approval_metadata(&run_id, meta);
        // Switch back to Auto so read-only local knowledge search auto-approves.
        state
            .switch_task_approval_mode_inner(&draft.task_id, ApprovalMode::Auto)
            .unwrap();
        let registered_ok = state.tool_broker.check_tool_call_authorization(
            &run_id,
            "knowledge",
            "rj_knowledge_search",
            &json!({}),
        );
        assert!(registered_ok.is_ok());

        // Research-class Hermes run MUST still deny repository_write even if attempted.
        let mut push_meta = BTreeMap::new();
        push_meta.insert(
            "git.rj_git_push".to_string(),
            rj_tool_broker::ToolApprovalMetadata {
                required_capability: Some("repository.write".to_string()),
                is_write: true,
                is_network: true,
                is_repo_write: true,
                ..Default::default()
            },
        );
        state
            .tool_broker
            .set_run_tool_approval_metadata(&run_id, push_meta);
        let forbidden_push = state.tool_broker.check_tool_call_authorization(
            &run_id,
            "git",
            "rj_git_push",
            &json!({}),
        );
        assert_eq!(forbidden_push.unwrap_err().0, -32003);

        // 6. SSRF link blocking when external network is enabled.
        let ssrf_err = state
            .attach_task_link_inner(&draft.task_id, "http://169.254.169.254/latest/meta-data/")
            .await
            .unwrap_err();
        assert!(ssrf_err.contains("受控链接抓取被拦截"));

        // 7. User manual rename is preserved and not overwritten on first send; image vision check.
        let renamed_draft = state
            .create_task_session_inner(TaskMode::Design, None)
            .unwrap();
        let renamed_draft = state
            .rename_task_session_inner(&renamed_draft.task_id, "我命名的设计会话")
            .unwrap();
        assert!(renamed_draft.title_edited);
        assert!(!renamed_draft.title_auto);

        let with_img = state
            .stage_task_attachment_inner(
                &renamed_draft.task_id,
                AttachmentKind::Img,
                "ui-mock.png",
                b"\x89PNG\r\n\x1a\nfake-png".as_slice(),
                Some("image/png".into()),
            )
            .unwrap();
        // Neither default role/model supports vision -> prompts user before send.
        let no_vision_prompt = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: with_img.task_id.clone(),
                    text: "请根据界面截图设计接口".into(),
                    target_role_id: Some("r-arch".into()),
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .unwrap();
        assert_eq!(no_vision_prompt.status, "requires_no_vision_confirmation");

        let acked = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: with_img.task_id,
                    text: "请根据界面截图设计接口".into(),
                    target_role_id: Some("r-arch".into()),
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: true,
                    read_only_diagnosis: false,
                },
                None,
            )
            .unwrap();
        assert_eq!(acked.status, "sent");
        assert_eq!(acked.session.title, "我命名的设计会话");
        assert!(!acked.session.title_auto);
        let user_ev = acked
            .session
            .timeline
            .iter()
            .find(|e| e.kind == "user")
            .unwrap();
        assert!(user_ev
            .vision_deliveries
            .iter()
            .all(|v| v.delivered_as == "placeholder"
                && v.placeholder_text
                    .as_deref()
                    .unwrap_or("")
                    .contains("当前角色无法查看")));

        // 8. Dev mode missing GitLab PAT blocks normal send but allows read_only_diagnosis.
        let dev_draft = state
            .create_task_session_inner(TaskMode::Dev, None)
            .unwrap();
        let blocked_dev = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: dev_draft.task_id.clone(),
                    text: "拉取仓库实现接口".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .unwrap();
        assert_eq!(blocked_dev.status, "blocked");
        assert!(blocked_dev
            .blocking_reasons
            .iter()
            .any(|r| r.contains("GitLab PAT")));

        let ro_dev = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: dev_draft.task_id.clone(),
                    text: "仅分析错误堆栈不拉取代码".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: true,
                },
                None,
            )
            .unwrap();
        assert_eq!(ro_dev.status, "sent");

        // 9. Pause and unconfirmed stop (`outcome_unknown`).
        let paused = state.pause_task_session_inner(&dev_draft.task_id).unwrap();
        assert_eq!(paused.state, "waiting_user");
        let unk = state
            .stop_task_session_inner(&dev_draft.task_id, false)
            .unwrap();
        assert_eq!(unk.state, "outcome_unknown");

        // 10. Offline project blocks link attachment without hitting network.
        state.open_authorized_project_inner("proj-offline").unwrap();
        let off_draft = state
            .create_task_session_inner(TaskMode::Research, None)
            .unwrap();
        let link_err = state
            .attach_task_link_inner(&off_draft.task_id, "https://example.com/report")
            .await
            .unwrap_err();
        assert!(link_err.contains("本项目已关闭外网"));

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[test]
    fn multi_role_partial_vision_delivery_only_sends_images_to_vision_capable_roles() {
        let mut catalog = default_model_catalog();
        catalog.push(ModelCatalogEntry {
            model_id: "ark-vision-pro".into(),
            provider_id: "volcengine".into(),
            supports_tool_calling: true,
            context_window: 131_072,
            supports_vision: true,
            supports_reasoning: true,
            supports_responses_api: true,
            available: true,
            emergency_disabled: false,
        });

        let mut roles_by_id = BTreeMap::new();
        for mut b in rj_roles::builtin_and_preset_roles() {
            if b.definition.role_id == "r-arch" {
                b.version.content.meta.model_requirements.requires_vision = true;
            }
            roles_by_id.insert(b.definition.role_id.clone(), b);
        }

        let assignments = vec![
            rj_roles::ModeRoleAssignment {
                role_id: "r-biz".into(),
                role_version_id: "rv-biz-1.1.0".into(),
                role_name: "业务分析师".into(),
                cli: CliEngine::Hermes,
                model_id: "ark-code-latest".into(),
                available: true,
                unavailable_reason: None,
                position: rj_roles::CollaborationPosition::Author,
                optional: false,
            },
            rj_roles::ModeRoleAssignment {
                role_id: "r-arch".into(),
                role_version_id: "rv-arch-1.2.0".into(),
                role_name: "架构分析师".into(),
                cli: CliEngine::OpenCode,
                model_id: "ark-vision-pro".into(),
                available: true,
                unavailable_reason: None,
                position: rj_roles::CollaborationPosition::Author,
                optional: false,
            },
        ];

        let project_ctx = ProjectCapabilityContext {
            project_id: "proj-1".into(),
            granted_capabilities: BTreeSet::from(["knowledge.read".into()]),
            external_network_enabled: false,
            has_local_source_repo: false,
            approval_ceiling: ApprovalMode::Auto,
            writable_roots: WritableRootsContext::default(),
        };

        let participants = build_participants(
            &assignments,
            &roles_by_id,
            &catalog,
            &project_ctx,
            TaskMode::Design,
            false,
        );
        let atts = vec![StagedAttachment {
            attachment_id: "att-1".into(),
            kind: AttachmentKind::Img,
            name: "architecture.png".into(),
            stored_path: None,
            url: None,
            size_bytes: 128,
            mime_type: Some("image/png".into()),
            sha256: None,
            fetch_status: None,
        }];
        let (deliveries, any_can_see) = compute_vision_deliveries(&atts, &participants);
        assert!(any_can_see);
        assert_eq!(deliveries.len(), 2);
        let biz = deliveries.iter().find(|d| d.role_id == "r-biz").unwrap();
        let arch = deliveries.iter().find(|d| d.role_id == "r-arch").unwrap();
        assert_eq!(biz.delivered_as, "placeholder");
        assert_eq!(
            biz.placeholder_text.as_deref(),
            Some("[图片：architecture.png，当前角色无法查看]")
        );
        assert_eq!(arch.delivered_as, "image");
        assert!(arch.placeholder_text.is_none());
    }

    #[tokio::test]
    async fn artifact_review_diff_acceptance_export_explicit_share_and_mention_acl() {
        use crate::task_session::TaskReferenceChip;
        let state =
            AppState::with_credential_store(Arc::new(rj_managed_git::MemoryCredentialStore::new()))
                .unwrap();

        // Unauthenticated artifact access must fail.
        assert!(state.list_project_artifacts_inner().is_err());

        let ws_dir = std::env::temp_dir().join(format!("rj-step19-ws-{}", Uuid::new_v4().simple()));
        let proj_main = AuthorizedProject {
            project_id: "proj-a14-main".into(),
            name: "A14 Main".into(),
            capabilities: vec!["knowledge.read".into(), "knowledge.search".into()],
            approval_mode_ceiling: "auto".into(),
            external_network_enabled: false,
            gitlab_instance_id: None,
            canonical_repo_https_url: None,
        };
        let proj_other = AuthorizedProject {
            project_id: "proj-a14-other".into(),
            name: "A14 Other".into(),
            capabilities: vec!["knowledge.read".into()],
            approval_mode_ceiling: "manual".into(),
            external_network_enabled: false,
            gitlab_instance_id: None,
            canonical_repo_https_url: None,
        };

        state
            .auth
            .set_test_session(sample_identity("acc-a14"), sample_tokens())
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![proj_main.clone(), proj_other.clone()];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        state
            .open_authorized_project_inner("proj-a14-main")
            .unwrap();

        // Empty draft cannot create artifact yet; once message sent, task starts.
        let draft = state
            .create_task_session_inner(TaskMode::Research, None)
            .unwrap();
        assert!(state
            .create_task_artifact_version_inner(CreateTaskArtifactRequest {
                task_id: draft.task_id.clone(),
                artifact_id: None,
                kind: "research_report".into(),
                title: "不应在空会话创建".into(),
                summary: "".into(),
                body_markdown: "x".into(),
                tables: vec![],
                citations: vec![],
                evidence_gaps: vec![],
                input_versions: vec![],
                producer_role_id: None,
            })
            .is_err());

        let sent = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft.task_id.clone(),
                    text: "调研对账差异并输出报告".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .unwrap();
        assert_eq!(sent.status, "sent");

        // Create v1 with citation + snippet excerpt + evidence gap
        let b1 = state
            .create_task_artifact_version_inner(CreateTaskArtifactRequest {
                task_id: draft.task_id.clone(),
                artifact_id: None,
                kind: "research_report".into(),
                title: "对账差异调研报告".into(),
                summary: "初版结论".into(),
                body_markdown: "# 第一章\n\n初步排查发现跨期未达占比 42%。[cite-1]".into(),
                tables: vec![ArtifactTable {
                    title: "差异汇总".into(),
                    headers: vec!["类型".into(), "数量".into()],
                    rows: vec![vec!["跨期未达".into(), "42".into()]],
                }],
                citations: vec![SourceCitation {
                    citation_id: "cite-1".into(),
                    source_type: "knowledge".into(),
                    source_id: "ev-recon-1".into(),
                    title: "对账源码规则片段".into(),
                    location: Some("ReconService.java:88".into()),
                    excerpt: Some("if (txDate.after(cutoff)) markPending();".into()),
                    url: Some("https://docs.example.com/recon".into()),
                    knowledge_snapshot_id: Some("ks-1".into()),
                    retrieved_at: None,
                }],
                evidence_gaps: vec![EvidenceGap {
                    gap_id: "gap-1".into(),
                    claim_or_section: "全年汇总".into(),
                    reason: "缺 2025 年全年汇总表".into(),
                    severity: "warning".into(),
                    resolved: false,
                    resolution_note: None,
                }],
                input_versions: vec![],
                producer_role_id: None,
            })
            .unwrap();
        assert_eq!(b1.latest_version, 1);
        assert!(b1.shares.is_empty());

        // Submit blocking review on v1
        let reviewed = state
            .submit_artifact_review_inner(SubmitTaskArtifactReviewRequest {
                artifact_id: b1.artifact_id.clone(),
                artifact_version: 1,
                reviewer_type: Some("human".into()),
                reviewer_id: None,
                reviewer_name: None,
                cli: None,
                model_id: None,
                status: ReviewStatus::ChangesRequested,
                findings: vec![ReviewFinding {
                    finding_id: "f-block-1".into(),
                    severity: "blocking".into(),
                    section: "第一章".into(),
                    description: "需要补充 2025 年全年样本".into(),
                    resolved: false,
                }],
                summary: "请补全样本".into(),
            })
            .unwrap();
        assert_eq!(reviewed.reviews.len(), 1);

        // Agent acceptance spoof must fail; blocking finding without comment also fails.
        assert!(state
            .accept_artifact_version_inner(AcceptTaskArtifactRequest {
                artifact_id: b1.artifact_id.clone(),
                artifact_version: 1,
                actor_type: Some("agent".into()),
                decision: AcceptanceDecision::Accepted,
                comment: Some("agent ok".into()),
            })
            .await
            .is_err());
        assert!(state
            .accept_artifact_version_inner(AcceptTaskArtifactRequest {
                artifact_id: b1.artifact_id.clone(),
                artifact_version: 1,
                actor_type: Some("human".into()),
                decision: AcceptanceDecision::Accepted,
                comment: None,
            })
            .await
            .is_err());

        // Create v2 -> old review preserved & marked stale; diff works
        let b2 = state
            .create_task_artifact_version_inner(CreateTaskArtifactRequest {
                task_id: draft.task_id.clone(),
                artifact_id: Some(b1.artifact_id.clone()),
                kind: "research_report".into(),
                title: "对账差异调研报告".into(),
                summary: "修订版结论".into(),
                body_markdown: "# 第一章\n\n初步排查发现跨期未达占比 42%。[cite-1]\n补充：已补齐 2025 全年样本，异常率 0.3%。".into(),
                tables: vec![ArtifactTable {
                    title: "差异汇总".into(),
                    headers: vec!["类型".into(), "数量".into()],
                    rows: vec![
                        vec!["跨期未达".into(), "42".into()],
                        vec!["税率尾差".into(), "18".into()],
                    ],
                }],
                citations: b1.versions[0].citations.clone(),
                evidence_gaps: vec![EvidenceGap {
                    gap_id: "gap-1".into(),
                    claim_or_section: "全年汇总".into(),
                    reason: "缺 2025 年全年汇总表".into(),
                    severity: "warning".into(),
                    resolved: true,
                    resolution_note: Some("已补齐".into()),
                }],
                input_versions: vec![],
                producer_role_id: None,
            })
            .unwrap();
        assert_eq!(b2.latest_version, 2);
        assert_eq!(b2.reviews[0].status, ReviewStatus::Stale);

        let diff = state
            .diff_artifact_versions_inner(&b1.artifact_id, 1, 2)
            .unwrap();
        assert!(diff.added_lines >= 1);
        assert_eq!(diff.resolved_gaps.len(), 1);

        // Human accepts v2 (records acceptance + timeline + outbox when offline)
        let accepted_bundle = state
            .accept_artifact_version_inner(AcceptTaskArtifactRequest {
                artifact_id: b1.artifact_id.clone(),
                artifact_version: 2,
                actor_type: Some("human".into()),
                decision: AcceptanceDecision::Accepted,
                comment: Some("已人工复核通过".into()),
            })
            .await
            .unwrap();
        assert_eq!(accepted_bundle.acceptances.len(), 1);
        assert!(accepted_bundle.acceptances[0].note_does_not_authorize_prod);
        assert_eq!(accepted_bundle.acceptances[0].actor_account_id, "acc-a14");

        // Export all 4 formats (MD, DOCX, PDF, XLSX)
        for fmt in [
            ExportFormat::Markdown,
            ExportFormat::Docx,
            ExportFormat::Pdf,
            ExportFormat::Xlsx,
        ] {
            let exp = state
                .export_artifact_version_inner(&b1.artifact_id, 2, fmt)
                .unwrap();
            assert!(std::path::Path::new(&exp.file_path).is_file());
            assert!(exp.size_bytes > 0);
        }

        // Explicit share writes receipt & outbox (was empty until now!)
        let shared = state
            .share_artifact_version_inner(&b1.artifact_id, 2)
            .await
            .unwrap();
        assert_eq!(shared.shares.len(), 1);
        assert_eq!(
            shared.shares[0].verified_sha256,
            b2.versions[1].content_sha256
        );

        // `@成果` mention appears in session view, and referencing it without
        // `knowledge.source_snippet.read` triggers governance-summary note.
        let session_view = state.get_task_session_inner(&draft.task_id).unwrap();
        assert!(session_view
            .mention_items
            .iter()
            .any(|m| m.group == "成果" && m.artifact_id.as_deref() == Some(&b1.artifact_id)));
        let ref_sent = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft.task_id.clone(),
                    text: "请基于已有成果继续总结".into(),
                    target_role_id: None,
                    references: vec![TaskReferenceChip {
                        kind: "artifact".into(),
                        id: format!("{}:v2", b1.artifact_id),
                        label: "对账差异调研报告 v2".into(),
                    }],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .unwrap();
        assert_eq!(ref_sent.status, "sent");
        let last_agent = ref_sent
            .session
            .timeline
            .iter()
            .rfind(|e| e.kind == "agent")
            .unwrap();
        assert!(last_agent.text.contains("已按治理摘要传递"));

        // Cross-project `@成果` reference MUST be rejected!
        state
            .open_authorized_project_inner("proj-a14-other")
            .unwrap();
        let other_draft = state
            .create_task_session_inner(TaskMode::Research, None)
            .unwrap();
        let cross_ref_err = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: other_draft.task_id,
                    text: "尝试跨项目引用成果".into(),
                    target_role_id: None,
                    references: vec![TaskReferenceChip {
                        kind: "artifact".into(),
                        id: format!("{}:v2", b1.artifact_id),
                        label: "跨项目成果".into(),
                    }],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .unwrap_err();
        assert!(cross_ref_err.contains("拒绝跨项目或缺失引用"));

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[tokio::test]
    async fn knowledge_client_mentions_controlled_links_and_acl_revocation_a03_a12_a18() {
        use crate::task_session::TaskReferenceChip;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Spin up local HTTP mock server implementing /desktop/v1/knowledge/{search,snippets} and /desktop/v1/graph/query.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (status_line, body) = if req.contains("/desktop/v1/knowledge/search") {
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "snapshot": {
                                    "project_id": "proj-kn-1",
                                    "knowledge_snapshot_id": "ks-proj-kn-1-a1c9e2f",
                                    "index_status": "ready",
                                    "commit": "a1c9e2f",
                                    "parser_version": "rj-parser-2.1.0",
                                    "indexed_at": "2026-12-03T08:00:00Z",
                                    "coverage_note": "Java/SQL 覆盖 95%"
                                },
                                "hits": [
                                    {
                                        "evidence_id": "ev-doc-1",
                                        "project_id": "proj-kn-1",
                                        "knowledge_snapshot_id": "ks-proj-kn-1-a1c9e2f",
                                        "evidence_type": "document",
                                        "title": "结算规范第4章",
                                        "source": "WeKnora",
                                        "governance_summary": "容差 ±0.5% 内自动通过。",
                                        "parser_version": "weknora-2.4",
                                        "indexed_at": "2026-12-03T08:00:00Z",
                                        "requires_snippet_capability": false
                                    },
                                    {
                                        "evidence_id": "ev-code-1",
                                        "project_id": "proj-kn-1",
                                        "knowledge_snapshot_id": "ks-proj-kn-1-a1c9e2f",
                                        "evidence_type": "code_profile",
                                        "title": "DiffController",
                                        "source": "云端图谱 · commit a1c9e2f",
                                        "governance_summary": "提供 /recon/diff 接口，不含源码片段。",
                                        "repo": "rj/demo",
                                        "commit": "a1c9e2f",
                                        "file_path": "src/recon/DiffController.java",
                                        "canonical_file_path": "src/recon/DiffController.java",
                                        "content_fingerprint": "fp-diff-1",
                                        "line_start": 10,
                                        "line_end": 17,
                                        "total_lines": 100,
                                        "parser_version": "rj-parser-2.1.0",
                                        "indexed_at": "2026-12-03T08:00:00Z",
                                        "requires_snippet_capability": true
                                    }
                                ],
                                "quota_summary": {
                                    "single_max_lines": 80,
                                    "single_max_bytes": 8192,
                                    "run_max_lines": 400,
                                    "run_max_bytes": 40960,
                                    "daily_max_lines": 2000,
                                    "daily_max_bytes": 204800,
                                    "rolling_30d_max_percent": 20,
                                    "run_used_lines": 0,
                                    "run_used_bytes": 0,
                                    "daily_used_lines": 0,
                                    "daily_used_bytes": 0,
                                    "remaining_quota": 2000,
                                    "file_ledgers": []
                                }
                            }),
                        )
                    } else if req.contains("/desktop/v1/graph/query") {
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "snapshot": {
                                    "project_id": "proj-kn-1",
                                    "knowledge_snapshot_id": "ks-proj-kn-1-a1c9e2f",
                                    "index_status": "ready",
                                    "commit": "a1c9e2f",
                                    "parser_version": "rj-parser-2.1.0",
                                    "indexed_at": "2026-12-03T08:00:00Z"
                                },
                                "template_id": "table_relations",
                                "nodes": [
                                    {"node_id": "tbl:recon_bill", "label": "recon_bill", "subtitle": "对账单", "kind": "table"},
                                    {"node_id": "tbl:vendor", "label": "vendor", "subtitle": "供应商", "kind": "table"}
                                ],
                                "edges": [
                                    {
                                        "edge_id": "e-fk",
                                        "from_id": "tbl:recon_bill",
                                        "to_id": "tbl:purchase_order",
                                        "label": "po_id · DDL 外键",
                                        "relation_kind": "ddl_fk",
                                        "is_verified_constraint": true
                                    },
                                    {
                                        "edge_id": "e-inf",
                                        "from_id": "tbl:recon_bill",
                                        "to_id": "tbl:vendor",
                                        "label": "vendor_code · 推测关联",
                                        "relation_kind": "inferred_join",
                                        "is_verified_constraint": false,
                                        "disclaimer": "推测 JOIN，并非真实外键"
                                    }
                                ]
                            }),
                        )
                    } else {
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "evidence_id": "ev-code-1",
                                "project_id": "proj-kn-1",
                                "knowledge_snapshot_id": "ks-proj-kn-1-a1c9e2f",
                                "canonical_file_path": "src/recon/DiffController.java",
                                "line_start": 10,
                                "line_end": 17,
                                "line_count": 8,
                                "byte_count": 220,
                                "content": "@PostMapping(\"/recon/diff\")\npublic DiffResult diff() { return null; }",
                                "purpose": "design check",
                                "accessed_via": "evidence_viewer",
                                "remaining_quota": 1992,
                                "quota": {
                                    "single_max_lines": 80,
                                    "single_max_bytes": 8192,
                                    "run_max_lines": 400,
                                    "run_max_bytes": 40960,
                                    "daily_max_lines": 2000,
                                    "daily_max_bytes": 204800,
                                    "rolling_30d_max_percent": 20,
                                    "run_used_lines": 8,
                                    "run_used_bytes": 220,
                                    "daily_used_lines": 8,
                                    "daily_used_bytes": 220,
                                    "remaining_quota": 1992,
                                    "file_ledgers": [{
                                        "repo": "rj/demo",
                                        "canonical_file_path": "src/recon/DiffController.java",
                                        "content_fingerprint": "fp-diff-1",
                                        "covered_lines": 8,
                                        "total_lines": 100,
                                        "coverage_percent": 8,
                                        "suspended": false
                                    }]
                                }
                            }),
                        )
                    };
                    let body_s = body.to_string();
                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body_s.len(),
                        body_s
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let state =
            AppState::with_credential_store(Arc::new(rj_managed_git::MemoryCredentialStore::new()))
                .unwrap();
        state
            .auth
            .set_cloud_base_url(format!("http://{addr}"))
            .unwrap();
        assert!(state.get_knowledge_overview_inner().is_err());

        let ws_dir = std::env::temp_dir().join(format!("rj-step20-ws-{}", Uuid::new_v4().simple()));
        let mut full_ident = sample_identity("acc-kn-1");
        full_ident.capabilities = vec![
            "knowledge.read".into(),
            "knowledge.search".into(),
            "knowledge.source_snippet.read".into(),
        ];
        state
            .auth
            .set_test_session(full_ident, sample_tokens())
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![
                AuthorizedProject {
                    project_id: "proj-kn-1".into(),
                    name: "Knowledge Main".into(),
                    capabilities: vec![
                        "knowledge.read".into(),
                        "knowledge.search".into(),
                        "knowledge.source_snippet.read".into(),
                    ],
                    approval_mode_ceiling: "auto".into(),
                    external_network_enabled: false,
                    gitlab_instance_id: None,
                    canonical_repo_https_url: None,
                },
                AuthorizedProject {
                    project_id: "proj-kn-other".into(),
                    name: "Knowledge Other".into(),
                    capabilities: vec!["knowledge.read".into()],
                    approval_mode_ceiling: "manual".into(),
                    external_network_enabled: false,
                    gitlab_instance_id: None,
                    canonical_repo_https_url: None,
                },
            ];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        let proj_dir = state.open_authorized_project_inner("proj-kn-1").unwrap();

        // 1. Search & Graph Query & Snippet Fetch
        let design_task = state
            .create_task_session_inner(TaskMode::Design, None)
            .unwrap();
        let sr = state
            .search_project_knowledge_inner(
                "DiffController".into(),
                vec![],
                None,
                Some(10),
                Some(design_task.task_id.clone()),
            )
            .await
            .unwrap();
        assert_eq!(sr.hits.len(), 2);
        assert_eq!(sr.snapshot.knowledge_snapshot_id, "ks-proj-kn-1-a1c9e2f");

        let design_after = state.get_task_session_inner(&design_task.task_id).unwrap();
        assert_eq!(
            design_after.pinned_knowledge_snapshot_id.as_deref(),
            Some("ks-proj-kn-1-a1c9e2f")
        );
        assert!(design_after
            .mention_items
            .iter()
            .any(|m| m.group == "知识" && m.id == "ev-code-1"));

        // Unsupported free-form graph template must be rejected.
        assert!(state
            .query_project_graph_inner("raw_cypher".into(), None, None, None, None)
            .await
            .is_err());
        let gr = state
            .query_project_graph_inner("table_relations".into(), None, None, None, None)
            .await
            .unwrap();
        assert_eq!(gr.edges.len(), 2);
        assert!(gr.edges[0].is_verified_constraint);
        assert!(!gr.edges[1].is_verified_constraint);

        // Snippet fetch updates overview quota
        let snip = state
            .fetch_knowledge_snippet_inner(
                "ev-code-1".into(),
                "ks-proj-kn-1-a1c9e2f".into(),
                "design check".into(),
                Some(SnippetAccessChannel::EvidenceViewer),
                Some(design_task.task_id.clone()),
                None,
            )
            .await
            .unwrap();
        assert_eq!(snip.line_count, 8);
        let ov = state.get_knowledge_overview_inner().unwrap();
        assert_eq!(ov.quota.daily_used_lines, 8);

        // 2. Controlled link cached in `knowledge-cache/links/` surfaces in `@知识`.
        let kn_store = LocalKnowledgeStore::open(&proj_dir.knowledge_cache_dir).unwrap();
        let link_hit = kn_store
            .record_controlled_link(CachedControlledLink {
                attachment_id: "att-link-1".into(),
                project_id: "proj-kn-1".into(),
                task_id: design_task.task_id.clone(),
                run_id: None,
                original_url: "https://docs.example.com/spec".into(),
                final_url: "https://docs.example.com/spec".into(),
                status: 200,
                content_type: Some("text/plain".into()),
                body_sha256: "abc123".into(),
                byte_size: 42,
                line_count: 2,
                governance_summary: "外部受控链接摘要".into(),
                fetched_at: Utc::now().to_rfc3339(),
            })
            .unwrap();
        let ov2 = state.get_knowledge_overview_inner().unwrap();
        assert_eq!(ov2.cached_links.len(), 1);

        // 3. `@知识` targeting `r-arch` (lacks `knowledge.source_snippet.read`): downgrades to governance summary!
        let sent_arch = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: design_task.task_id.clone(),
                    text: "请分析 DiffController 影响".into(),
                    target_role_id: Some("r-arch".into()),
                    references: vec![
                        TaskReferenceChip {
                            kind: "knowledge".into(),
                            id: "ev-code-1".into(),
                            label: "DiffController".into(),
                        },
                        TaskReferenceChip {
                            kind: "knowledge".into(),
                            id: link_hit.evidence_id,
                            label: "受控链接".into(),
                        },
                    ],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .unwrap();
        assert_eq!(sent_arch.status, "sent");
        let agent_msg = sent_arch
            .session
            .timeline
            .iter()
            .rfind(|e| e.kind == "agent")
            .unwrap();
        assert!(agent_msg.text.contains("已仅传递治理摘要"));

        // 4. `@任务` in same project sees `design_task` under group `"任务"`.
        let second_task = state
            .create_task_session_inner(TaskMode::Design, None)
            .unwrap();
        assert!(second_task
            .mention_items
            .iter()
            .any(|m| m.group == "任务" && m.id == design_task.task_id));

        // 5. Cross-project `@知识` and `@任务` must be rejected!
        state
            .open_authorized_project_inner("proj-kn-other")
            .unwrap();
        let other_task = state
            .create_task_session_inner(TaskMode::Research, None)
            .unwrap();
        assert!(state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: other_task.task_id.clone(),
                    text: "跨项目引用知识".into(),
                    target_role_id: None,
                    references: vec![TaskReferenceChip {
                        kind: "knowledge".into(),
                        id: "ev-code-1".into(),
                        label: "DiffController".into(),
                    }],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .is_err());
        assert!(state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: other_task.task_id,
                    text: "跨项目引用任务".into(),
                    target_role_id: None,
                    references: vec![TaskReferenceChip {
                        kind: "task".into(),
                        id: design_task.task_id.clone(),
                        label: "设计任务".into(),
                    }],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .is_err());

        // 6. Immediate ACL revocation blocks `@任务` carrying revoked knowledge reference (06 §14.1, A12, A18)!
        state.open_authorized_project_inner("proj-kn-1").unwrap();
        let mut revoked_ident = sample_identity("acc-kn-1");
        revoked_ident.capabilities = vec![]; // knowledge.read revoked!
        state
            .auth
            .set_test_session(revoked_ident, sample_tokens())
            .unwrap();
        let ov_revoked = state.get_knowledge_overview_inner().unwrap();
        assert!(!ov_revoked.can_read_knowledge);
        assert!(ov_revoked.hits.is_empty());

        let revoked_task_ref_err = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: second_task.task_id,
                    text: "引用已包含知识的旧任务".into(),
                    target_role_id: None,
                    references: vec![TaskReferenceChip {
                        kind: "task".into(),
                        id: design_task.task_id,
                        label: "设计任务".into(),
                    }],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .unwrap_err();
        assert!(revoked_task_ref_err.contains("已撤权 knowledge.read"));

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[tokio::test]
    async fn revoked_project_never_borrows_other_project_capabilities_p1_20() {
        let store = Arc::new(rj_managed_git::MemoryCredentialStore::new());
        let state = AppState::with_credential_store(store).unwrap();
        let ws_dir = std::env::temp_dir().join(format!("rj-p1-20-{}", Uuid::new_v4().simple()));

        let proj_b = AuthorizedProject {
            project_id: "proj-b".into(),
            name: "Project B (Full)".into(),
            capabilities: vec![
                "knowledge.read".into(),
                "web.search".into(),
                "browser.use".into(),
            ],
            approval_mode_ceiling: "full_access".into(),
            external_network_enabled: true,
            gitlab_instance_id: None,
            canonical_repo_https_url: None,
        };
        let proj_a = AuthorizedProject {
            project_id: "proj-a".into(),
            name: "Project A (Restricted)".into(),
            capabilities: vec!["knowledge.read".into()],
            approval_mode_ceiling: "manual".into(),
            external_network_enabled: false,
            gitlab_instance_id: None,
            canonical_repo_https_url: None,
        };

        state
            .auth
            .set_test_session(sample_identity("acc-p120"), sample_tokens())
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![proj_b.clone(), proj_a.clone()];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        state.open_authorized_project_inner("proj-a").unwrap();

        let task_a = state
            .create_task_session_inner(TaskMode::Research, None)
            .unwrap();
        let sent_a = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: task_a.task_id.clone(),
                    text: "在项目 A 启动调研任务".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .unwrap();
        assert_eq!(sent_a.status, "sent");

        let art_a = state
            .create_task_artifact_version_inner(CreateTaskArtifactRequest {
                task_id: task_a.task_id.clone(),
                artifact_id: None,
                kind: "research_report".into(),
                title: "项目 A 调研报告".into(),
                summary: "初始版本".into(),
                body_markdown: "# 调研结论".into(),
                tables: vec![],
                citations: vec![],
                evidence_gaps: vec![],
                input_versions: vec![],
                producer_role_id: None,
            })
            .unwrap();
        // P2-73: IPC user-submitted artifact must be recorded as `human`, not `agent`.
        assert_eq!(art_a.versions[0].producer.actor_type, "human");
        assert!(art_a.versions[0].producer.cli.is_none());
        assert!(art_a.versions[0].producer.run_id.is_none());

        let runs_before_revoke = state.approval.total_run_count();
        assert_eq!(runs_before_revoke, 1);

        // 1) Revoke A by setting authorized list to [B] directly (stale active_project=A).
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![proj_b.clone()];
        }

        assert!(state.active_project_capability_context().is_err());
        assert!(state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: task_a.task_id.clone(),
                    text: "撤权后不应借用 B 的能力发送".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .is_err());
        assert!(state
            .create_task_session_inner(TaskMode::Research, None)
            .is_err());
        assert!(state.get_knowledge_overview_inner().is_err());
        assert!(state
            .create_task_artifact_version_inner(CreateTaskArtifactRequest {
                task_id: task_a.task_id.clone(),
                artifact_id: Some(art_a.artifact_id.clone()),
                kind: "research_report".into(),
                title: "撤权后不应创建成果".into(),
                summary: "".into(),
                body_markdown: "x".into(),
                tables: vec![],
                citations: vec![],
                evidence_gaps: vec![],
                input_versions: vec![],
                producer_role_id: None,
            })
            .is_err());
        assert!(state
            .share_artifact_version_inner(&art_a.artifact_id, 1)
            .await
            .is_err());
        assert_eq!(state.approval.total_run_count(), runs_before_revoke);

        // 2) Re-authorize A temporarily, register task, then test `apply_authorized_projects_refresh([B])`.
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![proj_b.clone(), proj_a];
        }
        state.open_authorized_project_inner("proj-a").unwrap();
        assert!(state.approval.task_mode(&task_a.task_id).is_ok());

        state
            .apply_authorized_projects_refresh(vec![proj_b])
            .unwrap();
        assert!(state.active_project.read().unwrap().is_none());
        assert!(state.approval.task_mode(&task_a.task_id).is_err());
        assert!(state
            .approval
            .active_run_ids_for_task(&task_a.task_id)
            .is_empty());

        let journal = state
            .journal_store
            .read()
            .unwrap()
            .as_ref()
            .unwrap()
            .read_task_journal(&task_a.task_id)
            .unwrap();
        assert!(journal.iter().any(|e| e.kind == "project_access_revoked"));

        // After refresh clears active_project, all 5 operations remain rejected.
        assert!(state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: task_a.task_id.clone(),
                    text: "刷新撤权后禁止发送".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .is_err());
        assert!(state
            .create_task_session_inner(TaskMode::Research, None)
            .is_err());
        assert!(state.get_knowledge_overview_inner().is_err());
        assert!(state
            .create_task_artifact_version_inner(CreateTaskArtifactRequest {
                task_id: task_a.task_id,
                artifact_id: Some(art_a.artifact_id.clone()),
                kind: "research_report".into(),
                title: "刷新撤权后禁止创建成果".into(),
                summary: "".into(),
                body_markdown: "x".into(),
                tables: vec![],
                citations: vec![],
                evidence_gaps: vec![],
                input_versions: vec![],
                producer_role_id: None,
            })
            .is_err());
        assert!(state
            .share_artifact_version_inner(&art_a.artifact_id, 1)
            .await
            .is_err());

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[tokio::test]
    async fn cloud_4xx_rejection_never_writes_local_records_or_outbox_p1_21() {
        use std::sync::atomic::{AtomicU16, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let status_code = Arc::new(AtomicU16::new(403));
        let status_clone = Arc::clone(&status_code);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let code = status_clone.load(Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let (status_line, body) = match code {
                        403 => (
                            "HTTP/1.1 403 Forbidden",
                            json!({"detail": "human acceptance gate denied"}),
                        ),
                        409 => (
                            "HTTP/1.1 409 Conflict",
                            json!({"detail": "idempotency key conflict"}),
                        ),
                        503 => (
                            "HTTP/1.1 503 Service Unavailable",
                            json!({"detail": "temporary outage"}),
                        ),
                        _ => ("HTTP/1.1 400 Bad Request", json!({"detail": "bad request"})),
                    };
                    let body_s = body.to_string();
                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body_s.len(),
                        body_s
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let store = Arc::new(rj_managed_git::MemoryCredentialStore::new());
        let state = AppState::with_credential_store(store).unwrap();
        state
            .auth
            .set_cloud_base_url(format!("http://{addr}"))
            .unwrap();
        let ws_dir = std::env::temp_dir().join(format!("rj-p1-21-{}", Uuid::new_v4().simple()));

        state
            .auth
            .set_test_session(sample_identity("acc-p121"), sample_tokens())
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-p121".into(),
                name: "P1-21 Project".into(),
                capabilities: vec!["knowledge.read".into()],
                approval_mode_ceiling: "auto".into(),
                external_network_enabled: false,
                gitlab_instance_id: None,
                canonical_repo_https_url: None,
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        state.open_authorized_project_inner("proj-p121").unwrap();

        let draft = state
            .create_task_session_inner(TaskMode::Research, None)
            .unwrap();
        state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft.task_id.clone(),
                    text: "生成测试成果".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .unwrap();
        let bundle = state
            .create_task_artifact_version_inner(CreateTaskArtifactRequest {
                task_id: draft.task_id.clone(),
                artifact_id: None,
                kind: "research_report".into(),
                title: "云端拒绝测试成果".into(),
                summary: "摘要".into(),
                body_markdown: "正文".into(),
                tables: vec![],
                citations: vec![],
                evidence_gaps: vec![],
                input_versions: vec![],
                producer_role_id: None,
            })
            .unwrap();

        let journal = state
            .journal_store
            .read()
            .unwrap()
            .as_ref()
            .unwrap()
            .clone();

        // 1. 403 Forbidden -> Err, empty acceptances/shares, empty outbox, timeline records "云端拒绝".
        status_code.store(403, Ordering::SeqCst);
        let acc_403 = state
            .accept_artifact_version_inner(AcceptTaskArtifactRequest {
                artifact_id: bundle.artifact_id.clone(),
                artifact_version: 1,
                actor_type: Some("human".into()),
                decision: AcceptanceDecision::Accepted,
                comment: Some("ok".into()),
            })
            .await
            .unwrap_err();
        assert!(acc_403.contains("云端拒绝") && acc_403.contains("403"));
        let shr_403 = state
            .share_artifact_version_inner(&bundle.artifact_id, 1)
            .await
            .unwrap_err();
        assert!(shr_403.contains("云端拒绝") && shr_403.contains("403"));

        let after_403 = state
            .get_artifact_bundle_inner(&bundle.artifact_id)
            .unwrap();
        assert!(after_403.acceptances.is_empty());
        assert!(after_403.shares.is_empty());
        assert!(journal.list_outbox().unwrap().is_empty());
        let sess_403 = state.get_task_session_inner(&draft.task_id).unwrap();
        assert!(sess_403
            .timeline
            .iter()
            .any(|e| e.kind == "blocked" && e.text.contains("云端拒绝")));

        // 2. 409 Conflict -> Err, empty acceptances/shares, empty outbox.
        status_code.store(409, Ordering::SeqCst);
        let acc_409 = state
            .accept_artifact_version_inner(AcceptTaskArtifactRequest {
                artifact_id: bundle.artifact_id.clone(),
                artifact_version: 1,
                actor_type: Some("human".into()),
                decision: AcceptanceDecision::Accepted,
                comment: Some("ok".into()),
            })
            .await
            .unwrap_err();
        assert!(acc_409.contains("409"));
        let shr_409 = state
            .share_artifact_version_inner(&bundle.artifact_id, 1)
            .await
            .unwrap_err();
        assert!(shr_409.contains("409"));
        let after_409 = state
            .get_artifact_bundle_inner(&bundle.artifact_id)
            .unwrap();
        assert!(after_409.acceptances.is_empty());
        assert!(after_409.shares.is_empty());
        assert!(journal.list_outbox().unwrap().is_empty());

        // 3. 503 Server Error -> writes Outbox & local pending record.
        status_code.store(503, Ordering::SeqCst);
        let acc_503 = state
            .accept_artifact_version_inner(AcceptTaskArtifactRequest {
                artifact_id: bundle.artifact_id.clone(),
                artifact_version: 1,
                actor_type: Some("human".into()),
                decision: AcceptanceDecision::Accepted,
                comment: Some("503 retry".into()),
            })
            .await
            .unwrap();
        assert_eq!(acc_503.acceptances.len(), 1);
        assert!(!acc_503.acceptances[0].cloud_synced);
        assert_eq!(journal.list_outbox().unwrap().len(), 1);

        // 4. Unreachable network -> writes Outbox & local pending share record.
        state
            .auth
            .set_cloud_base_url("http://127.0.0.1:1".into())
            .unwrap();
        let shr_net = state
            .share_artifact_version_inner(&bundle.artifact_id, 1)
            .await
            .unwrap();
        assert_eq!(shr_net.shares.len(), 1);
        assert!(!shr_net.shares[0].cloud_synced);
        assert_eq!(journal.list_outbox().unwrap().len(), 2);

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[test]
    fn p2_70_incompatible_and_missing_model_block_and_p2_76_filename_sanitization() {
        use crate::task_session::sanitize_attachment_filename;

        // P2-76: Windows ADS colon, trailing dots/spaces, and reserved device names rejected.
        for bad in [
            "notes.txt:stream",
            "CON",
            "con.txt",
            "NUL.md",
            "COM1.log",
            "lpt9.png",
            "trailing.",
            "trailing ",
        ] {
            assert!(
                sanitize_attachment_filename(bad, None).is_err(),
                "expected rejection for filename {bad:?}"
            );
        }
        assert_eq!(
            sanitize_attachment_filename("设计说明-v1.md", None).unwrap(),
            "设计说明-v1.md"
        );

        // P2-70: Incompatible participant or model missing from catalog blocks sending & Run registration.
        let store = Arc::new(rj_managed_git::MemoryCredentialStore::new());
        let state = AppState::with_credential_store(store).unwrap();
        let ws_dir = std::env::temp_dir().join(format!("rj-p2-70-{}", Uuid::new_v4().simple()));
        state
            .auth
            .set_test_session(sample_identity("acc-p270"), sample_tokens())
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-p270".into(),
                name: "P2-70 Project".into(),
                capabilities: vec!["knowledge.read".into()],
                approval_mode_ceiling: "auto".into(),
                external_network_enabled: false,
                gitlab_instance_id: None,
                canonical_repo_https_url: None,
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        state.open_authorized_project_inner("proj-p270").unwrap();

        // Missing model from catalog -> fail-closed `available=false` & send returns `blocked`.
        let mut bad_model_cfg = default_mode_config("proj-p270");
        bad_model_cfg.modes.get_mut("research").unwrap()[0].model_id =
            "nonexistent-model-xyz".into();
        let draft_bad_model = state
            .create_task_session_inner(TaskMode::Research, Some(bad_model_cfg))
            .unwrap();
        assert!(!draft_bad_model.participants[0].available);
        let res_bad_model = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft_bad_model.task_id.clone(),
                    text: "使用缺失模型发送".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .unwrap();
        assert_eq!(res_bad_model.status, "blocked");
        assert_eq!(state.approval.total_run_count(), 0);

        // Incompatible role (Hermes assigned to Ops mode) -> `compatible=false` & send returns `blocked`.
        let mut incompat_cfg = default_mode_config("proj-p270");
        incompat_cfg.modes.get_mut("ops").unwrap()[0].cli = CliEngine::Hermes;
        let draft_incompat = state
            .create_task_session_inner(TaskMode::Ops, Some(incompat_cfg))
            .unwrap();
        assert!(
            !draft_incompat.participants[0]
                .effective_capabilities
                .compatible
        );
        let res_incompat = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft_incompat.task_id,
                    text: "使用不兼容角色发送".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: true,
                },
                None,
            )
            .unwrap();
        assert_eq!(res_incompat.status, "blocked");
        assert!(res_incompat
            .blocking_reasons
            .iter()
            .any(|r| r.contains("不兼容")));
        assert_eq!(state.approval.total_run_count(), 0);

        let _ = std::fs::remove_dir_all(&ws_dir);
    }
}
