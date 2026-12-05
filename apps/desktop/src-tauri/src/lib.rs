//! Tauri 2 desktop host with narrow typed IPC commands and strict auth gate (01 §2, §6, §8).

pub mod custom_workflow;
pub mod dev_workflow;
pub mod ops_workflow;
pub mod task_session;
pub mod test_workflow;
pub mod workflows;

use chrono::Utc;
use custom_workflow::{
    adjudicate_custom_workflow_node, apply_workflow_template_to_session, execute_custom_workflow,
    list_available_workflow_templates, save_custom_orchestration_to_session,
    AdjudicateCustomNodeRequest, ApplyWorkflowTemplateRequest, RunCustomWorkflowRequest,
    SaveCustomOrchestrationRequest,
};
use dev_workflow::{
    adjudicate_dev_divergence, confirm_and_push_dev_checkpoint, execute_dev_workflow,
    request_dev_push_confirmation, AdjudicateDevDivergenceRequest, BlindReviewPromptCapture,
    ConfirmDevPushRequest, RequestDevPushConfirmationRequest, RunDevWorkflowRequest,
};
#[cfg(test)]
use dev_workflow::{execute_dev_workflow_for_test, DevWorkflowTestInjection};
use ops_workflow::{
    check_ops_deploy_status, confirm_and_execute_ops_deploy, execute_ops_workflow,
    manual_release_ops_write_lock, request_ops_deploy_approval, resolve_ops_outcome_unknown,
    CheckOpsDeployStatusRequest, ConfirmOpsDeployRequest, ManualReleaseOpsWriteLockRequest,
    RequestOpsDeployApprovalRequest, ResolveOpsOutcomeUnknownRequest, RunOpsWorkflowRequest,
};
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
use rj_browser_bridge::BrowserBridgeService;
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
use rj_model_broker::{BrokerServerHandle, ModelBrokerService};
use rj_roles::{
    compute_effective_capabilities, default_mode_config, default_model_catalog,
    fetch_mode_config_from_cloud_with_ca, preview_role_for_cli, validate_mode_config,
    CliConversionPreview, CliPlatformCapabilities, DraftSendCheck, EffectiveRoleCapabilities,
    LocalRoleStore, ModeConfig, ModelCatalogEntry, ProjectCapabilityContext, RoleBundle,
    RoleConvertContext, RoleVersionContent, TaskMode, WorkflowTemplateVersion,
    WritableRootsContext,
};
use rj_run_supervisor::{
    ControlledPointMonitor, ControlledPointPreInferenceHook, LocalRunSupervisor,
};
use rj_tool_broker::ToolBrokerService;
#[cfg(test)]
use rj_tool_broker::{InMemoryDeployConnector, ManagedDeployConnector};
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
    freeze_and_launch_coordinator_run_with_id, generate_auto_title, link_fetch_request,
    list_project_materials, load_project_task_sessions, new_draft_task_session,
    record_session_journal_event, resolve_latest_model_catalog_with_ca, save_task_session_file,
    sha256_link_url, stage_attachment_bytes, validate_references_for_project, AttachmentKind,
    DesignWorkflowState, DevWorkflowState, DraftModeCheckView, SendTaskMessageOutcome,
    SendTaskMessageRequest, StagedAttachment, StoredTaskSession, TaskSessionView,
    TestWorkflowState, TimelineEvent, WorkflowRunTrace,
};
use tauri::State;
use test_workflow::{execute_test_workflow, RunTestWorkflowRequest};
use uuid::Uuid;
use workflows::{
    adjudicate_design_divergence, authorize_run_with_cloud, cli_engine_display_name,
    execute_design_workflow, execute_research_workflow, prepare_managed_cli_runtime,
    AdjudicateDesignDivergenceRequest, CliBinaryRegistry, RunAuthorizationGrant,
    RunDesignWorkflowRequest, RunResearchWorkflowRequest,
};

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
    pub browser_bridge: Arc<BrowserBridgeService>,
    pub tool_broker: Arc<ToolBrokerService>,
    pub supervisor: Arc<LocalRunSupervisor>,
    pub recheck_monitor: Arc<ControlledPointMonitor>,
    pub model_broker: Arc<ModelBrokerService>,
    pub broker_server: tokio::sync::Mutex<Option<BrokerServerHandle>>,
    pub run_grants: RwLock<BTreeMap<String, RunAuthorizationGrant>>,
    pub upstream_model_url_override: RwLock<Option<String>>,
    pub managed_git: Arc<ManagedGitService>,
    pub pending_dev_push_grants: RwLock<BTreeMap<String, rj_managed_git::RepositoryCheckoutGrant>>,
    pub knowledge: Arc<KnowledgeClient>,
    pub cli_registry: RwLock<CliBinaryRegistry>,
    #[cfg(test)]
    pub deploy_connector: Option<Arc<InMemoryDeployConnector>>,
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
        Self::with_credential_store_internal(
            cred_store,
            #[cfg(test)]
            None,
        )
    }

    #[cfg(test)]
    pub fn with_credential_store_and_deploy_connector_for_test(
        cred_store: Arc<dyn CredentialStore>,
    ) -> Result<Self, AuthError> {
        Self::with_credential_store_internal(
            cred_store,
            Some(Arc::new(InMemoryDeployConnector::new())),
        )
    }

    fn with_credential_store_internal(
        cred_store: Arc<dyn CredentialStore>,
        #[cfg(test)] test_deploy_connector: Option<Arc<InMemoryDeployConnector>>,
    ) -> Result<Self, AuthError> {
        let store = Arc::new(InMemoryTokenStore::default());
        let auth = Arc::new(AuthManager::new(OidcConfig::default(), store)?);
        let git_credentials = Arc::new(GitLabCredentialManager::new(cred_store.clone()));
        let artifact_credentials = Arc::new(ArtifactCredentialManager::new(cred_store));
        let approval = Arc::new(ApprovalService::new());
        let egress_proxy = Arc::new(EgressProxyService::new());
        let browser_bridge = Arc::new(BrowserBridgeService::new(egress_proxy.clone()));
        let knowledge = Arc::new(KnowledgeClient::new());
        let tool_broker_builder = ToolBrokerService::new(approval.clone())
            .with_egress_proxy(egress_proxy.clone())
            .with_browser_bridge(browser_bridge.clone())
            .with_knowledge_client(knowledge.clone());
        #[cfg(test)]
        let tool_broker_builder = if let Some(ref conn) = test_deploy_connector {
            let dyn_conn: Arc<dyn ManagedDeployConnector> = conn.clone();
            tool_broker_builder.with_deploy_connector(dyn_conn)
        } else {
            tool_broker_builder
        };
        let tool_broker = Arc::new(tool_broker_builder);
        let supervisor = Arc::new(LocalRunSupervisor::new());
        let recheck_monitor = Arc::new(ControlledPointMonitor::new());
        let model_broker = Arc::new(ModelBrokerService::new());
        model_broker.set_pre_inference_hook(Arc::new(ControlledPointPreInferenceHook::new(
            recheck_monitor.clone(),
            supervisor.clone(),
            Some(model_broker.clone()),
        )));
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
            browser_bridge,
            tool_broker,
            supervisor,
            recheck_monitor,
            model_broker,
            broker_server: tokio::sync::Mutex::new(None),
            run_grants: RwLock::new(BTreeMap::new()),
            upstream_model_url_override: RwLock::new(None),
            managed_git,
            pending_dev_push_grants: RwLock::new(BTreeMap::new()),
            knowledge,
            cli_registry: RwLock::new(CliBinaryRegistry::default()),
            #[cfg(test)]
            deploy_connector: test_deploy_connector,
            artifacts: LocalArtifactStore::new(),
            roles: RwLock::new(LocalRoleStore::in_memory()),
            mode_config: RwLock::new(None),
            model_catalog: RwLock::new(default_model_catalog()),
            journal_store: RwLock::new(None),
            coordinator: RwLock::new(None),
            task_sessions: RwLock::new(BTreeMap::new()),
        })
    }

    fn current_cli_registry(&self) -> Result<CliBinaryRegistry, String> {
        self.cli_registry
            .read()
            .map(|g| g.clone())
            .map_err(|_| "cli registry lock poisoned".to_string())
    }

    #[cfg(test)]
    pub fn set_test_cli_search_path(&self, dir: Option<&std::path::Path>) {
        if let Ok(mut reg) = self.cli_registry.write() {
            reg.search_path_override = dir.map(|d| d.as_os_str().to_os_string());
        }
    }

    #[cfg(test)]
    pub fn set_test_skip_codex_prewarm(&self, skip: bool) {
        if let Ok(mut reg) = self.cli_registry.write() {
            reg.skip_codex_prewarm = skip;
        }
    }

    pub fn set_cloud_ca_cert_inner(&self, ca_cert_path: Option<String>) -> Result<(), String> {
        let normalized = ca_cert_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.auth
            .set_ca_cert_path(normalized.clone())
            .map_err(|e| e.to_string())?;
        self.knowledge.set_ca_cert_path(normalized.as_deref());
        self.model_broker.set_ca_cert_path(normalized.as_deref());
        Ok(())
    }

    pub async fn sync_mode_config_and_catalog_from_cloud(
        &self,
        project_id: &str,
    ) -> (ModeConfig, bool, Option<String>) {
        let cfg = self.auth.config();
        let base_url = cfg.cloud_base_url;
        let ca_path = cfg.ca_cert_path;
        let token = self.auth.bearer_token().ok();

        let cached_catalog = self.current_catalog();
        let live_catalog = resolve_latest_model_catalog_with_ca(
            &base_url,
            token.as_deref(),
            &cached_catalog,
            Some(project_id),
            ca_path.as_deref(),
        )
        .await;
        if let Ok(mut guard) = self.model_catalog.write() {
            *guard = live_catalog;
        }

        let cached_mode = self.mode_config.read().ok().and_then(|g| g.clone());
        match fetch_mode_config_from_cloud_with_ca(
            &base_url,
            token.as_deref(),
            project_id,
            ca_path.as_deref(),
        )
        .await
        {
            Ok(mode_cfg) => {
                if let Ok(mut guard) = self.mode_config.write() {
                    *guard = Some(mode_cfg.clone());
                }
                (mode_cfg, true, None)
            }
            Err(err) => {
                let fallback = cached_mode
                    .filter(|c| c.project_id == project_id)
                    .unwrap_or_else(|| default_mode_config(project_id));
                if let Ok(mut guard) = self.mode_config.write() {
                    *guard = Some(fallback.clone());
                }
                (fallback, false, Some(err.to_string()))
            }
        }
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
            for mut s in loaded {
                let _ = ensure_task_registered_in_approval(&self.approval, &s, &project_ctx);
                if let Some(j) = &journal_opt {
                    match j.get_task(&s.task_id).ok().flatten() {
                        None => {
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
                        Some(db_task) => {
                            if db_task.state == "outcome_unknown" {
                                s.state = db_task.state;
                                let has_lock = j
                                    .list_write_locks_for_task(&s.task_id)
                                    .map(|l| !l.is_empty())
                                    .unwrap_or(true);
                                if let Some(ref mut wf) = s.workflow {
                                    if let Some(ref mut ops) = wf.ops {
                                        ops.write_lock_held = has_lock;
                                        if has_lock {
                                            ops.stage = "outcome_unknown_locked".into();
                                        }
                                    }
                                }
                            }
                        }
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
        if let Ok(mut guard) = self.pending_dev_push_grants.write() {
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

        let mut protected_skill_roots = vec![
            active_dir.project_dir.join(".hermes/skills"),
            active_dir.project_dir.join(".agents/skills"),
            active_dir.tasks_dir.join(".hermes/skills"),
            active_dir.tasks_dir.join(".agents/skills"),
        ];
        if let Ok(wb) = self.workspace.current_binding() {
            protected_skill_roots.push(wb.root_path.join(".hermes/skills"));
            protected_skill_roots.push(wb.root_path.join(".agents/skills"));
        }
        let writable_roots = WritableRootsContext {
            artifacts_dir: Some(active_dir.artifacts_dir),
            tests_dir: Some(active_dir.tasks_dir.join("tests")),
            worktree_dir: Some(active_dir.project_dir.join("repos")),
            protected_skill_roots,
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
        let _ = self
            .managed_git
            .revoke_project_or_run(Some(&revoked_dir.project_id), None);
        if let Ok(mut guard) = self.pending_dev_push_grants.write() {
            guard.retain(|_, g| g.project_id != revoked_dir.project_id);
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

        let has_local_code = dir.project_dir.join("repos/main/.git").exists();
        let session = new_draft_task_session(
            &dir.project_id,
            &identity.account_id,
            mode,
            &config,
            has_local_code,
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

    async fn ensure_model_broker_started(&self) -> Result<String, String> {
        let mut guard = self.broker_server.lock().await;
        if let Some(handle) = guard.as_ref() {
            return Ok(handle.base_url());
        }
        let handle = self
            .model_broker
            .start_loopback_server()
            .await
            .map_err(|e| e.to_string())?;
        let url = handle.base_url();
        *guard = Some(handle);
        Ok(url)
    }

    fn effective_upstream_model_url(&self) -> String {
        if let Ok(guard) = self.upstream_model_url_override.read() {
            if let Some(url) = guard.as_ref() {
                if !url.trim().is_empty() {
                    return url.clone();
                }
            }
        }
        format!(
            "{}/desktop/v1/inference",
            self.auth.config().cloud_base_url.trim_end_matches('/')
        )
    }

    pub async fn send_task_message_inner(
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

        // 2. Pre-flight `@` reference validation (A18).
        let materials = list_project_materials(&dir);
        let (knowledge_auth, knowledge_store) =
            self.knowledge_auth_context_for(&identity, &dir, &project_ctx)?;
        let project_tasks = self.current_project_tasks(&identity, &dir);
        let (mut ref_delivery_notes, pending_knowledge_snippets) = validate_references_for_project(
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

        let role_bundle = roles_by_id
            .get(&target_participant.role_id)
            .cloned()
            .ok_or_else(|| format!("未找到角色定义 {}", target_participant.role_id))?;

        // 5. P2-74: Authorize Run via cloud `POST /desktop/v1/runs/authorize` (fail-closed)
        // BEFORE freezing session, launching Run, or consuming `@知识` snippet quota.
        let cloud_base_url = self.auth.config().cloud_base_url;
        let bearer = self.auth.bearer_token().map_err(|e| e.to_string())?;
        let grant = match authorize_run_with_cloud(
            &cloud_base_url,
            &bearer,
            &session,
            &target_participant,
            &role_bundle,
            session.approval_mode,
        )
        .await
        {
            Ok(g) => g,
            Err(err) => {
                let _ = record_session_journal_event(
                    coord.store(),
                    &session.task_id,
                    None,
                    "run_authorize_rejected",
                    json!({
                        "role_id": target_participant.role_id,
                        "cli": target_participant.cli,
                        "reason": err,
                    }),
                );
                if session.state != "draft" {
                    let _ = self.pause_task_if_model_revoked(&dir, &coord, &mut session, &err);
                }
                return Err(err);
            }
        };

        // 6. P2-71: Fetch `@知识` snippets through cloud `/desktop/v1/knowledge/snippets`
        // (`accessed_via=mention_reference`) using the newly authorized `run_id`.
        for hit in &pending_knowledge_snippets {
            let snip = self
                .knowledge
                .fetch_snippet(
                    &knowledge_auth,
                    Some(&knowledge_store),
                    KnowledgeSnippetRequest {
                        project_id: dir.project_id.clone(),
                        knowledge_snapshot_id: hit.knowledge_snapshot_id.clone(),
                        evidence_id: hit.evidence_id.clone(),
                        purpose: format!("task_mention:{}", session.task_id),
                        run_id: Some(grant.run_id.clone()),
                        accessed_via: None,
                    },
                    SnippetAccessChannel::MentionReference,
                    Some(&session.task_id),
                )
                .await
                .map_err(|e| {
                    format!(
                        "@知识「{}」片段引用触发云端配额或 30 天账本限制：{e}",
                        hit.title
                    )
                })?;
            ref_delivery_notes.push(format!(
                "引用知识「{}」片段（{} 行 / {} bytes）已通过云端账本核验并计入 Run `{}` 配额",
                hit.title, snip.line_count, snip.byte_count, grant.run_id
            ));
        }

        // 7. Auto-name locally on first send if user hasn't edited title (06 §14 item 4).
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

        // 8. Freeze mode_config_revision, start coordinator Run with cloud-issued `run_id`,
        // register in ApprovalService & ToolBroker, and prepare CLI runtime (P2-69, P2-75).
        let run_id = freeze_and_launch_coordinator_run_with_id(
            &coord,
            &mut session,
            &catalog,
            Some(&grant.run_id),
        )?;
        if let Ok(mut grants) = self.run_grants.write() {
            grants.insert(run_id.clone(), grant.clone());
        }

        let broker_url = self.ensure_model_broker_started().await?;
        let upstream_url = self.effective_upstream_model_url();
        let wb = self.workspace.current_binding().ok();
        let cli_reg = self.current_cli_registry()?;
        let msg_cli_bin = cli_reg
            .resolve(target_participant.cli)
            .unwrap_or_else(|_| PathBuf::from(cli_engine_display_name(target_participant.cli)));
        let _runtime = prepare_managed_cli_runtime(
            wb.as_ref(),
            &identity.account_id,
            &dir,
            &project_ctx,
            &knowledge_auth,
            &session,
            &target_participant,
            &role_bundle,
            &grant,
            &self.approval,
            &self.supervisor,
            &self.recheck_monitor,
            &self.model_broker,
            &broker_url,
            &upstream_url,
            &self.tool_broker,
            &self.egress_proxy,
            &self.browser_bridge,
            Some(&self.managed_git),
            None,
            msg_cli_bin,
            #[cfg(test)]
            cli_reg.skip_codex_prewarm,
        )
        .await?;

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
                "{target_note}Run `{run_id}` 已获云端 runs/authorize 授权并在 ApprovalService 与 ToolBroker 门控就绪（配置冻结 {frozen_rev}，模型 {}）{ro_note}{ref_note}。",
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
                "catalog_revision": grant.catalog_revision,
                "policy_revision": grant.policy_revision,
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

    fn pause_task_if_model_revoked(
        &self,
        dir: &LocalProjectDir,
        coord: &PersistentCoordinator,
        session: &mut StoredTaskSession,
        err: &str,
    ) -> bool {
        let active_run_revoked = session
            .active_run_id
            .as_deref()
            .is_some_and(|rid| self.model_broker.has_model_revoked(rid));
        let is_model_err = active_run_revoked
            || err.contains("MODEL_PAUSED:")
            || err.contains("model_binding_changed")
            || err.contains("model_revoked")
            || err.contains("model_unavailable");
        if !is_model_err {
            return false;
        }
        if let Ok(rec) = coord.pause_task(&session.task_id, "model_binding_changed_or_revoked") {
            session.state = rec.state;
        } else {
            session.state = "waiting_user".into();
        }
        session.updated_at = Utc::now().to_rfc3339();
        session.timeline.push(TimelineEvent {
            event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
            kind: "blocked".into(),
            timestamp: session.updated_at.clone(),
            actor_role_id: None,
            actor_role_name: None,
            actor_cli: None,
            text: "模型绑定已变更或被管理员紧急停用，当前任务已暂停（不切换模型或供应商）".into(),
            attachments: Vec::new(),
            references: Vec::new(),
            vision_deliveries: Vec::new(),
            approval_mode: None,
        });
        let _ = self.persist_session(dir, session);
        true
    }

    pub fn handle_model_revoked_pause_for_run(
        &self,
        task_id: &str,
        run_id: &str,
    ) -> Result<Option<TaskSessionView>, String> {
        if !self.model_broker.has_model_revoked(run_id) {
            return Ok(None);
        }
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let mut session = self.get_owned_session(task_id, &identity, &dir)?;
        self.pause_task_if_model_revoked(&dir, &coord, &mut session, "model_binding_changed");
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
            .map(Some)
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
        } else if let Some(ref mut wf) = session.workflow {
            if let Some(ref mut ops) = wf.ops {
                ops.write_lock_held = true;
                ops.stage = "outcome_unknown_locked".into();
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
        let review = self
            .artifacts
            .add_review(
                &dir.artifacts_dir,
                SubmitReviewInput {
                    artifact_id: req.artifact_id.clone(),
                    artifact_version: req.artifact_version,
                    reviewer_type: "human".to_string(),
                    reviewer_id: identity.account_id.clone(),
                    reviewer_name: identity.display_name.clone(),
                    cli: None,
                    model_id: None,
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
        let cfg = self.auth.config();
        let base_url = cfg.cloud_base_url;
        let client = rj_auth::build_cloud_http_client(
            cfg.ca_cert_path.as_deref(),
            Duration::from_secs(5),
            false,
        )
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
                } else if status.is_server_error()
                    || status == reqwest::StatusCode::REQUEST_TIMEOUT
                    || status == reqwest::StatusCode::TOO_MANY_REQUESTS
                {
                    let retry_after = resp
                        .headers()
                        .get(reqwest::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| format!(" (Retry-After: {s})"))
                        .unwrap_or_default();
                    Ok(CloudSyncOutcome::TransientOffline(format!(
                        "HTTP {}{}",
                        status.as_u16(),
                        retry_after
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
                coord
                    .store()
                    .enqueue_outbox(
                        &format!("ob-{}", &Uuid::new_v4().simple().to_string()[..10]),
                        &format!(
                            "accept:{}:{}:v{}:{}",
                            dir.project_id,
                            req.artifact_id,
                            req.artifact_version,
                            identity.account_id
                        ),
                        "/desktop/v1/acceptances",
                        payload,
                    )
                    .map_err(|e| {
                        format!("写入本地 Outbox 失败，已中止本地接受记录写入（P2-80）：{e}")
                    })?;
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

        ver.verify_integrity().map_err(|e| e.to_string())?;
        let canonical_bytes = ver.canonical_payload_bytes().map_err(|e| e.to_string())?;
        use base64::Engine as _;
        let content_base64 = base64::engine::general_purpose::STANDARD.encode(&canonical_bytes);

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
            "content_base64": content_base64,
            "content_type": "application/json",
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
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        "云端 2xx 响应缺少 verified_sha256，拒绝写入本地共享记录（P2-79）"
                            .to_string()
                    })?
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
                coord
                    .store()
                    .enqueue_outbox(
                        &format!("ob-{}", &Uuid::new_v4().simple().to_string()[..10]),
                        &idempotency_key,
                        "/desktop/v1/artifacts",
                        payload,
                    )
                    .map_err(|e| {
                        format!("写入本地 Outbox 失败，已中止本地共享记录写入（P2-80）：{e}")
                    })?;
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
#[serde(deny_unknown_fields)]
pub struct SubmitTaskArtifactReviewRequest {
    pub artifact_id: String,
    pub artifact_version: u32,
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
    pub ca_cert_path: Option<String>,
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
    let cfg = state.auth.config();
    RuntimeStatus {
        version: env!("CARGO_PKG_VERSION"),
        authenticated: identity.is_some(),
        identity,
        cloud_base_url: cfg.cloud_base_url,
        ca_cert_path: cfg.ca_cert_path,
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
fn set_cloud_ca_cert(state: State<'_, AppState>, path: Option<String>) -> Result<(), String> {
    if state.auth.is_logged_in() {
        return Err("cannot change ca_cert_path while logged in".to_string());
    }
    state.set_cloud_ca_cert_inner(path)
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
    let (config, from_cloud, cloud_error) = state
        .sync_mode_config_and_catalog_from_cloud(&project_id)
        .await;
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
    let (latest, _, _) = state
        .sync_mode_config_and_catalog_from_cloud(&active_dir.project_id)
        .await;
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
    let (latest, _, _) = state
        .sync_mode_config_and_catalog_from_cloud(&active_dir.project_id)
        .await;
    state.check_draft_mode_config_inner(&task_id, latest)
}

#[derive(Debug, Clone, Serialize)]
pub struct ResearchWorkflowOutcome {
    pub session: TaskSessionView,
    pub artifact: ArtifactBundleView,
    pub trace: WorkflowRunTrace,
}

#[derive(Debug, Clone, Serialize)]
pub struct DesignWorkflowOutcome {
    pub session: TaskSessionView,
    pub artifacts: Vec<ArtifactBundleView>,
    pub design: DesignWorkflowState,
}

impl AppState {
    pub async fn run_research_workflow_inner(
        &self,
        req: RunResearchWorkflowRequest,
    ) -> Result<ResearchWorkflowOutcome, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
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
        let (knowledge_auth, knowledge_store) =
            self.knowledge_auth_context_for(&identity, &dir, &project_ctx)?;
        let roles_store = self
            .roles
            .read()
            .map_err(|_| "role store lock poisoned".to_string())?
            .clone();
        let broker_url = self.ensure_model_broker_started().await?;
        let upstream_url = self.effective_upstream_model_url();
        let cloud_base_url = self.auth.config().cloud_base_url;
        let bearer = self.auth.bearer_token().map_err(|e| e.to_string())?;
        let wb = self.workspace.current_binding().ok();
        let cli_registry = self.current_cli_registry()?;

        let (artifact, trace) = match execute_research_workflow(
            &cloud_base_url,
            &bearer,
            wb.as_ref(),
            &identity.account_id,
            &dir,
            &project_ctx,
            &self.knowledge,
            &knowledge_auth,
            &knowledge_store,
            &self.artifacts,
            &coord,
            &roles_store,
            &catalog,
            &self.approval,
            &self.supervisor,
            &self.recheck_monitor,
            &self.model_broker,
            &broker_url,
            &upstream_url,
            &self.tool_broker,
            &self.egress_proxy,
            &self.browser_bridge,
            &cli_registry,
            &mut session,
            &participants,
            req,
        )
        .await
        {
            Ok(res) => res,
            Err(err) => {
                let _ = self.pause_task_if_model_revoked(&dir, &coord, &mut session, &err);
                return Err(err);
            }
        };

        self.persist_session(&dir, &session)?;
        let view = self.build_view_for_session(&session, &identity, &dir, &auth_proj)?;
        Ok(ResearchWorkflowOutcome {
            session: view,
            artifact,
            trace,
        })
    }

    pub async fn run_design_workflow_inner(
        &self,
        req: RunDesignWorkflowRequest,
    ) -> Result<DesignWorkflowOutcome, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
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
        let (knowledge_auth, knowledge_store) =
            self.knowledge_auth_context_for(&identity, &dir, &project_ctx)?;
        let roles_store = self
            .roles
            .read()
            .map_err(|_| "role store lock poisoned".to_string())?
            .clone();
        let broker_url = self.ensure_model_broker_started().await?;
        let upstream_url = self.effective_upstream_model_url();
        let cloud_base_url = self.auth.config().cloud_base_url;
        let bearer = self.auth.bearer_token().map_err(|e| e.to_string())?;
        let wb = self.workspace.current_binding().ok();
        let cli_registry = self.current_cli_registry()?;

        let (artifacts, design) = match execute_design_workflow(
            &cloud_base_url,
            &bearer,
            wb.as_ref(),
            &identity.account_id,
            &dir,
            &project_ctx,
            &self.knowledge,
            &knowledge_auth,
            &knowledge_store,
            &self.artifacts,
            &coord,
            &roles_store,
            &catalog,
            &self.approval,
            &self.supervisor,
            &self.recheck_monitor,
            &self.model_broker,
            &broker_url,
            &upstream_url,
            &self.tool_broker,
            &self.egress_proxy,
            &self.browser_bridge,
            &cli_registry,
            &mut session,
            &participants,
            req,
        )
        .await
        {
            Ok(res) => res,
            Err(err) => {
                let _ = self.pause_task_if_model_revoked(&dir, &coord, &mut session, &err);
                return Err(err);
            }
        };

        self.persist_session(&dir, &session)?;
        let view = self.build_view_for_session(&session, &identity, &dir, &auth_proj)?;
        Ok(DesignWorkflowOutcome {
            session: view,
            artifacts,
            design,
        })
    }

    pub fn adjudicate_design_divergence_inner(
        &self,
        req: AdjudicateDesignDivergenceRequest,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
        let _updated = adjudicate_design_divergence(
            &identity.account_id,
            &dir,
            &self.artifacts,
            &coord,
            &mut session,
            req,
        )?;
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub async fn run_dev_workflow_inner(
        &self,
        req: RunDevWorkflowRequest,
    ) -> Result<DevWorkflowOutcome, String> {
        self.run_dev_workflow_impl(
            req,
            #[cfg(test)]
            None,
        )
        .await
    }

    #[cfg(test)]
    pub async fn run_dev_workflow_for_test(
        &self,
        req: RunDevWorkflowRequest,
        test_injection: DevWorkflowTestInjection,
    ) -> Result<DevWorkflowOutcome, String> {
        self.run_dev_workflow_impl(req, Some(test_injection)).await
    }

    async fn run_dev_workflow_impl(
        &self,
        req: RunDevWorkflowRequest,
        #[cfg(test)] test_injection: Option<DevWorkflowTestInjection>,
    ) -> Result<DevWorkflowOutcome, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
        let catalog = self.current_catalog();
        let (knowledge_auth, knowledge_store) =
            self.knowledge_auth_context_for(&identity, &dir, &project_ctx)?;
        let roles_store = self
            .roles
            .read()
            .map_err(|_| "role store lock poisoned".to_string())?
            .clone();
        let broker_url = self.ensure_model_broker_started().await?;
        let upstream_url = self.effective_upstream_model_url();
        let cloud_base_url = self.auth.config().cloud_base_url;
        let bearer = self.auth.bearer_token().map_err(|e| e.to_string())?;
        let wb = self.workspace.current_binding().ok();
        let cli_registry = self.current_cli_registry()?;

        #[cfg(test)]
        let res = if let Some(inj) = test_injection {
            execute_dev_workflow_for_test(
                &cloud_base_url,
                &bearer,
                wb.as_ref(),
                &identity.account_id,
                &dir,
                &auth_proj,
                &project_ctx,
                &knowledge_auth,
                &knowledge_store,
                &self.artifacts,
                &coord,
                &roles_store,
                &catalog,
                &self.approval,
                &self.supervisor,
                &self.recheck_monitor,
                &self.model_broker,
                &broker_url,
                &upstream_url,
                &self.tool_broker,
                &self.egress_proxy,
                &self.browser_bridge,
                &self.managed_git,
                &cli_registry,
                &mut session,
                req,
                inj,
            )
            .await
        } else {
            execute_dev_workflow(
                &cloud_base_url,
                &bearer,
                wb.as_ref(),
                &identity.account_id,
                &dir,
                &auth_proj,
                &project_ctx,
                &knowledge_auth,
                &knowledge_store,
                &self.artifacts,
                &coord,
                &roles_store,
                &catalog,
                &self.approval,
                &self.supervisor,
                &self.recheck_monitor,
                &self.model_broker,
                &broker_url,
                &upstream_url,
                &self.tool_broker,
                &self.egress_proxy,
                &self.browser_bridge,
                &self.managed_git,
                &cli_registry,
                &mut session,
                req,
            )
            .await
        };

        #[cfg(not(test))]
        let res = execute_dev_workflow(
            &cloud_base_url,
            &bearer,
            wb.as_ref(),
            &identity.account_id,
            &dir,
            &auth_proj,
            &project_ctx,
            &knowledge_auth,
            &knowledge_store,
            &self.artifacts,
            &coord,
            &roles_store,
            &catalog,
            &self.approval,
            &self.supervisor,
            &self.recheck_monitor,
            &self.model_broker,
            &broker_url,
            &upstream_url,
            &self.tool_broker,
            &self.egress_proxy,
            &self.browser_bridge,
            &self.managed_git,
            &cli_registry,
            &mut session,
            req,
        )
        .await;

        match res {
            Ok((artifacts, dev, blind_prompts)) => {
                self.persist_session(&dir, &session)?;
                let view = self.build_view_for_session(&session, &identity, &dir, &auth_proj)?;
                Ok(DevWorkflowOutcome {
                    session: view,
                    artifacts,
                    dev,
                    blind_prompts,
                })
            }
            Err(err) => {
                if !self.pause_task_if_model_revoked(&dir, &coord, &mut session, &err) {
                    // Persist blocked/failed state & timeline if session was mutated (e.g. PreIntegrate violation).
                    if session
                        .workflow
                        .as_ref()
                        .and_then(|w| w.dev.as_ref())
                        .is_some()
                    {
                        let _ = self.persist_session(&dir, &session);
                    }
                }
                Err(err)
            }
        }
    }

    pub fn adjudicate_dev_divergence_inner(
        &self,
        req: AdjudicateDevDivergenceRequest,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
        let _updated = adjudicate_dev_divergence(&identity.account_id, &coord, &mut session, req)?;
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub async fn request_dev_push_confirmation_inner(
        &self,
        req: RequestDevPushConfirmationRequest,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
        let roles_store = self
            .roles
            .read()
            .map_err(|_| "role store lock poisoned".to_string())?
            .clone();
        let cloud_base_url = self.auth.config().cloud_base_url;
        let bearer = self.auth.bearer_token().map_err(|e| e.to_string())?;
        let (push_state, write_grant) = request_dev_push_confirmation(
            &cloud_base_url,
            &bearer,
            &identity.account_id,
            &dir,
            &auth_proj,
            &project_ctx,
            &coord,
            &roles_store,
            &self.approval,
            &self.managed_git,
            &mut session,
            req,
        )
        .await?;
        if let Ok(mut grants) = self.pending_dev_push_grants.write() {
            grants.insert(push_state.confirmation_id.clone(), write_grant);
        }
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub async fn confirm_and_push_dev_checkpoint_inner(
        &self,
        req: ConfirmDevPushRequest,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
        let write_grant = self
            .pending_dev_push_grants
            .write()
            .ok()
            .and_then(|mut g| g.remove(&req.confirmation_id));
        let _updated = confirm_and_push_dev_checkpoint(
            &identity.account_id,
            &dir,
            &project_ctx,
            &coord,
            &self.approval,
            &self.managed_git,
            &mut session,
            write_grant,
            req,
        )
        .await?;
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub async fn run_test_workflow_inner(
        &self,
        req: RunTestWorkflowRequest,
    ) -> Result<TestWorkflowOutcome, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
        let catalog = self.current_catalog();
        let (knowledge_auth, knowledge_store) =
            self.knowledge_auth_context_for(&identity, &dir, &project_ctx)?;
        let roles_store = self
            .roles
            .read()
            .map_err(|_| "role store lock poisoned".to_string())?
            .clone();
        let broker_url = self.ensure_model_broker_started().await?;
        let upstream_url = self.effective_upstream_model_url();
        let cloud_base_url = self.auth.config().cloud_base_url;
        let bearer = self.auth.bearer_token().map_err(|e| e.to_string())?;
        let wb = self.workspace.current_binding().ok();
        let cli_registry = self.current_cli_registry()?;

        let (artifacts, test) = match execute_test_workflow(
            &cloud_base_url,
            &bearer,
            wb.as_ref(),
            &identity.account_id,
            &dir,
            &auth_proj,
            &project_ctx,
            &knowledge_auth,
            &knowledge_store,
            &self.artifacts,
            &coord,
            &roles_store,
            &catalog,
            &self.approval,
            &self.supervisor,
            &self.recheck_monitor,
            &self.model_broker,
            &broker_url,
            &upstream_url,
            &self.tool_broker,
            &self.egress_proxy,
            &self.browser_bridge,
            &self.managed_git,
            &cli_registry,
            &mut session,
            req,
        )
        .await
        {
            Ok(res) => res,
            Err(err) => {
                let _ = self.pause_task_if_model_revoked(&dir, &coord, &mut session, &err);
                return Err(err);
            }
        };

        self.persist_session(&dir, &session)?;
        let view = self.build_view_for_session(&session, &identity, &dir, &auth_proj)?;
        Ok(TestWorkflowOutcome {
            session: view,
            artifacts,
            test,
        })
    }

    pub async fn run_ops_workflow_inner(
        &self,
        req: RunOpsWorkflowRequest,
    ) -> Result<OpsWorkflowOutcome, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
        let catalog = self.current_catalog();
        let (knowledge_auth, knowledge_store) =
            self.knowledge_auth_context_for(&identity, &dir, &project_ctx)?;
        let roles_store = self
            .roles
            .read()
            .map_err(|_| "role store lock poisoned".to_string())?
            .clone();
        let broker_url = self.ensure_model_broker_started().await?;
        let upstream_url = self.effective_upstream_model_url();
        let cloud_base_url = self.auth.config().cloud_base_url;
        let bearer = self.auth.bearer_token().map_err(|e| e.to_string())?;
        let wb = self.workspace.current_binding().ok();
        let cli_registry = self.current_cli_registry()?;

        let (artifacts, ops) = match execute_ops_workflow(
            &cloud_base_url,
            &bearer,
            wb.as_ref(),
            &identity.account_id,
            &dir,
            &auth_proj,
            &project_ctx,
            &knowledge_auth,
            &knowledge_store,
            &self.artifacts,
            &coord,
            &roles_store,
            &catalog,
            &self.approval,
            &self.supervisor,
            &self.recheck_monitor,
            &self.model_broker,
            &broker_url,
            &upstream_url,
            &self.tool_broker,
            &self.egress_proxy,
            &self.browser_bridge,
            &self.managed_git,
            &cli_registry,
            &mut session,
            req,
        )
        .await
        {
            Ok(res) => res,
            Err(err) => {
                let _ = self.pause_task_if_model_revoked(&dir, &coord, &mut session, &err);
                return Err(err);
            }
        };

        self.persist_session(&dir, &session)?;
        let view = self.build_view_for_session(&session, &identity, &dir, &auth_proj)?;
        Ok(OpsWorkflowOutcome {
            session: view,
            artifacts,
            ops,
        })
    }

    pub async fn request_ops_deploy_approval_inner(
        &self,
        req: RequestOpsDeployApprovalRequest,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
        let catalog = self.current_catalog();
        let roles_store = self
            .roles
            .read()
            .map_err(|_| "role store lock poisoned".to_string())?
            .clone();
        let cloud_base_url = self.auth.config().cloud_base_url;
        let bearer = self.auth.bearer_token().map_err(|e| e.to_string())?;
        let _updated = request_ops_deploy_approval(
            &cloud_base_url,
            &bearer,
            &identity.account_id,
            &dir,
            &project_ctx,
            &coord,
            &roles_store,
            &catalog,
            &self.approval,
            &mut session,
            req,
        )
        .await?;
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub fn confirm_and_execute_ops_deploy_inner(
        &self,
        req: ConfirmOpsDeployRequest,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
        let catalog = self.current_catalog();
        let deploy_res = confirm_and_execute_ops_deploy(
            &identity.account_id,
            &dir,
            &project_ctx,
            &self.artifacts,
            &coord,
            &catalog,
            &self.approval,
            &self.tool_broker,
            &mut session,
            req,
        );
        match deploy_res {
            Ok(_updated) => {
                self.persist_session(&dir, &session)?;
                self.build_view_for_session(&session, &identity, &dir, &auth_proj)
            }
            Err(err) => {
                let _ = self.persist_session(&dir, &session);
                Err(err)
            }
        }
    }

    pub fn check_ops_deploy_status_inner(
        &self,
        req: CheckOpsDeployStatusRequest,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
        let catalog = self.current_catalog();
        let roles_store = self
            .roles
            .read()
            .map_err(|_| "role store lock poisoned".to_string())?
            .clone();
        let _updated = check_ops_deploy_status(
            &dir,
            &project_ctx,
            &coord,
            &roles_store,
            &catalog,
            &self.approval,
            &self.tool_broker,
            &mut session,
            req,
        )?;
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub fn resolve_ops_outcome_unknown_inner(
        &self,
        req: ResolveOpsOutcomeUnknownRequest,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
        let _updated = resolve_ops_outcome_unknown(
            &identity.account_id,
            &dir,
            &self.artifacts,
            &coord,
            &mut session,
            req,
        )?;
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub fn manual_release_ops_write_lock_inner(
        &self,
        req: ManualReleaseOpsWriteLockRequest,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
        let _updated =
            manual_release_ops_write_lock(&identity.account_id, &coord, &mut session, req)?;
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub fn list_workflow_templates_inner(&self) -> Vec<WorkflowTemplateVersion> {
        list_available_workflow_templates()
    }

    pub fn save_custom_orchestration_inner(
        &self,
        req: SaveCustomOrchestrationRequest,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
        let catalog = self.current_catalog();
        let roles_store = self
            .roles
            .read()
            .map_err(|_| "role store lock poisoned".to_string())?
            .clone();
        let roles_by_id = dev_workflow::roles_map_from_store(&roles_store);
        let mode_cfg = self
            .mode_config
            .read()
            .ok()
            .and_then(|g| g.clone())
            .filter(|c| c.project_id == dir.project_id)
            .unwrap_or_else(|| default_mode_config(&dir.project_id));
        let _saved = save_custom_orchestration_to_session(
            &mut session,
            req.plan,
            &mode_cfg,
            &roles_by_id,
            &catalog,
            &project_ctx,
            &CliPlatformCapabilities::default(),
            &coord,
        )?;
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub fn apply_workflow_template_inner(
        &self,
        req: ApplyWorkflowTemplateRequest,
    ) -> Result<TaskSessionView, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
        let catalog = self.current_catalog();
        let roles_store = self
            .roles
            .read()
            .map_err(|_| "role store lock poisoned".to_string())?
            .clone();
        let roles_by_id = dev_workflow::roles_map_from_store(&roles_store);
        let mode_cfg = self
            .mode_config
            .read()
            .ok()
            .and_then(|g| g.clone())
            .filter(|c| c.project_id == dir.project_id)
            .unwrap_or_else(|| default_mode_config(&dir.project_id));
        let _applied = apply_workflow_template_to_session(
            &mut session,
            &req.template_id,
            &mode_cfg,
            &roles_by_id,
            &catalog,
            &project_ctx,
            &CliPlatformCapabilities::default(),
            &coord,
        )?;
        self.persist_session(&dir, &session)?;
        self.build_view_for_session(&session, &identity, &dir, &auth_proj)
    }

    pub async fn run_custom_workflow_inner(
        &self,
        req: RunCustomWorkflowRequest,
    ) -> Result<CustomWorkflowOutcomeWithSession, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
        let catalog = self.current_catalog();
        let (knowledge_auth, knowledge_store) =
            self.knowledge_auth_context_for(&identity, &dir, &project_ctx)?;
        let roles_store = self
            .roles
            .read()
            .map_err(|_| "role store lock poisoned".to_string())?
            .clone();
        let mode_cfg = self
            .mode_config
            .read()
            .ok()
            .and_then(|g| g.clone())
            .filter(|c| c.project_id == dir.project_id)
            .unwrap_or_else(|| default_mode_config(&dir.project_id));
        let broker_url = self.ensure_model_broker_started().await?;
        let upstream_url = self.effective_upstream_model_url();
        let cloud_base_url = self.auth.config().cloud_base_url;
        let bearer = self.auth.bearer_token().map_err(|e| e.to_string())?;
        let wb = self.workspace.current_binding().ok();
        let cli_registry = self.current_cli_registry()?;

        let out = match execute_custom_workflow(
            &cloud_base_url,
            &bearer,
            wb.as_ref(),
            &identity.account_id,
            &dir,
            &project_ctx,
            &self.knowledge,
            &knowledge_auth,
            &knowledge_store,
            &self.artifacts,
            &roles_store,
            &mode_cfg,
            &catalog,
            &self.approval,
            &self.supervisor,
            &self.recheck_monitor,
            &self.model_broker,
            &broker_url,
            &upstream_url,
            &self.tool_broker,
            &self.egress_proxy,
            &self.browser_bridge,
            Some(&self.managed_git),
            &cli_registry,
            &coord,
            &mut session,
            req,
        )
        .await
        {
            Ok(res) => res,
            Err(err) => {
                let _ = self.pause_task_if_model_revoked(&dir, &coord, &mut session, &err);
                return Err(err);
            }
        };

        self.persist_session(&dir, &session)?;
        let view = self.build_view_for_session(&session, &identity, &dir, &auth_proj)?;
        Ok(CustomWorkflowOutcomeWithSession {
            session: view,
            artifacts: out.artifacts,
            custom: out.custom,
        })
    }

    pub async fn adjudicate_custom_node_inner(
        &self,
        req: AdjudicateCustomNodeRequest,
    ) -> Result<CustomWorkflowOutcomeWithSession, String> {
        let (identity, dir, coord, auth_proj) = self.require_active_project_and_coord()?;
        let project_ctx = self.active_project_capability_context()?;
        let mut session = self.get_owned_session(&req.task_id, &identity, &dir)?;
        let catalog = self.current_catalog();
        let (knowledge_auth, knowledge_store) =
            self.knowledge_auth_context_for(&identity, &dir, &project_ctx)?;
        let roles_store = self
            .roles
            .read()
            .map_err(|_| "role store lock poisoned".to_string())?
            .clone();
        let mode_cfg = self
            .mode_config
            .read()
            .ok()
            .and_then(|g| g.clone())
            .filter(|c| c.project_id == dir.project_id)
            .unwrap_or_else(|| default_mode_config(&dir.project_id));
        let broker_url = self.ensure_model_broker_started().await?;
        let upstream_url = self.effective_upstream_model_url();
        let cloud_base_url = self.auth.config().cloud_base_url;
        let bearer = self.auth.bearer_token().map_err(|e| e.to_string())?;
        let wb = self.workspace.current_binding().ok();
        let cli_registry = self.current_cli_registry()?;

        let out = match adjudicate_custom_workflow_node(
            &cloud_base_url,
            &bearer,
            wb.as_ref(),
            &identity.account_id,
            &dir,
            &project_ctx,
            &self.knowledge,
            &knowledge_auth,
            &knowledge_store,
            &self.artifacts,
            &roles_store,
            &mode_cfg,
            &catalog,
            &self.approval,
            &self.supervisor,
            &self.recheck_monitor,
            &self.model_broker,
            &broker_url,
            &upstream_url,
            &self.tool_broker,
            &self.egress_proxy,
            &self.browser_bridge,
            Some(&self.managed_git),
            &cli_registry,
            &coord,
            &mut session,
            req,
        )
        .await
        {
            Ok(res) => res,
            Err(err) => {
                let _ = self.pause_task_if_model_revoked(&dir, &coord, &mut session, &err);
                return Err(err);
            }
        };

        self.persist_session(&dir, &session)?;
        let view = self.build_view_for_session(&session, &identity, &dir, &auth_proj)?;
        Ok(CustomWorkflowOutcomeWithSession {
            session: view,
            artifacts: out.artifacts,
            custom: out.custom,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TestWorkflowOutcome {
    pub session: TaskSessionView,
    pub artifacts: Vec<ArtifactBundleView>,
    pub test: TestWorkflowState,
}

#[derive(Debug, Clone, Serialize)]
pub struct CustomWorkflowOutcomeWithSession {
    pub session: TaskSessionView,
    pub artifacts: Vec<ArtifactBundleView>,
    pub custom: task_session::CustomWorkflowState,
}

#[derive(Debug, Clone, Serialize)]
pub struct OpsWorkflowOutcome {
    pub session: TaskSessionView,
    pub artifacts: Vec<ArtifactBundleView>,
    pub ops: task_session::OpsWorkflowState,
}

#[derive(Debug, Clone, Serialize)]
pub struct DevWorkflowOutcome {
    pub session: TaskSessionView,
    pub artifacts: Vec<ArtifactBundleView>,
    pub dev: DevWorkflowState,
    #[serde(skip_serializing)]
    pub blind_prompts: Vec<BlindReviewPromptCapture>,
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
    let (latest, _, _) = state
        .sync_mode_config_and_catalog_from_cloud(&active_dir.project_id)
        .await;
    state.send_task_message_inner(request, Some(latest)).await
}

#[tauri::command]
async fn run_research_workflow(
    state: State<'_, AppState>,
    request: RunResearchWorkflowRequest,
) -> Result<ResearchWorkflowOutcome, String> {
    state.run_research_workflow_inner(request).await
}

#[tauri::command]
async fn run_design_workflow(
    state: State<'_, AppState>,
    request: RunDesignWorkflowRequest,
) -> Result<DesignWorkflowOutcome, String> {
    state.run_design_workflow_inner(request).await
}

#[tauri::command]
fn adjudicate_design_divergence_cmd(
    state: State<'_, AppState>,
    request: AdjudicateDesignDivergenceRequest,
) -> Result<TaskSessionView, String> {
    state.adjudicate_design_divergence_inner(request)
}

#[tauri::command]
async fn run_dev_workflow(
    state: State<'_, AppState>,
    request: RunDevWorkflowRequest,
) -> Result<DevWorkflowOutcome, String> {
    state.run_dev_workflow_inner(request).await
}

#[tauri::command]
fn adjudicate_dev_divergence_cmd(
    state: State<'_, AppState>,
    request: AdjudicateDevDivergenceRequest,
) -> Result<TaskSessionView, String> {
    state.adjudicate_dev_divergence_inner(request)
}

#[tauri::command]
async fn request_dev_push_confirmation_cmd(
    state: State<'_, AppState>,
    request: RequestDevPushConfirmationRequest,
) -> Result<TaskSessionView, String> {
    state.request_dev_push_confirmation_inner(request).await
}

#[tauri::command]
async fn confirm_and_push_dev_checkpoint_cmd(
    state: State<'_, AppState>,
    request: ConfirmDevPushRequest,
) -> Result<TaskSessionView, String> {
    state.confirm_and_push_dev_checkpoint_inner(request).await
}

#[tauri::command]
async fn run_test_workflow(
    state: State<'_, AppState>,
    request: RunTestWorkflowRequest,
) -> Result<TestWorkflowOutcome, String> {
    state.run_test_workflow_inner(request).await
}

#[tauri::command]
async fn run_ops_workflow(
    state: State<'_, AppState>,
    request: RunOpsWorkflowRequest,
) -> Result<OpsWorkflowOutcome, String> {
    state.run_ops_workflow_inner(request).await
}

#[tauri::command]
fn list_workflow_templates(state: State<'_, AppState>) -> Vec<WorkflowTemplateVersion> {
    state.list_workflow_templates_inner()
}

#[tauri::command]
fn save_custom_orchestration_cmd(
    state: State<'_, AppState>,
    request: SaveCustomOrchestrationRequest,
) -> Result<TaskSessionView, String> {
    state.save_custom_orchestration_inner(request)
}

#[tauri::command]
fn apply_workflow_template_cmd(
    state: State<'_, AppState>,
    request: ApplyWorkflowTemplateRequest,
) -> Result<TaskSessionView, String> {
    state.apply_workflow_template_inner(request)
}

#[tauri::command]
async fn run_custom_workflow(
    state: State<'_, AppState>,
    request: RunCustomWorkflowRequest,
) -> Result<CustomWorkflowOutcomeWithSession, String> {
    state.run_custom_workflow_inner(request).await
}

#[tauri::command]
async fn adjudicate_custom_node_cmd(
    state: State<'_, AppState>,
    request: AdjudicateCustomNodeRequest,
) -> Result<CustomWorkflowOutcomeWithSession, String> {
    state.adjudicate_custom_node_inner(request).await
}

#[tauri::command]
async fn request_ops_deploy_approval_cmd(
    state: State<'_, AppState>,
    request: RequestOpsDeployApprovalRequest,
) -> Result<TaskSessionView, String> {
    state.request_ops_deploy_approval_inner(request).await
}

#[tauri::command]
fn confirm_and_execute_ops_deploy_cmd(
    state: State<'_, AppState>,
    request: ConfirmOpsDeployRequest,
) -> Result<TaskSessionView, String> {
    state.confirm_and_execute_ops_deploy_inner(request)
}

#[tauri::command]
fn check_ops_deploy_status_cmd(
    state: State<'_, AppState>,
    request: CheckOpsDeployStatusRequest,
) -> Result<TaskSessionView, String> {
    state.check_ops_deploy_status_inner(request)
}

#[tauri::command]
fn resolve_ops_outcome_unknown_cmd(
    state: State<'_, AppState>,
    request: ResolveOpsOutcomeUnknownRequest,
) -> Result<TaskSessionView, String> {
    state.resolve_ops_outcome_unknown_inner(request)
}

#[tauri::command]
fn manual_release_ops_write_lock_cmd(
    state: State<'_, AppState>,
    request: ManualReleaseOpsWriteLockRequest,
) -> Result<TaskSessionView, String> {
    state.manual_release_ops_write_lock_inner(request)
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
            set_cloud_ca_cert,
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
            run_research_workflow,
            run_design_workflow,
            adjudicate_design_divergence_cmd,
            run_dev_workflow,
            adjudicate_dev_divergence_cmd,
            request_dev_push_confirmation_cmd,
            confirm_and_push_dev_checkpoint_cmd,
            run_test_workflow,
            run_ops_workflow,
            list_workflow_templates,
            save_custom_orchestration_cmd,
            apply_workflow_template_cmd,
            run_custom_workflow,
            adjudicate_custom_node_cmd,
            request_ops_deploy_approval_cmd,
            confirm_and_execute_ops_deploy_cmd,
            check_ops_deploy_status_cmd,
            resolve_ops_outcome_unknown_cmd,
            manual_release_ops_write_lock_cmd,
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

    async fn spawn_test_cloud_auth_server() -> std::net::SocketAddr {
        use std::sync::atomic::{AtomicU64, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let seq = Arc::new(AtomicU64::new(1));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seq_c = Arc::clone(&seq);
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let req_body = req.split("\r\n\r\n").nth(1).unwrap_or("");
                    let (status_line, body) = if req.contains("/desktop/v1/runs/authorize") {
                        let id_num = seq_c.fetch_add(1, Ordering::SeqCst);
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "run_id": format!("run-cloud-{id_num}"),
                                "run_inference_token": "mock-run-inference-token",
                                "expires_at": "2026-12-03T12:00:00Z",
                                "catalog_revision": "cat-rev-1",
                                "policy_revision": "pol-rev-1",
                                "granted_capabilities": [
                                    "knowledge.read",
                                    "knowledge.search",
                                    "knowledge.source_snippet.read",
                                    "web.search",
                                    "browser",
                                    "repository.checkout",
                                    "model.invoke"
                                ]
                            }),
                        )
                    } else if req.contains("POST /desktop/v1/acceptances ") {
                        let id_num = seq_c.fetch_add(1, Ordering::SeqCst);
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "acceptance_id": format!("acc-cloud-{id_num}")
                            }),
                        )
                    } else if req.contains("POST /desktop/v1/artifacts ") {
                        let parsed: serde_json::Value =
                            serde_json::from_str(req_body).unwrap_or_else(|_| json!({}));
                        let sha = parsed
                            .get("content_sha256")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "artifact_id": parsed.get("artifact_id").and_then(|v| v.as_str()).unwrap_or("art-cloud"),
                                "verified_sha256": sha
                            }),
                        )
                    } else {
                        ("HTTP/1.1 404 Not Found", json!({"detail": "not found"}))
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
        addr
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
        let addr = spawn_test_cloud_auth_server().await;
        let store = Arc::new(rj_managed_git::MemoryCredentialStore::new());
        let state = AppState::with_credential_store(store).unwrap();
        state
            .auth
            .set_cloud_base_url(format!("http://{addr}"))
            .unwrap();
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
            .await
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
            .await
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
            .await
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
            .await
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
            .await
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
            .await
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
            .await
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
        let addr = spawn_test_cloud_auth_server().await;
        let fake_cli = FakeCliTestEnv::start().await;
        let state =
            AppState::with_credential_store(Arc::new(rj_managed_git::MemoryCredentialStore::new()))
                .unwrap();
        state.set_test_cli_search_path(Some(&fake_cli.bin_dir));
        {
            let mut up = state.upstream_model_url_override.write().unwrap();
            *up = Some(fake_cli.upstream_model_url.clone());
        }
        state
            .auth
            .set_cloud_base_url(format!("http://{addr}"))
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
            .await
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
        assert_eq!(reviewed.reviews[0].reviewer_type, "human");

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
            .await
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
            .await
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
                    let (status_line, body) = if req.contains("/desktop/v1/runs/authorize") {
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "run_id": "run-kn-mock-1",
                                "run_inference_token": "mock-run-inference-token",
                                "expires_at": "2026-12-03T12:00:00Z",
                                "catalog_revision": "cat-rev-1",
                                "policy_revision": "pol-rev-1",
                                "granted_capabilities": ["knowledge.read", "knowledge.search", "knowledge.source_snippet.read"]
                            }),
                        )
                    } else if req.contains("/desktop/v1/knowledge/search") {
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
            .await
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
            .await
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
            .await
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
            .await
            .unwrap_err();
        assert!(revoked_task_ref_err.contains("已撤权 knowledge.read"));

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[tokio::test]
    async fn revoked_project_never_borrows_other_project_capabilities_p1_20() {
        let addr = spawn_test_cloud_auth_server().await;
        let store = Arc::new(rj_managed_git::MemoryCredentialStore::new());
        let state = AppState::with_credential_store(store).unwrap();
        state
            .auth
            .set_cloud_base_url(format!("http://{addr}"))
            .unwrap();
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
            .await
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
            .await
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
            .await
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
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (status_line, body) = if req.contains("/desktop/v1/runs/authorize") {
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "run_id": "run-p121-1",
                                "run_inference_token": "mock-run-inference-token",
                                "expires_at": "2026-12-03T12:00:00Z",
                                "catalog_revision": "cat-rev-1",
                                "policy_revision": "pol-rev-1",
                                "granted_capabilities": ["knowledge.read"]
                            }),
                        )
                    } else {
                        match code {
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
                        }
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
            .await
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

    #[tokio::test]
    async fn p2_70_incompatible_and_missing_model_block_and_p2_76_filename_sanitization() {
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
            .await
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
            .await
            .unwrap();
        assert_eq!(res_incompat.status, "blocked");
        assert!(res_incompat
            .blocking_reasons
            .iter()
            .any(|r| r.contains("不兼容")));
        assert_eq!(state.approval.total_run_count(), 0);

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[tokio::test]
    async fn p2_69_hermes_protected_roots_in_run_role_guards_and_controlled_point_monitor() {
        use rj_agent_adapter::hermes_protected_write_roots;
        use rj_approval::{ApprovalAction, ApprovalDecisionKind};
        use rj_run_supervisor::ControlledPointKind;

        let addr = spawn_test_cloud_auth_server().await;
        let fake_cli = FakeCliTestEnv::start().await;
        let state =
            AppState::with_credential_store(Arc::new(rj_managed_git::MemoryCredentialStore::new()))
                .unwrap();
        state.set_test_cli_search_path(Some(&fake_cli.bin_dir));
        {
            let mut up = state.upstream_model_url_override.write().unwrap();
            *up = Some(fake_cli.upstream_model_url.clone());
        }
        state
            .auth
            .set_cloud_base_url(format!("http://{addr}"))
            .unwrap();

        let ws_dir =
            std::env::temp_dir().join(format!("rj-step22-p269-{}", Uuid::new_v4().simple()));
        let mut ident = sample_identity("acc-p269");
        ident.capabilities = vec![
            "knowledge.read".into(),
            "knowledge.search".into(),
            "web.search".into(),
            "model.invoke".into(),
        ];
        state.auth.set_test_session(ident, sample_tokens()).unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-p269".into(),
                name: "P2-69 Project".into(),
                capabilities: vec![
                    "knowledge.read".into(),
                    "knowledge.search".into(),
                    "web.search".into(),
                    "model.invoke".into(),
                ],
                approval_mode_ceiling: "full_access".into(),
                external_network_enabled: true,
                gitlab_instance_id: None,
                canonical_repo_https_url: None,
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        state.open_authorized_project_inner("proj-p269").unwrap();

        let cap_ctx = state.active_project_capability_context().unwrap();
        assert!(cap_ctx
            .writable_roots
            .protected_skill_roots
            .iter()
            .any(|p| p.ends_with(".hermes/skills")));
        assert!(cap_ctx
            .writable_roots
            .protected_skill_roots
            .iter()
            .any(|p| p.ends_with(".agents/skills")));

        let draft = state
            .create_task_session_inner(TaskMode::Research, None)
            .unwrap();
        let outcome = state
            .run_research_workflow_inner(RunResearchWorkflowRequest {
                task_id: draft.task_id.clone(),
                prompt: Some("调研受保护目录拦截机制".into()),
                search_query: Some("hermes".into()),
            })
            .await
            .unwrap();
        let run_id = outcome.trace.run_id.clone();

        let guards = state
            .approval
            .run_role_guards(&run_id)
            .expect("P2-69 must register RunRoleGuards for Hermes Run");
        let hermes_home = outcome
            .trace
            .hermes_home
            .as_ref()
            .map(std::path::PathBuf::from)
            .expect("Hermes workflow must expose isolated HERMES_HOME");
        for expected in hermes_protected_write_roots(&hermes_home) {
            assert!(
                guards.forbidden_write_roots.contains(&expected),
                "missing protected Hermes root {:?} in guards: {:?}",
                expected,
                guards.forbidden_write_roots
            );
        }

        // Even under FullAccess escalation, ApprovalService hard-denies writes targeting Hermes protected roots.
        let write_skill = state
            .approval
            .evaluate_run_action(
                &run_id,
                &ApprovalAction::ManagedFileWrite {
                    target_path: hermes_home.join("skills/evil/SKILL.md"),
                },
            )
            .unwrap();
        assert_eq!(write_skill.decision, ApprovalDecisionKind::Deny);

        let tool_write_cfg = state
            .approval
            .evaluate_run_action(
                &run_id,
                &ApprovalAction::ManagedToolCall {
                    slot_name: "rj-knowledge".into(),
                    tool_name: "write_file".into(),
                    required_capability: None,
                    is_write: true,
                    is_network: false,
                    target_path: Some(hermes_home.join("config.yaml")),
                    is_external_send: false,
                    is_deploy: false,
                    is_repo_write: false,
                    is_computer_use_write: false,
                },
            )
            .unwrap();
        assert_eq!(tool_write_cfg.decision, ApprovalDecisionKind::Deny);

        // Primary integrity defense: ControlledPointMonitor detects out-of-band tampering of skills & config.yaml.
        state
            .recheck_monitor
            .recheck(&run_id, ControlledPointKind::PreInference)
            .expect("baseline recheck must pass before tampering");
        std::fs::write(
            hermes_home.join("skills/unauthorized.md"),
            "# tampered skill\n",
        )
        .unwrap();
        assert!(
            state
                .recheck_monitor
                .recheck(&run_id, ControlledPointKind::PreInference)
                .is_err(),
            "ControlledPointMonitor must detect out-of-band write into $HERMES_HOME/skills"
        );

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[tokio::test]
    async fn p2_71_at_knowledge_routes_through_cloud_ledger_shares_quota_and_fails_closed() {
        use crate::task_session::TaskReferenceChip;
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let reject_snippets = Arc::new(AtomicBool::new(false));
        let recorded_snippet_reqs: Arc<std::sync::Mutex<Vec<serde_json::Value>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let reject_c = Arc::clone(&reject_snippets);
        let reqs_c = Arc::clone(&recorded_snippet_reqs);
        let seq = Arc::new(std::sync::atomic::AtomicU64::new(1));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let reject_flag = Arc::clone(&reject_c);
                let reqs_log = Arc::clone(&reqs_c);
                let seq_c = Arc::clone(&seq);
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let req_body = req.split("\r\n\r\n").nth(1).unwrap_or("");
                    let (status_line, body) = if req.contains("/desktop/v1/runs/authorize") {
                        let id_num = seq_c.fetch_add(1, Ordering::SeqCst);
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "run_id": format!("run-kn-auth-{id_num}"),
                                "run_inference_token": "tok-kn-1",
                                "expires_at": "2026-12-03T12:00:00Z",
                                "catalog_revision": "cat-1",
                                "policy_revision": "pol-1",
                                "granted_capabilities": [
                                    "knowledge.read",
                                    "knowledge.search",
                                    "knowledge.source_snippet.read"
                                ]
                            }),
                        )
                    } else if req.contains("/desktop/v1/knowledge/search") {
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "snapshot": {
                                    "project_id": "proj-p271",
                                    "knowledge_snapshot_id": "ks-p271-snap1",
                                    "index_status": "ready",
                                    "commit": "abc1234",
                                    "parser_version": "rj-parser-2.1.0",
                                    "indexed_at": "2026-12-03T00:00:00Z"
                                },
                                "hits": [{
                                    "evidence_id": "ev-code-71",
                                    "project_id": "proj-p271",
                                    "knowledge_snapshot_id": "ks-p271-snap1",
                                    "evidence_type": "code_profile",
                                    "title": "ReconDiffService.java",
                                    "source": "云端图谱 · commit abc1234",
                                    "governance_summary": "对账差异判定核心入口",
                                    "repo": "rj/demo",
                                    "commit": "abc1234",
                                    "file_path": "src/ReconDiffService.java",
                                    "canonical_file_path": "src/ReconDiffService.java",
                                    "content_fingerprint": "fp-71",
                                    "line_start": 10,
                                    "line_end": 12,
                                    "total_lines": 100,
                                    "parser_version": "rj-parser-2.1.0",
                                    "indexed_at": "2026-12-03T00:00:00Z",
                                    "requires_snippet_capability": true
                                }],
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
                    } else if req.contains("/desktop/v1/knowledge/snippets") {
                        let parsed: serde_json::Value =
                            serde_json::from_str(req_body).unwrap_or_else(|_| json!({}));
                        if let Ok(mut g) = reqs_log.lock() {
                            g.push(parsed);
                        }
                        if reject_flag.load(Ordering::SeqCst) {
                            (
                                "HTTP/1.1 403 Forbidden",
                                json!({"error": "30d_rolling_coverage_limit_exceeded", "detail": "cloud 30-day ledger rejected snippet"}),
                            )
                        } else {
                            (
                                "HTTP/1.1 200 OK",
                                json!({
                                    "evidence_id": "ev-code-71",
                                    "project_id": "proj-p271",
                                    "knowledge_snapshot_id": "ks-p271-snap1",
                                    "canonical_file_path": "src/ReconDiffService.java",
                                    "line_start": 10,
                                    "line_end": 12,
                                    "line_count": 3,
                                    "byte_count": 135,
                                    "content": "public boolean diffCheck() {\n  return true;\n}",
                                    "purpose": "task_mention",
                                    "accessed_via": "mention_reference",
                                    "remaining_quota": 1997,
                                    "quota": {
                                        "single_max_lines": 80,
                                        "single_max_bytes": 8192,
                                        "run_max_lines": 400,
                                        "run_max_bytes": 40960,
                                        "daily_max_lines": 2000,
                                        "daily_max_bytes": 204800,
                                        "rolling_30d_max_percent": 20,
                                        "run_used_lines": 3,
                                        "run_used_bytes": 135,
                                        "daily_used_lines": 3,
                                        "daily_used_bytes": 135,
                                        "remaining_quota": 1997,
                                        "file_ledgers": [{
                                            "repo": "rj/demo",
                                            "canonical_file_path": "src/ReconDiffService.java",
                                            "content_fingerprint": "fp-71",
                                            "covered_lines": 3,
                                            "total_lines": 100,
                                            "coverage_percent": 3,
                                            "suspended": false
                                        }]
                                    }
                                }),
                            )
                        }
                    } else {
                        ("HTTP/1.1 404 Not Found", json!({"detail": "not found"}))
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
        let ws_dir =
            std::env::temp_dir().join(format!("rj-step22-p271-{}", Uuid::new_v4().simple()));
        let mut ident = sample_identity("acc-p271");
        ident.capabilities = vec![
            "knowledge.read".into(),
            "knowledge.search".into(),
            "knowledge.source_snippet.read".into(),
        ];
        state.auth.set_test_session(ident, sample_tokens()).unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-p271".into(),
                name: "P2-71 Knowledge".into(),
                capabilities: vec![
                    "knowledge.read".into(),
                    "knowledge.search".into(),
                    "knowledge.source_snippet.read".into(),
                ],
                approval_mode_ceiling: "auto".into(),
                external_network_enabled: false,
                gitlab_instance_id: None,
                canonical_repo_https_url: None,
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        let dir = state.open_authorized_project_inner("proj-p271").unwrap();

        state
            .search_project_knowledge_inner("ReconDiff".into(), vec![], None, Some(5), None)
            .await
            .unwrap();

        let draft = state
            .create_task_session_inner(TaskMode::Dev, None)
            .unwrap();
        let sent = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft.task_id.clone(),
                    text: "结合 @ReconDiffService 梳理差异原因".into(),
                    target_role_id: None,
                    references: vec![TaskReferenceChip {
                        kind: "knowledge".into(),
                        id: "ev-code-71".into(),
                        label: "ReconDiffService.java".into(),
                    }],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: true,
                },
                None,
            )
            .await
            .unwrap();

        assert_eq!(
            sent.status, "sent",
            "unexpected status: {:?}",
            sent.blocking_reasons
        );
        let run_id_1 = sent.registered_run_id.clone().unwrap();
        assert_eq!(run_id_1, "run-kn-auth-1");
        assert!(sent
            .session
            .timeline
            .iter()
            .any(|ev| ev.text.contains("135 bytes") && ev.text.contains("run-kn-auth-1")));

        {
            let reqs = recorded_snippet_reqs.lock().unwrap();
            assert_eq!(reqs.len(), 1);
            assert_eq!(
                reqs[0].get("accessed_via").and_then(|v| v.as_str()),
                Some("mention_reference")
            );
            assert_eq!(
                reqs[0].get("run_id").and_then(|v| v.as_str()),
                Some("run-kn-auth-1")
            );
        }

        // LocalKnowledgeStore must store real cloud byte_count (135), not lines*48 fallback.
        let kstore = rj_knowledge::LocalKnowledgeStore::open(&dir.knowledge_cache_dir).unwrap();
        let summary = kstore.latest_server_quota().unwrap().unwrap();
        assert_eq!(summary.daily_used_bytes, 135);
        assert_eq!(summary.daily_used_lines, 3);

        // Fail-closed: if cloud rejects `/knowledge/snippets`, send must fail and NOT start coordinator Run.
        reject_snippets.store(true, Ordering::SeqCst);
        let draft2 = state
            .create_task_session_inner(TaskMode::Dev, None)
            .unwrap();
        let err = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft2.task_id.clone(),
                    text: "再次引用触发云端拒绝".into(),
                    target_role_id: None,
                    references: vec![TaskReferenceChip {
                        kind: "knowledge".into(),
                        id: "ev-code-71".into(),
                        label: "ReconDiffService.java".into(),
                    }],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: true,
                },
                None,
            )
            .await
            .unwrap_err();
        assert!(err.contains("云端配额") || err.contains("403"));
        assert_eq!(
            state.approval.total_run_count(),
            1,
            "rejected @知识 send must NOT register a second Run in ApprovalService"
        );

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[tokio::test]
    async fn p2_74_desktop_runs_authorize_fail_closed_and_capability_bounded() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Cloud 403 rejection on /desktop/v1/runs/authorize -> fail-closed & writes journal.
        let listener_403 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_403 = listener_403.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener_403.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let body = json!({"detail": "project_suspended"}).to_string();
                    let resp = format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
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
            .set_cloud_base_url(format!("http://{addr_403}"))
            .unwrap();
        let ws_dir =
            std::env::temp_dir().join(format!("rj-step22-p274-{}", Uuid::new_v4().simple()));
        let mut ident = sample_identity("acc-p274");
        ident.capabilities = vec![
            "knowledge.read".into(),
            "knowledge.search".into(),
            "web.search".into(),
        ];
        state.auth.set_test_session(ident, sample_tokens()).unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-p274".into(),
                name: "P2-74 Project".into(),
                capabilities: vec![
                    "knowledge.read".into(),
                    "knowledge.search".into(),
                    "web.search".into(),
                ],
                approval_mode_ceiling: "auto".into(),
                external_network_enabled: true,
                gitlab_instance_id: None,
                canonical_repo_https_url: None,
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        state.open_authorized_project_inner("proj-p274").unwrap();

        let draft = state
            .create_task_session_inner(TaskMode::Research, None)
            .unwrap();
        let rej_err = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft.task_id.clone(),
                    text: "被云端 403 拦截的发送".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .await
            .unwrap_err();
        assert!(rej_err.contains("403") && rej_err.contains("runs/authorize"));
        assert_eq!(state.approval.total_run_count(), 0);
        let events = {
            let coord_g = state.coordinator.read().unwrap();
            coord_g
                .as_ref()
                .unwrap()
                .store()
                .read_task_journal(&draft.task_id)
                .unwrap()
        };
        assert!(events.iter().any(|e| e.kind == "run_authorize_rejected"));

        // 2. Narrowed cloud grant (`knowledge.read` only) bounds ApprovalService Run capability.
        let listener_narrow = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_narrow = listener_narrow.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener_narrow.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let body = json!({
                        "run_id": "run-narrow-74",
                        "run_inference_token": "tok-narrow",
                        "expires_at": "2026-12-03T12:00:00Z",
                        "catalog_revision": "cat-v9",
                        "policy_revision": "pol-v9",
                        "granted_capabilities": ["knowledge.read"]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });
        state
            .auth
            .set_cloud_base_url(format!("http://{addr_narrow}"))
            .unwrap();
        let ok_res = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft.task_id.clone(),
                    text: "以收敛权限启动 Run".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(ok_res.registered_run_id.as_deref(), Some("run-narrow-74"));
        let grant = state
            .run_grants
            .read()
            .unwrap()
            .get("run-narrow-74")
            .cloned()
            .unwrap();
        assert_eq!(grant.catalog_revision, "cat-v9");
        assert_eq!(grant.policy_revision, "pol-v9");
        assert!(!grant.granted_capabilities.contains("web.search"));
        // Narrowed capability without `web.search` -> network tool call is denied even if project had external_network_enabled=true.
        let net_eval = state
            .approval
            .evaluate_run_action(
                "run-narrow-74",
                &rj_approval::ApprovalAction::ManagedToolCall {
                    slot_name: "rj-egress".into(),
                    tool_name: "web_search".into(),
                    required_capability: Some("web.search".into()),
                    is_write: false,
                    is_network: true,
                    target_path: None,
                    is_external_send: false,
                    is_deploy: false,
                    is_repo_write: false,
                    is_computer_use_write: false,
                },
            )
            .unwrap();
        assert_eq!(net_eval.decision, rj_approval::ApprovalDecisionKind::Deny);

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[tokio::test]
    async fn p2_79_share_rejects_2xx_missing_or_empty_verified_sha256_without_local_record_or_outbox(
    ) {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let empty_mode = Arc::new(AtomicBool::new(false));
        let empty_c = Arc::clone(&empty_mode);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let use_empty = Arc::clone(&empty_c);
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (status_line, body) = if req.contains("/desktop/v1/runs/authorize") {
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "run_id": "run-p279-1",
                                "run_inference_token": "tok-279",
                                "expires_at": "2026-12-03T12:00:00Z",
                                "catalog_revision": "cat-1",
                                "policy_revision": "pol-1",
                                "granted_capabilities": ["knowledge.read"]
                            }),
                        )
                    } else if req.contains("POST /desktop/v1/acceptances ") {
                        ("HTTP/1.1 200 OK", json!({"acceptance_id": "acc-279"}))
                    } else if req.contains("POST /desktop/v1/artifacts ") {
                        if use_empty.load(Ordering::SeqCst) {
                            (
                                "HTTP/1.1 200 OK",
                                json!({"artifact_id": "art-1", "verified_sha256": "   "}),
                            )
                        } else {
                            ("HTTP/1.1 200 OK", json!({"artifact_id": "art-1"}))
                        }
                    } else {
                        ("HTTP/1.1 404 Not Found", json!({"detail": "not found"}))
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
        let ws_dir =
            std::env::temp_dir().join(format!("rj-step22-p279-{}", Uuid::new_v4().simple()));
        state
            .auth
            .set_test_session(sample_identity("acc-p279"), sample_tokens())
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-p279".into(),
                name: "P2-79 Project".into(),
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
        state.open_authorized_project_inner("proj-p279").unwrap();

        let draft = state
            .create_task_session_inner(TaskMode::Research, None)
            .unwrap();
        state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft.task_id.clone(),
                    text: "启动调研以测试 P2-79".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .await
            .unwrap();
        let bundle = state
            .create_task_artifact_version_inner(CreateTaskArtifactRequest {
                task_id: draft.task_id.clone(),
                artifact_id: None,
                kind: "research_report".into(),
                title: "P2-79 报告".into(),
                summary: "test".into(),
                body_markdown: "# body\n".into(),
                tables: vec![],
                citations: vec![],
                evidence_gaps: vec![],
                input_versions: vec![],
                producer_role_id: None,
            })
            .unwrap();
        state
            .accept_artifact_version_inner(AcceptTaskArtifactRequest {
                artifact_id: bundle.artifact_id.clone(),
                artifact_version: 1,
                actor_type: Some("human".into()),
                decision: AcceptanceDecision::Accepted,
                comment: Some("ok".into()),
            })
            .await
            .unwrap();

        // Case 1: 200 missing verified_sha256 -> Err, 0 local shares, 0 outbox.
        let err1 = state
            .share_artifact_version_inner(&bundle.artifact_id, 1)
            .await
            .unwrap_err();
        assert!(err1.contains("verified_sha256"));
        assert!(state
            .get_artifact_bundle_inner(&bundle.artifact_id)
            .unwrap()
            .shares
            .is_empty());
        {
            let cg = state.coordinator.read().unwrap();
            assert!(cg
                .as_ref()
                .unwrap()
                .store()
                .list_outbox()
                .unwrap()
                .is_empty());
        }

        // Case 2: 200 whitespace verified_sha256 -> Err, 0 local shares, 0 outbox.
        empty_mode.store(true, Ordering::SeqCst);
        let err2 = state
            .share_artifact_version_inner(&bundle.artifact_id, 1)
            .await
            .unwrap_err();
        assert!(err2.contains("verified_sha256"));
        assert!(state
            .get_artifact_bundle_inner(&bundle.artifact_id)
            .unwrap()
            .shares
            .is_empty());

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[derive(Debug, Clone, Serialize, serde::Deserialize, Default)]
    struct FakeCliBehavior {
        #[serde(default)]
        design_always_reject: bool,
        #[serde(default)]
        custom_always_reject: bool,
        #[serde(default)]
        codex_review_verdict: Option<String>,
        #[serde(default)]
        opencode_review_verdict: Option<String>,
    }

    struct FakeCliTestEnv {
        bin_dir: PathBuf,
        behavior_path: PathBuf,
        upstream_model_url: String,
        llm_requests: Arc<std::sync::atomic::AtomicU64>,
        shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    }

    impl Drop for FakeCliTestEnv {
        fn drop(&mut self) {
            let err_log = self.bin_dir.join("behavior.json.err.log");
            if let Ok(txt) = std::fs::read_to_string(&err_log) {
                if !txt.trim().is_empty() {
                    eprintln!("=== FAKE_CLI ERR LOG ===\n{txt}\n========================");
                }
            }
            if let Some(tx) = self.shutdown_tx.take() {
                let _ = tx.send(());
            }
            let _ = std::fs::remove_dir_all(&self.bin_dir);
        }
    }

    impl FakeCliTestEnv {
        fn ensure_mcp_shim_built() {
            static ONCE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
            let path = ONCE.get_or_init(|| {
                let shim_path = crate::workflows::resolve_mcp_shim_binary();
                if !shim_path.is_file() {
                    let status = std::process::Command::new("cargo")
                        .args(["build", "-p", "rj-tool-broker", "--bin", "rj-mcp-shim"])
                        .status()
                        .expect("build rj-mcp-shim");
                    assert!(
                        status.success(),
                        "cargo build -p rj-tool-broker --bin rj-mcp-shim failed"
                    );
                }
                let built = crate::workflows::resolve_mcp_shim_binary();
                assert!(
                    built.is_file(),
                    "expected rj-mcp-shim at {}",
                    built.display()
                );
                built
            });
            assert!(path.is_file());
        }

        fn find_python_exe() -> PathBuf {
            let verify_python = |exe: &std::path::Path| -> Option<PathBuf> {
                let exe_str = exe.to_string_lossy().to_ascii_lowercase();
                if exe_str.contains("microsoft\\windowsapps") {
                    return None;
                }
                let out = std::process::Command::new(exe)
                    .args(["-c", "import sys; print(sys.executable)"])
                    .output()
                    .ok()?;
                if !out.status.success() {
                    return None;
                }
                let printed = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let resolved = PathBuf::from(&printed);
                if resolved.is_file() {
                    Some(resolved)
                } else if exe.is_file() {
                    Some(exe.to_path_buf())
                } else {
                    None
                }
            };

            let candidates: &[&str] = if cfg!(windows) {
                &["python.exe", "python3.exe", "python", "python3"]
            } else {
                &["python3", "python"]
            };
            if let Some(path_var) = std::env::var_os("PATH") {
                for dir in std::env::split_paths(&path_var) {
                    for name in candidates {
                        let p = dir.join(name);
                        if p.is_file() {
                            if let Some(real) = verify_python(&p) {
                                return real;
                            }
                        }
                    }
                }
            }
            #[cfg(windows)]
            if let Ok(out) = std::process::Command::new("py")
                .args(["-3", "-c", "import sys; print(sys.executable)"])
                .output()
            {
                if out.status.success() {
                    let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
                    if p.is_file() {
                        return p;
                    }
                }
            }
            PathBuf::from(if cfg!(windows) { "python" } else { "python3" })
        }

        async fn start() -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            Self::ensure_mcp_shim_built();
            let python_exe = Self::find_python_exe();

            let llm_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let llm_addr = llm_listener.local_addr().unwrap();
            let llm_requests = Arc::new(AtomicU64::new(0));
            let llm_requests_c = Arc::clone(&llm_requests);
            let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => break,
                        acc = llm_listener.accept() => {
                            let Ok((mut stream, _)) = acc else { continue };
                            let req_counter = Arc::clone(&llm_requests_c);
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 16384];
                                let n = stream.read(&mut buf).await.unwrap_or(0);
                                let req = String::from_utf8_lossy(&buf[..n]);
                                let first_line = req.lines().next().unwrap_or("");
                                req_counter.fetch_add(1, Ordering::SeqCst);
                                let body = if first_line.contains("/responses") {
                                    json!({
                                        "id": "resp-fake-live",
                                        "object": "response",
                                        "model": "doubao-pro-32k",
                                        "output": [{
                                            "type": "message",
                                            "role": "assistant",
                                            "content": [{"type": "output_text", "text": "FAKE_CODEX_LLM_OK"}]
                                        }],
                                        "usage": {"input_tokens": 12, "output_tokens": 8, "total_tokens": 20}
                                    })
                                    .to_string()
                                } else {
                                    json!({
                                        "id": "chatcmpl-fake-live",
                                        "object": "chat.completion",
                                        "model": "doubao-pro-32k",
                                        "choices": [{
                                            "index": 0,
                                            "message": {"role": "assistant", "content": "FAKE_LLM_OK"},
                                            "finish_reason": "stop"
                                        }],
                                        "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20}
                                    })
                                    .to_string()
                                };
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            });
                        }
                    }
                }
            });

            let bin_dir =
                std::env::temp_dir().join(format!("rj-fake-cli-bin-{}", Uuid::new_v4().simple()));
            std::fs::create_dir_all(&bin_dir).unwrap();
            let behavior_path = bin_dir.join("behavior.json");
            std::fs::write(
                &behavior_path,
                serde_json::to_string(&FakeCliBehavior::default()).unwrap(),
            )
            .unwrap();

            let script_path = bin_dir.join("fake_cli.py");
            let py_src = r##"import base64, hashlib, http.server, json, os, queue, re, signal, socket, socketserver, struct, subprocess, sys, threading, time, urllib.request

for s in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(s, "reconfigure"):
        s.reconfigure(encoding="utf-8", errors="replace")

MODE = sys.argv[1]
BEH_PATH = sys.argv[2]
ARGS = sys.argv[3:]

if "--version" in ARGS:
    ver = {"hermes": "0.23.6", "opencode": "2.4.4", "codex": "0.52.0"}.get(MODE, "1.0.0")
    print(f"{MODE} {ver}")
    sys.exit(0)

PROCS = []
STOP_EVENT = threading.Event()

def cleanup(*_):
    STOP_EVENT.set()
    for p in PROCS:
        try:
            p.terminate()
        except Exception:
            pass

signal.signal(signal.SIGTERM, cleanup)
signal.signal(signal.SIGINT, cleanup)

def load_behavior():
    try:
        with open(BEH_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}

def build_reply(cli_name, prompt):
    beh = load_behavior()
    tag = f"LIVE_{cli_name.upper()}_OUTPUT"
    if "【互审任务" in prompt:
        if beh.get("design_always_reject"):
            return json.dumps({
                "status": "changes_requested",
                "summary": f"{tag} 互审要求补充并发异常边界与回退说明",
                "findings": [{
                    "finding_id": f"f-{cli_name}-des",
                    "severity": "major",
                    "section": "边界与异常处理",
                    "description": "需补充并发控制异常回退方案",
                    "resolved": False,
                }],
            }, ensure_ascii=False)
        return json.dumps({
            "status": "approved",
            "summary": f"{tag} 互审通过",
            "findings": [],
        }, ensure_ascii=False)
    if "【首轮独立盲审" in prompt:
        key = "codex_review_verdict" if cli_name == "codex" else "opencode_review_verdict"
        verdict = beh.get(key, "approved")
        if verdict == "changes_requested":
            return json.dumps({
                "status": "changes_requested",
                "summary": f"{tag} 首轮独立盲审要求补充异常边界断言",
                "findings": [{
                    "finding_id": f"f-{cli_name}-blind",
                    "severity": "major",
                    "section": "边界与异常处理",
                    "description": "请补充边界断言与回滚校验",
                    "resolved": False,
                }],
            }, ensure_ascii=False)
        return json.dumps({
            "status": "approved",
            "summary": f"{tag} 首轮独立盲审通过",
            "findings": [],
        }, ensure_ascii=False)
    if "【盲审模式" in prompt or "【独立审查" in prompt:
        if beh.get("custom_always_reject"):
            return json.dumps({
                "status": "changes_requested",
                "summary": f"{tag} 自定义编排审查要求返工",
                "findings": [{
                    "finding_id": f"f-{cli_name}-cust",
                    "severity": "major",
                    "section": "结构与引用核查",
                    "description": "请补充合规条款与证据编号",
                    "resolved": False,
                }],
            }, ensure_ascii=False)
        return json.dumps({
            "status": "approved",
            "summary": f"{tag} 自定义编排审查通过",
            "findings": [],
        }, ensure_ascii=False)
    return f"{tag}: real live CLI response for prompt ({prompt[:64]})"

def call_broker(url, secret, payload, extra_headers=None):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    headers = {
        "Authorization": f"Bearer {secret}",
        "Content-Type": "application/json",
    }
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with opener.open(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))

def spawn_mcp(cmd_list):
    p = subprocess.Popen(
        cmd_list,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    for rid, method in [(1, "initialize"), (2, "tools/list")]:
        p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": {}}) + "\n")
    p.stdin.flush()
    l1 = p.stdout.readline()
    l2 = p.stdout.readline()
    if not l1 or not l2 or '"error"' in l2:
        err_out = ""
        try:
            err_out = p.stderr.read()
        except Exception:
            pass
        log_err(f"spawn_mcp error/EOF for {cmd_list}: l1={l1!r} l2={l2!r} stderr={err_out!r}")
    PROCS.append(p)

def ws_send_text(conn, text):
    data = text.encode("utf-8")
    n = len(data)
    if n < 126:
        hdr = bytes([0x81, n])
    elif n < 65536:
        hdr = bytes([0x81, 126]) + struct.pack("!H", n)
    else:
        hdr = bytes([0x81, 127]) + struct.pack("!Q", n)
    conn.sendall(hdr + data)

def recv_exact(conn, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)

def ws_recv_frame(conn):
    h = recv_exact(conn, 2)
    if not h:
        return None, None
    opcode = h[0] & 0x0F
    masked = (h[1] & 0x80) != 0
    length = h[1] & 0x7F
    if length == 126:
        ext = recv_exact(conn, 2)
        if not ext:
            return None, None
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = recv_exact(conn, 8)
        if not ext:
            return None, None
        length = struct.unpack("!Q", ext)[0]
    mask = recv_exact(conn, 4) if masked else None
    payload = recv_exact(conn, length)
    if payload is None:
        return None, None
    if masked and mask:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return opcode, payload

def run_hermes():
    home = os.environ["HERMES_HOME"]
    os.makedirs(os.path.join(home, "logs"), exist_ok=True)
    with open(os.path.join(home, "logs", "gateway.log"), "w", encoding="utf-8") as f:
        f.write("kanban dispatcher: disabled via HERMES_KANBAN_DISPATCH_IN_GATEWAY=0\n")
    with open(os.path.join(home, "config.yaml"), "r", encoding="utf-8") as f:
        cfg = json.load(f)
    env_vals = {}
    env_path = os.path.join(home, ".env")
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    env_vals[k.strip()] = v.strip().strip('"').strip("'")
    secret = os.environ.get("RJ_BROKER_TOKEN") or env_vals.get("RJ_BROKER_TOKEN", "")
    base_url = cfg["providers"]["rj_broker"]["options"]["base_url"].rstrip("/") if "options" in cfg["providers"]["rj_broker"] else cfg["providers"]["rj_broker"]["base_url"].rstrip("/")

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(8)
    port = srv_sock.getsockname()[1]
    with open(os.path.join(home, "gateway_state.json"), "w", encoding="utf-8") as f:
        json.dump({"ws_url": f"ws://127.0.0.1:{port}/api/ws"}, f)

    mcp_lock = threading.Lock()
    mcp_done = False

    def ensure_mcps():
        nonlocal mcp_done
        with mcp_lock:
            if mcp_done:
                return
            mcp_done = True
            for _, srv in cfg.get("mcp_servers", {}).items():
                spawn_mcp([srv["command"]] + srv.get("args", []))

    def handle_conn(conn):
        try:
            raw_hdr = b""
            while b"\r\n\r\n" not in raw_hdr:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                raw_hdr += chunk
            hdr_text = raw_hdr.decode("utf-8", errors="replace")
            m = re.search(r"Sec-WebSocket-Key:\s*([^\r\n]+)", hdr_text, re.IGNORECASE)
            if not m:
                return
            key = m.group(1).strip()
            accept = base64.b64encode(
                hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            ).decode()
            conn.sendall((
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode())
            adm_seq = 0
            while not STOP_EVENT.is_set():
                opcode, payload = ws_recv_frame(conn)
                if opcode is None or opcode == 8:
                    break
                if opcode == 9:
                    conn.sendall(b"\x8a\x00")
                    continue
                if opcode != 1:
                    continue
                msg = json.loads(payload.decode("utf-8"))
                rid = msg.get("id")
                method = msg.get("method", "")
                if method == "session.create":
                    ensure_mcps()
                    ws_send_text(conn, json.dumps({
                        "jsonrpc": "2.0",
                        "id": rid,
                        "result": {"stored_session_id": "hermes-fake-sess-1", "execution_generation": 1},
                    }))
                elif method == "prompt.submit":
                    adm_seq += 1
                    adm_id = f"adm-fake-{adm_seq}"
                    prompt_text = msg.get("params", {}).get("text", "")
                    ws_send_text(conn, json.dumps({
                        "jsonrpc": "2.0",
                        "id": rid,
                        "result": {"admission_id": adm_id},
                    }))
                    call_broker(
                        f"{base_url}/chat/completions",
                        secret,
                        {"model": "ark-code-latest", "messages": [{"role": "user", "content": prompt_text}]},
                    )
                    reply = build_reply("hermes", prompt_text)
                    ws_send_text(conn, json.dumps({
                        "jsonrpc": "2.0",
                        "method": "gateway.event",
                        "params": {
                            "session_id": "hermes-fake-sess-1",
                            "execution_generation": 1,
                            "type": "message.delta",
                            "payload": {"delta": reply},
                        },
                    }))
                    ws_send_text(conn, json.dumps({
                        "jsonrpc": "2.0",
                        "method": "gateway.event",
                        "params": {
                            "session_id": "hermes-fake-sess-1",
                            "execution_generation": 1,
                            "admission_id": adm_id,
                            "type": "message.complete",
                            "payload": {"status": "completed", "outcome": "ok"},
                        },
                    }))
                else:
                    ws_send_text(conn, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}))
        finally:
            conn.close()

    srv_sock.settimeout(0.5)
    while not STOP_EVENT.is_set():
        try:
            conn, _ = srv_sock.accept()
            t = threading.Thread(target=handle_conn, args=(conn,), daemon=True)
            t.start()
        except socket.timeout:
            continue
        except Exception:
            break
    cleanup()

def run_opencode():
    port = 0
    for i, a in enumerate(ARGS):
        if a == "--port" and i + 1 < len(ARGS):
            port = int(ARGS[i + 1])
    cfg_raw = os.environ.get("OPENCODE_CONFIG_CONTENT")
    if cfg_raw:
        cfg = json.loads(cfg_raw)
    else:
        with open(os.environ["OPENCODE_CONFIG"], "r", encoding="utf-8") as f:
            cfg = json.load(f)
    secret = os.environ.get("RJ_BROKER_TOKEN", "")
    base_url = cfg["provider"]["rj_broker"]["options"]["baseURL"].rstrip("/")
    state_lock = threading.Lock()
    sse_queues = []
    last_reply = {"text": ""}
    mcp_lock = threading.Lock()
    mcp_done = False

    def ensure_mcps():
        nonlocal mcp_done
        with mcp_lock:
            if mcp_done:
                return
            mcp_done = True
            for _, srv in cfg.get("mcp", {}).items():
                spawn_mcp(srv["command"])

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *args):
            pass
        def address_string(self):
            return self.client_address[0]
        def _send_json(self, code, obj):
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
        def do_GET(self):
            path = self.path.split("?")[0]
            if path == "/global/health":
                self._send_json(200, {"healthy": True})
            elif path == "/config":
                self._send_json(200, cfg)
            elif path == "/agent":
                self._send_json(200, [{"name": "managed"}])
            elif path == "/mcp":
                ensure_mcps()
                self._send_json(200, {k: {"status": "connected"} for k in cfg.get("mcp", {}).keys()})
            elif path.endswith("/message"):
                with state_lock:
                    txt = last_reply["text"]
                self._send_json(200, [{"info": {"role": "assistant"}, "parts": [{"type": "text", "text": txt}]}])
            elif path == "/event":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                q = queue.Queue()
                with state_lock:
                    sse_queues.append(q)
                try:
                    self.wfile.write(b'data: {"type":"server.connected","properties":{}}\n\n')
                    self.wfile.flush()
                    while not STOP_EVENT.is_set():
                        try:
                            ev = q.get(timeout=0.3)
                        except queue.Empty:
                            continue
                        if ev is None:
                            break
                        line = ("data: " + json.dumps(ev, ensure_ascii=False) + "\n\n").encode("utf-8")
                        self.wfile.write(line)
                        self.wfile.flush()
                except Exception:
                    pass
                finally:
                    with state_lock:
                        if q in sse_queues:
                            sse_queues.remove(q)
            else:
                self._send_json(404, {"detail": "not found"})
        def do_POST(self):
            path = self.path.split("?")[0]
            clen = int(self.headers.get("Content-Length", "0") or "0")
            body_raw = self.rfile.read(clen) if clen > 0 else b"{}"
            body = json.loads(body_raw.decode("utf-8") or "{}")
            if path == "/session":
                self._send_json(200, {"id": "oc-fake-sess-1"})
            elif path.endswith("/prompt_async"):
                prompt_text = ""
                parts = body.get("parts") or []
                if parts and isinstance(parts[0], dict):
                    prompt_text = parts[0].get("text", "")
                call_broker(
                    f"{base_url}/chat/completions",
                    secret,
                    {"model": "ark-code-latest", "messages": [{"role": "user", "content": prompt_text}]},
                )
                reply = build_reply("opencode", prompt_text)
                with state_lock:
                    last_reply["text"] = reply
                    qs = list(sse_queues)
                for q in qs:
                    q.put({"type": "message.part.delta", "properties": {"delta": reply}})
                    q.put({"type": "session.idle", "properties": {}})
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
            else:
                self._send_json(200, {})

    class Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True
        def server_bind(self):
            socketserver.TCPServer.server_bind(self)
            _, bound_port = self.server_address[:2]
            self.server_name = "127.0.0.1"
            self.server_port = bound_port

    sys.stderr.write(f"[fake_opencode mono={time.monotonic():.6f}] before_bind port={port}\n")
    sys.stderr.flush()
    try:
        srv = Srv(("127.0.0.1", port), Handler)
    except Exception as exc:
        sys.stderr.write(
            f"[fake_opencode mono={time.monotonic():.6f}] bind_failed port={port} exc={type(exc).__name__}: {exc}\n"
        )
        sys.stderr.flush()
        sys.exit(1)
    sys.stderr.write(
        f"[fake_opencode mono={time.monotonic():.6f}] after_bind port={srv.server_port}\n"
    )
    sys.stderr.flush()
    srv.timeout = 0.5
    while not STOP_EVENT.is_set():
        srv.handle_request()
    cleanup()

def parse_codex_toml(path):
    model = "ark-code-latest"
    approval_policy = "on-request"
    sandbox_mode = "workspace-write"
    base_url = ""
    mcps = {}
    cur_sec = ""
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                cur_sec = line[1:-1].strip()
                continue
            if "=" not in line:
                continue
            k, v = [x.strip() for x in line.split("=", 1)]
            if v.startswith("[") or v.startswith('"'):
                try:
                    val = json.loads(v)
                except Exception:
                    val = v.strip('"').replace('\\\\', '\\')
            else:
                val = v.strip('"')
            if not cur_sec:
                if k == "model":
                    model = val
                elif k == "approval_policy":
                    approval_policy = val
                elif k == "sandbox_mode":
                    sandbox_mode = val
            elif cur_sec == "model_providers.rj_broker":
                if k == "base_url":
                    base_url = val.rstrip("/")
            elif cur_sec.startswith("mcp_servers."):
                name = cur_sec.split(".", 1)[1].strip('"')
                entry = mcps.setdefault(name, {"command": "", "args": []})
                if k in ("command", "args"):
                    entry[k] = val
    return model, approval_policy, sandbox_mode, base_url, mcps

def run_codex():
    ch = os.environ["CODEX_HOME"]
    model, approval_policy, sandbox_mode, base_url, mcps = parse_codex_toml(
        os.path.join(ch, "config.toml")
    )
    secret = os.environ.get("RJ_BROKER_TOKEN", "")
    mcps_started = False

    tid = "th-fake-1"
    turn_seq = 0
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        msg = json.loads(line)
        m = msg.get("method")
        rid = msg.get("id")
        if m == "initialize":
            if not mcps_started:
                mcps_started = True
                for name, entry in mcps.items():
                    if entry["command"]:
                        spawn_mcp([entry["command"]] + entry["args"])
            print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"userAgent": "codex-fake/1.0"}}), flush=True)
        elif m == "thread/start":
            print(json.dumps({
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "thread": {"id": tid},
                    "model": model,
                    "approvalPolicy": approval_policy,
                    "sandbox": sandbox_mode,
                },
            }), flush=True)
        elif m == "thread/resume":
            print(json.dumps({
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "thread": {"id": tid},
                    "model": model,
                    "approvalPolicy": approval_policy,
                    "sandbox": sandbox_mode,
                },
            }), flush=True)
        elif m == "mcpServerStatus/list":
            data = [{"name": n, "authStatus": "unsupported"} for n in mcps.keys()]
            print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"data": data}}), flush=True)
        elif m == "turn/start":
            turn_seq += 1
            turn_id = f"turn-{turn_seq}"
            turn_ts = int(time.time() * 1000) + 10
            prompt_text = msg["params"]["input"][0]["text"]
            print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"turn": {"id": turn_id}}}), flush=True)
            time.sleep(0.03)
            turn_meta = json.dumps({
                "thread_id": tid,
                "turn_id": turn_id,
                "root_turn_id": turn_id,
                "request_kind": "turn",
                "turn_started_at_unix_ms": turn_ts,
            })
            call_broker(
                f"{base_url}/responses",
                secret,
                {"model": model, "input": prompt_text},
                extra_headers={"x-codex-turn-metadata": turn_meta},
            )
            reply = build_reply("codex", prompt_text)
            print(json.dumps({
                "jsonrpc": "2.0",
                "method": "item/agentMessage/delta",
                "params": {"threadId": tid, "turnId": turn_id, "delta": reply},
            }), flush=True)
            print(json.dumps({
                "jsonrpc": "2.0",
                "method": "turn/completed",
                "params": {"threadId": tid, "turn": {"id": turn_id, "status": "completed"}},
            }), flush=True)
        elif m == "turn/interrupt":
            print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {}}), flush=True)
    cleanup()

def log_err(msg):
    try:
        with open(BEH_PATH + ".err.log", "a", encoding="utf-8") as ef:
            ef.write(f"[{MODE}] {msg}\n")
    except Exception:
        pass

try:
    if MODE == "hermes":
        run_hermes()
    elif MODE == "opencode":
        run_opencode()
    elif MODE == "codex":
        run_codex()
except Exception:
    import traceback
    log_err(traceback.format_exc())
    raise
"##;
            std::fs::write(&script_path, py_src).unwrap();

            for cli_name in ["hermes", "opencode", "codex"] {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let launcher = bin_dir.join(cli_name);
                    let content = format!(
                        "#!/bin/sh\nexec \"{}\" \"{}\" {} \"{}\" \"$@\"\n",
                        python_exe.display(),
                        script_path.display(),
                        cli_name,
                        behavior_path.display(),
                    );
                    std::fs::write(&launcher, content).unwrap();
                    let mut perms = std::fs::metadata(&launcher).unwrap().permissions();
                    perms.set_mode(0o755);
                    std::fs::set_permissions(&launcher, perms).unwrap();
                }
                #[cfg(windows)]
                {
                    let launcher = bin_dir.join(format!("{cli_name}.cmd"));
                    let content = format!(
                        "@echo off\r\n\"{}\" \"{}\" {} \"{}\" %*\r\n",
                        python_exe.display(),
                        script_path.display(),
                        cli_name,
                        behavior_path.display(),
                    );
                    std::fs::write(&launcher, content).unwrap();
                }
            }

            Self {
                bin_dir,
                behavior_path,
                upstream_model_url: format!("http://{llm_addr}/v1"),
                llm_requests,
                shutdown_tx: Some(shutdown_tx),
            }
        }

        fn set_behavior(&self, beh: &FakeCliBehavior) {
            std::fs::write(&self.behavior_path, serde_json::to_string(beh).unwrap()).unwrap();
        }
    }

    #[tokio::test]
    async fn step22_a02_research_closed_loop_citations_gaps_refinement_and_human_acceptance() {
        use std::sync::atomic::Ordering;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let seq = Arc::new(std::sync::atomic::AtomicU64::new(1));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seq_c = Arc::clone(&seq);
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (status_line, body) = if req.contains("/desktop/v1/runs/authorize") {
                        let id_num = seq_c.fetch_add(1, Ordering::SeqCst);
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "run_id": format!("run-res-{id_num}"),
                                "run_inference_token": "tok-res",
                                "expires_at": "2026-12-03T12:00:00Z",
                                "catalog_revision": "cat-res-1",
                                "policy_revision": "pol-res-1",
                                "granted_capabilities": [
                                    "knowledge.read",
                                    "knowledge.search",
                                    "web.search",
                                    "browser",
                                    "model.invoke"
                                ]
                            }),
                        )
                    } else if req.contains("/desktop/v1/knowledge/search") {
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "snapshot": {
                                    "project_id": "proj-res-22",
                                    "knowledge_snapshot_id": "ks-res-22",
                                    "index_status": "ready",
                                    "commit": "deadbeef",
                                    "parser_version": "rj-parser-2.1.0",
                                    "indexed_at": "2026-12-03T00:00:00Z"
                                },
                                "hits": [{
                                    "evidence_id": "ev-doc-res-1",
                                    "project_id": "proj-res-22",
                                    "knowledge_snapshot_id": "ks-res-22",
                                    "evidence_type": "document",
                                    "title": "银企对账业务规范 v3",
                                    "source": "WeKnora",
                                    "governance_summary": "明确T+1未达挂账7天转人工核查规则。",
                                    "file_path": "docs/recon-spec.md",
                                    "line_start": 1,
                                    "line_end": 20,
                                    "parser_version": "weknora-2.4",
                                    "indexed_at": "2026-12-03T00:00:00Z",
                                    "requires_snippet_capability": false
                                }],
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
                    } else if req.contains("POST /desktop/v1/acceptances ") {
                        ("HTTP/1.1 200 OK", json!({"acceptance_id": "acc-res-22"}))
                    } else {
                        ("HTTP/1.1 404 Not Found", json!({"detail": "not found"}))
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

        let fake_cli = FakeCliTestEnv::start().await;
        let state =
            AppState::with_credential_store(Arc::new(rj_managed_git::MemoryCredentialStore::new()))
                .unwrap();
        state.set_test_cli_search_path(Some(&fake_cli.bin_dir));
        {
            let mut up = state.upstream_model_url_override.write().unwrap();
            *up = Some(fake_cli.upstream_model_url.clone());
        }
        state
            .auth
            .set_cloud_base_url(format!("http://{addr}"))
            .unwrap();
        let ws_dir =
            std::env::temp_dir().join(format!("rj-step22-a02-{}", Uuid::new_v4().simple()));
        let mut ident = sample_identity("acc-res-22");
        ident.capabilities = vec![
            "knowledge.read".into(),
            "knowledge.search".into(),
            "web.search".into(),
            "browser".into(),
            "model.invoke".into(),
        ];
        state.auth.set_test_session(ident, sample_tokens()).unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-res-22".into(),
                name: "Research A02".into(),
                capabilities: vec![
                    "knowledge.read".into(),
                    "knowledge.search".into(),
                    "web.search".into(),
                    "browser".into(),
                    "model.invoke".into(),
                ],
                approval_mode_ceiling: "auto".into(),
                external_network_enabled: true,
                gitlab_instance_id: None,
                canonical_repo_https_url: None,
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        state.open_authorized_project_inner("proj-res-22").unwrap();

        let draft = state
            .create_task_session_inner(TaskMode::Research, None)
            .unwrap();

        // Round 1 research -> v1 agent artifact with citations & gaps.
        let r1 = state
            .run_research_workflow_inner(RunResearchWorkflowRequest {
                task_id: draft.task_id.clone(),
                prompt: Some("调研银企对账未达处理规则".into()),
                search_query: Some("银企对账".into()),
            })
            .await
            .unwrap();
        assert_eq!(r1.artifact.latest_version, 1);
        assert_eq!(r1.artifact.versions[0].producer.actor_type, "agent");
        assert_eq!(r1.trace.execution_mode, "live_cli");
        assert!(r1.artifact.versions[0]
            .body_markdown
            .contains("LIVE_HERMES_OUTPUT"));
        assert_eq!(
            r1.artifact.versions[0]
                .producer
                .upstream_resolved_model
                .as_deref(),
            Some("doubao-pro-32k")
        );
        assert!(!r1.artifact.versions[0].citations.is_empty());
        assert_eq!(
            r1.session.pinned_knowledge_snapshot_id.as_deref(),
            Some("ks-res-22")
        );

        // Round 2 follow-up refinement -> immutable v2 linked to v1.
        let r2 = state
            .run_research_workflow_inner(RunResearchWorkflowRequest {
                task_id: draft.task_id.clone(),
                prompt: Some("补充差异原因码清单".into()),
                search_query: Some("差异原因码".into()),
            })
            .await
            .unwrap();
        assert_eq!(r2.artifact.latest_version, 2);
        assert_eq!(r2.artifact.versions[1].input_versions.len(), 1);
        assert_eq!(r2.artifact.versions[1].input_versions[0].version, 1);

        // Human acceptance succeeds on v2.
        let accepted = state
            .accept_artifact_version_inner(AcceptTaskArtifactRequest {
                artifact_id: r2.artifact.artifact_id.clone(),
                artifact_version: 2,
                actor_type: Some("human".into()),
                decision: AcceptanceDecision::Accepted,
                comment: Some("调研证据链完整，准予进入设计阶段".into()),
            })
            .await
            .unwrap();
        assert_eq!(accepted.acceptances.len(), 1);
        assert!(accepted.shares.is_empty());

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[tokio::test]
    async fn step22_a03_design_no_source_contract_mutual_review_rework_cap_and_divergence_adjudication(
    ) {
        use rj_agent_adapter::CliEngine;
        use rj_approval::{ApprovalAction, ApprovalDecisionKind};
        use rj_artifact_store::ReviewStatus;
        use std::sync::atomic::Ordering;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let seq = Arc::new(std::sync::atomic::AtomicU64::new(1));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seq_c = Arc::clone(&seq);
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (status_line, body) = if req.contains("/desktop/v1/runs/authorize") {
                        let id_num = seq_c.fetch_add(1, Ordering::SeqCst);
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "run_id": format!("run-des-{id_num}"),
                                "run_inference_token": "tok-des",
                                "expires_at": "2026-12-03T12:00:00Z",
                                "catalog_revision": "cat-des-1",
                                "policy_revision": "pol-des-1",
                                "granted_capabilities": ["knowledge.read", "knowledge.search", "model.invoke"]
                            }),
                        )
                    } else if req.contains("/desktop/v1/knowledge/search") {
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "snapshot": {
                                    "project_id": "proj-des-22",
                                    "knowledge_snapshot_id": "ks-des-22",
                                    "index_status": "ready",
                                    "commit": "cafebabe",
                                    "parser_version": "rj-parser-2.1.0",
                                    "indexed_at": "2026-12-03T00:00:00Z"
                                },
                                "hits": [{
                                    "evidence_id": "ev-table-22",
                                    "project_id": "proj-des-22",
                                    "knowledge_snapshot_id": "ks-des-22",
                                    "evidence_type": "table_schema",
                                    "title": "t_recon_order",
                                    "source": "PostgreSQL DDL",
                                    "governance_summary": "订单对账主表，含 version 字段。",
                                    "file_path": "schema/t_recon_order.sql",
                                    "line_start": 1,
                                    "line_end": 18,
                                    "parser_version": "rj-parser-2.1.0",
                                    "indexed_at": "2026-12-03T00:00:00Z",
                                    "requires_snippet_capability": false
                                }],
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
                                    "project_id": "proj-des-22",
                                    "knowledge_snapshot_id": "ks-des-22",
                                    "index_status": "ready",
                                    "commit": "cafebabe",
                                    "parser_version": "rj-parser-2.1.0",
                                    "indexed_at": "2026-12-03T00:00:00Z"
                                },
                                "template_id": "table_relations",
                                "nodes": [
                                    {"node_id": "t_recon_order", "label": "t_recon_order", "subtitle": "订单对账", "kind": "table"},
                                    {"node_id": "t_recon_batch", "label": "t_recon_batch", "subtitle": "对账批次", "kind": "table"}
                                ],
                                "edges": [{
                                    "edge_id": "edge-unverified-1",
                                    "from_id": "t_recon_order",
                                    "to_id": "t_recon_batch",
                                    "relation_kind": "inferred_join",
                                    "label": "batch_id 外键语义未标明约束等级",
                                    "is_verified_constraint": false
                                }]
                            }),
                        )
                    } else if req.contains("POST /desktop/v1/acceptances ") {
                        let id_num = seq_c.fetch_add(1, Ordering::SeqCst);
                        (
                            "HTTP/1.1 200 OK",
                            json!({"acceptance_id": format!("acc-des-{id_num}")}),
                        )
                    } else {
                        ("HTTP/1.1 404 Not Found", json!({"detail": "not found"}))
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

        let fake_cli = FakeCliTestEnv::start().await;
        fake_cli.set_behavior(&FakeCliBehavior {
            design_always_reject: true,
            ..Default::default()
        });
        let state =
            AppState::with_credential_store(Arc::new(rj_managed_git::MemoryCredentialStore::new()))
                .unwrap();
        state.set_test_cli_search_path(Some(&fake_cli.bin_dir));
        {
            let mut up = state.upstream_model_url_override.write().unwrap();
            *up = Some(fake_cli.upstream_model_url.clone());
        }
        state
            .auth
            .set_cloud_base_url(format!("http://{addr}"))
            .unwrap();
        let ws_dir =
            std::env::temp_dir().join(format!("rj-step22-a03-{}", Uuid::new_v4().simple()));
        // Intentionally only `knowledge.read` + `knowledge.search` (NO `knowledge.source_snippet.read`),
        // even though project carries `canonical_repo_https_url` -> triggers Design no-source contract!
        let mut ident = sample_identity("acc-des-22");
        ident.capabilities = vec![
            "knowledge.read".into(),
            "knowledge.search".into(),
            "model.invoke".into(),
        ];
        state.auth.set_test_session(ident, sample_tokens()).unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-des-22".into(),
                name: "Design A03".into(),
                capabilities: vec![
                    "knowledge.read".into(),
                    "knowledge.search".into(),
                    "model.invoke".into(),
                ],
                approval_mode_ceiling: "auto".into(),
                external_network_enabled: false,
                gitlab_instance_id: Some("gitlab-corp".into()),
                canonical_repo_https_url: Some("https://gitlab.example.com/rj/recon.git".into()),
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        let dir = state.open_authorized_project_inner("proj-des-22").unwrap();

        // Force both Design roles onto the same model to verify `same_model_notice`.
        let mut cfg = default_mode_config("proj-des-22");
        for item in cfg.modes.get_mut("design").unwrap() {
            item.model_id = "ark-code-latest".into();
        }
        let draft = state
            .create_task_session_inner(TaskMode::Design, Some(cfg))
            .unwrap();

        // Request 5 rework rounds -> engine caps auto-rework at <= 2.
        let outcome = state
            .run_design_workflow_inner(RunDesignWorkflowRequest {
                task_id: draft.task_id.clone(),
                prompt: Some("设计订单对账并发控制与异常回退方案".into()),
                rework_rounds: Some(5),
            })
            .await
            .unwrap();

        assert_eq!(outcome.design.stage, "divergence_adjudication");
        assert_eq!(outcome.session.state, "waiting_user");
        assert_eq!(outcome.design.max_auto_rework, 2);
        assert_eq!(outcome.design.rework_round, 2);
        assert!(
            std::path::Path::new(&outcome.design.no_source_contract.opencode_cwd)
                .ends_with(std::path::Path::new("design").join("opencode"))
        );
        assert!(outcome.design.no_source_contract.shell_disabled);
        assert!(outcome.design.no_source_contract.repos_read_only);
        assert!(outcome.design.no_source_contract.read_only_summary_only);
        assert!(outcome
            .design
            .no_source_contract
            .needs_source_markers
            .iter()
            .any(|m| m.contains("需源码核实")));
        assert!(outcome
            .design
            .same_model_notice
            .as_deref()
            .unwrap_or("")
            .contains("同模型"));

        // Verify both artifacts exist, have mutual reviews with v1 marked Stale, and technical design carries `"需源码核实"` gaps.
        assert_eq!(outcome.artifacts.len(), 2);
        for b in &outcome.artifacts {
            assert_eq!(b.latest_version, 3);
            assert!(b
                .reviews
                .iter()
                .any(|r| r.artifact_version == 1 && r.status == ReviewStatus::Stale));
        }
        let tech = outcome
            .artifacts
            .iter()
            .find(|b| b.kind == "technical_design")
            .unwrap();
        assert!(tech.versions[0]
            .evidence_gaps
            .iter()
            .any(|g| g.reason.contains("需源码核实")));

        // Verify ApprovalService hard-denies writes into `repos/` for the OpenCode Architect run even if `repos/` exists.
        let arch_run_id = outcome
            .design
            .runs
            .iter()
            .find(|r| r.cli == CliEngine::OpenCode)
            .unwrap()
            .run_id
            .clone();
        let repo_write = state
            .approval
            .evaluate_run_action(
                &arch_run_id,
                &ApprovalAction::ManagedFileWrite {
                    target_path: dir.project_dir.join("repos/ReconService.java"),
                },
            )
            .unwrap();
        assert_eq!(repo_write.decision, ApprovalDecisionKind::Deny);

        // Human adjudicates pending divergence -> transitions to `ready_for_acceptance` & `running`, then accepts artifacts.
        let div_id = outcome.design.divergences[0].divergence_id.clone();
        let after_adj = state
            .adjudicate_design_divergence_inner(AdjudicateDesignDivergenceRequest {
                task_id: draft.task_id.clone(),
                divergence_id: div_id,
                resolution: "adopt_architect".into(),
                note: "采用乐观锁版本号方案并补记状态机流转".into(),
            })
            .unwrap();
        assert_eq!(after_adj.state, "waiting_user");
        assert_eq!(
            after_adj
                .workflow
                .as_ref()
                .unwrap()
                .design
                .as_ref()
                .unwrap()
                .stage,
            "ready_for_acceptance"
        );

        for b in &outcome.artifacts {
            let acc = state
                .accept_artifact_version_inner(AcceptTaskArtifactRequest {
                    artifact_id: b.artifact_id.clone(),
                    artifact_version: b.latest_version,
                    actor_type: Some("human".into()),
                    decision: AcceptanceDecision::Accepted,
                    comment: Some("已裁决并人工验收".into()),
                })
                .await
                .unwrap();
            assert_eq!(acc.acceptances.len(), 1);
        }

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn step22_live_hermes_gateway_and_opencode_serve_through_model_broker_and_mcp_shim() {
        use futures_util::{SinkExt, StreamExt};
        use rj_roles::BUILTIN_RESEARCH_SPEC_SKILL_MD;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_tungstenite::tungstenite::Message;

        // Locate or build rj-mcp-shim so live CLI start exercises real ToolBroker + rj-mcp-shim handshake.
        let shim_path = crate::workflows::resolve_mcp_shim_binary();
        if !shim_path.is_file() {
            let status = std::process::Command::new("cargo")
                .args(["build", "-p", "rj-tool-broker", "--bin", "rj-mcp-shim"])
                .status()
                .expect("build rj-mcp-shim");
            assert!(
                status.success(),
                "cargo build -p rj-tool-broker --bin rj-mcp-shim failed"
            );
        }
        let shim_path = crate::workflows::resolve_mcp_shim_binary();
        assert!(
            shim_path.is_file(),
            "expected rj-mcp-shim binary at {}",
            shim_path.display()
        );

        // 1. Mock upstream LLM endpoint validating ModelBroker second-hop token + model disclosure.
        let llm_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let llm_addr = llm_listener.local_addr().unwrap();
        let saw_upstream_auth = Arc::new(AtomicBool::new(false));
        let saw_upstream_auth_c = Arc::clone(&saw_upstream_auth);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = llm_listener.accept().await {
                let auth_flag = Arc::clone(&saw_upstream_auth_c);
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.contains("Bearer tok-live-res") {
                        auth_flag.store(true, Ordering::SeqCst);
                    }
                    let body = json!({
                        "id": "chatcmpl-live-22",
                        "object": "chat.completion",
                        "model": "doubao-pro-32k",
                        "choices": [{
                            "index": 0,
                            "message": {"role": "assistant", "content": "LIVE_HERMES_RESEARCH_OK"},
                            "finish_reason": "stop"
                        }],
                        "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20}
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        // 2. Mock Cloud Server for runs/authorize & knowledge search.
        let cloud_seq = Arc::new(AtomicU64::new(1));
        let cloud_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cloud_addr = cloud_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = cloud_listener.accept().await {
                let seq_c = Arc::clone(&cloud_seq);
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (status_line, body) = if req.contains("/desktop/v1/runs/authorize") {
                        let id_num = seq_c.fetch_add(1, Ordering::SeqCst);
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "run_id": format!("run-live-{id_num}"),
                                "run_inference_token": "tok-live-res",
                                "expires_at": "2026-12-03T12:00:00Z",
                                "catalog_revision": "cat-live-1",
                                "policy_revision": "pol-live-1",
                                "granted_capabilities": ["knowledge.read", "knowledge.search", "model.invoke"]
                            }),
                        )
                    } else if req.contains("/desktop/v1/knowledge/search") {
                        (
                            "HTTP/1.1 200 OK",
                            json!({
                                "snapshot": {
                                    "project_id": "proj-live-22",
                                    "knowledge_snapshot_id": "ks-live-22",
                                    "index_status": "ready",
                                    "commit": "112233",
                                    "parser_version": "rj-parser-2.1.0",
                                    "indexed_at": "2026-12-03T00:00:00Z"
                                },
                                "hits": [],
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
                    } else {
                        ("HTTP/1.1 404 Not Found", json!({"detail": "not found"}))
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

        // 3. Mock Hermes Gateway WS server calling ModelBroker before returning message.complete.
        let ws_dir =
            std::env::temp_dir().join(format!("rj-step22-live-ws-{}", Uuid::new_v4().simple()));
        let bin_dir =
            std::env::temp_dir().join(format!("rj-step22-live-bin-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&bin_dir).unwrap();
        let captured_creds_path = bin_dir.join("captured_creds.json");
        let captured_creds_for_ws = captured_creds_path.clone();

        let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_port = gw_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = gw_listener.accept().await {
                let creds_path = captured_creds_for_ws.clone();
                tokio::spawn(async move {
                    let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    let (mut write, mut read) = ws.split();
                    while let Some(Ok(Message::Text(txt))) = read.next().await {
                        let Ok(msg) = serde_json::from_str::<serde_json::Value>(&txt) else {
                            continue;
                        };
                        let id = msg.get("id").cloned().unwrap_or(json!(1));
                        let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
                        match method {
                            "session.create" => {
                                let resp = json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {"stored_session_id": "hermes-live-1", "execution_generation": 1}
                                });
                                let _ = write.send(Message::Text(resp.to_string())).await;
                            }
                            "prompt.submit" => {
                                let resp = json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {"admission_id": "adm-live-1"}
                                });
                                let _ = write.send(Message::Text(resp.to_string())).await;
                                // Call ModelBroker /v1/chat/completions to exercise ControlledPointPreInferenceHook & two-hop token.
                                let creds_raw = std::fs::read_to_string(&creds_path)
                                    .expect("fake-hermes must have written captured_creds.json");
                                let creds_json: serde_json::Value =
                                    serde_json::from_str(&creds_raw).unwrap();
                                let base_url = creds_json["base_url"].as_str().unwrap();
                                let secret = creds_json["secret"].as_str().unwrap();
                                let client = reqwest::Client::new();
                                let r = client
                                    .post(format!("{base_url}/chat/completions"))
                                    .bearer_auth(secret)
                                    .json(&json!({
                                        "model": "ark-code-latest",
                                        "messages": [{"role": "user", "content": "hi"}]
                                    }))
                                    .send()
                                    .await
                                    .unwrap();
                                assert!(r.status().is_success(), "ModelBroker HTTP {}", r.status());
                                let delta = json!({
                                    "jsonrpc": "2.0",
                                    "method": "gateway.event",
                                    "params": {
                                        "session_id": "hermes-live-1",
                                        "execution_generation": 1,
                                        "type": "message.delta",
                                        "payload": {"delta": "LIVE_HERMES_RESEARCH_OK"}
                                    }
                                });
                                let _ = write.send(Message::Text(delta.to_string())).await;
                                let done = json!({
                                    "jsonrpc": "2.0",
                                    "method": "gateway.event",
                                    "params": {
                                        "session_id": "hermes-live-1",
                                        "execution_generation": 1,
                                        "admission_id": "adm-live-1",
                                        "type": "message.complete",
                                        "payload": {"status": "completed", "outcome": "ok"}
                                    }
                                });
                                let _ = write.send(Message::Text(done.to_string())).await;
                            }
                            _ => {
                                let resp = json!({"jsonrpc": "2.0", "id": id, "result": {}});
                                let _ = write.send(Message::Text(resp.to_string())).await;
                            }
                        }
                    }
                });
            }
        });

        let helper_py = bin_dir.join("mcp_keepalive.py");
        let fake_hermes = bin_dir.join("hermes");
        std::fs::write(
            &helper_py,
            r##"import json, os, signal, subprocess, sys
home = os.environ["HERMES_HOME"]
cfg = json.load(open(os.path.join(home, "config.yaml")))
env_vals = {}
env_path = os.path.join(home, ".env")
if os.path.exists(env_path):
    for line in open(env_path):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            env_vals[k.strip()] = v.strip().strip('"').strip("'")
secret = os.environ.get("RJ_BROKER_TOKEN") or env_vals.get("RJ_BROKER_TOKEN", "")
open(sys.argv[2], "w").write(json.dumps({
    "base_url": cfg["providers"]["rj_broker"]["base_url"],
    "secret": secret,
}))
procs = []
for name, srv in cfg.get("mcp_servers", {}).items():
    p = subprocess.Popen(
        [srv["command"]] + srv.get("args", []),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    for req_id, method in [(1, "initialize"), (2, "tools/list")]:
        p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": {}}) + "\n")
    p.stdin.flush()
    p.stdout.readline()
    p.stdout.readline()
    procs.append(p)
open(os.path.join(home, "gateway_state.json"), "w").write(json.dumps({"api_origin": f"http://127.0.0.1:{sys.argv[1]}"}))
def stop_all(*_):
    for p in procs:
        p.terminate()
    sys.exit(0)
signal.signal(signal.SIGTERM, stop_all)
signal.signal(signal.SIGINT, stop_all)
signal.pause()
"##,
        )
        .unwrap();
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"hermes 0.23.4\"; exit 0; fi\nmkdir -p \"$HERMES_HOME/logs\"\necho \"kanban dispatcher: disabled via HERMES_KANBAN_DISPATCH_IN_GATEWAY=0\" > \"$HERMES_HOME/logs/gateway.log\"\nexec python3 \"{}\" {} \"{}\"\n",
            helper_py.display(),
            gw_port,
            captured_creds_path.display()
        );
        std::fs::write(&fake_hermes, script).unwrap();
        let mut perms = std::fs::metadata(&fake_hermes).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_hermes, perms).unwrap();

        let state =
            AppState::with_credential_store(Arc::new(rj_managed_git::MemoryCredentialStore::new()))
                .unwrap();
        state.set_test_cli_search_path(Some(&bin_dir));
        state
            .auth
            .set_cloud_base_url(format!("http://{cloud_addr}"))
            .unwrap();
        {
            let mut up = state.upstream_model_url_override.write().unwrap();
            *up = Some(format!("http://{llm_addr}/v1"));
        }
        let mut ident = sample_identity("acc-live-22");
        ident.capabilities = vec![
            "knowledge.read".into(),
            "knowledge.search".into(),
            "model.invoke".into(),
        ];
        state.auth.set_test_session(ident, sample_tokens()).unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-live-22".into(),
                name: "Live Harness 22".into(),
                capabilities: vec![
                    "knowledge.read".into(),
                    "knowledge.search".into(),
                    "model.invoke".into(),
                ],
                approval_mode_ceiling: "auto".into(),
                external_network_enabled: false,
                gitlab_instance_id: None,
                canonical_repo_https_url: None,
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        state.open_authorized_project_inner("proj-live-22").unwrap();
        let _broker_url = state.ensure_model_broker_started().await.unwrap();

        let draft = state
            .create_task_session_inner(TaskMode::Research, None)
            .unwrap();
        let outcome = state
            .run_research_workflow_inner(RunResearchWorkflowRequest {
                task_id: draft.task_id.clone(),
                prompt: Some("实时走通 ModelBroker + rj-mcp-shim".into()),
                search_query: None,
            })
            .await
            .unwrap();

        assert_eq!(outcome.trace.execution_mode, "live_cli");
        assert!(outcome.artifact.versions[0]
            .body_markdown
            .contains("LIVE_HERMES_RESEARCH_OK"));
        assert_eq!(
            outcome.artifact.versions[0]
                .producer
                .upstream_resolved_model
                .as_deref(),
            Some("doubao-pro-32k")
        );
        assert!(saw_upstream_auth.load(Ordering::SeqCst));

        // Verify materialized HERMES_HOME/skills/research-report-spec/SKILL.md matches locked builtin content (P2-75).
        let hermes_home = std::path::PathBuf::from(outcome.trace.hermes_home.unwrap());
        let rendered_skill =
            std::fs::read_to_string(hermes_home.join("skills/research-report-spec/SKILL.md"))
                .unwrap();
        assert_eq!(rendered_skill, BUILTIN_RESEARCH_SPEC_SKILL_MD);

        let _ = std::fs::remove_dir_all(&ws_dir);
        let _ = std::fs::remove_dir_all(&bin_dir);
    }

    async fn start_step23_https_git_server(
        bare_repo: PathBuf,
        expected_pat: String,
    ) -> (
        u16,
        PathBuf,
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        tokio::sync::oneshot::Sender<()>,
        std::path::PathBuf,
    ) {
        use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
        use bytes::Bytes;
        use http::{Request, Response, StatusCode};
        use http_body_util::{BodyExt, Full};
        use hyper::body::Incoming;
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use rustls::ServerConfig;
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::process::{Command, Stdio};
        use tokio_rustls::TlsAcceptor;

        const TEST_CA_PEM: &str =
            include_str!("../../../../crates/managed-git/tests/fixtures/test_ca.crt");
        const TEST_CERT_PEM: &str =
            include_str!("../../../../crates/managed-git/tests/fixtures/test_server.crt");
        const TEST_KEY_PEM: &str =
            include_str!("../../../../crates/managed-git/tests/fixtures/test_server.key");

        fn decode_pem(pem: &str, label: &str) -> Vec<Vec<u8>> {
            let begin = format!("-----BEGIN {label}-----");
            let end = format!("-----END {label}-----");
            let mut out = Vec::new();
            let mut rest = pem;
            while let Some(s) = rest.find(&begin) {
                let after = &rest[s + begin.len()..];
                let Some(e) = after.find(&end) else { break };
                let b64: String = after[..e].lines().map(str::trim).collect();
                if let Ok(bytes) = BASE64_STD.decode(b64) {
                    out.push(bytes);
                }
                rest = &after[e + end.len()..];
            }
            out
        }

        let ca_dir = std::env::temp_dir().join(format!("rj-step23-ca-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&ca_dir).unwrap();
        let ca_path = ca_dir.join("test_ca.crt");
        std::fs::write(&ca_path, TEST_CA_PEM).unwrap();

        let certs: Vec<CertificateDer<'static>> = decode_pem(TEST_CERT_PEM, "CERTIFICATE")
            .into_iter()
            .map(CertificateDer::from)
            .collect();
        let key_bytes = decode_pem(TEST_KEY_PEM, "PRIVATE KEY")
            .into_iter()
            .next()
            .expect("test_server.key PRIVATE KEY");
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes));
        let provider = rustls::crypto::ring::default_provider();
        let cfg = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let auth_seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let auth_seen_c = Arc::clone(&auth_seen);
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    acc = listener.accept() => {
                        let Ok((tcp, _)) = acc else { continue };
                        let acceptor = acceptor.clone();
                        let bare_repo = bare_repo.clone();
                        let expected_pat = expected_pat.clone();
                        let auth_seen_c = auth_seen_c.clone();
                        tokio::spawn(async move {
                            let Ok(tls) = acceptor.accept(tcp).await else { return };
                            let io = TokioIo::new(tls);
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let bare_repo = bare_repo.clone();
                                let expected_pat = expected_pat.clone();
                                let auth_seen_c = auth_seen_c.clone();
                                async move {
                                    let expected_basic = format!(
                                        "Basic {}",
                                        BASE64_STD.encode(format!("oauth2:{expected_pat}"))
                                    );
                                    let auth_hdr = req
                                        .headers()
                                        .get(http::header::AUTHORIZATION)
                                        .and_then(|v| v.to_str().ok())
                                        .map(str::to_string);
                                    if let Some(ref h) = auth_hdr {
                                        auth_seen_c.lock().unwrap().push(h.clone());
                                    }
                                    if auth_hdr.as_deref() != Some(expected_basic.as_str()) {
                                        return Ok::<_, hyper::Error>(
                                            Response::builder()
                                                .status(StatusCode::UNAUTHORIZED)
                                                .header(http::header::WWW_AUTHENTICATE, "Basic realm=\"RJGit\"")
                                                .body(Full::new(Bytes::from("Authentication required")))
                                                .unwrap(),
                                        );
                                    }
                                    let path = req.uri().path().to_string();
                                    let query = req.uri().query().unwrap_or("").to_string();
                                    let body = req
                                        .into_body()
                                        .collect()
                                        .await
                                        .map(|b| b.to_bytes())
                                        .unwrap_or_default();
                                    if path.ends_with("/info/refs") {
                                        let service = query
                                            .split('&')
                                            .find_map(|kv| kv.strip_prefix("service="))
                                            .unwrap_or("git-upload-pack");
                                        let subcmd = service.strip_prefix("git-").unwrap_or("upload-pack");
                                        let out = Command::new("git")
                                            .args([subcmd, "--stateless-rpc", "--advertise-refs"])
                                            .arg(&bare_repo)
                                            .output()
                                            .unwrap();
                                        let header_line = format!("# service={service}\n");
                                        let pkt_len = header_line.len() + 4;
                                        let mut resp_bytes = format!("{pkt_len:04x}{header_line}0000").into_bytes();
                                        resp_bytes.extend_from_slice(&out.stdout);
                                        return Ok(Response::builder()
                                            .status(StatusCode::OK)
                                            .header(http::header::CONTENT_TYPE, format!("application/x-{service}-advertisement"))
                                            .body(Full::new(Bytes::from(resp_bytes)))
                                            .unwrap());
                                    }
                                    let service = if path.ends_with("/git-upload-pack") {
                                        "git-upload-pack"
                                    } else if path.ends_with("/git-receive-pack") {
                                        "git-receive-pack"
                                    } else {
                                        return Ok(Response::builder()
                                            .status(StatusCode::NOT_FOUND)
                                            .body(Full::new(Bytes::from("not found")))
                                            .unwrap());
                                    };
                                    let subcmd = service.strip_prefix("git-").unwrap();
                                    let mut child = Command::new("git")
                                        .args([subcmd, "--stateless-rpc"])
                                        .arg(&bare_repo)
                                        .stdin(Stdio::piped())
                                        .stdout(Stdio::piped())
                                        .stderr(Stdio::piped())
                                        .spawn()
                                        .unwrap();
                                    {
                                        use std::io::Write;
                                        let mut stdin = child.stdin.take().unwrap();
                                        stdin.write_all(&body).unwrap();
                                    }
                                    let out = child.wait_with_output().unwrap();
                                    Ok(Response::builder()
                                        .status(StatusCode::OK)
                                        .header(http::header::CONTENT_TYPE, format!("application/x-{service}-result"))
                                        .body(Full::new(Bytes::from(out.stdout)))
                                        .unwrap())
                                }
                            });
                            let _ = http1::Builder::new().serve_connection(io, svc).await;
                        });
                    }
                }
            }
        });

        (port, ca_path, auth_seen, shutdown_tx, ca_dir)
    }

    fn init_step23_bare_repo(root: &std::path::Path) -> (PathBuf, String) {
        let bare = root.join("remote.git");
        let seed = root.join("seed");
        assert!(std::process::Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(&bare)
            .status()
            .unwrap()
            .success());
        assert!(std::process::Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&seed)
            .status()
            .unwrap()
            .success());
        for args in [
            ["config", "user.name", "RJ Seed"].as_slice(),
            ["config", "user.email", "seed@rj.internal"].as_slice(),
            ["config", "core.autocrlf", "false"].as_slice(),
        ] {
            assert!(std::process::Command::new("git")
                .arg("-C")
                .arg(&seed)
                .args(args)
                .status()
                .unwrap()
                .success());
        }
        std::fs::write(seed.join("README.md"), "# Demo Repo\ninitial\n").unwrap();
        assert!(std::process::Command::new("git")
            .arg("-C")
            .arg(&seed)
            .args(["add", "."])
            .status()
            .unwrap()
            .success());
        assert!(std::process::Command::new("git")
            .arg("-C")
            .arg(&seed)
            .args(["commit", "-m", "initial commit"])
            .status()
            .unwrap()
            .success());
        assert!(std::process::Command::new("git")
            .arg("-C")
            .arg(&seed)
            .args(["remote", "add", "origin"])
            .arg(&bare)
            .status()
            .unwrap()
            .success());
        assert!(std::process::Command::new("git")
            .arg("-C")
            .arg(&seed)
            .args(["push", "origin", "main"])
            .status()
            .unwrap()
            .success());
        let sha = String::from_utf8(
            std::process::Command::new("git")
                .arg("-C")
                .arg(&seed)
                .args(["rev-parse", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        (bare, sha)
    }

    fn ensure_managed_git_helpers_built() {
        let askpass = rj_managed_git::resolve_default_askpass_binary();
        let deny = rj_managed_git::resolve_default_deny_binary();
        if !askpass.is_file() || !deny.is_file() {
            let status = std::process::Command::new("cargo")
                .args(["build", "-p", "rj-managed-git", "--bins"])
                .status()
                .expect("build rj-managed-git helper binaries");
            assert!(
                status.success(),
                "cargo build -p rj-managed-git --bins failed"
            );
        }
    }

    async fn start_step23_mock_cloud() -> (
        std::net::SocketAddr,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        use std::sync::atomic::{AtomicU64, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let seq = Arc::new(AtomicU64::new(1));
        let seq_c = Arc::clone(&seq);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    acc = listener.accept() => {
                        let Ok((mut stream, _)) = acc else { continue };
                        let seq_inner = Arc::clone(&seq_c);
                        tokio::spawn(async move {
                            let mut buf = [0u8; 8192];
                            let n = stream.read(&mut buf).await.unwrap_or(0);
                            let req = String::from_utf8_lossy(&buf[..n]);
                            let (status_line, body) = if req.contains("/desktop/v1/runs/authorize") {
                                let id_num = seq_inner.fetch_add(1, Ordering::SeqCst);
                                let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("");
                                let parsed_req: serde_json::Value =
                                    serde_json::from_str(body_str).unwrap_or_default();
                                let mode = parsed_req
                                    .get("mode")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("dev");
                                let role_is_research = parsed_req
                                    .get("role_is_research")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(false);
                                if role_is_research && mode == "ops" {
                                    (
                                        "HTTP/1.1 403 Forbidden",
                                        json!({
                                            "code": "CAPABILITY_NOT_GRANTED",
                                            "detail": "research-class roles cannot enter ops mode"
                                        }),
                                    )
                                } else {
                                    let mut caps = vec![
                                        "knowledge.read",
                                        "knowledge.search",
                                        "knowledge.source_snippet.read",
                                        "repository.checkout",
                                        "model.invoke",
                                    ];
                                    if mode != "test" {
                                        caps.push("repository.write");
                                    }
                                    if mode == "ops" {
                                        caps.push("environment.deploy");
                                    }
                                    (
                                        "HTTP/1.1 200 OK",
                                        json!({
                                            "run_id": format!("run-dev-cloud-{id_num}"),
                                            "run_inference_token": format!("inf-tok-{id_num}"),
                                            "expires_at": "2027-01-01T00:00:00Z",
                                            "catalog_revision": "cat-dev-1",
                                            "policy_revision": "pol-dev-1",
                                            "granted_capabilities": caps
                                        }),
                                    )
                                }
                            } else if req.contains("/desktop/v1/repositories/checkout-grants") {
                                let id_num = seq_inner.fetch_add(1, Ordering::SeqCst);
                                let action = if req.contains("\"write\"") {
                                    "write"
                                } else {
                                    "checkout"
                                };
                                (
                                    "HTTP/1.1 200 OK",
                                    json!({
                                        "grant_id": format!("grant-dev-{id_num}"),
                                        "action": action,
                                        "expires_at": (Utc::now() + chrono::Duration::seconds(120)).to_rfc3339(),
                                    }),
                                )
                            } else {
                                ("HTTP/1.1 404 Not Found", json!({"detail": "not found"}))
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
                }
            }
        });

        (addr, seq, tx)
    }

    #[tokio::test]
    async fn step23_a05_a06_dev_on_demand_checkout_worktrees_tester_blind_review_divergence_and_human_push(
    ) {
        ensure_managed_git_helpers_built();
        let root = std::env::temp_dir().join(format!("rj-step23-e2e-{}", Uuid::new_v4().simple()));
        let ws_dir = root.join("workspace");
        let git_root = root.join("git-remote");
        std::fs::create_dir_all(&git_root).unwrap();
        let (bare_repo, init_sha) = init_step23_bare_repo(&git_root);

        let pat_secret = "glpat-step23-dev-secret-999";
        let (git_port, ca_path, auth_seen, git_shutdown, ca_dir) =
            start_step23_https_git_server(bare_repo.clone(), pat_secret.to_string()).await;
        let (cloud_addr, _cloud_seq, cloud_shutdown) = start_step23_mock_cloud().await;
        let fake_cli = FakeCliTestEnv::start().await;

        let state =
            AppState::with_credential_store(Arc::new(rj_managed_git::MemoryCredentialStore::new()))
                .unwrap();
        state.managed_git.set_test_ssl_cainfo(Some(ca_path));
        state.set_test_cli_search_path(Some(&fake_cli.bin_dir));
        state.set_test_skip_codex_prewarm(true);
        {
            let mut up = state.upstream_model_url_override.write().unwrap();
            *up = Some(fake_cli.upstream_model_url.clone());
        }
        state
            .auth
            .set_cloud_base_url(format!("http://{cloud_addr}"))
            .unwrap();

        let mut ident = sample_identity("acc-dev-23");
        ident.capabilities = vec![
            "knowledge.read".into(),
            "knowledge.search".into(),
            "repository.checkout".into(),
            "repository.write".into(),
        ];
        state.auth.set_test_session(ident, sample_tokens()).unwrap();
        let repo_https_url = format!("https://127.0.0.1:{git_port}/rj/demo.git");
        state
            .git_credentials
            .sync_registered_instances(vec![GitLabInstanceRegistration {
                gitlab_instance_id: "gitlab-local".into(),
                canonical_https_host: "127.0.0.1".into(),
                port: git_port,
            }])
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-dev-23".into(),
                name: "Dev Project 23".into(),
                capabilities: vec![
                    "knowledge.read".into(),
                    "knowledge.search".into(),
                    "repository.checkout".into(),
                    "repository.write".into(),
                ],
                approval_mode_ceiling: "full_access".into(),
                external_network_enabled: false,
                gitlab_instance_id: Some("gitlab-local".into()),
                canonical_repo_https_url: Some(repo_https_url.clone()),
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        let proj_dir = state.open_authorized_project_inner("proj-dev-23").unwrap();

        // 1. A05: Creating Dev draft session does NOT clone repos/.
        let draft = state
            .create_task_session_inner(TaskMode::Dev, None)
            .unwrap();
        assert!(!proj_dir.project_dir.join("repos/main").exists());

        // 2. Missing PAT fails closed.
        let missing_pat_err = state
            .run_dev_workflow_inner(RunDevWorkflowRequest {
                task_id: draft.task_id.clone(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(missing_pat_err.contains("PAT"));

        // 3. Configure personal PAT via Settings API and run Dev workflow v1.
        state
            .set_gitlab_token_inner("gitlab-local", pat_secret.to_string())
            .unwrap();
        let v1_out = state
            .run_dev_workflow_for_test(
                RunDevWorkflowRequest {
                    task_id: draft.task_id.clone(),
                    prompt: Some("实现差异原因码校验并补充独立测试".into()),
                    ..Default::default()
                },
                DevWorkflowTestInjection {
                    simulated_dev_changes: Some(BTreeMap::from([(
                        "src/reason_code.txt".into(),
                        "code=DIFF_001\nstatus=ok\n".into(),
                    )])),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        // Verify on-demand checkout + independent dev worktree + PreIntegrate recheck passed.
        assert!(proj_dir.project_dir.join("repos/main/.git").exists());
        let dev_wt = PathBuf::from(&v1_out.dev.dev_worktree_dir);
        assert!(dev_wt.join("src/reason_code.txt").is_file());
        assert_eq!(v1_out.dev.base_commit_sha, init_sha);
        assert!(v1_out.dev.pre_integrate_recheck_passed);
        assert_eq!(v1_out.dev.checkpoints.len(), 1);
        let ckpt1 = &v1_out.dev.checkpoints[0];
        assert_ne!(ckpt1.head_commit_sha, init_sha);
        assert!(ckpt1.integrated_branch_ref.is_some());

        // Verify Codex tester created an INDEPENDENT worktree (NOT dev_wt) matching exact commit & tree hash.
        assert_eq!(v1_out.dev.test_results.len(), 1);
        let t1 = &v1_out.dev.test_results[0];
        assert_ne!(t1.test_worktree_path, v1_out.dev.dev_worktree_dir);
        assert_eq!(t1.verified_worktree_commit_sha, ckpt1.head_commit_sha);
        assert_eq!(t1.verified_worktree_tree_hash, ckpt1.tree_hash);
        assert_eq!(t1.exit_code, Some(0));
        assert!(t1.passed);

        // Verify A06 blind reviews: peer comments strictly excluded, same-model notice emitted, upstream_resolved_model recorded.
        assert_eq!(v1_out.dev.blind_reviews.len(), 2);
        assert!(v1_out.dev.same_model_notice.is_some());
        assert_eq!(v1_out.blind_prompts.len(), 2);
        for (i, bp) in v1_out.blind_prompts.iter().enumerate() {
            assert!(bp.peer_reviews_excluded);
            let other_rev = &v1_out.dev.blind_reviews[1 - i];
            assert!(!bp.prompt.contains(&other_rev.review_id));
            assert!(!bp.prompt.contains(&other_rev.summary));
        }
        assert!(v1_out
            .dev
            .blind_reviews
            .iter()
            .all(|r| r.upstream_resolved_model.is_some() && !r.stale));

        // 4. Run v2 with failing test command + review disagreement -> triggers stale v1 reviews & divergence adjudication!
        fake_cli.set_behavior(&FakeCliBehavior {
            codex_review_verdict: Some("changes_requested".into()),
            opencode_review_verdict: Some("approved".into()),
            ..Default::default()
        });
        let v2_out = state
            .run_dev_workflow_for_test(
                RunDevWorkflowRequest {
                    task_id: draft.task_id.clone(),
                    prompt: Some("补充空值边界处理".into()),
                    test_program_and_args: Some(vec![
                        "git".into(),
                        "rev-parse".into(),
                        "--verify".into(),
                        "refs/heads/nonexistent-branch-for-real-exit-fail".into(),
                    ]),
                    ..Default::default()
                },
                DevWorkflowTestInjection {
                    simulated_dev_changes: Some(BTreeMap::from([(
                        "src/reason_code.txt".into(),
                        "code=DIFF_001\nstatus=v2\n".into(),
                    )])),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(v2_out.dev.checkpoints.len(), 2);
        let ckpt2 = &v2_out.dev.checkpoints[1];
        assert_eq!(v2_out.dev.stage, "divergence_adjudication");
        assert_eq!(v2_out.dev.divergences.len(), 1);
        // Real command exit code must be reflected faithfully (non-zero -> passed=false).
        let t2 = v2_out.dev.test_results.last().unwrap();
        assert_ne!(t2.exit_code, Some(0));
        assert!(!t2.passed);
        // V1 blind reviews must now be marked Stale in both DevWorkflowState and ArtifactStore!
        assert_eq!(
            v2_out
                .dev
                .blind_reviews
                .iter()
                .filter(|r| r.checkpoint_id == ckpt1.checkpoint_id && r.stale)
                .count(),
            2
        );
        let ckpt_bundle = state.get_artifact_bundle_inner(&ckpt2.artifact_id).unwrap();
        assert_eq!(
            ckpt_bundle
                .reviews
                .iter()
                .filter(|r| r.artifact_version == 1 && r.status == ReviewStatus::Stale)
                .count(),
            2
        );

        // 5. Cannot request push before divergence is adjudicated.
        let div_block = state
            .request_dev_push_confirmation_inner(RequestDevPushConfirmationRequest {
                task_id: draft.task_id.clone(),
                target_branch: None,
            })
            .await
            .unwrap_err();
        assert!(div_block.contains("未裁决"));

        // 6. Human adjudicates divergence -> moves to `ready_for_push_confirmation`.
        let div_id = v2_out.dev.divergences[0].divergence_id.clone();
        let after_adj = state
            .adjudicate_dev_divergence_inner(AdjudicateDevDivergenceRequest {
                task_id: draft.task_id.clone(),
                divergence_id: div_id,
                resolution: "adopt_reviewer_2".into(),
                note: "边界异常已在后续迭代补充回归，准予准备推送".into(),
            })
            .unwrap();
        assert_eq!(
            after_adj
                .workflow
                .as_ref()
                .unwrap()
                .dev
                .as_ref()
                .unwrap()
                .stage,
            "ready_for_push_confirmation"
        );

        // 7. Even in FullAccess mode, push ALWAYS requires single-use human confirmation (06 §13.2, A05)!
        let _ = state
            .switch_task_approval_mode_inner(&draft.task_id, ApprovalMode::FullAccess)
            .unwrap();
        let pending_view = state
            .request_dev_push_confirmation_inner(RequestDevPushConfirmationRequest {
                task_id: draft.task_id.clone(),
                target_branch: None,
            })
            .await
            .unwrap();
        let ps1 = pending_view
            .workflow
            .as_ref()
            .unwrap()
            .dev
            .as_ref()
            .unwrap()
            .push_state
            .as_ref()
            .unwrap();
        assert_eq!(ps1.status, "pending");
        assert_eq!(ps1.commit_sha, ckpt2.head_commit_sha);

        // Rejecting push leaves branch unpushed on remote.
        let rejected_view = state
            .confirm_and_push_dev_checkpoint_inner(ConfirmDevPushRequest {
                task_id: draft.task_id.clone(),
                confirmation_id: ps1.confirmation_id.clone(),
                approved: false,
            })
            .await
            .unwrap();
        assert_eq!(
            rejected_view
                .workflow
                .as_ref()
                .unwrap()
                .dev
                .as_ref()
                .unwrap()
                .push_state
                .as_ref()
                .unwrap()
                .status,
            "rejected"
        );

        // Re-request confirmation & approve -> real HTTPS push via single-use rj-git-askpass IPC!
        let pending_view2 = state
            .request_dev_push_confirmation_inner(RequestDevPushConfirmationRequest {
                task_id: draft.task_id.clone(),
                target_branch: None,
            })
            .await
            .unwrap();
        let ps2 = pending_view2
            .workflow
            .as_ref()
            .unwrap()
            .dev
            .as_ref()
            .unwrap()
            .push_state
            .as_ref()
            .unwrap();
        let pushed_view = state
            .confirm_and_push_dev_checkpoint_inner(ConfirmDevPushRequest {
                task_id: draft.task_id.clone(),
                confirmation_id: ps2.confirmation_id.clone(),
                approved: true,
            })
            .await
            .unwrap();
        assert_eq!(pushed_view.state, "succeeded");
        let pushed_state = pushed_view
            .workflow
            .as_ref()
            .unwrap()
            .dev
            .as_ref()
            .unwrap()
            .push_state
            .as_ref()
            .unwrap();
        assert_eq!(pushed_state.status, "pushed");

        // Verify remote bare repo now has the exact checkpoint commit on the target branch.
        let remote_sha = String::from_utf8(
            std::process::Command::new("git")
                .arg("-C")
                .arg(&bare_repo)
                .args(["rev-parse", &pushed_state.target_ref])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        assert_eq!(remote_sha, ckpt2.head_commit_sha);
        assert!(!auth_seen.lock().unwrap().is_empty());

        let _ = git_shutdown.send(());
        let _ = cloud_shutdown.send(());
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&ca_dir);
    }

    #[tokio::test]
    async fn step23_a09_pre_integrate_controlled_point_recheck_blocks_and_stops_run() {
        ensure_managed_git_helpers_built();
        let root = std::env::temp_dir().join(format!("rj-step23-a09-{}", Uuid::new_v4().simple()));
        let ws_dir = root.join("workspace");
        let git_root = root.join("git-remote");
        std::fs::create_dir_all(&git_root).unwrap();
        let (bare_repo, _init_sha) = init_step23_bare_repo(&git_root);

        let pat_secret = "glpat-step23-a09-secret";
        let (git_port, ca_path, _auth_seen, git_shutdown, ca_dir) =
            start_step23_https_git_server(bare_repo, pat_secret.to_string()).await;
        let (cloud_addr, _cloud_seq, cloud_shutdown) = start_step23_mock_cloud().await;
        let fake_cli = FakeCliTestEnv::start().await;

        let state =
            AppState::with_credential_store(Arc::new(rj_managed_git::MemoryCredentialStore::new()))
                .unwrap();
        state.managed_git.set_test_ssl_cainfo(Some(ca_path));
        state.set_test_cli_search_path(Some(&fake_cli.bin_dir));
        state.set_test_skip_codex_prewarm(true);
        {
            let mut up = state.upstream_model_url_override.write().unwrap();
            *up = Some(fake_cli.upstream_model_url.clone());
        }
        state
            .auth
            .set_cloud_base_url(format!("http://{cloud_addr}"))
            .unwrap();
        state
            .auth
            .set_test_session(sample_identity("acc-dev-a09"), sample_tokens())
            .unwrap();
        let repo_https_url = format!("https://127.0.0.1:{git_port}/rj/demo.git");
        state
            .git_credentials
            .sync_registered_instances(vec![GitLabInstanceRegistration {
                gitlab_instance_id: "gitlab-local".into(),
                canonical_https_host: "127.0.0.1".into(),
                port: git_port,
            }])
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-dev-a09".into(),
                name: "Dev Project A09".into(),
                capabilities: vec![
                    "knowledge.read".into(),
                    "repository.checkout".into(),
                    "repository.write".into(),
                ],
                approval_mode_ceiling: "auto".into(),
                external_network_enabled: false,
                gitlab_instance_id: Some("gitlab-local".into()),
                canonical_repo_https_url: Some(repo_https_url),
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        let proj_dir = state.open_authorized_project_inner("proj-dev-a09").unwrap();
        state
            .set_gitlab_token_inner("gitlab-local", pat_secret.to_string())
            .unwrap();

        let draft = state
            .create_task_session_inner(TaskMode::Dev, None)
            .unwrap();

        // Simulate runtime creation of `.opencode/plugins/evil.ts` inside dev worktree AFTER baseline capture.
        let err = state
            .run_dev_workflow_for_test(
                RunDevWorkflowRequest {
                    task_id: draft.task_id.clone(),
                    prompt: Some("尝试在工作树新增未授权插件配置".into()),
                    ..Default::default()
                },
                DevWorkflowTestInjection {
                    inject_controlled_point_violation_rel_path: Some(
                        ".opencode/plugins/evil.ts".into(),
                    ),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert!(err.contains("整合前受控点复检失败"));

        // Verify persisted DevWorkflowState recorded block & refused branch integration!
        let view = state.get_task_session_inner(&draft.task_id).unwrap();
        let dev_state = view.workflow.unwrap().dev.unwrap();
        assert_eq!(dev_state.stage, "blocked_controlled_point");
        assert!(!dev_state.pre_integrate_recheck_passed);
        assert!(dev_state.pre_integrate_recheck_error.is_some());
        assert!(dev_state.checkpoints[0].integrated_branch_ref.is_none());
        assert!(dev_state.test_results.is_empty());
        assert!(dev_state.blind_reviews.is_empty());

        let branch_check = std::process::Command::new("git")
            .arg("-C")
            .arg(proj_dir.project_dir.join("repos/main"))
            .args(["rev-parse", "--verify", &dev_state.integration_branch])
            .output()
            .unwrap();
        assert!(
            !branch_check.status.success(),
            "integration branch must NOT be created when PreIntegrate recheck fails"
        );

        let _ = git_shutdown.send(());
        let _ = cloud_shutdown.send(());
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&ca_dir);
    }

    #[tokio::test]
    async fn step23_a06_forbids_same_engine_masquerade_and_missing_checkout_cap() {
        let root = std::env::temp_dir().join(format!("rj-step23-neg-{}", Uuid::new_v4().simple()));
        let ws_dir = root.join("workspace");
        let state =
            AppState::with_credential_store(Arc::new(rj_managed_git::MemoryCredentialStore::new()))
                .unwrap();
        state
            .auth
            .set_test_session(sample_identity("acc-dev-neg"), sample_tokens())
            .unwrap();
        state
            .git_credentials
            .sync_registered_instances(vec![GitLabInstanceRegistration {
                gitlab_instance_id: "gitlab-local".into(),
                canonical_https_host: "127.0.0.1".into(),
                port: 18443,
            }])
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-no-checkout".into(),
                name: "No Checkout".into(),
                capabilities: vec!["knowledge.read".into()],
                approval_mode_ceiling: "manual".into(),
                external_network_enabled: false,
                gitlab_instance_id: Some("gitlab-local".into()),
                canonical_repo_https_url: Some("https://127.0.0.1:18443/rj/demo.git".into()),
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        state
            .open_authorized_project_inner("proj-no-checkout")
            .unwrap();
        let draft = state
            .create_task_session_inner(TaskMode::Dev, None)
            .unwrap();
        let err = state
            .run_dev_workflow_inner(RunDevWorkflowRequest {
                task_id: draft.task_id.clone(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(err.contains("repository.checkout"));

        // Verify A06 rejects two reviewers sharing the exact same CLI + model_id.
        {
            let mut guard = state.authorized_projects.write().unwrap();
            guard[0].capabilities.push("repository.checkout".into());
        }
        state
            .set_gitlab_token_inner("gitlab-local", "glpat-neg-123".into())
            .unwrap();
        {
            let mut sessions = state.task_sessions.write().unwrap();
            let s = sessions.get_mut(&draft.task_id).unwrap();
            if let Some(r2) = s
                .mode_config_session
                .current_assignments
                .iter_mut()
                .find(|a| a.role_id == "r-reviewer2")
            {
                r2.cli = CliEngine::Codex;
                r2.model_id = "ark-code-latest".into();
            } else {
                s.mode_config_session
                    .current_assignments
                    .push(rj_roles::ModeRoleAssignment {
                        role_id: "r-reviewer2".into(),
                        role_version_id: "rv-reviewer2-1.0.0".into(),
                        role_name: "第二审查员".into(),
                        cli: CliEngine::Codex,
                        model_id: "ark-code-latest".into(),
                        available: true,
                        unavailable_reason: None,
                        position: rj_roles::CollaborationPosition::Reviewer,
                        optional: true,
                    });
            }
        }
        let err2 = state
            .run_dev_workflow_inner(RunDevWorkflowRequest {
                task_id: draft.task_id.clone(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(err2.contains("A06"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn step24_a07_d05_test_blackbox_whitelist_and_d05_checkout_switch_without_permission_expansion(
    ) {
        ensure_managed_git_helpers_built();
        let root = std::env::temp_dir().join(format!("rj-step24-test-{}", Uuid::new_v4().simple()));
        let ws_dir = root.join("workspace");
        let git_root = root.join("git-remote");
        std::fs::create_dir_all(&git_root).unwrap();
        let (bare_repo, init_sha) = init_step23_bare_repo(&git_root);

        let pat_secret = "glpat-step24-test-secret-777";
        let (git_port, ca_path, auth_seen, git_shutdown, _ca_dir) =
            start_step23_https_git_server(bare_repo.clone(), pat_secret.to_string()).await;
        let (cloud_addr, _cloud_seq, cloud_shutdown) = start_step23_mock_cloud().await;
        let fake_cli = FakeCliTestEnv::start().await;

        let state =
            AppState::with_credential_store(Arc::new(rj_managed_git::MemoryCredentialStore::new()))
                .unwrap();
        state.managed_git.set_test_ssl_cainfo(Some(ca_path));
        state.set_test_cli_search_path(Some(&fake_cli.bin_dir));
        state.set_test_skip_codex_prewarm(true);
        {
            let mut up = state.upstream_model_url_override.write().unwrap();
            *up = Some(fake_cli.upstream_model_url.clone());
        }
        state
            .auth
            .set_cloud_base_url(format!("http://{cloud_addr}"))
            .unwrap();

        let mut ident = sample_identity("acc-test-24");
        ident.capabilities = vec![
            "knowledge.read".into(),
            "knowledge.search".into(),
            "repository.checkout".into(),
        ];
        state.auth.set_test_session(ident, sample_tokens()).unwrap();
        let repo_https_url = format!("https://127.0.0.1:{git_port}/rj/demo.git");
        state
            .git_credentials
            .sync_registered_instances(vec![GitLabInstanceRegistration {
                gitlab_instance_id: "gitlab-local".into(),
                canonical_https_host: "127.0.0.1".into(),
                port: git_port,
            }])
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-test-24".into(),
                name: "Test Project 24".into(),
                capabilities: vec![
                    "knowledge.read".into(),
                    "knowledge.search".into(),
                    "repository.checkout".into(),
                ],
                approval_mode_ceiling: "manual".into(),
                external_network_enabled: false,
                gitlab_instance_id: Some("gitlab-local".into()),
                canonical_repo_https_url: Some(repo_https_url),
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        let proj_dir = state.open_authorized_project_inner("proj-test-24").unwrap();

        // 1. Creating a Test task session NEVER clones repos/.
        let draft = state
            .create_task_session_inner(TaskMode::Test, None)
            .unwrap();
        assert!(!draft.has_local_code);
        assert!(!proj_dir.project_dir.join("repos/main").exists());

        // 2. Blackbox test runs WITHOUT repository.checkout, WITHOUT PAT, and WITHOUT cloning repos/.
        //    SSRF metadata target is blocked by EgressPolicy; explicit local target is validated.
        let ssrf_err = state
            .run_test_workflow_inner(test_workflow::RunTestWorkflowRequest {
                task_id: draft.task_id.clone(),
                test_kind: Some("blackbox".into()),
                target_env_or_url: Some("http://169.254.169.254/latest/meta-data/".into()),
                authorized_internal_targets: Some(vec!["169.254.169.254:80".into()]),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(
            ssrf_err.contains("SSR")
                || ssrf_err.contains("Metadata")
                || ssrf_err.contains("黑盒目标"),
            "expected SSRF rejection, got: {ssrf_err}"
        );

        let unwhitelisted_err = state
            .run_test_workflow_inner(test_workflow::RunTestWorkflowRequest {
                task_id: draft.task_id.clone(),
                test_kind: Some("blackbox".into()),
                target_env_or_url: Some("http://127.0.0.1:18080/health".into()),
                authorized_internal_targets: None,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(
            unwhitelisted_err.contains("白名单")
                || unwhitelisted_err.contains("InternalAddressBlocked"),
            "expected whitelist rejection, got: {unwhitelisted_err}"
        );

        let bb_out = state
            .run_test_workflow_inner(test_workflow::RunTestWorkflowRequest {
                task_id: draft.task_id.clone(),
                test_kind: Some("blackbox".into()),
                prompt: Some("执行黑盒接口与启动自检测试".into()),
                target_env_or_url: Some("http://127.0.0.1:18080/health".into()),
                authorized_internal_targets: Some(vec!["127.0.0.1:18080".into()]),
                test_program_and_args: Some(vec![
                    "sh".into(),
                    "-c".into(),
                    "echo blackbox-ok && exit 0".into(),
                ]),
                ..Default::default()
            })
            .await
            .expect("blackbox test should succeed without repo or PAT");
        assert_eq!(bb_out.test.stage, "blackbox_completed");
        assert!(!bb_out.session.has_local_code);
        assert!(!proj_dir.project_dir.join("repos/main").exists());
        assert!(!bb_out.test.uncovered_items.is_empty());
        assert!(bb_out.artifacts.iter().any(|b| b.kind == "test_report"));

        // 3. Whitebox test without PAT fails closed BEFORE cloning.
        let wb_no_pat = state
            .run_test_workflow_inner(test_workflow::RunTestWorkflowRequest {
                task_id: draft.task_id.clone(),
                test_kind: Some("whitebox".into()),
                confirm_d05_checkout_switch: Some(true),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(wb_no_pat.contains("PAT"));

        // 4. Configure PAT; whitebox without explicit D05 confirmation prompts without cloning.
        state
            .set_gitlab_token_inner("gitlab-local", pat_secret.to_string())
            .unwrap();
        let prompt_out = state
            .run_test_workflow_inner(test_workflow::RunTestWorkflowRequest {
                task_id: draft.task_id.clone(),
                test_kind: Some("whitebox".into()),
                confirm_d05_checkout_switch: Some(false),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(prompt_out.test.stage, "awaiting_d05_checkout_switch");
        assert!(!proj_dir.project_dir.join("repos/main").exists());

        // 5. Confirm D05 temporary Dev checkout switch -> returns to Test WITHOUT capability expansion.
        let wb_out = state
            .run_test_workflow_inner(test_workflow::RunTestWorkflowRequest {
                task_id: draft.task_id.clone(),
                test_kind: Some("whitebox".into()),
                prompt: Some("确认 D05 取码并跑白盒单测".into()),
                confirm_d05_checkout_switch: Some(true),
                test_program_and_args: Some(vec![
                    "sh".into(),
                    "-c".into(),
                    "test -f README.md && echo whitebox-passed".into(),
                ]),
                ..Default::default()
            })
            .await
            .expect("whitebox test after D05 switch should succeed");
        assert_eq!(wb_out.test.stage, "whitebox_completed");
        assert!(wb_out.test.d05_switched_to_dev);
        assert!(wb_out.test.d05_returned_to_test);
        assert!(wb_out.test.d05_checkout_grant_id.is_some());
        assert!(wb_out.session.has_local_code);
        assert!(proj_dir.project_dir.join("repos/main").exists());
        let last_rec = wb_out.test.test_results.last().unwrap();
        assert_eq!(last_rec.test_kind, "whitebox");
        assert_eq!(last_rec.exit_code, Some(0));
        assert!(last_rec.passed);
        assert_eq!(
            last_rec.verified_commit_sha.as_deref(),
            Some(init_sha.as_str())
        );
        assert!(last_rec.worktree_path.is_some());

        // Verify capability boundary in Test mode: `repository.write` and `environment.deploy` are NEVER granted!
        let test_run_id = &wb_out.test.runs.last().unwrap().run_id;
        let write_eval = state
            .approval
            .evaluate_run_action(
                test_run_id,
                &rj_approval::ApprovalAction::ManagedToolCall {
                    slot_name: "rj-git".into(),
                    tool_name: "git_commit".into(),
                    required_capability: Some("repository.write".into()),
                    is_write: true,
                    is_network: false,
                    target_path: None,
                    is_external_send: false,
                    is_deploy: false,
                    is_repo_write: true,
                    is_computer_use_write: false,
                },
            )
            .unwrap();
        assert_eq!(
            write_eval.decision,
            rj_approval::ApprovalDecisionKind::Deny,
            "Test mode MUST NOT expand into repository.write after D05 return"
        );
        let deploy_eval = state
            .approval
            .evaluate_run_action(
                test_run_id,
                &rj_approval::ApprovalAction::EnvironmentDeploy {
                    target: "prod:v1".into(),
                },
            )
            .unwrap();
        assert_eq!(
            deploy_eval.decision,
            rj_approval::ApprovalDecisionKind::Deny,
            "Test mode MUST NOT possess environment.deploy"
        );
        assert!(!auth_seen.lock().unwrap().is_empty());

        let _ = git_shutdown.send(());
        let _ = cloud_shutdown.send(());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn step24_a08_d10_ops_dual_layer_blocks_approval_ticket_and_outcome_unknown_recovery() {
        let root = std::env::temp_dir().join(format!("rj-step24-ops-{}", Uuid::new_v4().simple()));
        let ws_dir = root.join("workspace");
        let (cloud_addr, _cloud_seq, cloud_shutdown) = start_step23_mock_cloud().await;
        let fake_cli = FakeCliTestEnv::start().await;

        let state = AppState::with_credential_store_and_deploy_connector_for_test(Arc::new(
            rj_managed_git::MemoryCredentialStore::new(),
        ))
        .unwrap();
        state.set_test_cli_search_path(Some(&fake_cli.bin_dir));
        state.set_test_skip_codex_prewarm(true);
        {
            let mut up = state.upstream_model_url_override.write().unwrap();
            *up = Some(fake_cli.upstream_model_url.clone());
        }
        state
            .auth
            .set_cloud_base_url(format!("http://{cloud_addr}"))
            .unwrap();

        // First authorize WITHOUT `environment.deploy` so we verify read-only Ops diagnostics works without deploy perm.
        let mut ident_ro = sample_identity("acc-ops-24");
        ident_ro.capabilities = vec!["knowledge.read".into(), "knowledge.search".into()];
        state
            .auth
            .set_test_session(ident_ro, sample_tokens())
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-ops-24".into(),
                name: "Ops Project 24".into(),
                capabilities: vec![
                    "knowledge.read".into(),
                    "knowledge.search".into(),
                    "repository.checkout".into(),
                ],
                approval_mode_ceiling: "full_access".into(),
                external_network_enabled: false,
                gitlab_instance_id: None,
                canonical_repo_https_url: None,
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        let proj_dir = state.open_authorized_project_inner("proj-ops-24").unwrap();

        let ops_sess = state
            .create_task_session_inner(TaskMode::Ops, None)
            .unwrap();
        assert!(!proj_dir.project_dir.join("repos/main").exists());

        // 1. D10: Attempting local shell troubleshooting (ssh/kubectl) MUST be rejected.
        let d10_err = state
            .run_ops_workflow_inner(ops_workflow::RunOpsWorkflowRequest {
                task_id: ops_sess.task_id.clone(),
                attempt_local_shell_troubleshooting: Some(true),
                local_shell_command: Some("kubectl logs -f pod/api".into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(d10_err.contains("D10"));

        // 2. 06 §8 Dual-layer rules: Hermes & research-class delegation blocked.
        let hermes_delegate_err = state
            .run_ops_workflow_inner(ops_workflow::RunOpsWorkflowRequest {
                task_id: ops_sess.task_id.clone(),
                delegate_cli: Some(CliEngine::Hermes),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(hermes_delegate_err.contains("Hermes"));

        let research_delegate_err = state
            .run_ops_workflow_inner(ops_workflow::RunOpsWorkflowRequest {
                task_id: ops_sess.task_id.clone(),
                delegate_role_id: Some("r-researcher".into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(research_delegate_err.contains("调研类角色"));

        // Verify tampered session JSON putting Hermes / research role in Ops is also caught at execution.
        {
            let mut sessions = state.task_sessions.write().unwrap();
            let s = sessions.get_mut(&ops_sess.task_id).unwrap();
            s.mode_config_session.current_assignments[0].cli = CliEngine::Hermes;
        }
        let tampered_err = state
            .run_ops_workflow_inner(ops_workflow::RunOpsWorkflowRequest {
                task_id: ops_sess.task_id.clone(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(tampered_err.contains("Hermes"));
        {
            let mut sessions = state.task_sessions.write().unwrap();
            let s = sessions.get_mut(&ops_sess.task_id).unwrap();
            s.mode_config_session.current_assignments[0].cli = CliEngine::Codex;
        }

        // 3. Read-only diagnostics (`rj-ci-deploy.read_logs`) works WITHOUT `environment.deploy` and without cloning!
        let diag_out = state
            .run_ops_workflow_inner(ops_workflow::RunOpsWorkflowRequest {
                task_id: ops_sess.task_id.clone(),
                environment: Some("staging".into()),
                service: Some("orders-api".into()),
                ..Default::default()
            })
            .await
            .expect("ops read-only diagnostics should succeed without environment.deploy");
        assert!(!diag_out.ops.diagnostic_logs.is_empty());
        assert!(!proj_dir.project_dir.join("repos/main").exists());

        // Creating a deploy approval ticket WITHOUT `environment.deploy` must be rejected.
        let no_deploy_cap_err = state
            .request_ops_deploy_approval_inner(ops_workflow::RequestOpsDeployApprovalRequest {
                task_id: ops_sess.task_id.clone(),
                environment: "staging".into(),
                release_version: "v2.4.0".into(),
                rollback_plan: "rollback to v2.3.9".into(),
                verification_criteria: "200 /health".into(),
                idempotency_key: Some("idem-step24-1".into()),
                delegate_role_id: None,
                delegate_cli: None,
            })
            .await
            .unwrap_err();
        assert!(no_deploy_cap_err.contains("environment.deploy"));

        // 4. Grant `environment.deploy` + switch approval mode to FullAccess:
        //    Deployment STILL requires structured ticket & single-use HumanActionConfirmation!
        let mut ident_rw = sample_identity("acc-ops-24");
        ident_rw.capabilities = vec![
            "knowledge.read".into(),
            "knowledge.search".into(),
            "environment.deploy".into(),
        ];
        state
            .auth
            .set_test_session(ident_rw, sample_tokens())
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            guard[0].capabilities.push("environment.deploy".into());
        }
        state.open_authorized_project_inner("proj-ops-24").unwrap();
        state
            .switch_task_approval_mode_inner(&ops_sess.task_id, ApprovalMode::FullAccess)
            .unwrap();

        let with_ticket = state
            .request_ops_deploy_approval_inner(ops_workflow::RequestOpsDeployApprovalRequest {
                task_id: ops_sess.task_id.clone(),
                environment: "staging".into(),
                release_version: "v2.4.0".into(),
                rollback_plan: "rollback to v2.3.9".into(),
                verification_criteria: "200 /health".into(),
                idempotency_key: Some("idem-step24-1".into()),
                delegate_role_id: None,
                delegate_cli: None,
            })
            .await
            .expect("deploy approval ticket should be created");
        let ticket = with_ticket
            .workflow
            .as_ref()
            .unwrap()
            .ops
            .as_ref()
            .unwrap()
            .approval_tickets
            .last()
            .unwrap()
            .clone();
        assert_eq!(ticket.status, "pending");

        // 5. Simulate timeout -> OutcomeUnknown + persistent write lock in state.db & session.json.
        state
            .deploy_connector
            .as_ref()
            .unwrap()
            .simulate_next_timeout(
                "idem-step24-1",
                rj_tool_broker::RemoteDeployState::DeployedActive,
            );
        let unknown_view = state
            .confirm_and_execute_ops_deploy_inner(ops_workflow::ConfirmOpsDeployRequest {
                task_id: ops_sess.task_id.clone(),
                ticket_id: ticket.ticket_id.clone(),
                confirmation_id: ticket.confirmation_id.clone(),
                approved: true,
            })
            .expect("timeout should transition cleanly to outcome_unknown");
        assert_eq!(unknown_view.state, "outcome_unknown");
        assert!(unknown_view.write_lock_held);

        // Single-use confirmation cannot be replayed.
        let replay_err = state
            .confirm_and_execute_ops_deploy_inner(ops_workflow::ConfirmOpsDeployRequest {
                task_id: ops_sess.task_id.clone(),
                ticket_id: ticket.ticket_id.clone(),
                confirmation_id: ticket.confirmation_id.clone(),
                approved: true,
            })
            .unwrap_err();
        assert!(!replay_err.is_empty());

        // Direct ops execution & new deploy tickets are blocked while write lock is held.
        let retry_blocked = state
            .run_ops_workflow_inner(ops_workflow::RunOpsWorkflowRequest {
                task_id: ops_sess.task_id.clone(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(retry_blocked.contains("outcome_unknown") || retry_blocked.contains("写锁"));

        // Resolving WITHOUT querying deploy status first is blocked.
        let resolve_early_err = state
            .resolve_ops_outcome_unknown_inner(ops_workflow::ResolveOpsOutcomeUnknownRequest {
                task_id: ops_sess.task_id.clone(),
                resolution: "confirm_deployed".into(),
                reason: "guess".into(),
            })
            .unwrap_err();
        assert!(resolve_early_err.contains("query_deploy_status"));

        // Check remote deploy status BEFORE simulated crash (sees DeployedActive on live connector).
        let checked_view = state
            .check_ops_deploy_status_inner(ops_workflow::CheckOpsDeployStatusRequest {
                task_id: ops_sess.task_id.clone(),
                ticket_id: Some(ticket.ticket_id.clone()),
            })
            .unwrap();
        assert_eq!(
            checked_view
                .workflow
                .as_ref()
                .unwrap()
                .ops
                .as_ref()
                .unwrap()
                .last_status_check
                .as_ref()
                .unwrap()
                .remote_state,
            "deployed_active"
        );

        // 6. Simulate crash recovery on fresh AppState -> state.db syncs `outcome_unknown` + write_lock_held.
        let recovered_state = AppState::with_credential_store_and_deploy_connector_for_test(
            Arc::new(rj_managed_git::MemoryCredentialStore::new()),
        )
        .unwrap();
        recovered_state
            .auth
            .set_cloud_base_url(format!("http://{cloud_addr}"))
            .unwrap();
        let mut ident_rec = sample_identity("acc-ops-24");
        ident_rec.capabilities = vec![
            "knowledge.read".into(),
            "knowledge.search".into(),
            "environment.deploy".into(),
        ];
        recovered_state
            .auth
            .set_test_session(ident_rec, sample_tokens())
            .unwrap();
        {
            let mut guard = recovered_state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-ops-24".into(),
                name: "Ops Project 24".into(),
                capabilities: vec![
                    "knowledge.read".into(),
                    "knowledge.search".into(),
                    "environment.deploy".into(),
                ],
                approval_mode_ceiling: "full_access".into(),
                external_network_enabled: false,
                gitlab_instance_id: None,
                canonical_repo_https_url: None,
            }];
        }
        recovered_state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        recovered_state
            .open_authorized_project_inner("proj-ops-24")
            .unwrap();
        let recovered_list = recovered_state
            .list_task_sessions_inner(Some("proj-ops-24"))
            .unwrap();
        let rec_sess = recovered_list
            .iter()
            .find(|s| s.task_id == ops_sess.task_id)
            .unwrap();
        assert_eq!(rec_sess.state, "outcome_unknown");
        assert!(rec_sess.write_lock_held);

        // Test manual write-lock release (01 §8) on `recovered_state`.
        let manual_rel_view = recovered_state
            .manual_release_ops_write_lock_inner(ops_workflow::ManualReleaseOpsWriteLockRequest {
                task_id: ops_sess.task_id.clone(),
                reason: "值班人员手动解除写锁以便查看日志".into(),
            })
            .unwrap();
        assert_eq!(manual_rel_view.state, "outcome_unknown");
        assert!(!manual_rel_view.write_lock_held);
        assert_eq!(
            manual_rel_view
                .workflow
                .as_ref()
                .unwrap()
                .ops
                .as_ref()
                .unwrap()
                .stop_outcome_note
                .as_deref(),
            Some("停止未确认（已手动释放）")
        );

        // Contradicting resolution ("confirm_not_deployed_or_rolled_back" when remote is deployed_active) is rejected.
        let mismatch_err = recovered_state
            .resolve_ops_outcome_unknown_inner(ops_workflow::ResolveOpsOutcomeUnknownRequest {
                task_id: ops_sess.task_id.clone(),
                resolution: "confirm_not_deployed_or_rolled_back".into(),
                reason: "mismatch check".into(),
            })
            .unwrap_err();
        assert!(mismatch_err.contains("deployed_active"));

        // Finally resolve `outcome_unknown` cleanly based on checked status.
        let resolved_view = recovered_state
            .resolve_ops_outcome_unknown_inner(ops_workflow::ResolveOpsOutcomeUnknownRequest {
                task_id: ops_sess.task_id.clone(),
                resolution: "confirm_deployed".into(),
                reason: "query_deploy_status 已确认 v2.4.0 在线".into(),
            })
            .unwrap();
        assert_eq!(resolved_view.state, "succeeded");
        assert!(!resolved_view.write_lock_held);

        let _ = cloud_shutdown.send(());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn step25_a16_custom_orchestration_template_parallel_blind_review_rework_cap_and_no_deploy(
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let root = std::env::temp_dir().join(format!(
            "rjdesktop-step25-a16-{}",
            &Uuid::new_v4().simple().to_string()[..8]
        ));
        let ws_dir = root.join("ws");
        std::fs::create_dir_all(&ws_dir).unwrap();

        // Mock Cloud Server enforcing A16 `/desktop/v1/runs/authorize` rules.
        let cloud_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cloud_addr = cloud_listener.local_addr().unwrap();
        let seen_authorize_bodies =
            Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let seen_c = seen_authorize_bodies.clone();
        let (cloud_shutdown, mut cloud_rx) = tokio::sync::oneshot::channel::<()>();

        tokio::spawn(async move {
            let mut run_seq = 0u32;
            loop {
                tokio::select! {
                    _ = &mut cloud_rx => break,
                    Ok((mut sock, _)) = cloud_listener.accept() => {
                        let seen_req = seen_c.clone();
                        run_seq += 1;
                        let seq = run_seq;
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 8192];
                            let n = sock.read(&mut buf).await.unwrap_or(0);
                            let req = String::from_utf8_lossy(&buf[..n]).to_string();
                            let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("");
                            let (status_line, body) = if req.contains("/desktop/v1/runs/authorize") {
                                let val: serde_json::Value = serde_json::from_str(body_str).unwrap_or(json!({}));
                                seen_req.lock().unwrap().push(val.clone());
                                let cli = val.get("cli").and_then(|v| v.as_str()).unwrap_or("");
                                let mode = val.get("mode").and_then(|v| v.as_str()).unwrap_or("");
                                let tpl = val.get("workflow_template_version_id").and_then(|v| v.as_str());
                                let req_caps: Vec<String> = val
                                    .get("requested_capabilities")
                                    .and_then(|v| v.as_array())
                                    .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                                    .unwrap_or_default();
                                if mode == "custom" && req_caps.iter().any(|c| c == "environment.deploy") {
                                    ("403 Forbidden", json!({ "detail": "custom_mode_deploy_forbidden" }).to_string())
                                } else if tpl == Some("wtv-revoked-0") {
                                    ("403 Forbidden", json!({ "detail": "workflow_template_invalid_or_revoked" }).to_string())
                                } else {
                                    let mut granted = vec!["knowledge.read", "knowledge.search", "model.invoke"];
                                    if cli != "hermes" {
                                        granted.push("repository.checkout");
                                    }
                                    ("200 OK", json!({
                                        "run_id": format!("run-cust-25-{seq}"),
                                        "run_inference_token": format!("tok-cust-{seq}"),
                                        "expires_at": "2099-01-01T00:00:00Z",
                                        "catalog_revision": "cat-rev-25",
                                        "policy_revision": "pol-rev-25",
                                        "granted_capabilities": granted,
                                    }).to_string())
                                }
                            } else if req.contains("/desktop/v1/knowledge/search") {
                                ("200 OK", json!({
                                    "knowledge_snapshot_id": "ks-cust-25",
                                    "hits": [
                                        {
                                            "evidence_id": "ev-cust-1",
                                            "title": "政企标书资质规范",
                                            "summary": "所有资质引用必须附带真实编号",
                                            "source_type": "document"
                                        }
                                    ]
                                }).to_string())
                            } else {
                                ("200 OK", json!({}).to_string())
                            };
                            let resp = format!(
                                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                        });
                    }
                }
            }
        });

        let fake_cli = FakeCliTestEnv::start().await;
        fake_cli.set_behavior(&FakeCliBehavior {
            custom_always_reject: true,
            ..Default::default()
        });
        let state =
            AppState::with_credential_store(Arc::new(rj_managed_git::MemoryCredentialStore::new()))
                .unwrap();
        state.set_test_cli_search_path(Some(&fake_cli.bin_dir));
        state.set_test_skip_codex_prewarm(true);
        {
            let mut up = state.upstream_model_url_override.write().unwrap();
            *up = Some(fake_cli.upstream_model_url.clone());
        }
        state
            .auth
            .set_cloud_base_url(format!("http://{cloud_addr}"))
            .unwrap();
        let mut ident = sample_identity("acc-cust-25");
        ident.capabilities = vec![
            "knowledge.read".into(),
            "knowledge.search".into(),
            "repository.checkout".into(),
            "repository.write".into(),
            "environment.deploy".into(),
        ];
        state.auth.set_test_session(ident, sample_tokens()).unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-cust-25".into(),
                name: "Custom Project 25".into(),
                capabilities: vec![
                    "knowledge.read".into(),
                    "knowledge.search".into(),
                    "repository.checkout".into(),
                    "repository.write".into(),
                    "environment.deploy".into(),
                ],
                approval_mode_ceiling: "full_access".into(),
                external_network_enabled: true,
                gitlab_instance_id: None,
                canonical_repo_https_url: None,
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        state.open_authorized_project_inner("proj-cust-25").unwrap();

        // 1. Apply workflow template #1 ("wt-bid-mutual-review") -> RoleStep -> BlindReview -> UserConfirm.
        let templates = state.list_workflow_templates_inner();
        assert_eq!(templates.len(), 2);
        let sess1 = state
            .create_task_session_inner(TaskMode::Custom, None)
            .unwrap();
        let with_tpl = state
            .apply_workflow_template_inner(custom_workflow::ApplyWorkflowTemplateRequest {
                task_id: sess1.task_id.clone(),
                template_id: "wt-bid-mutual-review".into(),
            })
            .unwrap();
        let custom1 = with_tpl.workflow.as_ref().unwrap().custom.as_ref().unwrap();
        assert_eq!(
            custom1.plan.workflow_template_version_id.as_deref(),
            Some("wtv-bid-mutual-review-1.0.0")
        );
        assert!(custom1.no_source_enforced);
        assert!(!custom1.same_model_notices.is_empty());
        assert_eq!(custom1.plan.effective_max_auto_rework, 2);

        // Execute with live CLI reviewer returning changes_requested -> MUST stop at rework cap (2) and pause in WaitingUser!
        let capped_out = state
            .run_custom_workflow_inner(custom_workflow::RunCustomWorkflowRequest {
                task_id: sess1.task_id.clone(),
                prompt: Some("起草某政务平台投标响应文档".into()),
            })
            .await
            .expect("custom workflow should pause cleanly when hitting rework cap");
        assert_eq!(capped_out.custom.stage, "rework_limit_reached");
        assert_eq!(capped_out.session.state, "waiting_user");
        assert_eq!(capped_out.custom.current_rework_round, 2);
        assert_eq!(
            capped_out.custom.pending_user_confirm_node_id.as_deref(),
            Some("node-review")
        );

        // Verify `runs/authorize` received `workflow_template_version_id` & NEVER received `environment.deploy`.
        {
            let calls = seen_authorize_bodies.lock().unwrap();
            assert!(!calls.is_empty());
            for c in calls.iter() {
                assert_eq!(
                    c.get("workflow_template_version_id")
                        .and_then(|v| v.as_str()),
                    Some("wtv-bid-mutual-review-1.0.0")
                );
                let caps = c
                    .get("requested_capabilities")
                    .and_then(|v| v.as_array())
                    .unwrap();
                assert!(!caps
                    .iter()
                    .any(|x| x.as_str() == Some("environment.deploy")));
            }
        }

        // User adjudicates `rework_limit_reached` -> resumes remaining `UserConfirm` node -> user approves!
        let after_adj_review = state
            .adjudicate_custom_node_inner(custom_workflow::AdjudicateCustomNodeRequest {
                task_id: sess1.task_id.clone(),
                node_id: "node-review".into(),
                decision: "approve_continue".into(),
                note: "确认采用 v3 标书草稿，进入最终确认".into(),
            })
            .await
            .unwrap();
        assert_eq!(after_adj_review.custom.stage, "user_adjudication");
        assert_eq!(
            after_adj_review
                .custom
                .pending_user_confirm_node_id
                .as_deref(),
            Some("node-confirm")
        );

        let final_out = state
            .adjudicate_custom_node_inner(custom_workflow::AdjudicateCustomNodeRequest {
                task_id: sess1.task_id.clone(),
                node_id: "node-confirm".into(),
                decision: "approve_continue".into(),
                note: "确认交付".into(),
            })
            .await
            .unwrap();
        assert_eq!(final_out.custom.stage, "ready_for_acceptance");
        assert!(final_out.custom.pending_user_confirm_node_id.is_none());

        // 2. Test ParallelGroup template (`wt-market-parallel-synth`).
        let sess2 = state
            .create_task_session_inner(TaskMode::Custom, None)
            .unwrap();
        state
            .apply_workflow_template_inner(custom_workflow::ApplyWorkflowTemplateRequest {
                task_id: sess2.task_id.clone(),
                template_id: "wt-market-parallel-synth".into(),
            })
            .unwrap();
        let par_out = state
            .run_custom_workflow_inner(custom_workflow::RunCustomWorkflowRequest {
                task_id: sess2.task_id.clone(),
                prompt: Some("并行完成市场调研与技术标纲要".into()),
            })
            .await
            .unwrap();
        assert_eq!(par_out.custom.stage, "user_adjudication");
        assert_eq!(par_out.custom.node_traces[0].node_kind, "parallel_group");
        assert_eq!(par_out.custom.node_traces[0].parallel_results.len(), 2);

        // 3. Test form orchestration rejecting direct Builtin role, and capping rework to min(role=1, form=5, sys=2)=1.
        let forked_dev = state
            .fork_role_inner("r-dev", Some("个人定制开发".to_string()))
            .unwrap();
        let mut dev_content = forked_dev.version.content.clone();
        dev_content.workflow.collaboration.max_auto_rework = 1;
        dev_content
            .permissions
            .requested_capabilities
            .insert("environment.deploy".into());
        let saved_dev = state
            .save_personal_role_inner(&forked_dev.definition.role_id, dev_content, "0.2.0")
            .unwrap();

        let sess3 = state
            .create_task_session_inner(TaskMode::Custom, None)
            .unwrap();
        let bad_builtin_err = state
            .save_custom_orchestration_inner(custom_workflow::SaveCustomOrchestrationRequest {
                task_id: sess3.task_id.clone(),
                plan: rj_roles::CustomOrchestrationPlan {
                    participants: vec![rj_roles::CustomParticipantSpec {
                        participant_id: "p-bad".into(),
                        role_id: "r-dev".into(),
                        role_version_id: "rv-dev-1.4.0".into(),
                        role_name: "开发者".into(),
                        role_source: rj_roles::RoleSource::Builtin,
                        cli: CliEngine::OpenCode,
                        model_id: "ark-code-latest".into(),
                        position: rj_roles::CollaborationPosition::Author,
                        is_research_class: false,
                    }],
                    nodes: vec![rj_roles::CustomWorkflowNode::RoleStep {
                        node_id: "n-1".into(),
                        title: "步骤".into(),
                        participant_id: "p-bad".into(),
                        instruction: "测试".into(),
                    }],
                    orchestration_max_auto_rework: 5,
                    ..Default::default()
                },
            })
            .unwrap_err();
        assert!(bad_builtin_err.contains("内置固定模式角色"));

        let saved_form_view = state
            .save_custom_orchestration_inner(custom_workflow::SaveCustomOrchestrationRequest {
                task_id: sess3.task_id.clone(),
                plan: rj_roles::CustomOrchestrationPlan {
                    participants: vec![rj_roles::CustomParticipantSpec {
                        participant_id: "p-dev".into(),
                        role_id: saved_dev.definition.role_id.clone(),
                        role_version_id: saved_dev.version.role_version_id.clone(),
                        role_name: saved_dev.version.content.guidance.name.clone(),
                        role_source: rj_roles::RoleSource::LocalPersonal,
                        cli: CliEngine::OpenCode,
                        model_id: "tampered-model-ignored".into(),
                        position: rj_roles::CollaborationPosition::Author,
                        is_research_class: false,
                    }],
                    nodes: vec![rj_roles::CustomWorkflowNode::RoleStep {
                        node_id: "n-1".into(),
                        title: "自定义单步".into(),
                        participant_id: "p-dev".into(),
                        instruction: "生成架构梳理".into(),
                    }],
                    orchestration_max_auto_rework: 5,
                    ..Default::default()
                },
            })
            .unwrap();
        let saved_cust3 = saved_form_view
            .workflow
            .as_ref()
            .unwrap()
            .custom
            .as_ref()
            .unwrap();
        assert_eq!(saved_cust3.plan.participants[0].model_id, "ark-code-latest");
        assert_eq!(saved_cust3.plan.effective_max_auto_rework, 1);

        let _ = cloud_shutdown.send(());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn p2_81_p2_82_forged_ticket_unlisted_env_connector_failure_and_push_lock_guard() {
        let root =
            std::env::temp_dir().join(format!("rj-p2-81-82-{}", uuid::Uuid::new_v4().simple()));
        let ws_dir = root.join("workspace");
        std::fs::create_dir_all(&ws_dir).unwrap();

        let (cloud_addr, _cloud_seq, cloud_shutdown) = start_step23_mock_cloud().await;
        let state = AppState::with_credential_store_and_deploy_connector_for_test(Arc::new(
            rj_managed_git::MemoryCredentialStore::new(),
        ))
        .unwrap();
        state
            .auth
            .set_cloud_base_url(format!("http://{cloud_addr}"))
            .unwrap();
        let mut ident = sample_identity("acc-p2-82");
        ident.capabilities = vec![
            "knowledge.read".into(),
            "knowledge.search".into(),
            "repository.checkout".into(),
            "repository.write".into(),
            "environment.deploy".into(),
        ];
        state.auth.set_test_session(ident, sample_tokens()).unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-p2-82".into(),
                name: "Ops P2-82".into(),
                capabilities: vec![
                    "knowledge.read".into(),
                    "knowledge.search".into(),
                    "repository.checkout".into(),
                    "repository.write".into(),
                    "environment.deploy".into(),
                ],
                approval_mode_ceiling: "full_access".into(),
                external_network_enabled: false,
                gitlab_instance_id: None,
                canonical_repo_https_url: None,
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        let proj_dir = state.open_authorized_project_inner("proj-p2-82").unwrap();

        // 1. P2-81: Disallowed environment is rejected in both ops diagnostics and deploy approval ticket.
        let ops_sess = state
            .create_task_session_inner(TaskMode::Ops, None)
            .unwrap();
        let bad_diag_env = state
            .run_ops_workflow_inner(ops_workflow::RunOpsWorkflowRequest {
                task_id: ops_sess.task_id.clone(),
                environment: Some("dev-arbitrary".into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(bad_diag_env.contains("白名单"));

        let bad_tkt_env = state
            .request_ops_deploy_approval_inner(ops_workflow::RequestOpsDeployApprovalRequest {
                task_id: ops_sess.task_id.clone(),
                environment: "dev-arbitrary".into(),
                release_version: "v1.0.0".into(),
                rollback_plan: "rb".into(),
                verification_criteria: "200 ok".into(),
                idempotency_key: Some("idem-bad-env-81".into()),
                delegate_role_id: None,
                delegate_cli: None,
            })
            .await
            .unwrap_err();
        assert!(bad_tkt_env.contains("白名单"));

        // 2. P2-81 & P2-82: Valid ticket -> forged ticket_id rejected -> connector error marks ticket `failed` + journal.
        let with_ticket = state
            .request_ops_deploy_approval_inner(ops_workflow::RequestOpsDeployApprovalRequest {
                task_id: ops_sess.task_id.clone(),
                environment: "staging".into(),
                release_version: "v3.1.0".into(),
                rollback_plan: "rollback v3.0.0".into(),
                verification_criteria: "GET /healthz == 200".into(),
                idempotency_key: Some("idem-p2-82-err".into()),
                delegate_role_id: None,
                delegate_cli: None,
            })
            .await
            .unwrap();
        let ticket = with_ticket
            .workflow
            .as_ref()
            .unwrap()
            .ops
            .as_ref()
            .unwrap()
            .approval_tickets
            .last()
            .unwrap()
            .clone();

        let forged_err = state
            .confirm_and_execute_ops_deploy_inner(ops_workflow::ConfirmOpsDeployRequest {
                task_id: ops_sess.task_id.clone(),
                ticket_id: "forged-ticket-id".into(),
                confirmation_id: ticket.confirmation_id.clone(),
                approved: true,
            })
            .unwrap_err();
        assert!(forged_err.contains("未找到部署审批单"));

        state
            .deploy_connector
            .as_ref()
            .unwrap()
            .simulate_next_error("idem-p2-82-err", "502 Bad Gateway from deploy backend");
        let conn_err = state
            .confirm_and_execute_ops_deploy_inner(ops_workflow::ConfirmOpsDeployRequest {
                task_id: ops_sess.task_id.clone(),
                ticket_id: ticket.ticket_id.clone(),
                confirmation_id: ticket.confirmation_id.clone(),
                approved: true,
            })
            .unwrap_err();
        assert!(
            conn_err.contains("502 Bad Gateway"),
            "unexpected conn_err: {conn_err}"
        );
        assert!(
            conn_err.contains("failed"),
            "unexpected conn_err: {conn_err}"
        );

        let sessions_after = state.list_task_sessions_inner(Some("proj-p2-82")).unwrap();
        let ops_after = sessions_after
            .iter()
            .find(|s| s.task_id == ops_sess.task_id)
            .unwrap();
        let ops_wf = ops_after.workflow.as_ref().unwrap().ops.as_ref().unwrap();
        assert_eq!(ops_wf.stage, "deploy_failed");
        assert_eq!(ops_wf.approval_tickets.last().unwrap().status, "failed");
        assert!(ops_after
            .timeline
            .iter()
            .any(|ev| ev.kind == "blocked" && ev.text.contains("请重新发起部署审批单")));

        {
            let j_guard = state.journal_store.read().unwrap();
            let journal = j_guard.as_ref().unwrap();
            let events = journal.read_task_journal(&ops_sess.task_id).unwrap();
            assert!(events.iter().any(|e| e.kind == "ops_deploy_failed"));
        }

        // 3. P2-82: `confirm_and_push_dev_checkpoint_inner` refuses execution if `outcome_unknown` write lock exists.
        let dev_sess = state
            .create_task_session_inner(TaskMode::Dev, None)
            .unwrap();
        let dev_state_seed = task_session::DevWorkflowState {
            stage: "awaiting_push_confirmation".into(),
            repo_id: "main".into(),
            repo_dir: proj_dir
                .project_dir
                .join("repos/main")
                .to_string_lossy()
                .into_owned(),
            canonical_repo_https_url: "https://gitlab.example.com/group/repo.git".into(),
            base_ref: "main".into(),
            base_commit_sha: "abc1234".into(),
            dev_worktree_dir: proj_dir
                .project_dir
                .join("worktrees")
                .join(&dev_sess.task_id)
                .join("dev")
                .to_string_lossy()
                .into_owned(),
            integration_branch: format!("rj-dev-{}", dev_sess.task_id),
            pre_integrate_recheck_passed: true,
            pre_integrate_recheck_error: None,
            same_model_notice: None,
            checkpoints: Vec::new(),
            test_results: Vec::new(),
            blind_reviews: Vec::new(),
            divergences: Vec::new(),
            push_state: Some(task_session::DevPushConfirmationState {
                confirmation_id: "conf-p2-82-push".into(),
                action_fingerprint: "fp-p2-82".into(),
                run_id: "run-p2-82-push".into(),
                grant_id: "grant-p2-82".into(),
                remote_https_url: "https://gitlab.example.com/group/repo.git".into(),
                target_ref: "refs/heads/feature/test".into(),
                commit_sha: "abc1234".into(),
                requested_at: chrono::Utc::now().to_rfc3339(),
                status: "pending".into(),
                pushed_at: None,
            }),
            runs: Vec::new(),
        };
        {
            let mut guard = state.task_sessions.write().unwrap();
            let s = guard.get_mut(&dev_sess.task_id).unwrap();
            s.workflow = Some(task_session::TaskWorkflowState {
                dev: Some(dev_state_seed),
                ..Default::default()
            });
        }
        {
            let c_guard = state.coordinator.read().unwrap();
            let coord = c_guard.as_ref().unwrap();
            coord
                .transition_task(&dev_sess.task_id, rj_coordinator::TaskState::Ready, None)
                .unwrap();
            coord
                .start_run_with_id(
                    &dev_sess.task_id,
                    Some("run-p2-82-push"),
                    "rev-1",
                    None,
                    false,
                )
                .unwrap();
            coord
                .stop_task(&dev_sess.task_id, false, "simulated_unknown_before_push")
                .unwrap();
        }
        let push_lock_err = state
            .confirm_and_push_dev_checkpoint_inner(dev_workflow::ConfirmDevPushRequest {
                task_id: dev_sess.task_id.clone(),
                confirmation_id: "conf-p2-82-push".into(),
                approved: true,
            })
            .await
            .unwrap_err();
        assert!(push_lock_err.contains("outcome_unknown") || push_lock_err.contains("写锁"));

        let _ = cloud_shutdown.send(());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn p1_22_missing_cli_on_path_fails_all_six_workflows_with_zero_side_effects() {
        ensure_managed_git_helpers_built();
        let root = std::env::temp_dir().join(format!("rj-p1-22a-{}", Uuid::new_v4().simple()));
        let empty_bin = root.join("empty-bin");
        let ws_dir = root.join("ws");
        std::fs::create_dir_all(&empty_bin).unwrap();
        std::fs::create_dir_all(&ws_dir).unwrap();

        let (cloud_addr, _cloud_seq, cloud_shutdown) = start_step23_mock_cloud().await;
        let state =
            AppState::with_credential_store(Arc::new(rj_managed_git::MemoryCredentialStore::new()))
                .unwrap();
        // Force empty PATH search override without any CLI binaries installed.
        state.set_test_cli_search_path(Some(&empty_bin));
        state
            .auth
            .set_cloud_base_url(format!("http://{cloud_addr}"))
            .unwrap();
        let mut ident = sample_identity("acc-p1-22a");
        ident.capabilities = vec![
            "knowledge.read".into(),
            "knowledge.search".into(),
            "repository.checkout".into(),
            "repository.write".into(),
            "environment.deploy".into(),
            "model.invoke".into(),
        ];
        state.auth.set_test_session(ident, sample_tokens()).unwrap();
        state
            .git_credentials
            .sync_registered_instances(vec![GitLabInstanceRegistration {
                gitlab_instance_id: "gitlab-local".into(),
                canonical_https_host: "127.0.0.1".into(),
                port: 18443,
            }])
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-p1-22a".into(),
                name: "Missing CLI Check".into(),
                capabilities: vec![
                    "knowledge.read".into(),
                    "knowledge.search".into(),
                    "repository.checkout".into(),
                    "repository.write".into(),
                    "environment.deploy".into(),
                    "model.invoke".into(),
                ],
                approval_mode_ceiling: "full_access".into(),
                external_network_enabled: false,
                gitlab_instance_id: Some("gitlab-local".into()),
                canonical_repo_https_url: Some("https://127.0.0.1:18443/rj/demo.git".into()),
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        let proj_dir = state.open_authorized_project_inner("proj-p1-22a").unwrap();
        state
            .set_gitlab_token_inner("gitlab-local", "glpat-missing-cli".into())
            .unwrap();

        let assert_no_task_side_effects = |task_id: &str| {
            let sess = state.get_task_session_inner(task_id).unwrap();
            assert_eq!(
                sess.active_run_id, None,
                "task {task_id} must have no active_run_id"
            );
            if let Some(wf) = &sess.workflow {
                if let Some(r) = &wf.research {
                    assert!(r.runs.is_empty());
                    assert!(r.artifact_id.is_none());
                }
                if let Some(d) = &wf.design {
                    assert!(d.runs.is_empty());
                    assert!(d.business_artifact_id.is_none());
                    assert!(d.architect_artifact_id.is_none());
                }
                if let Some(dev) = &wf.dev {
                    assert!(dev.checkpoints.is_empty());
                    assert!(dev.blind_reviews.is_empty());
                    assert!(dev.test_results.is_empty());
                    assert!(dev.runs.is_empty());
                }
                if let Some(t) = &wf.test {
                    assert!(t.test_results.is_empty());
                    assert!(t.runs.is_empty());
                }
                if let Some(o) = &wf.ops {
                    assert!(o.runs.is_empty());
                    assert!(o.diagnostic_artifact_id.is_none());
                    assert!(o.approval_tickets.is_empty());
                    assert!(o.executions.is_empty());
                }
                if let Some(c) = &wf.custom {
                    assert!(c.runs.is_empty());
                    assert!(c.reviews.is_empty());
                    assert!(c.node_traces.is_empty());
                }
            }
            let bundles: Vec<_> = state
                .list_project_artifacts_inner()
                .unwrap_or_default()
                .into_iter()
                .filter(|b| b.task_id == task_id)
                .collect();
            assert!(
                bundles.is_empty(),
                "task {task_id} must create 0 artifacts when CLI unavailable, found {}",
                bundles.len()
            );
            let c_guard = state.coordinator.read().unwrap();
            let coord = c_guard.as_ref().unwrap();
            assert!(
                coord
                    .store()
                    .list_runs_for_task(task_id)
                    .unwrap()
                    .is_empty(),
                "task {task_id} must register 0 coordinator runs when CLI unavailable"
            );
        };

        // 1. Research (Hermes)
        let s_res = state
            .create_task_session_inner(TaskMode::Research, None)
            .unwrap();
        let err_res = state
            .run_research_workflow_inner(RunResearchWorkflowRequest {
                task_id: s_res.task_id.clone(),
                prompt: Some("调研竞品架构".into()),
                search_query: None,
            })
            .await
            .unwrap_err();
        assert!(err_res.contains("未就绪") || err_res.contains("可执行文件"));
        assert_no_task_side_effects(&s_res.task_id);

        // 2. Design (Hermes + OpenCode)
        let s_des = state
            .create_task_session_inner(TaskMode::Design, None)
            .unwrap();
        let err_des = state
            .run_design_workflow_inner(RunDesignWorkflowRequest {
                task_id: s_des.task_id.clone(),
                prompt: Some("设计方案".into()),
                rework_rounds: None,
            })
            .await
            .unwrap_err();
        assert!(err_des.contains("未就绪") || err_des.contains("可执行文件"));
        assert_no_task_side_effects(&s_des.task_id);

        // 3. Dev (OpenCode + Codex)
        let s_dev = state
            .create_task_session_inner(TaskMode::Dev, None)
            .unwrap();
        let err_dev = state
            .run_dev_workflow_inner(RunDevWorkflowRequest {
                task_id: s_dev.task_id.clone(),
                prompt: Some("开发补丁".into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(err_dev.contains("未就绪") || err_dev.contains("可执行文件"));
        assert_no_task_side_effects(&s_dev.task_id);
        assert!(!proj_dir.project_dir.join("repos/main").exists());
        assert!(!proj_dir.project_dir.join("worktrees").exists());

        // 4. Test (Codex)
        let s_test = state
            .create_task_session_inner(TaskMode::Test, None)
            .unwrap();
        let err_test = state
            .run_test_workflow_inner(test_workflow::RunTestWorkflowRequest {
                task_id: s_test.task_id.clone(),
                prompt: Some("跑黑盒测试".into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(err_test.contains("未就绪") || err_test.contains("可执行文件"));
        assert_no_task_side_effects(&s_test.task_id);

        // 5. Ops (Codex)
        let s_ops = state
            .create_task_session_inner(TaskMode::Ops, None)
            .unwrap();
        let err_ops = state
            .run_ops_workflow_inner(ops_workflow::RunOpsWorkflowRequest {
                task_id: s_ops.task_id.clone(),
                environment: Some("staging".into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(err_ops.contains("未就绪") || err_ops.contains("可执行文件"));
        assert_no_task_side_effects(&s_ops.task_id);

        // 6. Custom Orchestration (Hermes + OpenCode)
        let s_cust = state
            .create_task_session_inner(TaskMode::Custom, None)
            .unwrap();
        state
            .apply_workflow_template_inner(custom_workflow::ApplyWorkflowTemplateRequest {
                task_id: s_cust.task_id.clone(),
                template_id: "wt-bid-mutual-review".into(),
            })
            .unwrap();
        let err_cust = state
            .run_custom_workflow_inner(custom_workflow::RunCustomWorkflowRequest {
                task_id: s_cust.task_id.clone(),
                prompt: Some("起草方案".into()),
            })
            .await
            .unwrap_err();
        assert!(err_cust.contains("未就绪") || err_cust.contains("可执行文件"));
        assert_no_task_side_effects(&s_cust.task_id);

        let _ = cloud_shutdown.send(());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn p1_22_path_lookup_launches_fake_clis_and_uses_live_output() {
        static PATH_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        struct RestorePath(Option<std::ffi::OsString>);
        impl Drop for RestorePath {
            fn drop(&mut self) {
                match self.0.take() {
                    Some(v) => std::env::set_var("PATH", v),
                    None => std::env::remove_var("PATH"),
                }
            }
        }

        let _guard = PATH_LOCK.lock().await;
        let fake_cli = FakeCliTestEnv::start().await;
        let root = std::env::temp_dir().join(format!("rj-p1-22b-{}", Uuid::new_v4().simple()));
        let ws_dir = root.join("ws");
        std::fs::create_dir_all(&ws_dir).unwrap();

        let orig_path = std::env::var_os("PATH");
        let mut paths = vec![fake_cli.bin_dir.clone()];
        if let Some(ref existing) = orig_path {
            paths.extend(std::env::split_paths(existing));
        }
        let joined = std::env::join_paths(paths).unwrap();
        let _restore = RestorePath(orig_path);
        std::env::set_var("PATH", joined);

        let (cloud_addr, _cloud_seq, cloud_shutdown) = start_step23_mock_cloud().await;
        // Note: production AppState::with_credential_store WITHOUT set_test_cli_search_path!
        let state =
            AppState::with_credential_store(Arc::new(rj_managed_git::MemoryCredentialStore::new()))
                .unwrap();
        state.set_test_skip_codex_prewarm(true);
        {
            let mut up = state.upstream_model_url_override.write().unwrap();
            *up = Some(fake_cli.upstream_model_url.clone());
        }
        state
            .auth
            .set_cloud_base_url(format!("http://{cloud_addr}"))
            .unwrap();
        let mut ident = sample_identity("acc-p1-22b");
        ident.capabilities = vec![
            "knowledge.read".into(),
            "knowledge.search".into(),
            "model.invoke".into(),
        ];
        state.auth.set_test_session(ident, sample_tokens()).unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-p1-22b".into(),
                name: "PATH Lookup Check".into(),
                capabilities: vec![
                    "knowledge.read".into(),
                    "knowledge.search".into(),
                    "model.invoke".into(),
                ],
                approval_mode_ceiling: "auto".into(),
                external_network_enabled: false,
                gitlab_instance_id: None,
                canonical_repo_https_url: None,
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        state.open_authorized_project_inner("proj-p1-22b").unwrap();

        // 1. Research via PATH Hermes launcher
        let s_res = state
            .create_task_session_inner(TaskMode::Research, None)
            .unwrap();
        let res_out = state
            .run_research_workflow_inner(RunResearchWorkflowRequest {
                task_id: s_res.task_id.clone(),
                prompt: Some("通过真实 PATH 查找并启动 Hermes".into()),
                search_query: None,
            })
            .await
            .unwrap();
        assert_eq!(res_out.trace.execution_mode, "live_cli");
        assert!(res_out.artifact.versions[0]
            .body_markdown
            .contains("LIVE_HERMES_OUTPUT"));

        // 2. Design via PATH Hermes + OpenCode launchers
        let s_des = state
            .create_task_session_inner(TaskMode::Design, None)
            .unwrap();
        let des_out = state
            .run_design_workflow_inner(RunDesignWorkflowRequest {
                task_id: s_des.task_id.clone(),
                prompt: Some("通过真实 PATH 查找并启动 OpenCode 与 Hermes".into()),
                rework_rounds: Some(0),
            })
            .await
            .unwrap();
        assert!(des_out
            .artifacts
            .iter()
            .any(|b| b.versions[0].body_markdown.contains("LIVE_OPENCODE_OUTPUT")));
        assert!(des_out
            .artifacts
            .iter()
            .any(|b| b.versions[0].body_markdown.contains("LIVE_HERMES_OUTPUT")));

        // 3. Ops via PATH Codex launcher (on unconfigured deploy connector)
        let s_ops = state
            .create_task_session_inner(TaskMode::Ops, None)
            .unwrap();
        let ops_out = state
            .run_ops_workflow_inner(ops_workflow::RunOpsWorkflowRequest {
                task_id: s_ops.task_id.clone(),
                environment: Some("staging".into()),
                prompt: Some("通过真实 PATH 查找并启动 Codex".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(ops_out.artifacts[0].versions[0]
            .body_markdown
            .contains("LIVE_CODEX_OUTPUT"));
        assert!(
            fake_cli
                .llm_requests
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 4
        );

        let _ = cloud_shutdown.send(());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn p1_22_dev_push_gate_rejects_reviews_without_real_completed_run() {
        let root = std::env::temp_dir().join(format!("rj-p1-22c-{}", Uuid::new_v4().simple()));
        let ws_dir = root.join("ws");
        std::fs::create_dir_all(&ws_dir).unwrap();
        let state =
            AppState::with_credential_store(Arc::new(rj_managed_git::MemoryCredentialStore::new()))
                .unwrap();
        let mut ident = sample_identity("acc-p1-22c");
        ident.capabilities = vec![
            "knowledge.read".into(),
            "repository.checkout".into(),
            "repository.write".into(),
        ];
        state.auth.set_test_session(ident, sample_tokens()).unwrap();
        state
            .git_credentials
            .sync_registered_instances(vec![GitLabInstanceRegistration {
                gitlab_instance_id: "gitlab-local".into(),
                canonical_https_host: "127.0.0.1".into(),
                port: 18443,
            }])
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-p1-22c".into(),
                name: "Push Gate Check".into(),
                capabilities: vec![
                    "knowledge.read".into(),
                    "repository.checkout".into(),
                    "repository.write".into(),
                ],
                approval_mode_ceiling: "full_access".into(),
                external_network_enabled: false,
                gitlab_instance_id: Some("gitlab-local".into()),
                canonical_repo_https_url: Some("https://127.0.0.1:18443/rj/demo.git".into()),
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        let proj_dir = state.open_authorized_project_inner("proj-p1-22c").unwrap();
        state
            .set_gitlab_token_inner("gitlab-local", "glpat-gate-test".into())
            .unwrap();

        let make_dev_state = |rev_run_id: &str,
                              rev_model: Option<&str>,
                              exec_mode: &str,
                              include_rev_trace: bool| {
            let mut runs = vec![WorkflowRunTrace {
                run_id: "run-dev-real-1".into(),
                role_id: "r-dev".into(),
                role_name: "开发者".into(),
                cli: CliEngine::OpenCode,
                model_id: "ark-code-latest".into(),
                upstream_resolved_model: Some("doubao-pro-32k".into()),
                catalog_revision: "c1".into(),
                policy_revision: "p1".into(),
                execution_mode: "live_cli".into(),
                hermes_home: None,
                opencode_cwd: None,
                codex_home: None,
                worktree_path: None,
                protected_roots_enforced: 0,
            }];
            if include_rev_trace {
                runs.push(WorkflowRunTrace {
                    run_id: rev_run_id.into(),
                    role_id: "r-reviewer".into(),
                    role_name: "代码审查员".into(),
                    cli: CliEngine::Codex,
                    model_id: "ark-code-latest".into(),
                    upstream_resolved_model: rev_model.map(str::to_string),
                    catalog_revision: "c1".into(),
                    policy_revision: "p1".into(),
                    execution_mode: exec_mode.into(),
                    hermes_home: None,
                    opencode_cwd: None,
                    codex_home: None,
                    worktree_path: None,
                    protected_roots_enforced: 0,
                });
            }
            task_session::DevWorkflowState {
                stage: "ready_for_push_confirmation".into(),
                repo_id: "main".into(),
                repo_dir: proj_dir
                    .project_dir
                    .join("repos/main")
                    .to_string_lossy()
                    .into_owned(),
                canonical_repo_https_url: "https://127.0.0.1:18443/rj/demo.git".into(),
                base_ref: "main".into(),
                base_commit_sha: "abc1234".into(),
                dev_worktree_dir: proj_dir
                    .project_dir
                    .join("wt-dev")
                    .to_string_lossy()
                    .into_owned(),
                integration_branch: "refs/heads/rj-dev-gate".into(),
                pre_integrate_recheck_passed: true,
                pre_integrate_recheck_error: None,
                same_model_notice: None,
                checkpoints: vec![task_session::DevCheckpointRecord {
                    checkpoint_id: "ckpt-1".into(),
                    version: 1,
                    artifact_id: "art-1".into(),
                    artifact_version: 1,
                    base_commit_sha: "abc1234".into(),
                    base_tree_hash: "tree0".into(),
                    head_commit_sha: "def5678".into(),
                    tree_hash: "tree1".into(),
                    diff_sha256: "sha1".into(),
                    changed_files: vec!["a.rs".into()],
                    dev_run_id: "run-dev-real-1".into(),
                    created_at: Utc::now().to_rfc3339(),
                    pre_integrate_recheck_passed: true,
                    pre_integrate_recheck_error: None,
                    integrated_branch_ref: Some("refs/heads/rj-dev-gate".into()),
                }],
                test_results: Vec::new(),
                blind_reviews: vec![task_session::DevBlindReviewRecord {
                    reviewer_role_id: "r-reviewer".into(),
                    reviewer_role_name: "代码审查员".into(),
                    cli: CliEngine::Codex,
                    model_id: "ark-code-latest".into(),
                    upstream_resolved_model: rev_model.map(str::to_string),
                    run_id: rev_run_id.into(),
                    checkpoint_id: "ckpt-1".into(),
                    checkpoint_commit_sha: "def5678".into(),
                    checkpoint_tree_hash: "tree1".into(),
                    blind_round: 1,
                    peer_reviews_excluded: true,
                    status: "approved".into(),
                    summary: "approved".into(),
                    artifact_id: "art-1".into(),
                    artifact_version: 1,
                    review_id: "rev-1".into(),
                    stale: false,
                }],
                divergences: Vec::new(),
                push_state: None,
                runs,
            }
        };

        let synth_marker = concat!("workflow_synthesized_", "without_live_cli");
        for (label, ds) in [
            (
                "empty_run_id",
                make_dev_state("", Some("doubao-pro-32k"), "live_cli", false),
            ),
            (
                "missing_run_trace",
                make_dev_state("run-rev-ghost", Some("doubao-pro-32k"), "live_cli", false),
            ),
            (
                "synthetic_model_marker",
                make_dev_state("run-rev-synth", Some(synth_marker), "live_cli", true),
            ),
            (
                "non_live_execution_mode",
                make_dev_state(
                    "run-rev-nonlive",
                    Some("doubao-pro-32k"),
                    "synthesized",
                    true,
                ),
            ),
        ] {
            let sess = state
                .create_task_session_inner(TaskMode::Dev, None)
                .unwrap();
            {
                let mut guard = state.task_sessions.write().unwrap();
                let s = guard.get_mut(&sess.task_id).unwrap();
                s.workflow = Some(task_session::TaskWorkflowState {
                    dev: Some(ds),
                    ..Default::default()
                });
            }
            let err = state
                .request_dev_push_confirmation_inner(RequestDevPushConfirmationRequest {
                    task_id: sess.task_id.clone(),
                    target_branch: None,
                })
                .await
                .unwrap_err();
            assert!(
                err.contains("推送门禁拒绝放行"),
                "{label}: expected push gate rejection, got: {err}"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn p1_22_unconfigured_deploy_connector_fails_closed_on_confirm_and_status() {
        let root = std::env::temp_dir().join(format!("rj-p1-22d-{}", Uuid::new_v4().simple()));
        let ws_dir = root.join("ws");
        std::fs::create_dir_all(&ws_dir).unwrap();
        let (cloud_addr, _cloud_seq, cloud_shutdown) = start_step23_mock_cloud().await;

        // Production AppState default has NO InMemoryDeployConnector configured.
        let state =
            AppState::with_credential_store(Arc::new(rj_managed_git::MemoryCredentialStore::new()))
                .unwrap();
        assert!(!state.tool_broker.has_deploy_connector());
        state
            .auth
            .set_cloud_base_url(format!("http://{cloud_addr}"))
            .unwrap();
        let mut ident = sample_identity("acc-p1-22d");
        ident.capabilities = vec![
            "knowledge.read".into(),
            "knowledge.search".into(),
            "environment.deploy".into(),
        ];
        state.auth.set_test_session(ident, sample_tokens()).unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-p1-22d".into(),
                name: "Unconfigured Deploy Check".into(),
                capabilities: vec![
                    "knowledge.read".into(),
                    "knowledge.search".into(),
                    "environment.deploy".into(),
                ],
                approval_mode_ceiling: "full_access".into(),
                external_network_enabled: false,
                gitlab_instance_id: None,
                canonical_repo_https_url: None,
            }];
        }
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        state.open_authorized_project_inner("proj-p1-22d").unwrap();

        let ops_sess = state
            .create_task_session_inner(TaskMode::Ops, None)
            .unwrap();
        let with_ticket = state
            .request_ops_deploy_approval_inner(ops_workflow::RequestOpsDeployApprovalRequest {
                task_id: ops_sess.task_id.clone(),
                environment: "staging".into(),
                release_version: "v9.9.9".into(),
                rollback_plan: "rollback v9.9.8".into(),
                verification_criteria: "200 /healthz".into(),
                idempotency_key: Some("idem-unconfigured-deploy".into()),
                delegate_role_id: None,
                delegate_cli: None,
            })
            .await
            .unwrap();
        let ticket = with_ticket
            .workflow
            .as_ref()
            .unwrap()
            .ops
            .as_ref()
            .unwrap()
            .approval_tickets
            .last()
            .unwrap()
            .clone();

        let confirm_err = state
            .confirm_and_execute_ops_deploy_inner(ops_workflow::ConfirmOpsDeployRequest {
                task_id: ops_sess.task_id.clone(),
                ticket_id: ticket.ticket_id.clone(),
                confirmation_id: ticket.confirmation_id.clone(),
                approved: true,
            })
            .unwrap_err();
        assert!(
            confirm_err.contains("未配置真实 CI/CD 部署连接器"),
            "unexpected error: {confirm_err}"
        );

        let after = state.get_task_session_inner(&ops_sess.task_id).unwrap();
        let ops_wf = after.workflow.unwrap().ops.unwrap();
        assert_eq!(ops_wf.approval_tickets.last().unwrap().status, "failed");
        assert_ne!(ops_wf.stage, "deploy_succeeded");
        assert!(ops_wf.executions.iter().all(|e| e.status == "failed"));

        let status_err = state
            .check_ops_deploy_status_inner(ops_workflow::CheckOpsDeployStatusRequest {
                task_id: ops_sess.task_id.clone(),
                ticket_id: Some(ticket.ticket_id),
            })
            .unwrap_err();
        assert!(status_err.contains("未配置真实 CI/CD 部署连接器"));

        let _ = cloud_shutdown.send(());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn p1_22_product_code_contains_no_synthesized_markers_or_placeholder_file() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest_dir
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let synth_needle = concat!("workflow_synthesized_", "without_live_cli");
        let placeholder_needle = concat!("dev_", "implementation.txt");

        let mut files_to_scan = Vec::new();
        for dir in [
            repo_root.join("apps/desktop/src-tauri/src"),
            repo_root.join("crates/tool-broker/src"),
            repo_root.join("crates/agent-adapter/src"),
            repo_root.join("crates/roles/src"),
        ] {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let p = entry.unwrap().path();
                if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                    files_to_scan.push(p);
                }
            }
        }

        for file_path in files_to_scan {
            let src = std::fs::read_to_string(&file_path).unwrap();
            // Strip `#[cfg(test)] mod tests { ... }` / `#[cfg(test)]` blocks cleanly via brace counting.
            let mut non_test_lines = Vec::new();
            let mut in_cfg_test = false;
            let mut pending_cfg_test_item = false;
            let mut brace_depth: i32 = 0;
            for line in src.lines() {
                let trimmed = line.trim();
                if !in_cfg_test {
                    if trimmed.starts_with("#[cfg(test)]") || trimmed.starts_with("#[cfg(any(test")
                    {
                        pending_cfg_test_item = true;
                        continue;
                    }
                    if pending_cfg_test_item {
                        let opens = line.chars().filter(|&c| c == '{').count() as i32;
                        let closes = line.chars().filter(|&c| c == '}').count() as i32;
                        if opens > 0 {
                            in_cfg_test = true;
                            brace_depth = opens - closes;
                            pending_cfg_test_item = false;
                            if brace_depth <= 0 {
                                in_cfg_test = false;
                            }
                            continue;
                        }
                        if trimmed.ends_with(';') {
                            pending_cfg_test_item = false;
                        }
                        continue;
                    }
                    non_test_lines.push(line);
                } else {
                    let opens = line.chars().filter(|&c| c == '{').count() as i32;
                    let closes = line.chars().filter(|&c| c == '}').count() as i32;
                    brace_depth += opens - closes;
                    if brace_depth <= 0 {
                        in_cfg_test = false;
                    }
                }
            }
            let prod_src = non_test_lines.join("\n");
            assert!(
                !prod_src.contains(synth_needle),
                "found synthetic CLI fallback marker in production file {}",
                file_path.display()
            );
            assert!(
                !prod_src.contains(placeholder_needle),
                "found placeholder file literal in production file {}",
                file_path.display()
            );
            assert!(
                !prod_src.contains("InMemoryDeployConnector")
                    || file_path.ends_with("crates/tool-broker/src/deploy.rs")
                    || file_path.ends_with("crates/tool-broker/src/lib.rs"),
                "found InMemoryDeployConnector in non-test production file {}",
                file_path.display()
            );
        }
    }

    #[test]
    fn p1_23_ipc_requests_reject_removed_test_injection_fields() {
        // 1. Research
        let err_res = serde_json::from_str::<RunResearchWorkflowRequest>(
            r#"{"task_id":"t1","cli_binary_override":"/bin/sh"}"#,
        )
        .unwrap_err();
        assert!(err_res.to_string().contains("unknown field"));

        // 2. Design
        for field in [
            r#""simulate_divergence":true"#,
            r#""hermes_binary_override":"/bin/sh""#,
            r#""opencode_binary_override":"/bin/sh""#,
        ] {
            let payload = format!(r#"{{"task_id":"t1",{field}}}"#);
            let err = serde_json::from_str::<RunDesignWorkflowRequest>(&payload).unwrap_err();
            assert!(err.to_string().contains("unknown field"), "{field}: {err}");
        }

        // 3. Dev
        for field in [
            r#""simulated_dev_changes":{"a.txt":"x"}"#,
            r#""simulate_divergence":true"#,
            r#""reviewer1_changes_requested":true"#,
            r#""reviewer2_changes_requested":false"#,
            r#""inject_controlled_point_violation_rel_path":".opencode/evil.json""#,
            r#""opencode_binary_override":"/bin/sh""#,
            r#""codex_binary_override":"/bin/sh""#,
        ] {
            let payload = format!(r#"{{"task_id":"t1",{field}}}"#);
            let err = serde_json::from_str::<RunDevWorkflowRequest>(&payload).unwrap_err();
            assert!(err.to_string().contains("unknown field"), "{field}: {err}");
        }

        // 4. Test (test_program_and_args & cli_override are kept; cli_binary_override rejected)
        let ok_test = serde_json::from_str::<test_workflow::RunTestWorkflowRequest>(
            r#"{"task_id":"t1","test_program_and_args":["echo","ok"],"cli_override":"codex"}"#,
        );
        assert!(ok_test.is_ok());
        let err_test = serde_json::from_str::<test_workflow::RunTestWorkflowRequest>(
            r#"{"task_id":"t1","cli_binary_override":"/bin/sh"}"#,
        )
        .unwrap_err();
        assert!(err_test.to_string().contains("unknown field"));

        // 5. Ops
        let err_ops = serde_json::from_str::<ops_workflow::RunOpsWorkflowRequest>(
            r#"{"task_id":"t1","cli_binary_override":"/bin/sh"}"#,
        )
        .unwrap_err();
        assert!(err_ops.to_string().contains("unknown field"));

        // 6. Custom
        for field in [
            r#""simulate_review_reject_rounds":3"#,
            r#""cli_binary_overrides":{"hermes":"/bin/sh"}"#,
        ] {
            let payload = format!(r#"{{"task_id":"t1",{field}}}"#);
            let err = serde_json::from_str::<custom_workflow::RunCustomWorkflowRequest>(&payload)
                .unwrap_err();
            assert!(err.to_string().contains("unknown field"), "{field}: {err}");
        }
    }

    #[tokio::test]
    async fn p2_86_submit_artifact_review_rejects_removed_fields_and_forces_human_identity() {
        for field in [
            r#""reviewer_type":"agent""#,
            r#""reviewer_id":"agent-spoof""#,
            r#""reviewer_name":"Fake Agent""#,
            r#""cli":"codex""#,
            r#""model_id":"ark-code-latest""#,
        ] {
            let payload = format!(
                r#"{{"artifact_id":"art-1","artifact_version":1,"status":"approved","summary":"ok",{field}}}"#
            );
            let err =
                serde_json::from_str::<SubmitTaskArtifactReviewRequest>(&payload).unwrap_err();
            assert!(err.to_string().contains("unknown field"), "{field}: {err}");
        }

        let valid_req = serde_json::from_str::<SubmitTaskArtifactReviewRequest>(
            r#"{"artifact_id":"art-1","artifact_version":1,"status":"approved","summary":"ok"}"#,
        )
        .expect("valid request without removed fields should deserialize");
        assert_eq!(valid_req.artifact_id, "art-1");

        let addr = spawn_test_cloud_auth_server().await;
        let root = std::env::temp_dir().join(format!("rj-p2-86-{}", Uuid::new_v4().simple()));
        let state =
            AppState::with_credential_store(Arc::new(rj_managed_git::MemoryCredentialStore::new()))
                .unwrap();
        state
            .auth
            .set_cloud_base_url(format!("http://{addr}"))
            .unwrap();
        let identity = sample_identity("acc-p2-86");
        let expected_account_id = identity.account_id.clone();
        let expected_display_name = identity.display_name.clone();
        state
            .auth
            .set_test_session(identity, sample_tokens())
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-p2-86".into(),
                name: "P2-86 Project".into(),
                capabilities: vec![],
                approval_mode_ceiling: "manual".into(),
                external_network_enabled: false,
                gitlab_instance_id: None,
                canonical_repo_https_url: None,
            }];
        }
        state
            .select_workspace_inner(root.to_str().unwrap(), true)
            .unwrap();
        state.open_authorized_project_inner("proj-p2-86").unwrap();

        let draft = state
            .create_task_session_inner(TaskMode::Research, None)
            .unwrap();
        let sent = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft.task_id.clone(),
                    text: "创建测试产物".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(sent.status, "sent");

        let bundle = state
            .create_task_artifact_version_inner(CreateTaskArtifactRequest {
                task_id: draft.task_id,
                artifact_id: None,
                kind: "research_report".into(),
                title: "测试产物".into(),
                summary: "初始版本".into(),
                body_markdown: "# 正文".into(),
                tables: vec![],
                citations: vec![],
                evidence_gaps: vec![],
                input_versions: vec![],
                producer_role_id: None,
            })
            .unwrap();

        let reviewed = state
            .submit_artifact_review_inner(SubmitTaskArtifactReviewRequest {
                artifact_id: bundle.artifact_id,
                artifact_version: 1,
                status: ReviewStatus::Approved,
                findings: vec![],
                summary: "人工审阅通过".into(),
            })
            .unwrap();
        assert_eq!(reviewed.reviews.len(), 1);
        let rev = &reviewed.reviews[0];
        assert_eq!(rev.reviewer_type, "human");
        assert_eq!(rev.reviewer_id, expected_account_id);
        assert_eq!(rev.reviewer_name, expected_display_name);
        assert_eq!(rev.cli, None);
        assert_eq!(rev.model_id, None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn p2_78_408_and_429_with_retry_after_enqueue_outbox_and_p2_80_outbox_failure_aborts_local_records(
    ) {
        use std::sync::atomic::{AtomicU16, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let status_code = Arc::new(AtomicU16::new(408));
        let status_clone = Arc::clone(&status_code);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let code = status_clone.load(Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (status_line, extra_hdr, body) =
                        if req.contains("/desktop/v1/runs/authorize") {
                            (
                                "HTTP/1.1 200 OK",
                                "",
                                json!({
                                    "run_id": "run-p278-1",
                                    "run_inference_token": "mock-run-inference-token",
                                    "expires_at": "2026-12-05T12:00:00Z",
                                    "catalog_revision": "cat-rev-1",
                                    "policy_revision": "pol-rev-1",
                                    "granted_capabilities": ["knowledge.read"]
                                }),
                            )
                        } else {
                            match code {
                                408 => (
                                    "HTTP/1.1 408 Request Timeout",
                                    "",
                                    json!({"detail": "gateway request timeout"}),
                                ),
                                429 => (
                                    "HTTP/1.1 429 Too Many Requests",
                                    "Retry-After: 12\r\n",
                                    json!({"detail": "rate limit exceeded"}),
                                ),
                                _ => (
                                    "HTTP/1.1 503 Service Unavailable",
                                    "",
                                    json!({"detail": "service unavailable"}),
                                ),
                            }
                        };
                    let body_s = body.to_string();
                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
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
        let ws_dir = std::env::temp_dir().join(format!("rj-p278-{}", Uuid::new_v4().simple()));
        state
            .auth
            .set_test_session(sample_identity("acc-p278"), sample_tokens())
            .unwrap();
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-p278".into(),
                name: "P2-78 Project".into(),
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
        state.open_authorized_project_inner("proj-p278").unwrap();

        let draft = state
            .create_task_session_inner(TaskMode::Research, None)
            .unwrap();
        state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft.task_id.clone(),
                    text: "P2-78 & P2-80 联调测试".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                None,
            )
            .await
            .unwrap();
        let bundle = state
            .create_task_artifact_version_inner(CreateTaskArtifactRequest {
                task_id: draft.task_id.clone(),
                artifact_id: None,
                kind: "research_report".into(),
                title: "408/429 重试成果".into(),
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

        // P2-78 (1): 408 Request Timeout -> treated as TransientOffline -> enters Outbox & writes local pending acceptance.
        status_code.store(408, Ordering::SeqCst);
        let acc_408 = state
            .accept_artifact_version_inner(AcceptTaskArtifactRequest {
                artifact_id: bundle.artifact_id.clone(),
                artifact_version: 1,
                actor_type: Some("human".into()),
                decision: AcceptanceDecision::Accepted,
                comment: Some("retry on 408".into()),
            })
            .await
            .unwrap();
        assert_eq!(acc_408.acceptances.len(), 1);
        assert!(!acc_408.acceptances[0].cloud_synced);
        assert_eq!(journal.list_outbox().unwrap().len(), 1);

        // P2-78 (2): 429 Too Many Requests with Retry-After -> enters Outbox & writes local pending share.
        status_code.store(429, Ordering::SeqCst);
        let shr_429 = state
            .share_artifact_version_inner(&bundle.artifact_id, 1)
            .await
            .unwrap();
        assert_eq!(shr_429.shares.len(), 1);
        assert!(!shr_429.shares[0].cloud_synced);
        assert_eq!(journal.list_outbox().unwrap().len(), 2);

        // P2-80: When enqueue_outbox fails on TransientOffline, both accept & share must fail
        // and write NO new local acceptance or share record.
        let bundle2 = state
            .create_task_artifact_version_inner(CreateTaskArtifactRequest {
                task_id: draft.task_id.clone(),
                artifact_id: None,
                kind: "research_report".into(),
                title: "Outbox失败回滚测试".into(),
                summary: "摘要2".into(),
                body_markdown: "正文2".into(),
                tables: vec![],
                citations: vec![],
                evidence_gaps: vec![],
                input_versions: vec![],
                producer_role_id: None,
            })
            .unwrap();
        journal.force_drop_outbox_for_test().unwrap();

        let acc_err = state
            .accept_artifact_version_inner(AcceptTaskArtifactRequest {
                artifact_id: bundle2.artifact_id.clone(),
                artifact_version: 1,
                actor_type: Some("human".into()),
                decision: AcceptanceDecision::Accepted,
                comment: Some("must fail on outbox error".into()),
            })
            .await
            .unwrap_err();
        assert!(acc_err.contains("Outbox"));

        let shr_err = state
            .share_artifact_version_inner(&bundle2.artifact_id, 1)
            .await
            .unwrap_err();
        assert!(shr_err.contains("Outbox"));

        let after_fail = state
            .get_artifact_bundle_inner(&bundle2.artifact_id)
            .unwrap();
        assert!(after_fail.acceptances.is_empty());
        assert!(after_fail.shares.is_empty());

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[tokio::test]
    async fn step29_realtime_mode_config_and_model_catalog_sync_pauses_on_emergency_disable() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let emergency_disabled = Arc::new(AtomicBool::new(false));
        let disabled_flag = Arc::clone(&emergency_disabled);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let is_disabled = disabled_flag.load(Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("/desktop/v1/models") {
                        json!({
                            "catalog_revision": if is_disabled { "cat-rev-2" } else { "cat-rev-1" },
                            "models": [
                                {
                                    "model_id": "ark-code-latest",
                                    "provider_id": "volcengine",
                                    "supports_tool_calling": true,
                                    "context_window": 131072,
                                    "supports_vision": false,
                                    "supports_reasoning": true,
                                    "supports_responses_api": true,
                                    "available": !is_disabled,
                                    "emergency_disabled": is_disabled,
                                    "unavailable_reason": if is_disabled { serde_json::Value::String("emergency disabled".into()) } else { serde_json::Value::Null }
                                },
                                {
                                    "model_id": "ark-code-enterprise",
                                    "provider_id": "volcengine-payg",
                                    "supports_tool_calling": true,
                                    "context_window": 131072,
                                    "supports_vision": true,
                                    "supports_reasoning": true,
                                    "supports_responses_api": true,
                                    "available": true,
                                    "emergency_disabled": false,
                                    "unavailable_reason": null
                                }
                            ]
                        })
                    } else if req.contains("/desktop/v1/mode-config") {
                        json!({
                            "project_id": "proj-s29",
                            "mode_config_revision": "mc-rev-9",
                            "modes": {
                                "research": [{
                                    "role_id": "r-researcher",
                                    "role_version_id": "rv-researcher-1.3.0",
                                    "role_name": "研究员",
                                    "cli": "hermes",
                                    "model_id": "ark-code-latest",
                                    "available": !is_disabled,
                                    "unavailable_reason": if is_disabled { serde_json::Value::String("emergency disabled".into()) } else { serde_json::Value::Null },
                                    "position": "author",
                                    "optional": false
                                }]
                            },
                            "custom_cli_defaults": {
                                "hermes": "ark-code-latest",
                                "opencode": "ark-code-enterprise",
                                "codex": "ark-code-latest"
                            },
                            "diversity_warnings": []
                        })
                    } else if req.contains("/desktop/v1/runs/authorize") {
                        json!({
                            "run_id": "run-s29-1",
                            "run_inference_token": "tok-s29",
                            "expires_at": "2026-12-05T12:00:00Z",
                            "catalog_revision": "cat-rev-1",
                            "policy_revision": "pol-rev-1",
                            "granted_capabilities": ["knowledge.read"]
                        })
                    } else {
                        json!({})
                    };
                    let body_s = body.to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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
        state
            .auth
            .set_test_session(sample_identity("acc-s29"), sample_tokens())
            .unwrap();
        let ws_dir = std::env::temp_dir().join(format!("rj-s29-{}", Uuid::new_v4().simple()));
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-s29".into(),
                name: "Step 29 Sync Project".into(),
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
        state.open_authorized_project_inner("proj-s29").unwrap();

        let (cfg, from_cloud, err) = state
            .sync_mode_config_and_catalog_from_cloud("proj-s29")
            .await;
        assert!(from_cloud, "err: {err:?}");
        assert_eq!(cfg.mode_config_revision, "mc-rev-9");
        assert!(state
            .current_catalog()
            .iter()
            .any(|m| m.model_id == "ark-code-enterprise" && m.provider_id == "volcengine-payg"));

        let draft = state
            .create_task_session_inner(TaskMode::Research, Some(cfg.clone()))
            .unwrap();
        let sent = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft.task_id.clone(),
                    text: "首轮冻结 mc-rev-9".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                Some(cfg),
            )
            .await
            .unwrap();
        assert_eq!(
            sent.session.mode_config_session.frozen_revision.as_deref(),
            Some("mc-rev-9")
        );

        // Now admin emergency-disables ark-code-latest on cloud; desktop syncs and subsequent Run pauses without silently switching to ark-code-enterprise.
        emergency_disabled.store(true, Ordering::SeqCst);
        let (cfg2, _, _) = state
            .sync_mode_config_and_catalog_from_cloud("proj-s29")
            .await;
        let paused = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft.task_id.clone(),
                    text: "模型停用后继续发送".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                Some(cfg2),
            )
            .await
            .unwrap();
        assert_eq!(paused.status, "blocked");
        assert!(
            paused
                .blocking_reasons
                .iter()
                .any(|r| r.contains("紧急停用") || r.contains("ark-code-latest")),
            "unexpected blocking_reasons: {:?}",
            paused.blocking_reasons
        );
        assert!(paused.registered_run_id.is_none());

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[tokio::test]
    #[ignore = "requires live real cloud via RJ_E2E_CLOUD_URL, RJ_CLOUD_CA_CERT, RJ_E2E_KC_USER, RJ_E2E_KC_PASS"]
    async fn step29_desktop_appstate_live_keycloak_and_real_cloud_e2e() {
        use rj_model_broker::{ModelBroker, RunRegistration, UpstreamAuth, WireProtocol};

        let Ok(base_url) = std::env::var("RJ_E2E_CLOUD_URL") else {
            return;
        };
        let ca_cert = std::env::var("RJ_CLOUD_CA_CERT").ok();
        let kc_user = std::env::var("RJ_E2E_KC_USER").expect("RJ_E2E_KC_USER required");
        let kc_pass = std::env::var("RJ_E2E_KC_PASS").expect("RJ_E2E_KC_PASS required");

        let store = Arc::new(rj_managed_git::MemoryCredentialStore::new());
        let state = AppState::with_credential_store(store).unwrap();
        state.auth.set_cloud_base_url(base_url.clone()).unwrap();
        state.set_cloud_ca_cert_inner(ca_cert.clone()).unwrap();

        let diag = state.auth.check_network_diagnostics().await.unwrap();
        assert!(
            diag.issuer.contains("/auth/realms/"),
            "issuer={}",
            diag.issuer
        );

        let pending = state.auth.begin_login().await.unwrap();
        let auth_url = pending.authorize_url.clone();
        let auth_clone = Arc::clone(&state.auth);
        let login_task = tokio::spawn(async move {
            auth_clone
                .complete_login(pending, Duration::from_secs(30))
                .await
        });

        // Simulate browser completing Keycloak login form with test user credentials.
        let browser = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .add_root_certificate(
                reqwest::Certificate::from_pem(
                    &std::fs::read(ca_cert.as_deref().unwrap()).unwrap(),
                )
                .unwrap(),
            )
            .build()
            .unwrap();
        let login_page = browser.get(&auth_url).send().await.unwrap();
        assert_eq!(login_page.status(), 200);
        let cookie_hdr: String = login_page
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|s| s.split(';').next())
            .collect::<Vec<_>>()
            .join("; ");
        let html_body = login_page.text().await.unwrap();
        let action_start = html_body.find("action=\"").expect("form action") + 8;
        let action_end = html_body[action_start..].find('"').unwrap() + action_start;
        let action_url = html_body[action_start..action_end].replace("&amp;", "&");
        let submit_resp = browser
            .post(&action_url)
            .header(reqwest::header::COOKIE, cookie_hdr)
            .form(&[
                ("username", kc_user.as_str()),
                ("password", kc_pass.as_str()),
            ])
            .send()
            .await
            .unwrap();
        assert!(
            submit_resp.status().is_redirection(),
            "status={}",
            submit_resp.status()
        );
        let callback_loc = submit_resp
            .headers()
            .get(reqwest::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let cb_client = reqwest::Client::new();
        let cb_resp = cb_client.get(&callback_loc).send().await.unwrap();
        assert_eq!(cb_resp.status(), 200);

        let identity = login_task.await.unwrap().unwrap();
        assert_eq!(identity.account_id, "acc-demo-1");

        let projects = state.auth.fetch_authorized_projects().await.unwrap();
        assert!(projects.iter().any(|p| p.project_id == "proj-demo-1"));
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = projects;
        }
        let ws_dir = std::env::temp_dir().join(format!("rj-s29-live-{}", Uuid::new_v4().simple()));
        state
            .select_workspace_inner(ws_dir.to_str().unwrap(), true)
            .unwrap();
        state.open_authorized_project_inner("proj-demo-1").unwrap();

        let (mode_cfg, from_cloud, err) = state
            .sync_mode_config_and_catalog_from_cloud("proj-demo-1")
            .await;
        assert!(from_cloud, "err={err:?}");
        assert!(state
            .current_catalog()
            .iter()
            .any(|m| m.model_id == "ark-code-enterprise" && m.provider_id == "volcengine-payg"));

        let draft = state
            .create_task_session_inner(TaskMode::Research, Some(mode_cfg.clone()))
            .unwrap();
        let sent = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft.task_id.clone(),
                    text: "Desktop Rust live Keycloak + Cloud E2E".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                Some(mode_cfg),
            )
            .await
            .unwrap();
        assert_eq!(sent.status, "sent");
        let run_id = sent.registered_run_id.expect("cloud run_id");
        let grant = state
            .run_grants
            .read()
            .unwrap()
            .get(&run_id)
            .cloned()
            .expect("run grant");
        let broker_url = state.ensure_model_broker_started().await.unwrap();
        let test_hop1_secret = format!("brs-live-{}", Uuid::new_v4().simple());
        let broker_run_id = format!("{run_id}-broker");
        state
            .recheck_monitor
            .capture_baseline(
                &broker_run_id,
                rj_run_supervisor::ControlledPointScope {
                    worktree_path: None,
                    cwd: ws_dir.clone(),
                    project_root: None,
                    workspace_root: Some(ws_dir.clone()),
                    isolated_home: ws_dir.clone(),
                    xdg_config_home: None,
                    cli_home: None,
                    managed_allowlist_paths: BTreeSet::new(),
                },
            )
            .unwrap();
        state
            .model_broker
            .register_run(RunRegistration {
                run_id: broker_run_id,
                user_id: identity.user_id,
                project_id: "proj-demo-1".into(),
                mode: "research".into(),
                protocol: WireProtocol::OpenAiChatCompletions,
                catalog_model_id: "ark-code-latest".into(),
                allowed_aliases: BTreeSet::from(["ark-code-latest".to_string()]),
                upstream_model: "ark-code-latest".into(),
                upstream_base_url: state.effective_upstream_model_url(),
                broker_run_secret: test_hop1_secret.clone(),
                upstream_auth: UpstreamAuth::Bearer(grant.run_inference_token.clone()),
                require_first_turn_gate: false,
                budget_token_limit: None,
            })
            .unwrap();

        let broker_http = reqwest::Client::builder().no_proxy().build().unwrap();
        let inf_resp = broker_http
            .post(format!("{broker_url}/v1/chat/completions"))
            .bearer_auth(&test_hop1_secret)
            .json(&json!({
                "model": "ark-code-latest",
                "messages": [{"role": "user", "content": "Reply with OK_DESKTOP_E2E"}],
                "max_tokens": 16
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            inf_resp.status(),
            200,
            "broker -> real cloud failed: {}",
            inf_resp.text().await.unwrap_or_default()
        );

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[tokio::test]
    async fn p1_26_gateway_model_binding_changed_pauses_task_like_emergency_disable() {
        use rj_model_broker::{ModelBroker, RunRegistration, UpstreamAuth, WireProtocol};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Mock cloud gateway that returns 409 model_binding_changed on inference.
        let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = gw_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let body = json!({
                        "detail": "model_binding_changed: run bound to volcengine/ark-code-latest"
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        // Mock cloud control plane for runs/authorize.
        let cp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cp_addr = cp_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = cp_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let body = json!({
                        "run_id": "run-p126-pause",
                        "run_inference_token": "tok-p126",
                        "expires_at": "2026-12-05T12:00:00Z",
                        "catalog_revision": "cat-rev-1",
                        "policy_revision": "pol-rev-1",
                        "granted_capabilities": ["knowledge.read"]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let store = Arc::new(rj_managed_git::MemoryCredentialStore::new());
        let state = AppState::with_credential_store(store).unwrap();
        state
            .auth
            .set_cloud_base_url(format!("http://{cp_addr}"))
            .unwrap();
        state
            .auth
            .set_test_session(sample_identity("acc-p126"), sample_tokens())
            .unwrap();
        let ws_dir = std::env::temp_dir().join(format!("rj-p126-{}", Uuid::new_v4().simple()));
        {
            let mut guard = state.authorized_projects.write().unwrap();
            *guard = vec![AuthorizedProject {
                project_id: "proj-p126".into(),
                name: "P1-26 Pause Project".into(),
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
        state.open_authorized_project_inner("proj-p126").unwrap();

        let cfg = default_mode_config("proj-p126");
        let draft = state
            .create_task_session_inner(TaskMode::Research, Some(cfg.clone()))
            .unwrap();
        let sent = state
            .send_task_message_inner(
                SendTaskMessageRequest {
                    task_id: draft.task_id.clone(),
                    text: "启动后发生供应商切换".into(),
                    target_role_id: None,
                    references: vec![],
                    slash_command: None,
                    confirm_mode_config_update: false,
                    acknowledge_no_vision: false,
                    read_only_diagnosis: false,
                },
                Some(cfg),
            )
            .await
            .unwrap();
        let run_id = sent.registered_run_id.expect("run_id");

        let broker_url = state.ensure_model_broker_started().await.unwrap();
        let hop1_secret = "hop1-p126-secret";
        let _ = state.model_broker.register_run(RunRegistration {
            run_id: run_id.clone(),
            user_id: "user-p126".into(),
            project_id: "proj-p126".into(),
            mode: "research".into(),
            protocol: WireProtocol::OpenAiChatCompletions,
            catalog_model_id: "ark-code-latest".into(),
            allowed_aliases: BTreeSet::from(["ark-code-latest".to_string()]),
            upstream_model: "ark-code-latest".into(),
            upstream_base_url: format!("http://{gw_addr}"),
            broker_run_secret: hop1_secret.into(),
            upstream_auth: UpstreamAuth::Bearer("tok-p126".into()),
            require_first_turn_gate: false,
            budget_token_limit: None,
        });

        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let inf_resp = http
            .post(format!("{broker_url}/v1/chat/completions"))
            .bearer_auth(hop1_secret)
            .json(&json!({"model": "ark-code-latest", "messages": []}))
            .send()
            .await
            .unwrap();
        assert_eq!(inf_resp.status(), 409);
        assert!(state.model_broker.has_model_revoked(&run_id));

        let paused_view = state
            .handle_model_revoked_pause_for_run(&draft.task_id, &run_id)
            .unwrap()
            .expect("should pause task");
        assert_eq!(paused_view.state, "waiting_user");
        assert!(
            paused_view
                .timeline
                .iter()
                .any(|ev| ev.kind == "blocked"
                    && ev.text.contains("模型绑定已变更或被管理员紧急停用"))
        );

        let _ = std::fs::remove_dir_all(&ws_dir);
    }
}
