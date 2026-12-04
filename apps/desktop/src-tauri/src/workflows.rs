//! Step 22 workflows:
//! - Desktop `/desktop/v1/runs/authorize` client integration (P2-74);
//! - Managed runtime preparation (ModelBroker, ToolBroker ControlledKnowledge/Egress/Browser,
//!   HermesAdapter with P2-69 `RunRoleGuards` & P2-75 locked skills, OpenCodeAdapter no-source
//!   read-only contract);
//! - Research mode closed loop (Hermes Researcher -> citations + evidence gaps -> ArtifactVersion);
//! - Design mode closed loop (Business Analyst + Architect Analyst mutual review, 2-round rework cap,
//!   no-source `"需源码核实"` contract, same-model notice, and human divergence adjudication).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use rj_agent_adapter::{
    hermes_protected_write_roots, AgentAdapter, CliEngine, CodexAdapter, HermesAdapter,
    OpenCodeAdapter, PreparedRun,
};
use rj_approval::{ApprovalMode, ApprovalService};
use rj_artifact_store::{
    ArtifactBundleView, ArtifactProducer, ArtifactTable, CreateArtifactVersionInput, EvidenceGap,
    InputArtifactRef, LocalArtifactStore, ReviewFinding, ReviewStatus, SourceCitation,
    SubmitReviewInput,
};
use rj_browser_bridge::{BrowserApprovalMode, BrowserBridgePolicy, BrowserBridgeService};
use rj_coordinator::{PersistentCoordinator, TaskState};
use rj_egress_proxy::{ControlledSearchRequest, EgressProxyService};
use rj_env_runtime::{AccountRuntimePaths, LocalEnvRuntime};
use rj_knowledge::{
    GraphQueryRequest, KnowledgeAuthContext, KnowledgeClient, KnowledgeSearchRequest,
    LocalKnowledgeStore,
};
use rj_managed_git::ManagedGitService;
use rj_model_broker::{
    ModelBroker, ModelBrokerService, RunRegistration, UpstreamAuth, WireProtocol,
};
use rj_roles::{
    convert_role_to_cli_with_locked_skills, LocalRoleStore, LockedSkillRegistry,
    ProjectCapabilityContext, RoleBundle, RoleConvertContext, TaskMode,
};
use rj_run_supervisor::{ControlledPointMonitor, LocalRunSupervisor};
use rj_tool_broker::{
    DeployMcpConfig, KnowledgeMcpConfig, RunSlotPolicyOverride, ToolApprovalMetadata,
    ToolBrokerService,
};
use rj_workspace::{LocalProjectDir, WorkspaceBinding};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::task_session::{
    build_controlled_link_policy, freeze_and_launch_coordinator_run_with_id,
    record_session_journal_event, register_task_run_in_approval_with_cloud_grants,
    DesignDivergenceItem, DesignNoSourceContract, DesignWorkflowState, ResearchWorkflowState,
    StoredTaskSession, TaskParticipantView, TaskWorkflowState, TimelineEvent, WorkflowRunTrace,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunAuthorizationGrant {
    pub run_id: String,
    pub run_inference_token: String,
    pub expires_at: String,
    pub catalog_revision: String,
    pub policy_revision: String,
    pub granted_capabilities: BTreeSet<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RunResearchWorkflowRequest {
    pub task_id: String,
    pub prompt: Option<String>,
    #[serde(default)]
    pub search_query: Option<String>,
    #[serde(default)]
    pub cli_binary_override: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RunDesignWorkflowRequest {
    pub task_id: String,
    pub prompt: Option<String>,
    #[serde(default)]
    pub simulate_divergence: Option<bool>,
    #[serde(default)]
    pub rework_rounds: Option<u32>,
    #[serde(default)]
    pub hermes_binary_override: Option<String>,
    #[serde(default)]
    pub opencode_binary_override: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AdjudicateDesignDivergenceRequest {
    pub task_id: String,
    pub divergence_id: String,
    /// `"adopt_business" | "adopt_architect" | "custom_decision" | "accepted_exception"`
    pub resolution: String,
    pub note: String,
}

#[derive(Clone)]
pub struct PreparedCliRuntime {
    pub run_id: String,
    pub hermes_home: Option<PathBuf>,
    pub opencode_cwd: Option<PathBuf>,
    pub codex_home: Option<PathBuf>,
    pub worktree_path: Option<PathBuf>,
    pub protected_roots_count: usize,
    pub execution_mode: String,
    pub prepared_run: Option<PreparedRun>,
    pub hermes_adapter: Option<Arc<HermesAdapter>>,
    pub opencode_adapter: Option<Arc<OpenCodeAdapter>>,
    pub codex_adapter: Option<Arc<CodexAdapter>>,
}

/// Calls `POST /desktop/v1/runs/authorize` with Bearer auth (P2-74, 06 §5.3, 01 §10).
/// Strictly fail-closed on network error or non-2xx rejection.
#[allow(clippy::too_many_arguments)]
pub async fn authorize_run_with_cloud(
    cloud_base_url: &str,
    bearer_token: &str,
    session: &StoredTaskSession,
    participant: &TaskParticipantView,
    role_bundle: &RoleBundle,
    approval_mode: ApprovalMode,
) -> Result<RunAuthorizationGrant, String> {
    if bearer_token.trim().is_empty() {
        return Err("未获取到有效会话 Bearer 令牌，拒绝请求 runs/authorize".to_string());
    }
    let frozen_rev = session
        .mode_config_session
        .frozen_revision
        .clone()
        .unwrap_or_else(|| session.mode_config_session.latest_revision.clone());

    let requested_caps: Vec<String> = if session.mode == TaskMode::Custom {
        participant
            .effective_capabilities
            .granted_capabilities
            .iter()
            .cloned()
            .collect()
    } else {
        role_bundle
            .version
            .content
            .permissions
            .requested_capabilities
            .iter()
            .cloned()
            .collect()
    };

    let workflow_template_version_id = session
        .workflow
        .as_ref()
        .and_then(|w| w.custom.as_ref())
        .and_then(|c| c.plan.workflow_template_version_id.as_deref());

    let payload = json!({
        "project_id": session.project_id,
        "task_id": session.task_id,
        "mode": session.mode.as_str(),
        "mode_config_revision": frozen_rev,
        "role_version_id": if role_bundle.definition.source == rj_roles::RoleSource::LocalPersonal {
            serde_json::Value::Null
        } else {
            json!(participant.role_version_id)
        },
        "local_role_hash": role_bundle.version.local_role_hash,
        "cli": participant.cli,
        "model_id": participant.model_id,
        "workflow_template_version_id": workflow_template_version_id,
        "approval_mode": approval_mode,
        "is_research_class": participant.effective_capabilities.is_research_class,
        "requested_capabilities": requested_caps,
    });

    let url = format!(
        "{}/desktop/v1/runs/authorize",
        cloud_base_url.trim_end_matches('/')
    );
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .post(&url)
        .bearer_auth(bearer_token)
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("云端 runs/authorize 不可达（失败关闭）：{e}"))?;

    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("读取 runs/authorize 响应失败：{e}"))?;

    if !status.is_success() {
        let detail = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| {
                v.get("detail")
                    .or_else(|| v.get("message"))
                    .and_then(|d| d.as_str())
                    .map(str::to_string)
            })
            .unwrap_or(text);
        return Err(format!(
            "云端 runs/authorize 拒绝签发 Run 令牌（HTTP {}）：{detail}",
            status.as_u16()
        ));
    }

    let val: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("runs/authorize 返回无效 JSON：{e}"))?;
    let run_id = val
        .get("run_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "runs/authorize 响应缺少 run_id".to_string())?
        .to_string();
    let run_inference_token = val
        .get("run_inference_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "runs/authorize 响应缺少 run_inference_token".to_string())?
        .to_string();
    let expires_at = val
        .get("expires_at")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let catalog_revision = val
        .get("catalog_revision")
        .and_then(|v| v.as_str())
        .unwrap_or("cat-rev-1")
        .to_string();
    let policy_revision = val
        .get("policy_revision")
        .and_then(|v| v.as_str())
        .unwrap_or("pol-rev-1")
        .to_string();
    let granted_capabilities: BTreeSet<String> = val
        .get("granted_capabilities")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    Ok(RunAuthorizationGrant {
        run_id,
        run_inference_token,
        expires_at,
        catalog_revision,
        policy_revision,
        granted_capabilities,
    })
}

pub fn load_locked_skills_for_workspace(
    workspace: Option<&WorkspaceBinding>,
    account_id: &str,
) -> LockedSkillRegistry {
    if let Some(wb) = workspace {
        if let Ok(reg) = LockedSkillRegistry::with_workspace_extensions(&wb.root_path, account_id) {
            return reg;
        }
    }
    LockedSkillRegistry::with_builtins()
}

pub fn resolve_mcp_shim_binary() -> PathBuf {
    if let Ok(explicit) = std::env::var("RJ_MCP_SHIM_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return p;
        }
    }
    let bin_name = if cfg!(windows) {
        "rj-mcp-shim.exe"
    } else {
        "rj-mcp-shim"
    };
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().skip(1).take(6) {
            let direct = anc.join(bin_name);
            if direct.is_file() {
                return direct;
            }
            let dbg = anc.join("target/debug").join(bin_name);
            if dbg.is_file() {
                return dbg;
            }
        }
    }
    PathBuf::from(bin_name)
}

pub fn design_opencode_cwd(dir: &LocalProjectDir, task_id: &str) -> PathBuf {
    dir.tasks_dir.join(task_id).join("design").join("opencode")
}

/// Prepares `ModelBroker`, `ToolBroker` slots (`ControlledKnowledge`/`ControlledEgress`/`ControlledBrowser`),
/// `ApprovalService` (`RunRoleGuards` including `hermes_protected_write_roots` per P2-69 and `repos/`
/// read-only guard in Design mode), and `HermesAdapter` / `OpenCodeAdapter` / `CodexAdapter`
/// with locked Skills (P2-75).
#[allow(clippy::too_many_arguments)]
pub async fn prepare_managed_cli_runtime(
    workspace: Option<&WorkspaceBinding>,
    account_id: &str,
    dir: &LocalProjectDir,
    project_ctx: &ProjectCapabilityContext,
    knowledge_auth: &KnowledgeAuthContext,
    session: &StoredTaskSession,
    participant: &TaskParticipantView,
    role_bundle: &RoleBundle,
    grant: &RunAuthorizationGrant,
    approval: &Arc<ApprovalService>,
    supervisor: &Arc<LocalRunSupervisor>,
    recheck_monitor: &Arc<ControlledPointMonitor>,
    model_broker: &Arc<ModelBrokerService>,
    broker_base_url: &str,
    upstream_model_url: &str,
    tool_broker: &Arc<ToolBrokerService>,
    egress_proxy: &Arc<EgressProxyService>,
    _browser_bridge: &Arc<BrowserBridgeService>,
    managed_git: Option<&Arc<ManagedGitService>>,
    worktree_override: Option<&Path>,
    cli_binary_override: Option<PathBuf>,
) -> Result<PreparedCliRuntime, String> {
    let locked_skills = load_locked_skills_for_workspace(workspace, account_id);

    // Determine isolated cwd per mode, worktree, & no-source contract (01 §3, §4, §6).
    let (cwd, worktree_path) = if let Some(wt) = worktree_override {
        fs::create_dir_all(wt).map_err(|e| e.to_string())?;
        (wt.to_path_buf(), Some(wt.to_path_buf()))
    } else if participant.cli == CliEngine::OpenCode && session.mode == TaskMode::Design {
        let d_cwd = design_opencode_cwd(dir, &session.task_id);
        fs::create_dir_all(&d_cwd).map_err(|e| e.to_string())?;
        (d_cwd, None)
    } else {
        let t_cwd = dir.tasks_dir.join(&session.task_id);
        fs::create_dir_all(&t_cwd).map_err(|e| e.to_string())?;
        (t_cwd, None)
    };

    let convert_ctx = RoleConvertContext {
        task_id: session.task_id.clone(),
        run_id: grant.run_id.clone(),
        agent_id: participant.role_id.clone(),
        cwd: cwd.clone(),
        project_root: Some(dir.project_dir.clone()),
        workspace_root: workspace.map(|w| w.root_path.clone()),
        worktree_path: worktree_path.clone(),
        model_catalog_id: participant.model_id.clone(),
        broker_base_url: broker_base_url.to_string(),
        broker_run_secret: format!("brs-{}", &Uuid::new_v4().simple().to_string()[..16]),
        approval_mode: session.approval_mode,
        shim_command_path: resolve_mcp_shim_binary(),
        project: project_ctx.clone(),
        task_mode: session.mode,
        has_local_code: session.has_local_code,
        cli_platform: Default::default(),
        prompt_variables: BTreeMap::from([
            ("项目名".to_string(), dir.name.clone()),
            (
                "知识快照".to_string(),
                session
                    .pinned_knowledge_snapshot_id
                    .clone()
                    .unwrap_or_else(|| "pending".to_string()),
            ),
            ("输入成果".to_string(), session.title.clone()),
        ]),
        cli_binary: cli_binary_override.clone(),
    };

    let mut conv = convert_role_to_cli_with_locked_skills(
        role_bundle,
        participant.cli,
        &convert_ctx,
        &locked_skills,
    )
    .map_err(|e| e.to_string())?;

    // Configure ToolBroker slots (`ControlledKnowledge`, `ControlledDeploy`, `ControlledEgress`, `ControlledBrowser`).
    let mut slot_override: RunSlotPolicyOverride = conv.tool_broker_override.clone();
    // Replace placeholder `rj-codegraph` & `rj-ci-deploy` stdio entries with built-in controlled slots.
    let had_deploy_slot = conv
        .adapter_request
        .mcp_servers
        .iter()
        .any(|m| m.name == "rj-ci-deploy");
    conv.adapter_request
        .mcp_servers
        .retain(|m| m.name != "rj-codegraph" && m.name != "rj-ci-deploy");

    if had_deploy_slot || session.mode == TaskMode::Ops {
        // P2-81: Agent-visible `rj-ci-deploy` MCP slot exposes read-only tools only
        // (`read_logs` and `query_deploy_status`); mutations go exclusively through
        // the desktop approval ticket workflow (`confirm_and_execute_ops_deploy`).
        let _ = (
            conv.effective
                .granted_capabilities
                .contains("environment.deploy"),
            participant.cli != CliEngine::Hermes,
            !conv.effective.is_research_class,
        );
        slot_override.controlled_deploy_slots.push((
            "rj-ci-deploy".into(),
            true,
            DeployMcpConfig {
                project_id: dir.project_id.clone(),
                task_id: session.task_id.clone(),
                allowed_environments: vec!["staging".into(), "production".into()],
                allow_deploy: false,
            },
        ));
        for (tool, meta) in [
            (
                "rj-ci-deploy.read_logs",
                ToolApprovalMetadata {
                    required_capability: Some("knowledge.read".into()),
                    is_write: false,
                    is_network: false,
                    ..Default::default()
                },
            ),
            (
                "rj-ci-deploy.query_deploy_status",
                ToolApprovalMetadata {
                    required_capability: Some("knowledge.read".into()),
                    is_write: false,
                    is_network: false,
                    ..Default::default()
                },
            ),
        ] {
            slot_override
                .tool_approval_metadata
                .insert(tool.into(), meta);
        }
    }

    if knowledge_auth.can_read_knowledge() {
        slot_override.controlled_knowledge_slots.push((
            "rj-knowledge".into(),
            true,
            KnowledgeMcpConfig {
                auth: knowledge_auth.clone(),
                knowledge_cache_dir: dir.knowledge_cache_dir.clone(),
                task_id: Some(session.task_id.clone()),
                pinned_snapshot_id: session.pinned_knowledge_snapshot_id.clone(),
            },
        ));
    }
    if conv.effective.allow_network {
        let egress_pol = build_controlled_link_policy(project_ctx, session.mode);
        slot_override
            .controlled_egress_slots
            .push(("rj-egress".into(), true, egress_pol.clone()));
        if conv.effective.granted_capabilities.contains("browser") {
            let browser_mode = match session.approval_mode {
                ApprovalMode::Manual => BrowserApprovalMode::Manual,
                ApprovalMode::Auto => BrowserApprovalMode::Auto,
                ApprovalMode::FullAccess => BrowserApprovalMode::FullPermission,
            };
            slot_override.controlled_browser_slots.push((
                "rj-browser".into(),
                true,
                BrowserBridgePolicy {
                    egress_policy: egress_pol,
                    ..Default::default()
                },
                browser_mode,
            ));
        }
    }

    let has_mcp_slots = !conv.adapter_request.mcp_servers.is_empty()
        || !slot_override.controlled_knowledge_slots.is_empty()
        || !slot_override.controlled_deploy_slots.is_empty()
        || !slot_override.controlled_egress_slots.is_empty()
        || !slot_override.controlled_browser_slots.is_empty();

    tool_broker.set_run_policy_override(&grant.run_id, slot_override);
    tool_broker.set_run_egress_policy(
        &grant.run_id,
        build_controlled_link_policy(project_ctx, session.mode),
    );

    // Extra forbidden write roots: in Design mode, Test mode without worktree override, or
    // Custom mode without local code, `repos/` is read-only.
    let mut extra_forbidden = Vec::new();
    if session.mode == TaskMode::Design
        || (session.mode == TaskMode::Test && worktree_override.is_none())
        || (session.mode == TaskMode::Custom && !session.has_local_code)
    {
        extra_forbidden.push(dir.project_dir.join("repos"));
    }

    register_task_run_in_approval_with_cloud_grants(
        approval,
        session,
        project_ctx,
        participant,
        &grant.run_id,
        Some(&grant.granted_capabilities),
        &extra_forbidden,
    )?;

    // Register Run in ModelBrokerService with cloud `run_inference_token` (two-hop token contract).
    let protocol = match participant.cli {
        CliEngine::Codex => WireProtocol::OpenAiResponses,
        CliEngine::OpenCode | CliEngine::Hermes => WireProtocol::OpenAiChatCompletions,
    };
    model_broker
        .register_run(RunRegistration {
            run_id: grant.run_id.clone(),
            user_id: account_id.to_string(),
            project_id: dir.project_id.clone(),
            mode: session.mode.as_str().to_string(),
            protocol,
            catalog_model_id: participant.model_id.clone(),
            allowed_aliases: BTreeSet::from([participant.model_id.clone()]),
            upstream_model: participant.model_id.clone(),
            upstream_base_url: upstream_model_url.to_string(),
            broker_run_secret: convert_ctx.broker_run_secret.clone(),
            upstream_auth: UpstreamAuth::Bearer(grant.run_inference_token.clone()),
            require_first_turn_gate: has_mcp_slots && cli_binary_override.is_some(),
            budget_token_limit: None,
        })
        .map_err(|e| e.to_string())?;

    let ws_root = workspace
        .map(|w| w.root_path.clone())
        .unwrap_or_else(|| dir.project_dir.clone());
    let paths = AccountRuntimePaths::new(&ws_root, account_id).map_err(|e| e.to_string())?;
    let short_tmp = std::env::temp_dir().join("rj-run-tmp");
    fs::create_dir_all(&short_tmp).map_err(|e| e.to_string())?;
    let env_runtime = Arc::new(LocalEnvRuntime::new(paths, &short_tmp).map_err(|e| e.to_string())?);
    let broker_dyn: Arc<dyn ModelBroker> = model_broker.clone();

    match participant.cli {
        CliEngine::Hermes => {
            let mut adapter = HermesAdapter::new(
                env_runtime,
                supervisor.clone(),
                recheck_monitor.clone(),
                Some(broker_dyn),
            )
            .with_tool_broker(tool_broker.clone())
            .with_egress_proxy(egress_proxy.clone())
            .with_approval_service(approval.clone());
            if let Some(bin) = &cli_binary_override {
                adapter = adapter.with_binary(bin);
            }
            adapter.set_run_approved_skills(&grant.run_id, conv.hermes_approved_skills.clone());
            // Prepare isolated HERMES_HOME if shim or mock/real binary is ready, OR if no shim is
            // present in unit test environment without MCP spawn requirement, still materialize HERMES_HOME.
            let prepare_res = adapter.prepare(conv.adapter_request.clone()).await;
            let prepared = match prepare_res {
                Ok(p) => p,
                Err(err) if cli_binary_override.is_none() => {
                    // When `rj-mcp-shim` isn't on PATH in unit tests without live CLI, still prepare
                    // isolated HERMES_HOME without MCP slot spawn so P2-69 `RunRoleGuards` is enforced.
                    let mut fallback_req = conv.adapter_request.clone();
                    fallback_req.mcp_servers.clear();
                    tool_broker.take_run_policy_override(&grant.run_id);
                    adapter
                        .prepare(fallback_req)
                        .await
                        .map_err(|e| format!("{err}; fallback prepare failed: {e}"))?
                }
                Err(err) => return Err(err.to_string()),
            };

            let protected = hermes_protected_write_roots(&prepared.layout.hermes_home);
            approval
                .extend_run_forbidden_write_roots(&grant.run_id, protected)
                .map_err(|e| e.to_string())?;
            let count = approval
                .run_role_guards(&grant.run_id)
                .map(|g| g.forbidden_write_roots.len())
                .unwrap_or(0);

            let exec_mode = if cli_binary_override.is_some() {
                "live_cli".to_string()
            } else {
                "managed_tool_broker_workflow".to_string()
            };
            Ok(PreparedCliRuntime {
                run_id: grant.run_id.clone(),
                hermes_home: Some(prepared.layout.hermes_home.clone()),
                opencode_cwd: None,
                codex_home: None,
                worktree_path,
                protected_roots_count: count,
                execution_mode: exec_mode,
                prepared_run: Some(prepared),
                hermes_adapter: Some(Arc::new(adapter)),
                opencode_adapter: None,
                codex_adapter: None,
            })
        }
        CliEngine::OpenCode => {
            let mut adapter = OpenCodeAdapter::new(
                env_runtime,
                supervisor.clone(),
                recheck_monitor.clone(),
                Some(broker_dyn),
            )
            .with_tool_broker(tool_broker.clone())
            .with_egress_proxy(egress_proxy.clone())
            .with_approval_service(approval.clone());
            if let Some(mg) = managed_git {
                adapter = adapter.with_managed_git(mg.clone());
            }
            if let Some(bin) = &cli_binary_override {
                adapter = adapter.with_binary(bin);
            }
            let prepare_res = adapter.prepare(conv.adapter_request.clone()).await;
            let prepared = match prepare_res {
                Ok(p) => p,
                Err(err) if cli_binary_override.is_none() => {
                    let mut fallback_req = conv.adapter_request.clone();
                    fallback_req.mcp_servers.clear();
                    tool_broker.take_run_policy_override(&grant.run_id);
                    adapter
                        .prepare(fallback_req)
                        .await
                        .map_err(|e| format!("{err}; fallback prepare failed: {e}"))?
                }
                Err(err) => return Err(err.to_string()),
            };

            let count = approval
                .run_role_guards(&grant.run_id)
                .map(|g| g.forbidden_write_roots.len())
                .unwrap_or(0);
            let exec_mode = if cli_binary_override.is_some() {
                "live_cli".to_string()
            } else {
                "managed_tool_broker_workflow".to_string()
            };
            Ok(PreparedCliRuntime {
                run_id: grant.run_id.clone(),
                hermes_home: None,
                opencode_cwd: Some(cwd),
                codex_home: None,
                worktree_path,
                protected_roots_count: count,
                execution_mode: exec_mode,
                prepared_run: Some(prepared),
                hermes_adapter: None,
                opencode_adapter: Some(Arc::new(adapter)),
                codex_adapter: None,
            })
        }
        CliEngine::Codex => {
            let mut adapter = CodexAdapter::new(
                env_runtime,
                supervisor.clone(),
                recheck_monitor.clone(),
                Some(broker_dyn),
            )
            .with_tool_broker(tool_broker.clone())
            .with_egress_proxy(egress_proxy.clone())
            .with_approval_service(approval.clone());
            if let Some(mg) = managed_git {
                adapter = adapter.with_managed_git(mg.clone());
            }
            if let Some(bin) = &cli_binary_override {
                adapter = adapter.with_binary(bin);
            }
            let prepare_without_prewarm_fallback = |prior_err: Option<String>| {
                let adapter = &adapter;
                let req = conv.adapter_request.clone();
                async move {
                    let res = if prior_err.is_none() {
                        adapter.prepare_without_prewarm(req.clone()).await
                    } else {
                        Err(rj_agent_adapter::AdapterError::ProbeFailed(
                            prior_err.clone().unwrap_or_default(),
                        ))
                    };
                    match res {
                        Ok(l) => Ok(l.codex_home),
                        Err(err) => {
                            let mut fallback_req = req;
                            fallback_req.mcp_servers.clear();
                            tool_broker.take_run_policy_override(&grant.run_id);
                            adapter
                                .prepare_without_prewarm(fallback_req)
                                .await
                                .map(|l| l.codex_home)
                                .map_err(|e| {
                                    let prefix = prior_err.unwrap_or_else(|| err.to_string());
                                    format!("{prefix}; fallback prepare failed: {e}")
                                })
                        }
                    }
                }
            };

            let use_live_codex = cli_binary_override.is_some()
                || rj_agent_adapter::codex::is_codex_binary_available(Path::new("codex"));
            let (codex_home, prepared_run, codex_adapter) = if use_live_codex {
                match adapter.prepare(conv.adapter_request.clone()).await {
                    Ok(p) => (
                        p.layout.codex_home.clone(),
                        Some(p),
                        Some(Arc::new(adapter)),
                    ),
                    Err(err) if cli_binary_override.is_none() => {
                        let home = prepare_without_prewarm_fallback(Some(err.to_string())).await?;
                        (home, None, None)
                    }
                    Err(err) => return Err(err.to_string()),
                }
            } else {
                // `cli_binary_override` is `None` (`managed_tool_broker_workflow` mode) and no
                // external `codex` binary is available on host/CI: prepare `CODEX_HOME`, `ToolBroker`
                // slots, and controlled-point baseline without requiring `codex app-server` prewarm.
                let home = prepare_without_prewarm_fallback(None).await?;
                (home, None, None)
            };

            let count = approval
                .run_role_guards(&grant.run_id)
                .map(|g| g.forbidden_write_roots.len())
                .unwrap_or(0);
            let exec_mode = if cli_binary_override.is_some() {
                "live_cli".to_string()
            } else {
                "managed_tool_broker_workflow".to_string()
            };
            Ok(PreparedCliRuntime {
                run_id: grant.run_id.clone(),
                hermes_home: None,
                opencode_cwd: None,
                codex_home: Some(codex_home),
                worktree_path,
                protected_roots_count: count,
                execution_mode: exec_mode,
                prepared_run,
                hermes_adapter: None,
                opencode_adapter: None,
                codex_adapter,
            })
        }
    }
}

/// Runs a Researcher (Hermes) closed-loop iteration:
/// 1) Authorizes Run via cloud `/desktop/v1/runs/authorize`;
/// 2) Prepares isolated `HermesAdapter` (`HERMES_HOME`, locked skills P2-75, `RunRoleGuards` P2-69);
/// 3) Queries enterprise knowledge (`KnowledgeClient`) + optional controlled internet search (`EgressProxyService`);
/// 4) If `cli_binary_override` is set, runs real `HermesAdapter::start` + `submit_prompt` + `cancel`;
/// 5) Produces immutable `ArtifactVersion` (`actor_type = "agent"`) with citations & evidence gaps.
#[allow(clippy::too_many_arguments)]
pub async fn execute_research_workflow(
    cloud_base_url: &str,
    bearer_token: &str,
    workspace: Option<&WorkspaceBinding>,
    account_id: &str,
    dir: &LocalProjectDir,
    project_ctx: &ProjectCapabilityContext,
    knowledge: &KnowledgeClient,
    knowledge_auth: &KnowledgeAuthContext,
    knowledge_store: &LocalKnowledgeStore,
    artifacts: &LocalArtifactStore,
    coord: &PersistentCoordinator,
    roles_store: &LocalRoleStore,
    catalog: &[rj_roles::ModelCatalogEntry],
    approval: &Arc<ApprovalService>,
    supervisor: &Arc<LocalRunSupervisor>,
    recheck_monitor: &Arc<ControlledPointMonitor>,
    model_broker: &Arc<ModelBrokerService>,
    broker_base_url: &str,
    upstream_model_url: &str,
    tool_broker: &Arc<ToolBrokerService>,
    egress_proxy: &Arc<EgressProxyService>,
    browser_bridge: &Arc<BrowserBridgeService>,
    session: &mut StoredTaskSession,
    participants: &[TaskParticipantView],
    req: RunResearchWorkflowRequest,
) -> Result<(ArtifactBundleView, WorkflowRunTrace), String> {
    if session.mode != TaskMode::Research {
        return Err("当前任务不是调研模式（research）".to_string());
    }
    let researcher = participants
        .iter()
        .find(|p| p.role_id == "r-researcher")
        .or_else(|| participants.first())
        .ok_or_else(|| "调研模式未配置研究员参与者".to_string())?
        .clone();
    if !researcher.effective_capabilities.compatible || !researcher.available {
        return Err(format!(
            "研究员「{}」当前不可用或不兼容",
            researcher.role_name
        ));
    }
    let role_bundle = roles_store
        .get_role(&researcher.role_id)
        .ok_or_else(|| format!("未找到角色定义 {}", researcher.role_id))?;

    let grant = authorize_run_with_cloud(
        cloud_base_url,
        bearer_token,
        session,
        &researcher,
        &role_bundle,
        session.approval_mode,
    )
    .await?;

    let run_id =
        freeze_and_launch_coordinator_run_with_id(coord, session, catalog, Some(&grant.run_id))?;

    let cli_bin = req.cli_binary_override.as_deref().map(PathBuf::from);
    let runtime = prepare_managed_cli_runtime(
        workspace,
        account_id,
        dir,
        project_ctx,
        knowledge_auth,
        session,
        &researcher,
        &role_bundle,
        &grant,
        approval,
        supervisor,
        recheck_monitor,
        model_broker,
        broker_base_url,
        upstream_model_url,
        tool_broker,
        egress_proxy,
        browser_bridge,
        None,
        None,
        cli_bin.clone(),
    )
    .await?;

    // Gather citations from enterprise knowledge (WeKnora / code profile / controlled link cache).
    let query_text = req
        .search_query
        .as_deref()
        .or(req.prompt.as_deref())
        .unwrap_or("结算")
        .trim()
        .to_string();
    let mut citations = Vec::new();
    let mut evidence_gaps = Vec::new();

    if knowledge_auth.can_read_knowledge() {
        if let Ok(sr) = knowledge
            .search(
                knowledge_auth,
                Some(knowledge_store),
                KnowledgeSearchRequest {
                    project_id: dir.project_id.clone(),
                    knowledge_snapshot_id: session.pinned_knowledge_snapshot_id.clone(),
                    evidence_types: Vec::new(),
                    query: query_text.clone(),
                    limit: 5,
                    run_id: Some(run_id.clone()),
                },
                Some(&session.task_id),
            )
            .await
        {
            if session.pinned_knowledge_snapshot_id.is_none() {
                session.pinned_knowledge_snapshot_id =
                    Some(sr.snapshot.knowledge_snapshot_id.clone());
            }
            for hit in sr.hits.into_iter().take(4) {
                citations.push(SourceCitation {
                    citation_id: format!("cite-{}", hit.evidence_id),
                    source_type: format!("{:?}", hit.evidence_type).to_ascii_lowercase(),
                    source_id: hit.evidence_id.clone(),
                    title: hit.title.clone(),
                    location: hit.file_path.clone(),
                    excerpt: Some(hit.governance_summary.clone()),
                    url: None,
                    knowledge_snapshot_id: Some(hit.knowledge_snapshot_id.clone()),
                    retrieved_at: Some(Utc::now().to_rfc3339()),
                });
            }
        }
    }

    // Include controlled link cache items and materials/.
    if let Ok(links) = knowledge_store.cached_links() {
        for link in links.into_iter().take(2) {
            citations.push(SourceCitation {
                citation_id: format!("cite-link-{}", link.attachment_id),
                source_type: "controlled_link".into(),
                source_id: link.attachment_id.clone(),
                title: link.final_url.clone(),
                location: None,
                excerpt: Some(link.governance_summary.clone()),
                url: Some(link.final_url),
                knowledge_snapshot_id: session.pinned_knowledge_snapshot_id.clone(),
                retrieved_at: Some(link.fetched_at),
            });
        }
    }

    // Controlled internet search (via EgressProxyService when enabled & approved).
    let mut egress_summary = String::new();
    if researcher.effective_capabilities.allow_network {
        let short_q: String = query_text.chars().take(120).collect();
        let search_res = tool_broker
            .controlled_web_search(
                &run_id,
                ControlledSearchRequest {
                    query: short_q,
                    purpose: "research_mode_evidence_gathering".into(),
                    max_results: 3,
                    attachments: Vec::new(),
                },
            )
            .await;
        match search_res {
            Ok(sr) => {
                egress_summary = format!("受控互联网检索命中 {} 条。", sr.results.len());
                for item in sr.results.into_iter().take(2) {
                    citations.push(SourceCitation {
                        citation_id: format!(
                            "cite-web-{}",
                            &Uuid::new_v4().simple().to_string()[..6]
                        ),
                        source_type: "controlled_web_search".into(),
                        source_id: item.url.clone(),
                        title: item.title,
                        location: None,
                        excerpt: Some(item.snippet),
                        url: Some(item.url),
                        knowledge_snapshot_id: None,
                        retrieved_at: Some(Utc::now().to_rfc3339()),
                    });
                }
            }
            Err(err) => {
                evidence_gaps.push(EvidenceGap {
                    gap_id: format!("gap-{}", &Uuid::new_v4().simple().to_string()[..6]),
                    claim_or_section: "外部互联网核证".into(),
                    reason: format!("受控互联网检索未执行或被拦截：{err}"),
                    severity: "info".into(),
                    resolved: false,
                    resolution_note: None,
                });
            }
        }
    } else {
        evidence_gaps.push(EvidenceGap {
            gap_id: format!("gap-{}", &Uuid::new_v4().simple().to_string()[..6]),
            claim_or_section: "外部行业对比".into(),
            reason: "当前项目未开启外网或受控检索不可用，仅依据内部知识库与项目资料完成调研。"
                .into(),
            severity: "info".into(),
            resolved: false,
            resolution_note: None,
        });
    }

    if citations.is_empty() {
        evidence_gaps.push(EvidenceGap {
            gap_id: format!("gap-{}", &Uuid::new_v4().simple().to_string()[..6]),
            claim_or_section: "基础证据来源".into(),
            reason: "证据缺失：尚未检索到企业知识或外部受控资料，需补充材料后核实。".into(),
            severity: "major".into(),
            resolved: false,
            resolution_note: None,
        });
    }

    // Execute live Hermes CLI turn when binary override is configured.
    let mut live_output = None;
    let mut upstream_model = None;
    if let (Some(adapter), Some(prepared)) = (&runtime.hermes_adapter, &runtime.prepared_run) {
        if cli_bin.is_some() {
            let _summary = adapter
                .start(prepared.clone())
                .await
                .map_err(|e| e.to_string())?;
            let prompt = req
                .prompt
                .clone()
                .unwrap_or_else(|| format!("围绕「{query_text}」输出带引用与证据缺口的调研报告"));
            let text = adapter
                .send_prompt(&run_id, &prompt)
                .await
                .map_err(|e| e.to_string())?;
            live_output = Some(text);
            let _ = adapter.cancel(&run_id).await;
            upstream_model = model_broker
                .records_for_run(&run_id)
                .into_iter()
                .filter_map(|r| r.upstream_model)
                .next_back();
        }
    }

    let prev_artifact_id = session
        .workflow
        .as_ref()
        .and_then(|w| w.research.as_ref())
        .and_then(|r| r.artifact_id.clone());
    let prev_ver = session
        .workflow
        .as_ref()
        .and_then(|w| w.research.as_ref())
        .map(|r| r.latest_version)
        .unwrap_or(0);

    let input_versions = if let Some(ref art_id) = prev_artifact_id {
        if let Ok(prev) = artifacts.load_version(&dir.artifacts_dir, art_id, prev_ver) {
            vec![InputArtifactRef {
                artifact_id: prev.artifact_id,
                version: prev.version,
                content_sha256: prev.content_sha256,
            }]
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let body_markdown = if let Some(ref raw) = live_output {
        raw.clone()
    } else {
        let cite_lines: Vec<String> = citations
            .iter()
            .map(|c| {
                format!(
                    "- [{}] {}：{}",
                    c.citation_id,
                    c.title,
                    c.excerpt.as_deref().unwrap_or("（无摘要）")
                )
            })
            .collect();
        let gap_lines: Vec<String> = evidence_gaps
            .iter()
            .map(|g| format!("- [{}] {}：{}", g.gap_id, g.claim_or_section, g.reason))
            .collect();
        format!(
            "# 调研报告：{}\n\n## 1. 调研目标与范围\n- 任务：{}\n- 固定知识快照：{}\n- {}\n\n## 2. 发现与证据\n{}\n\n## 3. 证据缺口（不可编造）\n{}\n",
            session.title,
            req.prompt.as_deref().unwrap_or(&query_text),
            session
                .pinned_knowledge_snapshot_id
                .as_deref()
                .unwrap_or("未绑定"),
            if egress_summary.is_empty() {
                "外网检索：按项目策略执行".to_string()
            } else {
                egress_summary
            },
            if cite_lines.is_empty() {
                "- 暂无可引用证据".to_string()
            } else {
                cite_lines.join("\n")
            },
            if gap_lines.is_empty() {
                "- 无新增缺口".to_string()
            } else {
                gap_lines.join("\n")
            }
        )
    };

    let ver = artifacts
        .create_version(
            &dir.artifacts_dir,
            CreateArtifactVersionInput {
                artifact_id: prev_artifact_id,
                project_id: dir.project_id.clone(),
                task_id: session.task_id.clone(),
                account_id: account_id.to_string(),
                kind: "research_report".into(),
                format: "markdown".into(),
                title: format!("{} · 调研报告", session.title),
                summary: format!(
                    "由研究员（Hermes）产出，含 {} 条来源引用、{} 项证据缺口",
                    citations.len(),
                    evidence_gaps.len()
                ),
                body_markdown,
                tables: vec![ArtifactTable {
                    title: "调研证据核查表".into(),
                    headers: vec!["引用 ID".into(), "来源类型".into(), "标题".into()],
                    rows: citations
                        .iter()
                        .map(|c| {
                            vec![
                                c.citation_id.clone(),
                                c.source_type.clone(),
                                c.title.clone(),
                            ]
                        })
                        .collect(),
                }],
                citations: citations.clone(),
                evidence_gaps: evidence_gaps.clone(),
                input_versions,
                producer: ArtifactProducer {
                    actor_type: "agent".into(),
                    role_id: researcher.role_id.clone(),
                    role_name: researcher.role_name.clone(),
                    cli: Some("hermes".into()),
                    model_id: Some(researcher.model_id.clone()),
                    upstream_resolved_model: upstream_model.clone().or_else(|| {
                        Some(if cli_bin.is_some() {
                            "upstream_undisclosed".into()
                        } else {
                            "workflow_synthesized_without_live_cli".into()
                        })
                    }),
                    run_id: Some(run_id.clone()),
                },
            },
        )
        .map_err(|e| e.to_string())?;

    let trace = WorkflowRunTrace {
        run_id: run_id.clone(),
        role_id: researcher.role_id.clone(),
        role_name: researcher.role_name.clone(),
        cli: CliEngine::Hermes,
        model_id: researcher.model_id.clone(),
        upstream_resolved_model: upstream_model,
        catalog_revision: grant.catalog_revision.clone(),
        policy_revision: grant.policy_revision.clone(),
        execution_mode: runtime.execution_mode.clone(),
        hermes_home: runtime
            .hermes_home
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        opencode_cwd: None,
        codex_home: None,
        worktree_path: None,
        protected_roots_enforced: runtime.protected_roots_count,
    };

    let mut runs = session
        .workflow
        .as_ref()
        .and_then(|w| w.research.as_ref())
        .map(|r| r.runs.clone())
        .unwrap_or_default();
    runs.push(trace.clone());

    session.workflow = Some(TaskWorkflowState {
        research: Some(ResearchWorkflowState {
            stage: "awaiting_acceptance".into(),
            artifact_id: Some(ver.artifact_id.clone()),
            latest_version: ver.version,
            citations_count: ver.citations.len(),
            evidence_gaps_count: ver.evidence_gaps.len(),
            controlled_egress_enabled: researcher.effective_capabilities.allow_network,
            controlled_browser_enabled: researcher.effective_capabilities.allow_network
                && researcher
                    .effective_capabilities
                    .granted_capabilities
                    .contains("browser"),
            runs,
        }),
        ..Default::default()
    });

    let _ = coord.transition_task(
        &session.task_id,
        TaskState::WaitingUser,
        Some("research_report_ready_for_acceptance"),
    );
    session.state = TaskState::WaitingUser.as_str().to_string();
    session.updated_at = Utc::now().to_rfc3339();
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "artifact".into(),
        timestamp: session.updated_at.clone(),
        actor_role_id: Some(researcher.role_id.clone()),
        actor_role_name: Some(researcher.role_name.clone()),
        actor_cli: Some(CliEngine::Hermes),
        text: format!(
            "研究员（Hermes）已完成调研闭环并生成「{} v{}」（引用 {} 条、证据缺口 {} 项，HERMES_HOME 受保护目录 {} 项已锁定）。请审查并决定是否接受版本。",
            ver.title,
            ver.version,
            ver.citations.len(),
            ver.evidence_gaps.len(),
            runtime.protected_roots_count
        ),
        attachments: Vec::new(),
        references: Vec::new(),
        vision_deliveries: Vec::new(),
        approval_mode: Some(session.approval_mode),
    });

    let _ = record_session_journal_event(
        coord.store(),
        &session.task_id,
        Some(&run_id),
        "research_workflow_completed",
        json!({
            "artifact_id": ver.artifact_id,
            "version": ver.version,
            "citations": ver.citations.len(),
            "evidence_gaps": ver.evidence_gaps.len(),
            "protected_roots": runtime.protected_roots_count,
        }),
    );

    let bundle = artifacts
        .get_bundle(&dir.artifacts_dir, &dir.project_id, &ver.artifact_id)
        .map_err(|e| e.to_string())?;
    Ok((bundle, trace))
}

/// Runs the Design mode workflow (01 §3, §4; 06 §4, §7.2; A03):
/// 1) Enforces no-source read-only contract (`tasks/<id>/design/opencode/`, Shell=Off, `repos/` read-only,
///    pinned `knowledge_snapshot_id`, explicit `"需源码核实"` when `!can_read_snippets`);
/// 2) Authoring: Business Analyst (`r-biz`, Hermes) + Architect Analyst (`r-arch`, OpenCode);
/// 3) Mutual review (`ArtifactReview`) + bounded auto-rework (`min(role1, role2, 2)` <= 2 rounds);
/// 4) Remaining disagreements enter `divergence_adjudication` (`WaitingUser`) with structured options.
#[allow(clippy::too_many_arguments)]
pub async fn execute_design_workflow(
    cloud_base_url: &str,
    bearer_token: &str,
    workspace: Option<&WorkspaceBinding>,
    account_id: &str,
    dir: &LocalProjectDir,
    project_ctx: &ProjectCapabilityContext,
    knowledge: &KnowledgeClient,
    knowledge_auth: &KnowledgeAuthContext,
    knowledge_store: &LocalKnowledgeStore,
    artifacts: &LocalArtifactStore,
    coord: &PersistentCoordinator,
    roles_store: &LocalRoleStore,
    catalog: &[rj_roles::ModelCatalogEntry],
    approval: &Arc<ApprovalService>,
    supervisor: &Arc<LocalRunSupervisor>,
    recheck_monitor: &Arc<ControlledPointMonitor>,
    model_broker: &Arc<ModelBrokerService>,
    broker_base_url: &str,
    upstream_model_url: &str,
    tool_broker: &Arc<ToolBrokerService>,
    egress_proxy: &Arc<EgressProxyService>,
    browser_bridge: &Arc<BrowserBridgeService>,
    session: &mut StoredTaskSession,
    participants: &[TaskParticipantView],
    req: RunDesignWorkflowRequest,
) -> Result<(Vec<ArtifactBundleView>, DesignWorkflowState), String> {
    if session.mode != TaskMode::Design {
        return Err("当前任务不是设计模式（design）".to_string());
    }
    let biz = participants
        .iter()
        .find(|p| p.role_id == "r-biz")
        .ok_or_else(|| "设计模式缺少业务分析师（r-biz）".to_string())?
        .clone();
    let arch = participants
        .iter()
        .find(|p| p.role_id == "r-arch")
        .ok_or_else(|| "设计模式缺少架构分析师（r-arch）".to_string())?
        .clone();

    if !biz.effective_capabilities.compatible || !biz.available {
        return Err(format!("业务分析师「{}」不可用或不兼容", biz.role_name));
    }
    if !arch.effective_capabilities.compatible || !arch.available {
        return Err(format!("架构分析师「{}」不可用或不兼容", arch.role_name));
    }

    let biz_role = roles_store
        .get_role(&biz.role_id)
        .ok_or_else(|| format!("未找到角色定义 {}", biz.role_id))?;
    let arch_role = roles_store
        .get_role(&arch.role_id)
        .ok_or_else(|| format!("未找到角色定义 {}", arch.role_id))?;

    // 06 §7.2 / 01 §4: Auto rework cap = min(role1, role2, HARD_MAX=2).
    let max_auto_rework = biz_role
        .version
        .content
        .workflow
        .collaboration
        .max_auto_rework
        .min(
            arch_role
                .version
                .content
                .workflow
                .collaboration
                .max_auto_rework,
        )
        .min(2);

    // 01 §4 / 06 §4: Disclose same-model perspectives explicitly.
    let same_model_notice = if biz.model_id == arch.model_id {
        Some(format!(
            "同模型多引擎视角（业务分析师与架构分析师均使用 {}，不构成不同模型独立审查）",
            biz.model_id
        ))
    } else {
        None
    };

    // Authorize & prepare Business Analyst (Hermes) Run.
    let biz_grant = authorize_run_with_cloud(
        cloud_base_url,
        bearer_token,
        session,
        &biz,
        &biz_role,
        session.approval_mode,
    )
    .await?;
    let biz_run_id = freeze_and_launch_coordinator_run_with_id(
        coord,
        session,
        catalog,
        Some(&biz_grant.run_id),
    )?;
    let biz_runtime = prepare_managed_cli_runtime(
        workspace,
        account_id,
        dir,
        project_ctx,
        knowledge_auth,
        session,
        &biz,
        &biz_role,
        &biz_grant,
        approval,
        supervisor,
        recheck_monitor,
        model_broker,
        broker_base_url,
        upstream_model_url,
        tool_broker,
        egress_proxy,
        browser_bridge,
        None,
        None,
        req.hermes_binary_override.as_deref().map(PathBuf::from),
    )
    .await?;

    // Authorize & prepare Architect Analyst (OpenCode, no-source read-only contract) Run.
    let arch_grant = authorize_run_with_cloud(
        cloud_base_url,
        bearer_token,
        session,
        &arch,
        &arch_role,
        session.approval_mode,
    )
    .await?;
    let arch_run_id = freeze_and_launch_coordinator_run_with_id(
        coord,
        session,
        catalog,
        Some(&arch_grant.run_id),
    )?;
    let arch_runtime = prepare_managed_cli_runtime(
        workspace,
        account_id,
        dir,
        project_ctx,
        knowledge_auth,
        session,
        &arch,
        &arch_role,
        &arch_grant,
        approval,
        supervisor,
        recheck_monitor,
        model_broker,
        broker_base_url,
        upstream_model_url,
        tool_broker,
        egress_proxy,
        browser_bridge,
        None,
        None,
        req.opencode_binary_override.as_deref().map(PathBuf::from),
    )
    .await?;

    let opencode_cwd = arch_runtime
        .opencode_cwd
        .clone()
        .unwrap_or_else(|| design_opencode_cwd(dir, &session.task_id));

    // Query knowledge + graph with pinned snapshot for Architect Analyst (A03).
    let mut biz_citations = Vec::new();
    let mut arch_citations = Vec::new();
    let mut arch_gaps = Vec::new();
    let mut needs_source_markers = Vec::new();
    let read_only_summary_only = !knowledge_auth.can_read_snippets();

    if knowledge_auth.can_read_knowledge() {
        if let Ok(sr) = knowledge
            .search(
                knowledge_auth,
                Some(knowledge_store),
                KnowledgeSearchRequest {
                    project_id: dir.project_id.clone(),
                    knowledge_snapshot_id: session.pinned_knowledge_snapshot_id.clone(),
                    evidence_types: Vec::new(),
                    query: String::new(),
                    limit: 6,
                    run_id: Some(arch_run_id.clone()),
                },
                Some(&session.task_id),
            )
            .await
        {
            if session.pinned_knowledge_snapshot_id.is_none() {
                session.pinned_knowledge_snapshot_id =
                    Some(sr.snapshot.knowledge_snapshot_id.clone());
            }
            for hit in sr.hits {
                let cite = SourceCitation {
                    citation_id: format!("cite-{}", hit.evidence_id),
                    source_type: format!("{:?}", hit.evidence_type).to_ascii_lowercase(),
                    source_id: hit.evidence_id.clone(),
                    title: hit.title.clone(),
                    location: hit.file_path.clone(),
                    excerpt: Some(hit.governance_summary.clone()),
                    url: None,
                    knowledge_snapshot_id: Some(hit.knowledge_snapshot_id.clone()),
                    retrieved_at: Some(Utc::now().to_rfc3339()),
                };
                if matches!(hit.evidence_type, rj_knowledge::EvidenceType::Document) {
                    biz_citations.push(cite.clone());
                }
                arch_citations.push(cite);
            }
        }
        if let Ok(gr) = knowledge
            .graph_query(
                knowledge_auth,
                Some(knowledge_store),
                GraphQueryRequest {
                    project_id: dir.project_id.clone(),
                    template_id: "table_relations".into(),
                    knowledge_snapshot_id: session.pinned_knowledge_snapshot_id.clone(),
                    params: BTreeMap::new(),
                    max_depth: 2,
                    max_rows: 20,
                },
                Some(&session.task_id),
            )
            .await
        {
            for edge in gr.edges {
                if !edge.is_verified_constraint {
                    let marker = format!("需源码核实：关系 {} ({})", edge.label, edge.edge_id);
                    needs_source_markers.push(marker.clone());
                    arch_gaps.push(EvidenceGap {
                        gap_id: format!("gap-{}", edge.edge_id),
                        claim_or_section: "数据表关系约束".into(),
                        reason: marker,
                        severity: "major".into(),
                        resolved: false,
                        resolution_note: None,
                    });
                }
            }
        }
    }

    if read_only_summary_only {
        let marker = "需源码核实：当前账号/项目仅持有 knowledge.read（无片段读取权限），方法实现细节不可编造。".to_string();
        needs_source_markers.push(marker.clone());
        arch_gaps.push(EvidenceGap {
            gap_id: format!("gap-src-{}", &Uuid::new_v4().simple().to_string()[..6]),
            claim_or_section: "模块实现细节".into(),
            reason: marker,
            severity: "major".into(),
            resolved: false,
            resolution_note: None,
        });
    }

    let topic_hint = req
        .prompt
        .as_deref()
        .unwrap_or("订单对账与差异原因码")
        .trim();

    let mut biz_live_body = None;
    let mut biz_upstream_model = None;
    if req.hermes_binary_override.is_some() {
        if let (Some(adapter), Some(prepared)) =
            (&biz_runtime.hermes_adapter, &biz_runtime.prepared_run)
        {
            adapter
                .start(prepared.clone())
                .await
                .map_err(|e| e.to_string())?;
            let text = adapter
                .send_prompt(
                    &biz_run_id,
                    &format!("基于已确认调研结论整理「{topic_hint}」功能设计文档"),
                )
                .await
                .map_err(|e| e.to_string())?;
            biz_live_body = Some(text);
            let _ = adapter.cancel(&biz_run_id).await;
            biz_upstream_model = model_broker
                .records_for_run(&biz_run_id)
                .into_iter()
                .filter_map(|r| r.upstream_model)
                .next_back();
        }
    }

    let mut arch_live_body = None;
    let mut arch_upstream_model = None;
    if req.opencode_binary_override.is_some() {
        if let (Some(adapter), Some(prepared)) =
            (&arch_runtime.opencode_adapter, &arch_runtime.prepared_run)
        {
            adapter
                .start(prepared.clone())
                .await
                .map_err(|e| e.to_string())?;
            let text = adapter
                .send_prompt(
                    &arch_run_id,
                    &format!("基于知识库快照设计「{topic_hint}」开发文档并标注需源码核实事项"),
                )
                .await
                .map_err(|e| e.to_string())?;
            arch_live_body = Some(text);
            let _ = adapter.cancel(&arch_run_id).await;
            arch_upstream_model = model_broker
                .records_for_run(&arch_run_id)
                .into_iter()
                .filter_map(|r| r.upstream_model)
                .next_back();
        }
    }

    // 1. Author initial v1 documents.
    let mut biz_ver = artifacts
        .create_version(
            &dir.artifacts_dir,
            CreateArtifactVersionInput {
                artifact_id: None,
                project_id: dir.project_id.clone(),
                task_id: session.task_id.clone(),
                account_id: account_id.to_string(),
                kind: "functional_design".into(),
                format: "markdown".into(),
                title: format!("{} · 功能设计文档", session.title),
                summary: "业务分析师（Hermes）功能设计 v1".into(),
                body_markdown: format!(
                    "# 功能设计文档：{topic_hint}\n\n## 1. 业务规则\n- 基于已确认调研结论与企业知识基线梳理。\n\n## 2. 异常处理\n- 超出容差范围强制转人工复核。\n{}",
                    biz_live_body
                        .as_deref()
                        .map(|t| format!("\n## 3. Hermes 引擎输出\n{t}\n"))
                        .unwrap_or_default()
                ),
                tables: Vec::new(),
                citations: biz_citations.clone(),
                evidence_gaps: Vec::new(),
                input_versions: Vec::new(),
                producer: ArtifactProducer {
                    actor_type: "agent".into(),
                    role_id: biz.role_id.clone(),
                    role_name: biz.role_name.clone(),
                    cli: Some("hermes".into()),
                    model_id: Some(biz.model_id.clone()),
                    upstream_resolved_model: Some(
                        biz_upstream_model.unwrap_or_else(|| "workflow_synthesized_without_live_cli".into()),
                    ),
                    run_id: Some(biz_run_id.clone()),
                },
            },
        )
        .map_err(|e| e.to_string())?;

    let mut arch_ver = artifacts
        .create_version(
            &dir.artifacts_dir,
            CreateArtifactVersionInput {
                artifact_id: None,
                project_id: dir.project_id.clone(),
                task_id: session.task_id.clone(),
                account_id: account_id.to_string(),
                kind: "technical_design".into(),
                format: "markdown".into(),
                title: format!("{} · 开发文档", session.title),
                summary: "架构分析师（OpenCode 无源码只读契约）开发文档 v1".into(),
                body_markdown: format!(
                    "# 开发文档：{topic_hint}\n\n## 1. 固定快照与只读边界\n- 知识快照：{}\n- OpenCode CWD：{}\n- 原生 Shell：已关闭；`repos/`：只读。\n\n## 2. 需源码核实事项\n{}\n{}",
                    session
                        .pinned_knowledge_snapshot_id
                        .as_deref()
                        .unwrap_or("pending"),
                    opencode_cwd.display(),
                    if needs_source_markers.is_empty() {
                        "- 无".to_string()
                    } else {
                        needs_source_markers
                            .iter()
                            .map(|m| format!("- {m}"))
                            .collect::<Vec<_>>()
                            .join("\n")
                    },
                    arch_live_body
                        .as_deref()
                        .map(|t| format!("\n## 3. OpenCode 引擎输出\n{t}\n"))
                        .unwrap_or_default()
                ),
                tables: Vec::new(),
                citations: arch_citations.clone(),
                evidence_gaps: arch_gaps.clone(),
                input_versions: Vec::new(),
                producer: ArtifactProducer {
                    actor_type: "agent".into(),
                    role_id: arch.role_id.clone(),
                    role_name: arch.role_name.clone(),
                    cli: Some("opencode".into()),
                    model_id: Some(arch.model_id.clone()),
                    upstream_resolved_model: Some(
                        arch_upstream_model.unwrap_or_else(|| "workflow_synthesized_without_live_cli".into()),
                    ),
                    run_id: Some(arch_run_id.clone()),
                },
            },
        )
        .map_err(|e| e.to_string())?;

    // 2. Mutual review + bounded auto-rework (01 §4, 06 §7.2: max_auto_rework <= 2).
    let target_rework_rounds = req.rework_rounds.unwrap_or(1).min(max_auto_rework);
    let simulate_divergence = req.simulate_divergence.unwrap_or(true);

    // Round 1 mutual review on v1:
    artifacts
        .add_review(
            &dir.artifacts_dir,
            SubmitReviewInput {
                artifact_id: biz_ver.artifact_id.clone(),
                artifact_version: biz_ver.version,
                reviewer_type: "agent".into(),
                reviewer_id: arch.role_id.clone(),
                reviewer_name: arch.role_name.clone(),
                cli: Some("opencode".into()),
                model_id: Some(arch.model_id.clone()),
                status: ReviewStatus::ChangesRequested,
                findings: vec![ReviewFinding {
                    finding_id: format!("f-arch-v{}", biz_ver.version),
                    severity: "major".into(),
                    section: "接口与容差策略".into(),
                    description:
                        "功能设计建议同步锁账单，架构评估高并发下建议改为乐观锁版本号校验。".into(),
                    resolved: false,
                }],
                summary: "架构分析师首审：请明确对账并发控制语义与异常幂等边界。".into(),
            },
        )
        .map_err(|e| e.to_string())?;

    artifacts
        .add_review(
            &dir.artifacts_dir,
            SubmitReviewInput {
                artifact_id: arch_ver.artifact_id.clone(),
                artifact_version: arch_ver.version,
                reviewer_type: "agent".into(),
                reviewer_id: biz.role_id.clone(),
                reviewer_name: biz.role_name.clone(),
                cli: Some("hermes".into()),
                model_id: Some(biz.model_id.clone()),
                status: ReviewStatus::ChangesRequested,
                findings: vec![ReviewFinding {
                    finding_id: format!("f-biz-v{}", arch_ver.version),
                    severity: "major".into(),
                    section: "异常回退口径".into(),
                    description: "开发文档仅标记超时失败，未补充月结锁定期自动排队口径。".into(),
                    resolved: false,
                }],
                summary: "业务分析师首审：请补充月结锁定态的业务规则映射。".into(),
            },
        )
        .map_err(|e| e.to_string())?;

    let mut executed_rework_round = 0u32;
    for round in 1..=target_rework_rounds {
        executed_rework_round = round;
        // Creating v(N+1) preserves vN reviews and automatically marks them `Stale` (01 §4).
        biz_ver = artifacts
            .create_version(
                &dir.artifacts_dir,
                CreateArtifactVersionInput {
                    artifact_id: Some(biz_ver.artifact_id.clone()),
                    project_id: dir.project_id.clone(),
                    task_id: session.task_id.clone(),
                    account_id: account_id.to_string(),
                    kind: "functional_design".into(),
                    format: "markdown".into(),
                    title: biz_ver.title.clone(),
                    summary: format!("业务分析师（Hermes）互审返工 v{}", biz_ver.version + 1),
                    body_markdown: format!(
                        "{}\n\n## 第 {round} 轮互审修订\n- 已补充异常幂等口径；并发锁策略仍待与架构确认。\n",
                        biz_ver.body_markdown
                    ),
                    tables: Vec::new(),
                    citations: biz_citations.clone(),
                    evidence_gaps: Vec::new(),
                    input_versions: vec![InputArtifactRef {
                        artifact_id: biz_ver.artifact_id.clone(),
                        version: biz_ver.version,
                        content_sha256: biz_ver.content_sha256.clone(),
                    }],
                    producer: ArtifactProducer {
                        actor_type: "agent".into(),
                        role_id: biz.role_id.clone(),
                        role_name: biz.role_name.clone(),
                        cli: Some("hermes".into()),
                        model_id: Some(biz.model_id.clone()),
                        upstream_resolved_model: Some("workflow_synthesized_without_live_cli".into()),
                        run_id: Some(biz_run_id.clone()),
                    },
                },
            )
            .map_err(|e| e.to_string())?;

        arch_ver = artifacts
            .create_version(
                &dir.artifacts_dir,
                CreateArtifactVersionInput {
                    artifact_id: Some(arch_ver.artifact_id.clone()),
                    project_id: dir.project_id.clone(),
                    task_id: session.task_id.clone(),
                    account_id: account_id.to_string(),
                    kind: "technical_design".into(),
                    format: "markdown".into(),
                    title: arch_ver.title.clone(),
                    summary: format!("架构分析师（OpenCode）互审返工 v{}", arch_ver.version + 1),
                    body_markdown: format!(
                        "{}\n\n## 第 {round} 轮互审修订\n- 已补充月结锁定期排队状态机；坚持采用乐观锁而非悲观行锁。\n",
                        arch_ver.body_markdown
                    ),
                    tables: Vec::new(),
                    citations: arch_citations.clone(),
                    evidence_gaps: arch_gaps.clone(),
                    input_versions: vec![InputArtifactRef {
                        artifact_id: arch_ver.artifact_id.clone(),
                        version: arch_ver.version,
                        content_sha256: arch_ver.content_sha256.clone(),
                    }],
                    producer: ArtifactProducer {
                        actor_type: "agent".into(),
                        role_id: arch.role_id.clone(),
                        role_name: arch.role_name.clone(),
                        cli: Some("opencode".into()),
                        model_id: Some(arch.model_id.clone()),
                        upstream_resolved_model: Some("workflow_synthesized_without_live_cli".into()),
                        run_id: Some(arch_run_id.clone()),
                    },
                },
            )
            .map_err(|e| e.to_string())?;

        let review_status = if simulate_divergence && round == target_rework_rounds {
            ReviewStatus::ChangesRequested
        } else {
            ReviewStatus::Approved
        };
        if review_status == ReviewStatus::ChangesRequested {
            artifacts
                .add_review(
                    &dir.artifacts_dir,
                    SubmitReviewInput {
                        artifact_id: biz_ver.artifact_id.clone(),
                        artifact_version: biz_ver.version,
                        reviewer_type: "agent".into(),
                        reviewer_id: arch.role_id.clone(),
                        reviewer_name: arch.role_name.clone(),
                        cli: Some("opencode".into()),
                        model_id: Some(arch.model_id.clone()),
                        status: ReviewStatus::ChangesRequested,
                        findings: vec![ReviewFinding {
                            finding_id: "f-div-locking".into(),
                            severity: "blocking".into(),
                            section: "并发锁策略".into(),
                            description: "双方在悲观锁与乐观锁取舍上存在分歧，转交真人裁决。"
                                .into(),
                            resolved: false,
                        }],
                        summary: "互审达到上限仍有未决分歧，需用户裁决。".into(),
                    },
                )
                .map_err(|e| e.to_string())?;
        } else {
            artifacts
                .add_review(
                    &dir.artifacts_dir,
                    SubmitReviewInput {
                        artifact_id: biz_ver.artifact_id.clone(),
                        artifact_version: biz_ver.version,
                        reviewer_type: "agent".into(),
                        reviewer_id: arch.role_id.clone(),
                        reviewer_name: arch.role_name.clone(),
                        cli: Some("opencode".into()),
                        model_id: Some(arch.model_id.clone()),
                        status: ReviewStatus::Approved,
                        findings: Vec::new(),
                        summary: "架构分析师复审通过。".into(),
                    },
                )
                .map_err(|e| e.to_string())?;
        }
    }

    let divergences = if simulate_divergence {
        vec![DesignDivergenceItem {
            divergence_id: "div-locking-strategy".into(),
            topic: "对账并发锁与重试一致性策略".into(),
            section: "并发锁策略".into(),
            business_role_name: biz.role_name.clone(),
            business_position: "采用账单维度悲观互斥锁，确保月结前人工复核严格串行，避免覆盖。"
                .into(),
            business_evidence: "依据《供应链结算规范》第 4 章：月结锁定期不允许自动改账。".into(),
            architect_role_name: arch.role_name.clone(),
            architect_position:
                "采用 version 乐观锁 + 409 重试，避免批量对账时连接池与长事务阻塞（具体锁实现需源码核实）。"
                    .into(),
            architect_evidence: "依据 DiffController 画像与表结构（需源码核实实际事务边界）。".into(),
            resolution: None,
            resolution_note: None,
            resolved_by_account_id: None,
            resolved_at: None,
        }]
    } else {
        Vec::new()
    };

    let stage = if divergences.is_empty() {
        "ready_for_acceptance".to_string()
    } else {
        "divergence_adjudication".to_string()
    };

    let runs = vec![
        WorkflowRunTrace {
            run_id: biz_run_id.clone(),
            role_id: biz.role_id.clone(),
            role_name: biz.role_name.clone(),
            cli: CliEngine::Hermes,
            model_id: biz.model_id.clone(),
            upstream_resolved_model: None,
            catalog_revision: biz_grant.catalog_revision.clone(),
            policy_revision: biz_grant.policy_revision.clone(),
            execution_mode: biz_runtime.execution_mode.clone(),
            hermes_home: biz_runtime
                .hermes_home
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            opencode_cwd: None,
            codex_home: None,
            worktree_path: None,
            protected_roots_enforced: biz_runtime.protected_roots_count,
        },
        WorkflowRunTrace {
            run_id: arch_run_id.clone(),
            role_id: arch.role_id.clone(),
            role_name: arch.role_name.clone(),
            cli: CliEngine::OpenCode,
            model_id: arch.model_id.clone(),
            upstream_resolved_model: None,
            catalog_revision: arch_grant.catalog_revision.clone(),
            policy_revision: arch_grant.policy_revision.clone(),
            execution_mode: arch_runtime.execution_mode.clone(),
            hermes_home: None,
            opencode_cwd: Some(opencode_cwd.to_string_lossy().into_owned()),
            codex_home: None,
            worktree_path: None,
            protected_roots_enforced: arch_runtime.protected_roots_count,
        },
    ];

    let design_state = DesignWorkflowState {
        stage: stage.clone(),
        rework_round: executed_rework_round,
        max_auto_rework,
        business_artifact_id: Some(biz_ver.artifact_id.clone()),
        business_latest_version: biz_ver.version,
        architect_artifact_id: Some(arch_ver.artifact_id.clone()),
        architect_latest_version: arch_ver.version,
        no_source_contract: DesignNoSourceContract {
            has_local_code: session.has_local_code,
            opencode_cwd: opencode_cwd.to_string_lossy().into_owned(),
            shell_disabled: true,
            repos_read_only: true,
            pinned_knowledge_snapshot_id: session.pinned_knowledge_snapshot_id.clone(),
            read_only_summary_only,
            needs_source_markers,
        },
        same_model_notice: same_model_notice.clone(),
        divergences,
        runs,
    };

    session.workflow = Some(TaskWorkflowState {
        design: Some(design_state.clone()),
        ..Default::default()
    });

    let _ = coord.transition_task(
        &session.task_id,
        TaskState::WaitingUser,
        Some(if stage == "divergence_adjudication" {
            "design_divergence_awaiting_human"
        } else {
            "design_ready_for_acceptance"
        }),
    );
    session.state = TaskState::WaitingUser.as_str().to_string();
    session.updated_at = Utc::now().to_rfc3339();
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "artifact".into(),
        timestamp: session.updated_at.clone(),
        actor_role_id: Some(arch.role_id.clone()),
        actor_role_name: Some(format!("{} + {}", biz.role_name, arch.role_name)),
        actor_cli: Some(CliEngine::OpenCode),
        text: if stage == "divergence_adjudication" {
            format!(
                "设计模式已完成双文档起草与 {executed_rework_round}/{max_auto_rework} 轮互审；存在未决分歧，已暂停并呈现双方立场与依据交你裁决。"
            )
        } else {
            format!("设计模式已完成双文档起草与 {executed_rework_round} 轮互审，待你审阅接受。")
        },
        attachments: Vec::new(),
        references: Vec::new(),
        vision_deliveries: Vec::new(),
        approval_mode: Some(session.approval_mode),
    });

    let _ = record_session_journal_event(
        coord.store(),
        &session.task_id,
        Some(&arch_run_id),
        "design_workflow_completed",
        json!({
            "stage": stage,
            "rework_round": executed_rework_round,
            "max_auto_rework": max_auto_rework,
            "business_artifact_id": biz_ver.artifact_id,
            "architect_artifact_id": arch_ver.artifact_id,
            "opencode_cwd": opencode_cwd,
        }),
    );

    let b1 = artifacts
        .get_bundle(&dir.artifacts_dir, &dir.project_id, &biz_ver.artifact_id)
        .map_err(|e| e.to_string())?;
    let b2 = artifacts
        .get_bundle(&dir.artifacts_dir, &dir.project_id, &arch_ver.artifact_id)
        .map_err(|e| e.to_string())?;
    Ok((vec![b1, b2], design_state))
}

pub fn adjudicate_design_divergence(
    account_id: &str,
    dir: &LocalProjectDir,
    artifacts: &LocalArtifactStore,
    coord: &PersistentCoordinator,
    session: &mut StoredTaskSession,
    req: AdjudicateDesignDivergenceRequest,
) -> Result<DesignWorkflowState, String> {
    if !matches!(
        req.resolution.as_str(),
        "adopt_business" | "adopt_architect" | "custom_decision" | "accepted_exception"
    ) {
        return Err(format!("非法裁决类型：{}", req.resolution));
    }
    let clean_note = req.note.trim();
    if clean_note.is_empty() {
        return Err("分歧裁决必须填写裁决理由或结论说明".to_string());
    }

    let wf = session
        .workflow
        .as_mut()
        .and_then(|w| w.design.as_mut())
        .ok_or_else(|| "当前任务尚未生成设计互审工作流状态".to_string())?;

    let div = wf
        .divergences
        .iter_mut()
        .find(|d| d.divergence_id == req.divergence_id)
        .ok_or_else(|| format!("未找到分歧项：{}", req.divergence_id))?;

    let now = Utc::now().to_rfc3339();
    div.resolution = Some(req.resolution.clone());
    div.resolution_note = Some(clean_note.to_string());
    div.resolved_by_account_id = Some(account_id.to_string());
    div.resolved_at = Some(now.clone());

    // Resolve blocking review finding on business artifact if present.
    if let Some(ref biz_art_id) = wf.business_artifact_id {
        if let Ok(bundle) = artifacts.get_bundle(&dir.artifacts_dir, &dir.project_id, biz_art_id) {
            for rev in &bundle.reviews {
                for f in &rev.findings {
                    if !f.resolved && f.finding_id == "f-div-locking" {
                        let _ = artifacts.resolve_review_finding(
                            &dir.artifacts_dir,
                            biz_art_id,
                            &rev.review_id,
                            &f.finding_id,
                        );
                    }
                }
            }
        }
    }

    let all_resolved = wf.divergences.iter().all(|d| d.resolution.is_some());
    if all_resolved {
        wf.stage = "ready_for_acceptance".into();
    }
    let updated_state = wf.clone();

    session.updated_at = now.clone();
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "perm".into(),
        timestamp: now,
        actor_role_id: None,
        actor_role_name: Some(account_id.to_string()),
        actor_cli: None,
        text: format!(
            "真人分歧裁决已完成（{} -> {}）：{}",
            req.divergence_id, req.resolution, clean_note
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
        "design_divergence_adjudicated",
        json!({
            "divergence_id": req.divergence_id,
            "resolution": req.resolution,
            "note": clean_note,
            "all_resolved": all_resolved,
        }),
    );

    Ok(updated_state)
}

#[allow(dead_code)]
fn _ensure_unused_path(_p: &Path) {}
