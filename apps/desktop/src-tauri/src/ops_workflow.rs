//! Step 24 Ops Mode workflow (01 §3, §4, §8; 06 §4, §8, §13.2; D10; A08):
//! - Four-layer enforcement of 06 §8 dual-layer rules: Hermes & research-class roles are strictly
//!   forbidden from entering Ops mode or obtaining `environment.deploy` (even via delegation/tampering);
//! - D10: Managed CI/Deployment MCP connector (`rj-ci-deploy`) only; rejects local Shell
//!   troubleshooting exceptions (e.g. direct `ssh`/`kubectl`);
//! - Structured Deployment Approval Ticket + single-use `HumanActionConfirmation` (`EnvironmentDeploy`
//!   never exempted in `FullAccess` mode);
//! - Timeout / unconfirmed stop transitions to `TaskState::OutcomeUnknown` with persistent write lock,
//!   blocks direct retry, requires `query_deploy_status` check before resolution, and supports `01 §8`
//!   manual write-lock release preserving `"停止未确认（已手动释放）"`.

use std::sync::Arc;

use chrono::Utc;
use rj_agent_adapter::CliEngine;
use rj_approval::{ApprovalAction, ApprovalService, HumanActionConfirmation};
use rj_artifact_store::{
    ArtifactBundleView, ArtifactProducer, ArtifactTable, CreateArtifactVersionInput,
    LocalArtifactStore,
};
use rj_auth::AuthorizedProject;
use rj_browser_bridge::BrowserBridgeService;
use rj_coordinator::{PersistentCoordinator, TaskState};
use rj_egress_proxy::EgressProxyService;
use rj_knowledge::{KnowledgeAuthContext, LocalKnowledgeStore};
use rj_managed_git::{
    CheckoutOrFetchRequest, ManagedGitService, RepositoryAction, WorktreeCreateRequest,
};
use rj_model_broker::ModelBrokerService;
use rj_roles::{
    default_model_catalog, LocalRoleStore, ModelCatalogEntry, ProjectCapabilityContext, RoleBundle,
    TaskMode, CAP_ENVIRONMENT_DEPLOY, CAP_REPOSITORY_CHECKOUT,
};
use rj_run_supervisor::{ControlledPointMonitor, LocalRunSupervisor};
use rj_tool_broker::{
    DeployExecutionStatus, DeployReleaseRequest, RemoteDeployState, ToolBrokerService,
};
use rj_workspace::{LocalProjectDir, WorkspaceBinding};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::dev_workflow::{
    build_dev_project_ctx, ensure_valid_gitlab_pat, find_assignment_or_builtin,
    has_outcome_unknown_lock, request_repository_grant_from_cloud, roles_map_from_store,
};
use crate::task_session::{
    build_participants, build_participants_with_platform,
    freeze_and_launch_coordinator_run_with_id, record_session_journal_event,
    register_task_run_in_approval_with_cloud_grants, OpsApprovalTicket, OpsDeployExecutionRecord,
    OpsDeployStatusCheck, OpsWorkflowState, StoredTaskSession, TaskWorkflowState, TimelineEvent,
    WorkflowRunTrace,
};
use crate::workflows::{
    authorize_run_with_cloud, cli_engine_display_name, prepare_managed_cli_runtime,
    run_prepared_cli_turn, CliBinaryRegistry,
};

pub const D10_BOUNDARY_NOTICE: &str = "D10 边界：首版运维仅限受管部署/CI MCP 连接器（rj-ci-deploy），不开放本机 Shell 排障例外；云端 RBAC 不宣称阻断同 OS 用户在本机终端直连 SSH/kubectl。";
pub const DEFAULT_ALLOWED_DEPLOY_ENVIRONMENTS: &[&str] = &["staging", "production"];

fn validate_allowed_deploy_environment(env_name: &str) -> Result<(), String> {
    if !DEFAULT_ALLOWED_DEPLOY_ENVIRONMENTS.contains(&env_name) {
        return Err(format!(
            "目标环境 '{env_name}' 不在允许的受管部署环境白名单（{}）内",
            DEFAULT_ALLOWED_DEPLOY_ENVIRONMENTS.join(", ")
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RunOpsWorkflowRequest {
    pub task_id: String,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    /// Optional explicit request to check out source code in Ops mode ("代码（需要时获取）").
    #[serde(default)]
    pub checkout_source: Option<bool>,
    #[serde(default)]
    pub base_ref: Option<String>,
    /// Negative test / guard flag: attempting local shell troubleshooting (D10) must be blocked.
    #[serde(default)]
    pub attempt_local_shell_troubleshooting: Option<bool>,
    #[serde(default)]
    pub local_shell_command: Option<String>,
    /// Negative test / guard fields: attempting indirect delegation to Hermes or research-class role.
    #[serde(default)]
    pub delegate_role_id: Option<String>,
    #[serde(default)]
    pub delegate_cli: Option<CliEngine>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestOpsDeployApprovalRequest {
    pub task_id: String,
    pub environment: String,
    pub release_version: String,
    pub rollback_plan: String,
    pub verification_criteria: String,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub delegate_role_id: Option<String>,
    #[serde(default)]
    pub delegate_cli: Option<CliEngine>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmOpsDeployRequest {
    pub task_id: String,
    pub ticket_id: String,
    pub confirmation_id: String,
    pub approved: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckOpsDeployStatusRequest {
    pub task_id: String,
    #[serde(default)]
    pub ticket_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveOpsOutcomeUnknownRequest {
    pub task_id: String,
    /// `"confirm_deployed" | "confirm_not_deployed_or_rolled_back"`
    pub resolution: String,
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualReleaseOpsWriteLockRequest {
    pub task_id: String,
    pub reason: String,
}

fn validate_ops_actor_rules(
    cli: CliEngine,
    role: &RoleBundle,
    delegate_role_id: Option<&str>,
    delegate_cli: Option<CliEngine>,
    roles_store: &LocalRoleStore,
) -> Result<(), String> {
    if cli == CliEngine::Hermes || delegate_cli == Some(CliEngine::Hermes) {
        return Err(
            "06 §8 CLI 层硬规则拒绝：运维模式严禁使用或间接委派 Hermes（包括直接配置、改任务 JSON 或委派）"
                .to_string(),
        );
    }
    if role.version.content.meta.is_research_class
        || role.version.content.meta.inherited_research_class
    {
        return Err(format!(
            "06 §8 角色层硬规则拒绝：调研类角色「{}」禁止进入运维模式或获得部署权限",
            role.version.content.guidance.name
        ));
    }
    if let Some(del_id) = delegate_role_id.map(str::trim).filter(|s| !s.is_empty()) {
        let del_role = roles_store
            .get_role(del_id)
            .ok_or_else(|| format!("未找到被委派角色 '{del_id}'"))?;
        if del_role.version.content.meta.is_research_class
            || del_role.version.content.meta.inherited_research_class
        {
            return Err(format!(
                "06 §8 角色层硬规则拒绝：禁止运维任务间接委派调研类角色「{}」（{}）",
                del_role.version.content.guidance.name, del_id
            ));
        }
    }
    Ok(())
}

fn ensure_ops_state_mut(session: &mut StoredTaskSession) -> &mut OpsWorkflowState {
    let wf = session
        .workflow
        .get_or_insert_with(TaskWorkflowState::default);
    wf.ops.get_or_insert_with(|| OpsWorkflowState {
        stage: "initialized".into(),
        connector_name: "rj-ci-deploy".into(),
        d10_boundary_notice: D10_BOUNDARY_NOTICE.into(),
        write_lock_held: false,
        stop_outcome_note: None,
        diagnostic_logs: Vec::new(),
        diagnostic_artifact_id: None,
        diagnostic_artifact_version: None,
        approval_tickets: Vec::new(),
        executions: Vec::new(),
        last_status_check: None,
        runs: Vec::new(),
    })
}

/// Executes Step 24 Ops Mode read-only diagnostics (and optional source checkout), enforcing
/// 06 §8 dual-layer rules and D10 managed-connector-only boundaries (no local shell troubleshooting).
#[allow(clippy::too_many_arguments)]
pub async fn execute_ops_workflow(
    cloud_base_url: &str,
    bearer_token: &str,
    workspace: Option<&WorkspaceBinding>,
    account_id: &str,
    dir: &LocalProjectDir,
    auth_proj: &AuthorizedProject,
    base_project_ctx: &ProjectCapabilityContext,
    knowledge_auth: &KnowledgeAuthContext,
    _knowledge_store: &LocalKnowledgeStore,
    artifacts: &LocalArtifactStore,
    coord: &PersistentCoordinator,
    roles_store: &LocalRoleStore,
    catalog: &[ModelCatalogEntry],
    approval: &Arc<ApprovalService>,
    supervisor: &Arc<LocalRunSupervisor>,
    recheck_monitor: &Arc<ControlledPointMonitor>,
    model_broker: &Arc<ModelBrokerService>,
    broker_base_url: &str,
    upstream_model_url: &str,
    tool_broker: &Arc<ToolBrokerService>,
    egress_proxy: &Arc<EgressProxyService>,
    browser_bridge: &Arc<BrowserBridgeService>,
    managed_git: &Arc<ManagedGitService>,
    cli_registry: &CliBinaryRegistry,
    session: &mut StoredTaskSession,
    req: RunOpsWorkflowRequest,
) -> Result<(Vec<ArtifactBundleView>, OpsWorkflowState), String> {
    if session.mode != TaskMode::Ops {
        return Err("当前任务不是运维模式（ops）".to_string());
    }
    if has_outcome_unknown_lock(coord, &session.task_id)? {
        return Err(
            "当前任务处于 outcome_unknown 并持有写锁，禁止直接重试或新建诊断 Run，请先核查远端实际状态并完成解锁"
                .to_string(),
        );
    }

    // D10 hard block: no local Shell troubleshooting exception in v1 Ops mode.
    if req.attempt_local_shell_troubleshooting.unwrap_or(false)
        || req
            .local_shell_command
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    {
        let cmd_txt = req
            .local_shell_command
            .as_deref()
            .unwrap_or("<local_shell_troubleshooting>");
        let _ = record_session_journal_event(
            coord.store(),
            &session.task_id,
            session.active_run_id.as_deref(),
            "ops_d10_local_shell_blocked",
            json!({ "attempted_command": cmd_txt }),
        );
        return Err(format!(
            "D10 拒绝：首版运维仅限受管部署/CI MCP 连接器（rj-ci-deploy），不开放本机 Shell 排障例外（拦截命令：{cmd_txt}）。"
        ));
    }

    let env_name = req
        .environment
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("staging");
    validate_allowed_deploy_environment(env_name)?;

    let roles_by_id = roles_map_from_store(roles_store);
    let effective_catalog = if catalog.is_empty() {
        default_model_catalog()
    } else {
        catalog.to_vec()
    };
    let assignments = session
        .mode_config_session
        .frozen_assignments
        .as_deref()
        .unwrap_or(&session.mode_config_session.current_assignments)
        .to_vec();

    // Verify all assignments in Ops session respect §8 (cannot smuggle Hermes/research via task JSON).
    for a in &assignments {
        if let Some(bundle) = roles_store.get_role(&a.role_id) {
            if let Err(err) = validate_ops_actor_rules(
                a.cli,
                &bundle,
                req.delegate_role_id.as_deref(),
                req.delegate_cli,
                roles_store,
            ) {
                let _ = record_session_journal_event(
                    coord.store(),
                    &session.task_id,
                    None,
                    "ops_dual_layer_rule_blocked",
                    json!({ "role_id": a.role_id, "cli": a.cli, "error": err }),
                );
                return Err(err);
            }
        } else if a.cli == CliEngine::Hermes {
            return Err("06 §8 CLI 层硬规则拒绝：运维模式严禁 Hermes".to_string());
        }
    }

    let (ops_assign, ops_role) =
        find_assignment_or_builtin(&assignments, roles_store, "r-ops", CliEngine::Codex)
            .ok_or_else(|| "缺少运维工程师角色定义 r-ops".to_string())?;
    validate_ops_actor_rules(
        ops_assign.cli,
        &ops_role,
        req.delegate_role_id.as_deref(),
        req.delegate_cli,
        roles_store,
    )?;
    // Resolve real CLI binary upfront before authorizing Runs, checking out code, or writing artifacts.
    let cli_binary = cli_registry.resolve(ops_assign.cli)?;

    let repos_dir = dir.project_dir.join("repos");
    let repo_dir = repos_dir.join("main");
    let lock_path = repos_dir.join("main.lock");
    let ops_worktree_dir = dir
        .project_dir
        .join("worktrees")
        .join(&session.task_id)
        .join("ops");

    // Optional on-demand source checkout in Ops mode ("代码（需要时获取）", 01 §3 / §6).
    let mut has_local_repo = repo_dir.join(".git").is_dir();
    if req.checkout_source.unwrap_or(false) && !has_local_repo {
        if !base_project_ctx
            .granted_capabilities
            .contains(CAP_REPOSITORY_CHECKOUT)
        {
            return Err("缺少 repository.checkout 权限，运维模式无法拉取源码".to_string());
        }
        let gitlab_instance_id = auth_proj
            .gitlab_instance_id
            .clone()
            .ok_or_else(|| "项目未绑定云端登记 GitLab 实例，无法取码".to_string())?;
        let canonical_repo_https_url = auth_proj
            .canonical_repo_https_url
            .clone()
            .ok_or_else(|| "项目未绑定云端登记 HTTPS 仓库地址，无法取码".to_string())?;
        ensure_valid_gitlab_pat(managed_git, account_id, &gitlab_instance_id)?;

        let pre_ctx = build_dev_project_ctx(base_project_ctx, None, None, true);
        let cli_platform = cli_registry.resolve_platform_capabilities_with_workspace(
            workspace.map(|wb| wb.root_path.as_path()),
        );
        let pre_parts = build_participants_with_platform(
            std::slice::from_ref(&ops_assign),
            &roles_by_id,
            &effective_catalog,
            &pre_ctx,
            TaskMode::Ops,
            true,
            &cli_platform,
        );
        let pre_part = pre_parts.into_iter().next().ok_or("无法解析运维参与者")?;
        let co_auth = authorize_run_with_cloud(
            cloud_base_url,
            bearer_token,
            session,
            &pre_part,
            &ops_role,
            session.approval_mode,
        )
        .await?;
        let base_ref = req
            .base_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("main");
        let checkout_grant = request_repository_grant_from_cloud(
            cloud_base_url,
            bearer_token,
            account_id,
            &dir.project_id,
            &co_auth.run_id,
            &gitlab_instance_id,
            &canonical_repo_https_url,
            base_ref,
            RepositoryAction::Checkout,
        )
        .await?;
        managed_git
            .checkout_or_fetch(CheckoutOrFetchRequest {
                grant: checkout_grant,
                granted_capabilities: base_project_ctx.granted_capabilities.clone(),
                repo_dir: repo_dir.clone(),
                lock_path: lock_path.clone(),
                task_id: session.task_id.clone(),
                allow_approved_submodules: false,
            })
            .await
            .map_err(|e| format!("运维按需取码失败：{e}"))?;
        let (head_sha, head_tree) = managed_git
            .read_head_commit_and_tree(&repo_dir)
            .map_err(|e| format!("读取仓库 HEAD 失败：{e}"))?;
        managed_git
            .create_independent_worktree(WorktreeCreateRequest {
                task_id: session.task_id.clone(),
                run_id: co_auth.run_id,
                repo_dir: repo_dir.clone(),
                lock_path: lock_path.clone(),
                worktree_dir: ops_worktree_dir.clone(),
                expected_commit_hash: head_sha,
                expected_tree_hash: Some(head_tree),
                allow_approved_submodules: false,
            })
            .map_err(|e| format!("创建运维工作树失败：{e}"))?;
        has_local_repo = true;
        session.has_local_code = true;
    }

    let ops_ctx = build_dev_project_ctx(
        base_project_ctx,
        has_local_repo.then_some(ops_worktree_dir.as_path()),
        None,
        has_local_repo,
    );
    let cli_platform = cli_registry
        .resolve_platform_capabilities_with_workspace(workspace.map(|wb| wb.root_path.as_path()));
    let ops_parts = build_participants_with_platform(
        std::slice::from_ref(&ops_assign),
        &roles_by_id,
        &effective_catalog,
        &ops_ctx,
        TaskMode::Ops,
        has_local_repo,
        &cli_platform,
    );
    let ops_part = ops_parts
        .into_iter()
        .next()
        .ok_or_else(|| "无法解析运维工程师参与者".to_string())?;
    if !ops_part.effective_capabilities.compatible || !ops_part.available {
        return Err(format!(
            "运维工程师「{}」不兼容或模型不可用",
            ops_part.role_name
        ));
    }

    let ops_grant = authorize_run_with_cloud(
        cloud_base_url,
        bearer_token,
        session,
        &ops_part,
        &ops_role,
        session.approval_mode,
    )
    .await?;
    let ops_run_id = freeze_and_launch_coordinator_run_with_id(
        coord,
        session,
        &effective_catalog,
        Some(&ops_grant.run_id),
    )?;

    let ops_runtime = prepare_managed_cli_runtime(
        workspace,
        account_id,
        dir,
        &ops_ctx,
        knowledge_auth,
        session,
        &ops_part,
        &ops_role,
        &ops_grant,
        approval,
        supervisor,
        recheck_monitor,
        model_broker,
        broker_base_url,
        upstream_model_url,
        tool_broker,
        egress_proxy,
        browser_bridge,
        Some(managed_git),
        has_local_repo.then_some(ops_worktree_dir.as_path()),
        cli_binary,
        #[cfg(test)]
        cli_registry.skip_codex_prewarm,
    )
    .await?;

    // Read-only logs via managed connector `rj-ci-deploy.read_logs` when configured;
    // when unconfigured in production, honestly record unconfigured status instead of fabricating logs.
    let (service_name, diagnostic_logs, connector_status_note) = if tool_broker
        .has_deploy_connector()
    {
        let logs = tool_broker
            .controlled_deploy_read_logs(
                &ops_run_id,
                &dir.project_id,
                env_name,
                req.service.as_deref(),
                50,
            )
            .map_err(|e| format!("受管连接器读取日志失败：{e}"))?;
        (
            logs.service,
            logs.lines,
            "受管连接器 `rj-ci-deploy.read_logs`（已连接，只读诊断）".to_string(),
        )
    } else {
        let svc = req
            .service
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_string();
        let unconfigured_note =
            "未配置真实 CI/CD 部署连接器（rj-ci-deploy）：仅执行只读本地分析，无法获取远端日志或执行远端部署"
                .to_string();
        (svc, vec![unconfigured_note.clone()], unconfigured_note)
    };

    let task_prompt = req
        .prompt
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("经受管连接器进行只读日志诊断并拟定变更验证计划");

    let ops_cli_prompt = format!(
        "【运维诊断与发布准备 · {env_name}】\n\
         任务：{}\n\
         运维诉求：{task_prompt}\n\
         目标环境：`{env_name}`\n\
         目标服务：`{service_name}`\n\
         连接器状态：{connector_status_note}\n\
         边界约束：{D10_BOUNDARY_NOTICE}\n\n\
         受管连接器日志摘要：\n```\n{}\n```\n\
         请给出诊断结论、回滚预案检查要点与风险提示（禁止任何本地 Shell 越权建议）。",
        session.title,
        diagnostic_logs.join("\n")
    );
    let (live_diag_body, upstream_resolved_model) = run_prepared_cli_turn(
        ops_part.cli,
        &ops_runtime,
        &ops_run_id,
        &ops_cli_prompt,
        model_broker,
    )
    .await?;

    let existing_diag_id = session
        .workflow
        .as_ref()
        .and_then(|w| w.ops.as_ref())
        .and_then(|o| o.diagnostic_artifact_id.clone());

    let diag_art = artifacts
        .create_version(
            &dir.artifacts_dir,
            CreateArtifactVersionInput {
                artifact_id: existing_diag_id,
                project_id: dir.project_id.clone(),
                task_id: session.task_id.clone(),
                account_id: account_id.to_string(),
                kind: "ops_diagnostic_report".into(),
                format: "markdown".into(),
                title: format!("{} · 运维诊断报告", session.title),
                summary: format!(
                    "运维诊断（环境：{env_name}，服务：{service_name}，日志 {} 条）",
                    diagnostic_logs.len()
                ),
                body_markdown: format!(
                    "# 运维诊断与发布准备（{env_name}）\n\n\
                     - 目标环境：`{env_name}`\n\
                     - 目标服务：`{service_name}`\n\
                     - 任务诉求：{task_prompt}\n\
                     - 连接器状态：{connector_status_note}\n\
                     - {D10_BOUNDARY_NOTICE}\n\n\
                     ## 日志摘要\n```\n{}\n```\n\n\
                     ## 运维 Agent 诊断分析\n{live_diag_body}\n",
                    diagnostic_logs.join("\n")
                ),
                tables: vec![ArtifactTable {
                    title: "运维诊断元数据".into(),
                    headers: vec!["字段".into(), "值".into()],
                    rows: vec![
                        vec!["environment".into(), env_name.to_string()],
                        vec!["service".into(), service_name.clone()],
                        vec!["connector".into(), "rj-ci-deploy".into()],
                        vec![
                            "connector_configured".into(),
                            tool_broker.has_deploy_connector().to_string(),
                        ],
                        vec![
                            "has_deploy_capability".into(),
                            base_project_ctx
                                .granted_capabilities
                                .contains(CAP_ENVIRONMENT_DEPLOY)
                                .to_string(),
                        ],
                    ],
                }],
                citations: Vec::new(),
                evidence_gaps: Vec::new(),
                input_versions: Vec::new(),
                producer: ArtifactProducer {
                    actor_type: "agent".into(),
                    role_id: ops_part.role_id.clone(),
                    role_name: ops_part.role_name.clone(),
                    cli: Some(cli_engine_display_name(ops_part.cli).into()),
                    model_id: Some(ops_part.model_id.clone()),
                    upstream_resolved_model: Some(
                        upstream_resolved_model
                            .clone()
                            .unwrap_or_else(|| "upstream_undisclosed".into()),
                    ),
                    run_id: Some(ops_run_id.clone()),
                },
            },
        )
        .map_err(|e| e.to_string())?;

    let trace = WorkflowRunTrace {
        run_id: ops_run_id.clone(),
        role_id: ops_part.role_id.clone(),
        role_name: ops_part.role_name.clone(),
        cli: ops_part.cli,
        model_id: ops_part.model_id.clone(),
        upstream_resolved_model,
        catalog_revision: ops_grant.catalog_revision,
        policy_revision: ops_grant.policy_revision,
        execution_mode: ops_runtime.execution_mode,
        hermes_home: None,
        opencode_cwd: None,
        codex_home: ops_runtime
            .codex_home
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        worktree_path: ops_runtime
            .worktree_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        protected_roots_enforced: ops_runtime.protected_roots_count,
    };

    let ops_state = {
        let ops = ensure_ops_state_mut(session);
        ops.stage = "diagnostics_ready".into();
        ops.diagnostic_logs = diagnostic_logs;
        ops.diagnostic_artifact_id = Some(diag_art.artifact_id.clone());
        ops.diagnostic_artifact_version = Some(diag_art.version);
        ops.runs.push(trace);
        ops.clone()
    };

    let _ = coord.transition_task(
        &session.task_id,
        TaskState::WaitingUser,
        Some("ops_diagnostics_ready"),
    );
    session.state = TaskState::WaitingUser.as_str().to_string();
    session.updated_at = Utc::now().to_rfc3339();
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "artifact".into(),
        timestamp: session.updated_at.clone(),
        actor_role_id: Some(ops_part.role_id),
        actor_role_name: Some(ops_part.role_name),
        actor_cli: Some(ops_part.cli),
        text: format!(
            "已完成受管连接器只读日志诊断（{env_name}/{service_name}，{} 条日志），生成运维诊断报告 v{}。",
            ops_state.diagnostic_logs.len(),
            diag_art.version
        ),
        attachments: Vec::new(),
        references: Vec::new(),
        vision_deliveries: Vec::new(),
        approval_mode: Some(session.approval_mode),
    });
    let _ = record_session_journal_event(
        coord.store(),
        &session.task_id,
        Some(&ops_run_id),
        "ops_diagnostics_completed",
        json!({
            "environment": env_name,
            "service": service_name,
            "artifact_id": diag_art.artifact_id,
            "artifact_version": diag_art.version,
        }),
    );

    let bundle = artifacts
        .get_bundle(&dir.artifacts_dir, &dir.project_id, &diag_art.artifact_id)
        .map_err(|e| e.to_string())?;
    Ok((vec![bundle], ops_state))
}

#[allow(clippy::too_many_arguments)]
pub async fn request_ops_deploy_approval(
    cloud_base_url: &str,
    bearer_token: &str,
    account_id: &str,
    dir: &LocalProjectDir,
    base_project_ctx: &ProjectCapabilityContext,
    coord: &PersistentCoordinator,
    roles_store: &LocalRoleStore,
    catalog: &[ModelCatalogEntry],
    approval: &Arc<ApprovalService>,
    session: &mut StoredTaskSession,
    req: RequestOpsDeployApprovalRequest,
) -> Result<OpsWorkflowState, String> {
    if session.mode != TaskMode::Ops {
        return Err("仅运维模式支持部署审批单".to_string());
    }
    if has_outcome_unknown_lock(coord, &session.task_id)? {
        return Err(
            "当前任务处于 outcome_unknown 并持有写锁，禁止提交新部署审批单或重试，请先核查远端实际状态"
                .to_string(),
        );
    }
    if !base_project_ctx
        .granted_capabilities
        .contains(CAP_ENVIRONMENT_DEPLOY)
    {
        return Err("缺少 environment.deploy 权限，拒绝发起部署审批单".to_string());
    }

    let env_name = req.environment.trim();
    let rel_ver = req.release_version.trim();
    let rollback_plan = req.rollback_plan.trim();
    let verification = req.verification_criteria.trim();
    if env_name.is_empty()
        || rel_ver.is_empty()
        || rollback_plan.is_empty()
        || verification.is_empty()
    {
        return Err(
            "部署审批单必填字段不完整：environment、release_version、rollback_plan、verification_criteria 均不能为空"
                .to_string(),
        );
    }
    validate_allowed_deploy_environment(env_name)?;

    let effective_catalog = if catalog.is_empty() {
        default_model_catalog()
    } else {
        catalog.to_vec()
    };
    let assignments = session
        .mode_config_session
        .frozen_assignments
        .as_deref()
        .unwrap_or(&session.mode_config_session.current_assignments)
        .to_vec();
    let (ops_assign, ops_role) =
        find_assignment_or_builtin(&assignments, roles_store, "r-ops", CliEngine::Codex)
            .ok_or_else(|| "缺少运维工程师角色定义 r-ops".to_string())?;
    validate_ops_actor_rules(
        ops_assign.cli,
        &ops_role,
        req.delegate_role_id.as_deref(),
        req.delegate_cli,
        roles_store,
    )?;

    let roles_by_id = roles_map_from_store(roles_store);
    let ops_ctx = build_dev_project_ctx(base_project_ctx, None, None, session.has_local_code);
    let ops_parts = build_participants(
        std::slice::from_ref(&ops_assign),
        &roles_by_id,
        &effective_catalog,
        &ops_ctx,
        TaskMode::Ops,
        session.has_local_code,
    );
    let ops_part = ops_parts
        .into_iter()
        .next()
        .ok_or_else(|| "无法解析运维参与者".to_string())?;

    let grant = authorize_run_with_cloud(
        cloud_base_url,
        bearer_token,
        session,
        &ops_part,
        &ops_role,
        session.approval_mode,
    )
    .await?;

    register_task_run_in_approval_with_cloud_grants(
        approval,
        session,
        &ops_ctx,
        &ops_part,
        &grant.run_id,
        Some(&grant.granted_capabilities),
        &[],
    )?;

    let idempotency_key = req
        .idempotency_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            format!(
                "deploy-{}-{}-{}",
                session.task_id,
                env_name,
                &Uuid::new_v4().simple().to_string()[..8]
            )
        });

    if let Some(existing_ops) = session.workflow.as_ref().and_then(|w| w.ops.as_ref()) {
        if let Some(dup) = existing_ops
            .approval_tickets
            .iter()
            .find(|t| t.idempotency_key == idempotency_key)
        {
            if dup.status == "outcome_unknown" {
                return Err(format!(
                    "幂等键 '{idempotency_key}' 处于 outcome_unknown 状态，禁止复用重试"
                ));
            }
            if dup.environment != env_name || dup.release_version != rel_ver {
                return Err(format!(
                    "幂等键 '{idempotency_key}' 已绑定至 {}@{}，禁止用于不同目标",
                    dup.environment, dup.release_version
                ));
            }
        }
    }

    let deploy_action = ApprovalAction::EnvironmentDeploy {
        target: format!("{env_name}:{rel_ver}"),
    };
    let eval = approval
        .evaluate_run_action(&grant.run_id, &deploy_action)
        .map_err(|e| e.to_string())?;
    let pending = approval
        .request_human_confirmation(&grant.run_id, &deploy_action, &eval)
        .map_err(|e| e.to_string())?;

    let ticket = OpsApprovalTicket {
        ticket_id: format!("tkt-{}", &Uuid::new_v4().simple().to_string()[..10]),
        run_id: grant.run_id.clone(),
        environment: env_name.to_string(),
        release_version: rel_ver.to_string(),
        idempotency_key: idempotency_key.clone(),
        rollback_plan: rollback_plan.to_string(),
        verification_criteria: verification.to_string(),
        confirmation_id: pending.confirmation_id,
        action_fingerprint: pending.action_fingerprint,
        status: "pending".into(),
        created_at: Utc::now().to_rfc3339(),
        decided_at: None,
    };

    let updated = {
        let ops = ensure_ops_state_mut(session);
        ops.stage = "awaiting_deploy_approval".into();
        ops.approval_tickets.push(ticket.clone());
        ops.clone()
    };

    session.updated_at = Utc::now().to_rfc3339();
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "perm".into(),
        timestamp: session.updated_at.clone(),
        actor_role_id: None,
        actor_role_name: Some(account_id.to_string()),
        actor_cli: None,
        text: format!(
            "已提交运维部署审批单 {}：环境 `{}` 版本 `{}`（幂等键 `{}`），等待真人逐次确认。",
            ticket.ticket_id, ticket.environment, ticket.release_version, ticket.idempotency_key
        ),
        attachments: Vec::new(),
        references: Vec::new(),
        vision_deliveries: Vec::new(),
        approval_mode: Some(session.approval_mode),
    });
    let _ = record_session_journal_event(
        coord.store(),
        &session.task_id,
        Some(&grant.run_id),
        "ops_deploy_approval_requested",
        json!({
            "project_id": dir.project_id,
            "ticket_id": ticket.ticket_id,
            "environment": ticket.environment,
            "release_version": ticket.release_version,
            "idempotency_key": ticket.idempotency_key,
            "confirmation_id": ticket.confirmation_id,
        }),
    );

    Ok(updated)
}

#[allow(clippy::too_many_arguments)]
pub fn confirm_and_execute_ops_deploy(
    account_id: &str,
    dir: &LocalProjectDir,
    base_project_ctx: &ProjectCapabilityContext,
    artifacts: &LocalArtifactStore,
    coord: &PersistentCoordinator,
    catalog: &[ModelCatalogEntry],
    approval: &Arc<ApprovalService>,
    tool_broker: &Arc<ToolBrokerService>,
    session: &mut StoredTaskSession,
    req: ConfirmOpsDeployRequest,
) -> Result<OpsWorkflowState, String> {
    if session.mode != TaskMode::Ops {
        return Err("仅运维模式支持执行受管部署".to_string());
    }
    if has_outcome_unknown_lock(coord, &session.task_id)? {
        return Err(
            "当前任务处于 outcome_unknown 并持有写锁，禁止直接重试部署！请先查询远端实际状态并完成核查解锁"
                .to_string(),
        );
    }

    let ticket = session
        .workflow
        .as_ref()
        .and_then(|w| w.ops.as_ref())
        .and_then(|o| {
            o.approval_tickets
                .iter()
                .find(|t| t.ticket_id == req.ticket_id)
                .cloned()
        })
        .ok_or_else(|| format!("未找到部署审批单：{}", req.ticket_id))?;

    if ticket.confirmation_id != req.confirmation_id {
        return Err("confirmation_id 与部署审批单不匹配".to_string());
    }
    if ticket.status != "pending" {
        return Err(format!("部署审批单状态已结束：{}", ticket.status));
    }

    let conf = HumanActionConfirmation {
        confirmation_id: ticket.confirmation_id.clone(),
        run_id: ticket.run_id.clone(),
        action_fingerprint: ticket.action_fingerprint.clone(),
        approved: req.approved,
        approved_by: account_id.to_string(),
    };

    if !req.approved {
        let _ = approval.grant_human_confirmation(conf);
        let now = Utc::now().to_rfc3339();
        let updated = {
            let ops = ensure_ops_state_mut(session);
            if let Some(t) = ops
                .approval_tickets
                .iter_mut()
                .find(|t| t.ticket_id == req.ticket_id)
            {
                t.status = "rejected".into();
                t.decided_at = Some(now.clone());
            }
            ops.stage = "deploy_rejected".into();
            ops.clone()
        };
        session.updated_at = now;
        session.timeline.push(TimelineEvent {
            event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
            kind: "perm".into(),
            timestamp: session.updated_at.clone(),
            actor_role_id: None,
            actor_role_name: Some(account_id.to_string()),
            actor_cli: None,
            text: format!(
                "用户已拒绝部署审批单 {}（{}@{}），未执行任何远端变更。",
                ticket.ticket_id, ticket.environment, ticket.release_version
            ),
            attachments: Vec::new(),
            references: Vec::new(),
            vision_deliveries: Vec::new(),
            approval_mode: Some(session.approval_mode),
        });
        let _ = record_session_journal_event(
            coord.store(),
            &session.task_id,
            Some(&ticket.run_id),
            "ops_deploy_rejected",
            json!({ "ticket_id": ticket.ticket_id }),
        );
        return Ok(updated);
    }

    if !base_project_ctx
        .granted_capabilities
        .contains(CAP_ENVIRONMENT_DEPLOY)
    {
        return Err("缺少 environment.deploy 权限，拒绝执行部署".to_string());
    }

    if !tool_broker.has_deploy_connector() {
        let err_msg =
            "未配置真实 CI/CD 部署连接器（rj-ci-deploy）：产品默认不预装模拟部署连接器，无法执行远端部署；请先配置真实 CI/CD 连接器后再试（当前审批单未标记成功）"
                .to_string();
        record_ops_deploy_failure(account_id, coord, session, &ticket, &err_msg);
        return Err(err_msg);
    }

    let effective_catalog = if catalog.is_empty() {
        default_model_catalog()
    } else {
        catalog.to_vec()
    };
    let _ = freeze_and_launch_coordinator_run_with_id(
        coord,
        session,
        &effective_catalog,
        Some(&ticket.run_id),
    )?;

    approval
        .grant_human_confirmation(conf)
        .map_err(|e| format!("记录部署真人确认失败：{e}"))?;

    let deploy_req = DeployReleaseRequest {
        project_id: dir.project_id.clone(),
        task_id: session.task_id.clone(),
        run_id: ticket.run_id.clone(),
        environment: ticket.environment.clone(),
        release_version: ticket.release_version.clone(),
        idempotency_key: ticket.idempotency_key.clone(),
        rollback_plan: ticket.rollback_plan.clone(),
        approval_ticket_id: ticket.ticket_id.clone(),
    };

    let exec = match tool_broker
        .controlled_deploy_release(&deploy_req, Some(&ticket.confirmation_id))
    {
        Ok(exec) => exec,
        Err(err) => {
            let err_msg = format!("受管部署连接器执行失败：{err}。审批单已标记为 failed（确认已消费），请重新发起部署审批单");
            record_ops_deploy_failure(account_id, coord, session, &ticket, &err_msg);
            return Err(err_msg);
        }
    };

    let now = Utc::now().to_rfc3339();
    match exec.status {
        DeployExecutionStatus::TimedOutUnknown => {
            let stop_rec = coord
                .stop_task(
                    &session.task_id,
                    false,
                    "ops_deploy_timeout_outcome_unknown",
                )
                .map_err(|e| e.to_string())?;
            let updated = {
                let ops = ensure_ops_state_mut(session);
                if let Some(t) = ops
                    .approval_tickets
                    .iter_mut()
                    .find(|t| t.ticket_id == ticket.ticket_id)
                {
                    t.status = "outcome_unknown".into();
                    t.decided_at = Some(now.clone());
                }
                ops.stage = "outcome_unknown_locked".into();
                ops.write_lock_held = true;
                ops.executions.push(OpsDeployExecutionRecord {
                    deployment_id: exec.deployment_id.clone(),
                    ticket_id: ticket.ticket_id.clone(),
                    run_id: ticket.run_id.clone(),
                    environment: exec.environment.clone(),
                    release_version: exec.release_version.clone(),
                    idempotency_key: exec.idempotency_key.clone(),
                    status: "outcome_unknown".into(),
                    detail: exec.detail.clone(),
                    artifact_id: None,
                    artifact_version: None,
                    executed_at: exec.executed_at.clone(),
                });
                ops.clone()
            };
            session.state = stop_rec.state;
            session.updated_at = now;
            session.timeline.push(TimelineEvent {
                event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
                kind: "blocked".into(),
                timestamp: session.updated_at.clone(),
                actor_role_id: None,
                actor_role_name: Some("受管部署连接器".into()),
                actor_cli: None,
                text: format!(
                    "部署超时结果未知（outcome_unknown）：{}@{}（幂等键 `{}`）。已持有任务写锁并禁止直接重试，请先查询远端实际状态。",
                    exec.environment, exec.release_version, exec.idempotency_key
                ),
                attachments: Vec::new(),
                references: Vec::new(),
                vision_deliveries: Vec::new(),
                approval_mode: Some(session.approval_mode),
            });
            let _ = record_session_journal_event(
                coord.store(),
                &session.task_id,
                Some(&ticket.run_id),
                "ops_deploy_outcome_unknown",
                json!({
                    "ticket_id": ticket.ticket_id,
                    "deployment_id": exec.deployment_id,
                    "idempotency_key": exec.idempotency_key,
                    "detail": exec.detail,
                }),
            );
            Ok(updated)
        }
        DeployExecutionStatus::Deployed | DeployExecutionStatus::RolledBack => {
            let deploy_art = artifacts
                .create_version(
                    &dir.artifacts_dir,
                    CreateArtifactVersionInput {
                        artifact_id: None,
                        project_id: dir.project_id.clone(),
                        task_id: session.task_id.clone(),
                        account_id: account_id.to_string(),
                        kind: "ops_deploy_record".into(),
                        format: "markdown".into(),
                        title: format!(
                            "{} · 部署记录 {}@{}",
                            session.title, exec.environment, exec.release_version
                        ),
                        summary: format!(
                            "受管部署完成：{}@{}（ticket={}，idem={}）",
                            exec.environment,
                            exec.release_version,
                            ticket.ticket_id,
                            exec.idempotency_key
                        ),
                        body_markdown: format!(
                            "# 受管部署执行记录\n\n\
                             - 审批单：`{}`\n\
                             - 环境：`{}`\n\
                             - 版本：`{}`\n\
                             - 幂等键：`{}`\n\
                             - 验证标准：{}\n\
                             - 回滚方案：{}\n\
                             - 执行结果：{}\n",
                            ticket.ticket_id,
                            exec.environment,
                            exec.release_version,
                            exec.idempotency_key,
                            ticket.verification_criteria,
                            ticket.rollback_plan,
                            exec.detail
                        ),
                        tables: vec![ArtifactTable {
                            title: "受管部署明细".into(),
                            headers: vec!["字段".into(), "值".into()],
                            rows: vec![
                                vec!["deployment_id".into(), exec.deployment_id.clone()],
                                vec!["ticket_id".into(), ticket.ticket_id.clone()],
                                vec!["environment".into(), exec.environment.clone()],
                                vec!["release_version".into(), exec.release_version.clone()],
                                vec!["idempotency_key".into(), exec.idempotency_key.clone()],
                            ],
                        }],
                        citations: Vec::new(),
                        evidence_gaps: Vec::new(),
                        input_versions: Vec::new(),
                        producer: ArtifactProducer {
                            actor_type: "agent".into(),
                            role_id: "r-ops".into(),
                            role_name: "运维工程师".into(),
                            cli: Some("codex".into()),
                            model_id: None,
                            upstream_resolved_model: None,
                            run_id: Some(ticket.run_id.clone()),
                        },
                    },
                )
                .map_err(|e| e.to_string())?;

            let updated = {
                let ops = ensure_ops_state_mut(session);
                if let Some(t) = ops
                    .approval_tickets
                    .iter_mut()
                    .find(|t| t.ticket_id == ticket.ticket_id)
                {
                    t.status = "executed".into();
                    t.decided_at = Some(now.clone());
                }
                ops.stage = "deploy_succeeded".into();
                ops.write_lock_held = false;
                ops.executions.push(OpsDeployExecutionRecord {
                    deployment_id: exec.deployment_id.clone(),
                    ticket_id: ticket.ticket_id.clone(),
                    run_id: ticket.run_id.clone(),
                    environment: exec.environment.clone(),
                    release_version: exec.release_version.clone(),
                    idempotency_key: exec.idempotency_key.clone(),
                    status: "deployed".into(),
                    detail: exec.detail.clone(),
                    artifact_id: Some(deploy_art.artifact_id.clone()),
                    artifact_version: Some(deploy_art.version),
                    executed_at: exec.executed_at.clone(),
                });
                ops.clone()
            };
            let _ = coord.transition_task(
                &session.task_id,
                TaskState::WaitingUser,
                Some("ops_deploy_succeeded"),
            );
            session.state = TaskState::WaitingUser.as_str().to_string();
            session.updated_at = now;
            session.timeline.push(TimelineEvent {
                event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
                kind: "perm".into(),
                timestamp: session.updated_at.clone(),
                actor_role_id: None,
                actor_role_name: Some(account_id.to_string()),
                actor_cli: None,
                text: format!(
                    "受管部署执行成功：{}@{}（审批单 `{}`，单次真人确认已消费）。",
                    exec.environment, exec.release_version, ticket.ticket_id
                ),
                attachments: Vec::new(),
                references: Vec::new(),
                vision_deliveries: Vec::new(),
                approval_mode: Some(session.approval_mode),
            });
            let _ = record_session_journal_event(
                coord.store(),
                &session.task_id,
                Some(&ticket.run_id),
                "ops_deploy_executed",
                json!({
                    "ticket_id": ticket.ticket_id,
                    "deployment_id": exec.deployment_id,
                    "environment": exec.environment,
                    "release_version": exec.release_version,
                    "idempotency_key": exec.idempotency_key,
                }),
            );
            Ok(updated)
        }
        DeployExecutionStatus::Failed => {
            let err_msg = format!(
                "受管部署失败：{}。审批单已标记为 failed（确认已消费），请重新发起部署审批单",
                exec.detail
            );
            record_ops_deploy_failure(account_id, coord, session, &ticket, &err_msg);
            Err(err_msg)
        }
    }
}

fn record_ops_deploy_failure(
    account_id: &str,
    coord: &PersistentCoordinator,
    session: &mut StoredTaskSession,
    ticket: &OpsApprovalTicket,
    err_msg: &str,
) {
    let now = Utc::now().to_rfc3339();
    {
        let ops = ensure_ops_state_mut(session);
        if let Some(t) = ops
            .approval_tickets
            .iter_mut()
            .find(|t| t.ticket_id == ticket.ticket_id)
        {
            t.status = "failed".into();
            t.decided_at = Some(now.clone());
        }
        ops.stage = "deploy_failed".into();
        ops.executions.push(OpsDeployExecutionRecord {
            deployment_id: format!("fail-{}", &Uuid::new_v4().simple().to_string()[..10]),
            ticket_id: ticket.ticket_id.clone(),
            run_id: ticket.run_id.clone(),
            environment: ticket.environment.clone(),
            release_version: ticket.release_version.clone(),
            idempotency_key: ticket.idempotency_key.clone(),
            status: "failed".into(),
            detail: err_msg.to_string(),
            artifact_id: None,
            artifact_version: None,
            executed_at: now.clone(),
        });
    }
    let _ = coord.transition_task(
        &session.task_id,
        TaskState::WaitingUser,
        Some("ops_deploy_failed"),
    );
    session.state = TaskState::WaitingUser.as_str().to_string();
    session.updated_at = now;
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "blocked".into(),
        timestamp: session.updated_at.clone(),
        actor_role_id: None,
        actor_role_name: Some(account_id.to_string()),
        actor_cli: None,
        text: err_msg.to_string(),
        attachments: Vec::new(),
        references: Vec::new(),
        vision_deliveries: Vec::new(),
        approval_mode: Some(session.approval_mode),
    });
    let _ = record_session_journal_event(
        coord.store(),
        &session.task_id,
        Some(&ticket.run_id),
        "ops_deploy_failed",
        json!({
            "ticket_id": ticket.ticket_id,
            "environment": ticket.environment,
            "release_version": ticket.release_version,
            "idempotency_key": ticket.idempotency_key,
            "error": err_msg,
        }),
    );
}

#[allow(clippy::too_many_arguments)]
pub fn check_ops_deploy_status(
    dir: &LocalProjectDir,
    base_project_ctx: &ProjectCapabilityContext,
    coord: &PersistentCoordinator,
    roles_store: &LocalRoleStore,
    catalog: &[ModelCatalogEntry],
    approval: &Arc<ApprovalService>,
    tool_broker: &Arc<ToolBrokerService>,
    session: &mut StoredTaskSession,
    req: CheckOpsDeployStatusRequest,
) -> Result<OpsWorkflowState, String> {
    if session.mode != TaskMode::Ops {
        return Err("仅运维模式支持查询受管部署状态".to_string());
    }

    let ticket = session
        .workflow
        .as_ref()
        .and_then(|w| w.ops.as_ref())
        .and_then(|o| match req.ticket_id.as_deref() {
            Some(tid) => o.approval_tickets.iter().find(|t| t.ticket_id == tid),
            None => o.approval_tickets.last(),
        })
        .cloned()
        .ok_or_else(|| "当前任务尚无部署审批单可查询".to_string())?;

    if !tool_broker.has_deploy_connector() {
        return Err(
            "未配置真实 CI/CD 部署连接器（rj-ci-deploy），无法查询远端部署状态；请先配置真实 CI/CD 连接器后再试"
                .to_string(),
        );
    }

    // Ensure a read-only check Run is registered in ApprovalService (handles post-crash restart).
    let check_run_id = if approval.run_registration(&ticket.run_id).is_ok() {
        ticket.run_id.clone()
    } else {
        let synthetic_run_id = format!("run-ops-chk-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let effective_catalog = if catalog.is_empty() {
            default_model_catalog()
        } else {
            catalog.to_vec()
        };
        let assignments = session
            .mode_config_session
            .frozen_assignments
            .as_deref()
            .unwrap_or(&session.mode_config_session.current_assignments);
        let (ops_assign, _) =
            find_assignment_or_builtin(assignments, roles_store, "r-ops", CliEngine::Codex)
                .ok_or_else(|| "缺少运维角色 r-ops".to_string())?;
        let roles_by_id = roles_map_from_store(roles_store);
        let ops_ctx = build_dev_project_ctx(base_project_ctx, None, None, session.has_local_code);
        let ops_parts = build_participants(
            std::slice::from_ref(&ops_assign),
            &roles_by_id,
            &effective_catalog,
            &ops_ctx,
            TaskMode::Ops,
            session.has_local_code,
        );
        let ops_part = ops_parts.into_iter().next().ok_or("无法解析运维参与者")?;
        register_task_run_in_approval_with_cloud_grants(
            approval,
            session,
            &ops_ctx,
            &ops_part,
            &synthetic_run_id,
            None,
            &[],
        )?;
        synthetic_run_id
    };

    let status_resp = tool_broker
        .controlled_deploy_query_status(
            &check_run_id,
            &dir.project_id,
            &ticket.environment,
            &ticket.release_version,
            &ticket.idempotency_key,
        )
        .map_err(|e| format!("查询远端部署状态失败：{e}"))?;

    let remote_state_str = match status_resp.remote_state {
        RemoteDeployState::NotDeployed => "not_deployed",
        RemoteDeployState::DeployedActive => "deployed_active",
        RemoteDeployState::RolledBack => "rolled_back",
        RemoteDeployState::StillInProgress => "still_in_progress",
    }
    .to_string();

    let check = OpsDeployStatusCheck {
        check_id: format!("chk-{}", &Uuid::new_v4().simple().to_string()[..8]),
        environment: status_resp.environment.clone(),
        release_version: status_resp.release_version.clone(),
        idempotency_key: status_resp.idempotency_key.clone(),
        remote_state: remote_state_str.clone(),
        detail: status_resp.detail.clone(),
        checked_at: status_resp.checked_at,
    };

    let updated = {
        let ops = ensure_ops_state_mut(session);
        ops.last_status_check = Some(check.clone());
        ops.clone()
    };
    session.updated_at = Utc::now().to_rfc3339();
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "status".into(),
        timestamp: session.updated_at.clone(),
        actor_role_id: None,
        actor_role_name: Some("受管部署连接器".into()),
        actor_cli: None,
        text: format!(
            "远端状态核查结果（{}@{}，幂等键 `{}`）：`{remote_state_str}`（{}）",
            check.environment, check.release_version, check.idempotency_key, check.detail
        ),
        attachments: Vec::new(),
        references: Vec::new(),
        vision_deliveries: Vec::new(),
        approval_mode: Some(session.approval_mode),
    });
    let _ = record_session_journal_event(
        coord.store(),
        &session.task_id,
        Some(&check_run_id),
        "ops_deploy_status_checked",
        json!({
            "ticket_id": ticket.ticket_id,
            "remote_state": remote_state_str,
            "idempotency_key": check.idempotency_key,
        }),
    );

    Ok(updated)
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_ops_outcome_unknown(
    account_id: &str,
    dir: &LocalProjectDir,
    artifacts: &LocalArtifactStore,
    coord: &PersistentCoordinator,
    session: &mut StoredTaskSession,
    req: ResolveOpsOutcomeUnknownRequest,
) -> Result<OpsWorkflowState, String> {
    if session.state != TaskState::OutcomeUnknown.as_str() {
        return Err(format!(
            "当前任务状态为 '{}'，并非 outcome_unknown",
            session.state
        ));
    }
    let clean_reason = req.reason.trim();
    if clean_reason.is_empty() {
        return Err("必须填写核查结论与解除原因".to_string());
    }

    let last_check = session
        .workflow
        .as_ref()
        .and_then(|w| w.ops.as_ref())
        .and_then(|o| o.last_status_check.clone())
        .ok_or_else(|| {
            "禁止未核查直接解锁：请先调用受管连接器 query_deploy_status 核查远端实际状态"
                .to_string()
        })?;

    if last_check.remote_state == "still_in_progress" {
        return Err("远端部署仍在进行中（still_in_progress），请等待稳定后重新核查".to_string());
    }

    let (target_state, new_ticket_status, new_stage) = match req.resolution.as_str() {
        "confirm_deployed" => {
            if last_check.remote_state != "deployed_active" {
                return Err(format!(
                    "远端核查结果为 '{}'，不能标记为已部署生效",
                    last_check.remote_state
                ));
            }
            (
                TaskState::Succeeded,
                "executed",
                "deploy_confirmed_after_check",
            )
        }
        "confirm_not_deployed_or_rolled_back" => {
            if !matches!(
                last_check.remote_state.as_str(),
                "not_deployed" | "rolled_back"
            ) {
                return Err(format!(
                    "远端核查结果为 '{}'，不可标记为未生效/已回滚",
                    last_check.remote_state
                ));
            }
            (
                TaskState::Failed,
                "not_deployed_or_rolled_back",
                "outcome_resolved_not_deployed",
            )
        }
        other => return Err(format!("非法 outcome_unknown 核查动作：'{other}'")),
    };

    let resolved_task = coord
        .resolve_outcome_unknown(&session.task_id, target_state, clean_reason)
        .map_err(|e| e.to_string())?;

    if target_state == TaskState::Succeeded {
        let _ = artifacts.create_version(
            &dir.artifacts_dir,
            CreateArtifactVersionInput {
                artifact_id: None,
                project_id: dir.project_id.clone(),
                task_id: session.task_id.clone(),
                account_id: account_id.to_string(),
                kind: "ops_deploy_record".into(),
                format: "markdown".into(),
                title: format!(
                    "{} · 核查确认部署记录 {}@{}",
                    session.title, last_check.environment, last_check.release_version
                ),
                summary: format!(
                    "outcome_unknown 经受管连接器核查确认为 deployed_active：{}@{}",
                    last_check.environment, last_check.release_version
                ),
                body_markdown: format!(
                    "# outcome_unknown 核查后确认部署记录\n\n\
                     - 环境：`{}`\n\
                     - 版本：`{}`\n\
                     - 幂等键：`{}`\n\
                     - 核查状态：`{}`\n\
                     - 核查人：`{account_id}`\n\
                     - 说明：{clean_reason}\n",
                    last_check.environment,
                    last_check.release_version,
                    last_check.idempotency_key,
                    last_check.remote_state
                ),
                tables: Vec::new(),
                citations: Vec::new(),
                evidence_gaps: Vec::new(),
                input_versions: Vec::new(),
                producer: ArtifactProducer {
                    actor_type: "human".into(),
                    role_id: account_id.to_string(),
                    role_name: account_id.to_string(),
                    cli: None,
                    model_id: None,
                    upstream_resolved_model: None,
                    run_id: None,
                },
            },
        );
    }

    let updated = {
        let ops = ensure_ops_state_mut(session);
        if let Some(t) = ops
            .approval_tickets
            .iter_mut()
            .find(|t| t.idempotency_key == last_check.idempotency_key)
        {
            t.status = new_ticket_status.into();
        }
        ops.write_lock_held = false;
        ops.stage = new_stage.into();
        ops.clone()
    };

    session.state = resolved_task.state;
    session.updated_at = Utc::now().to_rfc3339();
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "perm".into(),
        timestamp: session.updated_at.clone(),
        actor_role_id: None,
        actor_role_name: Some(account_id.to_string()),
        actor_cli: None,
        text: format!(
            "已完成 outcome_unknown 核查并解除写锁（结论 -> {}）：{clean_reason}",
            session.state
        ),
        attachments: Vec::new(),
        references: Vec::new(),
        vision_deliveries: Vec::new(),
        approval_mode: Some(session.approval_mode),
    });

    Ok(updated)
}

pub fn manual_release_ops_write_lock(
    account_id: &str,
    coord: &PersistentCoordinator,
    session: &mut StoredTaskSession,
    req: ManualReleaseOpsWriteLockRequest,
) -> Result<OpsWorkflowState, String> {
    let clean_reason = req.reason.trim();
    if clean_reason.is_empty() {
        return Err("手动释放写锁必须填写原因（将写入审计日志）".to_string());
    }
    let rec = coord
        .manual_release_write_lock(&session.task_id, account_id, clean_reason)
        .map_err(|e| e.to_string())?;

    let updated = {
        let ops = ensure_ops_state_mut(session);
        ops.write_lock_held = false;
        ops.stop_outcome_note = Some("停止未确认（已手动释放）".into());
        ops.stage = "outcome_unknown_lock_manually_released".into();
        ops.clone()
    };

    // 01 §8: state stays `outcome_unknown`, never falsifying success.
    session.state = rec.state;
    session.updated_at = Utc::now().to_rfc3339();
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "perm".into(),
        timestamp: session.updated_at.clone(),
        actor_role_id: None,
        actor_role_name: Some(account_id.to_string()),
        actor_cli: None,
        text: format!(
            "已手动释放写锁（结果仍保留为：停止未确认（已手动释放），未宣称部署或停止成功）：{clean_reason}"
        ),
        attachments: Vec::new(),
        references: Vec::new(),
        vision_deliveries: Vec::new(),
        approval_mode: Some(session.approval_mode),
    });
    Ok(updated)
}
