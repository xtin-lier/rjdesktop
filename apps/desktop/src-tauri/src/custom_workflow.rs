//! Step 25 Custom Orchestration workflow engine (06 §7, §8, §5.3, D15, D17, A16):
//! - Form-based orchestration with RoleStep, ParallelGroup, Review (optional blind review), UserConfirm;
//! - WorkflowTemplate resolution (ID + version refs only, never embedding role bodies);
//! - Rework cap `min(role_min, orchestration_max, SYSTEM_HARD_MAX_REWORK=2)` -> pauses in `WaitingUser`;
//! - Four-layer capability enforcement (no `environment.deploy`, no Hermes/research `repository.write`,
//!   no un-forked Builtin roles, no unverified Stage C CLI × platform, no-source read-only contract).

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::Utc;
use rj_agent_adapter::CliEngine;
use rj_approval::ApprovalService;
use rj_artifact_store::{
    ArtifactBundleView, ArtifactProducer, ArtifactTable, CreateArtifactVersionInput, EvidenceGap,
    InputArtifactRef, LocalArtifactStore, ReviewStatus, SourceCitation, SubmitReviewInput,
};
use rj_browser_bridge::BrowserBridgeService;
use rj_coordinator::{PersistentCoordinator, TaskState};
use rj_egress_proxy::EgressProxyService;
use rj_knowledge::{
    KnowledgeAuthContext, KnowledgeClient, KnowledgeSearchRequest, LocalKnowledgeStore,
};
use rj_managed_git::ManagedGitService;
use rj_model_broker::ModelBrokerService;
use rj_roles::{
    builtin_workflow_templates, instantiate_template_to_plan, resolve_custom_cli_default_model,
    validate_custom_orchestration, CliPlatformCapabilities, CustomOrchestrationPlan,
    CustomWorkflowNode, LocalRoleStore, ModeConfig, ModelCatalogEntry, ProjectCapabilityContext,
    RoleBundle, RoleShellPolicy, TaskMode, WorkflowTemplateVersion, CAP_ENVIRONMENT_DEPLOY,
    CAP_REPOSITORY_WRITE,
};
use rj_run_supervisor::{ControlledPointMonitor, LocalRunSupervisor};
use rj_tool_broker::ToolBrokerService;
use rj_workspace::{LocalProjectDir, WorkspaceBinding};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::dev_workflow::{has_outcome_unknown_lock, roles_map_from_store};
use crate::task_session::{
    build_participants_with_platform, custom_participants_to_mode_assignments,
    freeze_and_launch_coordinator_run_with_id, record_session_journal_event,
    CustomParallelBranchResult, CustomReviewRecord, CustomUserConfirmDecision,
    CustomWorkflowNodeTrace, CustomWorkflowState, StoredTaskSession, TaskParticipantView,
    TaskWorkflowState, TimelineEvent, WorkflowRunTrace,
};
use crate::workflows::{
    authorize_run_with_cloud, cli_engine_display_name, parse_cli_review_output,
    prepare_managed_cli_runtime, run_prepared_cli_turn, CliBinaryRegistry, PreparedCliRuntime,
};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveCustomOrchestrationRequest {
    pub task_id: String,
    pub plan: CustomOrchestrationPlan,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyWorkflowTemplateRequest {
    pub task_id: String,
    pub template_id: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RunCustomWorkflowRequest {
    pub task_id: String,
    #[serde(default)]
    pub prompt: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdjudicateCustomNodeRequest {
    pub task_id: String,
    pub node_id: String,
    /// `"approve_continue" | "request_rework" | "custom_decision"`
    pub decision: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomWorkflowOutcome {
    pub custom: CustomWorkflowState,
    pub artifacts: Vec<ArtifactBundleView>,
}

pub fn list_available_workflow_templates() -> Vec<WorkflowTemplateVersion> {
    builtin_workflow_templates()
}

fn ensure_custom_mode(session: &StoredTaskSession) -> Result<(), String> {
    if session.mode != TaskMode::Custom {
        return Err(format!(
            "当前任务模式为「{}」，仅自定义编排模式可操作编排表单",
            session.mode.as_str()
        ));
    }
    Ok(())
}

fn bind_admin_models_to_plan(
    plan: &mut CustomOrchestrationPlan,
    mode_config: &ModeConfig,
    roles_by_id: &BTreeMap<String, RoleBundle>,
) {
    for p in &mut plan.participants {
        p.model_id = resolve_custom_cli_default_model(mode_config, p.cli);
        if let Some(bundle) = roles_by_id.get(&p.role_id) {
            p.role_version_id = bundle.version.role_version_id.clone();
            p.role_name = bundle.version.content.guidance.name.clone();
            p.role_source = bundle.definition.source;
            p.is_research_class = bundle.version.content.meta.is_research_class
                || bundle.version.content.meta.inherited_research_class;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn save_custom_orchestration_to_session(
    session: &mut StoredTaskSession,
    mut plan: CustomOrchestrationPlan,
    mode_config: &ModeConfig,
    roles_by_id: &BTreeMap<String, RoleBundle>,
    catalog: &[ModelCatalogEntry],
    project_ctx: &ProjectCapabilityContext,
    cli_platform: &CliPlatformCapabilities,
    coord: &PersistentCoordinator,
) -> Result<CustomWorkflowState, String> {
    ensure_custom_mode(session)?;
    if session.mode_config_session.frozen_revision.is_some() && session.state != "draft" {
        return Err("自定义编排任务已启动执行，参与者与冻结版本不可再静默改写".to_string());
    }

    bind_admin_models_to_plan(&mut plan, mode_config, roles_by_id);
    let validation = validate_custom_orchestration(
        &plan,
        roles_by_id,
        mode_config,
        catalog,
        project_ctx,
        session.has_local_code,
        cli_platform,
    );
    plan.role_min_auto_rework = validation.role_min_auto_rework;
    plan.system_hard_max_rework = validation.system_hard_max_rework;
    plan.effective_max_auto_rework = validation.effective_max_auto_rework;

    if !validation.valid {
        return Err(format!(
            "自定义编排校验未通过：{}",
            validation.blocking_errors.join("；")
        ));
    }

    if session.mode_config_session.frozen_assignments.is_none() {
        session.mode_config_session.current_assignments =
            custom_participants_to_mode_assignments(&plan.participants);
    }

    let state = CustomWorkflowState {
        stage: "configured".into(),
        plan,
        validation: validation.clone(),
        current_node_index: 0,
        current_rework_round: 0,
        pending_user_confirm_node_id: None,
        pending_user_confirm_prompt: None,
        no_source_enforced: validation.no_source_enforced,
        pinned_knowledge_snapshot_id: session.pinned_knowledge_snapshot_id.clone(),
        same_model_notices: validation.same_model_notices,
        node_traces: Vec::new(),
        reviews: Vec::new(),
        decisions: Vec::new(),
        runs: Vec::new(),
    };

    let wf = session
        .workflow
        .get_or_insert_with(TaskWorkflowState::default);
    wf.custom = Some(state.clone());
    session.updated_at = Utc::now().to_rfc3339();

    let _ = record_session_journal_event(
        coord.store(),
        &session.task_id,
        session.active_run_id.as_deref(),
        "custom_orchestration_saved",
        json!({
            "workflow_template_version_id": state.plan.workflow_template_version_id,
            "participants_count": state.plan.participants.len(),
            "nodes_count": state.plan.nodes.len(),
            "effective_max_auto_rework": state.plan.effective_max_auto_rework,
        }),
    );

    Ok(state)
}

#[allow(clippy::too_many_arguments)]
pub fn apply_workflow_template_to_session(
    session: &mut StoredTaskSession,
    template_id: &str,
    mode_config: &ModeConfig,
    roles_by_id: &BTreeMap<String, RoleBundle>,
    catalog: &[ModelCatalogEntry],
    project_ctx: &ProjectCapabilityContext,
    cli_platform: &CliPlatformCapabilities,
    coord: &PersistentCoordinator,
) -> Result<CustomWorkflowState, String> {
    ensure_custom_mode(session)?;
    let templates = list_available_workflow_templates();
    let tpl = templates
        .into_iter()
        .find(|t| t.template_id == template_id || t.template_version_id == template_id)
        .ok_or_else(|| format!("未找到工作流模板 '{template_id}'"))?;

    let plan = instantiate_template_to_plan(&tpl, mode_config, roles_by_id)
        .map_err(|e| format!("实例化工作流模板失败：{e}"))?;

    save_custom_orchestration_to_session(
        session,
        plan,
        mode_config,
        roles_by_id,
        catalog,
        project_ctx,
        cli_platform,
        coord,
    )
}

struct NodeRunContext<'a> {
    cloud_base_url: &'a str,
    bearer_token: &'a str,
    ca_cert_path: Option<&'a str>,
    workspace: Option<&'a WorkspaceBinding>,
    account_id: &'a str,
    dir: &'a LocalProjectDir,
    project_ctx: &'a ProjectCapabilityContext,
    knowledge: &'a KnowledgeClient,
    knowledge_auth: &'a KnowledgeAuthContext,
    artifacts: &'a LocalArtifactStore,
    approval: &'a Arc<ApprovalService>,
    supervisor: &'a Arc<LocalRunSupervisor>,
    recheck_monitor: &'a Arc<ControlledPointMonitor>,
    model_broker: &'a Arc<ModelBrokerService>,
    broker_base_url: &'a str,
    upstream_model_url: &'a str,
    tool_broker: &'a Arc<ToolBrokerService>,
    egress_proxy: &'a Arc<EgressProxyService>,
    browser_bridge: &'a Arc<BrowserBridgeService>,
    managed_git: Option<&'a Arc<ManagedGitService>>,
    cli_registry: &'a CliBinaryRegistry,
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_participant_step(
    ctx: &NodeRunContext<'_>,
    coord: &PersistentCoordinator,
    session: &mut StoredTaskSession,
    catalog: &[ModelCatalogEntry],
    roles_by_id: &BTreeMap<String, RoleBundle>,
    participants_by_id: &BTreeMap<String, TaskParticipantView>,
    participant_id: &str,
    step_title: &str,
    instruction: &str,
    input_refs: Vec<InputArtifactRef>,
    existing_artifact_id: Option<&str>,
) -> Result<(WorkflowRunTrace, ArtifactBundleView, String), String> {
    let participant = participants_by_id
        .get(participant_id)
        .ok_or_else(|| format!("找不到自定义编排参与者 '{participant_id}'"))?
        .clone();
    let role_bundle = roles_by_id
        .get(&participant.role_id)
        .ok_or_else(|| format!("找不到角色定义 '{}'", participant.role_id))?
        .clone();

    if !participant.effective_capabilities.compatible {
        return Err(format!(
            "参与者「{}」与引擎「{}」不兼容：{}",
            participant.role_name,
            cli_engine_display_name(participant.cli),
            participant
                .effective_capabilities
                .incompatibility_reasons
                .join("；")
        ));
    }

    let grant = authorize_run_with_cloud(
        ctx.cloud_base_url,
        ctx.bearer_token,
        ctx.ca_cert_path,
        session,
        &participant,
        &role_bundle,
        session.approval_mode,
    )
    .await?;

    // Defense in depth: verify cloud grant obeys 06 §7.2 & §8 even if cloud-mock were misconfigured.
    if grant.granted_capabilities.contains(CAP_ENVIRONMENT_DEPLOY) {
        return Err("安全校验拦截：自定义模式禁止获得部署权限".into());
    }
    if (participant.cli == CliEngine::Hermes
        || participant.effective_capabilities.is_research_class)
        && grant.granted_capabilities.contains(CAP_REPOSITORY_WRITE)
    {
        return Err("安全校验拦截：Hermes 或调研类角色禁止获得仓库写入权限".into());
    }

    freeze_and_launch_coordinator_run_with_id(coord, session, catalog, Some(&grant.run_id))?;

    let cli_key_str = cli_engine_display_name(participant.cli);
    let cli_binary = ctx.cli_registry.resolve(participant.cli)?;

    let prepared = prepare_managed_cli_runtime(
        ctx.workspace,
        ctx.account_id,
        ctx.dir,
        ctx.project_ctx,
        ctx.knowledge_auth,
        session,
        &participant,
        &role_bundle,
        &grant,
        ctx.approval,
        ctx.supervisor,
        ctx.recheck_monitor,
        ctx.model_broker,
        ctx.broker_base_url,
        ctx.upstream_model_url,
        ctx.tool_broker,
        ctx.egress_proxy,
        ctx.browser_bridge,
        ctx.managed_git,
        None,
        cli_binary,
        #[cfg(test)]
        ctx.cli_registry.skip_codex_prewarm,
    )
    .await?;

    if !session.has_local_code
        && participant.effective_capabilities.effective_shell != RoleShellPolicy::Off
    {
        return Err("无本地源码时必须关闭命令行".into());
    }

    // Controlled knowledge lookup (read-only governance summary if no local source).
    let mut citations = Vec::new();
    let mut gaps = Vec::new();
    if let Ok(resp) = ctx
        .knowledge
        .search(
            ctx.knowledge_auth,
            None,
            KnowledgeSearchRequest {
                project_id: ctx.dir.project_id.clone(),
                knowledge_snapshot_id: session.pinned_knowledge_snapshot_id.clone(),
                evidence_types: Vec::new(),
                query: format!("{step_title} {instruction}"),
                limit: 3,
                cursor: None,
                run_id: Some(grant.run_id.clone()),
            },
            Some(&session.task_id),
        )
        .await
    {
        for hit in resp.hits.iter().take(2) {
            citations.push(SourceCitation {
                citation_id: format!("cite-{}", hit.evidence_id),
                source_type: format!("{:?}", hit.evidence_type).to_ascii_lowercase(),
                source_id: hit.evidence_id.clone(),
                title: hit.title.clone(),
                location: hit.file_path.clone(),
                excerpt: Some(hit.governance_summary.chars().take(120).collect()),
                url: None,
                knowledge_snapshot_id: Some(resp.snapshot.knowledge_snapshot_id.clone()),
                retrieved_at: Some(Utc::now().to_rfc3339()),
            });
        }
    }

    let no_source_banner = if !session.has_local_code {
        gaps.push(EvidenceGap {
            gap_id: format!("gap-{}", &Uuid::new_v4().simple().to_string()[..6]),
            claim_or_section: format!("{step_title}（需源码核实）"),
            reason: "当前任务无本地源码，保持只读并标记「需源码核实」，未编造实现细节。".into(),
            severity: "warning".into(),
            resolved: false,
            resolution_note: None,
        });
        "\n\n> **无源码只读契约**：Shell 已关闭，仅基于受控知识快照与用户资料生成；涉及源码实现细节处已显式标记「需源码核实」。"
    } else {
        ""
    };

    let tpl_ver = session
        .workflow
        .as_ref()
        .and_then(|w| w.custom.as_ref())
        .and_then(|c| c.plan.workflow_template_version_id.clone())
        .unwrap_or_else(|| "form_adhoc".into());

    let citation_summary = if citations.is_empty() {
        "（无受控知识引用命中）".to_string()
    } else {
        citations
            .iter()
            .map(|c| format!("- [{}] {}", c.source_id, c.title))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let step_prompt = format!(
        "【自定义编排步骤 · {step_title}】\n\
         参与者：{}（`{cli_key_str}` · 模型 `{}`）\n\
         编排模板版本：`{tpl_ver}`\n\
         是否有本地源码：{}\n\n\
         执行要求：\n{instruction}\n\n\
         已检索受控知识引用：\n{citation_summary}\n\n\
         请直接输出正式 Markdown 产物正文；若无本地源码，涉及代码实现处必须标注「需源码核实」且不得编造源码。",
        participant.role_name, participant.model_id, session.has_local_code
    );
    let (live_body, upstream_resolved_model) = run_prepared_cli_turn(
        participant.cli,
        &prepared,
        &grant.run_id,
        &step_prompt,
        ctx.model_broker,
    )
    .await?;
    let content_md = if no_source_banner.is_empty() {
        live_body
    } else {
        format!("{live_body}{no_source_banner}")
    };

    let resolved_model_str = upstream_resolved_model
        .clone()
        .unwrap_or_else(|| "upstream_undisclosed".to_string());
    let producer = ArtifactProducer {
        actor_type: "agent".into(),
        role_id: participant.role_id.clone(),
        role_name: participant.role_name.clone(),
        cli: Some(cli_key_str.to_string()),
        model_id: Some(participant.model_id.clone()),
        upstream_resolved_model: Some(resolved_model_str),
        run_id: Some(grant.run_id.clone()),
    };

    let artifact_kind = role_bundle
        .version
        .content
        .workflow
        .output_definition
        .artifact_type
        .clone();

    let ver = ctx
        .artifacts
        .create_version(
            &ctx.dir.artifacts_dir,
            CreateArtifactVersionInput {
                artifact_id: existing_artifact_id.map(str::to_string),
                project_id: ctx.dir.project_id.clone(),
                task_id: session.task_id.clone(),
                account_id: ctx.account_id.to_string(),
                kind: artifact_kind,
                format: "markdown".into(),
                title: step_title.to_string(),
                summary: format!("{} 完成「{}」", participant.role_name, step_title),
                body_markdown: content_md.clone(),
                tables: vec![ArtifactTable {
                    title: "orchestration_trace".into(),
                    headers: vec!["字段".into(), "值".into()],
                    rows: vec![
                        vec!["participant_id".into(), participant_id.into()],
                        vec!["role_id".into(), participant.role_id.clone()],
                        vec!["cli".into(), cli_key_str.into()],
                        vec!["model_id".into(), participant.model_id.clone()],
                        vec!["run_id".into(), grant.run_id.clone()],
                    ],
                }],
                citations,
                evidence_gaps: gaps,
                input_versions: input_refs,
                producer,
            },
        )
        .map_err(|e| e.to_string())?;
    let bundle = ctx
        .artifacts
        .get_bundle(
            &ctx.dir.artifacts_dir,
            &ctx.dir.project_id,
            &ver.artifact_id,
        )
        .map_err(|e| e.to_string())?;

    let trace = WorkflowRunTrace {
        run_id: grant.run_id.clone(),
        role_id: participant.role_id.clone(),
        role_name: participant.role_name.clone(),
        cli: participant.cli,
        model_id: participant.model_id.clone(),
        upstream_resolved_model,
        catalog_revision: grant.catalog_revision.clone(),
        policy_revision: grant.policy_revision.clone(),
        execution_mode: prepared.execution_mode,
        hermes_home: prepared
            .hermes_home
            .map(|p| p.to_string_lossy().into_owned()),
        opencode_cwd: prepared
            .opencode_cwd
            .map(|p| p.to_string_lossy().into_owned()),
        codex_home: prepared
            .codex_home
            .map(|p| p.to_string_lossy().into_owned()),
        worktree_path: prepared
            .worktree_path
            .map(|p| p.to_string_lossy().into_owned()),
        protected_roots_enforced: prepared.protected_roots_count,
        error_detail: None,
    };

    Ok((trace, bundle, content_md))
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_custom_workflow(
    cloud_base_url: &str,
    bearer_token: &str,
    ca_cert_path: Option<&str>,
    workspace: Option<&WorkspaceBinding>,
    account_id: &str,
    dir: &LocalProjectDir,
    project_ctx: &ProjectCapabilityContext,
    knowledge: &KnowledgeClient,
    knowledge_auth: &KnowledgeAuthContext,
    knowledge_store: &LocalKnowledgeStore,
    artifacts: &LocalArtifactStore,
    role_store: &LocalRoleStore,
    mode_config: &ModeConfig,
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
    managed_git: Option<&Arc<ManagedGitService>>,
    cli_registry: &CliBinaryRegistry,
    coord: &PersistentCoordinator,
    session: &mut StoredTaskSession,
    req: RunCustomWorkflowRequest,
) -> Result<CustomWorkflowOutcome, String> {
    ensure_custom_mode(session)?;
    if has_outcome_unknown_lock(coord, &session.task_id)? {
        return Err("当前任务停止结果未确认并已加操作锁，禁止继续执行自定义编排".into());
    }

    let mut state = session
        .workflow
        .as_ref()
        .and_then(|w| w.custom.clone())
        .ok_or_else(|| "尚未配置自定义编排表单或工作流模板，请先保存编排再执行".to_string())?;

    let roles_by_id = roles_map_from_store(role_store);
    let cli_platform = cli_registry
        .resolve_platform_capabilities_with_workspace(workspace.map(|wb| wb.root_path.as_path()));

    // Always re-validate plan before launching any Run (06 §7.2, A16).
    let validation = validate_custom_orchestration(
        &state.plan,
        &roles_by_id,
        mode_config,
        catalog,
        project_ctx,
        session.has_local_code,
        &cli_platform,
    );
    state.validation = validation.clone();
    state.plan.role_min_auto_rework = validation.role_min_auto_rework;
    state.plan.system_hard_max_rework = validation.system_hard_max_rework;
    state.plan.effective_max_auto_rework = validation.effective_max_auto_rework;
    state.same_model_notices = validation.same_model_notices.clone();
    state.no_source_enforced = validation.no_source_enforced;

    if !validation.valid {
        return Err(format!(
            "自定义编排启动前能力校验未通过：{}",
            validation.blocking_errors.join("；")
        ));
    }

    // Resolve all required participant CLIs upfront before pinning snapshots or creating Runs/artifacts.
    let participant_clis: Vec<CliEngine> = state.plan.participants.iter().map(|p| p.cli).collect();
    cli_registry.resolve_all(&participant_clis)?;

    if !session.has_local_code && session.pinned_knowledge_snapshot_id.is_none() {
        let snap = knowledge_store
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
            .unwrap_or_else(|| "ks-snap-1".to_string());
        let _ = knowledge_store.pin_task_snapshot(&session.task_id, &snap);
        session.pinned_knowledge_snapshot_id = Some(snap.clone());
        state.pinned_knowledge_snapshot_id = Some(snap);
    }

    let assignments = custom_participants_to_mode_assignments(&state.plan.participants);
    let built_participants = build_participants_with_platform(
        &assignments,
        &roles_by_id,
        catalog,
        project_ctx,
        TaskMode::Custom,
        session.has_local_code,
        &cli_platform,
    );
    let mut participants_by_id = BTreeMap::new();
    for (spec, view) in state.plan.participants.iter().zip(built_participants) {
        participants_by_id.insert(spec.participant_id.clone(), view);
    }
    let participant_specs_by_id: BTreeMap<String, _> = state
        .plan
        .participants
        .iter()
        .map(|p| (p.participant_id.clone(), p.clone()))
        .collect();

    let ctx = NodeRunContext {
        cloud_base_url,
        bearer_token,
        ca_cert_path,
        workspace,
        account_id,
        dir,
        project_ctx,
        knowledge,
        knowledge_auth,
        artifacts,
        approval,
        supervisor,
        recheck_monitor,
        model_broker,
        broker_base_url,
        upstream_model_url,
        tool_broker,
        egress_proxy,
        browser_bridge,
        managed_git,
        cli_registry,
    };

    let user_prompt = req
        .prompt
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("按自定义编排表单顺序执行")
        .to_string();

    let mut produced_artifacts: Vec<ArtifactBundleView> = Vec::new();
    let mut node_artifacts: BTreeMap<String, Vec<ArtifactBundleView>> = BTreeMap::new();
    for tr in &state.node_traces {
        for aid in &tr.artifact_ids {
            if let Ok(b) = artifacts.get_bundle(&dir.artifacts_dir, &dir.project_id, aid) {
                node_artifacts
                    .entry(tr.node_id.clone())
                    .or_default()
                    .push(b);
            }
        }
    }

    let total_nodes = state.plan.nodes.len();
    let start_idx = state.current_node_index;

    for idx in start_idx..total_nodes {
        let node = state.plan.nodes[idx].clone();
        state.current_node_index = idx;

        match node {
            CustomWorkflowNode::RoleStep {
                node_id,
                title,
                participant_id,
                instruction,
            } => {
                let full_instruction = if instruction.trim().is_empty() {
                    user_prompt.clone()
                } else {
                    format!("{user_prompt}\n节点指令：{instruction}")
                };
                let (trace, bundle, _content) = execute_single_participant_step(
                    &ctx,
                    coord,
                    session,
                    catalog,
                    &roles_by_id,
                    &participants_by_id,
                    &participant_id,
                    &title,
                    &full_instruction,
                    Vec::new(),
                    None,
                )
                .await?;

                state.runs.push(trace.clone());
                state.node_traces.push(CustomWorkflowNodeTrace {
                    node_id: node_id.clone(),
                    node_kind: "role_step".into(),
                    title: title.clone(),
                    status: "completed".into(),
                    run_ids: vec![trace.run_id.clone()],
                    artifact_ids: vec![bundle.artifact_id.clone()],
                    parallel_results: Vec::new(),
                    summary: format!(
                        "{} 完成「{}」（v{}）",
                        trace.role_name, title, bundle.latest_version
                    ),
                });
                node_artifacts.insert(node_id, vec![bundle.clone()]);
                produced_artifacts.push(bundle);
            }
            CustomWorkflowNode::ParallelGroup {
                node_id,
                title,
                branches,
            } => {
                // Pre-authorize & freeze each parallel branch Run before spawning concurrent tasks.
                struct PreparedBranch {
                    branch_id: String,
                    participant_id: String,
                    instruction: String,
                    run_id: String,
                    participant: TaskParticipantView,
                    role_bundle: RoleBundle,
                    prepared_runtime: PreparedCliRuntime,
                }
                let mut prepared_branches = Vec::with_capacity(branches.len());
                for br in &branches {
                    let participant = participants_by_id
                        .get(&br.participant_id)
                        .ok_or_else(|| format!("并行分支找不到参与者 '{}'", br.participant_id))?
                        .clone();
                    let role_bundle = roles_by_id
                        .get(&participant.role_id)
                        .ok_or_else(|| format!("找不到角色 '{}'", participant.role_id))?
                        .clone();
                    let grant = authorize_run_with_cloud(
                        cloud_base_url,
                        bearer_token,
                        ca_cert_path,
                        session,
                        &participant,
                        &role_bundle,
                        session.approval_mode,
                    )
                    .await?;
                    if grant.granted_capabilities.contains(CAP_ENVIRONMENT_DEPLOY) {
                        return Err("安全校验拦截：自定义编排并行组禁止获得部署权限".into());
                    }
                    if (participant.cli == CliEngine::Hermes
                        || participant.effective_capabilities.is_research_class)
                        && grant.granted_capabilities.contains(CAP_REPOSITORY_WRITE)
                    {
                        return Err("安全校验拦截：Hermes 或调研类角色禁止获得仓库写入权限".into());
                    }
                    freeze_and_launch_coordinator_run_with_id(
                        coord,
                        session,
                        catalog,
                        Some(&grant.run_id),
                    )?;
                    let cli_binary = cli_registry.resolve(participant.cli)?;
                    let prepared_runtime = prepare_managed_cli_runtime(
                        workspace,
                        account_id,
                        dir,
                        project_ctx,
                        knowledge_auth,
                        session,
                        &participant,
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
                        managed_git,
                        None,
                        cli_binary,
                        #[cfg(test)]
                        cli_registry.skip_codex_prewarm,
                    )
                    .await?;
                    prepared_branches.push((
                        PreparedBranch {
                            branch_id: br.branch_id.clone(),
                            participant_id: br.participant_id.clone(),
                            instruction: br.instruction.clone(),
                            run_id: grant.run_id.clone(),
                            participant,
                            role_bundle,
                            prepared_runtime,
                        },
                        grant,
                    ));
                }

                // Execute all branches concurrently using Tokio JoinSet.
                let mut join_set = JoinSet::new();
                let task_id_clone = session.task_id.clone();
                let project_id_clone = dir.project_id.clone();
                let artifacts_dir_clone = dir.artifacts_dir.clone();
                let acct_clone = account_id.to_string();
                let has_local_code = session.has_local_code;
                let pinned_snap = session.pinned_knowledge_snapshot_id.clone();
                let tpl_ver = state
                    .plan
                    .workflow_template_version_id
                    .clone()
                    .unwrap_or_else(|| "form_adhoc".into());

                for (pb, grant) in prepared_branches {
                    let k_client = knowledge.clone();
                    let k_auth = knowledge_auth.clone();
                    let art_store = artifacts.clone();
                    let m_broker = model_broker.clone();
                    let t_id = task_id_clone.clone();
                    let p_id = project_id_clone.clone();
                    let a_dir = artifacts_dir_clone.clone();
                    let a_id = acct_clone.clone();
                    let p_snap = pinned_snap.clone();
                    let u_prompt = user_prompt.clone();
                    let t_ver = tpl_ver.clone();
                    let p_title = title.clone();

                    join_set.spawn(async move {
                        let mut citations = Vec::new();
                        let mut gaps = Vec::new();
                        if let Ok(resp) = k_client
                            .search(
                                &k_auth,
                                None,
                                KnowledgeSearchRequest {
                                    project_id: p_id.clone(),
                                    knowledge_snapshot_id: p_snap.clone(),
                                    evidence_types: Vec::new(),
                                    query: format!("{} {}", pb.branch_id, pb.instruction),
                                    limit: 2,
                                    cursor: None,
                                    run_id: Some(pb.run_id.clone()),
                                },
                                Some(&t_id),
                            )
                            .await
                        {
                            for hit in resp.hits.iter().take(1) {
                                citations.push(SourceCitation {
                                    citation_id: format!("cite-{}", hit.evidence_id),
                                    source_type: format!("{:?}", hit.evidence_type)
                                        .to_ascii_lowercase(),
                                    source_id: hit.evidence_id.clone(),
                                    title: hit.title.clone(),
                                    location: hit.file_path.clone(),
                                    excerpt: Some(
                                        hit.governance_summary.chars().take(120).collect(),
                                    ),
                                    url: None,
                                    knowledge_snapshot_id: Some(
                                        resp.snapshot.knowledge_snapshot_id.clone(),
                                    ),
                                    retrieved_at: Some(Utc::now().to_rfc3339()),
                                });
                            }
                        }
                        if !has_local_code {
                            gaps.push(EvidenceGap {
                                gap_id: format!("gap-{}", &Uuid::new_v4().simple().to_string()[..6]),
                                claim_or_section: format!("并行分支 {}（需源码核实）", pb.branch_id),
                                reason: "无源码只读契约生效，标记「需源码核实」。".into(),
                                severity: "warning".into(),
                                resolved: false,
                                resolution_note: None,
                            });
                        }
                        let cli_str = cli_engine_display_name(pb.participant.cli);
                        let branch_prompt = format!(
                            "【自定义编排并行分支 · {p_title}（{}）】\n\
                             参与者：{}（`{cli_str}` · `{}`）\n\
                             模板版本：`{t_ver}`\n\
                             是否有本地源码：{has_local_code}\n\n\
                             任务输入：\n{u_prompt}\n\n\
                             分支指令：\n{}\n\n\
                             请输出本分支独立分析与正式 Markdown 成果正文。",
                            pb.branch_id, pb.participant.role_name, pb.participant.model_id, pb.instruction
                        );
                        let (live_md, upstream_resolved_model) = run_prepared_cli_turn(
                            pb.participant.cli,
                            &pb.prepared_runtime,
                            &pb.run_id,
                            &branch_prompt,
                            &m_broker,
                        )
                        .await?;
                        let md = if !has_local_code {
                            format!("{live_md}\n\n> **无源码只读契约**：涉及源码实现细节处已标记「需源码核实」。")
                        } else {
                            live_md
                        };
                        let resolved_model_str = upstream_resolved_model
                            .clone()
                            .unwrap_or_else(|| "upstream_undisclosed".into());
                        let producer = ArtifactProducer {
                            actor_type: "agent".into(),
                            role_id: pb.participant.role_id.clone(),
                            role_name: pb.participant.role_name.clone(),
                            cli: Some(cli_str.to_string()),
                            model_id: Some(pb.participant.model_id.clone()),
                            upstream_resolved_model: Some(resolved_model_str),
                            run_id: Some(pb.run_id.clone()),
                        };
                        let ver = art_store
                            .create_version(
                                &a_dir,
                                CreateArtifactVersionInput {
                                    artifact_id: None,
                                    project_id: p_id.clone(),
                                    task_id: t_id,
                                    account_id: a_id,
                                    kind: pb
                                        .role_bundle
                                        .version
                                        .content
                                        .workflow
                                        .output_definition
                                        .artifact_type
                                        .clone(),
                                    format: "markdown".into(),
                                    title: format!("{p_title} · {}", pb.participant.role_name),
                                    summary: format!(
                                        "并行分支 {}（{}）产出",
                                        pb.branch_id, pb.participant.role_name
                                    ),
                                    body_markdown: md,
                                    tables: Vec::new(),
                                    citations,
                                    evidence_gaps: gaps,
                                    input_versions: Vec::new(),
                                    producer,
                                },
                            )
                            .map_err(|e| e.to_string())?;
                        let bundle = art_store
                            .get_bundle(&a_dir, &p_id, &ver.artifact_id)
                            .map_err(|e| e.to_string())?;
                        let trace = WorkflowRunTrace {
                            run_id: grant.run_id,
                            role_id: pb.participant.role_id.clone(),
                            role_name: pb.participant.role_name.clone(),
                            cli: pb.participant.cli,
                            model_id: pb.participant.model_id.clone(),
                            upstream_resolved_model,
                            catalog_revision: grant.catalog_revision,
                            policy_revision: grant.policy_revision,
                            execution_mode: pb.prepared_runtime.execution_mode,
                            hermes_home: pb
                                .prepared_runtime
                                .hermes_home
                                .map(|p| p.to_string_lossy().into_owned()),
                            opencode_cwd: pb
                                .prepared_runtime
                                .opencode_cwd
                                .map(|p| p.to_string_lossy().into_owned()),
                            codex_home: pb
                                .prepared_runtime
                                .codex_home
                                .map(|p| p.to_string_lossy().into_owned()),
                            worktree_path: None,
                            protected_roots_enforced: pb.prepared_runtime.protected_roots_count,
                            error_detail: None,
                        };
                        let branch_res = CustomParallelBranchResult {
                            branch_id: pb.branch_id,
                            participant_id: pb.participant_id,
                            role_name: pb.participant.role_name,
                            cli: pb.participant.cli,
                            model_id: pb.participant.model_id,
                            run_id: trace.run_id.clone(),
                            artifact_id: bundle.artifact_id.clone(),
                            artifact_version: bundle.latest_version,
                            summary: bundle.title.clone(),
                        };
                        Ok::<_, String>((trace, bundle, branch_res))
                    });
                }

                let mut branch_runs = Vec::new();
                let mut branch_artifacts = Vec::new();
                let mut branch_results = Vec::new();
                let mut branch_artifact_ids = Vec::new();
                let mut branch_run_ids = Vec::new();
                while let Some(joined) = join_set.join_next().await {
                    let (trace, bundle, bres) = joined.map_err(|e| e.to_string())??;
                    branch_run_ids.push(trace.run_id.clone());
                    branch_artifact_ids.push(bundle.artifact_id.clone());
                    state.runs.push(trace);
                    branch_runs.push(bres.role_name.clone());
                    branch_results.push(bres);
                    branch_artifacts.push(bundle.clone());
                    produced_artifacts.push(bundle);
                }

                state.node_traces.push(CustomWorkflowNodeTrace {
                    node_id: node_id.clone(),
                    node_kind: "parallel_group".into(),
                    title: title.clone(),
                    status: "completed".into(),
                    run_ids: branch_run_ids,
                    artifact_ids: branch_artifact_ids,
                    parallel_results: branch_results,
                    summary: format!(
                        "并行组完成 {} 条分支（{}）",
                        branch_runs.len(),
                        branch_runs.join("、")
                    ),
                });
                node_artifacts.insert(node_id, branch_artifacts);
            }
            CustomWorkflowNode::Review {
                node_id,
                title,
                author_node_id,
                reviewer_participant_id,
                blind_review,
                checklist,
            } => {
                let mut target_bundles =
                    node_artifacts
                        .get(&author_node_id)
                        .cloned()
                        .ok_or_else(|| {
                            format!("审查节点 '{node_id}' 未找到前置产物 '{author_node_id}'")
                        })?;
                let target_bundle = target_bundles
                    .last()
                    .cloned()
                    .ok_or_else(|| format!("审查节点 '{node_id}' 前置产出为空"))?;

                let author_pid = state.plan.nodes.iter().find_map(|n| match n {
                    CustomWorkflowNode::RoleStep {
                        node_id: nid,
                        participant_id,
                        ..
                    } if nid == &author_node_id => Some(participant_id.clone()),
                    CustomWorkflowNode::ParallelGroup {
                        node_id: nid,
                        branches,
                        ..
                    } if nid == &author_node_id => {
                        branches.first().map(|b| b.participant_id.clone())
                    }
                    _ => None,
                });

                let rev_spec = participant_specs_by_id
                    .get(&reviewer_participant_id)
                    .ok_or_else(|| format!("找不到审查者 '{reviewer_participant_id}'"))?;
                let rev_view = participants_by_id
                    .get(&reviewer_participant_id)
                    .ok_or_else(|| format!("找不到审查者视图 '{reviewer_participant_id}'"))?;
                let rev_role = roles_by_id
                    .get(&rev_view.role_id)
                    .ok_or_else(|| format!("找不到审查角色 '{}'", rev_view.role_id))?;

                let effective_cap = state.plan.effective_max_auto_rework;
                let mut current_bundle = target_bundle;
                let mut round: u32 = state.current_rework_round;

                loop {
                    let rev_grant = authorize_run_with_cloud(
                        cloud_base_url,
                        bearer_token,
                        ca_cert_path,
                        session,
                        rev_view,
                        rev_role,
                        session.approval_mode,
                    )
                    .await?;
                    freeze_and_launch_coordinator_run_with_id(
                        coord,
                        session,
                        catalog,
                        Some(&rev_grant.run_id),
                    )?;
                    let rev_cli_str = cli_engine_display_name(rev_view.cli);
                    let rev_cli_binary = cli_registry.resolve(rev_view.cli)?;
                    let rev_prepared = prepare_managed_cli_runtime(
                        workspace,
                        account_id,
                        dir,
                        project_ctx,
                        knowledge_auth,
                        session,
                        rev_view,
                        rev_role,
                        &rev_grant,
                        approval,
                        supervisor,
                        recheck_monitor,
                        model_broker,
                        broker_base_url,
                        upstream_model_url,
                        tool_broker,
                        egress_proxy,
                        browser_bridge,
                        managed_git,
                        None,
                        rev_cli_binary,
                        #[cfg(test)]
                        cli_registry.skip_codex_prewarm,
                    )
                    .await?;

                    let target_ver = current_bundle.latest_version;
                    let latest_content = current_bundle
                        .versions
                        .last()
                        .map(|v| v.body_markdown.as_str())
                        .unwrap_or("");
                    let checklist_text = if checklist.is_empty() {
                        "（无附加清单）".to_string()
                    } else {
                        checklist.join("、")
                    };
                    let review_prompt = if blind_review {
                        format!(
                            "【盲审模式 · 第 {} 轮：仅基于任务目标与被审成果原文独立审查，已排除其他审查者评语】\n\
                             任务目标：{user_prompt}\n\
                             审查清单：{checklist_text}\n\
                             成果：{}:v{target_ver}\n\n\
                             {latest_content}",
                            round + 1,
                            current_bundle.artifact_id
                        )
                    } else {
                        format!(
                            "【独立审查 · 第 {} 轮】\n\
                             任务目标：{user_prompt}\n\
                             审查清单：{checklist_text}\n\
                             成果：{}:v{target_ver}\n\n\
                             {latest_content}",
                            round + 1,
                            current_bundle.artifact_id
                        )
                    };

                    let (rev_live_text, rev_upstream_model) = run_prepared_cli_turn(
                        rev_view.cli,
                        &rev_prepared,
                        &rev_grant.run_id,
                        &review_prompt,
                        model_broker,
                    )
                    .await?;

                    let parsed =
                        parse_cli_review_output(&rev_live_text, &rev_spec.role_name, target_ver);
                    let review_status = parsed.status;
                    let needs_rework = review_status != ReviewStatus::Approved;
                    let review_status_str = match review_status {
                        ReviewStatus::Approved => "approved",
                        ReviewStatus::ChangesRequested => "changes_requested",
                        ReviewStatus::Commented => "commented",
                        ReviewStatus::Stale => "stale",
                    };
                    let findings = parsed.findings;
                    let review_summary = parsed.summary;
                    let resolved_model_str = rev_upstream_model
                        .clone()
                        .unwrap_or_else(|| "upstream_undisclosed".into());

                    let rev_record = artifacts
                        .add_review(
                            &dir.artifacts_dir,
                            SubmitReviewInput {
                                artifact_id: current_bundle.artifact_id.clone(),
                                artifact_version: target_ver,
                                reviewer_type: "agent".into(),
                                reviewer_id: rev_spec.role_id.clone(),
                                reviewer_name: rev_spec.role_name.clone(),
                                cli: Some(rev_cli_str.to_string()),
                                model_id: Some(rev_spec.model_id.clone()),
                                status: review_status,
                                findings,
                                summary: review_summary.clone(),
                            },
                        )
                        .map_err(|e| e.to_string())?;
                    let updated_bundle = artifacts
                        .get_bundle(
                            &dir.artifacts_dir,
                            &dir.project_id,
                            &current_bundle.artifact_id,
                        )
                        .map_err(|e| e.to_string())?;
                    let review_id = rev_record.review_id;

                    let rev_trace = WorkflowRunTrace {
                        run_id: rev_grant.run_id.clone(),
                        role_id: rev_spec.role_id.clone(),
                        role_name: rev_spec.role_name.clone(),
                        cli: rev_spec.cli,
                        model_id: rev_spec.model_id.clone(),
                        upstream_resolved_model: rev_upstream_model,
                        catalog_revision: rev_grant.catalog_revision.clone(),
                        policy_revision: rev_grant.policy_revision.clone(),
                        execution_mode: rev_prepared.execution_mode,
                        hermes_home: rev_prepared
                            .hermes_home
                            .map(|p| p.to_string_lossy().into_owned()),
                        opencode_cwd: rev_prepared
                            .opencode_cwd
                            .map(|p| p.to_string_lossy().into_owned()),
                        codex_home: rev_prepared
                            .codex_home
                            .map(|p| p.to_string_lossy().into_owned()),
                        worktree_path: None,
                        protected_roots_enforced: rev_prepared.protected_roots_count,
                        error_detail: None,
                    };
                    state.runs.push(rev_trace);

                    state.reviews.push(CustomReviewRecord {
                        node_id: node_id.clone(),
                        author_node_id: author_node_id.clone(),
                        reviewer_participant_id: reviewer_participant_id.clone(),
                        reviewer_role_name: rev_spec.role_name.clone(),
                        cli: rev_spec.cli,
                        model_id: rev_spec.model_id.clone(),
                        upstream_resolved_model: Some(resolved_model_str),
                        blind_review,
                        peer_reviews_excluded: blind_review,
                        rework_round: round,
                        status: review_status_str.into(),
                        summary: review_summary.clone(),
                        artifact_id: current_bundle.artifact_id.clone(),
                        artifact_version: target_ver,
                        review_id,
                        stale: false,
                    });

                    if !needs_rework {
                        state.current_rework_round = round;
                        state.node_traces.push(CustomWorkflowNodeTrace {
                            node_id: node_id.clone(),
                            node_kind: "review".into(),
                            title: title.clone(),
                            status: "completed".into(),
                            run_ids: vec![rev_grant.run_id],
                            artifact_ids: vec![current_bundle.artifact_id.clone()],
                            parallel_results: Vec::new(),
                            summary: review_summary,
                        });
                        produced_artifacts.push(updated_bundle);
                        break;
                    }

                    // Needs rework! Check `effective_max_auto_rework = min(role_min, orchestration_max, 2)`.
                    if round >= effective_cap {
                        // Reached rework cap -> MUST pause and hand over to WaitingUser (06 §7.2 / A16).
                        state.current_rework_round = round;
                        state.stage = "rework_limit_reached".into();
                        state.pending_user_confirm_node_id = Some(node_id.clone());
                        state.pending_user_confirm_prompt = Some(format!(
                            "审查节点「{}」已达到自动返工上限 {} 次（min(角色上限={}, 编排上限={}, 系统硬上限={})），已停止自动互审并转交用户裁决。",
                            title,
                            effective_cap,
                            state.plan.role_min_auto_rework,
                            state.plan.orchestration_max_auto_rework,
                            state.plan.system_hard_max_rework
                        ));
                        state.node_traces.push(CustomWorkflowNodeTrace {
                            node_id: node_id.clone(),
                            node_kind: "review".into(),
                            title: title.clone(),
                            status: "waiting_user".into(),
                            run_ids: vec![rev_grant.run_id],
                            artifact_ids: vec![current_bundle.artifact_id.clone()],
                            parallel_results: Vec::new(),
                            summary: state
                                .pending_user_confirm_prompt
                                .clone()
                                .unwrap_or_default(),
                        });

                        let _ = coord.transition_task(
                            &session.task_id,
                            TaskState::WaitingUser,
                            Some("custom_rework_limit_reached"),
                        );
                        session.state = TaskState::WaitingUser.as_str().to_string();
                        session.active_run_id = None;
                        session.timeline.push(TimelineEvent {
                            event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
                            kind: "system".into(),
                            timestamp: Utc::now().to_rfc3339(),
                            actor_role_id: Some(rev_spec.role_id.clone()),
                            actor_role_name: Some(rev_spec.role_name.clone()),
                            actor_cli: Some(rev_spec.cli),
                            text: state
                                .pending_user_confirm_prompt
                                .clone()
                                .unwrap_or_default(),
                            attachments: Vec::new(),
                            references: Vec::new(),
                            vision_deliveries: Vec::new(),
                            approval_mode: Some(session.approval_mode),
                        });
                        let wf = session
                            .workflow
                            .get_or_insert_with(TaskWorkflowState::default);
                        wf.custom = Some(state.clone());
                        produced_artifacts.push(updated_bundle);
                        return Ok(CustomWorkflowOutcome {
                            custom: state,
                            artifacts: produced_artifacts,
                        });
                    }

                    // Mark existing reviews for this artifact as stale on rework & re-run author.
                    for r in &mut state.reviews {
                        if r.artifact_id == current_bundle.artifact_id
                            && r.artifact_version == target_ver
                        {
                            r.stale = true;
                        }
                    }

                    round += 1;
                    state.current_rework_round = round;
                    let author_pid_str = author_pid
                        .as_deref()
                        .unwrap_or_else(|| state.plan.participants[0].participant_id.as_str());
                    let rework_inst = format!(
                        "{user_prompt}\n[自动返工第 {round}/{effective_cap} 轮] 请针对审查意见修订前版产物：{review_summary}"
                    );
                    let input_ref = vec![InputArtifactRef {
                        artifact_id: current_bundle.artifact_id.clone(),
                        version: target_ver,
                        content_sha256: current_bundle
                            .versions
                            .last()
                            .map(|v| v.content_sha256.clone())
                            .unwrap_or_default(),
                    }];
                    let (rw_trace, rw_bundle, _) = execute_single_participant_step(
                        &ctx,
                        coord,
                        session,
                        catalog,
                        &roles_by_id,
                        &participants_by_id,
                        author_pid_str,
                        &current_bundle.title,
                        &rework_inst,
                        input_ref,
                        Some(&current_bundle.artifact_id),
                    )
                    .await?;
                    state.runs.push(rw_trace);
                    current_bundle = rw_bundle.clone();
                    target_bundles.push(rw_bundle.clone());
                    node_artifacts.insert(author_node_id.clone(), target_bundles.clone());
                    produced_artifacts.push(rw_bundle);
                }
            }
            CustomWorkflowNode::UserConfirm {
                node_id,
                title,
                prompt,
                ..
            } => {
                state.stage = "user_adjudication".into();
                state.pending_user_confirm_node_id = Some(node_id.clone());
                let prompt_text = if prompt.trim().is_empty() {
                    format!("节点「{title}」等待用户确认或裁决后继续。")
                } else {
                    prompt
                };
                state.pending_user_confirm_prompt = Some(prompt_text.clone());
                state.node_traces.push(CustomWorkflowNodeTrace {
                    node_id: node_id.clone(),
                    node_kind: "user_confirm".into(),
                    title: title.clone(),
                    status: "waiting_user".into(),
                    run_ids: Vec::new(),
                    artifact_ids: Vec::new(),
                    parallel_results: Vec::new(),
                    summary: prompt_text.clone(),
                });

                let _ = coord.transition_task(
                    &session.task_id,
                    TaskState::WaitingUser,
                    Some("custom_user_confirm_pause"),
                );
                session.state = TaskState::WaitingUser.as_str().to_string();
                session.active_run_id = None;
                session.timeline.push(TimelineEvent {
                    event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
                    kind: "system".into(),
                    timestamp: Utc::now().to_rfc3339(),
                    actor_role_id: None,
                    actor_role_name: Some("自定义编排调度器".into()),
                    actor_cli: None,
                    text: prompt_text,
                    attachments: Vec::new(),
                    references: Vec::new(),
                    vision_deliveries: Vec::new(),
                    approval_mode: Some(session.approval_mode),
                });
                let wf = session
                    .workflow
                    .get_or_insert_with(TaskWorkflowState::default);
                wf.custom = Some(state.clone());
                return Ok(CustomWorkflowOutcome {
                    custom: state,
                    artifacts: produced_artifacts,
                });
            }
        }
    }

    // All nodes finished!
    state.stage = "ready_for_acceptance".into();
    state.current_node_index = total_nodes;
    state.pending_user_confirm_node_id = None;
    state.pending_user_confirm_prompt = None;

    let _ = coord.transition_task(
        &session.task_id,
        TaskState::WaitingUser,
        Some("custom_workflow_ready_for_acceptance"),
    );
    session.state = TaskState::WaitingUser.as_str().to_string();
    session.active_run_id = None;
    session.updated_at = Utc::now().to_rfc3339();
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "system".into(),
        timestamp: session.updated_at.clone(),
        actor_role_id: None,
        actor_role_name: Some("自定义编排调度器".into()),
        actor_cli: None,
        text: format!(
            "自定义编排全部 {} 个节点执行完成，共生成 {} 条执行记录；请审阅并接受最终成果。",
            total_nodes,
            state.runs.len()
        ),
        attachments: Vec::new(),
        references: Vec::new(),
        vision_deliveries: Vec::new(),
        approval_mode: Some(session.approval_mode),
    });

    let wf = session
        .workflow
        .get_or_insert_with(TaskWorkflowState::default);
    wf.custom = Some(state.clone());

    let _ = record_session_journal_event(
        coord.store(),
        &session.task_id,
        None,
        "custom_workflow_completed",
        json!({
            "nodes_completed": total_nodes,
            "runs_count": state.runs.len(),
            "effective_max_auto_rework": state.plan.effective_max_auto_rework,
        }),
    );

    Ok(CustomWorkflowOutcome {
        custom: state,
        artifacts: produced_artifacts,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn adjudicate_custom_workflow_node(
    cloud_base_url: &str,
    bearer_token: &str,
    ca_cert_path: Option<&str>,
    workspace: Option<&WorkspaceBinding>,
    account_id: &str,
    dir: &LocalProjectDir,
    project_ctx: &ProjectCapabilityContext,
    knowledge: &KnowledgeClient,
    knowledge_auth: &KnowledgeAuthContext,
    knowledge_store: &LocalKnowledgeStore,
    artifacts: &LocalArtifactStore,
    role_store: &LocalRoleStore,
    mode_config: &ModeConfig,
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
    managed_git: Option<&Arc<ManagedGitService>>,
    cli_registry: &CliBinaryRegistry,
    coord: &PersistentCoordinator,
    session: &mut StoredTaskSession,
    req: AdjudicateCustomNodeRequest,
) -> Result<CustomWorkflowOutcome, String> {
    ensure_custom_mode(session)?;
    if !matches!(
        req.decision.as_str(),
        "approve_continue" | "request_rework" | "custom_decision"
    ) {
        return Err(format!("不支持的裁决动作：{}", req.decision));
    }

    let mut state = session
        .workflow
        .as_ref()
        .and_then(|w| w.custom.clone())
        .ok_or_else(|| "当前任务没有待裁决的自定义编排状态".to_string())?;

    let pending = state
        .pending_user_confirm_node_id
        .as_deref()
        .ok_or_else(|| "当前没有待用户确认或裁决的节点".to_string())?;
    if pending != req.node_id {
        return Err(format!(
            "待裁决节点为 '{pending}'，与请求节点 '{}' 不一致",
            req.node_id
        ));
    }

    let now = Utc::now().to_rfc3339();
    state.decisions.push(CustomUserConfirmDecision {
        node_id: req.node_id.clone(),
        decision: req.decision.clone(),
        note: req.note.clone(),
        decided_by_account_id: account_id.to_string(),
        decided_at: now.clone(),
    });
    for tr in &mut state.node_traces {
        if tr.node_id == req.node_id && tr.status == "waiting_user" {
            tr.status = "completed".into();
        }
    }
    state.pending_user_confirm_node_id = None;
    state.pending_user_confirm_prompt = None;
    state.current_node_index += 1;

    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "system".into(),
        timestamp: now,
        actor_role_id: None,
        actor_role_name: Some("用户裁决".into()),
        actor_cli: None,
        text: format!(
            "用户对节点 `{}` 作出裁决（{}）：{}",
            req.node_id, req.decision, req.note
        ),
        attachments: Vec::new(),
        references: Vec::new(),
        vision_deliveries: Vec::new(),
        approval_mode: Some(session.approval_mode),
    });

    let _ = record_session_journal_event(
        coord.store(),
        &session.task_id,
        None,
        "custom_node_adjudicated",
        json!({
            "node_id": req.node_id,
            "decision": req.decision,
            "note": req.note,
            "decided_by": account_id,
        }),
    );

    let has_remaining = state.current_node_index < state.plan.nodes.len();
    if req.decision == "request_rework" {
        state.stage = "rework_requested_by_user".into();
        let wf = session
            .workflow
            .get_or_insert_with(TaskWorkflowState::default);
        wf.custom = Some(state.clone());
        return Ok(CustomWorkflowOutcome {
            custom: state,
            artifacts: Vec::new(),
        });
    }

    if !has_remaining {
        state.stage = "ready_for_acceptance".into();
        let wf = session
            .workflow
            .get_or_insert_with(TaskWorkflowState::default);
        wf.custom = Some(state.clone());
        return Ok(CustomWorkflowOutcome {
            custom: state,
            artifacts: Vec::new(),
        });
    }

    // Resume execution for remaining nodes.
    let wf = session
        .workflow
        .get_or_insert_with(TaskWorkflowState::default);
    wf.custom = Some(state);

    execute_custom_workflow(
        cloud_base_url,
        bearer_token,
        ca_cert_path,
        workspace,
        account_id,
        dir,
        project_ctx,
        knowledge,
        knowledge_auth,
        knowledge_store,
        artifacts,
        role_store,
        mode_config,
        catalog,
        approval,
        supervisor,
        recheck_monitor,
        model_broker,
        broker_base_url,
        upstream_model_url,
        tool_broker,
        egress_proxy,
        browser_bridge,
        managed_git,
        cli_registry,
        coord,
        session,
        RunCustomWorkflowRequest {
            task_id: req.task_id,
            prompt: Some(format!("基于用户裁决继续：{}", req.note)),
        },
    )
    .await
}
