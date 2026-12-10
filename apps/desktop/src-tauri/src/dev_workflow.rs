//! Step 23 Development Mode workflow (01 §4, §6; 03 §2; 06 §4; A05, A06, A09):
//! - On-demand repository checkout via cloud `/desktop/v1/repositories/checkout-grants` + `ManagedGitService`;
//! - Independent `worktrees/<task-id>/dev/` for OpenCode developer + immutable `ArtifactVersion` checkpoint;
//! - Mandatory `ControlledPointKind::PreIntegrate` recheck BEFORE checkpoint integration (stops Run & refuses merge on violation);
//! - Independent `worktrees/<task-id>/tester/` for Codex tester verified against exact checkpoint commit & tree hash + real command exit code;
//! - Blind round-1 code reviews (Codex + optional OpenCode) excluding peer reviews, marking stale on new checkpoint, with `same_model_notice` & `upstream_resolved_model`;
//! - Human divergence adjudication & two-step single-use human push confirmation (`repository.write` never auto-approved).

use std::collections::BTreeMap;
#[cfg(test)]
use std::fs;
#[cfg(test)]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use rj_agent_adapter::CliEngine;
use rj_approval::{ApprovalService, HumanActionConfirmation};
use rj_artifact_store::{
    ArtifactBundleView, ArtifactProducer, ArtifactTable, CreateArtifactVersionInput,
    InputArtifactRef, LocalArtifactStore, ReviewStatus, SubmitReviewInput,
};
use rj_auth::AuthorizedProject;
use rj_browser_bridge::BrowserBridgeService;
use rj_coordinator::{PersistentCoordinator, TaskState};
use rj_egress_proxy::EgressProxyService;
use rj_env_runtime::read_host_minimal_system_env;
use rj_knowledge::{KnowledgeAuthContext, LocalKnowledgeStore};
use rj_managed_git::{
    preflight_check_repo_git_config, CheckoutOrFetchRequest, ManagedGitService, PushRequest,
    RepositoryAction, RepositoryCheckoutGrant, WorktreeCreateRequest,
};
use rj_model_broker::{ModelBroker, ModelBrokerService};
use rj_roles::{
    default_model_catalog, LocalRoleStore, ModeRoleAssignment, ModelCatalogEntry,
    ProjectCapabilityContext, RoleBundle, TaskMode, CAP_REPOSITORY_CHECKOUT, CAP_REPOSITORY_WRITE,
};
use rj_run_supervisor::{
    ControlledPointKind, ControlledPointMonitor, LocalRunSupervisor, RunSupervisor,
};
use rj_tool_broker::ToolBrokerService;
use rj_workspace::{LocalProjectDir, WorkspaceBinding};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::task_session::{
    build_participants, build_participants_with_platform,
    freeze_and_launch_coordinator_run_with_id, record_session_journal_event, DevBlindReviewRecord,
    DevCheckpointRecord, DevDivergenceItem, DevPushConfirmationState, DevTestResult,
    DevWorkflowState, StoredTaskSession, TaskParticipantView, TaskWorkflowState, TimelineEvent,
    WorkflowRunTrace,
};
use crate::workflows::{
    authorize_run_with_cloud, cli_engine_display_name, parse_cli_review_output,
    prepare_managed_cli_runtime, run_prepared_cli_turn, CliBinaryRegistry,
};

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RunDevWorkflowRequest {
    pub task_id: String,
    pub prompt: Option<String>,
    #[serde(default)]
    pub base_ref: Option<String>,
    #[serde(default)]
    pub integration_branch: Option<String>,
    #[serde(default)]
    pub enable_codex_test: Option<bool>,
    #[serde(default)]
    pub enable_second_reviewer: Option<bool>,
    #[serde(default)]
    pub test_program_and_args: Option<Vec<String>>,
}

#[cfg(test)]
#[derive(Debug, Clone, Default)]
pub struct DevWorkflowTestInjection {
    pub simulated_dev_changes: Option<BTreeMap<String, String>>,
    pub inject_controlled_point_violation_rel_path: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdjudicateDevDivergenceRequest {
    pub task_id: String,
    pub divergence_id: String,
    /// `"adopt_reviewer_1" | "adopt_reviewer_2" | "adopt_developer" | "custom_decision" | "accepted_exception"`
    pub resolution: String,
    pub note: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestDevPushConfirmationRequest {
    pub task_id: String,
    #[serde(default)]
    pub target_branch: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmDevPushRequest {
    pub task_id: String,
    pub confirmation_id: String,
    pub approved: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindReviewPromptCapture {
    pub reviewer_role_id: String,
    pub prompt: String,
    pub peer_reviews_excluded: bool,
}

/// Calls `POST /desktop/v1/repositories/checkout-grants` with Bearer auth (01 §6, §10, A05).
/// Strictly fail-closed on network error, non-2xx rejection, or already-expired grant.
#[allow(clippy::too_many_arguments)]
pub async fn request_repository_grant_from_cloud(
    cloud_base_url: &str,
    bearer_token: &str,
    ca_cert_path: Option<&str>,
    account_id: &str,
    project_id: &str,
    run_id: &str,
    gitlab_instance_id: &str,
    canonical_repo_https_url: &str,
    ref_name: &str,
    action: RepositoryAction,
) -> Result<RepositoryCheckoutGrant, String> {
    if bearer_token.trim().is_empty() {
        return Err(
            "未获取到有效会话 Bearer 令牌，拒绝请求 repositories/checkout-grants".to_string(),
        );
    }
    let action_str = match action {
        RepositoryAction::Checkout => "checkout",
        RepositoryAction::Write => "write",
    };
    let payload = json!({
        "project_id": project_id,
        "run_id": run_id,
        "gitlab_instance_id": gitlab_instance_id,
        "canonical_repo_https_url": canonical_repo_https_url,
        "ref": ref_name,
        "action": action_str,
    });
    let url = format!(
        "{}/desktop/v1/repositories/checkout-grants",
        cloud_base_url.trim_end_matches('/')
    );
    let client =
        rj_auth::build_cloud_http_client_strict(ca_cert_path, Duration::from_secs(5), true)
            .map_err(|e| e.to_string())?;
    let resp = client
        .post(&url)
        .bearer_auth(bearer_token)
        .json(&payload)
        .send()
        .await
        .map_err(|e| rj_auth::format_cloud_request_error("repositories/checkout-grants", &e))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("读取 checkout-grants 响应失败：{e}"))?;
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
            "云端 repositories/checkout-grants 拒绝授权（HTTP {}）：{detail}",
            status.as_u16()
        ));
    }
    let val: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("checkout-grants 返回无效 JSON：{e}"))?;
    let grant_id = val
        .get("grant_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "checkout-grants 响应缺少 grant_id".to_string())?
        .to_string();
    let expires_raw = val
        .get("expires_at")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "checkout-grants 响应缺少 expires_at".to_string())?;
    let expires_at = DateTime::parse_from_rfc3339(expires_raw)
        .map_err(|e| format!("checkout-grants expires_at 格式无效：{e}"))?
        .with_timezone(&Utc);
    if expires_at <= Utc::now() {
        return Err("checkout-grants 返回的短期授权已过期".to_string());
    }

    Ok(RepositoryCheckoutGrant {
        grant_id,
        account_id: account_id.to_string(),
        project_id: project_id.to_string(),
        run_id: run_id.to_string(),
        gitlab_instance_id: gitlab_instance_id.to_string(),
        canonical_repo_https_url: canonical_repo_https_url.to_string(),
        ref_name: ref_name.to_string(),
        action,
        expires_at,
    })
}

#[cfg(test)]
fn validate_safe_worktree_rel_path(rel: &str) -> Result<PathBuf, String> {
    let p = Path::new(rel);
    if p.is_absolute() || rel.trim().is_empty() {
        return Err(format!("非法相对路径：'{rel}'"));
    }
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s == ".git" {
                    return Err("禁止写入工作树内 .git 元数据".to_string());
                }
            }
            _ => return Err(format!("禁止路径穿越或非法组件：'{rel}'")),
        }
    }
    Ok(p.to_path_buf())
}

/// Builds a blind round-1 review prompt strictly bound to the immutable checkpoint and task spec,
/// guaranteeing zero peer reviewer comments are included (01 §4, 06 §4, A06).
#[allow(clippy::too_many_arguments)]
pub fn build_blind_review_prompt(
    reviewer_role_name: &str,
    task_title: &str,
    task_prompt: &str,
    checkpoint_id: &str,
    base_commit_sha: &str,
    head_commit_sha: &str,
    tree_hash: &str,
    changed_files: &[String],
    diff_patch: &str,
) -> BlindReviewPromptCapture {
    let diff_excerpt: String = diff_patch.chars().take(4000).collect();
    let files_str = if changed_files.is_empty() {
        "（无文件变更）".to_string()
    } else {
        changed_files.join(", ")
    };
    let prompt = format!(
        "【首轮独立盲审 · {reviewer_role_name}】\n\
         任务：{task_title}\n\
         需求说明：{task_prompt}\n\
         检查点：{checkpoint_id}\n\
         基线 Commit：{base_commit_sha}\n\
         目标 Commit：{head_commit_sha}\n\
         目标 Tree Hash：{tree_hash}\n\
         变更文件：{files_str}\n\
         独立盲审约束：仅基于上述需求与不可变检查点 diff 给出结论，未提供也不得参考任何其他审查员意见。\n\n\
         ```diff\n{diff_excerpt}\n```"
    );
    BlindReviewPromptCapture {
        reviewer_role_id: reviewer_role_name.to_string(),
        prompt,
        peer_reviews_excluded: true,
    }
}

/// Executes a real OS process command inside the isolated `tester_worktree_dir` with minimal
/// environment (never letting Agent self-report pass without real exit code, 01 §3, A06).
pub(crate) fn execute_real_test_command(
    tester_worktree_dir: &Path,
    program_and_args: Option<&[String]>,
) -> Result<(String, Option<i32>, bool, String), String> {
    let cmd_vec: Vec<String> = match program_and_args {
        Some(v) if !v.is_empty() => v.to_vec(),
        _ => vec![
            "git".to_string(),
            "--no-pager".to_string(),
            "status".to_string(),
            "--short".to_string(),
        ],
    };
    let program = &cmd_vec[0];
    let args = &cmd_vec[1..];
    let cmd_display = cmd_vec.join(" ");

    let mut cmd = Command::new(program);
    cmd.env_clear();
    for (k, v) in read_host_minimal_system_env() {
        cmd.env(k, v);
    }
    cmd.current_dir(tester_worktree_dir).args(args);
    let out = {
        #[cfg(windows)]
        let _spawn_guard = rj_env_runtime::acquire_windows_child_spawn_lock();
        cmd.output()
    }
    .map_err(|e| format!("执行测试命令 '{cmd_display}' 失败：{e}"))?;
    let exit_code = out.status.code();
    let passed = out.status.success();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = format!(
        "cwd={}\nexit_code={exit_code:?}\nstdout:\n{}\nstderr:\n{}",
        tester_worktree_dir.display(),
        stdout.trim(),
        stderr.trim()
    );
    let excerpt: String = combined.chars().take(1500).collect();
    Ok((cmd_display, exit_code, passed, excerpt))
}

pub(crate) fn ensure_valid_gitlab_pat(
    managed_git: &ManagedGitService,
    account_id: &str,
    gitlab_instance_id: &str,
) -> Result<(), String> {
    let statuses = managed_git
        .credentials()
        .list_statuses(account_id)
        .map_err(|e| format!("读取个人 GitLab PAT 状态失败：{e}"))?;
    let Some(st) = statuses
        .into_iter()
        .find(|s| s.gitlab_instance_id == gitlab_instance_id)
    else {
        return Err(format!(
            "未登记 GitLab 实例 '{gitlab_instance_id}'，无法校验 PAT"
        ));
    };
    if !st.configured || st.invalidated {
        return Err(format!(
            "个人 GitLab PAT 未配置或已失效（{}），请先在「设置」中添加或更新。",
            gitlab_instance_id
        ));
    }
    Ok(())
}

pub(crate) fn roles_map_from_store(roles_store: &LocalRoleStore) -> BTreeMap<String, RoleBundle> {
    roles_store
        .all_roles()
        .into_iter()
        .map(|r| (r.definition.role_id.clone(), r))
        .collect()
}

pub(crate) fn has_outcome_unknown_lock(
    coord: &PersistentCoordinator,
    task_id: &str,
) -> Result<bool, String> {
    let is_unknown_state = coord
        .store()
        .get_task(task_id)
        .map_err(|e| e.to_string())?
        .is_some_and(|t| t.state == TaskState::OutcomeUnknown.as_str());
    let has_unknown_locks = coord
        .store()
        .list_write_locks_for_task(task_id)
        .map_err(|e| e.to_string())?
        .into_iter()
        .any(|l| l.reason != "active_run");
    Ok(is_unknown_state || has_unknown_locks)
}

pub(crate) fn find_assignment_or_builtin(
    assignments: &[ModeRoleAssignment],
    roles_store: &LocalRoleStore,
    role_id: &str,
    default_cli: CliEngine,
) -> Option<(ModeRoleAssignment, RoleBundle)> {
    let bundle = roles_store.get_role(role_id)?;
    if let Some(existing) = assignments.iter().find(|a| a.role_id == role_id) {
        return Some((existing.clone(), bundle));
    }
    Some((
        ModeRoleAssignment {
            role_id: bundle.definition.role_id.clone(),
            role_version_id: bundle.version.role_version_id.clone(),
            role_name: bundle.version.content.guidance.name.clone(),
            cli: default_cli,
            model_id: "ark-code-latest".to_string(),
            available: true,
            unavailable_reason: None,
            position: bundle
                .version
                .content
                .workflow
                .collaboration
                .allowed_positions
                .first()
                .copied()
                .unwrap_or(rj_roles::CollaborationPosition::Reviewer),
            optional: true,
        },
        bundle,
    ))
}

pub(crate) fn build_dev_project_ctx(
    base: &ProjectCapabilityContext,
    worktree_dir: Option<&Path>,
    tests_dir: Option<&Path>,
    has_local_source_repo: bool,
) -> ProjectCapabilityContext {
    let mut ctx = base.clone();
    ctx.has_local_source_repo = has_local_source_repo;
    ctx.writable_roots.worktree_dir = worktree_dir.map(Path::to_path_buf);
    ctx.writable_roots.tests_dir = tests_dir.map(Path::to_path_buf);
    ctx
}

fn compute_dev_same_model_notice(participants: &[&TaskParticipantView]) -> Option<String> {
    let mut shared = Vec::new();
    for i in 0..participants.len() {
        for j in (i + 1)..participants.len() {
            let a = participants[i];
            let b = participants[j];
            if a.model_id == b.model_id {
                shared.push(format!(
                    "{}（{}）与 {}（{}）同用 {}",
                    a.role_name,
                    cli_engine_display_name(a.cli),
                    b.role_name,
                    cli_engine_display_name(b.cli),
                    a.model_id
                ));
            }
        }
    }
    if shared.is_empty() {
        None
    } else {
        Some(format!(
            "同模型多引擎视角提示（不构成不同模型独立审查）：{}",
            shared.join("；")
        ))
    }
}

/// Executes the Step 23 Development Mode closed loop (A05, A06, A09):
/// 1) Verifies `repository.checkout` + valid OS-stored GitLab PAT;
/// 2) Requests cloud `/desktop/v1/repositories/checkout-grants` + `ManagedGitService::checkout_or_fetch`;
/// 3) Creates isolated `worktrees/<task-id>/dev/` + executes developer Run + commits immutable `ArtifactVersion`;
/// 4) Runs `ControlledPointMonitor::recheck(..., PreIntegrate)` — on violation stops Run & refuses integration;
/// 5) Integrates checkpoint to local integration branch under `RepoFileLock`;
/// 6) Creates independent `worktrees/<task-id>/tester/` from exact `(commit, tree_hash)` & runs real command;
/// 7) Runs blind round-1 review (Codex + optional OpenCode) excluding peer comments + `same_model_notice`;
/// 8) Enters `divergence_adjudication` or `ready_for_push_confirmation` (NEVER auto-pushes).
#[allow(clippy::too_many_arguments)]
pub async fn execute_dev_workflow(
    cloud_base_url: &str,
    bearer_token: &str,
    ca_cert_path: Option<&str>,
    workspace: Option<&WorkspaceBinding>,
    account_id: &str,
    dir: &LocalProjectDir,
    auth_proj: &AuthorizedProject,
    base_project_ctx: &ProjectCapabilityContext,
    knowledge_auth: &KnowledgeAuthContext,
    knowledge_store: &LocalKnowledgeStore,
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
    req: RunDevWorkflowRequest,
) -> Result<
    (
        Vec<ArtifactBundleView>,
        DevWorkflowState,
        Vec<BlindReviewPromptCapture>,
    ),
    String,
> {
    execute_dev_workflow_impl(
        cloud_base_url,
        bearer_token,
        ca_cert_path,
        workspace,
        account_id,
        dir,
        auth_proj,
        base_project_ctx,
        knowledge_auth,
        knowledge_store,
        artifacts,
        coord,
        roles_store,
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
        session,
        req,
        #[cfg(test)]
        None,
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub async fn execute_dev_workflow_for_test(
    cloud_base_url: &str,
    bearer_token: &str,
    ca_cert_path: Option<&str>,
    workspace: Option<&WorkspaceBinding>,
    account_id: &str,
    dir: &LocalProjectDir,
    auth_proj: &AuthorizedProject,
    base_project_ctx: &ProjectCapabilityContext,
    knowledge_auth: &KnowledgeAuthContext,
    knowledge_store: &LocalKnowledgeStore,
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
    req: RunDevWorkflowRequest,
    test_injection: DevWorkflowTestInjection,
) -> Result<
    (
        Vec<ArtifactBundleView>,
        DevWorkflowState,
        Vec<BlindReviewPromptCapture>,
    ),
    String,
> {
    execute_dev_workflow_impl(
        cloud_base_url,
        bearer_token,
        ca_cert_path,
        workspace,
        account_id,
        dir,
        auth_proj,
        base_project_ctx,
        knowledge_auth,
        knowledge_store,
        artifacts,
        coord,
        roles_store,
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
        session,
        req,
        Some(&test_injection),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_dev_workflow_impl(
    cloud_base_url: &str,
    bearer_token: &str,
    ca_cert_path: Option<&str>,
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
    req: RunDevWorkflowRequest,
    #[cfg(test)] test_injection: Option<&DevWorkflowTestInjection>,
) -> Result<
    (
        Vec<ArtifactBundleView>,
        DevWorkflowState,
        Vec<BlindReviewPromptCapture>,
    ),
    String,
> {
    if session.mode != TaskMode::Dev {
        return Err("当前任务不是开发模式（dev）".to_string());
    }
    if has_outcome_unknown_lock(coord, &session.task_id)? {
        return Err("当前任务停止结果未确认并已加操作锁，拒绝继续执行或整合".to_string());
    }
    if !base_project_ctx
        .granted_capabilities
        .contains(CAP_REPOSITORY_CHECKOUT)
    {
        return Err("缺少 repository.checkout 权限，开发模式拒绝按需取码".to_string());
    }
    let gitlab_instance_id = auth_proj
        .gitlab_instance_id
        .clone()
        .ok_or_else(|| "当前项目未绑定云端登记 GitLab 实例，无法取码".to_string())?;
    let canonical_repo_https_url = auth_proj
        .canonical_repo_https_url
        .clone()
        .ok_or_else(|| "当前项目未绑定云端登记 HTTPS 仓库地址，无法取码".to_string())?;

    // Verify valid PAT exists in OS Credential Store (never bypass or silently fallback).
    ensure_valid_gitlab_pat(managed_git, account_id, &gitlab_instance_id)?;

    let roles_by_id = roles_map_from_store(roles_store);
    let effective_catalog = if catalog.is_empty() {
        default_model_catalog()
    } else {
        catalog.to_vec()
    };
    let mut assignments = session
        .mode_config_session
        .frozen_assignments
        .as_deref()
        .unwrap_or(&session.mode_config_session.current_assignments)
        .to_vec();

    // Ensure optional participants (r-tester, r-reviewer2) can be resolved when enabled.
    let (dev_assign, dev_role) =
        find_assignment_or_builtin(&assignments, roles_store, "r-dev", CliEngine::OpenCode)
            .ok_or_else(|| "缺少开发者角色定义 r-dev".to_string())?;
    let (rev1_assign, rev1_role) =
        find_assignment_or_builtin(&assignments, roles_store, "r-reviewer", CliEngine::Codex)
            .ok_or_else(|| "缺少代码审查员角色定义 r-reviewer".to_string())?;

    let enable_second_reviewer = req.enable_second_reviewer.unwrap_or(true);
    let rev2_pair = if enable_second_reviewer {
        find_assignment_or_builtin(
            &assignments,
            roles_store,
            "r-reviewer2",
            CliEngine::OpenCode,
        )
    } else {
        None
    };
    let enable_codex_test = req.enable_codex_test.unwrap_or(true);
    let tester_pair = if enable_codex_test {
        find_assignment_or_builtin(&assignments, roles_store, "r-tester", CliEngine::Codex)
    } else {
        None
    };

    for extra in [
        rev2_pair.as_ref().map(|(a, _)| a),
        tester_pair.as_ref().map(|(a, _)| a),
    ]
    .into_iter()
    .flatten()
    {
        if !assignments.iter().any(|a| a.role_id == extra.role_id) {
            assignments.push(extra.clone());
        }
    }

    // A06: forbid pretending two independent reviewers with identical CLI + model.
    if let Some((r2, _)) = &rev2_pair {
        if rev1_assign.cli == r2.cli && rev1_assign.model_id == r2.model_id {
            return Err(format!(
                "独立审查校验未通过：第一审查员与第二审查员不可使用相同引擎（{}）与相同模型（{}）",
                cli_engine_display_name(rev1_assign.cli),
                rev1_assign.model_id
            ));
        }
    }

    let base_ref = req
        .base_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("main")
        .to_string();
    let integration_branch = req
        .integration_branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("refs/heads/rj-dev-{}", session.task_id));

    let repo_id = "main".to_string();
    let repos_dir = dir.project_dir.join("repos");
    let worktrees_dir = dir.project_dir.join("worktrees");
    let repo_dir = repos_dir.join(&repo_id);
    let lock_path = repos_dir.join(format!("{repo_id}.lock"));
    let dev_worktree_dir = worktrees_dir.join(&session.task_id).join("dev");
    let tester_worktree_dir = worktrees_dir.join(&session.task_id).join("tester");

    // Pre-resolve every required real CLI binary before creating Runs, worktrees, or commits.
    let mut required_clis = vec![dev_assign.cli, rev1_assign.cli];
    if let Some((r2, _)) = &rev2_pair {
        required_clis.push(r2.cli);
    }
    if let Some((t, _)) = &tester_pair {
        required_clis.push(t.cli);
    }
    let resolved_clis = cli_registry.resolve_all(&required_clis)?;

    // 1. Pre-checkout participant view for `runs/authorize` of `r-dev`.
    let pre_dev_ctx = build_dev_project_ctx(
        base_project_ctx,
        Some(&dev_worktree_dir),
        Some(&tester_worktree_dir),
        true,
    );
    let cli_platform = cli_registry
        .resolve_platform_capabilities_with_workspace(workspace.map(|wb| wb.root_path.as_path()));
    let pre_parts = build_participants_with_platform(
        &assignments,
        &roles_by_id,
        &effective_catalog,
        &pre_dev_ctx,
        TaskMode::Dev,
        true,
        &cli_platform,
    );
    let dev_part_pre = pre_parts
        .iter()
        .find(|p| p.role_id == dev_assign.role_id)
        .ok_or_else(|| "无法解析开发者参与者".to_string())?
        .clone();
    if !dev_part_pre.effective_capabilities.compatible || !dev_part_pre.available {
        return Err(format!(
            "开发者「{}」不兼容或模型不可用",
            dev_part_pre.role_name
        ));
    }
    let rev1_part_pre = pre_parts
        .iter()
        .find(|p| p.role_id == rev1_assign.role_id)
        .ok_or_else(|| "无法解析第一审查员参与者".to_string())?;
    if !rev1_part_pre.effective_capabilities.compatible || !rev1_part_pre.available {
        return Err(format!(
            "代码审查员「{}」不可用或不兼容",
            rev1_part_pre.role_name
        ));
    }

    // Authorize developer Run via `/desktop/v1/runs/authorize`.
    let dev_grant = authorize_run_with_cloud(
        cloud_base_url,
        bearer_token,
        ca_cert_path,
        session,
        &dev_part_pre,
        &dev_role,
        session.approval_mode,
    )
    .await?;
    let dev_run_id = freeze_and_launch_coordinator_run_with_id(
        coord,
        session,
        &effective_catalog,
        Some(&dev_grant.run_id),
    )?;

    // 2. Request cloud checkout grant & execute `ManagedGitService::checkout_or_fetch`.
    let checkout_grant = request_repository_grant_from_cloud(
        cloud_base_url,
        bearer_token,
        ca_cert_path,
        account_id,
        &dir.project_id,
        &dev_run_id,
        &gitlab_instance_id,
        &canonical_repo_https_url,
        &base_ref,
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
        .map_err(|e| format!("按需取码失败：{e}"))?;

    session.has_local_code = true;
    let (repo_head_sha, repo_head_tree) = managed_git
        .read_head_commit_and_tree(&repo_dir)
        .map_err(|e| format!("读取仓库 HEAD 失败：{e}"))?;

    let base_commit_sha = session
        .workflow
        .as_ref()
        .and_then(|w| w.dev.as_ref())
        .map(|d| d.base_commit_sha.clone())
        .unwrap_or_else(|| repo_head_sha.clone());

    // 3. Create independent developer worktree (`worktrees/<task-id>/dev/`).
    if !dev_worktree_dir.exists() {
        managed_git
            .create_independent_worktree(WorktreeCreateRequest {
                task_id: session.task_id.clone(),
                run_id: dev_run_id.clone(),
                repo_dir: repo_dir.clone(),
                lock_path: lock_path.clone(),
                worktree_dir: dev_worktree_dir.clone(),
                expected_commit_hash: repo_head_sha.clone(),
                expected_tree_hash: Some(repo_head_tree.clone()),
                allow_approved_submodules: false,
            })
            .map_err(|e| format!("创建开发者独立工作树失败：{e}"))?;
    } else {
        preflight_check_repo_git_config(&dev_worktree_dir, false)
            .map_err(|e| format!("开发工作树安全预检失败：{e}"))?;
    }

    // 4. Prepare isolated OpenCode runtime in `dev_worktree_dir` (captures ControlledPoint baseline!).
    let dev_ctx = build_dev_project_ctx(base_project_ctx, Some(&dev_worktree_dir), None, true);
    let dev_participants = build_participants_with_platform(
        &assignments,
        &roles_by_id,
        &effective_catalog,
        &dev_ctx,
        TaskMode::Dev,
        true,
        &cli_platform,
    );
    let dev_part = dev_participants
        .iter()
        .find(|p| p.role_id == dev_assign.role_id)
        .ok_or_else(|| "无法解析开发者参与者".to_string())?
        .clone();

    let dev_cli_binary = resolved_clis
        .get(cli_engine_display_name(dev_part.cli))
        .cloned()
        .ok_or_else(|| {
            format!(
                "未解析开发者 CLI：{}",
                cli_engine_display_name(dev_part.cli)
            )
        })?;
    let dev_runtime = prepare_managed_cli_runtime(
        workspace,
        account_id,
        dir,
        &dev_ctx,
        knowledge_auth,
        session,
        &dev_part,
        &dev_role,
        &dev_grant,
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
        Some(&dev_worktree_dir),
        dev_cli_binary,
        #[cfg(test)]
        cli_registry.skip_codex_prewarm,
    )
    .await?;

    let task_prompt = req
        .prompt
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("按开发文档实现功能补丁并形成不可变检查点");

    let (dev_live_text, dev_upstream_model) = run_prepared_cli_turn(
        dev_part.cli,
        &dev_runtime,
        &dev_run_id,
        task_prompt,
        model_broker,
    )
    .await?;

    let prev_ckpt_count = session
        .workflow
        .as_ref()
        .and_then(|w| w.dev.as_ref())
        .map(|d| d.checkpoints.len() as u32)
        .unwrap_or(0);
    let next_ckpt_ver = prev_ckpt_count + 1;

    #[cfg(test)]
    if let Some(changes) = test_injection.and_then(|t| t.simulated_dev_changes.as_ref()) {
        for (rel, content) in changes {
            let safe_rel = validate_safe_worktree_rel_path(rel)?;
            let target = dev_worktree_dir.join(safe_rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(&target, content).map_err(|e| e.to_string())?;
        }
    }

    // 5. Commit immutable checkpoint in `dev_worktree_dir` & persist immutable `ArtifactVersion`.
    let ckpt_commit = managed_git
        .commit_worktree_checkpoint(
            &repo_dir,
            &lock_path,
            &dev_worktree_dir,
            &session.task_id,
            &dev_run_id,
            &base_commit_sha,
            "RJ Developer",
            "dev@rjdesktop.local",
            &format!("checkpoint v{next_ckpt_ver}: {task_prompt}"),
        )
        .map_err(|e| format!("生成检查点失败：{e}"))?;

    let existing_ckpt_art_id = session
        .workflow
        .as_ref()
        .and_then(|w| w.dev.as_ref())
        .and_then(|d| d.checkpoints.last().map(|c| c.artifact_id.clone()));

    let prev_input = if let Some(ref art_id) = existing_ckpt_art_id {
        if let Ok(prev) = artifacts.load_version(&dir.artifacts_dir, art_id, prev_ckpt_count) {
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

    let ckpt_id = format!("ckpt-{}-v{next_ckpt_ver}", session.task_id);
    let diff_excerpt: String = ckpt_commit.diff_patch.chars().take(4000).collect();
    let ckpt_artifact = artifacts
        .create_version(
            &dir.artifacts_dir,
            CreateArtifactVersionInput {
                artifact_id: existing_ckpt_art_id,
                project_id: dir.project_id.clone(),
                task_id: session.task_id.clone(),
                account_id: account_id.to_string(),
                kind: "code_checkpoint".into(),
                format: "markdown".into(),
                title: format!("{} · 代码检查点", session.title),
                summary: format!(
                    "检查点 v{next_ckpt_ver} · commit {} · tree {}",
                    &ckpt_commit.head_commit_sha[..10.min(ckpt_commit.head_commit_sha.len())],
                    &ckpt_commit.tree_hash[..10.min(ckpt_commit.tree_hash.len())]
                ),
                body_markdown: format!(
                    "# 代码检查点 v{next_ckpt_ver}\n\n\
                     - 检查点 ID：`{ckpt_id}`\n\
                     - 基线 Commit：`{base_commit_sha}`\n\
                     - 检查点 Commit：`{}`\n\
                     - Tree Hash：`{}`\n\
                     - Diff SHA-256：`{}`\n\
                     - 变更文件：{}\n\n## 开发者实时输出\n{}\n\n```diff\n{diff_excerpt}\n```\n",
                    ckpt_commit.head_commit_sha,
                    ckpt_commit.tree_hash,
                    ckpt_commit.diff_sha256,
                    if ckpt_commit.changed_files.is_empty() {
                        "无".to_string()
                    } else {
                        ckpt_commit.changed_files.join(", ")
                    },
                    dev_live_text,
                ),
                tables: vec![ArtifactTable {
                    title: "检查点元数据".into(),
                    headers: vec!["字段".into(), "值".into()],
                    rows: vec![
                        vec!["checkpoint_id".into(), ckpt_id.clone()],
                        vec!["base_commit_sha".into(), base_commit_sha.clone()],
                        vec![
                            "head_commit_sha".into(),
                            ckpt_commit.head_commit_sha.clone(),
                        ],
                        vec!["tree_hash".into(), ckpt_commit.tree_hash.clone()],
                        vec!["diff_sha256".into(), ckpt_commit.diff_sha256.clone()],
                    ],
                }],
                citations: Vec::new(),
                evidence_gaps: Vec::new(),
                input_versions: prev_input,
                producer: ArtifactProducer {
                    actor_type: "agent".into(),
                    role_id: dev_part.role_id.clone(),
                    role_name: dev_part.role_name.clone(),
                    cli: Some(cli_engine_display_name(dev_part.cli).into()),
                    model_id: Some(dev_part.model_id.clone()),
                    upstream_resolved_model: Some(
                        dev_upstream_model
                            .clone()
                            .unwrap_or_else(|| "upstream_undisclosed".into()),
                    ),
                    run_id: Some(dev_run_id.clone()),
                },
            },
        )
        .map_err(|e| e.to_string())?;

    // Optional test injection for A09 pre-integrate violation verification.
    #[cfg(test)]
    if let Some(rel_violation) =
        test_injection.and_then(|t| t.inject_controlled_point_violation_rel_path.as_deref())
    {
        let p = Path::new(rel_violation);
        if p.is_absolute()
            || p.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err("非法 inject_controlled_point_violation_rel_path".to_string());
        }
        let target = dev_worktree_dir.join(p);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&target, "// unauthorized runtime config/plugin mutation\n")
            .map_err(|e| e.to_string())?;
    }

    let mut runs = session
        .workflow
        .as_ref()
        .and_then(|w| w.dev.as_ref())
        .map(|d| d.runs.clone())
        .unwrap_or_default();
    runs.push(WorkflowRunTrace {
        run_id: dev_run_id.clone(),
        role_id: dev_part.role_id.clone(),
        role_name: dev_part.role_name.clone(),
        cli: dev_part.cli,
        model_id: dev_part.model_id.clone(),
        upstream_resolved_model: dev_upstream_model,
        catalog_revision: dev_grant.catalog_revision.clone(),
        policy_revision: dev_grant.policy_revision.clone(),
        execution_mode: dev_runtime.execution_mode.clone(),
        hermes_home: None,
        opencode_cwd: dev_runtime
            .opencode_cwd
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        codex_home: None,
        worktree_path: Some(dev_worktree_dir.to_string_lossy().into_owned()),
        protected_roots_enforced: dev_runtime.protected_roots_count,
        error_detail: None,
    });

    let mut checkpoints = session
        .workflow
        .as_ref()
        .and_then(|w| w.dev.as_ref())
        .map(|d| d.checkpoints.clone())
        .unwrap_or_default();

    let mut test_results = session
        .workflow
        .as_ref()
        .and_then(|w| w.dev.as_ref())
        .map(|d| d.test_results.clone())
        .unwrap_or_default();

    let mut blind_reviews: Vec<DevBlindReviewRecord> = session
        .workflow
        .as_ref()
        .and_then(|w| w.dev.as_ref())
        .map(|d| {
            d.blind_reviews
                .iter()
                .cloned()
                .map(|mut r| {
                    r.stale = true;
                    r
                })
                .collect()
        })
        .unwrap_or_default();

    // 6. Mandatory `ControlledPointKind::PreIntegrate` recheck BEFORE integration (03 §2, A09)!
    if let Err(violation) = recheck_monitor.recheck(&dev_run_id, ControlledPointKind::PreIntegrate)
    {
        let _ = model_broker.cancel_run(&dev_run_id);
        let stop_res = supervisor.stop_run(&dev_run_id);
        tool_broker.stop_run(&dev_run_id);
        let stop_unknown = matches!(stop_res, Ok(ref s) if s.is_unknown()) || stop_res.is_err();

        let err_msg = violation.to_string();
        checkpoints.push(DevCheckpointRecord {
            checkpoint_id: ckpt_id.clone(),
            version: next_ckpt_ver,
            artifact_id: ckpt_artifact.artifact_id.clone(),
            artifact_version: ckpt_artifact.version,
            base_commit_sha: base_commit_sha.clone(),
            base_tree_hash: repo_head_tree.clone(),
            head_commit_sha: ckpt_commit.head_commit_sha.clone(),
            tree_hash: ckpt_commit.tree_hash.clone(),
            diff_sha256: ckpt_commit.diff_sha256.clone(),
            changed_files: ckpt_commit.changed_files.clone(),
            dev_run_id: dev_run_id.clone(),
            created_at: Utc::now().to_rfc3339(),
            pre_integrate_recheck_passed: false,
            pre_integrate_recheck_error: Some(err_msg.clone()),
            integrated_branch_ref: None,
        });

        let blocked_state = DevWorkflowState {
            stage: "blocked_controlled_point".into(),
            repo_id,
            repo_dir: repo_dir.to_string_lossy().into_owned(),
            canonical_repo_https_url,
            base_ref,
            base_commit_sha,
            dev_worktree_dir: dev_worktree_dir.to_string_lossy().into_owned(),
            integration_branch,
            pre_integrate_recheck_passed: false,
            pre_integrate_recheck_error: Some(err_msg.clone()),
            same_model_notice: None,
            checkpoints,
            test_results,
            blind_reviews,
            divergences: Vec::new(),
            push_state: None,
            runs,
        };
        session.workflow = Some(TaskWorkflowState {
            dev: Some(blocked_state),
            ..Default::default()
        });
        let target_task_state = if stop_unknown {
            TaskState::OutcomeUnknown
        } else {
            TaskState::Failed
        };
        let _ = coord.transition_task(
            &session.task_id,
            target_task_state,
            Some("dev_pre_integrate_recheck_failed"),
        );
        session.state = target_task_state.as_str().to_string();
        session.updated_at = Utc::now().to_rfc3339();
        session.timeline.push(TimelineEvent {
            event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
            kind: "blocked".into(),
            timestamp: session.updated_at.clone(),
            actor_role_id: Some(dev_part.role_id.clone()),
            actor_role_name: Some(dev_part.role_name.clone()),
            actor_cli: Some(dev_part.cli),
            text: format!(
                "整合前受控点复检失败，已中止运行并拒绝合入检查点「{ckpt_id}」：{err_msg}"
            ),
            attachments: Vec::new(),
            references: Vec::new(),
            vision_deliveries: Vec::new(),
            approval_mode: Some(session.approval_mode),
        });
        let _ = record_session_journal_event(
            coord.store(),
            &session.task_id,
            Some(&dev_run_id),
            "dev_pre_integrate_recheck_failed",
            json!({
                "checkpoint_id": ckpt_id,
                "error": err_msg,
                "stop_unknown": stop_unknown,
            }),
        );
        return Err(format!(
            "整合前受控点复检失败，已中止运行并拒绝合入检查点：{err_msg}"
        ));
    }

    // Recheck passed -> single-writer integration into local branch under RepoFileLock.
    let integrated_ref = managed_git
        .integrate_checkpoint_to_branch(
            &repo_dir,
            &lock_path,
            &session.task_id,
            &dev_run_id,
            &integration_branch,
            &ckpt_commit.head_commit_sha,
            &ckpt_commit.tree_hash,
        )
        .map_err(|e| format!("检查点整合失败：{e}"))?;

    checkpoints.push(DevCheckpointRecord {
        checkpoint_id: ckpt_id.clone(),
        version: next_ckpt_ver,
        artifact_id: ckpt_artifact.artifact_id.clone(),
        artifact_version: ckpt_artifact.version,
        base_commit_sha: base_commit_sha.clone(),
        base_tree_hash: repo_head_tree.clone(),
        head_commit_sha: ckpt_commit.head_commit_sha.clone(),
        tree_hash: ckpt_commit.tree_hash.clone(),
        diff_sha256: ckpt_commit.diff_sha256.clone(),
        changed_files: ckpt_commit.changed_files.clone(),
        dev_run_id: dev_run_id.clone(),
        created_at: Utc::now().to_rfc3339(),
        pre_integrate_recheck_passed: true,
        pre_integrate_recheck_error: None,
        integrated_branch_ref: Some(integrated_ref.clone()),
    });

    let mut produced_artifacts = vec![artifacts
        .get_bundle(
            &dir.artifacts_dir,
            &dir.project_id,
            &ckpt_artifact.artifact_id,
        )
        .map_err(|e| e.to_string())?];

    // 7. Codex Tester: create independent test worktree from EXACT checkpoint commit & tree hash.
    if let Some((tester_assign, tester_role)) = &tester_pair {
        let tester_ctx =
            build_dev_project_ctx(base_project_ctx, None, Some(&tester_worktree_dir), true);
        let tester_parts = build_participants_with_platform(
            &assignments,
            &roles_by_id,
            &effective_catalog,
            &tester_ctx,
            TaskMode::Dev,
            true,
            &cli_platform,
        );
        let tester_part = tester_parts
            .iter()
            .find(|p| p.role_id == tester_assign.role_id)
            .ok_or_else(|| "无法解析测试工程师参与者".to_string())?
            .clone();

        if tester_part.effective_capabilities.compatible && tester_part.available {
            let tester_grant = authorize_run_with_cloud(
                cloud_base_url,
                bearer_token,
                ca_cert_path,
                session,
                &tester_part,
                tester_role,
                session.approval_mode,
            )
            .await?;
            let tester_run_id = freeze_and_launch_coordinator_run_with_id(
                coord,
                session,
                &effective_catalog,
                Some(&tester_grant.run_id),
            )?;

            managed_git
                .remove_worktree(
                    &repo_dir,
                    &lock_path,
                    &session.task_id,
                    &tester_run_id,
                    &tester_worktree_dir,
                )
                .map_err(|e| format!("清理旧测试工作树失败：{e}"))?;

            let (verified_commit, verified_tree) = managed_git
                .create_independent_worktree(WorktreeCreateRequest {
                    task_id: session.task_id.clone(),
                    run_id: tester_run_id.clone(),
                    repo_dir: repo_dir.clone(),
                    lock_path: lock_path.clone(),
                    worktree_dir: tester_worktree_dir.clone(),
                    expected_commit_hash: ckpt_commit.head_commit_sha.clone(),
                    expected_tree_hash: Some(ckpt_commit.tree_hash.clone()),
                    allow_approved_submodules: false,
                })
                .map_err(|e| format!("创建独立测试工作树或核验树哈希失败：{e}"))?;

            let tester_cli_binary = resolved_clis
                .get(cli_engine_display_name(tester_part.cli))
                .cloned()
                .ok_or_else(|| {
                    format!(
                        "未解析测试 CLI：{}",
                        cli_engine_display_name(tester_part.cli)
                    )
                })?;
            let tester_runtime = prepare_managed_cli_runtime(
                workspace,
                account_id,
                dir,
                &tester_ctx,
                knowledge_auth,
                session,
                &tester_part,
                tester_role,
                &tester_grant,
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
                Some(&tester_worktree_dir),
                tester_cli_binary,
                #[cfg(test)]
                cli_registry.skip_codex_prewarm,
            )
            .await?;

            let (cmd_display, exit_code, passed, output_excerpt) = execute_real_test_command(
                &tester_worktree_dir,
                req.test_program_and_args.as_deref(),
            )?;

            let tester_prompt = format!(
                "请基于以下独立测试工作树核验结果撰写测试报告摘要：\n\
                 - 检查点：{ckpt_id} (commit `{verified_commit}`, tree `{verified_tree}`)\n\
                 - 真实命令：`{cmd_display}`\n\
                 - 退出码：`{exit_code:?}`\n\
                 - 是否通过：{passed}\n\n\
                 命令输出节选：\n```\n{output_excerpt}\n```"
            );
            let (tester_live_text, tester_upstream_model) = run_prepared_cli_turn(
                tester_part.cli,
                &tester_runtime,
                &tester_run_id,
                &tester_prompt,
                model_broker,
            )
            .await?;

            let test_art = artifacts
                .create_version(
                    &dir.artifacts_dir,
                    CreateArtifactVersionInput {
                        artifact_id: test_results.last().map(|t| t.artifact_id.clone()),
                        project_id: dir.project_id.clone(),
                        task_id: session.task_id.clone(),
                        account_id: account_id.to_string(),
                        kind: "test_report".into(),
                        format: "markdown".into(),
                        title: format!("{} · 独立工作树测试报告", session.title),
                        summary: format!(
                            "Codex 测试工作树验证：{}（退出码 {}，通过={}）",
                            cmd_display,
                            exit_code
                                .map(|c| c.to_string())
                                .unwrap_or_else(|| "无".into()),
                            if passed { "是" } else { "否" }
                        ),
                        body_markdown: format!(
                            "# 开发检查点测试报告（v{next_ckpt_ver}）\n\n\
                             - 独立测试工作树：`{}`\n\
                             - 校验 Commit：`{verified_commit}`\n\
                             - 校验 Tree Hash：`{verified_tree}`\n\
                             - 真实命令：`{cmd_display}`\n\
                             - 退出码：`{exit_code:?}`\n\
                             - 结果：{}\n\n```\n{output_excerpt}\n```\n\n## 测试 Agent 输出\n{tester_live_text}\n",
                            tester_worktree_dir.display(),
                            if passed { "通过" } else { "失败" }
                        ),
                        tables: Vec::new(),
                        citations: Vec::new(),
                        evidence_gaps: Vec::new(),
                        input_versions: vec![InputArtifactRef {
                            artifact_id: ckpt_artifact.artifact_id.clone(),
                            version: ckpt_artifact.version,
                            content_sha256: ckpt_artifact.content_sha256.clone(),
                        }],
                        producer: ArtifactProducer {
                            actor_type: "agent".into(),
                            role_id: tester_part.role_id.clone(),
                            role_name: tester_part.role_name.clone(),
                            cli: Some(cli_engine_display_name(tester_part.cli).into()),
                            model_id: Some(tester_part.model_id.clone()),
                            upstream_resolved_model: Some(
                                tester_upstream_model
                                    .clone()
                                    .unwrap_or_else(|| "upstream_undisclosed".into()),
                            ),
                            run_id: Some(tester_run_id.clone()),
                        },
                    },
                )
                .map_err(|e| e.to_string())?;

            test_results.push(DevTestResult {
                test_run_id: tester_run_id.clone(),
                checkpoint_id: ckpt_id.clone(),
                checkpoint_commit_sha: ckpt_commit.head_commit_sha.clone(),
                checkpoint_tree_hash: ckpt_commit.tree_hash.clone(),
                test_worktree_path: tester_worktree_dir.to_string_lossy().into_owned(),
                verified_worktree_commit_sha: verified_commit,
                verified_worktree_tree_hash: verified_tree,
                command: cmd_display,
                exit_code,
                passed,
                output_excerpt,
                artifact_id: test_art.artifact_id.clone(),
                artifact_version: test_art.version,
                recorded_at: Utc::now().to_rfc3339(),
            });

            runs.push(WorkflowRunTrace {
                run_id: tester_run_id,
                role_id: tester_part.role_id,
                role_name: tester_part.role_name,
                cli: tester_part.cli,
                model_id: tester_part.model_id,
                upstream_resolved_model: tester_upstream_model,
                catalog_revision: tester_grant.catalog_revision,
                policy_revision: tester_grant.policy_revision,
                execution_mode: tester_runtime.execution_mode,
                hermes_home: None,
                opencode_cwd: None,
                codex_home: tester_runtime
                    .codex_home
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned()),
                worktree_path: Some(tester_worktree_dir.to_string_lossy().into_owned()),
                protected_roots_enforced: tester_runtime.protected_roots_count,
                error_detail: None,
            });
            produced_artifacts.push(
                artifacts
                    .get_bundle(&dir.artifacts_dir, &dir.project_id, &test_art.artifact_id)
                    .map_err(|e| e.to_string())?,
            );
        }
    }

    // 8. Round-1 Independent Blind Reviews (Codex primary reviewer + optional OpenCode reviewer2).
    let (immutable_diff, immutable_files) = managed_git
        .read_checkpoint_diff(&repo_dir, &base_commit_sha, &ckpt_commit.head_commit_sha)
        .map_err(|e| format!("读取不可变检查点 diff 失败：{e}"))?;

    let review_ctx = build_dev_project_ctx(base_project_ctx, None, None, true);
    let review_parts = build_participants_with_platform(
        &assignments,
        &roles_by_id,
        &effective_catalog,
        &review_ctx,
        TaskMode::Dev,
        true,
        &cli_platform,
    );
    let rev1_part = review_parts
        .iter()
        .find(|p| p.role_id == rev1_assign.role_id)
        .ok_or_else(|| "无法解析第一审查员参与者".to_string())?
        .clone();
    if !rev1_part.effective_capabilities.compatible || !rev1_part.available {
        return Err(format!(
            "代码审查员「{}」不可用或不兼容",
            rev1_part.role_name
        ));
    }

    let rev2_part = rev2_pair.as_ref().and_then(|(a, _)| {
        review_parts
            .iter()
            .find(|p| p.role_id == a.role_id && p.effective_capabilities.compatible && p.available)
            .cloned()
    });

    let mut notice_refs = vec![&dev_part, &rev1_part];
    if let Some(ref r2) = rev2_part {
        notice_refs.push(r2);
    }
    let same_model_notice = compute_dev_same_model_notice(&notice_refs);

    let mut blind_prompts = Vec::new();
    let mut current_round_reviews = Vec::new();

    let mut reviewers: Vec<(TaskParticipantView, RoleBundle)> =
        vec![(rev1_part.clone(), rev1_role.clone())];
    if let (Some(r2_part), Some((_, r2_role))) = (rev2_part.clone(), rev2_pair.as_ref()) {
        reviewers.push((r2_part, r2_role.clone()));
    }

    for (rev_part, rev_role) in reviewers {
        let rev_cli_binary = resolved_clis
            .get(cli_engine_display_name(rev_part.cli))
            .cloned()
            .ok_or_else(|| {
                format!(
                    "未解析审查员 CLI：{}",
                    cli_engine_display_name(rev_part.cli)
                )
            })?;
        let rev_grant = authorize_run_with_cloud(
            cloud_base_url,
            bearer_token,
            ca_cert_path,
            session,
            &rev_part,
            &rev_role,
            session.approval_mode,
        )
        .await?;
        let rev_run_id = freeze_and_launch_coordinator_run_with_id(
            coord,
            session,
            &effective_catalog,
            Some(&rev_grant.run_id),
        )?;

        let review_dir = dir
            .tasks_dir
            .join(&session.task_id)
            .join("review")
            .join(&rev_part.role_id);
        let rev_runtime = prepare_managed_cli_runtime(
            workspace,
            account_id,
            dir,
            &review_ctx,
            knowledge_auth,
            session,
            &rev_part,
            &rev_role,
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
            Some(managed_git),
            Some(&review_dir),
            rev_cli_binary,
            #[cfg(test)]
            cli_registry.skip_codex_prewarm,
        )
        .await?;

        // Strictly construct blind prompt WITHOUT any peer review outputs.
        let mut blind_capture = build_blind_review_prompt(
            &rev_part.role_name,
            &session.title,
            task_prompt,
            &ckpt_id,
            &base_commit_sha,
            &ckpt_commit.head_commit_sha,
            &ckpt_commit.tree_hash,
            &immutable_files,
            &immutable_diff,
        );
        blind_capture.reviewer_role_id = rev_part.role_id.clone();

        let (live_text, rev_upstream_model) = run_prepared_cli_turn(
            rev_part.cli,
            &rev_runtime,
            &rev_run_id,
            &blind_capture.prompt,
            model_broker,
        )
        .await?;

        let parsed =
            parse_cli_review_output(&live_text, &rev_part.role_name, ckpt_artifact.version);
        let status = parsed.status;
        let status_str = match status {
            ReviewStatus::Approved => "approved",
            ReviewStatus::ChangesRequested => "changes_requested",
            ReviewStatus::Commented => "commented",
            ReviewStatus::Stale => "stale",
        };
        let resolved_model_str = rev_upstream_model
            .clone()
            .unwrap_or_else(|| "upstream_undisclosed".to_string());

        let added_review = artifacts
            .add_review(
                &dir.artifacts_dir,
                SubmitReviewInput {
                    artifact_id: ckpt_artifact.artifact_id.clone(),
                    artifact_version: ckpt_artifact.version,
                    reviewer_type: "agent".into(),
                    reviewer_id: rev_part.role_id.clone(),
                    reviewer_name: rev_part.role_name.clone(),
                    cli: Some(cli_engine_display_name(rev_part.cli).into()),
                    model_id: Some(rev_part.model_id.clone()),
                    status,
                    findings: parsed.findings,
                    summary: parsed.summary.clone(),
                },
            )
            .map_err(|e| e.to_string())?;

        let rec = DevBlindReviewRecord {
            reviewer_role_id: rev_part.role_id.clone(),
            reviewer_role_name: rev_part.role_name.clone(),
            cli: rev_part.cli,
            model_id: rev_part.model_id.clone(),
            upstream_resolved_model: Some(resolved_model_str),
            run_id: rev_run_id.clone(),
            checkpoint_id: ckpt_id.clone(),
            checkpoint_commit_sha: ckpt_commit.head_commit_sha.clone(),
            checkpoint_tree_hash: ckpt_commit.tree_hash.clone(),
            blind_round: 1,
            peer_reviews_excluded: true,
            status: status_str.into(),
            summary: parsed.summary,
            artifact_id: ckpt_artifact.artifact_id.clone(),
            artifact_version: ckpt_artifact.version,
            review_id: added_review.review_id,
            stale: false,
        };
        current_round_reviews.push(rec.clone());
        blind_reviews.push(rec);
        blind_prompts.push(blind_capture);

        runs.push(WorkflowRunTrace {
            run_id: rev_run_id,
            role_id: rev_part.role_id,
            role_name: rev_part.role_name,
            cli: rev_part.cli,
            model_id: rev_part.model_id,
            upstream_resolved_model: rev_upstream_model,
            catalog_revision: rev_grant.catalog_revision,
            policy_revision: rev_grant.policy_revision,
            execution_mode: rev_runtime.execution_mode,
            hermes_home: None,
            opencode_cwd: rev_runtime
                .opencode_cwd
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            codex_home: rev_runtime
                .codex_home
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            worktree_path: Some(review_dir.to_string_lossy().into_owned()),
            protected_roots_enforced: rev_runtime.protected_roots_count,
            error_detail: None,
        });
    }

    // 9. Divergence synthesis (A06): never auto-approve or auto-push.
    let status_disagreement = current_round_reviews.len() >= 2
        && current_round_reviews[0].status != current_round_reviews[1].status;
    let divergences = if status_disagreement {
        let side_a = &current_round_reviews[0];
        let (side_b_label, side_b_pos, side_b_ev) = if current_round_reviews.len() >= 2 {
            let r2 = &current_round_reviews[1];
            (
                format!(
                    "{}（{}）",
                    r2.reviewer_role_name,
                    cli_engine_display_name(r2.cli)
                ),
                r2.summary.clone(),
                format!("审查记录 {} @ 检查点 {ckpt_id}", r2.review_id),
            )
        } else {
            (
                format!(
                    "{}（{}）",
                    dev_part.role_name,
                    cli_engine_display_name(dev_part.cli)
                ),
                "认为当前实现满足需求且独立测试已覆盖核心路径。".into(),
                format!("检查点 {ckpt_id} @ {}", ckpt_commit.head_commit_sha),
            )
        };
        vec![DevDivergenceItem {
            divergence_id: format!("dev-div-v{next_ckpt_ver}"),
            topic: "检查点合并就绪性与边界异常处理分歧".into(),
            section: "边界与异常处理".into(),
            side_a_label: format!(
                "{}（{}）",
                side_a.reviewer_role_name,
                cli_engine_display_name(side_a.cli)
            ),
            side_a_position: side_a.summary.clone(),
            side_a_evidence: format!("审查记录 {} @ 检查点 {ckpt_id}", side_a.review_id),
            side_b_label,
            side_b_position: side_b_pos,
            side_b_evidence: side_b_ev,
            resolution: None,
            resolution_note: None,
            resolved_by_account_id: None,
            resolved_at: None,
        }]
    } else {
        Vec::new()
    };

    let any_changes_requested = current_round_reviews
        .iter()
        .any(|r| r.status == "changes_requested");
    let stage = if !divergences.is_empty() {
        "divergence_adjudication".to_string()
    } else if any_changes_requested {
        "changes_requested".to_string()
    } else {
        "ready_for_push_confirmation".to_string()
    };

    let dev_state = DevWorkflowState {
        stage: stage.clone(),
        repo_id,
        repo_dir: repo_dir.to_string_lossy().into_owned(),
        canonical_repo_https_url,
        base_ref,
        base_commit_sha,
        dev_worktree_dir: dev_worktree_dir.to_string_lossy().into_owned(),
        integration_branch,
        pre_integrate_recheck_passed: true,
        pre_integrate_recheck_error: None,
        same_model_notice,
        checkpoints,
        test_results,
        blind_reviews,
        divergences,
        push_state: None,
        runs,
    };

    session.workflow = Some(TaskWorkflowState {
        dev: Some(dev_state.clone()),
        ..Default::default()
    });

    let reason = if stage == "divergence_adjudication" {
        "dev_divergence_awaiting_human"
    } else {
        "dev_ready_for_push_confirmation"
    };
    let _ = coord.transition_task(&session.task_id, TaskState::WaitingUser, Some(reason));
    session.state = TaskState::WaitingUser.as_str().to_string();
    session.updated_at = Utc::now().to_rfc3339();
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "artifact".into(),
        timestamp: session.updated_at.clone(),
        actor_role_id: Some(dev_part.role_id.clone()),
        actor_role_name: Some(dev_part.role_name.clone()),
        actor_cli: Some(dev_part.cli),
        text: format!(
            "开发闭环已生成检查点 {ckpt_id}（commit {}，tree {}），通过整合前受控点复检并整合至 {}；{}。推送远端需由你逐次确认。",
            &ckpt_commit.head_commit_sha[..10.min(ckpt_commit.head_commit_sha.len())],
            &ckpt_commit.tree_hash[..10.min(ckpt_commit.tree_hash.len())],
            integrated_ref,
            if stage == "divergence_adjudication" {
                "审查存在分歧待你裁决"
            } else {
                "盲审已完成，可发起推送确认"
            }
        ),
        attachments: Vec::new(),
        references: Vec::new(),
        vision_deliveries: Vec::new(),
        approval_mode: Some(session.approval_mode),
    });

    let _ = record_session_journal_event(
        coord.store(),
        &session.task_id,
        Some(&dev_run_id),
        "dev_workflow_completed",
        json!({
            "checkpoint_id": ckpt_id,
            "head_commit_sha": ckpt_commit.head_commit_sha,
            "tree_hash": ckpt_commit.tree_hash,
            "integrated_ref": integrated_ref,
            "pre_integrate_recheck_passed": true,
            "stage": stage,
        }),
    );

    // Refresh checkpoint bundle so newly added reviews appear in returned artifacts.
    if let Ok(refreshed_ckpt) = artifacts.get_bundle(
        &dir.artifacts_dir,
        &dir.project_id,
        &ckpt_artifact.artifact_id,
    ) {
        if let Some(first) = produced_artifacts.first_mut() {
            *first = refreshed_ckpt;
        }
    }

    Ok((produced_artifacts, dev_state, blind_prompts))
}

pub fn adjudicate_dev_divergence(
    account_id: &str,
    coord: &PersistentCoordinator,
    session: &mut StoredTaskSession,
    req: AdjudicateDevDivergenceRequest,
) -> Result<DevWorkflowState, String> {
    if !matches!(
        req.resolution.as_str(),
        "adopt_reviewer_1"
            | "adopt_reviewer_2"
            | "adopt_developer"
            | "custom_decision"
            | "accepted_exception"
    ) {
        return Err(format!("非法开发分歧裁决类型：{}", req.resolution));
    }
    let clean_note = req.note.trim();
    if clean_note.is_empty() {
        return Err("分歧裁决必须填写裁决理由或结论说明".to_string());
    }

    let wf = session
        .workflow
        .as_mut()
        .and_then(|w| w.dev.as_mut())
        .ok_or_else(|| "当前任务尚未进入开发工作流状态".to_string())?;

    let div = wf
        .divergences
        .iter_mut()
        .find(|d| d.divergence_id == req.divergence_id)
        .ok_or_else(|| format!("未找到开发分歧项：{}", req.divergence_id))?;

    let now = Utc::now().to_rfc3339();
    div.resolution = Some(req.resolution.clone());
    div.resolution_note = Some(clean_note.to_string());
    div.resolved_by_account_id = Some(account_id.to_string());
    div.resolved_at = Some(now.clone());

    let all_resolved = wf.divergences.iter().all(|d| d.resolution.is_some());
    if all_resolved && wf.pre_integrate_recheck_passed {
        wf.stage = "ready_for_push_confirmation".into();
    }
    let updated = wf.clone();

    session.updated_at = now.clone();
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "perm".into(),
        timestamp: now,
        actor_role_id: None,
        actor_role_name: Some(account_id.to_string()),
        actor_cli: None,
        text: format!(
            "开发审查分歧真人裁决已完成（{} -> {}）：{}",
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
        "dev_divergence_adjudicated",
        json!({
            "divergence_id": req.divergence_id,
            "resolution": req.resolution,
            "note": clean_note,
            "all_resolved": all_resolved,
        }),
    );

    Ok(updated)
}

/// Verifies before both push-confirmation request and final push execution that:
/// - pre-integrate recheck passed,
/// - all divergences are human-resolved,
/// - latest checkpoint & every active blind review trace back to a completed live Run
///   with a non-empty `run_id`, `execution_mode == "live_cli"`, and non-synthesized
///   `upstream_resolved_model`.
pub(crate) fn validate_dev_push_gate(
    dev: &DevWorkflowState,
) -> Result<DevCheckpointRecord, String> {
    if !dev.pre_integrate_recheck_passed {
        return Err("整合前受控点复检未通过，禁止推送".to_string());
    }
    if dev.divergences.iter().any(|d| d.resolution.is_none()) {
        return Err("尚有未裁决的审查分歧，请先完成真人裁决".to_string());
    }
    let latest_ckpt = dev
        .checkpoints
        .last()
        .cloned()
        .ok_or_else(|| "缺少已整合的代码检查点".to_string())?;
    if !latest_ckpt.pre_integrate_recheck_passed {
        return Err("最新检查点未通过整合前复检，禁止推送".to_string());
    }

    let verify_live_run = |run_id: &str,
                           upstream_model: Option<&str>,
                           label: &str|
     -> Result<(), String> {
        let trimmed_id = run_id.trim();
        if trimmed_id.is_empty() {
            return Err(format!("{label} 缺少真实运行记录，推送门禁拒绝放行"));
        }
        let trace = dev
            .runs
            .iter()
            .find(|r| r.run_id == trimmed_id)
            .ok_or_else(|| {
                format!(
                    "{label} 关联的运行记录（{trimmed_id}）不存在于任务执行轨迹中，推送门禁拒绝放行"
                )
            })?;
        if trace.execution_mode != "live_cli" {
            return Err(format!(
                "{label} 的运行记录（{trimmed_id}）执行模式为 `{}`（非实时 CLI 执行），推送门禁拒绝放行",
                trace.execution_mode
            ));
        }
        let model_str = upstream_model
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!("{label} 缺少真实上游模型标记（upstream_resolved_model），推送门禁拒绝放行")
            })?;
        if model_str.starts_with("workflow_synthesized")
            || trace
                .upstream_resolved_model
                .as_deref()
                .is_some_and(|m| m.starts_with("workflow_synthesized"))
        {
            return Err(format!(
                "{label} 为无真实 CLI 支撑的合成记录，推送门禁拒绝放行"
            ));
        }
        Ok(())
    };

    let dev_trace_model = dev
        .runs
        .iter()
        .find(|r| r.run_id == latest_ckpt.dev_run_id)
        .and_then(|r| r.upstream_resolved_model.as_deref())
        .or(Some("upstream_undisclosed"));
    verify_live_run(&latest_ckpt.dev_run_id, dev_trace_model, "开发检查点")?;

    let active_reviews: Vec<&DevBlindReviewRecord> = dev
        .blind_reviews
        .iter()
        .filter(|r| !r.stale && r.checkpoint_id == latest_ckpt.checkpoint_id)
        .collect();
    if active_reviews.is_empty() {
        return Err("缺少针对最新检查点的有效独立盲审记录，推送门禁拒绝放行".to_string());
    }
    for rev in &active_reviews {
        verify_live_run(
            &rev.run_id,
            rev.upstream_resolved_model.as_deref(),
            &format!("代码审查（{}）", rev.reviewer_role_name),
        )?;
    }
    if active_reviews.iter().any(|r| r.status != "approved") && dev.divergences.is_empty() {
        return Err("存在未通过的代码审查意见且未完成新检查点复审，禁止推送".to_string());
    }
    Ok(latest_ckpt)
}

#[allow(clippy::too_many_arguments)]
pub async fn request_dev_push_confirmation(
    cloud_base_url: &str,
    bearer_token: &str,
    ca_cert_path: Option<&str>,
    account_id: &str,
    dir: &LocalProjectDir,
    auth_proj: &AuthorizedProject,
    base_project_ctx: &ProjectCapabilityContext,
    coord: &PersistentCoordinator,
    roles_store: &LocalRoleStore,
    approval: &Arc<ApprovalService>,
    managed_git: &Arc<ManagedGitService>,
    session: &mut StoredTaskSession,
    req: RequestDevPushConfirmationRequest,
) -> Result<(DevPushConfirmationState, RepositoryCheckoutGrant), String> {
    if session.mode != TaskMode::Dev {
        return Err("仅开发模式支持检查点推送确认".to_string());
    }
    if !base_project_ctx
        .granted_capabilities
        .contains(CAP_REPOSITORY_WRITE)
    {
        return Err("缺少 repository.write 权限，无法发起代码推送".to_string());
    }
    if has_outcome_unknown_lock(coord, &session.task_id)? {
        return Err("当前任务停止结果未确认并已加操作锁，禁止推送".to_string());
    }

    let dev = session
        .workflow
        .as_ref()
        .and_then(|w| w.dev.as_ref())
        .ok_or_else(|| "当前任务尚未形成开发检查点".to_string())?
        .clone();
    if has_outcome_unknown_lock(coord, &session.task_id)? {
        return Err(
            "当前任务停止结果未确认并已加操作锁，禁止执行代码推送（请先核查并解除操作锁）"
                .to_string(),
        );
    }
    let latest_ckpt = validate_dev_push_gate(&dev)?;

    let gitlab_instance_id = auth_proj
        .gitlab_instance_id
        .as_deref()
        .ok_or_else(|| "项目未绑定登记 GitLab 实例".to_string())?;
    ensure_valid_gitlab_pat(managed_git, account_id, gitlab_instance_id)?;

    let target_branch = req
        .target_branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&dev.integration_branch);
    let target_ref = if target_branch.starts_with("refs/heads/") {
        target_branch.to_string()
    } else {
        format!("refs/heads/{target_branch}")
    };

    let dev_role = roles_store
        .get_role("r-dev")
        .ok_or_else(|| "缺少角色定义 r-dev".to_string())?;
    let assignments = session
        .mode_config_session
        .frozen_assignments
        .as_deref()
        .unwrap_or(&session.mode_config_session.current_assignments);
    let dev_ctx = build_dev_project_ctx(
        base_project_ctx,
        Some(Path::new(&dev.dev_worktree_dir)),
        None,
        true,
    );
    let roles_by_id = roles_map_from_store(roles_store);
    let participants = build_participants(
        assignments,
        &roles_by_id,
        &default_model_catalog(),
        &dev_ctx,
        TaskMode::Dev,
        true,
    );
    let dev_part = participants
        .iter()
        .find(|p| p.role_id == "r-dev")
        .ok_or_else(|| "无法解析开发者参与者".to_string())?
        .clone();

    let push_auth_grant = authorize_run_with_cloud(
        cloud_base_url,
        bearer_token,
        ca_cert_path,
        session,
        &dev_part,
        &dev_role,
        session.approval_mode,
    )
    .await?;

    crate::task_session::register_task_run_in_approval_with_cloud_grants(
        approval,
        session,
        &dev_ctx,
        &dev_part,
        &push_auth_grant.run_id,
        Some(&push_auth_grant.granted_capabilities),
        &[],
    )?;

    let write_grant = request_repository_grant_from_cloud(
        cloud_base_url,
        bearer_token,
        ca_cert_path,
        account_id,
        &dir.project_id,
        &push_auth_grant.run_id,
        gitlab_instance_id,
        &dev.canonical_repo_https_url,
        &target_ref,
        RepositoryAction::Write,
    )
    .await?;

    let wt_path = PathBuf::from(&dev.dev_worktree_dir);
    let lock_path = dir
        .project_dir
        .join("repos")
        .join(format!("{}.lock", dev.repo_id));
    let push_preview_req = PushRequest {
        grant: write_grant.clone(),
        granted_capabilities: base_project_ctx.granted_capabilities.clone(),
        repo_dir: wt_path,
        lock_path,
        task_id: session.task_id.clone(),
        local_ref: latest_ckpt.head_commit_sha.clone(),
        remote_branch: target_ref.clone(),
        human_confirmation: None,
    };
    let (push_action, normalized_ref, commit_sha) = managed_git
        .prepare_push_approval_action(&push_preview_req)
        .map_err(|e| format!("构造推送审批动作失败：{e}"))?;
    if commit_sha != latest_ckpt.head_commit_sha {
        return Err(format!(
            "待推送 Commit（{commit_sha}）与已验证检查点（{}）不一致，拒绝推送",
            latest_ckpt.head_commit_sha
        ));
    }

    let eval = approval
        .evaluate_run_action(&push_auth_grant.run_id, &push_action)
        .map_err(|e| e.to_string())?;
    let pending = approval
        .request_human_confirmation(&push_auth_grant.run_id, &push_action, &eval)
        .map_err(|e| e.to_string())?;

    let state = DevPushConfirmationState {
        confirmation_id: pending.confirmation_id,
        action_fingerprint: pending.action_fingerprint,
        run_id: push_auth_grant.run_id,
        grant_id: write_grant.grant_id.clone(),
        remote_https_url: dev.canonical_repo_https_url,
        target_ref: normalized_ref,
        commit_sha,
        requested_at: Utc::now().to_rfc3339(),
        status: "pending".into(),
        pushed_at: None,
    };

    if let Some(ref mut wf) = session.workflow {
        if let Some(ref mut d) = wf.dev {
            d.push_state = Some(state.clone());
            d.stage = "awaiting_push_confirmation".into();
        }
    }
    session.updated_at = Utc::now().to_rfc3339();
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "perm".into(),
        timestamp: session.updated_at.clone(),
        actor_role_id: None,
        actor_role_name: Some(account_id.to_string()),
        actor_cli: None,
        text: format!(
            "已发起推送真人确认（始终确认清单）：目标 {} 分支 {} @ {}（confirmation_id={}）",
            state.remote_https_url, state.target_ref, state.commit_sha, state.confirmation_id
        ),
        attachments: Vec::new(),
        references: Vec::new(),
        vision_deliveries: Vec::new(),
        approval_mode: Some(session.approval_mode),
    });

    Ok((state, write_grant))
}

#[allow(clippy::too_many_arguments)]
pub async fn confirm_and_push_dev_checkpoint(
    account_id: &str,
    dir: &LocalProjectDir,
    base_project_ctx: &ProjectCapabilityContext,
    coord: &PersistentCoordinator,
    approval: &Arc<ApprovalService>,
    managed_git: &Arc<ManagedGitService>,
    session: &mut StoredTaskSession,
    write_grant: Option<RepositoryCheckoutGrant>,
    req: ConfirmDevPushRequest,
) -> Result<DevWorkflowState, String> {
    let dev = session
        .workflow
        .as_ref()
        .and_then(|w| w.dev.as_ref())
        .ok_or_else(|| "当前任务尚未进入开发工作流".to_string())?
        .clone();
    let pending_state = dev
        .push_state
        .clone()
        .ok_or_else(|| "当前没有待确认的推送请求".to_string())?;
    if pending_state.confirmation_id != req.confirmation_id {
        return Err("confirmation_id 不匹配".to_string());
    }
    if pending_state.status != "pending" {
        return Err(format!("推送确认状态已结束：{}", pending_state.status));
    }

    let conf = HumanActionConfirmation {
        confirmation_id: pending_state.confirmation_id.clone(),
        run_id: pending_state.run_id.clone(),
        action_fingerprint: pending_state.action_fingerprint.clone(),
        approved: req.approved,
        approved_by: account_id.to_string(),
    };

    if !req.approved {
        let _ = approval.grant_human_confirmation(conf);
        let now = Utc::now().to_rfc3339();
        if let Some(ref mut wf) = session.workflow {
            if let Some(ref mut d) = wf.dev {
                if let Some(ref mut ps) = d.push_state {
                    ps.status = "rejected".into();
                }
                d.stage = "ready_for_push_confirmation".into();
            }
        }
        session.updated_at = now.clone();
        session.timeline.push(TimelineEvent {
            event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
            kind: "perm".into(),
            timestamp: now,
            actor_role_id: None,
            actor_role_name: Some(account_id.to_string()),
            actor_cli: None,
            text: format!(
                "用户已取消本次推送确认（{}），检查点仅保留在本地。",
                req.confirmation_id
            ),
            attachments: Vec::new(),
            references: Vec::new(),
            vision_deliveries: Vec::new(),
            approval_mode: Some(session.approval_mode),
        });
        let _ = record_session_journal_event(
            coord.store(),
            &session.task_id,
            Some(&pending_state.run_id),
            "dev_push_rejected",
            json!({ "confirmation_id": req.confirmation_id }),
        );
        return session
            .workflow
            .as_ref()
            .and_then(|w| w.dev.clone())
            .ok_or_else(|| "missing dev state".to_string());
    }

    if has_outcome_unknown_lock(coord, &session.task_id)? {
        return Err(
            "当前任务停止结果未确认并已加操作锁，禁止执行代码推送（请先核查并解除操作锁）"
                .to_string(),
        );
    }
    validate_dev_push_gate(&dev)?;
    if !base_project_ctx
        .granted_capabilities
        .contains(CAP_REPOSITORY_WRITE)
    {
        return Err("缺少 repository.write 权限，拒绝推送".to_string());
    }
    let grant = write_grant
        .ok_or_else(|| "推送短期授权已失效（或应用已重启），请重新发起推送确认".to_string())?;

    approval
        .grant_human_confirmation(conf.clone())
        .map_err(|e| format!("记录推送真人确认失败：{e}"))?;

    let lock_path = dir
        .project_dir
        .join("repos")
        .join(format!("{}.lock", dev.repo_id));
    let _out = managed_git
        .push_branch(PushRequest {
            grant,
            granted_capabilities: base_project_ctx.granted_capabilities.clone(),
            repo_dir: PathBuf::from(&dev.dev_worktree_dir),
            lock_path,
            task_id: session.task_id.clone(),
            local_ref: pending_state.commit_sha.clone(),
            remote_branch: pending_state.target_ref.clone(),
            human_confirmation: Some(conf),
        })
        .await
        .map_err(|e| format!("受管推送失败：{e}"))?;

    let now = Utc::now().to_rfc3339();
    if let Some(ref mut wf) = session.workflow {
        if let Some(ref mut d) = wf.dev {
            if let Some(ref mut ps) = d.push_state {
                ps.status = "pushed".into();
                ps.pushed_at = Some(now.clone());
            }
            d.stage = "pushed".into();
        }
    }
    let _ = coord.transition_task(
        &session.task_id,
        TaskState::Succeeded,
        Some("dev_push_completed"),
    );
    session.state = TaskState::Succeeded.as_str().to_string();
    session.updated_at = now.clone();
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "perm".into(),
        timestamp: now,
        actor_role_id: None,
        actor_role_name: Some(account_id.to_string()),
        actor_cli: None,
        text: format!(
            "已完成受管代码推送：{} {} @ {}（单次真人确认已消费）",
            pending_state.remote_https_url, pending_state.target_ref, pending_state.commit_sha
        ),
        attachments: Vec::new(),
        references: Vec::new(),
        vision_deliveries: Vec::new(),
        approval_mode: Some(session.approval_mode),
    });
    let _ = record_session_journal_event(
        coord.store(),
        &session.task_id,
        Some(&pending_state.run_id),
        "dev_push_completed",
        json!({
            "remote": pending_state.remote_https_url,
            "target_ref": pending_state.target_ref,
            "commit_sha": pending_state.commit_sha,
            "confirmation_id": req.confirmation_id,
        }),
    );

    session
        .workflow
        .as_ref()
        .and_then(|w| w.dev.clone())
        .ok_or_else(|| "missing dev state".to_string())
}
