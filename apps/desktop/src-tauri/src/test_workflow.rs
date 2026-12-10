//! Step 24 Test Mode workflow (01 §3, §4; 06 §4, §8; D05; A07):
//! - Never clones source code by default (blackbox / API / UI / doc tests run without repos/ or GitLab PAT);
//! - Validates explicit test target whitelist via `EgressPolicy` (`RunModeKind::Testing`);
//! - D05 whitebox switch: when no local source exists and whitebox test is requested, requires
//!   `repository.checkout` + valid PAT + explicit D05 switch to Dev authorization to clone/fetch,
//!   then immediately returns to Test mode WITHOUT expanding Test capabilities (`repository.write`
//!   and `environment.deploy` remain strictly forbidden in Test mode);
//! - Runs real commands inside isolated sandbox/worktree and creates immutable `ArtifactVersion`
//!   (`kind = "test_report"`) recording scope, exit code, and uncovered items.

use std::collections::BTreeSet;
use std::fs;
use std::net::IpAddr;
use std::sync::Arc;

use chrono::Utc;
use rj_agent_adapter::CliEngine;
use rj_approval::ApprovalService;
use rj_artifact_store::{
    ArtifactBundleView, ArtifactProducer, ArtifactTable, CreateArtifactVersionInput,
    InputArtifactRef, LocalArtifactStore,
};
use rj_auth::AuthorizedProject;
use rj_browser_bridge::BrowserBridgeService;
use rj_coordinator::{PersistentCoordinator, TaskState};
use rj_egress_proxy::{
    classify_blocked_hostname, classify_blocked_ip, is_authorized_internal_target, normalize_host,
    parse_and_precheck_url, ControlledFetchRequest, EgressPolicy, EgressProxyService, RunModeKind,
};
use rj_knowledge::{KnowledgeAuthContext, LocalKnowledgeStore};
use rj_managed_git::{
    preflight_check_repo_git_config, CheckoutOrFetchRequest, ManagedGitService, RepositoryAction,
    WorktreeCreateRequest,
};
use rj_model_broker::ModelBrokerService;
use rj_roles::{
    default_model_catalog, LocalRoleStore, ModelCatalogEntry, ProjectCapabilityContext, TaskMode,
    CAP_ENVIRONMENT_DEPLOY, CAP_REPOSITORY_CHECKOUT, CAP_REPOSITORY_WRITE,
};
use rj_run_supervisor::{ControlledPointMonitor, LocalRunSupervisor};
use rj_tool_broker::ToolBrokerService;
use rj_workspace::{LocalProjectDir, WorkspaceBinding};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::dev_workflow::{
    build_dev_project_ctx, ensure_valid_gitlab_pat, execute_real_test_command,
    find_assignment_or_builtin, has_outcome_unknown_lock, request_repository_grant_from_cloud,
    roles_map_from_store,
};
use crate::task_session::{
    build_participants_with_platform, freeze_and_launch_coordinator_run_with_id,
    record_session_journal_event, StoredTaskSession, TaskWorkflowState, TestExecutionRecord,
    TestWorkflowState, TimelineEvent, WorkflowRunTrace,
};
use crate::workflows::{
    authorize_run_with_cloud, cli_engine_display_name, prepare_managed_cli_runtime,
    run_prepared_cli_turn, CliBinaryRegistry,
};

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RunTestWorkflowRequest {
    pub task_id: String,
    /// `"blackbox" | "whitebox"` (defaults to `"blackbox"`).
    #[serde(default)]
    pub test_kind: Option<String>,
    #[serde(default)]
    pub prompt: Option<String>,
    /// Optional user-selected role_id allowed in Test mode (defaults to `"r-tester"`).
    #[serde(default)]
    pub role_id: Option<String>,
    /// Optional user-selected CLI compatible with the role.
    #[serde(default)]
    pub cli_override: Option<CliEngine>,
    /// Optional blackbox target URL or environment name.
    #[serde(default)]
    pub target_env_or_url: Option<String>,
    /// Explicit test target whitelist (`host:port` / `ip:port` / `host`) for `RunModeKind::Testing`.
    #[serde(default)]
    pub authorized_internal_targets: Option<Vec<String>>,
    /// Explicit external domain whitelist for blackbox target URLs.
    #[serde(default)]
    pub allowed_domains: Option<Vec<String>>,
    /// When `true` and `target_env_or_url` is HTTP(S), executes real controlled GET probe via `EgressProxyService`.
    #[serde(default)]
    pub probe_target_http: Option<bool>,
    #[serde(default)]
    pub base_ref: Option<String>,
    /// Explicit user confirmation for D05 switch to Dev checkout -> return to Test.
    #[serde(default)]
    pub confirm_d05_checkout_switch: Option<bool>,
    #[serde(default)]
    pub test_program_and_args: Option<Vec<String>>,
    #[serde(default)]
    pub uncovered_items: Option<Vec<String>>,
}

fn validate_blackbox_target_url(
    project_ctx: &ProjectCapabilityContext,
    url: &str,
    authorized_internal_targets: &[String],
    allowed_domains: Option<&[String]>,
) -> Result<EgressPolicy, String> {
    let internal_set: BTreeSet<String> = authorized_internal_targets
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let domain_set = allowed_domains.map(|list| {
        list.iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect::<BTreeSet<_>>()
    });
    let policy = EgressPolicy {
        project_id: project_ctx.project_id.clone(),
        mode: RunModeKind::Testing,
        external_network_enabled: project_ctx.external_network_enabled || !internal_set.is_empty(),
        allowed_domains: domain_set,
        authorized_internal_targets: internal_set,
        ..Default::default()
    };
    let (_parsed, host_str, port) = parse_and_precheck_url(url, &policy)
        .map_err(|e| format!("测试目标 '{url}' 未通过测试模式白名单/出站策略校验：{e}"))?;
    let norm_host = normalize_host(&host_str);
    if let Some(domains) = &policy.allowed_domains {
        let domain_ok = domains.iter().any(|pat| {
            let p = normalize_host(pat);
            if let Some(suffix) = p.strip_prefix("*.") {
                norm_host == suffix || norm_host.ends_with(&format!(".{suffix}"))
            } else {
                norm_host == p
            }
        });
        if !domain_ok {
            return Err(format!(
                "黑盒目标域名 '{norm_host}' 未列入测试模式域名白名单"
            ));
        }
    }
    if let Ok(ip) = norm_host.parse::<IpAddr>() {
        if let Some(reason) = classify_blocked_ip(ip) {
            if !is_authorized_internal_target(&policy, &norm_host, port, ip) {
                return Err(format!(
                    "黑盒目标 '{url}' 被测试模式 SSRF/内网白名单策略拦截（{reason}，需在 authorized_internal_targets 显式声明合法测试靶机，且严禁 169.254.0.0/16 云元数据地址）"
                ));
            }
        }
    } else if let Some(host_reason) = classify_blocked_hostname(&norm_host) {
        let is_metadata = matches!(
            norm_host.as_str(),
            "metadata" | "metadata.google.internal" | "instance-data"
        );
        let host_port = format!("{norm_host}:{port}");
        let whitelisted = !is_metadata
            && (policy.authorized_internal_targets.contains(&host_port)
                || policy.authorized_internal_targets.contains(&norm_host));
        if !whitelisted {
            return Err(format!(
                "黑盒目标主机 '{url}' 被测试模式内网白名单策略拦截（{host_reason}）"
            ));
        }
    } else if !project_ctx.external_network_enabled {
        let host_port = format!("{norm_host}:{port}");
        let explicitly_authorized = policy.authorized_internal_targets.contains(&host_port)
            || policy.authorized_internal_targets.contains(&norm_host)
            || policy
                .allowed_domains
                .as_ref()
                .is_some_and(|d| d.contains(&norm_host));
        if !explicitly_authorized {
            return Err(format!(
                "项目外网已关闭且测试目标 '{url}' 未在显式白名单中，拒绝出站"
            ));
        }
    }
    Ok(policy)
}

/// Executes Step 24 Test Mode workflow (A07 & D05).
#[allow(clippy::too_many_arguments)]
pub async fn execute_test_workflow(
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
    req: RunTestWorkflowRequest,
) -> Result<(Vec<ArtifactBundleView>, TestWorkflowState), String> {
    if session.mode != TaskMode::Test {
        return Err("当前任务不是测试模式（test）".to_string());
    }
    if has_outcome_unknown_lock(coord, &session.task_id)? {
        return Err("当前任务停止结果未确认并已加操作锁，拒绝继续执行测试".to_string());
    }

    let test_kind = req
        .test_kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("blackbox")
        .to_ascii_lowercase();
    if !matches!(test_kind.as_str(), "blackbox" | "whitebox") {
        return Err(format!(
            "不支持的测试类型 '{test_kind}'，仅支持 blackbox 或 whitebox"
        ));
    }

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

    let requested_role_id = req
        .role_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("r-tester");
    let (mut tester_assign, tester_role) = find_assignment_or_builtin(
        &assignments,
        roles_store,
        requested_role_id,
        CliEngine::Codex,
    )
    .ok_or_else(|| format!("未找到测试角色定义 '{requested_role_id}'"))?;

    if let Some(cli) = req.cli_override {
        tester_assign.cli = cli;
    }
    if let Some(existing) = assignments
        .iter_mut()
        .find(|a| a.role_id == tester_assign.role_id)
    {
        *existing = tester_assign.clone();
    } else {
        assignments.push(tester_assign.clone());
    }

    // Resolve the real CLI binary upfront before probing external targets, switching modes,
    // cloning repositories, creating runs, or writing test reports.
    let cli_binary = cli_registry.resolve(tester_assign.cli)?;

    // Validate blackbox URL target against explicit Testing whitelist when provided.
    let target_str = req
        .target_env_or_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut probed_target_note = None;
    if let Some(ref tgt) = target_str {
        if tgt.starts_with("http://") || tgt.starts_with("https://") {
            let internal_targets = req.authorized_internal_targets.as_deref().unwrap_or(&[]);
            let policy = validate_blackbox_target_url(
                base_project_ctx,
                tgt,
                internal_targets,
                req.allowed_domains.as_deref(),
            )?;
            if req.probe_target_http.unwrap_or(false) {
                let fetched = egress_proxy
                    .fetch_url(
                        None,
                        &policy,
                        ControlledFetchRequest {
                            url: tgt.clone(),
                            purpose: "test_mode_blackbox_probe".into(),
                            method: "GET".into(),
                            headers: Default::default(),
                        },
                    )
                    .await
                    .map_err(|e| format!("受控黑盒目标探测被拦截：{e}"))?;
                probed_target_note = Some(format!(
                    "受控 GET 探测 HTTP {}（{} bytes）",
                    fetched.status,
                    fetched.body.len()
                ));
            }
        }
    }

    let repos_dir = dir.project_dir.join("repos");
    let repo_id = "main".to_string();
    let repo_dir = repos_dir.join(&repo_id);
    let lock_path = repos_dir.join(format!("{repo_id}.lock"));
    let tester_worktree_dir = dir
        .project_dir
        .join("worktrees")
        .join(&session.task_id)
        .join("tester");
    let test_sandbox_dir = dir
        .tasks_dir
        .join(&session.task_id)
        .join("test")
        .join("sandbox");

    let mut d05_switched_to_dev = session
        .workflow
        .as_ref()
        .and_then(|w| w.test.as_ref())
        .map(|t| t.d05_switched_to_dev)
        .unwrap_or(false);
    let mut d05_dev_run_id = session
        .workflow
        .as_ref()
        .and_then(|w| w.test.as_ref())
        .and_then(|t| t.d05_dev_run_id.clone());
    let mut d05_checkout_grant_id = session
        .workflow
        .as_ref()
        .and_then(|w| w.test.as_ref())
        .and_then(|t| t.d05_checkout_grant_id.clone());
    let mut d05_returned_to_test = session
        .workflow
        .as_ref()
        .and_then(|w| w.test.as_ref())
        .map(|t| t.d05_returned_to_test)
        .unwrap_or(false);
    let mut d05_switch_history = session
        .workflow
        .as_ref()
        .and_then(|w| w.test.as_ref())
        .map(|t| t.d05_switch_history.clone())
        .unwrap_or_default();
    let prev_results = session
        .workflow
        .as_ref()
        .and_then(|w| w.test.as_ref())
        .map(|t| t.test_results.clone())
        .unwrap_or_default();
    let mut runs = session
        .workflow
        .as_ref()
        .and_then(|w| w.test.as_ref())
        .map(|t| t.runs.clone())
        .unwrap_or_default();

    // Check D05 whitebox source requirement WITHOUT silently expanding test permissions.
    let mut has_local_repo = repo_dir.join(".git").is_dir();
    if test_kind == "whitebox" && !has_local_repo {
        if !base_project_ctx
            .granted_capabilities
            .contains(CAP_REPOSITORY_CHECKOUT)
        {
            return Err(
                "安全校验拒绝：白盒测试尚无本地源码，需要先获得代码检出权限并切换至开发模式取码；当前项目未授权代码检出权限。"
                    .to_string(),
            );
        }
        let gitlab_instance_id = auth_proj
            .gitlab_instance_id
            .clone()
            .ok_or_else(|| "当前项目未绑定云端登记 GitLab 实例，无法取码".to_string())?;
        let canonical_repo_https_url = auth_proj
            .canonical_repo_https_url
            .clone()
            .ok_or_else(|| "当前项目未绑定云端登记 HTTPS 仓库地址，无法取码".to_string())?;
        ensure_valid_gitlab_pat(managed_git, account_id, &gitlab_instance_id)?;

        if req.confirm_d05_checkout_switch != Some(true) {
            let awaiting_state = TestWorkflowState {
                stage: "awaiting_d05_checkout_switch".into(),
                test_kind: test_kind.clone(),
                selected_role_id: tester_assign.role_id.clone(),
                selected_cli: tester_assign.cli,
                selected_model_id: tester_assign.model_id.clone(),
                target_env_or_url: target_str.clone(),
                has_local_code: false,
                d05_switched_to_dev,
                d05_dev_run_id,
                d05_checkout_grant_id,
                d05_returned_to_test,
                d05_switch_history,
                uncovered_items: req.uncovered_items.unwrap_or_else(|| {
                    vec!["尚无本地源码，等待确认切换开发模式完成取码后执行白盒覆盖".into()]
                }),
                test_results: prev_results,
                runs,
            };
            session.workflow = Some(TaskWorkflowState {
                test: Some(awaiting_state.clone()),
                ..Default::default()
            });
            session.updated_at = Utc::now().to_rfc3339();
            session.timeline.push(TimelineEvent {
                event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
                kind: "perm".into(),
                timestamp: session.updated_at.clone(),
                actor_role_id: None,
                actor_role_name: Some("系统".into()),
                actor_cli: None,
                text: "当前无本地源码：白盒测试需先切换至开发授权完成取码后返回测试（测试本身不扩大权限）。请确认执行取码切换。".into(),
                attachments: Vec::new(),
                references: Vec::new(),
                vision_deliveries: Vec::new(),
                approval_mode: Some(session.approval_mode),
            });
            return Ok((Vec::new(), awaiting_state));
        }

        // Confirmed D05 switch: temporarily authorize in `TaskMode::Dev` for checkout ONLY, then return to `TaskMode::Test`.
        let (dev_assign, dev_role) =
            find_assignment_or_builtin(&assignments, roles_store, "r-dev", CliEngine::OpenCode)
                .ok_or_else(|| "取码切换失败：缺少开发者角色定义".to_string())?;
        let mut dev_session_snapshot = session.clone();
        dev_session_snapshot.mode = TaskMode::Dev;
        dev_session_snapshot.has_local_code = true;
        let dev_ctx = build_dev_project_ctx(base_project_ctx, None, None, true);
        let cli_platform = cli_registry.resolve_platform_capabilities_with_workspace(
            workspace.map(|wb| wb.root_path.as_path()),
        );
        let dev_parts = build_participants_with_platform(
            std::slice::from_ref(&dev_assign),
            &roles_by_id,
            &effective_catalog,
            &dev_ctx,
            TaskMode::Dev,
            true,
            &cli_platform,
        );
        let dev_part = dev_parts
            .into_iter()
            .next()
            .ok_or_else(|| "取码切换失败：无法构造开发授权参与者".to_string())?;
        let dev_grant = authorize_run_with_cloud(
            cloud_base_url,
            bearer_token,
            ca_cert_path,
            &dev_session_snapshot,
            &dev_part,
            &dev_role,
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
            ca_cert_path,
            account_id,
            &dir.project_id,
            &dev_grant.run_id,
            &gitlab_instance_id,
            &canonical_repo_https_url,
            base_ref,
            RepositoryAction::Checkout,
        )
        .await?;
        let co_grant_id = checkout_grant.grant_id.clone();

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
            .map_err(|e| format!("开发授权取码失败：{e}"))?;

        has_local_repo = true;
        session.has_local_code = true;
        d05_switched_to_dev = true;
        d05_dev_run_id = Some(dev_grant.run_id.clone());
        d05_checkout_grant_id = Some(co_grant_id.clone());
        d05_returned_to_test = true;
        d05_switch_history.push(format!(
            "test->dev(run={}, grant={})->test",
            dev_grant.run_id, co_grant_id
        ));

        let _ = record_session_journal_event(
            coord.store(),
            &session.task_id,
            Some(&dev_grant.run_id),
            "test_d05_checkout_switch_completed",
            json!({
                "switched_from": "test",
                "via_mode": "dev",
                "returned_to": "test",
                "checkout_grant_id": co_grant_id,
            }),
        );
    }

    if has_local_repo {
        session.has_local_code = true;
    }

    // Build Test-mode participant view (never expands permissions into repository.write / environment.deploy).
    let work_dir_for_ctx = if test_kind == "whitebox" {
        Some(tester_worktree_dir.as_path())
    } else {
        Some(test_sandbox_dir.as_path())
    };
    let test_ctx = build_dev_project_ctx(base_project_ctx, None, work_dir_for_ctx, has_local_repo);
    let cli_platform = cli_registry
        .resolve_platform_capabilities_with_workspace(workspace.map(|wb| wb.root_path.as_path()));
    let test_parts = build_participants_with_platform(
        &assignments,
        &roles_by_id,
        &effective_catalog,
        &test_ctx,
        TaskMode::Test,
        has_local_repo,
        &cli_platform,
    );
    let tester_part = test_parts
        .iter()
        .find(|p| p.role_id == tester_assign.role_id)
        .ok_or_else(|| "无法解析测试角色参与者".to_string())?
        .clone();

    if !tester_part.effective_capabilities.compatible || !tester_part.available {
        let reason = if !tester_part
            .effective_capabilities
            .incompatibility_reasons
            .is_empty()
        {
            tester_part
                .effective_capabilities
                .incompatibility_reasons
                .join("；")
        } else {
            tester_part
                .unavailable_reason
                .clone()
                .unwrap_or_else(|| "模型不可用".into())
        };
        return Err(format!(
            "测试角色「{}」（{}）当前不可用或不兼容：{reason}",
            tester_part.role_name,
            cli_engine_display_name(tester_part.cli)
        ));
    }

    // A07 invariant check: Test mode must NEVER hold repository.write or environment.deploy.
    if tester_part
        .effective_capabilities
        .granted_capabilities
        .contains(CAP_REPOSITORY_WRITE)
        || tester_part
            .effective_capabilities
            .granted_capabilities
            .contains(CAP_ENVIRONMENT_DEPLOY)
    {
        return Err("安全阻断：测试模式不允许持有仓库写入或环境部署权限".to_string());
    }

    let test_grant = authorize_run_with_cloud(
        cloud_base_url,
        bearer_token,
        ca_cert_path,
        session,
        &tester_part,
        &tester_role,
        session.approval_mode,
    )
    .await?;
    if test_grant
        .granted_capabilities
        .contains(CAP_REPOSITORY_WRITE)
        || test_grant
            .granted_capabilities
            .contains(CAP_ENVIRONMENT_DEPLOY)
    {
        return Err("安全阻断：测试模式下不得授予仓库写入或环境部署权限".to_string());
    }

    let test_run_id = freeze_and_launch_coordinator_run_with_id(
        coord,
        session,
        &effective_catalog,
        Some(&test_grant.run_id),
    )?;

    let (exec_dir, verified_commit, verified_tree, worktree_override_opt) =
        if test_kind == "whitebox" {
            let (head_sha, head_tree) = managed_git
                .read_head_commit_and_tree(&repo_dir)
                .map_err(|e| format!("读取本地仓库 HEAD 失败：{e}"))?;
            managed_git
                .remove_worktree(
                    &repo_dir,
                    &lock_path,
                    &session.task_id,
                    &test_run_id,
                    &tester_worktree_dir,
                )
                .map_err(|e| format!("清理旧测试工作树失败：{e}"))?;
            let (vc, vt) = managed_git
                .create_independent_worktree(WorktreeCreateRequest {
                    task_id: session.task_id.clone(),
                    run_id: test_run_id.clone(),
                    repo_dir: repo_dir.clone(),
                    lock_path: lock_path.clone(),
                    worktree_dir: tester_worktree_dir.clone(),
                    expected_commit_hash: head_sha,
                    expected_tree_hash: Some(head_tree),
                    allow_approved_submodules: false,
                })
                .map_err(|e| format!("创建白盒测试独立工作树失败：{e}"))?;
            preflight_check_repo_git_config(&tester_worktree_dir, false)
                .map_err(|e| format!("白盒测试工作树安全预检失败：{e}"))?;
            (
                tester_worktree_dir.clone(),
                Some(vc),
                Some(vt),
                Some(tester_worktree_dir.as_path()),
            )
        } else {
            fs::create_dir_all(&test_sandbox_dir).map_err(|e| e.to_string())?;
            (test_sandbox_dir.clone(), None, None, None)
        };

    let test_runtime = prepare_managed_cli_runtime(
        workspace,
        account_id,
        dir,
        &test_ctx,
        knowledge_auth,
        session,
        &tester_part,
        &tester_role,
        &test_grant,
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
        worktree_override_opt,
        cli_binary,
        #[cfg(test)]
        cli_registry.skip_codex_prewarm,
    )
    .await?;

    // Verify ApprovalService registration never grants push or deploy in Test mode.
    if let Ok(reg) = approval.run_registration(&test_run_id) {
        if reg
            .capability
            .granted_capabilities
            .contains(CAP_REPOSITORY_WRITE)
            || reg
                .capability
                .granted_capabilities
                .contains(CAP_ENVIRONMENT_DEPLOY)
        {
            return Err("安全阻断：测试任务运行权限越界".to_string());
        }
    }

    // Execute real command (never accept Agent self-report without real exit code).
    let default_cmd = if test_kind == "whitebox" {
        None
    } else {
        Some(vec!["git".to_string(), "--version".to_string()])
    };
    let cmd_slice = req
        .test_program_and_args
        .as_deref()
        .or(default_cmd.as_deref());
    let (cmd_display, exit_code, passed, output_excerpt) =
        execute_real_test_command(&exec_dir, cmd_slice)?;

    let uncovered = req.uncovered_items.unwrap_or_else(|| {
        if test_kind == "blackbox" && !has_local_repo {
            vec![
                "未覆盖源码白盒分支（黑盒测试未获取本地源码）".into(),
                "未覆盖生产环境破坏性压测".into(),
            ]
        } else {
            vec!["未覆盖外部生产第三方回调联调".into()]
        }
    });

    let executed_scope = format!(
        "{}（角色：{} / {} / {}；目标：{}）{}",
        if test_kind == "whitebox" {
            "白盒独立工作树测试"
        } else {
            "黑盒/接口/文档测试（无源码）"
        },
        tester_part.role_name,
        cli_engine_display_name(tester_part.cli),
        tester_part.model_id,
        target_str.as_deref().unwrap_or("默认受管目标"),
        probed_target_note
            .as_deref()
            .map(|n| format!(" · {n}"))
            .unwrap_or_default()
    );

    let existing_art_id = prev_results.last().map(|r| r.artifact_id.clone());
    let prev_input = if let Some(ref art_id) = existing_art_id {
        if let Some(last_ver) = prev_results.last().map(|r| r.artifact_version) {
            if let Ok(prev) = artifacts.load_version(&dir.artifacts_dir, art_id, last_ver) {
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
        }
    } else {
        Vec::new()
    };

    let task_prompt = req
        .prompt
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("执行测试验证并输出真实退出码与未覆盖项");

    let tester_cli_prompt = format!(
        "【测试执行与结论归纳 · {test_kind}】\n\
         任务：{}\n\
         测试指令：{task_prompt}\n\
         测试范围：{executed_scope}\n\
         D05 取码切换：{d05_switched_to_dev}\n\
         真实命令：`{cmd_display}`\n\
         退出码：`{exit_code:?}`\n\
         是否通过：{passed}\n\
         未覆盖项：{}\n\n\
         命令输出节选：\n```\n{output_excerpt}\n```\n\
         请结合命令真实退出码与输出撰写正式测试结论与风险说明。",
        session.title,
        uncovered.join("；")
    );
    let (live_test_body, upstream_resolved_model) = run_prepared_cli_turn(
        tester_part.cli,
        &test_runtime,
        &test_run_id,
        &tester_cli_prompt,
        model_broker,
    )
    .await?;

    let test_artifact = artifacts
        .create_version(
            &dir.artifacts_dir,
            CreateArtifactVersionInput {
                artifact_id: existing_art_id,
                project_id: dir.project_id.clone(),
                task_id: session.task_id.clone(),
                account_id: account_id.to_string(),
                kind: "test_report".into(),
                format: "markdown".into(),
                title: format!("{} · 测试报告", session.title),
                summary: format!(
                    "{}：{}（退出码 {}，通过={}）",
                    if test_kind == "whitebox" {
                        "白盒测试"
                    } else {
                        "黑盒测试"
                    },
                    cmd_display,
                    exit_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "无".into()),
                    if passed { "是" } else { "否" }
                ),
                body_markdown: format!(
                    "# 测试执行报告（{}）\n\n\
                     - 测试范围：{executed_scope}\n\
                     - 任务目标：{task_prompt}\n\
                     - 取码切换：{}\n\
                     - 校验 Commit：{}\n\
                     - 校验 Tree Hash：{}\n\
                     - 真实命令：`{cmd_display}`\n\
                     - 退出码：`{}`\n\
                     - 结论：{}\n\n\
                     ## 未覆盖项\n- {}\n\n\
                     ## 命令输出\n```\n{output_excerpt}\n```\n\n\
                     ## 测试 Agent 分析与结论\n{live_test_body}\n",
                    test_kind,
                    if d05_switched_to_dev {
                        format!(
                            "已切换至开发授权取码并返回测试（{}）",
                            d05_dev_run_id.as_deref().unwrap_or("已完成")
                        )
                    } else {
                        "未触发（无源码黑盒或已有源码）".to_string()
                    },
                    verified_commit.as_deref().unwrap_or("无（黑盒未取码）"),
                    verified_tree.as_deref().unwrap_or("无（黑盒未取码）"),
                    exit_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "无".into()),
                    if passed { "通过" } else { "失败" },
                    uncovered.join("\n- ")
                ),
                tables: vec![ArtifactTable {
                    title: "测试执行明细".into(),
                    headers: vec!["项".into(), "值".into()],
                    rows: vec![
                        vec!["test_kind".into(), test_kind.clone()],
                        vec!["command".into(), cmd_display.clone()],
                        vec!["exit_code".into(), format!("{exit_code:?}")],
                        vec!["passed".into(), passed.to_string()],
                        vec![
                            "d05_switched_to_dev".into(),
                            d05_switched_to_dev.to_string(),
                        ],
                    ],
                }],
                citations: Vec::new(),
                evidence_gaps: Vec::new(),
                input_versions: prev_input,
                producer: ArtifactProducer {
                    actor_type: "agent".into(),
                    role_id: tester_part.role_id.clone(),
                    role_name: tester_part.role_name.clone(),
                    cli: Some(cli_engine_display_name(tester_part.cli).into()),
                    model_id: Some(tester_part.model_id.clone()),
                    upstream_resolved_model: Some(
                        upstream_resolved_model
                            .clone()
                            .unwrap_or_else(|| "upstream_undisclosed".into()),
                    ),
                    run_id: Some(test_run_id.clone()),
                },
            },
        )
        .map_err(|e| e.to_string())?;

    let mut test_results = prev_results;
    test_results.push(TestExecutionRecord {
        execution_id: format!("texec-{}", &Uuid::new_v4().simple().to_string()[..8]),
        run_id: test_run_id.clone(),
        test_kind: test_kind.clone(),
        target: target_str.clone(),
        worktree_path: worktree_override_opt.map(|p| p.to_string_lossy().into_owned()),
        verified_commit_sha: verified_commit,
        verified_tree_hash: verified_tree,
        command: cmd_display.clone(),
        exit_code,
        passed,
        output_excerpt,
        executed_scope,
        uncovered_items: uncovered.clone(),
        artifact_id: test_artifact.artifact_id.clone(),
        artifact_version: test_artifact.version,
        recorded_at: Utc::now().to_rfc3339(),
    });

    runs.push(WorkflowRunTrace {
        run_id: test_run_id.clone(),
        role_id: tester_part.role_id.clone(),
        role_name: tester_part.role_name.clone(),
        cli: tester_part.cli,
        model_id: tester_part.model_id.clone(),
        upstream_resolved_model,
        catalog_revision: test_grant.catalog_revision,
        policy_revision: test_grant.policy_revision,
        execution_mode: test_runtime.execution_mode,
        hermes_home: test_runtime
            .hermes_home
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        opencode_cwd: test_runtime
            .opencode_cwd
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        codex_home: test_runtime
            .codex_home
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        worktree_path: worktree_override_opt.map(|p| p.to_string_lossy().into_owned()),
        protected_roots_enforced: test_runtime.protected_roots_count,
        error_detail: None,
    });

    let stage = if !passed {
        "failed".to_string()
    } else if test_kind == "whitebox" {
        "whitebox_completed".to_string()
    } else {
        "blackbox_completed".to_string()
    };

    let test_state = TestWorkflowState {
        stage: stage.clone(),
        test_kind: test_kind.clone(),
        selected_role_id: tester_part.role_id.clone(),
        selected_cli: tester_part.cli,
        selected_model_id: tester_part.model_id.clone(),
        target_env_or_url: target_str,
        has_local_code: has_local_repo,
        d05_switched_to_dev,
        d05_dev_run_id,
        d05_checkout_grant_id,
        d05_returned_to_test,
        d05_switch_history,
        uncovered_items: uncovered,
        test_results,
        runs,
    };

    session.workflow = Some(TaskWorkflowState {
        test: Some(test_state.clone()),
        ..Default::default()
    });
    let _ = coord.transition_task(
        &session.task_id,
        TaskState::WaitingUser,
        Some("test_workflow_completed"),
    );
    session.state = TaskState::WaitingUser.as_str().to_string();
    session.updated_at = Utc::now().to_rfc3339();
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "artifact".into(),
        timestamp: session.updated_at.clone(),
        actor_role_id: Some(tester_part.role_id),
        actor_role_name: Some(tester_part.role_name),
        actor_cli: Some(tester_part.cli),
        text: format!(
            "{}完成：命令 `{cmd_display}` 退出码 `{exit_code:?}`（{}），已生成测试报告 v{}。",
            if test_kind == "whitebox" {
                "白盒测试"
            } else {
                "黑盒测试"
            },
            if passed { "通过" } else { "失败" },
            test_artifact.version
        ),
        attachments: Vec::new(),
        references: Vec::new(),
        vision_deliveries: Vec::new(),
        approval_mode: Some(session.approval_mode),
    });
    let _ = record_session_journal_event(
        coord.store(),
        &session.task_id,
        Some(&test_run_id),
        "test_workflow_completed",
        json!({
            "test_kind": test_kind,
            "command": cmd_display,
            "exit_code": exit_code,
            "passed": passed,
            "d05_switched_to_dev": d05_switched_to_dev,
        }),
    );

    let bundle = artifacts
        .get_bundle(
            &dir.artifacts_dir,
            &dir.project_id,
            &test_artifact.artifact_id,
        )
        .map_err(|e| e.to_string())?;
    Ok((vec![bundle], test_state))
}
