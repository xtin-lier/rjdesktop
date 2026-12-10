use std::collections::{BTreeMap, BTreeSet};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use rj_approval::{
    ApprovalAction, ApprovalDecisionKind, ApprovalError, ApprovalEvaluation, ApprovalService,
    HumanActionConfirmation,
};
use rj_env_runtime::RunIsolationLayout;
use rj_managed_git::ManagedGitService;
use rj_model_broker::ModelBroker;
use rj_run_supervisor::{ControlledPointScope, LocalRunSupervisor, RunSupervisor};
use rj_tool_broker::{
    McpBackendConfig, McpSlotConfig, ToolBrokerRunConfig, ToolBrokerService,
    MAX_TOOL_LEASE_TTL_SECS,
};
use serde_json::{json, Value};

use crate::error::AdapterError;
use crate::types::{
    AdapterPrepareRequest, AgentEvent, ApprovalDecision, CliEngine, McpServerSpec, ProbeInfo,
};

/// Resolves a CLI binary path against `PATH` if it is a bare command name.
pub(crate) fn resolve_binary_path(bin: &Path) -> PathBuf {
    if bin.is_absolute() || bin.components().count() > 1 {
        return bin.to_path_buf();
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(bin);
            if candidate.is_file() {
                return candidate;
            }
            #[cfg(windows)]
            {
                for ext in ["exe", "cmd", "bat"] {
                    let with_ext = dir.join(format!("{}.{}", bin.display(), ext));
                    if with_ext.is_file() {
                        return with_ext;
                    }
                }
            }
        }
    }
    bin.to_path_buf()
}

/// Probes `<binary> --version` and returns `ProbeInfo`.
pub(crate) fn probe_binary_version(
    binary: &Path,
    engine: CliEngine,
    name: &str,
) -> Result<ProbeInfo, AdapterError> {
    let bin = resolve_binary_path(binary);
    let output = {
        #[cfg(windows)]
        let _spawn_guard = rj_env_runtime::acquire_windows_child_spawn_lock();
        Command::new(&bin)
            .arg("--version")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .output()
    }
    .map_err(|e| AdapterError::ProbeFailed(format!("failed to invoke {} --version: {e}", name)))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AdapterError::ProbeFailed(format!(
            "{} --version exited with {}: {}",
            name, output.status, stderr
        )));
    }
    let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Ok(ProbeInfo {
        engine,
        version,
        binary_path: binary.display().to_string(),
    })
}

/// Builds `ManagedGitHardening` env overrides into `layout.run_tmp_root/git-hardening`
/// so CLI Shell direct `git` cannot be hijacked by `.git/config` (01 §6, A05).
pub(crate) fn build_managed_git_env_for_run(
    managed_git: Option<&Arc<ManagedGitService>>,
    layout: &RunIsolationLayout,
) -> Result<BTreeMap<String, String>, AdapterError> {
    let Some(mg) = managed_git else {
        return Ok(BTreeMap::new());
    };
    Ok(mg.prepare_cli_git_hardening_env(&layout.run_tmp_root.join("git-hardening"))?)
}

/// Builds a `ControlledPointScope` for `03 §2` recheck monitoring.
pub(crate) fn build_recheck_scope(
    req: &AdapterPrepareRequest,
    layout: &RunIsolationLayout,
    cli_home: Option<PathBuf>,
    managed_allowlist_paths: BTreeSet<PathBuf>,
) -> ControlledPointScope {
    ControlledPointScope {
        worktree_path: req.worktree_path.clone(),
        cwd: req.cwd.clone(),
        project_root: req.project_root.clone(),
        workspace_root: req.workspace_root.clone(),
        isolated_home: layout.run_home.clone(),
        xdg_config_home: Some(layout.xdg_config_home.clone()),
        cli_home,
        managed_allowlist_paths,
    }
}

/// Constructs a unified `AgentEvent` envelope (01 §8).
pub(crate) fn make_agent_event(
    task_id: &str,
    run_id: &str,
    agent_id: &str,
    seq: &AtomicU64,
    event_type: impl Into<String>,
    payload: Value,
) -> AgentEvent {
    let next_seq = seq.fetch_add(1, Ordering::SeqCst);
    AgentEvent {
        task_id: task_id.to_string(),
        run_id: run_id.to_string(),
        agent_id: agent_id.to_string(),
        seq: next_seq,
        event_type: event_type.into(),
        time: Utc::now().to_rfc3339(),
        idempotency_key: format!("{run_id}:{next_seq}"),
        payload,
    }
}

/// Allocates an ephemeral loopback port on `127.0.0.1`.
pub(crate) fn allocate_loopback_port() -> Result<u16, AdapterError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

/// Revokes the Run in `ModelBroker` (G-2) and stops the supervised process (A10).
pub(crate) async fn revoke_and_stop(
    model_broker: &Option<Arc<dyn ModelBroker>>,
    supervisor: &Arc<LocalRunSupervisor>,
    run_id: &str,
) -> Result<(), AdapterError> {
    if let Some(broker) = model_broker {
        let _ = broker.cancel_run(run_id);
    }
    let _ = supervisor.stop_run(run_id)?;
    Ok(())
}

/// Builds a sanitized environment for backend stdio MCP processes spawned via `ToolBroker`
/// (never exposing `RJ_BROKER_TOKEN`, `OPENCODE_CONFIG_CONTENT`, or CLI-specific config vars).
pub(crate) fn build_backend_mcp_env(
    isolated_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    const STRIP_KEYS: &[&str] = &[
        "RJ_BROKER_TOKEN",
        "OPENCODE_CONFIG_CONTENT",
        "HERMES_EPHEMERAL_SYSTEM_PROMPT",
        "HERMES_BUNDLED_SKILLS",
        "HERMES_IGNORE_RULES",
        "HERMES_KANBAN_DISPATCH_IN_GATEWAY",
    ];
    isolated_env
        .iter()
        .filter(|(k, _)| !STRIP_KEYS.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Registers MCP slots with `ToolBrokerService` and rewrites `req.mcp_servers` to point solely
/// at the controlled `rj-mcp-shim` binary (`--endpoint` + `--nonce-file`), never exposing backend
/// commands or `slot_nonce` values in CLI configuration or environment variables (01 §8).
pub(crate) fn prepare_tool_broker_slots(
    tool_broker: Option<&Arc<ToolBrokerService>>,
    req: &mut AdapterPrepareRequest,
    layout: &RunIsolationLayout,
    base_isolated_env: &BTreeMap<String, String>,
) -> Result<(), AdapterError> {
    let Some(tb) = tool_broker else {
        return Ok(());
    };
    let policy = tb.take_run_policy_override(&req.run_id).unwrap_or_default();
    if req.mcp_servers.is_empty()
        && policy.extra_stdio_slots.is_empty()
        && policy.controlled_egress_slots.is_empty()
        && policy.controlled_browser_slots.is_empty()
        && policy.controlled_computer_use_slots.is_empty()
        && policy.controlled_knowledge_slots.is_empty()
        && policy.controlled_deploy_slots.is_empty()
    {
        return Ok(());
    }

    let shim_binary = tb.resolve_shim_binary()?;
    let base_backend_env = build_backend_mcp_env(base_isolated_env);

    let mut slot_configs = Vec::with_capacity(
        req.mcp_servers.len()
            + policy.extra_stdio_slots.len()
            + policy.controlled_egress_slots.len()
            + policy.controlled_browser_slots.len()
            + policy.controlled_computer_use_slots.len()
            + policy.controlled_knowledge_slots.len()
            + policy.controlled_deploy_slots.len(),
    );
    for spec in &req.mcp_servers {
        let mut slot_env = base_backend_env.clone();
        if let Some(extra) = policy.backend_env_overrides.get(&spec.name) {
            for (k, v) in extra {
                slot_env.insert(k.clone(), v.clone());
            }
        }
        let resolved_cmd = resolve_binary_path(Path::new(&spec.command));
        slot_configs.push(McpSlotConfig {
            name: spec.name.clone(),
            required: spec.required,
            backend: McpBackendConfig::Stdio {
                command: resolved_cmd,
                args: spec.args.clone(),
                env: slot_env,
                cwd: Some(req.cwd.clone()),
            },
            approved_tool_list_hash: policy.approved_tool_list_hashes.get(&spec.name).cloned(),
            remote_side_effect_tools: policy
                .remote_side_effect_tools
                .get(&spec.name)
                .cloned()
                .unwrap_or_default(),
        });
    }
    for mut extra_slot in policy.extra_stdio_slots {
        if let McpBackendConfig::Stdio { ref mut env, .. } = extra_slot.backend {
            let mut merged = base_backend_env.clone();
            for (k, v) in env.iter() {
                merged.insert(k.clone(), v.clone());
            }
            *env = merged;
        }
        slot_configs.push(extra_slot);
    }
    for (name, required, egress_policy) in policy.controlled_egress_slots {
        slot_configs.push(McpSlotConfig {
            name: name.clone(),
            required,
            backend: McpBackendConfig::ControlledEgress {
                policy: egress_policy,
            },
            approved_tool_list_hash: policy.approved_tool_list_hashes.get(&name).cloned(),
            remote_side_effect_tools: policy
                .remote_side_effect_tools
                .get(&name)
                .cloned()
                .unwrap_or_default(),
        });
    }
    for (name, required, browser_policy, approval_mode) in policy.controlled_browser_slots {
        slot_configs.push(McpSlotConfig {
            name: name.clone(),
            required,
            backend: McpBackendConfig::ControlledBrowser {
                policy: browser_policy,
                approval_mode,
            },
            approved_tool_list_hash: policy.approved_tool_list_hashes.get(&name).cloned(),
            remote_side_effect_tools: policy
                .remote_side_effect_tools
                .get(&name)
                .cloned()
                .unwrap_or_default(),
        });
    }
    for (name, required, cu_policy) in policy.controlled_computer_use_slots {
        slot_configs.push(McpSlotConfig {
            name: name.clone(),
            required,
            backend: McpBackendConfig::ControlledComputerUse { policy: cu_policy },
            approved_tool_list_hash: policy.approved_tool_list_hashes.get(&name).cloned(),
            remote_side_effect_tools: policy
                .remote_side_effect_tools
                .get(&name)
                .cloned()
                .unwrap_or_default(),
        });
    }
    for (name, required, kn_cfg) in policy.controlled_knowledge_slots {
        slot_configs.push(McpSlotConfig {
            name: name.clone(),
            required,
            backend: McpBackendConfig::ControlledKnowledge { config: kn_cfg },
            approved_tool_list_hash: policy.approved_tool_list_hashes.get(&name).cloned(),
            remote_side_effect_tools: policy
                .remote_side_effect_tools
                .get(&name)
                .cloned()
                .unwrap_or_default(),
        });
    }
    for (name, required, dep_cfg) in policy.controlled_deploy_slots {
        slot_configs.push(McpSlotConfig {
            name: name.clone(),
            required,
            backend: McpBackendConfig::ControlledDeploy { config: dep_cfg },
            approved_tool_list_hash: policy.approved_tool_list_hashes.get(&name).cloned(),
            remote_side_effect_tools: policy
                .remote_side_effect_tools
                .get(&name)
                .cloned()
                .unwrap_or_default(),
        });
    }

    if !policy.tool_approval_metadata.is_empty() {
        tb.set_run_tool_approval_metadata(&req.run_id, policy.tool_approval_metadata);
    }
    if !policy.authorized_project_roots.is_empty() {
        tb.set_run_authorized_project_roots(&req.run_id, policy.authorized_project_roots);
    }

    let prepared = tb.prepare_run(
        layout,
        ToolBrokerRunConfig {
            run_id: req.run_id.clone(),
            shim_binary,
            slots: slot_configs,
            lease_ttl_secs: policy.lease_ttl_secs.unwrap_or(MAX_TOOL_LEASE_TTL_SECS),
        },
    )?;

    req.mcp_servers = prepared
        .slots
        .into_iter()
        .map(|s| McpServerSpec {
            name: s.name,
            command: s.shim_command.to_string_lossy().into_owned(),
            args: s.shim_args,
            required: s.required,
        })
        .collect();

    Ok(())
}

/// Waits until all required MCP slots in `ToolBrokerService` complete IPC auth + handshake (G-4).
pub(crate) async fn wait_tool_broker_slots_handshaken(
    tool_broker: &ToolBrokerService,
    run_id: &str,
    timeout: Duration,
) -> Result<(), AdapterError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if tool_broker.all_required_slots_handshaken(run_id) {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(AdapterError::ConfigVerificationFailed(format!(
                "ToolBroker required MCP slots did not complete actual handshake for run {run_id}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Metadata kept alongside a pending CLI approval callback when human confirmation is required.
#[derive(Debug, Clone, Default)]
pub(crate) struct PendingApprovalMeta {
    pub confirmation_id: Option<String>,
    pub action: Option<ApprovalAction>,
}

/// Result of routing a CLI approval callback (`requestApproval`, `permission.asked`, `approval.request`)
/// through the shared `ApprovalService`.
#[derive(Debug, Clone)]
pub(crate) enum HostedCallbackOutcome {
    AutoAccept {
        eval: ApprovalEvaluation,
    },
    AutoDecline {
        eval: ApprovalEvaluation,
    },
    PromptHuman {
        eval: Option<ApprovalEvaluation>,
        confirmation_id: Option<String>,
    },
    RestartRequired {
        reason: String,
    },
}

pub(crate) fn arbitrate_cli_approval_callback(
    approval: Option<&Arc<ApprovalService>>,
    run_id: &str,
    action: &ApprovalAction,
) -> HostedCallbackOutcome {
    let Some(service) = approval else {
        return HostedCallbackOutcome::PromptHuman {
            eval: None,
            confirmation_id: None,
        };
    };
    if service.run_registration(run_id).is_err() {
        return HostedCallbackOutcome::PromptHuman {
            eval: None,
            confirmation_id: None,
        };
    }

    match service.evaluate_run_action(run_id, action) {
        Ok(eval) => match eval.decision {
            ApprovalDecisionKind::AutoApprove => HostedCallbackOutcome::AutoAccept { eval },
            ApprovalDecisionKind::Deny => HostedCallbackOutcome::AutoDecline { eval },
            ApprovalDecisionKind::RequireHumanConfirmation => {
                let cid = service
                    .request_human_confirmation(run_id, action, &eval)
                    .ok()
                    .map(|p| p.confirmation_id);
                HostedCallbackOutcome::PromptHuman {
                    eval: Some(eval),
                    confirmation_id: cid,
                }
            }
        },
        Err(ApprovalError::RuntimeTightenRestartFailed { reason, .. }) => {
            HostedCallbackOutcome::RestartRequired { reason }
        }
        Err(_) => HostedCallbackOutcome::PromptHuman {
            eval: None,
            confirmation_id: None,
        },
    }
}

pub(crate) fn finalize_human_approval_decision(
    approval: Option<&Arc<ApprovalService>>,
    run_id: &str,
    meta: Option<PendingApprovalMeta>,
    decision: ApprovalDecision,
    approved_by: &str,
) -> Result<(), AdapterError> {
    let Some(service) = approval else {
        return Ok(());
    };
    let Some(meta) = meta else {
        return Ok(());
    };
    let (Some(cid), Some(action)) = (meta.confirmation_id, meta.action) else {
        return Ok(());
    };
    let approved = decision == ApprovalDecision::Accept;
    service.grant_human_confirmation(HumanActionConfirmation {
        confirmation_id: cid.clone(),
        run_id: run_id.to_string(),
        action_fingerprint: action.fingerprint(),
        approved_by: approved_by.to_string(),
        approved,
    })?;
    if approved {
        service.consume_human_confirmation(run_id, &cid, &action)?;
    }
    Ok(())
}

pub(crate) fn approval_eval_payload(
    eval: Option<&ApprovalEvaluation>,
    confirmation_id: Option<&str>,
) -> Value {
    match eval {
        Some(ev) => json!({
            "mode": ev.mode,
            "decision": ev.decision,
            "reason": ev.reason,
            "always_confirm_reason": ev.always_confirm_reason,
            "unsandboxed_shell_warning": ev.unsandboxed_shell_warning,
            "confirmation_id": confirmation_id,
        }),
        None => Value::Null,
    }
}

pub(crate) fn parse_codex_approval_action(
    method: &str,
    params: &Value,
    has_verified_os_sandbox: bool,
) -> ApprovalAction {
    if method.contains("fileChange") {
        let target_path = params
            .get("grantRoot")
            .and_then(|v| v.as_str())
            .or_else(|| params.get("path").and_then(|v| v.as_str()))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/unknown-outside-root"));
        return ApprovalAction::ManagedFileWrite { target_path };
    }
    let command = params
        .get("command")
        .and_then(|v| v.as_str())
        .unwrap_or("codex_command")
        .to_string();
    let needs_escalation = params.get("additionalPermissions").is_some()
        || params
            .get("reason")
            .and_then(|v| v.as_str())
            .is_some_and(|r| !r.is_empty());
    let target_paths = params
        .pointer("/additionalPermissions/fileSystem/write")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(PathBuf::from))
                .collect()
        })
        .unwrap_or_default();

    if has_verified_os_sandbox {
        ApprovalAction::SandboxedShellCommand {
            command,
            needs_sandbox_escalation: needs_escalation,
            target_paths,
        }
    } else {
        ApprovalAction::UnsandboxedShellCommand { command }
    }
}

pub(crate) fn parse_opencode_approval_action(ev: &Value) -> ApprovalAction {
    let props = ev.get("properties").unwrap_or(ev);
    let perm_type = props
        .get("permission")
        .and_then(|v| v.as_str())
        .or_else(|| props.get("type").and_then(|v| v.as_str()))
        .unwrap_or("bash");

    let pattern_path = props
        .get("patterns")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|v| v.as_str())
        .or_else(|| props.pointer("/metadata/filepath").and_then(|v| v.as_str()))
        .or_else(|| props.pointer("/metadata/path").and_then(|v| v.as_str()));

    match perm_type {
        "edit" | "write" | "external_directory" => ApprovalAction::ManagedFileWrite {
            target_path: pattern_path
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/unknown-outside-root")),
        },
        "webfetch" | "websearch" => ApprovalAction::ManagedToolCall {
            slot_name: "opencode_native".to_string(),
            tool_name: perm_type.to_string(),
            required_capability: None,
            is_write: false,
            is_network: true,
            target_path: None,
            is_external_send: false,
            is_deploy: false,
            is_repo_write: false,
            is_computer_use_write: false,
        },
        _ => {
            let cmd = props
                .pointer("/metadata/command")
                .and_then(|v| v.as_str())
                .or_else(|| props.get("title").and_then(|v| v.as_str()))
                .or(pattern_path)
                .unwrap_or("bash")
                .to_string();
            // OpenCode has no verified OS sandbox (06 §3).
            ApprovalAction::UnsandboxedShellCommand { command: cmd }
        }
    }
}

pub(crate) fn parse_hermes_approval_action(params: &Value) -> ApprovalAction {
    let payload = params.get("payload").unwrap_or(params);
    let tool = payload
        .get("tool")
        .and_then(|v| v.as_str())
        .or_else(|| payload.get("kind").and_then(|v| v.as_str()))
        .unwrap_or("terminal");
    let command = payload
        .get("command")
        .and_then(|v| v.as_str())
        .or_else(|| payload.get("description").and_then(|v| v.as_str()))
        .unwrap_or(tool)
        .to_string();

    if tool.contains("file")
        || tool.contains("write")
        || tool.contains("patch")
        || tool.contains("edit")
    {
        let target_path = payload
            .get("path")
            .and_then(|v| v.as_str())
            .or_else(|| payload.get("file_path").and_then(|v| v.as_str()))
            .or_else(|| payload.get("target_path").and_then(|v| v.as_str()))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/unknown-outside-root"));
        return ApprovalAction::ManagedFileWrite { target_path };
    }

    // Hermes has no verified OS sandbox (06 §3).
    ApprovalAction::UnsandboxedShellCommand { command }
}
