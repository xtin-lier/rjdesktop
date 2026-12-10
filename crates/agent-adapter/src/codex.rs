use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use rj_approval::{ApprovalError, ApprovalService};
use rj_egress_proxy::EgressProxyService;
use rj_env_runtime::{
    build_isolated_env, CliKind, EnvBuildConfig, LocalEnvRuntime, RunIsolationLayout,
};
use rj_managed_git::ManagedGitService;
use rj_model_broker::ModelBroker;
use rj_run_supervisor::{
    codex_runtime_allowlist, CodexHomeSnapshotEntry, ControlledPointKind, ControlledPointMonitor,
    ControlledPointScope, LocalRunSupervisor, RunSupervisor, SnapshotEntryKind, StopOutcome,
};
use rj_tool_broker::ToolBrokerService;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, oneshot};

use crate::common::{
    approval_eval_payload, arbitrate_cli_approval_callback, build_managed_git_env_for_run,
    finalize_human_approval_decision, parse_codex_approval_action, prepare_tool_broker_slots,
    wait_tool_broker_slots_handshaken, HostedCallbackOutcome, PendingApprovalMeta,
};
use crate::error::AdapterError;
use crate::types::{
    AdapterCapabilities, AdapterFuture, AdapterPrepareRequest, AgentAdapter, AgentEvent,
    ApprovalDecision, ApprovalPolicy, CliEngine, CollectedArtifacts, EffectiveConfigSummary,
    PreparedRun, ProbeInfo, SandboxMode,
};

type PendingRpcMap = Arc<Mutex<BTreeMap<u64, oneshot::Sender<Result<Value, AdapterError>>>>>;

struct ActiveCodexRun {
    #[allow(dead_code)]
    task_id: String,
    #[allow(dead_code)]
    agent_id: String,
    thread_id: String,
    active_turn_id: Option<String>,
    stdin: Arc<Mutex<std::process::ChildStdin>>,
    next_rpc_id: Arc<AtomicU64>,
    pending_rpc: PendingRpcMap,
    pending_approvals: Arc<Mutex<BTreeMap<String, (Value, PendingApprovalMeta)>>>,
    event_tx: broadcast::Sender<AgentEvent>,
    seq: Arc<AtomicU64>,
    collected_text: Arc<Mutex<String>>,
    turn_completed_tx: Arc<Mutex<Vec<oneshot::Sender<String>>>>,
    effective_config: EffectiveConfigSummary,
    request: AdapterPrepareRequest,
    layout: RunIsolationLayout,
    isolated_env: BTreeMap<String, String>,
    recheck_scope: ControlledPointScope,
    config_path: PathBuf,
}

/// Codex `app-server` adapter (C1 Assessment §3 baseline, 01 §8, 03 §2, 06 §6.4).
pub struct CodexAdapter {
    env_runtime: Arc<LocalEnvRuntime>,
    supervisor: Arc<LocalRunSupervisor>,
    recheck_monitor: Arc<ControlledPointMonitor>,
    model_broker: Option<Arc<dyn ModelBroker>>,
    tool_broker: Option<Arc<ToolBrokerService>>,
    egress_proxy: Option<Arc<EgressProxyService>>,
    approval_service: Option<Arc<ApprovalService>>,
    managed_git: Option<Arc<ManagedGitService>>,
    runs: Arc<Mutex<BTreeMap<String, ActiveCodexRun>>>,
    default_binary: PathBuf,
    bundled_node_binary: Option<PathBuf>,
}

impl CodexAdapter {
    pub fn new(
        env_runtime: Arc<LocalEnvRuntime>,
        supervisor: Arc<LocalRunSupervisor>,
        recheck_monitor: Arc<ControlledPointMonitor>,
        model_broker: Option<Arc<dyn ModelBroker>>,
    ) -> Self {
        Self {
            env_runtime,
            supervisor,
            recheck_monitor,
            model_broker,
            tool_broker: None,
            egress_proxy: None,
            approval_service: None,
            managed_git: None,
            runs: Arc::new(Mutex::new(BTreeMap::new())),
            default_binary: PathBuf::from("codex"),
            bundled_node_binary: None,
        }
    }

    pub fn with_tool_broker(mut self, tool_broker: Arc<ToolBrokerService>) -> Self {
        self.tool_broker = Some(tool_broker);
        self
    }

    pub fn with_egress_proxy(mut self, egress_proxy: Arc<EgressProxyService>) -> Self {
        self.egress_proxy = Some(egress_proxy);
        self
    }

    pub fn with_approval_service(mut self, approval_service: Arc<ApprovalService>) -> Self {
        self.approval_service = Some(approval_service);
        self
    }

    pub fn with_managed_git(mut self, managed_git: Arc<ManagedGitService>) -> Self {
        self.managed_git = Some(managed_git);
        self
    }

    pub fn with_binary(mut self, binary: impl Into<PathBuf>) -> Self {
        self.default_binary = binary.into();
        self
    }

    /// Pins the bundled Node.js executable directory in isolated `PATH` so Codex never
    /// resolves `node` from user global `PATH` at runtime.
    pub fn with_bundled_node_binary(mut self, node_binary: Option<PathBuf>) -> Self {
        self.bundled_node_binary = node_binary;
        self
    }

    /// Generates managed `config.toml` adhering strictly to C1 Assessment §3 Codex baseline.
    pub fn render_managed_config_toml(req: &AdapterPrepareRequest) -> String {
        let mut lines = vec![
            format!("model_provider = {}", toml_str("rj_broker")),
            format!("model = {}", toml_str(&req.model_catalog_id)),
            format!(
                "approval_policy = {}",
                toml_str(req.approval_policy.as_codex_str())
            ),
            format!(
                "sandbox_mode = {}",
                toml_str(req.sandbox_mode.as_codex_str())
            ),
            "web_search = \"disabled\"".to_string(),
            "check_for_update_on_startup = false".to_string(),
            // Both project_doc_max_bytes = 0 AND untrusted trust_level are required (C1 §3).
            "project_doc_max_bytes = 0".to_string(),
            "project_root_markers = []".to_string(),
            String::new(),
            format!("[projects.{}]", toml_str(&req.cwd.to_string_lossy())),
            "trust_level = \"untrusted\"".to_string(),
            String::new(),
            "[analytics]".to_string(),
            "enabled = false".to_string(),
            String::new(),
            "[otel]".to_string(),
            "metrics_exporter = \"none\"".to_string(),
            "exporter = \"none\"".to_string(),
            "trace_exporter = \"none\"".to_string(),
            String::new(),
            "[features]".to_string(),
            format!("plugins = {}", req.allow_plugins),
            "shell_snapshot = false".to_string(),
            "goals = false".to_string(),
            "memories = false".to_string(),
            "multi_agent = false".to_string(),
            "multi_agent_v2 = false".to_string(),
        ];

        if !req.allow_shell {
            lines.push("shell_tool = false".to_string());
            lines.push("unified_exec = false".to_string());
        }

        lines.extend([
            String::new(),
            "[model_providers.rj_broker]".to_string(),
            "name = \"RJ ModelBroker\"".to_string(),
            format!("base_url = {}", toml_str(&req.broker_base_url)),
            "env_key = \"RJ_BROKER_TOKEN\"".to_string(),
            "wire_api = \"responses\"".to_string(),
            "request_max_retries = 0".to_string(),
            "stream_max_retries = 0".to_string(),
        ]);

        for mcp in &req.mcp_servers {
            lines.push(String::new());
            lines.push(format!("[mcp_servers.{}]", toml_str(&mcp.name)));
            lines.push(format!("command = {}", toml_str(&mcp.command)));
            let args_toml = mcp
                .args
                .iter()
                .map(|a| toml_str(a))
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(format!("args = [{args_toml}]"));
            lines.push(format!("required = {}", mcp.required));
        }

        lines.push(String::new());
        lines.join("\n")
    }

    /// Starts a user/task turn on the active Codex `app-server` thread.
    pub async fn start_turn(
        &self,
        run_id: &str,
        prompt: &str,
    ) -> Result<(String, oneshot::Receiver<String>), AdapterError> {
        if let Some(approval) = &self.approval_service {
            if let Ok(reg) = approval.run_registration(run_id) {
                if reg.restart_required_before_next_action {
                    return Err(AdapterError::Approval(
                        ApprovalError::RuntimeTightenRestartFailed {
                            run_id: run_id.to_string(),
                            reason: "stricter approval mode requires interrupt/restart and recovery before next turn".to_string(),
                        },
                    ));
                }
            }
        }

        let (stdin, next_rpc_id, pending_rpc, thread_id, turn_slot) = {
            let guard = self
                .runs
                .lock()
                .map_err(|_| AdapterError::ProtocolError("adapter runs mutex poisoned".into()))?;
            let run = guard
                .get(run_id)
                .ok_or_else(|| AdapterError::RunNotFound(run_id.into()))?;
            (
                run.stdin.clone(),
                run.next_rpc_id.clone(),
                run.pending_rpc.clone(),
                run.thread_id.clone(),
                run.turn_completed_tx.clone(),
            )
        };

        let (tx, rx) = oneshot::channel();
        {
            let mut slot = turn_slot.lock().map_err(|_| {
                AdapterError::ProtocolError("turn_completed_tx mutex poisoned".into())
            })?;
            slot.push(tx);
        }

        let sent_at_ms = Utc::now().timestamp_millis();
        self.recheck_monitor.begin_host_turn(run_id, sent_at_ms);
        let turn_params = if self
            .approval_service
            .as_ref()
            .and_then(|svc| svc.run_registration(run_id).ok())
            .is_some_and(|reg| reg.hosted_callback_active)
        {
            json!({
                "threadId": thread_id,
                "approvalPolicy": "on-request",
                "input": [{ "type": "text", "text": prompt, "text_elements": [] }]
            })
        } else {
            json!({
                "threadId": thread_id,
                "input": [{ "type": "text", "text": prompt, "text_elements": [] }]
            })
        };
        let resp = match send_rpc_call(
            &stdin,
            &next_rpc_id,
            &pending_rpc,
            "turn/start",
            turn_params,
            Duration::from_secs(15),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                self.recheck_monitor.abort_pending_host_turn(run_id);
                return Err(e);
            }
        };

        let turn_id = resp
            .get("turn")
            .and_then(|t| t.get("id"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                self.recheck_monitor.abort_pending_host_turn(run_id);
                AdapterError::ProtocolError("turn/start response missing turn.id".into())
            })?
            .to_string();

        if let Err(e) = self.recheck_monitor.confirm_host_turn_id(run_id, &turn_id) {
            if let Some(broker) = &self.model_broker {
                let _ = broker.cancel_run(run_id);
            }
            let _ = self.supervisor.stop_run(run_id);
            return Err(AdapterError::ControlledPointViolation(e.to_string()));
        }

        if let Ok(mut guard) = self.runs.lock() {
            if let Some(run) = guard.get_mut(run_id) {
                run.active_turn_id = Some(turn_id.clone());
            }
        }

        Ok((turn_id, rx))
    }

    /// Prepares `layout`, `ToolBroker` slots, `config.toml`, `AGENTS.md`, `skills/`, and `.tmp/`
    /// without invoking external `codex` prewarm; shared by `AgentAdapter::prepare` and
    /// `prepare_without_prewarm`.
    async fn prepare_codex_layout_and_slots(
        &self,
        mut req: AdapterPrepareRequest,
    ) -> Result<
        (
            AdapterPrepareRequest,
            RunIsolationLayout,
            BTreeMap<String, String>,
            PathBuf,
            PathBuf,
            PathBuf,
        ),
        AdapterError,
    > {
        let run_id = req.run_id.clone();
        let layout = self
            .env_runtime
            .prepare_run_layout(CliKind::Codex, &run_id, None)?;

        let inner = async {
            fs::create_dir_all(&layout.codex_home)?;

            let mut extra_env = BTreeMap::new();
            extra_env.insert("RJ_BROKER_TOKEN".into(), req.broker_run_secret.clone());

            let mut bundled_bin_dirs = Vec::new();
            let resolved_bin = resolve_binary_path(
                req.cli_binary
                    .as_deref()
                    .unwrap_or(self.default_binary.as_path()),
            );
            if let Some(parent) = resolved_bin.parent() {
                if !parent.as_os_str().is_empty() {
                    bundled_bin_dirs.push(parent.to_path_buf());
                }
            }
            let node_bin = if let Some(ref bundled_node) = self.bundled_node_binary {
                bundled_node.clone()
            } else {
                resolve_binary_path(Path::new("node"))
            };
            if let Some(parent) = node_bin.parent() {
                if !parent.as_os_str().is_empty()
                    && !bundled_bin_dirs.contains(&parent.to_path_buf())
                {
                    bundled_bin_dirs.push(parent.to_path_buf());
                }
            }

            #[cfg(unix)]
            let system_bin_dirs = vec![PathBuf::from("/usr/bin"), PathBuf::from("/bin")];
            #[cfg(windows)]
            let system_bin_dirs = vec![PathBuf::from(r"C:\Windows\System32")];

            let egress_proxy_url = if let Some(ep) = &self.egress_proxy {
                Some(ep.ensure_run_proxy(&req.run_id).await?)
            } else {
                None
            };

            let managed_git_env =
                build_managed_git_env_for_run(self.managed_git.as_ref(), &layout)?;

            let isolated_env = build_isolated_env(
                &layout,
                &EnvBuildConfig {
                    bundled_bin_dirs,
                    system_bin_dirs,
                    model_endpoint_vars: extra_env,
                    egress_proxy_url,
                    managed_git_env,
                    ..EnvBuildConfig::default()
                },
            )?;

            if let Err(e) = prepare_tool_broker_slots(
                self.tool_broker.as_ref(),
                &mut req,
                &layout,
                &isolated_env,
            ) {
                if let Some(ep) = &self.egress_proxy {
                    ep.stop_run_proxy(&req.run_id);
                }
                return Err(e);
            }

            let config_path = layout.codex_home.join("config.toml");
            let config_toml = Self::render_managed_config_toml(&req);
            fs::write(&config_path, config_toml)?;

            let instructions_path = layout.codex_home.join("AGENTS.md");
            fs::write(&instructions_path, &req.managed_instructions)?;

            // Pre-create `skills/` and `.tmp/` and pre-warm bundled `skills/.system/` into
            // `CODEX_HOME` BEFORE capturing the baseline so built-in system skills are
            // included in the baseline and monitored for any Run-time mutation (P1-05).
            // Note: do NOT pre-create `tmp/` here so `approve_codex_tmp_and_recheck` can compare
            // `codex_home` (excluding `tmp/`) directly against the `prepare` baseline (P1-07).
            fs::create_dir_all(layout.codex_home.join("skills"))?;
            fs::create_dir_all(layout.codex_home.join(".tmp"))?;

            Ok((
                req,
                isolated_env,
                resolved_bin,
                config_path,
                instructions_path,
            ))
        }
        .await;

        match inner {
            Ok((req, isolated_env, resolved_bin, config_path, instructions_path)) => Ok((
                req,
                layout,
                isolated_env,
                resolved_bin,
                config_path,
                instructions_path,
            )),
            Err(e) => {
                if let Some(tb) = &self.tool_broker {
                    tb.stop_run(&run_id);
                }
                if let Some(ep) = &self.egress_proxy {
                    ep.stop_run_proxy(&run_id);
                }
                let _ = self.env_runtime.cleanup_run(&layout, true);
                Err(e)
            }
        }
    }

    fn capture_codex_recheck_baseline(
        &self,
        req: &AdapterPrepareRequest,
        layout: &RunIsolationLayout,
    ) -> Result<ControlledPointScope, AdapterError> {
        let allowlist = codex_runtime_allowlist(&layout.codex_home);
        let recheck_scope = ControlledPointScope {
            worktree_path: req.worktree_path.clone(),
            cwd: req.cwd.clone(),
            project_root: req.project_root.clone(),
            workspace_root: req.workspace_root.clone(),
            isolated_home: layout.run_home.clone(),
            xdg_config_home: Some(layout.xdg_config_home.clone()),
            cli_home: Some(layout.codex_home.clone()),
            managed_allowlist_paths: allowlist,
        };
        self.recheck_monitor
            .capture_baseline(&req.run_id, recheck_scope.clone())?;
        self.recheck_monitor.set_host_turn_gating(&req.run_id, true);
        Ok(recheck_scope)
    }

    /// Prepares the isolated `CODEX_HOME`, `ToolBroker` slots, and controlled-point baseline
    /// without invoking `codex app-server` prewarm. Returns only `RunIsolationLayout` so
    /// `AgentAdapter::start` cannot be called without a prewarmed `PreparedRun`.
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn prepare_without_prewarm(
        &self,
        req: AdapterPrepareRequest,
    ) -> Result<RunIsolationLayout, AdapterError> {
        let (req, layout, _isolated_env, _resolved_bin, _config_path, _instructions_path) =
            self.prepare_codex_layout_and_slots(req).await?;
        self.capture_codex_recheck_baseline(&req, &layout)?;
        Ok(layout)
    }

    /// Prepares a `PreparedRun` without invoking external `codex` `.system` extraction,
    /// strictly for fake-CLI tests under `#[cfg(any(test, feature = "test-utils"))]`.
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn prepare_prepared_run_without_prewarm_for_test(
        &self,
        req: AdapterPrepareRequest,
    ) -> Result<PreparedRun, AdapterError> {
        let (req, layout, isolated_env, _resolved_bin, config_path, instructions_path) =
            self.prepare_codex_layout_and_slots(req).await?;
        let recheck_scope = self.capture_codex_recheck_baseline(&req, &layout)?;
        Ok(PreparedRun {
            request: req,
            layout,
            isolated_env,
            recheck_scope,
            config_path,
            instructions_path: Some(instructions_path),
        })
    }

    /// Cleans up the Run's virtual Home via `RunSupervisor` after `waitpid` reap.
    pub fn cleanup_run_home(&self, run_id: &str) -> Result<(), AdapterError> {
        self.supervisor
            .cleanup_run_home(&self.env_runtime, run_id)?;
        self.recheck_monitor.remove_baseline(run_id);
        Ok(())
    }

    async fn abort_startup(&self, run_id: &str, err: AdapterError) -> AdapterError {
        if let Some(tb) = &self.tool_broker {
            tb.stop_run(run_id);
        }
        if let Some(ep) = &self.egress_proxy {
            ep.stop_run_proxy(run_id);
        }
        if let Some(broker) = &self.model_broker {
            let _ = broker.cancel_run(run_id);
        }
        let _ = self.supervisor.stop_run(run_id);
        err
    }

    /// Implements 06 §13.3 item 2 for a non-hosted Codex run tightened at runtime:
    /// interrupts any in-flight turn, stops the CLI process without deleting `CODEX_HOME`,
    /// rewrites `config.toml` to `approval_policy = "on-request"`, restarts `codex app-server`,
    /// and resumes the thread via `thread/resume`. If recovery fails, revokes/stops and returns
    /// `RuntimeTightenRestartFailed` so continuation is refused.
    pub async fn restart_and_recover_for_tighten(
        &self,
        run_id: &str,
    ) -> Result<EffectiveConfigSummary, AdapterError> {
        let (
            mut req,
            layout,
            isolated_env,
            recheck_scope,
            config_path,
            old_stdin,
            old_next_rpc_id,
            old_pending_rpc,
            thread_id,
            active_turn_id,
            event_tx,
            seq,
            collected_text,
            turn_completed_tx,
        ) = {
            let guard = self
                .runs
                .lock()
                .map_err(|_| AdapterError::ProtocolError("adapter runs mutex poisoned".into()))?;
            let run = guard
                .get(run_id)
                .ok_or_else(|| AdapterError::RunNotFound(run_id.to_string()))?;
            (
                run.request.clone(),
                run.layout.clone(),
                run.isolated_env.clone(),
                run.recheck_scope.clone(),
                run.config_path.clone(),
                run.stdin.clone(),
                run.next_rpc_id.clone(),
                run.pending_rpc.clone(),
                run.thread_id.clone(),
                run.active_turn_id.clone(),
                run.event_tx.clone(),
                run.seq.clone(),
                run.collected_text.clone(),
                run.turn_completed_tx.clone(),
            )
        };

        if let Some(turn_id) = active_turn_id {
            let _ = send_rpc_call(
                &old_stdin,
                &old_next_rpc_id,
                &old_pending_rpc,
                "turn/interrupt",
                json!({ "threadId": thread_id, "turnId": turn_id }),
                Duration::from_secs(5),
            )
            .await;
        }
        self.recheck_monitor.complete_host_turn(run_id, None, None);

        // Stop process cleanly without deleting virtual Home, so session files remain intact.
        let stop_outcome = self.supervisor.stop_run(run_id)?;
        if !stop_outcome.is_confirmed() {
            return Err(AdapterError::Approval(
                ApprovalError::RuntimeTightenRestartFailed {
                    run_id: run_id.to_string(),
                    reason: format!("previous CLI process stop unconfirmed: {stop_outcome:?}"),
                },
            ));
        }
        self.supervisor.discard_confirmed_run(run_id)?;

        // Update managed config.toml to `on-request` and refresh the baseline under host control.
        req.approval_policy = ApprovalPolicy::OnRequest;
        fs::write(&config_path, Self::render_managed_config_toml(&req))?;
        self.recheck_monitor
            .capture_baseline(run_id, recheck_scope.clone())?;

        if let Err(e) = self
            .recheck_monitor
            .recheck(run_id, ControlledPointKind::PreResumeOrRestart)
        {
            return Err(AdapterError::ControlledPointViolation(e.to_string()));
        }

        let bin = resolve_binary_path(
            req.cli_binary
                .as_deref()
                .unwrap_or(self.default_binary.as_path()),
        );
        let mut cmd = Command::new(&bin);
        cmd.args(["app-server", "--listen", "stdio://"])
            .current_dir(&req.cwd)
            .env_clear()
            .envs(&isolated_env);

        self.supervisor.spawn_supervised_with_resource(
            run_id,
            &req.task_id,
            req.effective_resource_key(),
            cmd,
            Some(layout.clone()),
        )?;

        let (stdin_opt, stdout_opt, stderr_opt) = self.supervisor.take_stdio(run_id)?;
        let (Some(stdin), Some(stdout)) = (stdin_opt, stdout_opt) else {
            let _ = self
                .abort_startup(run_id, AdapterError::ProtocolError("missing stdio".into()))
                .await;
            return Err(AdapterError::Approval(
                ApprovalError::RuntimeTightenRestartFailed {
                    run_id: run_id.to_string(),
                    reason: "missing stdio after restart".to_string(),
                },
            ));
        };
        if let Some(stderr) = stderr_opt {
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for _line in reader.lines() {}
            });
        }

        let stdin_arc = Arc::new(Mutex::new(stdin));
        let next_rpc_id = Arc::new(AtomicU64::new(1));
        let pending_rpc: PendingRpcMap = Arc::new(Mutex::new(BTreeMap::new()));
        let pending_approvals: Arc<Mutex<BTreeMap<String, (Value, PendingApprovalMeta)>>> =
            Arc::new(Mutex::new(BTreeMap::new()));

        let has_verified_os_sandbox = matches!(
            req.sandbox_mode,
            SandboxMode::ReadOnly | SandboxMode::WorkspaceWrite
        );
        spawn_codex_reader_thread(CodexReaderParams {
            stdout,
            stdin: stdin_arc.clone(),
            pending_rpc: pending_rpc.clone(),
            pending_approvals: pending_approvals.clone(),
            event_tx: event_tx.clone(),
            seq: seq.clone(),
            collected_text: collected_text.clone(),
            turn_completed_tx: turn_completed_tx.clone(),
            task_id: req.task_id.clone(),
            run_id: req.run_id.clone(),
            agent_id: req.agent_id.clone(),
            recheck_monitor: self.recheck_monitor.clone(),
            approval_service: self.approval_service.clone(),
            has_verified_os_sandbox,
        });

        let resume_res: Result<EffectiveConfigSummary, AdapterError> = async {
            send_rpc_call(
                &stdin_arc,
                &next_rpc_id,
                &pending_rpc,
                "initialize",
                json!({
                    "clientInfo": { "name": "rjdesktop", "version": "0.1.0" },
                    "capabilities": { "experimentalApi": true }
                }),
                Duration::from_secs(15),
            )
            .await?;
            send_rpc_notification(&stdin_arc, "initialized", json!({}))?;
            let resp = send_rpc_call(
                &stdin_arc,
                &next_rpc_id,
                &pending_rpc,
                "thread/resume",
                json!({ "threadId": thread_id }),
                Duration::from_secs(15),
            )
            .await?;
            let resumed_tid = resp
                .get("thread")
                .and_then(|t| t.get("id"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AdapterError::ProtocolError("thread/resume response missing thread.id".into())
                })?;
            if resumed_tid != thread_id {
                return Err(AdapterError::ProtocolError(format!(
                    "thread/resume returned mismatched thread id: expected {thread_id}, got {resumed_tid}"
                )));
            }
            let mcp_resp = send_rpc_call(
                &stdin_arc,
                &next_rpc_id,
                &pending_rpc,
                "mcpServerStatus/list",
                json!({ "threadId": thread_id, "limit": 100 }),
                Duration::from_secs(15),
            )
            .await?;
            verify_codex_effective_config(&req, &resp, &mcp_resp, &thread_id)
        }
        .await;

        let summary = match resume_res {
            Ok(s) => s,
            Err(err) => {
                let _ = self
                    .abort_startup(run_id, AdapterError::ProtocolError(err.to_string()))
                    .await;
                return Err(AdapterError::Approval(
                    ApprovalError::RuntimeTightenRestartFailed {
                        run_id: run_id.to_string(),
                        reason: err.to_string(),
                    },
                ));
            }
        };

        if let Ok(mut guard) = self.runs.lock() {
            if let Some(run) = guard.get_mut(run_id) {
                run.stdin = stdin_arc;
                run.next_rpc_id = next_rpc_id;
                run.pending_rpc = pending_rpc;
                run.pending_approvals = pending_approvals;
                run.active_turn_id = None;
                run.effective_config = summary.clone();
                run.request = req;
            }
        }

        if let Some(approval) = &self.approval_service {
            approval.mark_runtime_restart_recovered(
                run_id,
                true,
                "on-request",
                "interrupted non-hosted Codex run, restarted with on-request, and resumed thread",
            )?;
        }

        Ok(summary)
    }
}

impl AgentAdapter for CodexAdapter {
    fn engine(&self) -> CliEngine {
        CliEngine::Codex
    }

    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities {
            supports_resume: true,
            supports_structured_approval: true,
            supports_cancel: true,
        }
    }

    fn probe(&self) -> AdapterFuture<'_, ProbeInfo> {
        let bin = self.default_binary.clone();
        Box::pin(async move {
            let output = tokio::task::spawn_blocking(move || {
                #[cfg(windows)]
                let _spawn_guard = rj_env_runtime::acquire_windows_child_spawn_lock();
                Command::new(&bin)
                    .arg("--version")
                    .env("PYTHONDONTWRITEBYTECODE", "1")
                    .output()
            })
            .await
            .map_err(|e| AdapterError::ProbeFailed(format!("join error: {e}")))?
            .map_err(|e| AdapterError::ProbeFailed(format!("failed to invoke codex: {e}")))?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(AdapterError::ProbeFailed(format!(
                    "codex --version exited with {}: {}",
                    output.status, stderr
                )));
            }
            let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
            Ok(ProbeInfo {
                engine: CliEngine::Codex,
                version,
                binary_path: self.default_binary.display().to_string(),
            })
        })
    }

    fn prepare(&self, req: AdapterPrepareRequest) -> AdapterFuture<'_, PreparedRun> {
        Box::pin(async move {
            let (req, layout, isolated_env, resolved_bin, config_path, instructions_path) =
                self.prepare_codex_layout_and_slots(req).await?;

            let resource_key = req.effective_resource_key();
            if let Err(e) = prewarm_codex_system_skills(
                Arc::clone(&self.supervisor),
                &req.run_id,
                &req.task_id,
                &resource_key,
                &resolved_bin,
                &isolated_env,
                layout.clone(),
                &layout.codex_home,
            )
            .await
            {
                if let Some(tb) = &self.tool_broker {
                    tb.stop_run(&req.run_id);
                }
                if let Some(ep) = &self.egress_proxy {
                    ep.stop_run_proxy(&req.run_id);
                }
                // Preserve `layout` when an unconfirmed prewarm stop holds a write lock (M-18b);
                // clean up otherwise so callers (e.g. missing binary) do not leak an empty dir.
                if !self.supervisor.is_write_lock_held(&req.run_id) {
                    let _ = self.env_runtime.cleanup_run(&layout, true);
                }
                return Err(e);
            }
            let recheck_scope = self.capture_codex_recheck_baseline(&req, &layout)?;

            Ok(PreparedRun {
                request: req,
                layout,
                isolated_env,
                recheck_scope,
                config_path,
                instructions_path: Some(instructions_path),
            })
        })
    }

    fn start(&self, prepared: PreparedRun) -> AdapterFuture<'_, EffectiveConfigSummary> {
        Box::pin(async move {
            let req = &prepared.request;

            // Pre-start controlled-point recheck.
            if let Err(e) = self
                .recheck_monitor
                .recheck(&req.run_id, ControlledPointKind::PreResumeOrRestart)
            {
                return Err(AdapterError::ControlledPointViolation(e.to_string()));
            }

            let bin = resolve_binary_path(
                req.cli_binary
                    .as_deref()
                    .unwrap_or(self.default_binary.as_path()),
            );

            let mut cmd = Command::new(&bin);
            cmd.args(["app-server", "--listen", "stdio://"])
                .current_dir(&req.cwd)
                .env_clear()
                .envs(&prepared.isolated_env);

            self.supervisor.spawn_supervised_with_resource(
                &req.run_id,
                &req.task_id,
                req.effective_resource_key(),
                cmd,
                Some(prepared.layout.clone()),
            )?;

            if let Some(tb) = &self.tool_broker {
                if !req.mcp_servers.is_empty() {
                    if let Err(e) = tb.activate_run(
                        &req.run_id,
                        self.supervisor.clone(),
                        self.model_broker.clone(),
                        None,
                    ) {
                        return Err(self.abort_startup(&req.run_id, e.into()).await);
                    }
                }
            }

            let (stdin_opt, stdout_opt, stderr_opt) = match self.supervisor.take_stdio(&req.run_id)
            {
                Ok(s) => s,
                Err(e) => return Err(self.abort_startup(&req.run_id, e.into()).await),
            };
            let Some(stdin) = stdin_opt else {
                return Err(self
                    .abort_startup(
                        &req.run_id,
                        AdapterError::ProtocolError("missing stdin on codex app-server".into()),
                    )
                    .await);
            };
            let Some(stdout) = stdout_opt else {
                return Err(self
                    .abort_startup(
                        &req.run_id,
                        AdapterError::ProtocolError("missing stdout on codex app-server".into()),
                    )
                    .await);
            };

            let stdin_arc = Arc::new(Mutex::new(stdin));
            let next_rpc_id = Arc::new(AtomicU64::new(1));
            let pending_rpc: PendingRpcMap = Arc::new(Mutex::new(BTreeMap::new()));
            let pending_approvals: Arc<Mutex<BTreeMap<String, (Value, PendingApprovalMeta)>>> =
                Arc::new(Mutex::new(BTreeMap::new()));
            let (event_tx, _) = broadcast::channel(256);
            let seq = Arc::new(AtomicU64::new(1));
            let collected_text = Arc::new(Mutex::new(String::new()));
            let turn_completed_tx: Arc<Mutex<Vec<oneshot::Sender<String>>>> =
                Arc::new(Mutex::new(Vec::new()));

            // Drain stderr silently so pipe never blocks.
            if let Some(stderr) = stderr_opt {
                std::thread::spawn(move || {
                    let reader = BufReader::new(stderr);
                    for _line in reader.lines() {}
                });
            }

            let has_verified_os_sandbox = matches!(
                req.sandbox_mode,
                SandboxMode::ReadOnly | SandboxMode::WorkspaceWrite
            );
            spawn_codex_reader_thread(CodexReaderParams {
                stdout,
                stdin: stdin_arc.clone(),
                pending_rpc: pending_rpc.clone(),
                pending_approvals: pending_approvals.clone(),
                event_tx: event_tx.clone(),
                seq: seq.clone(),
                collected_text: collected_text.clone(),
                turn_completed_tx: turn_completed_tx.clone(),
                task_id: req.task_id.clone(),
                run_id: req.run_id.clone(),
                agent_id: req.agent_id.clone(),
                recheck_monitor: self.recheck_monitor.clone(),
                approval_service: self.approval_service.clone(),
                has_verified_os_sandbox,
            });

            // 1. initialize + initialized
            if let Err(e) = send_rpc_call(
                &stdin_arc,
                &next_rpc_id,
                &pending_rpc,
                "initialize",
                json!({
                    "clientInfo": { "name": "rjdesktop", "version": "0.1.0" },
                    "capabilities": { "experimentalApi": true }
                }),
                Duration::from_secs(15),
            )
            .await
            {
                return Err(self.abort_startup(&req.run_id, e).await);
            }

            if let Err(e) = send_rpc_notification(&stdin_arc, "initialized", json!({})) {
                return Err(self.abort_startup(&req.run_id, e).await);
            }

            // 2. thread/start
            let thread_resp = match send_rpc_call(
                &stdin_arc,
                &next_rpc_id,
                &pending_rpc,
                "thread/start",
                json!({ "cwd": req.cwd.to_string_lossy() }),
                Duration::from_secs(15),
            )
            .await
            {
                Ok(v) => v,
                Err(e) => return Err(self.abort_startup(&req.run_id, e).await),
            };

            let Some(thread_id) = thread_resp
                .get("thread")
                .and_then(|t| t.get("id"))
                .and_then(|v| v.as_str())
                .map(str::to_string)
            else {
                return Err(self
                    .abort_startup(
                        &req.run_id,
                        AdapterError::ProtocolError(
                            "thread/start response missing thread.id".into(),
                        ),
                    )
                    .await);
            };
            self.recheck_monitor
                .set_host_thread_id(&req.run_id, &thread_id);

            // 3. mcpServerStatus/list
            let mcp_resp = match send_rpc_call(
                &stdin_arc,
                &next_rpc_id,
                &pending_rpc,
                "mcpServerStatus/list",
                json!({ "threadId": thread_id, "limit": 100 }),
                Duration::from_secs(15),
            )
            .await
            {
                Ok(v) => v,
                Err(e) => return Err(self.abort_startup(&req.run_id, e).await),
            };

            let summary =
                match verify_codex_effective_config(req, &thread_resp, &mcp_resp, &thread_id) {
                    Ok(s) => s,
                    Err(e) => return Err(self.abort_startup(&req.run_id, e).await),
                };

            if let Some(tb) = &self.tool_broker {
                if req.mcp_servers.iter().any(|m| m.required) {
                    if let Err(e) =
                        wait_tool_broker_slots_handshaken(tb, &req.run_id, Duration::from_secs(15))
                            .await
                    {
                        return Err(self.abort_startup(&req.run_id, e).await);
                    }
                }
            }

            // Atomically verify everything outside `CODEX_HOME/tmp` matches the `prepare`
            // baseline, strictly validate `tmp/arg0-<os>` from the SAME single snapshot, and
            // synthesize the stored baseline without re-reading disk (P1-07, P1-08, P2-32).
            if let Err(e) = self
                .recheck_monitor
                .approve_codex_tmp_and_recheck(
                    &req.run_id,
                    &prepared.layout.codex_home,
                    |tmp_entries| {
                        validate_codex_tmp_snapshot(&prepared.layout.codex_home, tmp_entries, &bin)
                            .map_err(|err| err.to_string())
                    },
                )
                .map_err(|err| AdapterError::ControlledPointViolation(err.to_string()))
            {
                return Err(self.abort_startup(&req.run_id, e).await);
            }

            let poisoned = self
                .runs
                .lock()
                .map(|mut guard| {
                    guard.insert(
                        req.run_id.clone(),
                        ActiveCodexRun {
                            task_id: req.task_id.clone(),
                            agent_id: req.agent_id.clone(),
                            thread_id,
                            active_turn_id: None,
                            stdin: stdin_arc,
                            next_rpc_id,
                            pending_rpc,
                            pending_approvals,
                            event_tx,
                            seq,
                            collected_text,
                            turn_completed_tx,
                            effective_config: summary.clone(),
                            request: req.clone(),
                            layout: prepared.layout,
                            isolated_env: prepared.isolated_env,
                            recheck_scope: prepared.recheck_scope,
                            config_path: prepared.config_path,
                        },
                    );
                })
                .is_err();
            if poisoned {
                return Err(self
                    .abort_startup(
                        &req.run_id,
                        AdapterError::ProtocolError("adapter runs mutex poisoned".into()),
                    )
                    .await);
            }

            Ok(summary)
        })
    }

    fn stream_events(&self, run_id: &str) -> Result<broadcast::Receiver<AgentEvent>, AdapterError> {
        let guard = self
            .runs
            .lock()
            .map_err(|_| AdapterError::ProtocolError("adapter runs mutex poisoned".into()))?;
        let run = guard
            .get(run_id)
            .ok_or_else(|| AdapterError::RunNotFound(run_id.into()))?;
        Ok(run.event_tx.subscribe())
    }

    fn respond_approval(
        &self,
        run_id: &str,
        request_id: &str,
        decision: ApprovalDecision,
    ) -> AdapterFuture<'_, ()> {
        let run_id = run_id.to_string();
        let request_id = request_id.to_string();
        Box::pin(async move {
            let (stdin, rpc_id, meta) = {
                let guard = self.runs.lock().map_err(|_| {
                    AdapterError::ProtocolError("adapter runs mutex poisoned".into())
                })?;
                let run = guard
                    .get(&run_id)
                    .ok_or_else(|| AdapterError::RunNotFound(run_id.clone()))?;
                let mut map = run.pending_approvals.lock().map_err(|_| {
                    AdapterError::ProtocolError("pending_approvals mutex poisoned".into())
                })?;
                let (rpc_id, meta) = map
                    .remove(&request_id)
                    .ok_or_else(|| AdapterError::ApprovalNotFound(request_id.clone()))?;
                (run.stdin.clone(), rpc_id, meta)
            };

            finalize_human_approval_decision(
                self.approval_service.as_ref(),
                &run_id,
                Some(meta),
                decision,
                "user",
            )?;

            let decision_str = match decision {
                ApprovalDecision::Accept => "accept",
                ApprovalDecision::Decline => "decline",
            };
            let payload = json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": { "decision": decision_str }
            });
            write_json_line(&stdin, &payload)
        })
    }

    fn cancel(&self, run_id: &str) -> AdapterFuture<'_, ()> {
        let run_id = run_id.to_string();
        Box::pin(async move {
            let interrupt_info = {
                let guard = self.runs.lock().map_err(|_| {
                    AdapterError::ProtocolError("adapter runs mutex poisoned".into())
                })?;
                guard.get(&run_id).map(|run| {
                    (
                        run.stdin.clone(),
                        run.next_rpc_id.clone(),
                        run.pending_rpc.clone(),
                        run.thread_id.clone(),
                        run.active_turn_id.clone(),
                    )
                })
            };

            if let Some((stdin, next_rpc_id, pending_rpc, thread_id, turn_id)) = interrupt_info {
                let mut params = json!({ "threadId": thread_id });
                if let Some(tid) = turn_id {
                    params["turnId"] = Value::String(tid);
                }
                let _ = send_rpc_call(
                    &stdin,
                    &next_rpc_id,
                    &pending_rpc,
                    "turn/interrupt",
                    params,
                    Duration::from_secs(2),
                )
                .await;
            }

            if let Some(tb) = &self.tool_broker {
                tb.stop_run(&run_id);
            }
            if let Some(ep) = &self.egress_proxy {
                ep.stop_run_proxy(&run_id);
            }
            if let Some(broker) = &self.model_broker {
                let _ = broker.cancel_run(&run_id);
            }
            self.recheck_monitor.complete_host_turn(&run_id, None, None);

            let outcome = self.supervisor.stop_run(&run_id)?;
            if outcome.is_confirmed() {
                let _ = self.supervisor.cleanup_run_home(&self.env_runtime, &run_id);
                self.recheck_monitor.remove_baseline(&run_id);
            }
            Ok(())
        })
    }

    fn recover(&self, run_id: &str) -> AdapterFuture<'_, EffectiveConfigSummary> {
        let run_id = run_id.to_string();
        Box::pin(async move {
            // 03 §2: controlled-point recheck before resume/restart.
            if let Err(e) = self
                .recheck_monitor
                .recheck(&run_id, ControlledPointKind::PreResumeOrRestart)
            {
                return Err(AdapterError::ControlledPointViolation(e.to_string()));
            }

            let (stdin, next_rpc_id, pending_rpc, thread_id, req) = {
                let guard = self.runs.lock().map_err(|_| {
                    AdapterError::ProtocolError("adapter runs mutex poisoned".into())
                })?;
                let run = guard
                    .get(&run_id)
                    .ok_or_else(|| AdapterError::RunNotFound(run_id.clone()))?;
                (
                    run.stdin.clone(),
                    run.next_rpc_id.clone(),
                    run.pending_rpc.clone(),
                    run.thread_id.clone(),
                    run.request.clone(),
                )
            };

            let resp = send_rpc_call(
                &stdin,
                &next_rpc_id,
                &pending_rpc,
                "thread/resume",
                json!({ "threadId": thread_id }),
                Duration::from_secs(15),
            )
            .await?;

            let resumed_tid = resp
                .get("thread")
                .and_then(|t| t.get("id"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AdapterError::ProtocolError("thread/resume response missing thread.id".into())
                })?;

            if resumed_tid != thread_id {
                return Err(AdapterError::ProtocolError(format!(
                    "thread/resume returned mismatched thread id: expected {thread_id}, got {resumed_tid}"
                )));
            }

            let mcp_resp = send_rpc_call(
                &stdin,
                &next_rpc_id,
                &pending_rpc,
                "mcpServerStatus/list",
                json!({ "threadId": thread_id, "limit": 100 }),
                Duration::from_secs(15),
            )
            .await?;

            verify_codex_effective_config(&req, &resp, &mcp_resp, &thread_id)
        })
    }

    fn collect_artifacts(&self, run_id: &str) -> AdapterFuture<'_, CollectedArtifacts> {
        let run_id = run_id.to_string();
        Box::pin(async move {
            let guard = self
                .runs
                .lock()
                .map_err(|_| AdapterError::ProtocolError("adapter runs mutex poisoned".into()))?;
            let run = guard
                .get(&run_id)
                .ok_or_else(|| AdapterError::RunNotFound(run_id.clone()))?;
            let text = run
                .collected_text
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            Ok(CollectedArtifacts {
                run_id,
                thread_id: Some(run.thread_id.clone()),
                events_count: run.seq.load(Ordering::SeqCst).saturating_sub(1),
                final_text: text,
                effective_config: Some(run.effective_config.clone()),
            })
        })
    }
}

struct CodexReaderParams {
    stdout: std::process::ChildStdout,
    stdin: Arc<Mutex<std::process::ChildStdin>>,
    pending_rpc: PendingRpcMap,
    pending_approvals: Arc<Mutex<BTreeMap<String, (Value, PendingApprovalMeta)>>>,
    event_tx: broadcast::Sender<AgentEvent>,
    seq: Arc<AtomicU64>,
    collected_text: Arc<Mutex<String>>,
    turn_completed_tx: Arc<Mutex<Vec<oneshot::Sender<String>>>>,
    task_id: String,
    run_id: String,
    agent_id: String,
    recheck_monitor: Arc<ControlledPointMonitor>,
    approval_service: Option<Arc<ApprovalService>>,
    has_verified_os_sandbox: bool,
}

fn spawn_codex_reader_thread(p: CodexReaderParams) {
    std::thread::spawn(move || {
        let reader = BufReader::new(p.stdout);
        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };

            // 1. JSON-RPC Response (has "id" and no "method")
            if msg.get("method").is_none() {
                if let Some(id_val) = msg.get("id").and_then(|v| v.as_u64()) {
                    if let Ok(mut map) = p.pending_rpc.lock() {
                        if let Some(tx) = map.remove(&id_val) {
                            if let Some(err) = msg.get("error") {
                                let _ = tx.send(Err(AdapterError::ProtocolError(err.to_string())));
                            } else {
                                let _ =
                                    tx.send(Ok(msg.get("result").cloned().unwrap_or(Value::Null)));
                            }
                        }
                    }
                }
                continue;
            }

            // 2. Notification or Server-Initiated Request
            let method = msg
                .get("method")
                .and_then(|m| m.as_str())
                .unwrap_or("unknown")
                .to_string();
            let params = msg.get("params").cloned().unwrap_or(Value::Null);

            if method.ends_with("requestApproval") {
                if let Some(rpc_id) = msg.get("id").cloned() {
                    let req_id = format!("apr-{}", rpc_id);
                    let action =
                        parse_codex_approval_action(&method, &params, p.has_verified_os_sandbox);
                    match arbitrate_cli_approval_callback(
                        p.approval_service.as_ref(),
                        &p.run_id,
                        &action,
                    ) {
                        HostedCallbackOutcome::AutoAccept { eval } => {
                            let _ = write_json_line(
                                &p.stdin,
                                &json!({
                                    "jsonrpc": "2.0",
                                    "id": rpc_id,
                                    "result": { "decision": "accept" }
                                }),
                            );
                            let s = p.seq.fetch_add(1, Ordering::SeqCst);
                            let _ = p.event_tx.send(AgentEvent {
                                task_id: p.task_id.clone(),
                                run_id: p.run_id.clone(),
                                agent_id: p.agent_id.clone(),
                                seq: s,
                                event_type: "approval_auto_approved".into(),
                                time: Utc::now().to_rfc3339(),
                                idempotency_key: format!("{}:{s}:approval_auto_approved", p.run_id),
                                payload: json!({
                                    "request_id": req_id,
                                    "method": method,
                                    "params": params,
                                    "rj_approval": approval_eval_payload(Some(&eval), None),
                                }),
                            });
                            continue;
                        }
                        HostedCallbackOutcome::AutoDecline { eval } => {
                            let _ = write_json_line(
                                &p.stdin,
                                &json!({
                                    "jsonrpc": "2.0",
                                    "id": rpc_id,
                                    "result": { "decision": "decline" }
                                }),
                            );
                            let s = p.seq.fetch_add(1, Ordering::SeqCst);
                            let _ = p.event_tx.send(AgentEvent {
                                task_id: p.task_id.clone(),
                                run_id: p.run_id.clone(),
                                agent_id: p.agent_id.clone(),
                                seq: s,
                                event_type: "approval_auto_denied".into(),
                                time: Utc::now().to_rfc3339(),
                                idempotency_key: format!("{}:{s}:approval_auto_denied", p.run_id),
                                payload: json!({
                                    "request_id": req_id,
                                    "method": method,
                                    "params": params,
                                    "rj_approval": approval_eval_payload(Some(&eval), None),
                                }),
                            });
                            continue;
                        }
                        HostedCallbackOutcome::RestartRequired { reason } => {
                            let _ = write_json_line(
                                &p.stdin,
                                &json!({
                                    "jsonrpc": "2.0",
                                    "id": rpc_id,
                                    "result": { "decision": "decline" }
                                }),
                            );
                            let s = p.seq.fetch_add(1, Ordering::SeqCst);
                            let _ = p.event_tx.send(AgentEvent {
                                task_id: p.task_id.clone(),
                                run_id: p.run_id.clone(),
                                agent_id: p.agent_id.clone(),
                                seq: s,
                                event_type: "approval_restart_required".into(),
                                time: Utc::now().to_rfc3339(),
                                idempotency_key: format!(
                                    "{}:{s}:approval_restart_required",
                                    p.run_id
                                ),
                                payload: json!({
                                    "request_id": req_id,
                                    "reason": reason,
                                }),
                            });
                            continue;
                        }
                        HostedCallbackOutcome::PromptHuman {
                            eval,
                            confirmation_id,
                        } => {
                            let meta = PendingApprovalMeta {
                                confirmation_id: confirmation_id.clone(),
                                action: Some(action),
                            };
                            if let Ok(mut map) = p.pending_approvals.lock() {
                                map.insert(req_id.clone(), (rpc_id, meta));
                            }
                            let s = p.seq.fetch_add(1, Ordering::SeqCst);
                            let mut payload = json!({
                                "request_id": req_id,
                                "method": method,
                                "params": params,
                            });
                            if eval.is_some() {
                                payload["rj_approval"] = approval_eval_payload(
                                    eval.as_ref(),
                                    confirmation_id.as_deref(),
                                );
                            }
                            let _ = p.event_tx.send(AgentEvent {
                                task_id: p.task_id.clone(),
                                run_id: p.run_id.clone(),
                                agent_id: p.agent_id.clone(),
                                seq: s,
                                event_type: "approval_requested".into(),
                                time: Utc::now().to_rfc3339(),
                                idempotency_key: format!("{}:{s}:approval_requested", p.run_id),
                                payload,
                            });
                            continue;
                        }
                    }
                }
            }

            if method == "item/agentMessage/delta" {
                if let Some(delta) = params.get("delta").and_then(|d| d.as_str()) {
                    if let Ok(mut txt) = p.collected_text.lock() {
                        txt.push_str(delta);
                    }
                }
            } else if method == "item/completed" {
                if let Some(item) = params.get("item") {
                    if item.get("type").and_then(|t| t.as_str()) == Some("agentMessage") {
                        if let Some(text) = item.get("text").and_then(|t| t.as_str()) {
                            if let Ok(mut txt) = p.collected_text.lock() {
                                if txt.is_empty() {
                                    txt.push_str(text);
                                }
                            }
                        }
                    }
                }
            } else if method == "turn/completed" {
                let completed_thread_id = params.get("threadId").and_then(|v| v.as_str());
                let completed_turn_id = params
                    .get("turn")
                    .and_then(|t| t.get("id"))
                    .and_then(|v| v.as_str());
                p.recheck_monitor.complete_host_turn(
                    &p.run_id,
                    completed_thread_id,
                    completed_turn_id,
                );
                let status = params
                    .get("turn")
                    .and_then(|t| t.get("status"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                if let Ok(mut slot) = p.turn_completed_tx.lock() {
                    for tx in std::mem::take(&mut *slot) {
                        let _ = tx.send(status.clone());
                    }
                }
            }

            let s = p.seq.fetch_add(1, Ordering::SeqCst);
            let _ = p.event_tx.send(AgentEvent {
                task_id: p.task_id.clone(),
                run_id: p.run_id.clone(),
                agent_id: p.agent_id.clone(),
                seq: s,
                event_type: method,
                time: Utc::now().to_rfc3339(),
                idempotency_key: format!("{}:{s}", p.run_id),
                payload: params,
            });
        }
        // On stdout EOF (process exited or killed), wake any pending turn/RPC waiters.
        p.recheck_monitor.complete_host_turn(&p.run_id, None, None);
        if let Ok(mut tx_slot) = p.turn_completed_tx.lock() {
            let _ = std::mem::take(&mut *tx_slot);
        }
        if let Ok(mut map) = p.pending_rpc.lock() {
            for (_, tx) in std::mem::take(&mut *map) {
                let _ = tx.send(Err(AdapterError::ProtocolError(
                    "codex app-server stdout closed".into(),
                )));
            }
        }
    });
}

pub fn verify_codex_effective_config(
    req: &AdapterPrepareRequest,
    thread_resp: &Value,
    mcp_resp: &Value,
    thread_id: &str,
) -> Result<EffectiveConfigSummary, AdapterError> {
    let eff_model = thread_resp
        .get("model")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    if eff_model.as_deref() != Some(req.model_catalog_id.as_str()) {
        return Err(AdapterError::ConfigVerificationFailed(format!(
            "effective model mismatch: expected {:?}, got {:?}",
            req.model_catalog_id, eff_model
        )));
    }

    let eff_approval = thread_resp
        .get("approvalPolicy")
        .and_then(extract_policy_str);
    if !matches_approval(eff_approval.as_deref(), req.approval_policy) {
        return Err(AdapterError::ConfigVerificationFailed(format!(
            "effective approvalPolicy mismatch: expected {:?}, got {:?}",
            req.approval_policy.as_codex_str(),
            eff_approval
        )));
    }

    let eff_sandbox = thread_resp.get("sandbox").and_then(extract_sandbox_str);
    if !matches_sandbox(eff_sandbox.as_deref(), req.sandbox_mode) {
        return Err(AdapterError::ConfigVerificationFailed(format!(
            "effective sandbox mismatch: expected {:?}, got {:?}",
            req.sandbox_mode.as_codex_str(),
            eff_sandbox
        )));
    }

    let expected_mcps: BTreeSet<String> = req.mcp_servers.iter().map(|m| m.name.clone()).collect();
    let actual_mcps: BTreeSet<String> = mcp_resp
        .get("data")
        .and_then(|d| d.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    item.get("name")
                        .and_then(|n| n.as_str())
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();

    if actual_mcps != expected_mcps {
        return Err(AdapterError::ConfigVerificationFailed(format!(
            "effective MCP servers mismatch: expected {:?}, got {:?}",
            expected_mcps, actual_mcps
        )));
    }

    Ok(EffectiveConfigSummary {
        model: eff_model,
        approval_policy: eff_approval,
        sandbox: eff_sandbox,
        mcp_servers: actual_mcps.into_iter().collect(),
        thread_id: Some(thread_id.to_string()),
    })
}

fn extract_policy_str(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        return Some(s.to_string());
    }
    val.get("type").and_then(|t| t.as_str()).map(str::to_string)
}

fn extract_sandbox_str(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        return Some(s.to_string());
    }
    val.get("type").and_then(|t| t.as_str()).map(str::to_string)
}

fn normalize_token(s: &str) -> String {
    s.chars()
        .filter(|c| *c != '-' && *c != '_')
        .flat_map(|c| c.to_lowercase())
        .collect()
}

fn matches_approval(actual: Option<&str>, expected: ApprovalPolicy) -> bool {
    let Some(a) = actual else { return false };
    normalize_token(a) == normalize_token(expected.as_codex_str())
}

fn matches_sandbox(actual: Option<&str>, expected: SandboxMode) -> bool {
    let Some(a) = actual else { return false };
    normalize_token(a) == normalize_token(expected.as_codex_str())
}

fn toml_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("\"{}\"", s.replace('"', "\\\"")))
}

fn write_json_line(
    stdin: &Arc<Mutex<std::process::ChildStdin>>,
    payload: &Value,
) -> Result<(), AdapterError> {
    let serialized = serde_json::to_string(payload)
        .map_err(|e| AdapterError::ProtocolError(format!("json encode failed: {e}")))?;
    let mut guard = stdin
        .lock()
        .map_err(|_| AdapterError::ProtocolError("stdin mutex poisoned".into()))?;
    writeln!(guard, "{serialized}")?;
    guard.flush()?;
    Ok(())
}

fn send_rpc_notification(
    stdin: &Arc<Mutex<std::process::ChildStdin>>,
    method: &str,
    params: Value,
) -> Result<(), AdapterError> {
    write_json_line(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }),
    )
}

async fn send_rpc_call(
    stdin: &Arc<Mutex<std::process::ChildStdin>>,
    next_rpc_id: &Arc<AtomicU64>,
    pending_rpc: &PendingRpcMap,
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value, AdapterError> {
    let id = next_rpc_id.fetch_add(1, Ordering::SeqCst);
    let (tx, rx) = oneshot::channel();
    {
        let mut map = pending_rpc
            .lock()
            .map_err(|_| AdapterError::ProtocolError("pending_rpc mutex poisoned".into()))?;
        map.insert(id, tx);
    }

    if let Err(e) = write_json_line(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }),
    ) {
        if let Ok(mut map) = pending_rpc.lock() {
            map.remove(&id);
        }
        return Err(e);
    }

    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err(AdapterError::ProtocolError(format!(
            "RPC channel closed while waiting for {method}"
        ))),
        Err(_) => {
            if let Ok(mut map) = pending_rpc.lock() {
                map.remove(&id);
            }
            Err(AdapterError::Timeout(format!(
                "timed out waiting for {method}"
            )))
        }
    }
}

/// Resolves a bare binary name (e.g. `codex`) against the host `PATH` before `env_clear()`.
pub fn resolve_binary_path(bin: &Path) -> PathBuf {
    if bin.components().count() > 1 || bin.is_absolute() {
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
                    let c_ext = dir.join(format!("{}.{}", bin.display(), ext));
                    if c_ext.is_file() {
                        return c_ext;
                    }
                }
            }
        }
    }
    bin.to_path_buf()
}

const LOCKED_CODEX_SYSTEM_SKILLS_COUNT: usize = 53;
#[cfg(not(windows))]
const LOCKED_CODEX_SYSTEM_SKILLS_MANIFEST_SHA256: &str =
    "7b0a90f3b04a3b67f587c6fefa4a9b3e6f1b28a2329c87fbca3b89eef315b589";
#[cfg(windows)]
const LOCKED_CODEX_SYSTEM_SKILLS_MANIFEST_SHA256: &str =
    "ce22b7a2c2be5b18cef9862e70b0f66afc539504b76658ec86695460551f4169";

/// Validates `CODEX_HOME/tmp/` strictly from the single-read in-memory snapshot (P1-07, P1-08).
pub fn validate_codex_tmp_snapshot(
    codex_home: &Path,
    tmp_entries: &BTreeMap<PathBuf, CodexHomeSnapshotEntry>,
    managed_bin: &Path,
) -> Result<(), AdapterError> {
    validate_codex_tmp_snapshot_for_os(codex_home, tmp_entries, managed_bin, std::env::consts::OS)
}

/// Platform-parameterized `CODEX_HOME/tmp/` snapshot validator (P1-07, P1-08, P2-32).
pub fn validate_codex_tmp_snapshot_for_os(
    codex_home: &Path,
    tmp_entries: &BTreeMap<PathBuf, CodexHomeSnapshotEntry>,
    managed_bin: &Path,
    target_os: &str,
) -> Result<(), AdapterError> {
    if tmp_entries.is_empty() {
        return Ok(());
    }
    let Some(tmp_root) = tmp_entries.get(Path::new("tmp")) else {
        return Err(AdapterError::ConfigVerificationFailed(
            "CODEX_HOME/tmp missing root entry in snapshot".into(),
        ));
    };
    if !matches!(tmp_root.kind, SnapshotEntryKind::Dir) {
        return Err(AdapterError::ConfigVerificationFailed(
            "CODEX_HOME/tmp must be a directory".into(),
        ));
    }

    let expected_arg0_dir = format!("arg0-{target_os}");
    let allowed_targets = resolve_managed_codex_native_bins(managed_bin);
    let bin_hash = allowed_targets.iter().find_map(|p| sha256_file(p).ok());

    for (rel_path, entry) in tmp_entries {
        if rel_path == Path::new("tmp") {
            continue;
        }
        let comps: Vec<_> = rel_path
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        if comps.first().map(String::as_str) != Some("tmp") {
            return Err(AdapterError::ConfigVerificationFailed(format!(
                "unexpected non-tmp entry in tmp snapshot: {}",
                rel_path.display()
            )));
        }

        match comps.len() {
            2 => {
                if comps[1] != expected_arg0_dir || !matches!(entry.kind, SnapshotEntryKind::Dir) {
                    return Err(AdapterError::ConfigVerificationFailed(format!(
                        "unexpected entry in CODEX_HOME/tmp: {} (expected {expected_arg0_dir})",
                        rel_path.display()
                    )));
                }
            }
            3 => {
                let sub_str = &comps[2];
                if sub_str == ".lock" {
                    if !matches!(entry.kind, SnapshotEntryKind::File { len: 0, .. }) {
                        return Err(AdapterError::ConfigVerificationFailed(format!(
                            "invalid .lock in CODEX_HOME/tmp/{}: {}",
                            comps[1],
                            rel_path.display()
                        )));
                    }
                    continue;
                }
                if !sub_str.starts_with("codex-arg0")
                    || !matches!(entry.kind, SnapshotEntryKind::Dir)
                {
                    return Err(AdapterError::ConfigVerificationFailed(format!(
                        "unexpected entry in CODEX_HOME/tmp/{}: {}",
                        comps[1],
                        rel_path.display()
                    )));
                }
            }
            4 => {
                let item_str = &comps[3];
                if item_str == ".lock" {
                    if !matches!(entry.kind, SnapshotEntryKind::File { len: 0, .. }) {
                        return Err(AdapterError::ConfigVerificationFailed(format!(
                            "invalid .lock in arg0 dir: {}",
                            rel_path.display()
                        )));
                    }
                    continue;
                }
                if target_os == "windows" {
                    if !matches!(item_str.as_str(), "apply_patch.bat" | "applypatch.bat") {
                        return Err(AdapterError::ConfigVerificationFailed(format!(
                            "unexpected helper in Windows arg0 dir: {}",
                            rel_path.display()
                        )));
                    }
                    if !matches!(entry.kind, SnapshotEntryKind::File { .. }) {
                        return Err(AdapterError::ConfigVerificationFailed(format!(
                            "Windows arg0 helper {} must be a regular file",
                            rel_path.display()
                        )));
                    }
                    let raw_bytes = entry.bytes.as_deref().ok_or_else(|| {
                        AdapterError::ConfigVerificationFailed(format!(
                            "Windows arg0 helper {} missing captured bytes in snapshot",
                            rel_path.display()
                        ))
                    })?;
                    let raw = std::str::from_utf8(raw_bytes).map_err(|e| {
                        AdapterError::ConfigVerificationFailed(format!(
                            "Windows arg0 helper {} is not valid UTF-8: {e}",
                            rel_path.display()
                        ))
                    })?;
                    let arg0_abs = codex_home.join(&comps[0]).join(&comps[1]).join(&comps[2]);
                    validate_codex_arg0_bat_str(raw, rel_path, &arg0_abs, &allowed_targets)?;
                    continue;
                }

                let allowed_helper = match target_os {
                    "linux" => matches!(
                        item_str.as_str(),
                        "apply_patch"
                            | "applypatch"
                            | "codex-linux-sandbox"
                            | "codex-execve-wrapper"
                    ),
                    _ => matches!(item_str.as_str(), "apply_patch" | "applypatch"),
                };
                if !allowed_helper {
                    return Err(AdapterError::ConfigVerificationFailed(format!(
                        "unexpected helper in arg0 dir: {}",
                        rel_path.display()
                    )));
                }
                match &entry.kind {
                    SnapshotEntryKind::Symlink { target } => {
                        let resolved_target = fs::canonicalize(target).map_err(|e| {
                            AdapterError::ConfigVerificationFailed(format!(
                                "broken arg0 symlink {}: {e}",
                                rel_path.display()
                            ))
                        })?;
                        if !is_managed_codex_target(&resolved_target, &allowed_targets) {
                            return Err(AdapterError::ConfigVerificationFailed(format!(
                                "arg0 symlink {} points to unexpected target {}",
                                rel_path.display(),
                                resolved_target.display()
                            )));
                        }
                    }
                    SnapshotEntryKind::File { sha256, .. } => {
                        let item_hash = hex_sha256(sha256);
                        if bin_hash.as_deref() != Some(item_hash.as_str()) {
                            return Err(AdapterError::ConfigVerificationFailed(format!(
                                "arg0 helper {} does not match managed codex binary",
                                rel_path.display()
                            )));
                        }
                    }
                    SnapshotEntryKind::Dir => {
                        return Err(AdapterError::ConfigVerificationFailed(format!(
                            "unexpected directory in arg0 dir: {}",
                            rel_path.display()
                        )));
                    }
                }
            }
            _ => {
                return Err(AdapterError::ConfigVerificationFailed(format!(
                    "unexpected nested entry in CODEX_HOME/tmp: {}",
                    rel_path.display()
                )));
            }
        }
    }
    Ok(())
}

/// Convenience wrapper for tests that construct a `tmp/` directory on disk.
pub fn validate_codex_tmp_dir_for_os(
    codex_home: &Path,
    managed_bin: &Path,
    target_os: &str,
) -> Result<(), AdapterError> {
    let tmp_dir = codex_home.join("tmp");
    if !tmp_dir.exists() {
        return Ok(());
    }
    let mut entries = BTreeMap::new();
    collect_tmp_entries_for_test(&tmp_dir, Path::new("tmp"), &mut entries)?;
    validate_codex_tmp_snapshot_for_os(codex_home, &entries, managed_bin, target_os)
}

fn collect_tmp_entries_for_test(
    abs: &Path,
    rel: &Path,
    out: &mut BTreeMap<PathBuf, CodexHomeSnapshotEntry>,
) -> Result<(), AdapterError> {
    let meta = fs::symlink_metadata(abs)?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(abs)?;
        out.insert(
            rel.to_path_buf(),
            CodexHomeSnapshotEntry {
                rel_path: rel.to_path_buf(),
                kind: SnapshotEntryKind::Symlink { target },
                bytes: None,
            },
        );
        return Ok(());
    }
    if meta.is_dir() {
        out.insert(
            rel.to_path_buf(),
            CodexHomeSnapshotEntry {
                rel_path: rel.to_path_buf(),
                kind: SnapshotEntryKind::Dir,
                bytes: None,
            },
        );
        for e in fs::read_dir(abs)? {
            let e = e?;
            collect_tmp_entries_for_test(&e.path(), &rel.join(e.file_name()), out)?;
        }
        return Ok(());
    }
    let raw = fs::read(abs)?;
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    out.insert(
        rel.to_path_buf(),
        CodexHomeSnapshotEntry {
            rel_path: rel.to_path_buf(),
            kind: SnapshotEntryKind::File {
                len: raw.len() as u64,
                sha256: digest,
            },
            bytes: Some(raw),
        },
    );
    Ok(())
}

fn hex_sha256(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Validates a Windows `apply_patch.bat` / `applypatch.bat` generated by `codex-rs/arg0/src/lib.rs`:
/// ```batch
/// @echo off
/// "<exe>" --codex-run-as-apply-patch %*
/// ```
fn validate_codex_arg0_bat_str(
    raw: &str,
    bat_path: &Path,
    arg0_dir: &Path,
    allowed_targets: &[PathBuf],
) -> Result<(), AdapterError> {
    let normalized = raw.replace("\r\n", "\n");
    let Some(rest) = normalized.strip_prefix("@echo off\n\"") else {
        return Err(AdapterError::ConfigVerificationFailed(format!(
            "unexpected Windows arg0 .bat header in {}",
            bat_path.display()
        )));
    };
    let Some(cmd_line) = rest.strip_suffix("\n") else {
        return Err(AdapterError::ConfigVerificationFailed(format!(
            "unexpected Windows arg0 .bat trailing content in {}",
            bat_path.display()
        )));
    };
    let Some((exe_str, tail)) = cmd_line.split_once("\" ") else {
        return Err(AdapterError::ConfigVerificationFailed(format!(
            "malformed command line in Windows arg0 .bat {}",
            bat_path.display()
        )));
    };
    if tail != "--codex-run-as-apply-patch %*" {
        return Err(AdapterError::ConfigVerificationFailed(format!(
            "unexpected args '{tail}' in Windows arg0 .bat {}",
            bat_path.display()
        )));
    }
    if exe_str.is_empty()
        || exe_str.contains('\n')
        || exe_str
            .chars()
            .any(|c| matches!(c, '&' | '|' | '<' | '>' | '^' | '"'))
    {
        return Err(AdapterError::ConfigVerificationFailed(format!(
            "unsafe executable path in Windows arg0 .bat {}",
            bat_path.display()
        )));
    }

    let resolved = if let Some(rel) = exe_str.strip_prefix("%~dp0") {
        if rel.is_empty() || rel.contains('%') {
            return Err(AdapterError::ConfigVerificationFailed(format!(
                "invalid %~dp0 path in Windows arg0 .bat {}",
                bat_path.display()
            )));
        }
        let joined = arg0_dir.join(rel.replace('\\', "/"));
        fs::canonicalize(&joined).unwrap_or_else(|_| lexical_normalize_path(&joined))
    } else {
        if exe_str.contains('%') {
            return Err(AdapterError::ConfigVerificationFailed(format!(
                "unexpected env expansion in Windows arg0 .bat {}",
                bat_path.display()
            )));
        }
        let is_win_drive = exe_str.len() >= 3
            && exe_str.as_bytes()[0].is_ascii_alphabetic()
            && exe_str.as_bytes()[1] == b':'
            && matches!(exe_str.as_bytes()[2], b'\\' | b'/');
        let p = Path::new(exe_str);
        if !p.is_absolute() && !is_win_drive {
            return Err(AdapterError::ConfigVerificationFailed(format!(
                "non-absolute cross-drive path '{exe_str}' in Windows arg0 .bat {}",
                bat_path.display()
            )));
        }
        fs::canonicalize(p)
            .unwrap_or_else(|_| lexical_normalize_path(&PathBuf::from(exe_str.replace('\\', "/"))))
    };

    if !is_managed_codex_target(&resolved, allowed_targets) {
        return Err(AdapterError::ConfigVerificationFailed(format!(
            "Windows arg0 .bat {} targets unexpected binary {}",
            bat_path.display(),
            resolved.display()
        )));
    }
    Ok(())
}

fn lexical_normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolves the exact canonical managed Codex native executable(s) before start (P2-32).
/// Never uses directory-prefix matching.
fn resolve_managed_codex_native_bins(managed_bin: &Path) -> Vec<PathBuf> {
    let canonical = fs::canonicalize(managed_bin).unwrap_or_else(|_| managed_bin.to_path_buf());
    let mut out = vec![canonical.clone()];

    let file_name = canonical
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if file_name.ends_with(".js") || file_name.ends_with(".cmd") || file_name.ends_with(".bat") {
        let mut search_roots = Vec::new();
        if let Some(parent) = canonical.parent() {
            search_roots.push(parent.join("node_modules").join("@openai"));
            if let Some(pkg_root) = parent.parent() {
                search_roots.push(pkg_root.join("node_modules").join("@openai"));
                if let Some(scope_dir) = pkg_root.parent() {
                    search_roots.push(scope_dir.to_path_buf());
                }
            }
        }
        for root in search_roots {
            if let Ok(rd) = fs::read_dir(&root) {
                for entry in rd.flatten() {
                    let name = entry.file_name();
                    let name_s = name.to_string_lossy();
                    if !name_s.starts_with("codex-") {
                        continue;
                    }
                    let vendor_dir = entry.path().join("vendor");
                    if let Ok(vrd) = fs::read_dir(&vendor_dir) {
                        for ventry in vrd.flatten() {
                            for sub in ["codex", "bin"] {
                                for exe_name in ["codex", "codex.exe"] {
                                    let candidate = ventry.path().join(sub).join(exe_name);
                                    if candidate.is_file() {
                                        let c = fs::canonicalize(&candidate).unwrap_or(candidate);
                                        if !out.contains(&c) {
                                            out.push(c);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

fn is_managed_codex_target(target: &Path, allowed_targets: &[PathBuf]) -> bool {
    let target_norm = target.to_string_lossy().replace('\\', "/");
    allowed_targets
        .iter()
        .any(|allowed| allowed.to_string_lossy().replace('\\', "/") == target_norm)
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    let bytes = fs::read(path)?;
    let digest = Sha256::digest(&bytes);
    Ok(format!("{digest:x}"))
}

fn collect_dir_hashes(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, String)>,
) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            collect_dir_hashes(root, &path, out)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let hash = sha256_file(&path)?;
            out.push((rel, hash));
        }
    }
    Ok(())
}

fn stop_and_cleanup_prewarm(
    supervisor: &LocalRunSupervisor,
    run_id: &str,
    prewarm_home: &Path,
) -> Result<(), String> {
    let outcome = supervisor.stop_run_with_grace(run_id, Duration::from_millis(200));
    match outcome {
        Ok(StopOutcome::ExitedCleanly | StopOutcome::Terminated) => {
            let _ = fs::remove_dir_all(prewarm_home);
            let _ = supervisor.discard_confirmed_run(run_id);
            Ok(())
        }
        Ok(other) => Err(format!(
            "{other:?} (reason={:?})",
            supervisor.stop_reason(run_id)
        )),
        Err(e) => Err(format!("{e}")),
    }
}

/// Pre-warms Codex's bundled `skills/.system/` into `codex_home` before baseline capture.
/// Runs `codex app-server --listen stdio://` (`initialize`) against a temporary `CODEX_HOME`
/// under `LocalRunSupervisor` bound to the main `run_id` and `task_id` (P1-05, P2-20, P2-44, M-18b).
#[allow(clippy::too_many_arguments)]
async fn prewarm_codex_system_skills(
    supervisor: Arc<LocalRunSupervisor>,
    run_id: &str,
    task_id: &str,
    resource_key: &str,
    bin: &Path,
    isolated_env: &BTreeMap<String, String>,
    layout: rj_env_runtime::RunIsolationLayout,
    codex_home: &Path,
) -> Result<(), AdapterError> {
    let bin = bin.to_path_buf();
    let env = isolated_env.clone();
    let prewarm_home = layout.run_home.join(".codex-prewarm");
    let target_system_skills = codex_home.join("skills/.system");
    let prewarm_run_id = run_id.to_string();
    let prewarm_task_id = task_id.to_string();
    let prewarm_resource_key = resource_key.to_string();

    tokio::task::spawn_blocking(move || -> Result<(), AdapterError> {
        if prewarm_home.exists() {
            let _ = fs::remove_dir_all(&prewarm_home);
        }
        fs::create_dir_all(&prewarm_home)?;
        fs::write(
            prewarm_home.join("config.toml"),
            "check_for_update_on_startup = false\nweb_search = \"disabled\"\n\n[analytics]\nenabled = false\n\n[otel]\nmetrics_exporter = \"none\"\nexporter = \"none\"\ntrace_exporter = \"none\"\n\n[features]\nplugins = false\n",
        )?;

        let mut cmd = Command::new(&bin);
        cmd.args(["app-server", "--listen", "stdio://"])
            .env_clear()
            .envs(&env)
            .env("CODEX_HOME", &prewarm_home);

        supervisor
            .spawn_prewarm(
                &prewarm_run_id,
                &prewarm_task_id,
                Some(&prewarm_resource_key),
                cmd,
                prewarm_home.clone(),
                Some(layout),
            )
            .map_err(|e| {
                let _ = fs::remove_dir_all(&prewarm_home);
                AdapterError::ProbeFailed(format!("codex prewarm spawn failed: {e}"))
            })?;

        let (stdin_opt, stdout_opt, stderr_opt) = match supervisor.take_stdio(&prewarm_run_id) {
            Ok(handles) => handles,
            Err(e) => {
                let _ = stop_and_cleanup_prewarm(&supervisor, &prewarm_run_id, &prewarm_home);
                return Err(AdapterError::ProbeFailed(format!(
                    "codex prewarm stdio failed: {e}"
                )));
            }
        };
        if let Some(stderr) = stderr_opt {
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for _ in reader.lines() {}
            });
        }

        let Some(mut stdin) = stdin_opt else {
            let _ = stop_and_cleanup_prewarm(&supervisor, &prewarm_run_id, &prewarm_home);
            return Err(AdapterError::ProbeFailed(
                "missing stdin on codex prewarm child".into(),
            ));
        };
        let init_msg = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "clientInfo": { "name": "rj-prewarm", "version": "0.1" } }
        });
        if let Err(e) = writeln!(stdin, "{init_msg}").and_then(|()| stdin.flush()) {
            drop(stdin);
            let _ = stop_and_cleanup_prewarm(&supervisor, &prewarm_run_id, &prewarm_home);
            return Err(AdapterError::ProbeFailed(format!(
                "prewarm stdin write failed: {e}"
            )));
        }

        let Some(stdout) = stdout_opt else {
            drop(stdin);
            let _ = stop_and_cleanup_prewarm(&supervisor, &prewarm_run_id, &prewarm_home);
            return Err(AdapterError::ProbeFailed(
                "missing stdout on codex prewarm child".into(),
            ));
        };

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                match line {
                    Ok(l) => {
                        if tx.send(Ok(l)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        break;
                    }
                }
            }
        });

        let deadline = Instant::now() + Duration::from_secs(10);
        let parsed = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                drop(stdin);
                let _ = stop_and_cleanup_prewarm(&supervisor, &prewarm_run_id, &prewarm_home);
                return Err(AdapterError::Timeout(
                    "codex prewarm initialize timed out after 10s".into(),
                ));
            }
            match rx.recv_timeout(remaining) {
                Ok(Ok(line)) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                        continue;
                    };
                    if val.get("id").and_then(|v| v.as_u64()) == Some(1) {
                        break val;
                    }
                    // Skip server notifications until response id=1 arrives.
                }
                Ok(Err(e)) => {
                    drop(stdin);
                    let _ = stop_and_cleanup_prewarm(&supervisor, &prewarm_run_id, &prewarm_home);
                    return Err(AdapterError::ProbeFailed(format!(
                        "codex prewarm stdout read failed: {e}"
                    )));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    drop(stdin);
                    let _ = stop_and_cleanup_prewarm(&supervisor, &prewarm_run_id, &prewarm_home);
                    return Err(AdapterError::Timeout(
                        "codex prewarm initialize timed out after 10s".into(),
                    ));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    drop(stdin);
                    let _ = stop_and_cleanup_prewarm(&supervisor, &prewarm_run_id, &prewarm_home);
                    return Err(AdapterError::ProbeFailed(
                        "codex prewarm closed stdout before initialize response".into(),
                    ));
                }
            }
        };

        // Now drop `stdin` to signal EOF so `codex app-server` exits cleanly after replying.
        drop(stdin);

        if parsed.get("error").is_some() || parsed.get("result").is_none() {
            let _ = stop_and_cleanup_prewarm(&supervisor, &prewarm_run_id, &prewarm_home);
            return Err(AdapterError::ProbeFailed(format!(
                "codex prewarm initialize failed: {parsed}"
            )));
        }

        let exit_code = match supervisor.wait_run_timeout(&prewarm_run_id, Duration::from_secs(5)) {
            Ok(code) => code,
            Err(e) => {
                let _ = stop_and_cleanup_prewarm(&supervisor, &prewarm_run_id, &prewarm_home);
                return Err(AdapterError::Timeout(format!(
                    "codex prewarm child.wait timed out after 5s: {e}"
                )));
            }
        };
        let stop_outcome = supervisor.stop_run_with_grace(&prewarm_run_id, Duration::from_millis(200));
        if !matches!(
            stop_outcome,
            Ok(StopOutcome::ExitedCleanly | StopOutcome::Terminated)
        ) {
            let reason = supervisor.stop_reason(&prewarm_run_id);
            // P2-44 / M-18b: NEVER delete prewarm_home when stop outcome is unconfirmed;
            // retain supervisor entry & write lock so caller can retry by main `run_id`.
            return Err(AdapterError::ProbeFailed(format!(
                "codex prewarm descendants did not exit cleanly: {stop_outcome:?} (reason={reason:?})"
            )));
        }
        let _ = supervisor.discard_confirmed_run(&prewarm_run_id);
        if exit_code != Some(0) {
            let _ = fs::remove_dir_all(&prewarm_home);
            return Err(AdapterError::ProbeFailed(format!(
                "codex prewarm exited with non-zero status: {exit_code:?}"
            )));
        }

        let src_system_skills = prewarm_home.join("skills/.system");
        if !src_system_skills.is_dir() {
            let _ = fs::remove_dir_all(&prewarm_home);
            return Err(AdapterError::ProbeFailed(
                "codex prewarm did not extract skills/.system".into(),
            ));
        }

        let mut items = Vec::new();
        collect_dir_hashes(&src_system_skills, &src_system_skills, &mut items)?;
        items.sort();
        let manifest_input = items
            .iter()
            .map(|(r, h)| format!("{r}:{h}"))
            .collect::<Vec<_>>()
            .join("\n");
        let manifest_sha256 = format!("{:x}", Sha256::digest(manifest_input.as_bytes()));
        if items.len() != LOCKED_CODEX_SYSTEM_SKILLS_COUNT
            || manifest_sha256 != LOCKED_CODEX_SYSTEM_SKILLS_MANIFEST_SHA256
        {
            let _ = fs::remove_dir_all(&prewarm_home);
            return Err(AdapterError::ConfigVerificationFailed(format!(
                "codex prewarm skills/.system manifest mismatch: count={} (expected {LOCKED_CODEX_SYSTEM_SKILLS_COUNT}), sha256={manifest_sha256} (expected {LOCKED_CODEX_SYSTEM_SKILLS_MANIFEST_SHA256})",
                items.len()
            )));
        }

        copy_dir_recursive(&src_system_skills, &target_system_skills)?;
        let _ = fs::remove_dir_all(&prewarm_home);
        Ok(())
    })
    .await
    .map_err(|e| AdapterError::ProbeFailed(format!("codex prewarm join error: {e}")))?
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

/// Helper to check whether the Codex binary is available on host.
pub fn is_codex_binary_available(bin: &Path) -> bool {
    Command::new(bin)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}
