use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rj_approval::ApprovalService;
use rj_egress_proxy::EgressProxyService;
use rj_env_runtime::{build_isolated_env, CliKind, EnvBuildConfig, LocalEnvRuntime};
use rj_managed_git::ManagedGitService;
use rj_model_broker::ModelBroker;
use rj_run_supervisor::{
    hermes_runtime_allowlist, ControlledPointKind, ControlledPointMonitor, LocalRunSupervisor,
};
use rj_tool_broker::{BridgeLostHook, ToolBrokerService};
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc, oneshot, Notify};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

use crate::common::{
    approval_eval_payload, arbitrate_cli_approval_callback, build_managed_git_env_for_run,
    build_recheck_scope, finalize_human_approval_decision, make_agent_event,
    parse_hermes_approval_action, prepare_tool_broker_slots, probe_binary_version,
    resolve_binary_path, revoke_and_stop, wait_tool_broker_slots_handshaken, HostedCallbackOutcome,
    PendingApprovalMeta,
};
use crate::error::AdapterError;
use crate::types::{
    AdapterCapabilities, AdapterFuture, AdapterPrepareRequest, AgentAdapter, AgentEvent,
    ApprovalDecision, ApprovalPolicy, CliEngine, CollectedArtifacts, EffectiveConfigSummary,
    PreparedRun, ProbeInfo,
};

const GATEWAY_WS_PROTOCOL: &str = "hermes-gateway-v1";
const GATEWAY_WS_TICKET_PREFIX: &str = "hermes-gateway-ticket.";
const DEFAULT_HERMES_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_HERMES_MAX_TURN_TIMEOUT: Duration = Duration::from_secs(600);

type PendingRpcMap = Arc<Mutex<BTreeMap<u64, oneshot::Sender<Result<Value, AdapterError>>>>>;

struct ActiveHermesRun {
    #[allow(dead_code)]
    task_id: String,
    #[allow(dead_code)]
    agent_id: String,
    session_id: String,
    execution_generation: Arc<AtomicU64>,
    ws_out_tx: mpsc::UnboundedSender<String>,
    next_rpc_id: Arc<AtomicU64>,
    pending_rpc: PendingRpcMap,
    pending_approvals: Arc<Mutex<BTreeMap<String, (Value, PendingApprovalMeta)>>>,
    active_tool_calls: Arc<Mutex<BTreeSet<String>>>,
    event_tx: broadcast::Sender<AgentEvent>,
    seq: Arc<AtomicU64>,
    events_count: Arc<AtomicU64>,
    activity_seq: Arc<AtomicU64>,
    collected_text: Arc<Mutex<String>>,
    turn_notify: Arc<Notify>,
    turn_done: Arc<AtomicBool>,
    active_admission_id: Arc<Mutex<Option<String>>>,
    bridge_lost: Arc<AtomicBool>,
    last_error: Arc<Mutex<Option<String>>>,
    effective_config: EffectiveConfigSummary,
    #[allow(dead_code)]
    request: AdapterPrepareRequest,
}

/// Approved role Skill pre-installed into isolated `HERMES_HOME/skills/<name>/SKILL.md`
/// before controlled-point baseline capture (C1 §3 item 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedHermesSkill {
    pub name: String,
    pub skill_md: String,
}

/// Protected paths inside `HERMES_HOME` that ordinary `file` / `terminal` tools must never write.
pub fn hermes_protected_write_roots(hermes_home: &Path) -> Vec<PathBuf> {
    vec![
        hermes_home.join("skills"),
        hermes_home.join("config.yaml"),
        hermes_home.join("plugins"),
        hermes_home.join("hooks"),
        hermes_home.join("memories"),
        hermes_home.join("SOUL.md"),
    ]
}

/// Hermes Gateway adapter (C1 Assessment §3 baseline, §7 G-1/G-2/G-3, 01 §8, 03 §2, 06 §6.4).
pub struct HermesAdapter {
    env_runtime: Arc<LocalEnvRuntime>,
    supervisor: Arc<LocalRunSupervisor>,
    recheck_monitor: Arc<ControlledPointMonitor>,
    model_broker: Option<Arc<dyn ModelBroker>>,
    tool_broker: Option<Arc<ToolBrokerService>>,
    egress_proxy: Option<Arc<EgressProxyService>>,
    approval_service: Option<Arc<ApprovalService>>,
    managed_git: Option<Arc<ManagedGitService>>,
    runs: Arc<Mutex<BTreeMap<String, ActiveHermesRun>>>,
    approved_skills_by_run: Arc<Mutex<BTreeMap<String, Vec<ApprovedHermesSkill>>>>,
    default_binary: PathBuf,
    bundled_python_binary: Option<PathBuf>,
    gateway_args: Vec<String>,
    allow_kanban_dispatch_for_test: bool,
    turn_idle_timeout: Duration,
    turn_max_timeout: Option<Duration>,
}

impl HermesAdapter {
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
            approved_skills_by_run: Arc::new(Mutex::new(BTreeMap::new())),
            default_binary: PathBuf::from("hermes"),
            bundled_python_binary: None,
            gateway_args: vec!["gateway".into(), "run".into()],
            allow_kanban_dispatch_for_test: false,
            turn_idle_timeout: DEFAULT_HERMES_IDLE_TIMEOUT,
            turn_max_timeout: Some(DEFAULT_HERMES_MAX_TURN_TIMEOUT),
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

    async fn stop_all_for_run(&self, run_id: &str) -> Result<(), AdapterError> {
        if let Some(tb) = &self.tool_broker {
            tb.stop_run(run_id);
        }
        if let Some(ep) = &self.egress_proxy {
            ep.stop_run_proxy(run_id);
        }
        revoke_and_stop(&self.model_broker, &self.supervisor, run_id).await
    }

    pub fn with_binary(mut self, binary: impl Into<PathBuf>) -> Self {
        self.default_binary = binary.into();
        self
    }

    pub fn with_bundled_python_binary(mut self, python_binary: Option<PathBuf>) -> Self {
        self.bundled_python_binary = python_binary;
        self
    }

    pub fn with_gateway_args(mut self, args: Vec<String>) -> Self {
        self.gateway_args = args;
        self
    }

    /// Configures idle (no-event / no-active-inference) timeout and optional per-mode max
    /// turn duration cap for `send_prompt` (P1-52).
    pub fn with_turn_timeouts(
        mut self,
        idle_timeout: Duration,
        max_turn_timeout: Option<Duration>,
    ) -> Self {
        self.turn_idle_timeout = idle_timeout;
        self.turn_max_timeout = max_turn_timeout;
        self
    }

    /// Registers approved role skills for `run_id` so they are materialized into
    /// `HERMES_HOME/skills/<name>/SKILL.md` prior to baseline capture (C1 §3).
    pub fn set_run_approved_skills(&self, run_id: &str, skills: Vec<ApprovedHermesSkill>) {
        if let Ok(mut guard) = self.approved_skills_by_run.lock() {
            guard.insert(run_id.to_string(), skills);
        }
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn with_kanban_dispatch_for_test(mut self, allow: bool) -> Self {
        self.allow_kanban_dispatch_for_test = allow;
        self
    }

    /// Generates Hermes `config.yaml` (JSON-formatted YAML) adhering strictly to
    /// C1 Assessment §3 baseline + G-2 `auxiliary.title_generation.enabled = false`.
    pub fn render_managed_config_yaml(req: &AdapterPrepareRequest) -> Value {
        Self::render_managed_config_yaml_with_hosted(req, false)
    }

    pub fn render_managed_config_yaml_with_hosted(
        req: &AdapterPrepareRequest,
        hosted_manual: bool,
    ) -> Value {
        let approval_mode = if hosted_manual {
            "manual"
        } else {
            match req.approval_policy {
                ApprovalPolicy::Never => "off",
                ApprovalPolicy::Untrusted | ApprovalPolicy::OnRequest => "manual",
            }
        };

        let mut mcp_servers = serde_json::Map::new();
        for mcp in &req.mcp_servers {
            mcp_servers.insert(
                mcp.name.clone(),
                json!({
                    "command": mcp.command,
                    "args": mcp.args,
                    // C1 §3 item 8: lazy=false, no idle_timeout_seconds or lifetime eviction.
                    "lazy": false,
                }),
            );
        }

        let mut cli_toolsets = vec!["file"];
        if req.allow_shell {
            cli_toolsets.push("terminal");
        }

        let mut root = json!({
            "model": {
                "default": req.model_catalog_id,
                "provider": "custom:rj_broker",
                "context_length": 131072,
            },
            "providers": {
                "rj_broker": {
                    "base_url": req.broker_base_url,
                    "key_env": "RJ_BROKER_TOKEN",
                    "api_mode": "chat_completions",
                    "models": [req.model_catalog_id],
                    "context_length": 131072,
                }
            },
            "display": { "streaming": true },
            "terminal": { "backend": "local", "cwd": req.cwd },
            "memory": {
                "memory_enabled": false,
                "user_profile_enabled": false,
                "nudge_interval": 0,
                "provider": "",
            },
            "skills": {
                "project_discovery": false,
                "external_dirs": [],
                "trusted_project_dirs": [],
            },
            "curator": { "enabled": false },
            "approvals": { "mode": approval_mode },
            "updates": { "check": false },
            "plugins": { "auto_update_check_hours": 0 },
            "security": { "allow_lazy_installs": false },
            // C1 §3 item 7: disable model_catalog external refresh.
            "model_catalog": { "enabled": false },
            // G-2: disable post-interrupt / sidecar title_generation auxiliary request.
            "auxiliary": {
                "title_generation": { "enabled": false }
            },
            "compression": { "enabled": false },
            "checkpoints": { "enabled": false },
            "kanban": {
                "dispatch_in_gateway": false,
                "notify_in_gateway": false,
            },
            // C1 §3 item 8: direct tool enumeration so ToolBroker can verify all tools.
            "tools": {
                "tool_search": { "enabled": "off" }
            },
            "platform_toolsets": { "cli": cli_toolsets },
            "agent": { "max_turns": 12 },
        });

        if !mcp_servers.is_empty() {
            if let Some(obj) = root.as_object_mut() {
                obj.insert("mcp_servers".to_string(), Value::Object(mcp_servers));
            }
        }

        root
    }

    async fn rpc_call(
        ws_out_tx: &mpsc::UnboundedSender<String>,
        next_rpc_id: &AtomicU64,
        pending_rpc: &PendingRpcMap,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, AdapterError> {
        let id = next_rpc_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        pending_rpc
            .lock()
            .map_err(|_| AdapterError::ProtocolError("pending_rpc lock poisoned".into()))?
            .insert(id, tx);

        let frame = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        ws_out_tx
            .send(frame.to_string())
            .map_err(|_| AdapterError::ProtocolError("hermes gateway ws channel closed".into()))?;

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(AdapterError::ProtocolError(format!(
                "hermes rpc response channel dropped for {method}"
            ))),
            Err(_) => {
                if let Ok(mut map) = pending_rpc.lock() {
                    map.remove(&id);
                }
                Err(AdapterError::Timeout(format!(
                    "hermes gateway rpc {method} timed out"
                )))
            }
        }
    }

    /// Submits a prompt to the active Hermes Gateway session via `prompt.submit`,
    /// enforcing pre-inference controlled-point recheck and G-1 bridge-loss guard.
    pub async fn send_prompt(&self, run_id: &str, prompt: &str) -> Result<String, AdapterError> {
        let (
            session_id,
            ws_out_tx,
            next_rpc_id,
            pending_rpc,
            pending_approvals,
            active_tool_calls,
            activity_seq,
            collected_text,
            turn_notify,
            turn_done,
            active_admission_id,
            bridge_lost,
            last_error,
        ) = {
            let runs = self
                .runs
                .lock()
                .map_err(|_| AdapterError::ProtocolError("runs lock poisoned".into()))?;
            let run = runs
                .get(run_id)
                .ok_or_else(|| AdapterError::RunNotFound(run_id.to_string()))?;
            if run.bridge_lost.load(Ordering::SeqCst) {
                return Err(AdapterError::ConfigVerificationFailed(
                    "MCP bridge lost; Run terminated (G-1)".into(),
                ));
            }
            (
                run.session_id.clone(),
                run.ws_out_tx.clone(),
                run.next_rpc_id.clone(),
                run.pending_rpc.clone(),
                run.pending_approvals.clone(),
                run.active_tool_calls.clone(),
                run.activity_seq.clone(),
                run.collected_text.clone(),
                run.turn_notify.clone(),
                run.turn_done.clone(),
                run.active_admission_id.clone(),
                run.bridge_lost.clone(),
                run.last_error.clone(),
            )
        };

        // 03 §2 pre-inference controlled-point recheck.
        if let Err(e) = self
            .recheck_monitor
            .recheck(run_id, ControlledPointKind::PreInference)
        {
            let _ = revoke_and_stop(&self.model_broker, &self.supervisor, run_id).await;
            return Err(AdapterError::ControlledPointViolation(e.to_string()));
        }

        if let Ok(mut text_guard) = collected_text.lock() {
            text_guard.clear();
        }
        if let Ok(mut err_guard) = last_error.lock() {
            *err_guard = None;
        }
        if let Ok(mut aid_guard) = active_admission_id.lock() {
            *aid_guard = None;
        }
        if let Ok(mut tc_guard) = active_tool_calls.lock() {
            tc_guard.clear();
        }
        turn_done.store(false, Ordering::SeqCst);

        let ack = Self::rpc_call(
            &ws_out_tx,
            &next_rpc_id,
            &pending_rpc,
            "prompt.submit",
            json!({
                "session_id": session_id,
                "input_id": Uuid::new_v4().simple().to_string(),
                "text": prompt,
            }),
            Duration::from_secs(20),
        )
        .await?;

        let admission_id = ack
            .get("admission_id")
            .and_then(|v| v.as_str())
            .map(String::from);
        if let Ok(mut aid_guard) = active_admission_id.lock() {
            *aid_guard = admission_id;
        }

        let turn_started = tokio::time::Instant::now();
        let mut last_activity_at = turn_started;
        let mut last_seen_activity_seq = activity_seq.load(Ordering::SeqCst);
        while !turn_done.load(Ordering::SeqCst) {
            if bridge_lost.load(Ordering::SeqCst) {
                let _ = revoke_and_stop(&self.model_broker, &self.supervisor, run_id).await;
                return Err(AdapterError::ConfigVerificationFailed(
                    "MCP bridge lost; Run terminated (G-1)".into(),
                ));
            }
            if let Ok(err_guard) = last_error.lock() {
                if let Some(err) = err_guard.as_ref() {
                    return Err(AdapterError::ProtocolError(err.clone()));
                }
            }
            let now = tokio::time::Instant::now();
            let cur_seq = activity_seq.load(Ordering::SeqCst);
            if cur_seq != last_seen_activity_seq {
                last_seen_activity_seq = cur_seq;
                last_activity_at = now;
            }
            let has_active_inference = self
                .model_broker
                .as_ref()
                .is_some_and(|mb| mb.has_active_inference(run_id));
            let has_active_tool_call = active_tool_calls
                .lock()
                .map(|g| !g.is_empty())
                .unwrap_or(false);
            let has_pending_approval = pending_approvals
                .lock()
                .map(|g| !g.is_empty())
                .unwrap_or(false);
            if has_active_inference || has_active_tool_call || has_pending_approval {
                last_activity_at = now;
            }

            let idle_deadline = last_activity_at + self.turn_idle_timeout;
            let idle_remaining = idle_deadline.saturating_duration_since(now);
            if idle_remaining.is_zero() {
                return Err(AdapterError::Timeout(format!(
                    "no Hermes activity for {}s while waiting for message.complete",
                    self.turn_idle_timeout.as_secs()
                )));
            }

            let max_remaining = if let Some(max_cap) = self.turn_max_timeout {
                let max_deadline = turn_started + max_cap;
                let rem = max_deadline.saturating_duration_since(now);
                if rem.is_zero() {
                    return Err(AdapterError::Timeout(format!(
                        "Hermes turn exceeded max duration ({}s)",
                        max_cap.as_secs()
                    )));
                }
                rem
            } else {
                idle_remaining
            };

            let wait_for = idle_remaining
                .min(max_remaining)
                .min(Duration::from_millis(250));
            let _ = tokio::time::timeout(wait_for, turn_notify.notified()).await;
        }

        if bridge_lost.load(Ordering::SeqCst) {
            let _ = revoke_and_stop(&self.model_broker, &self.supervisor, run_id).await;
            return Err(AdapterError::ConfigVerificationFailed(
                "MCP bridge lost; Run terminated (G-1)".into(),
            ));
        }
        if let Ok(err_guard) = last_error.lock() {
            if let Some(err) = err_guard.as_ref() {
                return Err(AdapterError::ProtocolError(err.clone()));
            }
        }

        let text = collected_text.lock().map(|g| g.clone()).unwrap_or_default();
        Ok(text)
    }

    /// Submits `prompt.submit` without waiting for `message.complete` (for cancellation tests).
    pub async fn submit_prompt_async(
        &self,
        run_id: &str,
        prompt: &str,
    ) -> Result<String, AdapterError> {
        let (
            session_id,
            ws_out_tx,
            next_rpc_id,
            pending_rpc,
            turn_done,
            active_admission_id,
            bridge_lost,
            active_tool_calls,
        ) = {
            let runs = self
                .runs
                .lock()
                .map_err(|_| AdapterError::ProtocolError("runs lock poisoned".into()))?;
            let run = runs
                .get(run_id)
                .ok_or_else(|| AdapterError::RunNotFound(run_id.to_string()))?;
            (
                run.session_id.clone(),
                run.ws_out_tx.clone(),
                run.next_rpc_id.clone(),
                run.pending_rpc.clone(),
                run.turn_done.clone(),
                run.active_admission_id.clone(),
                run.bridge_lost.clone(),
                run.active_tool_calls.clone(),
            )
        };

        if bridge_lost.load(Ordering::SeqCst) {
            return Err(AdapterError::ConfigVerificationFailed(
                "MCP bridge lost; Run terminated (G-1)".into(),
            ));
        }

        if let Err(e) = self
            .recheck_monitor
            .recheck(run_id, ControlledPointKind::PreInference)
        {
            let _ = revoke_and_stop(&self.model_broker, &self.supervisor, run_id).await;
            return Err(AdapterError::ControlledPointViolation(e.to_string()));
        }

        if let Ok(mut aid_guard) = active_admission_id.lock() {
            *aid_guard = None;
        }
        if let Ok(mut tc_guard) = active_tool_calls.lock() {
            tc_guard.clear();
        }
        turn_done.store(false, Ordering::SeqCst);
        let ack = Self::rpc_call(
            &ws_out_tx,
            &next_rpc_id,
            &pending_rpc,
            "prompt.submit",
            json!({
                "session_id": session_id,
                "input_id": Uuid::new_v4().simple().to_string(),
                "text": prompt,
            }),
            Duration::from_secs(20),
        )
        .await?;

        let admission_id = ack
            .get("admission_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if let Ok(mut aid_guard) = active_admission_id.lock() {
            *aid_guard = Some(admission_id.clone());
        }
        Ok(admission_id)
    }

    /// G-1: Handles external/ToolBroker notification that an approved MCP bridge was lost
    /// or attempted unauthorized reconnection; immediately revokes ModelBroker & terminates Run.
    pub async fn handle_bridge_lost(&self, run_id: &str, reason: &str) -> Result<(), AdapterError> {
        {
            let runs = self
                .runs
                .lock()
                .map_err(|_| AdapterError::ProtocolError("runs lock poisoned".into()))?;
            if let Some(run) = runs.get(run_id) {
                run.bridge_lost.store(true, Ordering::SeqCst);
                if let Ok(mut err_guard) = run.last_error.lock() {
                    *err_guard = Some(format!("MCP bridge lost (G-1): {reason}"));
                }
                let _ = run.event_tx.send(make_agent_event(
                    &run.task_id,
                    run_id,
                    &run.agent_id,
                    &run.seq,
                    "mcp.bridge_lost",
                    json!({ "reason": reason }),
                ));
                run.turn_notify.notify_waiters();
            }
        }
        revoke_and_stop(&self.model_broker, &self.supervisor, run_id).await
    }
}

impl AgentAdapter for HermesAdapter {
    fn engine(&self) -> CliEngine {
        CliEngine::Hermes
    }

    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities {
            supports_resume: true,
            supports_structured_approval: true,
            supports_cancel: true,
        }
    }

    fn probe(&self) -> AdapterFuture<'_, ProbeInfo> {
        Box::pin(
            async move { probe_binary_version(&self.default_binary, CliEngine::Hermes, "hermes") },
        )
    }

    fn prepare(&self, mut req: AdapterPrepareRequest) -> AdapterFuture<'_, PreparedRun> {
        Box::pin(async move {
            let layout = self
                .env_runtime
                .prepare_run_layout(CliKind::Hermes, &req.run_id, None)?;

            fs::create_dir_all(&layout.hermes_home)?;
            let empty_skills = layout.run_home.join("empty-skills");
            fs::create_dir_all(&empty_skills)?;

            let mut extra_env = BTreeMap::new();
            extra_env.insert("RJ_BROKER_TOKEN".into(), req.broker_run_secret.clone());
            extra_env.insert("HERMES_CWD".into(), req.cwd.to_string_lossy().into_owned());
            extra_env.insert(
                "TERMINAL_CWD".into(),
                req.cwd.to_string_lossy().into_owned(),
            );
            extra_env.insert("HERMES_ENABLE_PROJECT_PLUGINS".into(), "0".into());
            extra_env.insert("HERMES_DISABLE_LAZY_INSTALLS".into(), "1".into());
            extra_env.insert("HERMES_IGNORE_RULES".into(), "1".into());
            extra_env.insert(
                "HERMES_EPHEMERAL_SYSTEM_PROMPT".into(),
                req.managed_instructions.clone(),
            );
            extra_env.insert(
                "HERMES_BUNDLED_SKILLS".into(),
                empty_skills.to_string_lossy().into_owned(),
            );
            if !self.allow_kanban_dispatch_for_test {
                extra_env.insert("HERMES_KANBAN_DISPATCH_IN_GATEWAY".into(), "0".into());
            }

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
            if let Some(ref bundled_py) = self.bundled_python_binary {
                if let Some(parent) = bundled_py.parent() {
                    if !parent.as_os_str().is_empty()
                        && !bundled_bin_dirs.contains(&parent.to_path_buf())
                    {
                        bundled_bin_dirs.push(parent.to_path_buf());
                    }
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
                let _ = self.env_runtime.cleanup_run(&layout, true);
                return Err(e);
            }

            let config_path = layout.hermes_home.join("config.yaml");
            let hosted_manual = self
                .approval_service
                .as_ref()
                .is_some_and(|svc| svc.run_registration(&req.run_id).is_ok());
            let mut config_val = Self::render_managed_config_yaml_with_hosted(&req, hosted_manual);
            if self.allow_kanban_dispatch_for_test {
                if let Some(kanban) = config_val.get_mut("kanban").and_then(|v| v.as_object_mut()) {
                    kanban.insert("dispatch_in_gateway".to_string(), json!(true));
                }
            }
            let config_str = serde_json::to_string_pretty(&config_val).map_err(|e| {
                AdapterError::ProtocolError(format!("failed to serialize hermes config: {e}"))
            })?;
            fs::write(&config_path, format!("{config_str}\n"))?;

            // Pre-create monitored empty directories & SOUL.md so Hermes startup seeding does not
            // create new entries at baseline while any Run-time mutation remains monitored.
            // Note: Hermes v0.23.4 (8fc03744) `gateway run` always starts `InProcessCronScheduler`
            // (no config switch to disable cron), so `cron/` is pre-created and `cron/jobs.json`
            // + job definitions/scripts remain monitored while only scheduler locks/heartbeat/
            // executions.db/output are excluded (P1-05).
            fs::create_dir_all(layout.hermes_home.join("skills"))?;
            let approved_skills = self
                .approved_skills_by_run
                .lock()
                .ok()
                .and_then(|mut g| g.remove(&req.run_id))
                .unwrap_or_default();
            for skill in approved_skills {
                let sanitized = skill
                    .name
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                            c
                        } else {
                            '-'
                        }
                    })
                    .collect::<String>();
                if !sanitized.is_empty() {
                    let skill_dir = layout.hermes_home.join("skills").join(sanitized);
                    fs::create_dir_all(&skill_dir)?;
                    fs::write(skill_dir.join("SKILL.md"), skill.skill_md)?;
                }
            }
            fs::create_dir_all(layout.hermes_home.join("plugins"))?;
            fs::create_dir_all(layout.hermes_home.join("hooks"))?;
            fs::create_dir_all(layout.hermes_home.join("memories"))?;
            fs::create_dir_all(layout.hermes_home.join("cron"))?;
            fs::create_dir_all(layout.hermes_home.join("gateway"))?;
            let soul_path = layout.hermes_home.join("SOUL.md");
            if !soul_path.exists() {
                fs::write(&soul_path, "")?;
            }
            let allowlist = hermes_runtime_allowlist(&layout.hermes_home);

            let recheck_scope =
                build_recheck_scope(&req, &layout, Some(layout.hermes_home.clone()), allowlist);
            self.recheck_monitor
                .capture_baseline(&req.run_id, recheck_scope.clone())?;

            // P2-69: Wire `$HERMES_HOME` protected directories (`skills`, `config.yaml`, `plugins`,
            // `hooks`, `memories`, `SOUL.md`) into `ApprovalService::RunRoleGuards` once `HERMES_HOME`
            // is materialized. (`ControlledPointMonitor` remains primary; string checks are defense-in-depth.)
            if let Some(approval) = &self.approval_service {
                let _ = approval.extend_run_forbidden_write_roots(
                    &req.run_id,
                    hermes_protected_write_roots(&layout.hermes_home),
                );
            }

            Ok(PreparedRun {
                request: req,
                layout,
                isolated_env,
                recheck_scope,
                config_path,
                instructions_path: None,
            })
        })
    }

    fn start(&self, prepared: PreparedRun) -> AdapterFuture<'_, EffectiveConfigSummary> {
        Box::pin(async move {
            let req = &prepared.request;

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
            cmd.args(&self.gateway_args)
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

            let (event_tx, _) = broadcast::channel(256);
            let seq = Arc::new(AtomicU64::new(1));
            let turn_notify = Arc::new(Notify::new());
            let bridge_lost = Arc::new(AtomicBool::new(false));
            let last_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

            if let Some(tb) = &self.tool_broker {
                if !req.mcp_servers.is_empty() {
                    let bl_c = bridge_lost.clone();
                    let err_c = last_error.clone();
                    let ev_c = event_tx.clone();
                    let notify_c = turn_notify.clone();
                    let seq_c = seq.clone();
                    let mb_c = self.model_broker.clone();
                    let sup_c = self.supervisor.clone();
                    let task_c = req.task_id.clone();
                    let agent_c = req.agent_id.clone();

                    let hook: BridgeLostHook = Arc::new(move |rid, _slot, reason| {
                        let bl = bl_c.clone();
                        let err = err_c.clone();
                        let ev = ev_c.clone();
                        let notify = notify_c.clone();
                        let seq = seq_c.clone();
                        let mb = mb_c.clone();
                        let sup = sup_c.clone();
                        let tid = task_c.clone();
                        let aid = agent_c.clone();
                        Box::pin(async move {
                            bl.store(true, Ordering::SeqCst);
                            if let Ok(mut g) = err.lock() {
                                *g = Some(format!("MCP bridge lost (G-1): {reason}"));
                            }
                            let _ = ev.send(make_agent_event(
                                &tid,
                                &rid,
                                &aid,
                                &seq,
                                "mcp.bridge_lost",
                                json!({ "reason": reason }),
                            ));
                            notify.notify_waiters();
                            let _ = revoke_and_stop(&mb, &sup, &rid).await;
                        })
                    });

                    if let Err(e) = tb.activate_run(
                        &req.run_id,
                        self.supervisor.clone(),
                        self.model_broker.clone(),
                        Some(hook),
                    ) {
                        let _ = self.stop_all_for_run(&req.run_id).await;
                        return Err(e.into());
                    }
                }
            }

            let captured_stderr = Arc::new(Mutex::new(String::new()));
            if let Ok((_, stdout_opt, stderr_opt)) = self.supervisor.take_stdio(&req.run_id) {
                if let Some(stdout) = stdout_opt {
                    std::thread::spawn(move || {
                        use std::io::{BufRead, BufReader};
                        let reader = BufReader::new(stdout);
                        for _ in reader.lines() {}
                    });
                }
                if let Some(stderr) = stderr_opt {
                    let cap_c = captured_stderr.clone();
                    std::thread::spawn(move || {
                        use std::io::{BufRead, BufReader};
                        let reader = BufReader::new(stderr);
                        for line in reader.lines().map_while(Result::ok) {
                            if let Ok(mut g) = cap_c.lock() {
                                if g.len() < 4096 {
                                    g.push_str(&line);
                                    g.push('\n');
                                }
                            }
                        }
                    });
                }
            }

            // Discover Gateway endpoint from HERMES_HOME control socket or gateway_state.json.
            let (ws_url, ticket) = match discover_gateway_ws(&prepared.layout.hermes_home).await {
                Ok(res) => res,
                Err(e) => {
                    let stderr_tail = captured_stderr
                        .lock()
                        .map(|g| g.clone())
                        .unwrap_or_default();
                    let _ = self.stop_all_for_run(&req.run_id).await;
                    return Err(AdapterError::Timeout(format!("{e}; stderr={stderr_tail}")));
                }
            };

            if !self.allow_kanban_dispatch_for_test {
                if let Err(e) = verify_hermes_kanban_disabled(
                    &prepared.layout.hermes_home,
                    &prepared.isolated_env,
                )
                .await
                {
                    let _ = self.stop_all_for_run(&req.run_id).await;
                    return Err(e);
                }
            }

            let mut ws_req = match ws_url.into_client_request() {
                Ok(r) => r,
                Err(e) => {
                    let _ = self.stop_all_for_run(&req.run_id).await;
                    return Err(AdapterError::ProtocolError(format!("invalid ws url: {e}")));
                }
            };
            if let Some(t) = ticket {
                let subprotocol_header =
                    format!("{GATEWAY_WS_PROTOCOL}, {GATEWAY_WS_TICKET_PREFIX}{t}");
                if let Ok(val) = HeaderValue::from_str(&subprotocol_header) {
                    ws_req.headers_mut().insert("Sec-WebSocket-Protocol", val);
                }
            }

            let (ws_stream, _) = match tokio_tungstenite::connect_async(ws_req).await {
                Ok(res) => res,
                Err(e) => {
                    let _ = self.stop_all_for_run(&req.run_id).await;
                    return Err(AdapterError::ProtocolError(format!(
                        "ws connect failed: {e}"
                    )));
                }
            };

            let (mut ws_write, mut ws_read) = ws_stream.split();
            let (ws_out_tx, mut ws_out_rx) = mpsc::unbounded_channel::<String>();

            tokio::spawn(async move {
                while let Some(msg) = ws_out_rx.recv().await {
                    if ws_write.send(Message::Text(msg)).await.is_err() {
                        break;
                    }
                }
            });

            let next_rpc_id = Arc::new(AtomicU64::new(1));
            let pending_rpc: PendingRpcMap = Arc::new(Mutex::new(BTreeMap::new()));
            let pending_approvals: Arc<Mutex<BTreeMap<String, (Value, PendingApprovalMeta)>>> =
                Arc::new(Mutex::new(BTreeMap::new()));
            let active_tool_calls: Arc<Mutex<BTreeSet<String>>> =
                Arc::new(Mutex::new(BTreeSet::new()));
            let events_count = Arc::new(AtomicU64::new(0));
            let activity_seq = Arc::new(AtomicU64::new(0));
            let collected_text = Arc::new(Mutex::new(String::new()));
            let turn_done = Arc::new(AtomicBool::new(false));
            let active_admission_id: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
            let execution_generation = Arc::new(AtomicU64::new(0));
            let shared_session_id: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

            // Spawn WS reader loop.
            {
                let pending_rpc_c = pending_rpc.clone();
                let pending_approvals_c = pending_approvals.clone();
                let active_tool_calls_c = active_tool_calls.clone();
                let event_tx_c = event_tx.clone();
                let seq_c = seq.clone();
                let events_count_c = events_count.clone();
                let activity_seq_c = activity_seq.clone();
                let collected_text_c = collected_text.clone();
                let turn_notify_c = turn_notify.clone();
                let turn_done_c = turn_done.clone();
                let active_aid_c = active_admission_id.clone();
                let bridge_lost_c = bridge_lost.clone();
                let last_error_c = last_error.clone();
                let exec_gen_c = execution_generation.clone();
                let shared_sid_c = shared_session_id.clone();
                let ws_out_tx_c = ws_out_tx.clone();
                let next_rpc_id_c = next_rpc_id.clone();
                let task_id_c = req.task_id.clone();
                let run_id_c = req.run_id.clone();
                let agent_id_c = req.agent_id.clone();
                let model_broker_c = self.model_broker.clone();
                let supervisor_c = self.supervisor.clone();
                let approval_c = self.approval_service.clone();

                tokio::spawn(async move {
                    while let Some(Ok(frame)) = ws_read.next().await {
                        let Message::Text(txt) = frame else {
                            continue;
                        };
                        let Ok(msg) = serde_json::from_str::<Value>(&txt) else {
                            continue;
                        };
                        activity_seq_c.fetch_add(1, Ordering::SeqCst);

                        // 1. JSON-RPC response
                        if msg.get("method").is_none() {
                            if let Some(id_val) = msg.get("id").and_then(|v| v.as_u64()) {
                                if let Ok(mut map) = pending_rpc_c.lock() {
                                    if let Some(tx) = map.remove(&id_val) {
                                        if let Some(err) = msg.get("error") {
                                            let _ = tx.send(Err(AdapterError::ProtocolError(
                                                err.to_string(),
                                            )));
                                        } else {
                                            let _ = tx.send(Ok(msg
                                                .get("result")
                                                .cloned()
                                                .unwrap_or(Value::Null)));
                                        }
                                    }
                                }
                            }
                            continue;
                        }

                        // 2. Gateway event notification
                        let mut params = msg.get("params").cloned().unwrap_or(Value::Null);
                        let mut ev_type = params
                            .get("type")
                            .and_then(|v| v.as_str())
                            .or_else(|| msg.get("method").and_then(|v| v.as_str()))
                            .unwrap_or("hermes.event")
                            .to_string();
                        let payload = params.get("payload").cloned().unwrap_or(Value::Null);
                        events_count_c.fetch_add(1, Ordering::SeqCst);

                        if let Some(gen_val) =
                            params.get("execution_generation").and_then(|v| v.as_u64())
                        {
                            exec_gen_c.store(gen_val, Ordering::SeqCst);
                        }

                        match ev_type.as_str() {
                            "message.delta" => {
                                if let Some(delta) = payload
                                    .get("delta")
                                    .and_then(|v| v.as_str())
                                    .or_else(|| payload.get("text").and_then(|v| v.as_str()))
                                {
                                    if let Ok(mut text_guard) = collected_text_c.lock() {
                                        text_guard.push_str(delta);
                                    }
                                }
                            }
                            "tool.started" | "tool.start" => {
                                let call_id = payload
                                    .get("tool_call_id")
                                    .or_else(|| payload.get("call_id"))
                                    .or_else(|| params.get("tool_call_id"))
                                    .or_else(|| params.get("call_id"))
                                    .and_then(|v| v.as_str())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_string);
                                if let Ok(mut tc_guard) = active_tool_calls_c.lock() {
                                    let key = call_id.unwrap_or_else(|| {
                                        format!("__anon_{}", tc_guard.len() + 1)
                                    });
                                    tc_guard.insert(key);
                                }
                            }
                            "tool.completed" | "tool.complete" | "tool.failed" => {
                                let call_id = payload
                                    .get("tool_call_id")
                                    .or_else(|| payload.get("call_id"))
                                    .or_else(|| params.get("tool_call_id"))
                                    .or_else(|| params.get("call_id"))
                                    .and_then(|v| v.as_str())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_string);
                                if let Ok(mut tc_guard) = active_tool_calls_c.lock() {
                                    if let Some(id) = call_id {
                                        tc_guard.remove(&id);
                                    } else if let Some(anon) =
                                        tc_guard.iter().find(|k| k.starts_with("__anon_")).cloned()
                                    {
                                        tc_guard.remove(&anon);
                                    }
                                }
                            }
                            "approval.settled" => {
                                if let Some(pid) = payload
                                    .get("prompt_id")
                                    .or_else(|| params.get("prompt_id"))
                                    .and_then(|v| v.as_str())
                                {
                                    if let Ok(mut map) = pending_approvals_c.lock() {
                                        map.remove(pid);
                                    }
                                }
                            }
                            "message.complete" => {
                                let msg_aid =
                                    params.get("admission_id").and_then(|v| v.as_str()).or_else(
                                        || payload.get("admission_id").and_then(|v| v.as_str()),
                                    );
                                let expected_aid = active_aid_c.lock().ok().and_then(|g| g.clone());
                                if expected_aid.is_none() || msg_aid == expected_aid.as_deref() {
                                    if let Ok(mut tc_guard) = active_tool_calls_c.lock() {
                                        tc_guard.clear();
                                    }
                                    if let Some(text) = payload.get("text").and_then(|v| v.as_str())
                                    {
                                        if let Ok(mut text_guard) = collected_text_c.lock() {
                                            if text_guard.is_empty() {
                                                text_guard.push_str(text);
                                            }
                                        }
                                    }
                                    turn_done_c.store(true, Ordering::SeqCst);
                                    turn_notify_c.notify_waiters();
                                }
                            }
                            "approval.request" => {
                                if let Some(pid) = payload
                                    .get("prompt_id")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string)
                                {
                                    let action = parse_hermes_approval_action(&params);
                                    match arbitrate_cli_approval_callback(
                                        approval_c.as_ref(),
                                        &run_id_c,
                                        &action,
                                    ) {
                                        HostedCallbackOutcome::AutoAccept { eval } => {
                                            let sid = params
                                                .get("session_id")
                                                .and_then(|v| v.as_str())
                                                .map(str::to_string)
                                                .or_else(|| {
                                                    shared_sid_c.lock().ok().and_then(|g| g.clone())
                                                })
                                                .unwrap_or_default();
                                            let gen_val = payload
                                                .get("execution_generation")
                                                .and_then(|v| v.as_u64())
                                                .unwrap_or_else(|| {
                                                    exec_gen_c.load(Ordering::SeqCst)
                                                });
                                            let tx_r = ws_out_tx_c.clone();
                                            let id_r = next_rpc_id_c.clone();
                                            let pend_r = pending_rpc_c.clone();
                                            let pid_c = pid.clone();
                                            tokio::spawn(async move {
                                                let _ = Self::rpc_call(
                                                    &tx_r,
                                                    &id_r,
                                                    &pend_r,
                                                    "approval.respond",
                                                    json!({
                                                        "session_id": sid,
                                                        "execution_generation": gen_val,
                                                        "prompt_id": pid_c,
                                                        "choice": "once",
                                                    }),
                                                    Duration::from_secs(10),
                                                )
                                                .await;
                                            });
                                            ev_type = "approval_auto_approved".to_string();
                                            params = json!({
                                                "request_id": pid,
                                                "raw": params,
                                                "rj_approval": approval_eval_payload(Some(&eval), None),
                                            });
                                        }
                                        HostedCallbackOutcome::AutoDecline { eval } => {
                                            let sid = params
                                                .get("session_id")
                                                .and_then(|v| v.as_str())
                                                .map(str::to_string)
                                                .or_else(|| {
                                                    shared_sid_c.lock().ok().and_then(|g| g.clone())
                                                })
                                                .unwrap_or_default();
                                            let gen_val = payload
                                                .get("execution_generation")
                                                .and_then(|v| v.as_u64())
                                                .unwrap_or_else(|| {
                                                    exec_gen_c.load(Ordering::SeqCst)
                                                });
                                            let tx_r = ws_out_tx_c.clone();
                                            let id_r = next_rpc_id_c.clone();
                                            let pend_r = pending_rpc_c.clone();
                                            let pid_c = pid.clone();
                                            tokio::spawn(async move {
                                                let _ = Self::rpc_call(
                                                    &tx_r,
                                                    &id_r,
                                                    &pend_r,
                                                    "approval.respond",
                                                    json!({
                                                        "session_id": sid,
                                                        "execution_generation": gen_val,
                                                        "prompt_id": pid_c,
                                                        "choice": "deny",
                                                    }),
                                                    Duration::from_secs(10),
                                                )
                                                .await;
                                            });
                                            ev_type = "approval_auto_denied".to_string();
                                            params = json!({
                                                "request_id": pid,
                                                "raw": params,
                                                "rj_approval": approval_eval_payload(Some(&eval), None),
                                            });
                                        }
                                        HostedCallbackOutcome::RestartRequired { reason } => {
                                            ev_type = "approval_restart_required".to_string();
                                            params = json!({ "request_id": pid, "reason": reason });
                                        }
                                        HostedCallbackOutcome::PromptHuman {
                                            eval,
                                            confirmation_id,
                                        } => {
                                            let meta = PendingApprovalMeta {
                                                confirmation_id: confirmation_id.clone(),
                                                action: Some(action),
                                            };
                                            if let Ok(mut map) = pending_approvals_c.lock() {
                                                map.insert(pid, (params.clone(), meta));
                                            }
                                            if let Some(p_obj) = params.as_object_mut() {
                                                if eval.is_some() {
                                                    p_obj.insert(
                                                        "rj_approval".to_string(),
                                                        approval_eval_payload(
                                                            eval.as_ref(),
                                                            confirmation_id.as_deref(),
                                                        ),
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            "mcp.bridge_lost" | "mcp.reconnected" | "tool.bridge_lost" => {
                                // G-1: Hermes MCP bridge lost or attempted auto-reconnect -> terminate Run.
                                bridge_lost_c.store(true, Ordering::SeqCst);
                                if let Ok(mut err_guard) = last_error_c.lock() {
                                    *err_guard = Some(format!("MCP bridge event {ev_type} (G-1)"));
                                }
                                let _ = revoke_and_stop(&model_broker_c, &supervisor_c, &run_id_c)
                                    .await;
                                turn_notify_c.notify_waiters();
                            }
                            _ => {}
                        }

                        let _ = event_tx_c.send(make_agent_event(
                            &task_id_c,
                            &run_id_c,
                            &agent_id_c,
                            &seq_c,
                            ev_type,
                            params,
                        ));
                        turn_notify_c.notify_waiters();
                    }
                });
            }

            // Build toolsets: never include "skills" or "memory" (C1 §3).
            let mut toolsets = vec!["file".to_string()];
            if req.allow_shell {
                toolsets.push("terminal".to_string());
            }
            for mcp in &req.mcp_servers {
                toolsets.push(format!("mcp-{}", mcp.name));
            }

            // C1 §3 item 6: session.create MUST pass BOTH ignore_rules=true AND
            // client_env.HERMES_EPHEMERAL_SYSTEM_PROMPT.
            let create_res = match Self::rpc_call(
                &ws_out_tx,
                &next_rpc_id,
                &pending_rpc,
                "session.create",
                json!({
                    "request_id": Uuid::new_v4().simple().to_string(),
                    "source": "cli",
                    "cwd": req.cwd,
                    "toolsets": toolsets,
                    "ignore_rules": true,
                    "client_env": {
                        "HERMES_EPHEMERAL_SYSTEM_PROMPT": req.managed_instructions,
                    }
                }),
                Duration::from_secs(20),
            )
            .await
            {
                Ok(res) => res,
                Err(e) => {
                    let _ =
                        revoke_and_stop(&self.model_broker, &self.supervisor, &req.run_id).await;
                    return Err(e);
                }
            };

            let Some(session_id) = create_res
                .get("stored_session_id")
                .and_then(|v| v.as_str())
                .map(str::to_string)
            else {
                let _ = revoke_and_stop(&self.model_broker, &self.supervisor, &req.run_id).await;
                return Err(AdapterError::ProtocolError(
                    "missing stored_session_id in session.create".into(),
                ));
            };
            if let Some(gen_val) = create_res
                .get("execution_generation")
                .and_then(|v| v.as_u64())
            {
                execution_generation.store(gen_val, Ordering::SeqCst);
            }
            if let Ok(mut g) = shared_session_id.lock() {
                *g = Some(session_id.clone());
            }

            let effective_config = EffectiveConfigSummary {
                model: Some(req.model_catalog_id.clone()),
                approval_policy: Some(req.approval_policy.as_codex_str().to_string()),
                sandbox: Some(req.sandbox_mode.as_codex_str().to_string()),
                mcp_servers: req.mcp_servers.iter().map(|m| m.name.clone()).collect(),
                thread_id: Some(session_id.clone()),
            };

            let active = ActiveHermesRun {
                task_id: req.task_id.clone(),
                agent_id: req.agent_id.clone(),
                session_id,
                execution_generation,
                ws_out_tx,
                next_rpc_id,
                pending_rpc,
                pending_approvals,
                active_tool_calls,
                event_tx,
                seq,
                events_count,
                activity_seq,
                collected_text,
                turn_notify,
                turn_done,
                active_admission_id,
                bridge_lost: bridge_lost.clone(),
                last_error,
                effective_config: effective_config.clone(),
                request: req.clone(),
            };

            if let Some(tb) = &self.tool_broker {
                if req.mcp_servers.iter().any(|m| m.required) {
                    if let Err(e) =
                        wait_tool_broker_slots_handshaken(tb, &req.run_id, Duration::from_secs(30))
                            .await
                    {
                        let _ = self.stop_all_for_run(&req.run_id).await;
                        return Err(e);
                    }
                }
            }
            if bridge_lost.load(Ordering::SeqCst) {
                let _ = self.stop_all_for_run(&req.run_id).await;
                return Err(AdapterError::ConfigVerificationFailed(
                    "MCP bridge lost during startup (G-1)".into(),
                ));
            }

            self.runs
                .lock()
                .map_err(|_| AdapterError::ProtocolError("runs lock poisoned".into()))?
                .insert(req.run_id.clone(), active);

            Ok(effective_config)
        })
    }

    fn stream_events(&self, run_id: &str) -> Result<broadcast::Receiver<AgentEvent>, AdapterError> {
        let runs = self
            .runs
            .lock()
            .map_err(|_| AdapterError::ProtocolError("runs lock poisoned".into()))?;
        let run = runs
            .get(run_id)
            .ok_or_else(|| AdapterError::RunNotFound(run_id.to_string()))?;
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
            let (session_id, exec_gen, ws_out_tx, next_rpc_id, pending_rpc, meta) = {
                let runs = self
                    .runs
                    .lock()
                    .map_err(|_| AdapterError::ProtocolError("runs lock poisoned".into()))?;
                let run = runs
                    .get(&run_id)
                    .ok_or_else(|| AdapterError::RunNotFound(run_id.clone()))?;
                let removed = run
                    .pending_approvals
                    .lock()
                    .ok()
                    .and_then(|mut map| map.remove(&request_id));
                let gen_val = removed
                    .as_ref()
                    .and_then(|(p, _)| {
                        p.pointer("/payload/execution_generation")
                            .and_then(|v| v.as_u64())
                    })
                    .unwrap_or_else(|| run.execution_generation.load(Ordering::SeqCst));
                (
                    run.session_id.clone(),
                    gen_val,
                    run.ws_out_tx.clone(),
                    run.next_rpc_id.clone(),
                    run.pending_rpc.clone(),
                    removed.map(|(_, m)| m),
                )
            };

            finalize_human_approval_decision(
                self.approval_service.as_ref(),
                &run_id,
                meta,
                decision,
                "user",
            )?;

            let choice = match decision {
                ApprovalDecision::Accept => "once",
                ApprovalDecision::Decline => "deny",
            };
            Self::rpc_call(
                &ws_out_tx,
                &next_rpc_id,
                &pending_rpc,
                "approval.respond",
                json!({
                    "session_id": session_id,
                    "execution_generation": exec_gen,
                    "prompt_id": request_id,
                    "choice": choice,
                }),
                Duration::from_secs(10),
            )
            .await?;
            Ok(())
        })
    }

    fn cancel(&self, run_id: &str) -> AdapterFuture<'_, ()> {
        let run_id = run_id.to_string();
        Box::pin(async move {
            let interrupt_target = {
                let runs = self
                    .runs
                    .lock()
                    .map_err(|_| AdapterError::ProtocolError("runs lock poisoned".into()))?;
                runs.get(&run_id).map(|r| {
                    (
                        r.session_id.clone(),
                        r.execution_generation.load(Ordering::SeqCst),
                        r.ws_out_tx.clone(),
                        r.next_rpc_id.clone(),
                        r.pending_rpc.clone(),
                    )
                })
            };

            // G-2: Send session.interrupt AND immediately revoke Run in ModelBroker so any
            // post-interrupt additional inference is rejected.
            if let Some((session_id, exec_gen, ws_out_tx, next_rpc_id, pending_rpc)) =
                interrupt_target
            {
                let _ = Self::rpc_call(
                    &ws_out_tx,
                    &next_rpc_id,
                    &pending_rpc,
                    "session.interrupt",
                    json!({
                        "session_id": session_id,
                        "execution_generation": exec_gen,
                    }),
                    Duration::from_secs(3),
                )
                .await;
            }

            self.stop_all_for_run(&run_id).await
        })
    }

    fn recover(&self, run_id: &str) -> AdapterFuture<'_, EffectiveConfigSummary> {
        let run_id = run_id.to_string();
        Box::pin(async move {
            if let Err(e) = self
                .recheck_monitor
                .recheck(&run_id, ControlledPointKind::PreResumeOrRestart)
            {
                let _ = revoke_and_stop(&self.model_broker, &self.supervisor, &run_id).await;
                return Err(AdapterError::ControlledPointViolation(e.to_string()));
            }

            let (session_id, ws_out_tx, next_rpc_id, pending_rpc, effective_config, bridge_lost) = {
                let runs = self
                    .runs
                    .lock()
                    .map_err(|_| AdapterError::ProtocolError("runs lock poisoned".into()))?;
                let run = runs
                    .get(&run_id)
                    .ok_or_else(|| AdapterError::RunNotFound(run_id.clone()))?;
                (
                    run.session_id.clone(),
                    run.ws_out_tx.clone(),
                    run.next_rpc_id.clone(),
                    run.pending_rpc.clone(),
                    run.effective_config.clone(),
                    run.bridge_lost.load(Ordering::SeqCst),
                )
            };

            if bridge_lost {
                return Err(AdapterError::ConfigVerificationFailed(
                    "cannot recover Run after MCP bridge loss (G-1)".into(),
                ));
            }

            let res = Self::rpc_call(
                &ws_out_tx,
                &next_rpc_id,
                &pending_rpc,
                "session.resume",
                json!({ "session_id": session_id }),
                Duration::from_secs(15),
            )
            .await?;

            let resumed_id = res
                .get("stored_session_id")
                .and_then(|v| v.as_str())
                .unwrap_or(&session_id);
            if resumed_id != session_id {
                return Err(AdapterError::ConfigVerificationFailed(format!(
                    "session.resume id mismatch: expected {session_id}, got {resumed_id}"
                )));
            }

            Ok(effective_config)
        })
    }

    fn collect_artifacts(&self, run_id: &str) -> AdapterFuture<'_, CollectedArtifacts> {
        let run_id = run_id.to_string();
        Box::pin(async move {
            let runs = self
                .runs
                .lock()
                .map_err(|_| AdapterError::ProtocolError("runs lock poisoned".into()))?;
            let run = runs
                .get(&run_id)
                .ok_or_else(|| AdapterError::RunNotFound(run_id.to_string()))?;
            let final_text = run
                .collected_text
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            Ok(CollectedArtifacts {
                run_id,
                thread_id: Some(run.session_id.clone()),
                events_count: run.events_count.load(Ordering::SeqCst),
                final_text,
                effective_config: Some(run.effective_config.clone()),
            })
        })
    }
}

async fn discover_gateway_ws(hermes_home: &Path) -> Result<(String, Option<String>), AdapterError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    loop {
        // 1. Prefer real Hermes control socket (`gateway.sock` or `gateway.sock.path` pointer).
        if let Some((ws_url, ticket)) = discover_via_control_socket(hermes_home) {
            return Ok((ws_url, Some(ticket)));
        }

        // 2. Fallback for mock/legacy `gateway_state.json` or `gateway.pid`.
        for candidate in ["gateway_state.json", "gateway.pid"] {
            let path = hermes_home.join(candidate);
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                    if let Some(ws_url) = val.get("ws_url").and_then(|v| v.as_str()) {
                        let ticket = val.get("ticket").and_then(|v| v.as_str()).map(String::from);
                        return Ok((ws_url.to_string(), ticket));
                    }
                    if let Some(origin) = val.get("api_origin").and_then(|v| v.as_str()) {
                        let ws_origin = origin
                            .replace("https:", "wss:")
                            .replace("http:", "ws:")
                            .trim_end_matches('/')
                            .to_string();
                        let ws_url = format!("{ws_origin}/api/ws");
                        let ticket = mint_ticket_if_socket_exists(hermes_home);
                        return Ok((ws_url, ticket));
                    }
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(AdapterError::Timeout(
                "waiting for Hermes gateway control socket / gateway_state.json".into(),
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[cfg(unix)]
fn resolve_control_socket_path(hermes_home: &Path) -> Option<PathBuf> {
    let direct = hermes_home.join("gateway.sock");
    if direct.exists() {
        return Some(direct);
    }
    let pointer = hermes_home.join("gateway.sock.path");
    if let Ok(raw) = fs::read_to_string(&pointer) {
        let target = PathBuf::from(raw.trim());
        if target.is_absolute() && target.exists() {
            return Some(target);
        }
    }
    None
}

#[cfg(unix)]
fn control_rpc_call(sock_path: &Path, req: &Value) -> Option<Value> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(sock_path).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    writeln!(stream, "{req}").ok()?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let resp: Value = serde_json::from_str(&line).ok()?;
    if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        resp.get("result").cloned()
    } else {
        None
    }
}

fn discover_via_control_socket(hermes_home: &Path) -> Option<(String, String)> {
    #[cfg(unix)]
    {
        let sock_path = resolve_control_socket_path(hermes_home)?;
        let ident = control_rpc_call(
            &sock_path,
            &json!({
                "protocol": 1,
                "id": 1,
                "verb": "identify",
            }),
        )?;
        let state = ident.get("state").and_then(|v| v.as_str()).unwrap_or("");
        if state != "ready" {
            return None;
        }
        let api_origin = ident.get("api_origin").and_then(|v| v.as_str())?;
        let profile_id = ident
            .get("profile_id")
            .and_then(|v| v.as_str())
            .or_else(|| {
                ident
                    .pointer("/served_profiles/0/profile_id")
                    .and_then(|v| v.as_str())
            })
            .or_else(|| ident.get("hermes_home").and_then(|v| v.as_str()))?;
        let instance_id = ident.get("instance_id").and_then(|v| v.as_str())?;

        let grant = control_rpc_call(
            &sock_path,
            &json!({
                "protocol": 1,
                "id": 1,
                "verb": "session-ticket",
                "params": {
                    "profile_id": profile_id,
                    "instance_id": instance_id,
                    "purpose": "interactive",
                }
            }),
        )?;
        let ticket = grant.get("ticket").and_then(|v| v.as_str())?.to_string();
        let ws_origin = api_origin
            .replace("https:", "wss:")
            .replace("http:", "ws:")
            .trim_end_matches('/')
            .to_string();
        Some((format!("{ws_origin}/api/ws"), ticket))
    }
    #[cfg(not(unix))]
    {
        let _ = hermes_home;
        None
    }
}

fn mint_ticket_if_socket_exists(hermes_home: &Path) -> Option<String> {
    discover_via_control_socket(hermes_home).map(|(_, t)| t)
}

async fn verify_hermes_kanban_disabled(
    hermes_home: &Path,
    isolated_env: &BTreeMap<String, String>,
) -> Result<(), AdapterError> {
    if isolated_env
        .get("HERMES_KANBAN_DISPATCH_IN_GATEWAY")
        .map(String::as_str)
        != Some("0")
    {
        return Err(AdapterError::ConfigVerificationFailed(
            "HERMES_KANBAN_DISPATCH_IN_GATEWAY=0 missing from isolated env".into(),
        ));
    }

    let cfg_text = fs::read_to_string(hermes_home.join("config.yaml")).map_err(|e| {
        AdapterError::ConfigVerificationFailed(format!("failed to read config.yaml: {e}"))
    })?;
    let cfg_val: Value = serde_json::from_str(&cfg_text).map_err(|e| {
        AdapterError::ConfigVerificationFailed(format!("failed to parse config.yaml: {e}"))
    })?;
    let dispatch_flag = cfg_val
        .get("kanban")
        .and_then(|k| k.get("dispatch_in_gateway"))
        .and_then(|v| v.as_bool());
    if dispatch_flag != Some(false) {
        return Err(AdapterError::ConfigVerificationFailed(format!(
            "expected kanban.dispatch_in_gateway=false in config.yaml, got {dispatch_flag:?}"
        )));
    }

    if hermes_home.join("kanban/.dispatcher.lock").exists() {
        return Err(AdapterError::ConfigVerificationFailed(
            "hermes kanban dispatcher lock appeared despite dispatch_in_gateway=false".into(),
        ));
    }

    let gw_log = hermes_home.join("logs/gateway.log");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if let Ok(log_text) = fs::read_to_string(&gw_log) {
            if log_text.contains("kanban dispatcher: embedded in gateway")
                || log_text.contains("holding singleton dispatcher lock")
            {
                return Err(AdapterError::ConfigVerificationFailed(
                    "hermes gateway log reports kanban dispatcher is active".into(),
                ));
            }
            if log_text.contains("kanban dispatcher: disabled via") {
                break;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(AdapterError::ConfigVerificationFailed(
                "hermes gateway log missing or did not confirm kanban dispatcher is disabled"
                    .into(),
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    Ok(())
}
