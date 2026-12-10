use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use rj_approval::ApprovalService;
use rj_egress_proxy::EgressProxyService;
use rj_env_runtime::{
    build_isolated_env, CliKind, EnvBuildConfig, LocalEnvRuntime, ManagedCacheLayout,
};
use rj_managed_git::ManagedGitService;
use rj_model_broker::ModelBroker;
use rj_run_supervisor::{
    opencode_runtime_allowlist, ControlledPointKind, ControlledPointMonitor, LocalRunSupervisor,
};
use rj_tool_broker::{ArtifactProxyService, ToolBrokerService};
use serde_json::{json, Value};
use tokio::sync::{broadcast, Notify};

use crate::common::{
    allocate_loopback_port, approval_eval_payload, arbitrate_cli_approval_callback,
    build_managed_git_env_for_run, build_recheck_scope, finalize_human_approval_decision,
    make_agent_event, parse_opencode_approval_action, prepare_tool_broker_slots,
    probe_binary_version, resolve_binary_path, revoke_and_stop, wait_tool_broker_slots_handshaken,
    HostedCallbackOutcome, PendingApprovalMeta,
};
use crate::error::AdapterError;
use crate::types::{
    AdapterCapabilities, AdapterFuture, AdapterPrepareRequest, AgentAdapter, AgentEvent,
    ApprovalDecision, ApprovalPolicy, CliEngine, CollectedArtifacts, EffectiveConfigSummary,
    McpServerSpec, PreparedRun, ProbeInfo, SandboxMode,
};

const DISABLED_BUILTIN_AGENTS: [&str; 7] = [
    "build",
    "plan",
    "explore",
    "general",
    "title",
    "summary",
    "compaction",
];

struct ActiveOpenCodeRun {
    #[allow(dead_code)]
    task_id: String,
    #[allow(dead_code)]
    agent_id: String,
    base_url: String,
    session_id: String,
    http: reqwest::Client,
    event_tx: broadcast::Sender<AgentEvent>,
    #[allow(dead_code)]
    seq: Arc<AtomicU64>,
    collected_text: Arc<Mutex<String>>,
    idle_notify: Arc<Notify>,
    is_idle: Arc<AtomicBool>,
    last_error: Arc<Mutex<Option<String>>>,
    pending_approvals: Arc<Mutex<BTreeMap<String, (Value, PendingApprovalMeta)>>>,
    events_count: Arc<AtomicU64>,
    effective_config: EffectiveConfigSummary,
    request: AdapterPrepareRequest,
    first_prompt_submitted: bool,
}

/// OpenCode `serve` adapter (C1 Assessment §3 baseline, 01 §8, 03 §2, 06 §6.4).
pub struct OpenCodeAdapter {
    env_runtime: Arc<LocalEnvRuntime>,
    supervisor: Arc<LocalRunSupervisor>,
    recheck_monitor: Arc<ControlledPointMonitor>,
    model_broker: Option<Arc<dyn ModelBroker>>,
    tool_broker: Option<Arc<ToolBrokerService>>,
    egress_proxy: Option<Arc<EgressProxyService>>,
    approval_service: Option<Arc<ApprovalService>>,
    managed_git: Option<Arc<ManagedGitService>>,
    artifact_proxy: Option<Arc<ArtifactProxyService>>,
    runs: Arc<Mutex<BTreeMap<String, ActiveOpenCodeRun>>>,
    default_binary: PathBuf,
    bundled_node_binary: Option<PathBuf>,
}

impl OpenCodeAdapter {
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
            artifact_proxy: None,
            runs: Arc::new(Mutex::new(BTreeMap::new())),
            default_binary: PathBuf::from("opencode"),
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

    pub fn with_artifact_proxy(mut self, artifact_proxy: Arc<ArtifactProxyService>) -> Self {
        self.artifact_proxy = Some(artifact_proxy);
        self
    }

    fn effective_artifact_proxy(&self) -> Option<&Arc<ArtifactProxyService>> {
        self.artifact_proxy
            .as_ref()
            .or_else(|| self.tool_broker.as_ref().and_then(|tb| tb.artifact_proxy()))
    }

    async fn stop_all_for_run(&self, run_id: &str) -> Result<(), AdapterError> {
        if let Some(tb) = &self.tool_broker {
            tb.stop_run(run_id);
        }
        if let Some(ep) = &self.egress_proxy {
            ep.stop_run_proxy(run_id);
        }
        if let Some(ap) = self.effective_artifact_proxy() {
            ap.stop_run_proxy(run_id);
        }
        revoke_and_stop(&self.model_broker, &self.supervisor, run_id).await
    }

    pub fn with_binary(mut self, binary: impl Into<PathBuf>) -> Self {
        self.default_binary = binary.into();
        self
    }

    pub fn with_bundled_node_binary(mut self, node_binary: Option<PathBuf>) -> Self {
        self.bundled_node_binary = node_binary;
        self
    }

    /// Generates `OPENCODE_CONFIG_CONTENT` JSON adhering strictly to C1 Assessment §3 baseline.
    pub fn render_managed_config_json(req: &AdapterPrepareRequest) -> Value {
        Self::render_managed_config_json_with_hosted(req, false)
    }

    /// Generates `OPENCODE_CONFIG_CONTENT` JSON. When `hosted_all_ask` is true (C1 §4),
    /// permitted tools (`bash`, `edit`) are fixed to `"ask"` regardless of initial mode so
    /// runtime mode switching works live via hosted adapter callbacks.
    pub fn render_managed_config_json_with_hosted(
        req: &AdapterPrepareRequest,
        hosted_all_ask: bool,
    ) -> Value {
        let mut agents = serde_json::Map::new();
        agents.insert(
            "managed".to_string(),
            json!({
                "mode": "primary",
                "description": "RJ Managed Agent",
                "prompt": req.managed_instructions,
            }),
        );
        for disabled in DISABLED_BUILTIN_AGENTS {
            agents.insert(disabled.to_string(), json!({ "disable": true }));
        }

        let bash_perm = if !req.allow_shell {
            "deny"
        } else if hosted_all_ask {
            "ask"
        } else {
            match req.approval_policy {
                ApprovalPolicy::Never => "allow",
                ApprovalPolicy::Untrusted | ApprovalPolicy::OnRequest => "ask",
            }
        };

        let edit_perm = match req.sandbox_mode {
            SandboxMode::ReadOnly => "deny",
            SandboxMode::WorkspaceWrite | SandboxMode::DangerFullAccess => {
                if hosted_all_ask {
                    "ask"
                } else {
                    match req.approval_policy {
                        ApprovalPolicy::Never => "allow",
                        ApprovalPolicy::Untrusted | ApprovalPolicy::OnRequest => "ask",
                    }
                }
            }
        };

        let mut mcp_map = serde_json::Map::new();
        for mcp in &req.mcp_servers {
            let mut cmd = Vec::with_capacity(1 + mcp.args.len());
            cmd.push(mcp.command.clone());
            cmd.extend(mcp.args.iter().cloned());
            mcp_map.insert(
                mcp.name.clone(),
                json!({
                    "type": "local",
                    "command": cmd,
                    "enabled": true,
                }),
            );
        }

        json!({
            "$schema": "https://opencode.ai/config.json",
            "model": format!("rj_broker/{}", req.model_catalog_id),
            "small_model": format!("rj_broker/{}", req.model_catalog_id),
            "enabled_providers": ["rj_broker"],
            "provider": {
                "rj_broker": {
                    "npm": "@ai-sdk/openai-compatible",
                    "name": "RJ ModelBroker",
                    "options": {
                        "baseURL": req.broker_base_url,
                        "apiKey": "{env:RJ_BROKER_TOKEN}",
                    },
                    "models": {
                        &req.model_catalog_id: {
                            "name": "RJ Managed Model",
                            "tool_call": true,
                            "limit": {
                                "context": 131072,
                                "output": 32768
                            }
                        }
                    }
                }
            },
            "default_agent": "managed",
            "agent": agents,
            "permission": {
                "bash": bash_perm,
                "read": "allow",
                "edit": edit_perm,
                "external_directory": "ask",
                "webfetch": "deny",
                "websearch": "deny",
                "task": "deny",
            },
            "autoupdate": false,
            "share": "disabled",
            "mcp": mcp_map,
        })
    }

    async fn verify_effective_config(
        http: &reqwest::Client,
        base_url: &str,
        req: &AdapterPrepareRequest,
    ) -> Result<EffectiveConfigSummary, AdapterError> {
        let cfg_resp = http
            .get(format!("{base_url}/config"))
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(|e| AdapterError::ProtocolError(format!("GET /config failed: {e}")))?;
        if !cfg_resp.status().is_success() {
            return Err(AdapterError::ConfigVerificationFailed(format!(
                "GET /config returned HTTP {}",
                cfg_resp.status()
            )));
        }
        let cfg: Value = cfg_resp
            .json()
            .await
            .map_err(|e| AdapterError::ProtocolError(format!("invalid /config json: {e}")))?;

        let expected_model = format!("rj_broker/{}", req.model_catalog_id);
        let actual_model = cfg.get("model").and_then(|v| v.as_str());
        if actual_model != Some(expected_model.as_str()) {
            return Err(AdapterError::ConfigVerificationFailed(format!(
                "effective model mismatch: expected {expected_model}, got {actual_model:?}"
            )));
        }

        let actual_base_url = cfg
            .pointer("/provider/rj_broker/options/baseURL")
            .and_then(|v| v.as_str());
        if actual_base_url != Some(req.broker_base_url.as_str()) {
            return Err(AdapterError::ConfigVerificationFailed(format!(
                "effective broker baseURL mismatch: expected {}, got {actual_base_url:?}",
                req.broker_base_url
            )));
        }

        for denied in ["webfetch", "websearch", "task"] {
            let val = cfg
                .pointer(&format!("/permission/{denied}"))
                .and_then(|v| v.as_str());
            if val != Some("deny") {
                return Err(AdapterError::ConfigVerificationFailed(format!(
                    "permission.{denied} must be deny, got {val:?}"
                )));
            }
        }

        // Verify /agent only exposes `managed`.
        let agents_resp = http
            .get(format!("{base_url}/agent"))
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| AdapterError::ProtocolError(format!("GET /agent failed: {e}")))?;
        if !agents_resp.status().is_success() {
            return Err(AdapterError::ConfigVerificationFailed(format!(
                "GET /agent returned HTTP {}",
                agents_resp.status()
            )));
        }
        let agents_val: Value = agents_resp
            .json()
            .await
            .map_err(|e| AdapterError::ProtocolError(format!("invalid /agent json: {e}")))?;
        let agent_names: Vec<String> = agents_val
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|a| a.get("name").and_then(|n| n.as_str()).map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        if agent_names != vec!["managed".to_string()] {
            return Err(AdapterError::ConfigVerificationFailed(format!(
                "unexpected /agent list (expected only [\"managed\"]): {agent_names:?}"
            )));
        }

        let mcp_names = Self::verify_mcp_ready(http, base_url, &req.mcp_servers).await?;

        Ok(EffectiveConfigSummary {
            model: actual_model.map(String::from),
            approval_policy: Some(req.approval_policy.as_codex_str().to_string()),
            sandbox: Some(req.sandbox_mode.as_codex_str().to_string()),
            mcp_servers: mcp_names,
            thread_id: None,
        })
    }

    /// Calls `GET /mcp`, checks no unauthorized MCP server exists, and waits until all
    /// `required` MCP servers report `connected` (Step 8b, A09, C1 §3).
    pub async fn verify_mcp_ready(
        http: &reqwest::Client,
        base_url: &str,
        expected_mcp: &[McpServerSpec],
    ) -> Result<Vec<String>, AdapterError> {
        let expected_names: BTreeSet<&str> = expected_mcp.iter().map(|m| m.name.as_str()).collect();
        let required_names: BTreeSet<&str> = expected_mcp
            .iter()
            .filter(|m| m.required)
            .map(|m| m.name.as_str())
            .collect();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let resp = http
                .get(format!("{base_url}/mcp"))
                .timeout(Duration::from_secs(10))
                .send()
                .await
                .map_err(|e| AdapterError::ProtocolError(format!("GET /mcp failed: {e}")))?;
            if !resp.status().is_success() {
                return Err(AdapterError::ConfigVerificationFailed(format!(
                    "GET /mcp returned HTTP {}",
                    resp.status()
                )));
            }
            let val: Value = resp
                .json()
                .await
                .map_err(|e| AdapterError::ProtocolError(format!("invalid /mcp json: {e}")))?;

            let obj = val.as_object().ok_or_else(|| {
                AdapterError::ConfigVerificationFailed("GET /mcp did not return an object".into())
            })?;

            let mut actual_names = Vec::new();
            let mut all_required_connected = true;
            for (name, entry) in obj {
                if !expected_names.contains(name.as_str()) {
                    return Err(AdapterError::ConfigVerificationFailed(format!(
                        "unexpected MCP server in /mcp: {name}"
                    )));
                }
                actual_names.push(name.clone());
                if required_names.contains(name.as_str()) {
                    let status = entry.get("status").and_then(|s| s.as_str()).unwrap_or("");
                    if status != "connected" {
                        all_required_connected = false;
                    }
                }
            }

            if required_names
                .iter()
                .all(|req_name| obj.contains_key(*req_name))
                && all_required_connected
            {
                actual_names.sort();
                return Ok(actual_names);
            }

            if tokio::time::Instant::now() >= deadline {
                return Err(AdapterError::ConfigVerificationFailed(format!(
                    "required MCP slots did not reach connected state: {val}"
                )));
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }

    /// Submits a prompt to the active OpenCode session via `/prompt_async`, enforcing
    /// pre-inference controlled-point recheck and `GET /mcp` readiness before the first prompt.
    pub async fn send_prompt(&self, run_id: &str, prompt: &str) -> Result<String, AdapterError> {
        let (
            base_url,
            session_id,
            http,
            idle_notify,
            is_idle,
            collected_text,
            last_error,
            expected_mcp,
            needs_first_mcp_check,
        ) = {
            let runs = self
                .runs
                .lock()
                .map_err(|_| AdapterError::ProtocolError("runs lock poisoned".into()))?;
            let run = runs
                .get(run_id)
                .ok_or_else(|| AdapterError::RunNotFound(run_id.to_string()))?;
            (
                run.base_url.clone(),
                run.session_id.clone(),
                run.http.clone(),
                run.idle_notify.clone(),
                run.is_idle.clone(),
                run.collected_text.clone(),
                run.last_error.clone(),
                run.request.mcp_servers.clone(),
                !run.first_prompt_submitted,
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

        // Step 8b / Step 11: Verify `GET /mcp` readiness and ToolBroker actual handshake before first prompt.
        if needs_first_mcp_check {
            Self::verify_mcp_ready(&http, &base_url, &expected_mcp).await?;
            if let Some(tb) = &self.tool_broker {
                if expected_mcp.iter().any(|m| m.required) {
                    wait_tool_broker_slots_handshaken(tb, run_id, Duration::from_secs(15)).await?;
                }
            }
            if let Ok(mut runs) = self.runs.lock() {
                if let Some(run) = runs.get_mut(run_id) {
                    run.first_prompt_submitted = true;
                }
            }
        }

        if let Ok(mut text_guard) = collected_text.lock() {
            text_guard.clear();
        }
        is_idle.store(false, Ordering::SeqCst);
        if let Ok(mut err_guard) = last_error.lock() {
            *err_guard = None;
        }

        let resp = http
            .post(format!("{base_url}/session/{session_id}/prompt_async"))
            .json(&json!({
                "parts": [{ "type": "text", "text": prompt }],
                "agent": "managed",
            }))
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(|e| AdapterError::ProtocolError(format!("prompt_async failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(AdapterError::ProtocolError(format!(
                "prompt_async returned HTTP {status}: {body}"
            )));
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
        while !is_idle.load(Ordering::SeqCst) {
            if let Ok(err_guard) = last_error.lock() {
                if let Some(err) = err_guard.as_ref() {
                    return Err(AdapterError::ProtocolError(err.clone()));
                }
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(AdapterError::Timeout(
                    "waiting for OpenCode session.idle".into(),
                ));
            }
            let _ = tokio::time::timeout(
                remaining.min(Duration::from_millis(250)),
                idle_notify.notified(),
            )
            .await;
        }

        if let Ok(err_guard) = last_error.lock() {
            if let Some(err) = err_guard.as_ref() {
                return Err(AdapterError::ProtocolError(err.clone()));
            }
        }

        let mut text = collected_text.lock().map(|g| g.clone()).unwrap_or_default();

        // Fallback: if SSE delta was missed, read assistant text from /session/{id}/message.
        if text.is_empty() {
            if let Ok(msg_resp) = http
                .get(format!("{base_url}/session/{session_id}/message"))
                .timeout(Duration::from_secs(10))
                .send()
                .await
            {
                if let Ok(msgs) = msg_resp.json::<Value>().await {
                    text = extract_last_assistant_text(&msgs);
                }
            }
        }

        Ok(text)
    }

    /// Sends `/prompt_async` without waiting for `session.idle` (useful for cancellation tests).
    pub async fn submit_prompt_async(
        &self,
        run_id: &str,
        prompt: &str,
    ) -> Result<(), AdapterError> {
        let (
            base_url,
            session_id,
            http,
            is_idle,
            collected_text,
            expected_mcp,
            needs_first_mcp_check,
        ) = {
            let runs = self
                .runs
                .lock()
                .map_err(|_| AdapterError::ProtocolError("runs lock poisoned".into()))?;
            let run = runs
                .get(run_id)
                .ok_or_else(|| AdapterError::RunNotFound(run_id.to_string()))?;
            (
                run.base_url.clone(),
                run.session_id.clone(),
                run.http.clone(),
                run.is_idle.clone(),
                run.collected_text.clone(),
                run.request.mcp_servers.clone(),
                !run.first_prompt_submitted,
            )
        };

        if let Err(e) = self
            .recheck_monitor
            .recheck(run_id, ControlledPointKind::PreInference)
        {
            let _ = revoke_and_stop(&self.model_broker, &self.supervisor, run_id).await;
            return Err(AdapterError::ControlledPointViolation(e.to_string()));
        }

        if needs_first_mcp_check {
            Self::verify_mcp_ready(&http, &base_url, &expected_mcp).await?;
            if let Some(tb) = &self.tool_broker {
                if expected_mcp.iter().any(|m| m.required) {
                    wait_tool_broker_slots_handshaken(tb, run_id, Duration::from_secs(15)).await?;
                }
            }
            if let Ok(mut runs) = self.runs.lock() {
                if let Some(run) = runs.get_mut(run_id) {
                    run.first_prompt_submitted = true;
                }
            }
        }

        if let Ok(mut text_guard) = collected_text.lock() {
            text_guard.clear();
        }
        is_idle.store(false, Ordering::SeqCst);
        let resp = http
            .post(format!("{base_url}/session/{session_id}/prompt_async"))
            .json(&json!({
                "parts": [{ "type": "text", "text": prompt }],
                "agent": "managed",
            }))
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(|e| AdapterError::ProtocolError(format!("prompt_async failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(AdapterError::ProtocolError(format!(
                "prompt_async returned HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }
}

impl AgentAdapter for OpenCodeAdapter {
    fn engine(&self) -> CliEngine {
        CliEngine::OpenCode
    }

    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities {
            supports_resume: true,
            supports_structured_approval: true,
            supports_cancel: true,
        }
    }

    fn probe(&self) -> AdapterFuture<'_, ProbeInfo> {
        Box::pin(async move {
            probe_binary_version(&self.default_binary, CliEngine::OpenCode, "opencode")
        })
    }

    fn prepare(&self, mut req: AdapterPrepareRequest) -> AdapterFuture<'_, PreparedRun> {
        Box::pin(async move {
            let layout =
                self.env_runtime
                    .prepare_run_layout(CliKind::OpenCode, &req.run_id, None)?;

            fs::create_dir_all(&layout.opencode_config_dir)?;

            let mut extra_env = BTreeMap::new();
            extra_env.insert("RJ_BROKER_TOKEN".into(), req.broker_run_secret.clone());
            extra_env.insert("OPENCODE_DISABLE_PROJECT_CONFIG".into(), "true".into());
            extra_env.insert("OPENCODE_DISABLE_AUTOUPDATE".into(), "true".into());
            extra_env.insert("OPENCODE_DISABLE_MODELS_FETCH".into(), "true".into());
            extra_env.insert("OPENCODE_DISABLE_LSP_DOWNLOAD".into(), "true".into());
            extra_env.insert("OPENCODE_DISABLE_CLAUDE_CODE".into(), "true".into());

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
            if let Some(ref bundled_node) = self.bundled_node_binary {
                if let Some(parent) = bundled_node.parent() {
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

            let managed_npm_registry = if let Some(ap) = self.effective_artifact_proxy() {
                let account_id = &self.env_runtime.account_paths().account_id;
                let handle = ap.start_run_proxy(&req.run_id, account_id).await?;
                let cache =
                    ManagedCacheLayout::from_account_paths(self.env_runtime.account_paths());
                cache.write_managed_npmrc_with_token(
                    &layout.run_home,
                    Some(&handle.opencode_npm_registry_url),
                    Some(&handle.run_proxy_token),
                )?;
                Some(handle.opencode_npm_registry_url)
            } else {
                None
            };
            let managed_git_env =
                build_managed_git_env_for_run(self.managed_git.as_ref(), &layout)?;

            let mut isolated_env = build_isolated_env(
                &layout,
                &EnvBuildConfig {
                    bundled_bin_dirs,
                    system_bin_dirs,
                    model_endpoint_vars: extra_env,
                    egress_proxy_url,
                    managed_git_env,
                    managed_npm_registry,
                    ..EnvBuildConfig::default()
                },
            )?;

            // Prepare ToolBroker single-use IPC slots and rewrite `req.mcp_servers` to
            // `rj-mcp-shim` BEFORE serializing `OPENCODE_CONFIG_CONTENT` / `opencode.json`.
            if let Err(e) = prepare_tool_broker_slots(
                self.tool_broker.as_ref(),
                &mut req,
                &layout,
                &isolated_env,
            ) {
                if let Some(ep) = &self.egress_proxy {
                    ep.stop_run_proxy(&req.run_id);
                }
                if let Some(ap) = self.effective_artifact_proxy() {
                    ap.stop_run_proxy(&req.run_id);
                }
                let _ = self.env_runtime.cleanup_run(&layout, true);
                return Err(e);
            }

            let config_path = layout.opencode_config_dir.join("opencode.json");
            let hosted_all_ask = self
                .approval_service
                .as_ref()
                .is_some_and(|svc| svc.run_registration(&req.run_id).is_ok());
            let config_json = Self::render_managed_config_json_with_hosted(&req, hosted_all_ask);
            let config_str = serde_json::to_string_pretty(&config_json).map_err(|e| {
                AdapterError::ProtocolError(format!("failed to serialize opencode config: {e}"))
            })?;
            fs::write(&config_path, &config_str)?;
            isolated_env.insert("OPENCODE_CONFIG_CONTENT".into(), config_str);

            let allowlist = opencode_runtime_allowlist(&layout.opencode_config_dir);

            let recheck_scope = build_recheck_scope(
                &req,
                &layout,
                Some(layout.opencode_config_dir.clone()),
                allowlist,
            );
            self.recheck_monitor
                .capture_baseline(&req.run_id, recheck_scope.clone())?;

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

            let port = allocate_loopback_port()?;
            let base_url = format!("http://127.0.0.1:{port}");
            let bin = resolve_binary_path(
                req.cli_binary
                    .as_deref()
                    .unwrap_or(self.default_binary.as_path()),
            );

            let mut cmd = Command::new(&bin);
            cmd.args([
                "serve",
                "--hostname",
                "127.0.0.1",
                "--port",
                &port.to_string(),
            ])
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
                                g.push_str(&line);
                                g.push('\n');
                                if g.len() > 4096 {
                                    let mut cut = g.len() - 4096;
                                    while !g.is_char_boundary(cut) {
                                        cut += 1;
                                    }
                                    g.drain(..cut);
                                }
                            }
                        }
                    });
                }
            }

            if let Some(tb) = &self.tool_broker {
                if !req.mcp_servers.is_empty() {
                    if let Err(e) = tb.activate_run(
                        &req.run_id,
                        self.supervisor.clone(),
                        self.model_broker.clone(),
                        None,
                    ) {
                        let _ = self.stop_all_for_run(&req.run_id).await;
                        return Err(e.into());
                    }
                }
            }

            let http = match reqwest::Client::builder().no_proxy().build() {
                Ok(c) => c,
                Err(e) => {
                    let _ = self.stop_all_for_run(&req.run_id).await;
                    return Err(AdapterError::ProtocolError(format!(
                        "http client build: {e}"
                    )));
                }
            };

            // Poll /global/health until ready.
            let health_deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            loop {
                if let Ok(resp) = http
                    .get(format!("{base_url}/global/health"))
                    .timeout(Duration::from_millis(500))
                    .send()
                    .await
                {
                    if resp.status().is_success() {
                        break;
                    }
                }
                if tokio::time::Instant::now() >= health_deadline {
                    let try_wait_res = self.supervisor.try_wait_run(&req.run_id);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let stderr_tail = captured_stderr
                        .lock()
                        .map(|g| g.trim_end().to_string())
                        .unwrap_or_default();
                    let _ = self.stop_all_for_run(&req.run_id).await;
                    return Err(AdapterError::Timeout(format_health_timeout_message(
                        &try_wait_res,
                        &stderr_tail,
                    )));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }

            // A09: Verify effective config, agent list, and MCP readiness.
            let mut effective_config =
                match Self::verify_effective_config(&http, &base_url, req).await {
                    Ok(cfg) => cfg,
                    Err(e) => {
                        let _ = self.stop_all_for_run(&req.run_id).await;
                        return Err(e);
                    }
                };

            if let Some(tb) = &self.tool_broker {
                if req.mcp_servers.iter().any(|m| m.required) {
                    if let Err(e) =
                        wait_tool_broker_slots_handshaken(tb, &req.run_id, Duration::from_secs(15))
                            .await
                    {
                        let _ = self.stop_all_for_run(&req.run_id).await;
                        return Err(e);
                    }
                }
            }

            // Create session.
            let sess_resp = match http
                .post(format!("{base_url}/session"))
                .json(&json!({}))
                .timeout(Duration::from_secs(10))
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    let _ =
                        revoke_and_stop(&self.model_broker, &self.supervisor, &req.run_id).await;
                    return Err(AdapterError::ProtocolError(format!(
                        "POST /session failed: {e}"
                    )));
                }
            };
            if !sess_resp.status().is_success() {
                let status = sess_resp.status();
                let _ = revoke_and_stop(&self.model_broker, &self.supervisor, &req.run_id).await;
                return Err(AdapterError::ProtocolError(format!(
                    "POST /session returned HTTP {status}"
                )));
            }
            let sess_val: Value = match sess_resp.json().await {
                Ok(v) => v,
                Err(e) => {
                    let _ =
                        revoke_and_stop(&self.model_broker, &self.supervisor, &req.run_id).await;
                    return Err(AdapterError::ProtocolError(format!(
                        "invalid /session json: {e}"
                    )));
                }
            };
            let Some(session_id) = sess_val
                .get("id")
                .and_then(|v| v.as_str())
                .map(str::to_string)
            else {
                let _ = revoke_and_stop(&self.model_broker, &self.supervisor, &req.run_id).await;
                return Err(AdapterError::ProtocolError(
                    "missing id in POST /session".into(),
                ));
            };
            effective_config.thread_id = Some(session_id.clone());

            let (event_tx, _) = broadcast::channel(256);
            let seq = Arc::new(AtomicU64::new(1));
            let collected_text = Arc::new(Mutex::new(String::new()));
            let idle_notify = Arc::new(Notify::new());
            let is_idle = Arc::new(AtomicBool::new(false));
            let last_error = Arc::new(Mutex::new(None));
            let pending_approvals = Arc::new(Mutex::new(BTreeMap::new()));
            let events_count = Arc::new(AtomicU64::new(0));

            // Spawn SSE listener on GET /event.
            {
                let http_c = http.clone();
                let url = format!("{base_url}/event");
                let event_tx_c = event_tx.clone();
                let seq_c = seq.clone();
                let collected_text_c = collected_text.clone();
                let idle_notify_c = idle_notify.clone();
                let is_idle_c = is_idle.clone();
                let last_error_c = last_error.clone();
                let pending_approvals_c = pending_approvals.clone();
                let events_count_c = events_count.clone();
                let task_id_c = req.task_id.clone();
                let run_id_c = req.run_id.clone();
                let agent_id_c = req.agent_id.clone();
                let base_url_c = base_url.clone();
                let approval_c = self.approval_service.clone();

                tokio::spawn(async move {
                    let Ok(resp) = http_c.get(&url).send().await else {
                        return;
                    };
                    let mut stream = resp.bytes_stream();
                    let mut buf = String::new();
                    while let Some(Ok(chunk)) = stream.next().await {
                        buf.push_str(&String::from_utf8_lossy(&chunk));
                        while let Some(nl) = buf.find('\n') {
                            let line = buf[..nl].trim().to_string();
                            buf.drain(..=nl);
                            let Some(data) = line.strip_prefix("data:") else {
                                continue;
                            };
                            let Ok(mut ev) = serde_json::from_str::<Value>(data.trim()) else {
                                continue;
                            };
                            let mut ev_type = ev
                                .get("type")
                                .and_then(|v| v.as_str())
                                .unwrap_or("opencode.event")
                                .to_string();
                            events_count_c.fetch_add(1, Ordering::SeqCst);

                            if ev_type == "message.part.delta" {
                                if let Some(delta) = ev
                                    .pointer("/properties/delta")
                                    .and_then(|v| v.as_str())
                                    .or_else(|| {
                                        ev.pointer("/properties/part/text").and_then(|v| v.as_str())
                                    })
                                {
                                    if let Ok(mut text_guard) = collected_text_c.lock() {
                                        text_guard.push_str(delta);
                                    }
                                }
                            } else if ev_type == "permission.asked" {
                                if let Some(pid) = ev
                                    .pointer("/properties/id")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string)
                                {
                                    let action = parse_opencode_approval_action(&ev);
                                    match arbitrate_cli_approval_callback(
                                        approval_c.as_ref(),
                                        &run_id_c,
                                        &action,
                                    ) {
                                        HostedCallbackOutcome::AutoAccept { eval } => {
                                            let http_r = http_c.clone();
                                            let reply_url =
                                                format!("{base_url_c}/permission/{pid}/reply");
                                            tokio::spawn(async move {
                                                let _ = http_r
                                                    .post(reply_url)
                                                    .json(&json!({ "reply": "once" }))
                                                    .timeout(Duration::from_secs(10))
                                                    .send()
                                                    .await;
                                            });
                                            ev_type = "approval_auto_approved".to_string();
                                            ev = json!({
                                                "request_id": pid,
                                                "raw": ev,
                                                "rj_approval": approval_eval_payload(Some(&eval), None),
                                            });
                                        }
                                        HostedCallbackOutcome::AutoDecline { eval } => {
                                            let http_r = http_c.clone();
                                            let reply_url =
                                                format!("{base_url_c}/permission/{pid}/reply");
                                            tokio::spawn(async move {
                                                let _ = http_r
                                                    .post(reply_url)
                                                    .json(&json!({ "reply": "reject" }))
                                                    .timeout(Duration::from_secs(10))
                                                    .send()
                                                    .await;
                                            });
                                            ev_type = "approval_auto_denied".to_string();
                                            ev = json!({
                                                "request_id": pid,
                                                "raw": ev,
                                                "rj_approval": approval_eval_payload(Some(&eval), None),
                                            });
                                        }
                                        HostedCallbackOutcome::RestartRequired { reason } => {
                                            let http_r = http_c.clone();
                                            let reply_url =
                                                format!("{base_url_c}/permission/{pid}/reply");
                                            tokio::spawn(async move {
                                                let _ = http_r
                                                    .post(reply_url)
                                                    .json(&json!({ "reply": "reject" }))
                                                    .timeout(Duration::from_secs(10))
                                                    .send()
                                                    .await;
                                            });
                                            ev_type = "approval_restart_required".to_string();
                                            ev = json!({ "request_id": pid, "reason": reason });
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
                                                map.insert(pid, (ev.clone(), meta));
                                            }
                                            if let Some(ev_obj) = ev.as_object_mut() {
                                                if eval.is_some() {
                                                    ev_obj.insert(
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
                            } else if ev_type == "session.idle" {
                                is_idle_c.store(true, Ordering::SeqCst);
                                idle_notify_c.notify_waiters();
                            } else if ev_type == "session.error" {
                                if let Ok(mut err_guard) = last_error_c.lock() {
                                    *err_guard = Some(ev.to_string());
                                }
                                is_idle_c.store(true, Ordering::SeqCst);
                                idle_notify_c.notify_waiters();
                            }

                            let _ = event_tx_c.send(make_agent_event(
                                &task_id_c,
                                &run_id_c,
                                &agent_id_c,
                                &seq_c,
                                ev_type,
                                ev,
                            ));
                        }
                    }
                });
            }

            let active = ActiveOpenCodeRun {
                task_id: req.task_id.clone(),
                agent_id: req.agent_id.clone(),
                base_url,
                session_id,
                http,
                event_tx,
                seq,
                collected_text,
                idle_notify,
                is_idle,
                last_error,
                pending_approvals,
                events_count,
                effective_config: effective_config.clone(),
                request: req.clone(),
                first_prompt_submitted: false,
            };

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
            let (base_url, http, meta) = {
                let runs = self
                    .runs
                    .lock()
                    .map_err(|_| AdapterError::ProtocolError("runs lock poisoned".into()))?;
                let run = runs
                    .get(&run_id)
                    .ok_or_else(|| AdapterError::RunNotFound(run_id.clone()))?;
                let meta = run
                    .pending_approvals
                    .lock()
                    .ok()
                    .and_then(|mut pending| pending.remove(&request_id).map(|(_, m)| m));
                (run.base_url.clone(), run.http.clone(), meta)
            };

            finalize_human_approval_decision(
                self.approval_service.as_ref(),
                &run_id,
                meta,
                decision,
                "user",
            )?;

            let reply = match decision {
                ApprovalDecision::Accept => "once",
                ApprovalDecision::Decline => "reject",
            };
            let resp = http
                .post(format!("{base_url}/permission/{request_id}/reply"))
                .json(&json!({ "reply": reply }))
                .timeout(Duration::from_secs(10))
                .send()
                .await
                .map_err(|e| {
                    AdapterError::ProtocolError(format!("permission reply failed: {e}"))
                })?;
            if !resp.status().is_success() {
                return Err(AdapterError::ProtocolError(format!(
                    "permission reply returned HTTP {}",
                    resp.status()
                )));
            }
            Ok(())
        })
    }

    fn cancel(&self, run_id: &str) -> AdapterFuture<'_, ()> {
        let run_id = run_id.to_string();
        Box::pin(async move {
            let abort_target = {
                let runs = self
                    .runs
                    .lock()
                    .map_err(|_| AdapterError::ProtocolError("runs lock poisoned".into()))?;
                runs.get(&run_id)
                    .map(|r| (r.base_url.clone(), r.session_id.clone(), r.http.clone()))
            };

            if let Some((base_url, session_id, http)) = abort_target {
                let _ = http
                    .post(format!("{base_url}/session/{session_id}/abort"))
                    .json(&json!({}))
                    .timeout(Duration::from_secs(3))
                    .send()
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

            let (base_url, session_id, http, req) = {
                let runs = self
                    .runs
                    .lock()
                    .map_err(|_| AdapterError::ProtocolError("runs lock poisoned".into()))?;
                let run = runs
                    .get(&run_id)
                    .ok_or_else(|| AdapterError::RunNotFound(run_id.clone()))?;
                (
                    run.base_url.clone(),
                    run.session_id.clone(),
                    run.http.clone(),
                    run.request.clone(),
                )
            };

            let msg_resp = http
                .get(format!("{base_url}/session/{session_id}/message"))
                .timeout(Duration::from_secs(10))
                .send()
                .await
                .map_err(|e| AdapterError::ProtocolError(format!("session recover failed: {e}")))?;
            if !msg_resp.status().is_success() {
                return Err(AdapterError::ProtocolError(format!(
                    "session recover returned HTTP {}",
                    msg_resp.status()
                )));
            }

            let mut summary = Self::verify_effective_config(&http, &base_url, &req).await?;
            summary.thread_id = Some(session_id);
            Ok(summary)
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
                .ok_or_else(|| AdapterError::RunNotFound(run_id.clone()))?;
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

fn extract_last_assistant_text(messages: &Value) -> String {
    let Some(arr) = messages.as_array() else {
        return String::new();
    };
    for msg in arr.iter().rev() {
        let role = msg
            .pointer("/info/role")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if role == "assistant" {
            if let Some(parts) = msg.get("parts").and_then(|v| v.as_array()) {
                let mut out = String::new();
                for part in parts {
                    if part.get("type").and_then(|v| v.as_str()) == Some("text") {
                        if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                            out.push_str(t);
                        }
                    }
                }
                if !out.is_empty() {
                    return out;
                }
            }
        }
    }
    String::new()
}

fn format_health_timeout_message(
    try_wait_res: &Result<Option<Option<i32>>, rj_run_supervisor::SupervisorError>,
    stderr_tail: &str,
) -> String {
    let exit_info = match try_wait_res {
        Ok(Some(Some(code))) => format!("exited=true, exit_code={code}"),
        Ok(Some(None)) => "exited=true, exit_code=none(signal)".to_string(),
        Ok(None) => "exited=false, exit_code=none".to_string(),
        Err(e) => format!("exited=unknown({e})"),
    };
    format!("opencode serve /global/health ({exit_info}; stderr={stderr_tail})")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_timeout_diagnostic_formats_exit_status_and_stderr_tail() {
        let running = format_health_timeout_message(
            &Ok(None),
            "[fake_opencode mono=1.0] before_bind port=12345",
        );
        assert!(running.contains("opencode serve /global/health"));
        assert!(running.contains("exited=false, exit_code=none"));
        assert!(running.contains("before_bind port=12345"));

        let exited = format_health_timeout_message(
            &Ok(Some(Some(1))),
            "[fake_opencode mono=1.0] bind_failed port=12345 exc=OSError",
        );
        assert!(exited.contains("exited=true, exit_code=1"));
        assert!(exited.contains("bind_failed port=12345"));

        let signaled = format_health_timeout_message(&Ok(Some(None)), "");
        assert!(signaled.contains("exited=true, exit_code=none(signal)"));
    }
}
