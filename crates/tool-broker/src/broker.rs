use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{ChildStderr, Command, Stdio};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use rj_approval::{
    ApprovalAction, ApprovalDecisionKind, ApprovalError, ApprovalMode, ApprovalService,
};
use rj_browser_bridge::{
    BrowserApprovalMode, BrowserBridgePolicy, BrowserBridgeService, BrowserNavigateResult,
    BrowserSubmitRequest, BrowserSubmitResult,
};
use rj_computer_use::{
    CaptureTarget, ComputerUseCapabilityView, ComputerUsePolicy, ComputerUseService,
    ComputerUseWriteAction,
};
use rj_egress_proxy::{
    ControlledFetchRequest, ControlledFetchResponse, ControlledSearchRequest,
    ControlledSearchResponse, EgressPolicy, EgressProxyService,
};
use rj_env_runtime::RunIsolationLayout;
use rj_knowledge::{
    GraphQueryRequest, KnowledgeClient, KnowledgeSearchRequest, KnowledgeSnippetRequest,
    LocalKnowledgeStore, SnippetAccessChannel,
};
use rj_model_broker::ModelBroker;
use rj_run_supervisor::{LocalRunSupervisor, RunSupervisor, StopOutcome};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, Notify};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::artifact_proxy::ArtifactProxyService;
use crate::deploy::{
    DeployExecutionResponse, DeployExecutionStatus, DeployLogResult, DeployMcpConfig,
    DeployReleaseRequest, DeployStatusResponse, ManagedDeployConnector,
};
use crate::error::{RejectionReason, ToolBrokerError};
use crate::hash::{hash_canonical_json, hash_tools_list_result};
use crate::ipc::{
    constant_time_eq, verify_controlled_shim_executable, write_restricted_nonce_file,
    PeerCredentials,
};
use crate::types::{
    AuthorizedProjectRoot, BridgeLostHook, KnowledgeMcpConfig, McpBackendConfig, McpSlotConfig,
    PreparedMcpSlot, PreparedToolBrokerRun, RemoteSideEffectRecord, RemoteSideEffectStatus,
    RunToolBrokerSnapshot, SlotAuditSnapshot, ToolApprovalMetadata, ToolBrokerEvent,
    ToolBrokerRunConfig, ToolLease, MAX_TOOL_LEASE_TTL_SECS,
};

#[cfg(windows)]
use crate::ipc::{create_single_use_named_pipe, extract_windows_peer_credentials};
#[cfg(unix)]
use crate::ipc::{
    create_single_use_uds_listener, extract_unix_peer_credentials, set_unix_stream_cloexec,
};

const MAX_AUTH_FRAME_BYTES: usize = 4096;
const AUTH_READ_TIMEOUT: Duration = Duration::from_secs(5);
const LINEAGE_MAX_HOPS: usize = 4;
const DEFAULT_REVERIFY_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Core ToolBroker trait for lease verification (01 §8, 05 §4).
pub trait ToolBroker: Send + Sync {
    fn verify_lease(&self, lease: &ToolLease) -> Result<(), ToolBrokerError>;
}

/// Optional per-run overrides configured before `Adapter::prepare` (without altering `McpServerSpec`).
#[derive(Debug, Clone, Default)]
pub struct RunSlotPolicyOverride {
    pub lease_ttl_secs: Option<u64>,
    pub approved_tool_list_hashes: BTreeMap<String, String>,
    pub remote_side_effect_tools: BTreeMap<String, BTreeSet<String>>,
    pub backend_env_overrides: BTreeMap<String, BTreeMap<String, String>>,
    pub controlled_egress_slots: Vec<(String, bool, EgressPolicy)>,
    pub controlled_browser_slots: Vec<(String, bool, BrowserBridgePolicy, BrowserApprovalMode)>,
    pub controlled_computer_use_slots: Vec<(String, bool, ComputerUsePolicy)>,
    pub controlled_knowledge_slots: Vec<(String, bool, KnowledgeMcpConfig)>,
    pub controlled_deploy_slots: Vec<(String, bool, DeployMcpConfig)>,
    /// Optional per-tool approval semantics keyed by `"{slot_name}.{tool_name}"` or `"{tool_name}"`.
    pub tool_approval_metadata: BTreeMap<String, ToolApprovalMetadata>,
    /// Optional approved canonical hashes for `initialize.instructions` keyed by slot name (05 §2, P2-61).
    pub approved_instructions_hashes: BTreeMap<String, String>,
    /// Optional approved canonical hashes for `prompts/list` keyed by slot name (05 §2, P2-61).
    pub approved_prompts_list_hashes: BTreeMap<String, String>,
    /// Optional approved canonical hashes for `resources/list` and `resources/templates/list` keyed by slot name (05 §2, P2-61).
    pub approved_resources_list_hashes: BTreeMap<String, String>,
    /// Authorized project roots returned by `roots/list` queries (05 §2, M08).
    pub authorized_project_roots: Vec<AuthorizedProjectRoot>,
    /// Additional managed stdio MCP slots (e.g., enabled market MCP extensions).
    pub extra_stdio_slots: Vec<McpSlotConfig>,
}

enum SlotListenerHandle {
    #[cfg(unix)]
    Unix {
        socket_path: PathBuf,
        listener: tokio::net::UnixListener,
    },
    #[cfg(windows)]
    Windows {
        server: tokio::net::windows::named_pipe::NamedPipeServer,
    },
}

struct SlotRuntime {
    name: String,
    required: bool,
    backend: McpBackendConfig,
    approved_tool_list_hash: Option<String>,
    approved_instructions_hash: Option<String>,
    approved_prompts_list_hash: Option<String>,
    approved_resources_list_hash: Option<String>,
    remote_side_effect_tools: BTreeSet<String>,
    #[cfg_attr(windows, allow(dead_code))]
    endpoint: String,
    nonce_file_path: PathBuf,
    slot_nonce: String,
    listener: Option<SlotListenerHandle>,
    ipc_bound: bool,
    nonce_consumed: bool,
    listener_removed: bool,
    initialized: bool,
    tools_listed: bool,
    reverify_pending: bool,
    reverify_invalidated: bool,
    bridge_lost: bool,
    shim_pid: Option<u32>,
    backend_pid: Option<u32>,
    canonical_tool_list_hash: Option<String>,
    rejected_connections: Vec<RejectionReason>,
    tool_calls_allowed: u64,
    tool_calls_denied: u64,
}

impl SlotRuntime {
    fn requires_approved_tool_list_hash(&self) -> bool {
        self.name.starts_with("mkt-")
    }

    fn has_approved_tool_list_hash(&self) -> bool {
        self.approved_tool_list_hash
            .as_deref()
            .is_some_and(|h| !h.trim().is_empty())
    }

    fn is_handshaken(&self) -> bool {
        self.ipc_bound
            && self.nonce_consumed
            && self.listener_removed
            && self.initialized
            && self.tools_listed
            && !self.bridge_lost
            && (!self.requires_approved_tool_list_hash() || self.has_approved_tool_list_hash())
    }

    fn snapshot(&self) -> SlotAuditSnapshot {
        SlotAuditSnapshot {
            slot_name: self.name.clone(),
            required: self.required,
            ipc_bound: self.ipc_bound,
            nonce_consumed: self.nonce_consumed,
            listener_removed: self.listener_removed,
            initialized: self.initialized,
            tools_listed: self.tools_listed,
            handshaken: self.is_handshaken(),
            bridge_lost: self.bridge_lost,
            shim_pid: self.shim_pid,
            backend_pid: self.backend_pid,
            canonical_tool_list_hash: self.canonical_tool_list_hash.clone(),
            rejected_connections: self.rejected_connections.clone(),
            tool_calls_allowed: self.tool_calls_allowed,
            tool_calls_denied: self.tool_calls_denied,
        }
    }
}

struct RunRuntime {
    run_id: String,
    shim_binary: PathBuf,
    run_tmp_dir: PathBuf,
    lease: ToolLease,
    lease_expired: bool,
    lease_notify: Arc<Notify>,
    cancel_token: CancellationToken,
    intentional_stop: bool,
    activated: bool,
    first_turn_released: bool,
    stop_triggered: bool,
    last_stop_outcome: Option<StopOutcome>,
    last_stop_reason: Option<String>,
    slots: BTreeMap<String, SlotRuntime>,
    authorized_project_roots: Vec<AuthorizedProjectRoot>,
    remote_side_effects: Vec<RemoteSideEffectRecord>,
    supervisor: Option<Arc<LocalRunSupervisor>>,
    model_broker: Option<Arc<dyn ModelBroker>>,
    on_bridge_lost: Option<BridgeLostHook>,
}

#[derive(Default)]
struct BrokerInner {
    runs: BTreeMap<String, Arc<Mutex<RunRuntime>>>,
    policies: BTreeMap<String, RunSlotPolicyOverride>,
    run_egress_policies: BTreeMap<String, EgressPolicy>,
    run_tool_metadata: BTreeMap<String, BTreeMap<String, ToolApprovalMetadata>>,
    run_authorized_roots: BTreeMap<String, Vec<AuthorizedProjectRoot>>,
    slot_payload_whitelists: BTreeMap<String, SlotPayloadWhitelistMaps>,
    events: Vec<ToolBrokerEvent>,
}

#[derive(Clone, Default)]
struct SlotPayloadWhitelistMaps {
    instructions: BTreeMap<String, String>,
    prompts_list: BTreeMap<String, String>,
    resources_list: BTreeMap<String, String>,
}

/// Concrete ToolBroker service: unique MCP facade, single-use IPC slots, OS peer/lineage checks,
/// `spawn_managed_root` backend stdio MCP lifecycle, G-4 handshake gate, G-1 bridge-loss
/// detection, <= 5 min tool leases, and independent remote side-effect tracking.
#[derive(Clone)]
pub struct ToolBrokerService {
    inner: Arc<RwLock<BrokerInner>>,
    event_tx: broadcast::Sender<ToolBrokerEvent>,
    default_shim_binary: Option<PathBuf>,
    egress_proxy: Option<Arc<EgressProxyService>>,
    browser_bridge: Option<Arc<BrowserBridgeService>>,
    computer_use: Option<Arc<ComputerUseService>>,
    approval_service: Option<Arc<ApprovalService>>,
    allow_without_approval_for_test: bool,
    artifact_proxy: Option<Arc<ArtifactProxyService>>,
    knowledge_client: Option<Arc<KnowledgeClient>>,
    deploy_connector: Option<Arc<dyn ManagedDeployConnector>>,
    reverify_probe_timeout: Duration,
}

impl ToolBroker for ToolBrokerService {
    fn verify_lease(&self, lease: &ToolLease) -> Result<(), ToolBrokerError> {
        if lease.max_ttl_secs == 0 || lease.max_ttl_secs > MAX_TOOL_LEASE_TTL_SECS {
            return Err(ToolBrokerError::LeaseTtlExceedsMax {
                ttl_secs: lease.max_ttl_secs,
            });
        }
        if lease.revoked {
            return Err(ToolBrokerError::LeaseExpiredOrRevoked);
        }
        if let Some(deadline) = lease.monotonic_deadline {
            if Instant::now() >= deadline {
                return Err(ToolBrokerError::LeaseExpiredOrRevoked);
            }
        } else if Utc::now() >= lease.expires_at {
            return Err(ToolBrokerError::LeaseExpiredOrRevoked);
        }
        Ok(())
    }
}

impl ToolBrokerService {
    /// Product constructor: requires an `ApprovalService` so `tools/call` enforces
    /// fail-closed capability, mode, and always-confirm checks (P1-18).
    pub fn new(approval_service: Arc<ApprovalService>) -> Self {
        let (event_tx, _) = broadcast::channel(512);
        Self {
            inner: Arc::new(RwLock::new(BrokerInner::default())),
            event_tx,
            default_shim_binary: None,
            egress_proxy: None,
            browser_bridge: None,
            computer_use: None,
            approval_service: Some(approval_service),
            allow_without_approval_for_test: false,
            artifact_proxy: None,
            knowledge_client: None,
            deploy_connector: None,
            reverify_probe_timeout: DEFAULT_REVERIFY_PROBE_TIMEOUT,
        }
    }

    /// Explicit test-only constructor allowing legacy unit/integration tests without an
    /// `ApprovalService` (P1-18). Never available in non-test product builds.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn new_without_approval_for_test() -> Self {
        let (event_tx, _) = broadcast::channel(512);
        Self {
            inner: Arc::new(RwLock::new(BrokerInner::default())),
            event_tx,
            default_shim_binary: None,
            egress_proxy: None,
            browser_bridge: None,
            computer_use: None,
            approval_service: None,
            allow_without_approval_for_test: true,
            artifact_proxy: None,
            knowledge_client: None,
            deploy_connector: None,
            reverify_probe_timeout: DEFAULT_REVERIFY_PROBE_TIMEOUT,
        }
    }

    /// Test-only helper verifying fail-closed behavior when `approval_service` is absent
    /// without test-exemption.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn new_unconfigured_fail_closed_for_test() -> Self {
        let (event_tx, _) = broadcast::channel(512);
        Self {
            inner: Arc::new(RwLock::new(BrokerInner::default())),
            event_tx,
            default_shim_binary: None,
            egress_proxy: None,
            browser_bridge: None,
            computer_use: None,
            approval_service: None,
            allow_without_approval_for_test: false,
            artifact_proxy: None,
            knowledge_client: None,
            deploy_connector: None,
            reverify_probe_timeout: DEFAULT_REVERIFY_PROBE_TIMEOUT,
        }
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn with_reverify_probe_timeout_for_test(mut self, timeout: Duration) -> Self {
        self.reverify_probe_timeout = timeout;
        self
    }

    pub fn with_shim_binary(mut self, shim_binary: impl Into<PathBuf>) -> Self {
        self.default_shim_binary = Some(shim_binary.into());
        self
    }

    pub fn with_egress_proxy(mut self, egress_proxy: Arc<EgressProxyService>) -> Self {
        self.egress_proxy = Some(egress_proxy);
        self
    }

    pub fn egress_proxy(&self) -> Option<&Arc<EgressProxyService>> {
        self.egress_proxy.as_ref()
    }

    pub fn with_browser_bridge(mut self, browser_bridge: Arc<BrowserBridgeService>) -> Self {
        self.browser_bridge = Some(browser_bridge);
        self
    }

    pub fn browser_bridge(&self) -> Option<&Arc<BrowserBridgeService>> {
        self.browser_bridge.as_ref()
    }

    pub fn with_computer_use(mut self, computer_use: Arc<ComputerUseService>) -> Self {
        self.computer_use = Some(computer_use);
        self
    }

    pub fn computer_use(&self) -> Option<&Arc<ComputerUseService>> {
        self.computer_use.as_ref()
    }

    pub fn with_artifact_proxy(mut self, artifact_proxy: Arc<ArtifactProxyService>) -> Self {
        self.artifact_proxy = Some(artifact_proxy);
        self
    }

    pub fn artifact_proxy(&self) -> Option<&Arc<ArtifactProxyService>> {
        self.artifact_proxy.as_ref()
    }

    pub fn with_approval_service(mut self, approval_service: Arc<ApprovalService>) -> Self {
        self.approval_service = Some(approval_service);
        self
    }

    pub fn with_knowledge_client(mut self, knowledge_client: Arc<KnowledgeClient>) -> Self {
        self.knowledge_client = Some(knowledge_client);
        self
    }

    pub fn knowledge_client(&self) -> Option<&Arc<KnowledgeClient>> {
        self.knowledge_client.as_ref()
    }

    pub fn with_deploy_connector(mut self, connector: Arc<dyn ManagedDeployConnector>) -> Self {
        self.deploy_connector = Some(connector);
        self
    }

    pub fn deploy_connector(&self) -> Option<&Arc<dyn ManagedDeployConnector>> {
        self.deploy_connector.as_ref()
    }

    pub fn has_deploy_connector(&self) -> bool {
        self.deploy_connector.is_some()
    }

    fn validate_deploy_environment(
        &self,
        run_id: &str,
        environment: &str,
    ) -> Result<(), ToolBrokerError> {
        let Ok(rt_arc) = self.get_run_arc(run_id) else {
            return Ok(());
        };
        let Ok(rt) = rt_arc.lock() else {
            return Err(ToolBrokerError::InvalidConfig(
                "run runtime lock poisoned".into(),
            ));
        };
        if let Some(slot) = rt.slots.get("rj-ci-deploy") {
            if let McpBackendConfig::ControlledDeploy { ref config } = slot.backend {
                if !config.allowed_environments.is_empty()
                    && !config.allowed_environments.iter().any(|e| e == environment)
                {
                    return Err(ToolBrokerError::InvalidConfig(format!(
                        "environment '{environment}' is not in allowed_environments ({})",
                        config.allowed_environments.join(", ")
                    )));
                }
            }
        }
        Ok(())
    }

    /// Executes read-only log fetch via the managed deploy connector (`rj-ci-deploy.read_logs`),
    /// enforcing Run registration + `ToolLease` + `ApprovalService` without requiring `environment.deploy`.
    pub fn controlled_deploy_read_logs(
        &self,
        run_id: &str,
        project_id: &str,
        environment: &str,
        service: Option<&str>,
        limit: usize,
    ) -> Result<DeployLogResult, ToolBrokerError> {
        if self.get_run_arc(run_id).is_ok() {
            self.verify_lease_for_run(run_id)?;
        }
        self.validate_deploy_environment(run_id, environment)?;
        let args = json!({
            "environment": environment,
            "service": service,
            "limit": limit,
        });
        if let Err((_code, msg, _)) =
            self.check_tool_call_authorization(run_id, "rj-ci-deploy", "read_logs", &args)
        {
            return Err(ToolBrokerError::InvalidConfig(msg));
        }
        let connector = self.deploy_connector.as_ref().ok_or_else(|| {
            ToolBrokerError::InvalidConfig(
                "ManagedDeployConnector not configured on ToolBrokerService".into(),
            )
        })?;
        let res = connector
            .read_logs(project_id, environment, service, limit)
            .map_err(ToolBrokerError::InvalidConfig)?;
        self.emit_event(ToolBrokerEvent::ToolCallAllowed {
            run_id: run_id.to_string(),
            slot_name: "rj-ci-deploy".to_string(),
            tool_name: "read_logs".to_string(),
        });
        Ok(res)
    }

    /// Queries actual remote deployment state via `rj-ci-deploy.query_deploy_status` (read-only).
    pub fn controlled_deploy_query_status(
        &self,
        run_id: &str,
        project_id: &str,
        environment: &str,
        release_version: &str,
        idempotency_key: &str,
    ) -> Result<DeployStatusResponse, ToolBrokerError> {
        if self.get_run_arc(run_id).is_ok() {
            self.verify_lease_for_run(run_id)?;
        }
        self.validate_deploy_environment(run_id, environment)?;
        let args = json!({
            "environment": environment,
            "release_version": release_version,
            "idempotency_key": idempotency_key,
        });
        if let Err((_code, msg, _)) =
            self.check_tool_call_authorization(run_id, "rj-ci-deploy", "query_deploy_status", &args)
        {
            return Err(ToolBrokerError::InvalidConfig(msg));
        }
        let connector = self.deploy_connector.as_ref().ok_or_else(|| {
            ToolBrokerError::InvalidConfig(
                "ManagedDeployConnector not configured on ToolBrokerService".into(),
            )
        })?;
        let res = connector
            .query_deploy_status(project_id, environment, release_version, idempotency_key)
            .map_err(ToolBrokerError::InvalidConfig)?;
        self.emit_event(ToolBrokerEvent::ToolCallAllowed {
            run_id: run_id.to_string(),
            slot_name: "rj-ci-deploy".to_string(),
            tool_name: "query_deploy_status".to_string(),
        });
        Ok(res)
    }

    /// Executes a human-approved deployment via `rj-ci-deploy.deploy_release`, enforcing
    /// `environment.deploy`, §8 rules, single-use `HumanActionConfirmation`, and `RemoteSideEffectRecord`.
    pub fn controlled_deploy_release(
        &self,
        req: &DeployReleaseRequest,
        confirmation_id: Option<&str>,
    ) -> Result<DeployExecutionResponse, ToolBrokerError> {
        self.execute_deploy_mutation(req, false, confirmation_id)
    }

    /// Executes a human-approved rollback via `rj-ci-deploy.rollback_release`.
    pub fn controlled_deploy_rollback(
        &self,
        req: &DeployReleaseRequest,
        confirmation_id: Option<&str>,
    ) -> Result<DeployExecutionResponse, ToolBrokerError> {
        self.execute_deploy_mutation(req, true, confirmation_id)
    }

    fn execute_deploy_mutation(
        &self,
        req: &DeployReleaseRequest,
        is_rollback: bool,
        confirmation_id: Option<&str>,
    ) -> Result<DeployExecutionResponse, ToolBrokerError> {
        if self.get_run_arc(&req.run_id).is_ok() {
            self.verify_lease_for_run(&req.run_id)?;
        }
        self.validate_deploy_environment(&req.run_id, &req.environment)?;
        let tool_name = if is_rollback {
            "rollback_release"
        } else {
            "deploy_release"
        };
        let mut args = json!({
            "environment": req.environment,
            "release_version": req.release_version,
            "idempotency_key": req.idempotency_key,
            "approval_ticket_id": req.approval_ticket_id,
        });
        if let Some(cid) = confirmation_id {
            args["_rj_confirmation_id"] = json!(cid);
        }
        if let Err((_code, msg, _)) =
            self.check_tool_call_authorization(&req.run_id, "rj-ci-deploy", tool_name, &args)
        {
            return Err(ToolBrokerError::InvalidConfig(msg));
        }

        let connector = self.deploy_connector.as_ref().ok_or_else(|| {
            ToolBrokerError::InvalidConfig(
                "ManagedDeployConnector not configured on ToolBrokerService".into(),
            )
        })?;
        let call_id = format!("rse-dep-{}", Uuid::new_v4().simple());
        if let Ok(rt_arc) = self.get_run_arc(&req.run_id) {
            if let Ok(mut rt) = rt_arc.lock() {
                rt.remote_side_effects.push(RemoteSideEffectRecord {
                    call_id: call_id.clone(),
                    run_id: req.run_id.clone(),
                    slot_name: "rj-ci-deploy".to_string(),
                    tool_name: tool_name.to_string(),
                    status: RemoteSideEffectStatus::PendingVerification,
                    detail: format!(
                        "deploy {}@{} (ticket={}, idem={}) dispatched",
                        req.environment,
                        req.release_version,
                        req.approval_ticket_id,
                        req.idempotency_key
                    ),
                    recorded_at: Utc::now(),
                });
            }
        }
        self.emit_event(ToolBrokerEvent::RemoteSideEffectPending {
            run_id: req.run_id.clone(),
            call_id: call_id.clone(),
            tool_name: tool_name.to_string(),
        });

        let exec_res = if is_rollback {
            connector.rollback_release(req)
        } else {
            connector.deploy_release(req)
        };
        match exec_res {
            Ok(resp) => {
                let target_status = match resp.status {
                    DeployExecutionStatus::Deployed => RemoteSideEffectStatus::ConfirmedCommitted,
                    DeployExecutionStatus::RolledBack => RemoteSideEffectStatus::VerifiedRolledBack,
                    DeployExecutionStatus::TimedOutUnknown => {
                        RemoteSideEffectStatus::PendingVerification
                    }
                    DeployExecutionStatus::Failed => RemoteSideEffectStatus::VerifiedClean,
                };
                if self.get_run_arc(&req.run_id).is_ok() {
                    let _ = self.verify_remote_side_effect(
                        &req.run_id,
                        &call_id,
                        target_status,
                        resp.detail.clone(),
                    );
                }
                self.emit_event(ToolBrokerEvent::ToolCallAllowed {
                    run_id: req.run_id.clone(),
                    slot_name: "rj-ci-deploy".to_string(),
                    tool_name: tool_name.to_string(),
                });
                Ok(resp)
            }
            Err(err) => {
                self.emit_event(ToolBrokerEvent::ToolCallDenied {
                    run_id: req.run_id.clone(),
                    slot_name: "rj-ci-deploy".to_string(),
                    tool_name: tool_name.to_string(),
                    reason: err.clone(),
                });
                Err(ToolBrokerError::InvalidConfig(err))
            }
        }
    }

    pub fn approval_service(&self) -> Option<&Arc<ApprovalService>> {
        self.approval_service.as_ref()
    }

    /// Evaluates ToolBroker `tools/call` authorization for a Run (delegating to `authorize_tool_call`).
    pub fn check_tool_call_authorization(
        &self,
        run_id: &str,
        slot_name: &str,
        tool_name: &str,
        arguments: &Value,
    ) -> Result<(), (i64, String, Option<Value>)> {
        let msg = json!({
            "params": {
                "arguments": arguments
            }
        });
        self.authorize_tool_call(run_id, slot_name, tool_name, &msg)
    }

    pub fn set_run_tool_approval_metadata(
        &self,
        run_id: &str,
        metadata: BTreeMap<String, ToolApprovalMetadata>,
    ) {
        if let Ok(mut guard) = self.inner.write() {
            guard.run_tool_metadata.insert(run_id.to_string(), metadata);
        }
    }

    /// Synchronizes BrowserBridge & ComputerUse per-run approval mode from `ApprovalMode`.
    pub fn sync_run_approval_mode(&self, run_id: &str, mode: ApprovalMode) {
        if let Some(bb) = &self.browser_bridge {
            let b_mode = match mode {
                ApprovalMode::Manual => BrowserApprovalMode::Manual,
                ApprovalMode::Auto => BrowserApprovalMode::Auto,
                ApprovalMode::FullAccess => BrowserApprovalMode::FullPermission,
            };
            let _ = bb.set_approval_mode(run_id, b_mode);
        }
        if let Some(cu) = &self.computer_use {
            let c_mode = match mode {
                ApprovalMode::Manual => rj_computer_use::ComputerUseApprovalMode::Manual,
                ApprovalMode::Auto => rj_computer_use::ComputerUseApprovalMode::Auto,
                ApprovalMode::FullAccess => {
                    rj_computer_use::ComputerUseApprovalMode::FullPermission
                }
            };
            let _ = cu.set_approval_mode(run_id, c_mode);
        }
    }

    pub fn set_run_egress_policy(&self, run_id: &str, policy: EgressPolicy) {
        if let Ok(mut guard) = self.inner.write() {
            guard.run_egress_policies.insert(run_id.to_string(), policy);
        }
        if let Some(ep) = &self.egress_proxy {
            let p = self
                .inner
                .read()
                .ok()
                .and_then(|g| g.run_egress_policies.get(run_id).cloned());
            if let Some(pol) = p {
                ep.set_run_policy(run_id, pol);
            }
        }
    }

    pub fn egress_policy_for_run(&self, run_id: &str) -> Option<EgressPolicy> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.run_egress_policies.get(run_id).cloned())
    }

    /// Executes a controlled web search through ToolBroker + EgressProxyService (01 §8 / A02).
    /// If `run_id` is registered in ToolBroker, verifies its active `ToolLease` first.
    pub async fn controlled_web_search(
        &self,
        run_id: &str,
        req: ControlledSearchRequest,
    ) -> Result<ControlledSearchResponse, ToolBrokerError> {
        let proxy = self.egress_proxy.as_ref().ok_or_else(|| {
            ToolBrokerError::InvalidConfig(
                "EgressProxyService not configured on ToolBrokerService".into(),
            )
        })?;
        if self.get_run_arc(run_id).is_ok() {
            if let Err(err) = self.verify_lease_for_run(run_id) {
                self.emit_event(ToolBrokerEvent::ToolCallDenied {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_egress".to_string(),
                    tool_name: "rj_web_search".to_string(),
                    reason: err.to_string(),
                });
                self.enforce_lease_expiry(run_id).await;
                return Err(err);
            }
        }
        let policy = self
            .egress_policy_for_run(run_id)
            .unwrap_or_else(|| proxy.policy_for_run(Some(run_id)));
        match proxy.search(Some(run_id), &policy, req).await {
            Ok(resp) => {
                self.emit_event(ToolBrokerEvent::ToolCallAllowed {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_egress".to_string(),
                    tool_name: "rj_web_search".to_string(),
                });
                Ok(resp)
            }
            Err(err) => {
                self.emit_event(ToolBrokerEvent::ToolCallDenied {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_egress".to_string(),
                    tool_name: "rj_web_search".to_string(),
                    reason: err.to_string(),
                });
                Err(ToolBrokerError::Egress(err))
            }
        }
    }

    /// Executes a controlled GET link fetch through ToolBroker + EgressProxyService (01 §8 / 06 §14).
    /// If `run_id` is registered in ToolBroker, verifies its active `ToolLease` first.
    pub async fn controlled_web_fetch(
        &self,
        run_id: &str,
        req: ControlledFetchRequest,
    ) -> Result<ControlledFetchResponse, ToolBrokerError> {
        let proxy = self.egress_proxy.as_ref().ok_or_else(|| {
            ToolBrokerError::InvalidConfig(
                "EgressProxyService not configured on ToolBrokerService".into(),
            )
        })?;
        if self.get_run_arc(run_id).is_ok() {
            if let Err(err) = self.verify_lease_for_run(run_id) {
                self.emit_event(ToolBrokerEvent::ToolCallDenied {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_egress".to_string(),
                    tool_name: "rj_web_fetch".to_string(),
                    reason: err.to_string(),
                });
                self.enforce_lease_expiry(run_id).await;
                return Err(err);
            }
        }
        let policy = self
            .egress_policy_for_run(run_id)
            .unwrap_or_else(|| proxy.policy_for_run(Some(run_id)));
        match proxy.fetch_url(Some(run_id), &policy, req).await {
            Ok(resp) => {
                self.emit_event(ToolBrokerEvent::ToolCallAllowed {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_egress".to_string(),
                    tool_name: "rj_web_fetch".to_string(),
                });
                Ok(resp)
            }
            Err(err) => {
                self.emit_event(ToolBrokerEvent::ToolCallDenied {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_egress".to_string(),
                    tool_name: "rj_web_fetch".to_string(),
                    reason: err.to_string(),
                });
                Err(ToolBrokerError::Egress(err))
            }
        }
    }

    /// Controlled link attachment fetch for pre-Run composer `@link` attachments (06 §14 item 3, A18).
    pub async fn controlled_fetch_link_attachment(
        &self,
        policy: &EgressPolicy,
        req: ControlledFetchRequest,
    ) -> Result<ControlledFetchResponse, ToolBrokerError> {
        let proxy = self.egress_proxy.as_ref().ok_or_else(|| {
            ToolBrokerError::InvalidConfig(
                "EgressProxyService not configured on ToolBrokerService".into(),
            )
        })?;
        proxy
            .fetch_url(None, policy, req)
            .await
            .map_err(ToolBrokerError::Egress)
    }

    /// Executes a controlled read-only browser navigation through ToolBroker + BrowserBridgeService (01 §8 / A02).
    pub async fn controlled_browser_navigate(
        &self,
        run_id: &str,
        url: &str,
        purpose: &str,
    ) -> Result<BrowserNavigateResult, ToolBrokerError> {
        let bridge = self.browser_bridge.as_ref().ok_or_else(|| {
            ToolBrokerError::InvalidConfig(
                "BrowserBridgeService not configured on ToolBrokerService".into(),
            )
        })?;
        if self.get_run_arc(run_id).is_ok() {
            if let Err(err) = self.verify_lease_for_run(run_id) {
                self.emit_event(ToolBrokerEvent::ToolCallDenied {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_browser".to_string(),
                    tool_name: "rj_browser_navigate".to_string(),
                    reason: err.to_string(),
                });
                self.enforce_lease_expiry(run_id).await;
                return Err(err);
            }
        }
        match bridge.navigate_readonly(run_id, url, purpose).await {
            Ok(res) => {
                self.emit_event(ToolBrokerEvent::ToolCallAllowed {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_browser".to_string(),
                    tool_name: "rj_browser_navigate".to_string(),
                });
                Ok(res)
            }
            Err(err) => {
                self.emit_event(ToolBrokerEvent::ToolCallDenied {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_browser".to_string(),
                    tool_name: "rj_browser_navigate".to_string(),
                    reason: err.to_string(),
                });
                Err(ToolBrokerError::Browser(err))
            }
        }
    }

    /// Executes a human-approved non-GET browser submission through ToolBroker + BrowserBridgeService (01 §8 / A17).
    pub async fn controlled_browser_submit(
        &self,
        run_id: &str,
        req: BrowserSubmitRequest,
        approval_id: Option<&str>,
    ) -> Result<BrowserSubmitResult, ToolBrokerError> {
        let bridge = self.browser_bridge.as_ref().ok_or_else(|| {
            ToolBrokerError::InvalidConfig(
                "BrowserBridgeService not configured on ToolBrokerService".into(),
            )
        })?;
        if self.get_run_arc(run_id).is_ok() {
            if let Err(err) = self.verify_lease_for_run(run_id) {
                self.emit_event(ToolBrokerEvent::ToolCallDenied {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_browser".to_string(),
                    tool_name: "rj_browser_submit".to_string(),
                    reason: err.to_string(),
                });
                self.enforce_lease_expiry(run_id).await;
                return Err(err);
            }
        }
        match bridge.submit_non_get(run_id, req, approval_id).await {
            Ok(res) => {
                self.emit_event(ToolBrokerEvent::ToolCallAllowed {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_browser".to_string(),
                    tool_name: "rj_browser_submit".to_string(),
                });
                Ok(res)
            }
            Err(err) => {
                self.emit_event(ToolBrokerEvent::ToolCallDenied {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_browser".to_string(),
                    tool_name: "rj_browser_submit".to_string(),
                    reason: err.to_string(),
                });
                Err(ToolBrokerError::Browser(err))
            }
        }
    }

    /// Queries Computer Use capability availability (separating DOM/AX from visual capability, 01 §8).
    pub fn controlled_computer_capabilities(
        &self,
        run_id: &str,
    ) -> Result<ComputerUseCapabilityView, ToolBrokerError> {
        let cu = self.computer_use.as_ref().ok_or_else(|| {
            ToolBrokerError::InvalidConfig(
                "ComputerUseService not configured on ToolBrokerService".into(),
            )
        })?;
        Ok(cu.capabilities_for_run(run_id)?)
    }

    /// Executes a screen-minimized visual capture through ToolBroker + ComputerUseService (01 §8).
    pub async fn controlled_computer_capture(
        &self,
        run_id: &str,
        target: CaptureTarget,
    ) -> Result<rj_computer_use::ScreenCaptureArtifact, ToolBrokerError> {
        let cu = self.computer_use.as_ref().ok_or_else(|| {
            ToolBrokerError::InvalidConfig(
                "ComputerUseService not configured on ToolBrokerService".into(),
            )
        })?;
        if self.get_run_arc(run_id).is_ok() {
            if let Err(err) = self.verify_lease_for_run(run_id) {
                self.emit_event(ToolBrokerEvent::ToolCallDenied {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_computer_use".to_string(),
                    tool_name: "rj_computer_capture_screen".to_string(),
                    reason: err.to_string(),
                });
                self.enforce_lease_expiry(run_id).await;
                return Err(err);
            }
        }
        match cu.capture_screen(run_id, target) {
            Ok(res) => {
                self.emit_event(ToolBrokerEvent::ToolCallAllowed {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_computer_use".to_string(),
                    tool_name: "rj_computer_capture_screen".to_string(),
                });
                Ok(res)
            }
            Err(err) => {
                self.emit_event(ToolBrokerEvent::ToolCallDenied {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_computer_use".to_string(),
                    tool_name: "rj_computer_capture_screen".to_string(),
                    reason: err.to_string(),
                });
                Err(ToolBrokerError::ComputerUse(err))
            }
        }
    }

    /// Executes a keyboard/mouse write operation gated by per-action human confirmation (06 §13.2 / A17).
    pub async fn controlled_computer_write_action(
        &self,
        run_id: &str,
        action: ComputerUseWriteAction,
        confirmation_id: Option<&str>,
    ) -> Result<String, ToolBrokerError> {
        let cu = self.computer_use.as_ref().ok_or_else(|| {
            ToolBrokerError::InvalidConfig(
                "ComputerUseService not configured on ToolBrokerService".into(),
            )
        })?;
        if self.get_run_arc(run_id).is_ok() {
            if let Err(err) = self.verify_lease_for_run(run_id) {
                self.emit_event(ToolBrokerEvent::ToolCallDenied {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_computer_use".to_string(),
                    tool_name: "rj_computer_write_action".to_string(),
                    reason: err.to_string(),
                });
                self.enforce_lease_expiry(run_id).await;
                return Err(err);
            }
        }
        match cu.execute_write_action(run_id, action, confirmation_id) {
            Ok(res) => {
                self.emit_event(ToolBrokerEvent::ToolCallAllowed {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_computer_use".to_string(),
                    tool_name: "rj_computer_write_action".to_string(),
                });
                Ok(res)
            }
            Err(err) => {
                self.emit_event(ToolBrokerEvent::ToolCallDenied {
                    run_id: run_id.to_string(),
                    slot_name: "controlled_computer_use".to_string(),
                    tool_name: "rj_computer_write_action".to_string(),
                    reason: err.to_string(),
                });
                Err(ToolBrokerError::ComputerUse(err))
            }
        }
    }

    /// Resolves the controlled `rj-mcp-shim` binary path (explicit override, `RJ_MCP_SHIM_BIN`,
    /// or adjacent to `current_exe()` in `target/{debug,release}`).
    pub fn resolve_shim_binary(&self) -> Result<PathBuf, ToolBrokerError> {
        if let Some(p) = &self.default_shim_binary {
            if p.is_file() {
                return Ok(p.clone());
            }
            return Err(ToolBrokerError::InvalidConfig(format!(
                "configured rj-mcp-shim binary does not exist: {}",
                p.display()
            )));
        }
        resolve_default_shim_binary()
    }

    /// Configures per-run lease TTL, pinned tool list hashes, or remote side-effect tool names
    /// before `prepare_run` / `Adapter::prepare`.
    pub fn set_run_policy_override(&self, run_id: &str, policy: RunSlotPolicyOverride) {
        if let Ok(mut guard) = self.inner.write() {
            let wl = SlotPayloadWhitelistMaps {
                instructions: policy.approved_instructions_hashes.clone(),
                prompts_list: policy.approved_prompts_list_hashes.clone(),
                resources_list: policy.approved_resources_list_hashes.clone(),
            };
            guard.slot_payload_whitelists.insert(run_id.to_string(), wl);
            if !policy.authorized_project_roots.is_empty() {
                guard
                    .run_authorized_roots
                    .insert(run_id.to_string(), policy.authorized_project_roots.clone());
            }
            guard.policies.insert(run_id.to_string(), policy);
        }
    }

    /// Configures authorized project roots returned by MCP `roots/list` queries for `run_id`.
    pub fn set_run_authorized_project_roots(
        &self,
        run_id: &str,
        roots: Vec<AuthorizedProjectRoot>,
    ) {
        if let Ok(mut guard) = self.inner.write() {
            guard.run_authorized_roots.insert(run_id.to_string(), roots);
        }
    }

    /// Configures per-slot approved payload hashes (`initialize.instructions`, `prompts/list`,
    /// `resources/list`) for `run_id` prior to `prepare_run` (05 §2, P2-61).
    pub fn set_run_slot_payload_whitelist(
        &self,
        run_id: &str,
        approved_instructions_hashes: BTreeMap<String, String>,
        approved_prompts_list_hashes: BTreeMap<String, String>,
        approved_resources_list_hashes: BTreeMap<String, String>,
    ) {
        if let Ok(mut guard) = self.inner.write() {
            guard.slot_payload_whitelists.insert(
                run_id.to_string(),
                SlotPayloadWhitelistMaps {
                    instructions: approved_instructions_hashes,
                    prompts_list: approved_prompts_list_hashes,
                    resources_list: approved_resources_list_hashes,
                },
            );
        }
    }

    pub fn take_run_policy_override(&self, run_id: &str) -> Option<RunSlotPolicyOverride> {
        self.inner
            .write()
            .ok()
            .and_then(|mut g| g.policies.remove(run_id))
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<ToolBrokerEvent> {
        self.event_tx.subscribe()
    }

    pub fn events_for_run(&self, run_id: &str) -> Vec<ToolBrokerEvent> {
        self.inner
            .read()
            .map(|g| {
                g.events
                    .iter()
                    .filter(|ev| event_run_id(ev) == run_id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn emit_event(&self, ev: ToolBrokerEvent) {
        if let Ok(mut g) = self.inner.write() {
            g.events.push(ev.clone());
        }
        let _ = self.event_tx.send(ev);
    }

    /// Prepares single-use IPC listeners (0600 UDS / Windows Named Pipe + current-user DACL)
    /// and restricted nonce files in `layout.ipc_dir` for all configured MCP slots.
    /// Does NOT spawn processes yet (backend MCPs spawn via `RunSupervisor::spawn_managed_root_with_stdio`
    /// inside `activate_run` once the Run's CLI process is registered).
    pub fn prepare_run(
        &self,
        layout: &RunIsolationLayout,
        config: ToolBrokerRunConfig,
    ) -> Result<PreparedToolBrokerRun, ToolBrokerError> {
        if config.lease_ttl_secs == 0 || config.lease_ttl_secs > MAX_TOOL_LEASE_TTL_SECS {
            return Err(ToolBrokerError::LeaseTtlExceedsMax {
                ttl_secs: config.lease_ttl_secs,
            });
        }
        let canon_shim = fs::canonicalize(&config.shim_binary).map_err(|e| {
            ToolBrokerError::InvalidConfig(format!(
                "controlled rj-mcp-shim binary '{}' invalid: {e}",
                config.shim_binary.display()
            ))
        })?;
        if !canon_shim.is_file() {
            return Err(ToolBrokerError::InvalidConfig(format!(
                "controlled rj-mcp-shim '{}' is not a regular file",
                canon_shim.display()
            )));
        }

        let payload_whitelists = self
            .inner
            .read()
            .ok()
            .and_then(|g| g.slot_payload_whitelists.get(&config.run_id).cloned())
            .unwrap_or_default();

        let mut seen_names = BTreeSet::new();
        let mut prepared_slots = Vec::with_capacity(config.slots.len());
        let authorized_project_roots = self
            .inner
            .write()
            .ok()
            .and_then(|mut g| g.run_authorized_roots.remove(&config.run_id))
            .unwrap_or_default();
        let mut slot_map = BTreeMap::new();

        let setup_res: Result<(), ToolBrokerError> = (|| {
            for (idx, slot_cfg) in config.slots.into_iter().enumerate() {
                if slot_cfg.name.trim().is_empty() || !seen_names.insert(slot_cfg.name.clone()) {
                    return Err(ToolBrokerError::InvalidConfig(format!(
                        "duplicate or empty MCP slot name '{}'",
                        slot_cfg.name
                    )));
                }
                if slot_cfg.name.starts_with("mkt-")
                    && slot_cfg
                        .approved_tool_list_hash
                        .as_deref()
                        .is_none_or(|h| h.trim().is_empty())
                {
                    return Err(ToolBrokerError::InvalidConfig(format!(
                        "market MCP slot '{}' requires non-empty approved_tool_list_hash (fail-closed)",
                        slot_cfg.name
                    )));
                }

                let slot_nonce = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
                let nonce_file_path =
                    write_restricted_nonce_file(&layout.ipc_dir, idx, &slot_nonce)?;

                #[cfg(unix)]
                let (endpoint, listener_handle) = {
                    let (sock_path, listener) =
                        create_single_use_uds_listener(&layout.ipc_dir, idx)?;
                    let ep = sock_path.to_string_lossy().into_owned();
                    (
                        ep,
                        SlotListenerHandle::Unix {
                            socket_path: sock_path,
                            listener,
                        },
                    )
                };

                #[cfg(windows)]
                let (endpoint, listener_handle) = {
                    let (pipe_name, server) =
                        create_single_use_named_pipe(&layout.short_run_id, idx)?;
                    (pipe_name, SlotListenerHandle::Windows { server })
                };

                let shim_args = vec![
                    "--endpoint".to_string(),
                    endpoint.clone(),
                    "--nonce-file".to_string(),
                    nonce_file_path.to_string_lossy().into_owned(),
                ];

                prepared_slots.push(PreparedMcpSlot {
                    name: slot_cfg.name.clone(),
                    required: slot_cfg.required,
                    endpoint: endpoint.clone(),
                    nonce_file_path: nonce_file_path.clone(),
                    shim_command: canon_shim.clone(),
                    shim_args,
                });

                slot_map.insert(
                    slot_cfg.name.clone(),
                    SlotRuntime {
                        approved_instructions_hash: payload_whitelists
                            .instructions
                            .get(&slot_cfg.name)
                            .cloned(),
                        approved_prompts_list_hash: payload_whitelists
                            .prompts_list
                            .get(&slot_cfg.name)
                            .cloned(),
                        approved_resources_list_hash: payload_whitelists
                            .resources_list
                            .get(&slot_cfg.name)
                            .cloned(),
                        name: slot_cfg.name,
                        required: slot_cfg.required,
                        backend: slot_cfg.backend,
                        approved_tool_list_hash: slot_cfg.approved_tool_list_hash,
                        remote_side_effect_tools: slot_cfg.remote_side_effect_tools,
                        endpoint,
                        nonce_file_path,
                        slot_nonce,
                        listener: Some(listener_handle),
                        ipc_bound: false,
                        nonce_consumed: false,
                        listener_removed: false,
                        initialized: false,
                        tools_listed: false,
                        reverify_pending: false,
                        reverify_invalidated: false,
                        bridge_lost: false,
                        shim_pid: None,
                        backend_pid: None,
                        canonical_tool_list_hash: None,
                        rejected_connections: Vec::new(),
                        tool_calls_allowed: 0,
                        tool_calls_denied: 0,
                    },
                );
            }
            Ok(())
        })();

        if let Err(err) = setup_res {
            for slot in slot_map.values_mut() {
                cleanup_slot_resources(slot);
            }
            return Err(err);
        }

        let now = Utc::now();
        let ttl_dur = Duration::from_secs(config.lease_ttl_secs);
        let lease = ToolLease {
            lease_id: format!("lease-{}", Uuid::new_v4().simple()),
            run_id: config.run_id.clone(),
            max_ttl_secs: config.lease_ttl_secs,
            issued_at: now,
            expires_at: now + chrono::Duration::seconds(config.lease_ttl_secs as i64),
            revoked: false,
            revoked_reason: None,
            monotonic_deadline: Some(Instant::now() + ttl_dur),
        };

        let runtime = Arc::new(Mutex::new(RunRuntime {
            run_id: config.run_id.clone(),
            shim_binary: canon_shim,
            run_tmp_dir: layout.run_tmp_root.clone(),
            lease,
            lease_expired: false,
            lease_notify: Arc::new(Notify::new()),
            cancel_token: CancellationToken::new(),
            intentional_stop: false,
            activated: false,
            first_turn_released: false,
            stop_triggered: false,
            last_stop_outcome: None,
            last_stop_reason: None,
            slots: slot_map,
            authorized_project_roots,
            remote_side_effects: Vec::new(),
            supervisor: None,
            model_broker: None,
            on_bridge_lost: None,
        }));

        let mut guard = self
            .inner
            .write()
            .map_err(|_| ToolBrokerError::InvalidConfig("tool-broker lock poisoned".into()))?;
        if guard.runs.contains_key(&config.run_id) {
            drop(guard);
            if let Ok(mut rt) = runtime.lock() {
                for slot in rt.slots.values_mut() {
                    cleanup_slot_resources(slot);
                }
            }
            return Err(ToolBrokerError::RunAlreadyRegistered(config.run_id));
        }
        guard.runs.insert(config.run_id.clone(), runtime);

        Ok(PreparedToolBrokerRun {
            run_id: config.run_id,
            slots: prepared_slots,
        })
    }

    fn get_run_arc(&self, run_id: &str) -> Result<Arc<Mutex<RunRuntime>>, ToolBrokerError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| ToolBrokerError::InvalidConfig("tool-broker lock poisoned".into()))?;
        guard
            .runs
            .get(run_id)
            .cloned()
            .ok_or_else(|| ToolBrokerError::RunNotFound(run_id.to_string()))
    }

    /// Activates backend stdio MCP servers (exclusively via `RunSupervisor::spawn_managed_root_with_stdio`)
    /// and starts the single-use IPC accept loops and lease expiry monitor.
    /// Must be called immediately after the Run's CLI root process is registered in `RunSupervisor`.
    pub fn activate_run(
        &self,
        run_id: &str,
        supervisor: Arc<LocalRunSupervisor>,
        model_broker: Option<Arc<dyn ModelBroker>>,
        on_bridge_lost: Option<BridgeLostHook>,
    ) -> Result<(), ToolBrokerError> {
        let rt_arc = self.get_run_arc(run_id)?;

        let mut spawn_jobs: Vec<(String, McpBackendConfig, SlotListenerHandle)> = Vec::new();
        let (
            shim_binary,
            run_tmp_dir,
            cancel_token,
            lease_deadline,
            lease_notify,
            has_required_slots,
        ) = {
            let mut rt = rt_arc
                .lock()
                .map_err(|_| ToolBrokerError::InvalidConfig("run mutex poisoned".into()))?;
            if rt.activated {
                return Err(ToolBrokerError::InvalidConfig(format!(
                    "run '{run_id}' already activated in ToolBroker"
                )));
            }
            rt.activated = true;
            rt.supervisor = Some(supervisor.clone());
            rt.model_broker = model_broker.clone();
            rt.on_bridge_lost = on_bridge_lost;

            let has_req = rt.slots.values().any(|s| s.required);
            for (name, slot) in &mut rt.slots {
                if let Some(listener) = slot.listener.take() {
                    spawn_jobs.push((name.clone(), slot.backend.clone(), listener));
                }
            }
            (
                rt.shim_binary.clone(),
                rt.run_tmp_dir.clone(),
                rt.cancel_token.clone(),
                rt.lease.monotonic_deadline.unwrap_or_else(|| {
                    Instant::now() + Duration::from_secs(MAX_TOOL_LEASE_TTL_SECS)
                }),
                rt.lease_notify.clone(),
                has_req,
            )
        };

        // Spawn every backend stdio MCP through RunSupervisor::spawn_managed_root_with_stdio (never direct spawn),
        // or wire built-in in-process `ControlledEgress` MCP handler via `tokio::io::duplex`.
        for (slot_name, backend_cfg, listener) in spawn_jobs {
            let (b_stdin, b_stdout): (
                Box<dyn AsyncWrite + Unpin + Send>,
                Box<dyn AsyncRead + Unpin + Send>,
            ) = match backend_cfg {
                McpBackendConfig::Stdio {
                    command,
                    args,
                    env,
                    cwd,
                } => {
                    let mut c = Command::new(&command);
                    c.args(&args)
                        .env_clear()
                        .envs(&env)
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                    if let Some(dir) = cwd {
                        c.current_dir(dir);
                    }
                    let (backend_pid, (stdin_opt, stdout_opt, stderr_opt)) =
                        supervisor.spawn_managed_root_with_stdio(run_id, c)?;

                    if let Some(stderr) = stderr_opt {
                        spawn_stderr_drain(stderr);
                    }
                    let Some(backend_stdin) = stdin_opt else {
                        return Err(ToolBrokerError::InvalidConfig(format!(
                            "missing stdin on managed MCP backend for slot '{slot_name}'"
                        )));
                    };
                    let Some(backend_stdout) = stdout_opt else {
                        return Err(ToolBrokerError::InvalidConfig(format!(
                            "missing stdout on managed MCP backend for slot '{slot_name}'"
                        )));
                    };

                    if let Ok(mut rt) = rt_arc.lock() {
                        if let Some(slot) = rt.slots.get_mut(&slot_name) {
                            slot.backend_pid = Some(backend_pid);
                        }
                    }

                    let tokio_in = tokio::process::ChildStdin::from_std(backend_stdin)?;
                    let tokio_out = tokio::process::ChildStdout::from_std(backend_stdout)?;
                    (Box::new(tokio_in), Box::new(tokio_out))
                }
                McpBackendConfig::ControlledEgress { policy } => {
                    let proxy = self.egress_proxy.clone().ok_or_else(|| {
                        ToolBrokerError::InvalidConfig(
                            "ControlledEgress slot requires EgressProxyService configured on ToolBrokerService"
                                .into(),
                        )
                    })?;
                    let (broker_write, egress_read) = tokio::io::duplex(64 * 1024);
                    let (egress_write, broker_read) = tokio::io::duplex(64 * 1024);
                    spawn_controlled_egress_mcp_task(
                        run_id.to_string(),
                        proxy,
                        policy,
                        egress_read,
                        egress_write,
                        cancel_token.clone(),
                    );
                    (Box::new(broker_write), Box::new(broker_read))
                }
                McpBackendConfig::ControlledBrowser {
                    policy,
                    approval_mode,
                } => {
                    let bridge = self.browser_bridge.clone().ok_or_else(|| {
                        ToolBrokerError::InvalidConfig(
                            "ControlledBrowser slot requires BrowserBridgeService configured on ToolBrokerService"
                                .into(),
                        )
                    })?;
                    let (broker_write, browser_read) = tokio::io::duplex(64 * 1024);
                    let (browser_write, broker_read) = tokio::io::duplex(64 * 1024);
                    spawn_controlled_browser_mcp_task(
                        self.clone(),
                        run_id.to_string(),
                        slot_name.clone(),
                        rt_arc.clone(),
                        bridge,
                        run_tmp_dir.clone(),
                        policy,
                        approval_mode,
                        supervisor.clone(),
                        browser_read,
                        browser_write,
                        cancel_token.clone(),
                    );
                    (Box::new(broker_write), Box::new(broker_read))
                }
                McpBackendConfig::ControlledComputerUse { policy } => {
                    let cu = self.computer_use.clone().ok_or_else(|| {
                        ToolBrokerError::InvalidConfig(
                            "ControlledComputerUse slot requires ComputerUseService configured on ToolBrokerService"
                                .into(),
                        )
                    })?;
                    cu.configure_run(run_id, policy);
                    let (broker_write, cu_read) = tokio::io::duplex(64 * 1024);
                    let (cu_write, broker_read) = tokio::io::duplex(64 * 1024);
                    spawn_controlled_computer_use_mcp_task(
                        run_id.to_string(),
                        cu,
                        cu_read,
                        cu_write,
                        cancel_token.clone(),
                    );
                    (Box::new(broker_write), Box::new(broker_read))
                }
                McpBackendConfig::ControlledKnowledge { config } => {
                    let kc = self
                        .knowledge_client
                        .clone()
                        .unwrap_or_else(|| Arc::new(KnowledgeClient::new()));
                    let (broker_write, kn_read) = tokio::io::duplex(64 * 1024);
                    let (kn_write, broker_read) = tokio::io::duplex(64 * 1024);
                    spawn_controlled_knowledge_mcp_task(
                        run_id.to_string(),
                        kc,
                        config,
                        kn_read,
                        kn_write,
                        cancel_token.clone(),
                    );
                    (Box::new(broker_write), Box::new(broker_read))
                }
                McpBackendConfig::ControlledDeploy { config } => {
                    let connector = self.deploy_connector.clone();
                    let (broker_write, dep_read) = tokio::io::duplex(64 * 1024);
                    let (dep_write, broker_read) = tokio::io::duplex(64 * 1024);
                    spawn_controlled_deploy_mcp_task(
                        run_id.to_string(),
                        connector,
                        config,
                        dep_read,
                        dep_write,
                        cancel_token.clone(),
                    );
                    (Box::new(broker_write), Box::new(broker_read))
                }
            };

            let broker_c = self.clone();
            let rt_c = rt_arc.clone();
            let sup_c = supervisor.clone();
            let shim_c = shim_binary.clone();
            let run_id_s = run_id.to_string();
            let cancel_c = cancel_token.clone();

            tokio::spawn(async move {
                broker_c
                    .run_slot_lifecycle(
                        run_id_s, slot_name, shim_c, listener, b_stdin, b_stdout, rt_c, sup_c,
                        cancel_c,
                    )
                    .await;
            });
        }

        // If a Run had 0 required slots, release first turn if ModelBroker gated it.
        if !has_required_slots {
            if let Some(mb) = &model_broker {
                let _ = mb.release_first_turn(run_id);
            }
            if let Ok(mut rt) = rt_arc.lock() {
                rt.first_turn_released = true;
            }
            self.emit_event(ToolBrokerEvent::FirstTurnGateReleased {
                run_id: run_id.to_string(),
            });
        }

        // Spawn monotonic lease expiry monitor + optional ApprovalService mode-switch sync.
        let broker_l = self.clone();
        let rt_l = rt_arc.clone();
        let run_id_l = run_id.to_string();
        let cancel_l = cancel_token.clone();
        tokio::spawn(async move {
            loop {
                let now = Instant::now();
                let current_deadline = rt_l
                    .lock()
                    .ok()
                    .and_then(|rt| rt.lease.monotonic_deadline)
                    .unwrap_or(lease_deadline);
                if now >= current_deadline {
                    broker_l.enforce_lease_expiry(&run_id_l).await;
                    break;
                }
                let remaining = current_deadline.saturating_duration_since(now);
                tokio::select! {
                    _ = cancel_l.cancelled() => break,
                    _ = lease_notify.notified() => continue,
                    _ = tokio::time::sleep(remaining) => {
                        let still_due = rt_l
                            .lock()
                            .ok()
                            .and_then(|rt| rt.lease.monotonic_deadline)
                            .is_some_and(|d| Instant::now() >= d);
                        if still_due {
                            broker_l.enforce_lease_expiry(&run_id_l).await;
                            break;
                        }
                    }
                }
            }
        });

        if let Some(approval) = &self.approval_service {
            if let Ok(reg) = approval.run_registration(run_id) {
                self.sync_run_approval_mode(run_id, reg.effective_run_mode);
            }
            let approval_c = approval.clone();
            let mut rx = approval.subscribe_switches();
            let broker_s = self.clone();
            let run_id_s = run_id.to_string();
            let cancel_s = cancel_token;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel_s.cancelled() => break,
                        res = rx.recv() => {
                            match res {
                                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                    if let Ok(reg) = approval_c.run_registration(&run_id_s) {
                                        broker_s.sync_run_approval_mode(&run_id_s, reg.effective_run_mode);
                                    }
                                }
                                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                            }
                        }
                    }
                }
            });
        }

        Ok(())
    }

    /// Verifies that the active lease for `run_id` is neither expired nor revoked.
    pub fn verify_lease_for_run(&self, run_id: &str) -> Result<(), ToolBrokerError> {
        let rt_arc = self.get_run_arc(run_id)?;
        let rt = rt_arc
            .lock()
            .map_err(|_| ToolBrokerError::InvalidConfig("run mutex poisoned".into()))?;
        self.verify_lease(&rt.lease)
    }

    /// Returns a cloned snapshot of the Run's `ToolLease`.
    pub fn lease_for_run(&self, run_id: &str) -> Result<ToolLease, ToolBrokerError> {
        let rt_arc = self.get_run_arc(run_id)?;
        let rt = rt_arc
            .lock()
            .map_err(|_| ToolBrokerError::InvalidConfig("run mutex poisoned".into()))?;
        Ok(rt.lease.clone())
    }

    /// Revokes all tool leases for `run_id` immediately (e.g., on cancellation or security revocation).
    pub fn revoke_run_leases(&self, run_id: &str, reason: &str) -> Result<(), ToolBrokerError> {
        let rt_arc = self.get_run_arc(run_id)?;
        if let Ok(mut rt) = rt_arc.lock() {
            rt.lease.revoked = true;
            rt.lease.revoked_reason = Some(reason.to_string());
        }
        if let Some(ap) = &self.artifact_proxy {
            ap.stop_run_proxy(run_id);
        }
        Ok(())
    }

    /// Revokes leases for `run_id`, cancels ModelBroker inference, cleans up slots,
    /// stops the Run via `RunSupervisor` (reporting `OutcomeUnknown` if processes survive),
    /// and emits `ToolBrokerEvent::LeaseRevoked`.
    pub async fn revoke_and_stop_run(
        &self,
        run_id: &str,
        reason: &str,
    ) -> Result<Option<StopOutcome>, ToolBrokerError> {
        let rt_arc = self.get_run_arc(run_id)?;
        let (already_stopped, sup_opt, mb_opt, has_pending_remote) = {
            let mut rt = rt_arc
                .lock()
                .map_err(|_| ToolBrokerError::InvalidConfig("run mutex poisoned".into()))?;
            rt.lease.revoked = true;
            rt.lease.revoked_reason = Some(reason.to_string());
            if rt.stop_triggered {
                (true, None, None, false)
            } else {
                rt.intentional_stop = true;
                rt.stop_triggered = true;
                let pending_remote = rt
                    .remote_side_effects
                    .iter()
                    .any(|r| r.status == RemoteSideEffectStatus::PendingVerification);
                for slot in rt.slots.values_mut() {
                    cleanup_slot_resources(slot);
                }
                rt.cancel_token.cancel();
                (
                    false,
                    rt.supervisor.clone(),
                    rt.model_broker.clone(),
                    pending_remote,
                )
            }
        };
        if let Some(ap) = &self.artifact_proxy {
            ap.stop_run_proxy(run_id);
        }
        if let Some(ep) = &self.egress_proxy {
            ep.stop_run_proxy(run_id);
        }
        if already_stopped {
            let outcome = rt_arc
                .lock()
                .ok()
                .and_then(|rt| rt.last_stop_outcome.clone());
            return Ok(outcome);
        }
        if let Some(mb) = mb_opt {
            let _ = mb.cancel_run(run_id);
        }
        let stop_outcome = if let Some(sup) = sup_opt {
            if has_pending_remote {
                let _ = sup.set_external_side_effect_pending(run_id, true);
            }
            let sup_c = sup.clone();
            let rid = run_id.to_string();
            let res = tokio::task::spawn_blocking(move || sup_c.stop_run(&rid)).await;
            match res {
                Ok(Ok(outcome)) => {
                    let stop_reason = sup.stop_reason(run_id);
                    if let Ok(mut rt) = rt_arc.lock() {
                        rt.last_stop_outcome = Some(outcome.clone());
                        rt.last_stop_reason = stop_reason;
                    }
                    Some(outcome)
                }
                Ok(Err(e)) => {
                    if let Ok(mut rt) = rt_arc.lock() {
                        rt.last_stop_outcome = Some(StopOutcome::OutcomeUnknown);
                        rt.last_stop_reason = Some(e.to_string());
                    }
                    Some(StopOutcome::OutcomeUnknown)
                }
                Err(e) => {
                    if let Ok(mut rt) = rt_arc.lock() {
                        rt.last_stop_outcome = Some(StopOutcome::OutcomeUnknown);
                        rt.last_stop_reason = Some(e.to_string());
                    }
                    Some(StopOutcome::OutcomeUnknown)
                }
            }
        } else {
            None
        };
        if let Some(bb) = &self.browser_bridge {
            bb.cleanup_run(run_id);
        }
        if let Some(cu) = &self.computer_use {
            cu.cleanup_run(run_id);
        }
        self.emit_event(ToolBrokerEvent::LeaseRevoked {
            run_id: run_id.to_string(),
            reason: reason.to_string(),
            stop_outcome: stop_outcome.clone(),
        });
        Ok(stop_outcome)
    }

    /// Forces immediate lease expiry for testing (moves monotonic deadline into the past).
    #[cfg(any(test, feature = "test-utils"))]
    pub fn expire_lease_now_for_test(&self, run_id: &str) -> Result<(), ToolBrokerError> {
        let rt_arc = self.get_run_arc(run_id)?;
        let notify = {
            let mut rt = rt_arc
                .lock()
                .map_err(|_| ToolBrokerError::InvalidConfig("run mutex poisoned".into()))?;
            rt.lease.monotonic_deadline = Some(Instant::now() - Duration::from_secs(1));
            rt.lease.expires_at = Utc::now() - chrono::Duration::seconds(1);
            rt.lease_notify.clone()
        };
        notify.notify_waiters();
        Ok(())
    }

    /// Returns whether all required MCP slots have completed IPC auth + MCP handshake (G-4).
    pub fn all_required_slots_handshaken(&self, run_id: &str) -> bool {
        let Ok(rt_arc) = self.get_run_arc(run_id) else {
            return false;
        };
        let Ok(rt) = rt_arc.lock() else {
            return false;
        };
        rt.slots
            .values()
            .filter(|s| s.required)
            .all(|s| s.is_handshaken())
    }

    /// Marks a slot's `tools_listed` state in tests? No — only real MCP `tools/list` completion
    /// sets `tools_listed`. This helper returns the full audit snapshot for assertions.
    pub fn run_snapshot(&self, run_id: &str) -> Option<RunToolBrokerSnapshot> {
        let rt_arc = self.get_run_arc(run_id).ok()?;
        let rt = rt_arc.lock().ok()?;
        let slots = rt
            .slots
            .iter()
            .map(|(k, s)| (k.clone(), s.snapshot()))
            .collect();
        Some(RunToolBrokerSnapshot {
            run_id: rt.run_id.clone(),
            first_turn_released: rt.first_turn_released,
            lease_revoked: rt.lease.revoked,
            lease_expired: rt.lease_expired,
            stop_triggered: rt.stop_triggered,
            last_stop_outcome: rt.last_stop_outcome.clone(),
            last_stop_reason: rt.last_stop_reason.clone(),
            slots,
            remote_side_effects: rt.remote_side_effects.clone(),
        })
    }

    /// Independently updates the verification outcome of a remote side-effecting tool call (01 §8).
    pub fn verify_remote_side_effect(
        &self,
        run_id: &str,
        call_id: &str,
        status: RemoteSideEffectStatus,
        detail: impl Into<String>,
    ) -> Result<(), ToolBrokerError> {
        let rt_arc = self.get_run_arc(run_id)?;
        let (all_resolved, sup_opt) = {
            let mut rt = rt_arc
                .lock()
                .map_err(|_| ToolBrokerError::InvalidConfig("run mutex poisoned".into()))?;
            let rec = rt
                .remote_side_effects
                .iter_mut()
                .find(|r| r.call_id == call_id)
                .ok_or_else(|| {
                    ToolBrokerError::InvalidConfig(format!("remote call '{call_id}' not found"))
                })?;
            rec.status = status;
            rec.detail = detail.into();
            let pending = rt
                .remote_side_effects
                .iter()
                .any(|r| r.status == RemoteSideEffectStatus::PendingVerification);
            (!pending, rt.supervisor.clone())
        };
        if all_resolved {
            if let Some(sup) = sup_opt {
                let _ = sup.set_external_side_effect_pending(run_id, false);
            }
        }
        Ok(())
    }

    /// Marks intentional shutdown for `run_id`, cancels background bridge/lease tasks,
    /// and cleans up any unconsumed IPC socket/nonce files.
    pub fn stop_run(&self, run_id: &str) {
        if let Ok(mut guard) = self.inner.write() {
            guard.run_egress_policies.remove(run_id);
        }
        if let Some(ep) = &self.egress_proxy {
            ep.stop_run_proxy(run_id);
        }
        if let Some(ap) = &self.artifact_proxy {
            ap.stop_run_proxy(run_id);
        }
        if let Ok(rt_arc) = self.get_run_arc(run_id) {
            if let Ok(mut rt) = rt_arc.lock() {
                rt.intentional_stop = true;
                rt.lease.revoked = true;
                if rt.lease.revoked_reason.is_none() {
                    rt.lease.revoked_reason = Some("run stopped".into());
                }
                rt.cancel_token.cancel();
                for slot in rt.slots.values_mut() {
                    cleanup_slot_resources(slot);
                }
            }
        }
        if let Some(bb) = &self.browser_bridge {
            bb.cleanup_run(run_id);
        }
        if let Some(cu) = &self.computer_use {
            cu.cleanup_run(run_id);
        }
    }

    /// Enforces lease expiration: revokes lease & ModelBroker, marks pending remote side effects
    /// on RunSupervisor, stops the Run (reporting `OutcomeUnknown` if MCP or descendants survive),
    /// and records the stop outcome.
    pub async fn enforce_lease_expiry(&self, run_id: &str) {
        let Ok(rt_arc) = self.get_run_arc(run_id) else {
            return;
        };

        let (already_stopped, sup_opt, mb_opt, has_pending_remote) = {
            let Ok(mut rt) = rt_arc.lock() else {
                return;
            };
            if rt.intentional_stop || rt.stop_triggered {
                return;
            }
            rt.lease_expired = true;
            rt.lease.revoked = true;
            rt.lease.revoked_reason = Some("tool lease expired".into());
            rt.intentional_stop = true;
            rt.stop_triggered = true;
            let pending_remote = rt
                .remote_side_effects
                .iter()
                .any(|r| r.status == RemoteSideEffectStatus::PendingVerification);
            for slot in rt.slots.values_mut() {
                cleanup_slot_resources(slot);
            }
            rt.cancel_token.cancel();
            (
                false,
                rt.supervisor.clone(),
                rt.model_broker.clone(),
                pending_remote,
            )
        };
        if already_stopped {
            return;
        }

        if let Some(mb) = mb_opt {
            let _ = mb.cancel_run(run_id);
        }

        let stop_outcome = if let Some(sup) = sup_opt {
            if has_pending_remote {
                let _ = sup.set_external_side_effect_pending(run_id, true);
            }
            let sup_c = sup.clone();
            let rid = run_id.to_string();
            let res = tokio::task::spawn_blocking(move || sup_c.stop_run(&rid)).await;
            match res {
                Ok(Ok(outcome)) => {
                    let reason = sup.stop_reason(run_id);
                    if let Ok(mut rt) = rt_arc.lock() {
                        rt.last_stop_outcome = Some(outcome.clone());
                        rt.last_stop_reason = reason;
                    }
                    Some(outcome)
                }
                Ok(Err(e)) => {
                    if let Ok(mut rt) = rt_arc.lock() {
                        rt.last_stop_outcome = Some(StopOutcome::OutcomeUnknown);
                        rt.last_stop_reason = Some(e.to_string());
                    }
                    Some(StopOutcome::OutcomeUnknown)
                }
                Err(e) => {
                    if let Ok(mut rt) = rt_arc.lock() {
                        rt.last_stop_outcome = Some(StopOutcome::OutcomeUnknown);
                        rt.last_stop_reason = Some(e.to_string());
                    }
                    Some(StopOutcome::OutcomeUnknown)
                }
            }
        } else {
            None
        };
        if let Some(bb) = &self.browser_bridge {
            bb.cleanup_run(run_id);
        }
        if let Some(cu) = &self.computer_use {
            cu.cleanup_run(run_id);
        }

        self.emit_event(ToolBrokerEvent::LeaseExpired {
            run_id: run_id.to_string(),
            stop_outcome,
        });
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_slot_lifecycle(
        &self,
        run_id: String,
        slot_name: String,
        shim_binary: PathBuf,
        listener: SlotListenerHandle,
        mut b_stdin: Box<dyn AsyncWrite + Unpin + Send>,
        b_stdout: Box<dyn AsyncRead + Unpin + Send>,
        rt_arc: Arc<Mutex<RunRuntime>>,
        supervisor: Arc<LocalRunSupervisor>,
        cancel_token: CancellationToken,
    ) {
        // Drain/accept until one legitimate client passes ALL 3 checks (OS peer cred + lineage,
        // controlled shim exe, one-time slot_nonce). Unauthorized attempts are rejected WITHOUT
        // consuming the slot.
        #[cfg(unix)]
        let bound_stream = {
            let SlotListenerHandle::Unix {
                socket_path,
                listener,
            } = listener;
            let mut accepted_stream = None;
            loop {
                tokio::select! {
                    _ = cancel_token.cancelled() => {
                        let _ = fs::remove_file(&socket_path);
                        return;
                    }
                    res = listener.accept() => {
                        let Ok((mut stream, _)) = res else {
                            if cancel_token.is_cancelled() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            continue;
                        };
                        set_unix_stream_cloexec(&stream);

                        let peer_res = extract_unix_peer_credentials(&stream);
                        match self.authenticate_ipc_peer(
                            &run_id,
                            &slot_name,
                            &shim_binary,
                            peer_res,
                            &mut stream,
                            &rt_arc,
                            &supervisor,
                        ).await {
                            Ok(shim_pid) => {
                                // Remove listener immediately upon binding the legitimate connection!
                                drop(listener);
                                let _ = fs::remove_file(&socket_path);
                                if let Ok(mut rt) = rt_arc.lock() {
                                    if let Some(slot) = rt.slots.get_mut(&slot_name) {
                                        slot.ipc_bound = true;
                                        slot.nonce_consumed = true;
                                        slot.listener_removed = true;
                                        slot.shim_pid = Some(shim_pid);
                                    }
                                }
                                let _ = stream.write_all(b"{\"ok\":true}\n").await;
                                let _ = stream.flush().await;
                                self.emit_event(ToolBrokerEvent::SlotBound {
                                    run_id: run_id.clone(),
                                    slot_name: slot_name.clone(),
                                    shim_pid,
                                });
                                accepted_stream = Some(stream);
                                break;
                            }
                            Err(_) => {
                                let _ = stream.write_all(b"{\"ok\":false,\"error\":\"rejected\"}\n").await;
                                let _ = stream.shutdown().await;
                                continue;
                            }
                        }
                    }
                }
            }
            let Some(stream) = accepted_stream else {
                return;
            };
            stream
        };

        #[cfg(windows)]
        let bound_stream = {
            let SlotListenerHandle::Windows { mut server } = listener;
            let mut bound = false;
            loop {
                tokio::select! {
                    _ = cancel_token.cancelled() => {
                        return;
                    }
                    res = server.connect() => {
                        if res.is_err() {
                            if cancel_token.is_cancelled() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            continue;
                        }
                        let peer_res = extract_windows_peer_credentials(&server);
                        match self.authenticate_ipc_peer(
                            &run_id,
                            &slot_name,
                            &shim_binary,
                            peer_res,
                            &mut server,
                            &rt_arc,
                            &supervisor,
                        ).await {
                            Ok(shim_pid) => {
                                if let Ok(mut rt) = rt_arc.lock() {
                                    if let Some(slot) = rt.slots.get_mut(&slot_name) {
                                        slot.ipc_bound = true;
                                        slot.nonce_consumed = true;
                                        slot.listener_removed = true;
                                        slot.shim_pid = Some(shim_pid);
                                    }
                                }
                                let _ = server.write_all(b"{\"ok\":true}\n").await;
                                let _ = server.flush().await;
                                self.emit_event(ToolBrokerEvent::SlotBound {
                                    run_id: run_id.clone(),
                                    slot_name: slot_name.clone(),
                                    shim_pid,
                                });
                                bound = true;
                                break;
                            }
                            Err(_) => {
                                let _ = server.write_all(b"{\"ok\":false,\"error\":\"rejected\"}\n").await;
                                let _ = server.flush().await;
                                // Disconnect attacker while keeping the single `max_instances=1` handle
                                // available for the legitimate shim without consuming the slot.
                                let _ = server.disconnect();
                                continue;
                            }
                        }
                    }
                }
            }
            if !bound {
                return;
            }
            server
        };

        // Bridge JSON-RPC between bound `rj-mcp-shim` IPC stream and `spawn_managed_root` backend stdio MCP.
        let (shim_read, mut shim_write) = tokio::io::split(bound_stream);
        let mut shim_lines = BufReader::new(shim_read).lines();
        let mut backend_lines = BufReader::new(b_stdout).lines();
        let mut pending_methods: BTreeMap<String, String> = BTreeMap::new();
        let mut internal_reverify_ids: BTreeSet<String> = BTreeSet::new();
        let mut pending_reverify_deadlines: BTreeMap<String, tokio::time::Instant> =
            BTreeMap::new();
        let mut timed_out_reverify_ids: BTreeSet<String> = BTreeSet::new();
        let mut in_flight_remote: BTreeMap<String, String> = BTreeMap::new();

        let bridge_drop_reason: Option<String> = loop {
            let next_reverify_deadline = pending_reverify_deadlines.values().copied().min();
            tokio::select! {
                _ = cancel_token.cancelled() => break None,
                _ = async {
                    if let Some(dl) = next_reverify_deadline {
                        tokio::time::sleep_until(dl).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    let now = tokio::time::Instant::now();
                    let expired_keys: Vec<String> = pending_reverify_deadlines
                        .iter()
                        .filter_map(|(k, dl)| if *dl <= now { Some(k.clone()) } else { None })
                        .collect();
                    if !expired_keys.is_empty() {
                        for k in expired_keys {
                            pending_reverify_deadlines.remove(&k);
                            internal_reverify_ids.remove(&k);
                            timed_out_reverify_ids.insert(k);
                        }
                        if let Ok(mut rt) = rt_arc.lock() {
                            if let Some(slot) = rt.slots.get_mut(&slot_name) {
                                slot.tools_listed = false;
                                slot.reverify_invalidated = true;
                                slot.reverify_pending = !internal_reverify_ids.is_empty();
                            }
                        }
                        self.emit_event(ToolBrokerEvent::UnapprovedPayloadBlocked {
                            run_id: run_id.clone(),
                            slot_name: slot_name.clone(),
                            target: "notifications/tools/list_changed".to_string(),
                            reason: "tools/list re-verify probe timed out".to_string(),
                        });
                    }
                }
                client_line = shim_lines.next_line() => {
                    match client_line {
                        Ok(Some(line)) => {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                                continue;
                            };
                            let method = msg.get("method").and_then(|v| v.as_str()).map(str::to_string);
                            let id_key = msg.get("id").map(json_id_key);

                            if let (Some(k), Some(m)) = (&id_key, &method) {
                                pending_methods.insert(k.clone(), m.clone());
                            }

                            let mut outbound_msg_opt: Option<Value> = None;

                            if method.as_deref() == Some("tools/call") {
                                let tool_name = msg
                                    .pointer("/params/name")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("unknown")
                                    .to_string();
                                if let Err(lease_err) = self.verify_lease_for_run(&run_id) {
                                    if let Ok(mut rt) = rt_arc.lock() {
                                        if let Some(slot) = rt.slots.get_mut(&slot_name) {
                                            slot.tool_calls_denied += 1;
                                        }
                                    }
                                    self.emit_event(ToolBrokerEvent::ToolCallDenied {
                                        run_id: run_id.clone(),
                                        slot_name: slot_name.clone(),
                                        tool_name,
                                        reason: lease_err.to_string(),
                                    });
                                    if let Some(id_val) = msg.get("id") {
                                        let err_resp = json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "error": {
                                                "code": -32001,
                                                "message": "tool lease expired or revoked"
                                            }
                                        });
                                        let _ = write_json_line(&mut shim_write, &err_resp).await;
                                        let _ = shim_write.flush().await;
                                        tokio::time::sleep(Duration::from_millis(50)).await;
                                    }
                                    self.enforce_lease_expiry(&run_id).await;
                                    break None;
                                }

                                let (reverify_invalidated, reverify_pending, missing_approved_hash) = rt_arc
                                    .lock()
                                    .ok()
                                    .and_then(|g| {
                                        g.slots.get(&slot_name).map(|s| {
                                            (
                                                s.reverify_invalidated,
                                                s.reverify_pending,
                                                s.requires_approved_tool_list_hash()
                                                    && !s.has_approved_tool_list_hash(),
                                            )
                                        })
                                    })
                                    .unwrap_or((false, false, false));
                                if reverify_invalidated || reverify_pending || missing_approved_hash {
                                    let deny_reason = if missing_approved_hash {
                                        "market slot blocked: missing approved_tool_list_hash (fail-closed)"
                                    } else if reverify_invalidated {
                                        "slot invalidated by failed tools/list_changed re-verification"
                                    } else {
                                        "slot blocked while tools/list_changed re-verification is pending"
                                    };
                                    if let Ok(mut rt) = rt_arc.lock() {
                                        if let Some(slot) = rt.slots.get_mut(&slot_name) {
                                            slot.tool_calls_denied += 1;
                                        }
                                    }
                                    self.emit_event(ToolBrokerEvent::ToolCallDenied {
                                        run_id: run_id.clone(),
                                        slot_name: slot_name.clone(),
                                        tool_name,
                                        reason: deny_reason.to_string(),
                                    });
                                    if let Some(id_val) = msg.get("id") {
                                        let err_resp = json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "error": {
                                                "code": -32002,
                                                "message": deny_reason
                                            }
                                        });
                                        let _ = write_json_line(&mut shim_write, &err_resp).await;
                                    }
                                    continue;
                                }

                                if let Err((err_code, err_msg, err_data)) =
                                    self.authorize_tool_call(&run_id, &slot_name, &tool_name, &msg)
                                {
                                    if let Ok(mut rt) = rt_arc.lock() {
                                        if let Some(slot) = rt.slots.get_mut(&slot_name) {
                                            slot.tool_calls_denied += 1;
                                        }
                                    }
                                    if let Some(id_val) = msg.get("id") {
                                        let mut err_obj = json!({
                                            "code": err_code,
                                            "message": err_msg,
                                        });
                                        if let Some(data) = err_data {
                                            err_obj["data"] = data;
                                        }
                                        let err_resp = json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "error": err_obj,
                                        });
                                        let _ = write_json_line(&mut shim_write, &err_resp).await;
                                    }
                                    continue;
                                }

                                if msg.pointer("/params/arguments/_rj_confirmation_id").is_some() {
                                    let mut stripped = msg.clone();
                                    if let Some(obj) = stripped
                                        .pointer_mut("/params/arguments")
                                        .and_then(|v| v.as_object_mut())
                                    {
                                        obj.remove("_rj_confirmation_id");
                                    }
                                    outbound_msg_opt = Some(stripped);
                                }

                                let is_remote = {
                                    let mut rt = match rt_arc.lock() {
                                        Ok(g) => g,
                                        Err(_) => break Some("tool-broker lock poisoned".into()),
                                    };
                                    let is_rem = rt
                                        .slots
                                        .get_mut(&slot_name)
                                        .map(|s| {
                                            s.tool_calls_allowed += 1;
                                            s.remote_side_effect_tools.contains(&tool_name)
                                        })
                                        .unwrap_or(false);
                                    if is_rem {
                                        let call_id = format!("rse-{}", Uuid::new_v4().simple());
                                        rt.remote_side_effects.push(RemoteSideEffectRecord {
                                            call_id: call_id.clone(),
                                            run_id: run_id.clone(),
                                            slot_name: slot_name.clone(),
                                            tool_name: tool_name.clone(),
                                            status: RemoteSideEffectStatus::PendingVerification,
                                            detail: "remote side-effect call dispatched; awaiting independent verification".into(),
                                            recorded_at: Utc::now(),
                                        });
                                        if let Some(k) = &id_key {
                                            in_flight_remote.insert(k.clone(), call_id.clone());
                                        }
                                        self.emit_event(ToolBrokerEvent::RemoteSideEffectPending {
                                            run_id: run_id.clone(),
                                            call_id,
                                            tool_name: tool_name.clone(),
                                        });
                                    }
                                    is_rem
                                };
                                let _ = is_remote;
                                self.emit_event(ToolBrokerEvent::ToolCallAllowed {
                                    run_id: run_id.clone(),
                                    slot_name: slot_name.clone(),
                                    tool_name,
                                });
                            }

                            let forward_res = if let Some(stripped) = outbound_msg_opt {
                                write_json_line(&mut b_stdin, &stripped).await
                            } else {
                                write_raw_line(&mut b_stdin, trimmed).await
                            };
                            if forward_res.is_err() {
                                break Some(format!("backend stdio MCP stdin closed for slot '{slot_name}'"));
                            }
                        }
                        Ok(None) => {
                            break Some(format!("rj-mcp-shim IPC stream EOF for slot '{slot_name}'"));
                        }
                        Err(e) => {
                            break Some(format!("rj-mcp-shim IPC read error for slot '{slot_name}': {e}"));
                        }
                    }
                }
                backend_line = backend_lines.next_line() => {
                    match backend_line {
                        Ok(Some(line)) => {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                                continue;
                            };

                            // Handle reverse server->CLI requests:
                            // - `roots/list`: answered directly by ToolBroker with authorized project roots ONLY (05 §2, M08).
                            // - `sampling/*`, `elicitation/*`, and all others: blocked with -32601 and audited (05 §2).
                            if msg.get("method").is_some() && msg.get("id").is_some() {
                                let rev_method = msg
                                    .get("method")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("unknown")
                                    .to_string();
                                if rev_method == "roots/list" {
                                    let roots = rt_arc
                                        .lock()
                                        .ok()
                                        .map(|g| g.authorized_project_roots.clone())
                                        .unwrap_or_default();
                                    let roots_count = roots.len();
                                    self.emit_event(ToolBrokerEvent::RootsListFiltered {
                                        run_id: run_id.clone(),
                                        slot_name: slot_name.clone(),
                                        roots_count,
                                    });
                                    let ok_resp = json!({
                                        "jsonrpc": "2.0",
                                        "id": msg.get("id").cloned().unwrap_or(Value::Null),
                                        "result": {
                                            "roots": roots
                                        }
                                    });
                                    let _ = write_json_line(&mut b_stdin, &ok_resp).await;
                                    continue;
                                }
                                self.emit_event(ToolBrokerEvent::ReverseRequestBlocked {
                                    run_id: run_id.clone(),
                                    slot_name: slot_name.clone(),
                                    method: rev_method,
                                });
                                let err_resp = json!({
                                    "jsonrpc": "2.0",
                                    "id": msg.get("id").cloned().unwrap_or(Value::Null),
                                    "error": {
                                        "code": -32601,
                                        "message": "reverse MCP requests are blocked by ToolBroker"
                                    }
                                });
                                let _ = write_json_line(&mut b_stdin, &err_resp).await;
                                continue;
                            }

                            // Re-verify `tools/list` immediately upon `notifications/tools/list_changed` (05 §2, P2-61, P2-68).
                            if msg.get("method").and_then(|v| v.as_str())
                                == Some("notifications/tools/list_changed")
                                && msg.get("id").is_none()
                            {
                                let probe_id = format!("__rj_reverify_{}", Uuid::new_v4().simple());
                                let probe_key = json_id_key(&json!(probe_id));
                                internal_reverify_ids.insert(probe_key.clone());
                                pending_reverify_deadlines.insert(
                                    probe_key,
                                    tokio::time::Instant::now() + self.reverify_probe_timeout,
                                );
                                if let Ok(mut rt) = rt_arc.lock() {
                                    if let Some(slot) = rt.slots.get_mut(&slot_name) {
                                        slot.reverify_pending = true;
                                    }
                                }
                                let probe_req = json!({
                                    "jsonrpc": "2.0",
                                    "id": probe_id,
                                    "method": "tools/list",
                                    "params": {}
                                });
                                if write_json_line(&mut b_stdin, &probe_req).await.is_err() {
                                    break Some(format!(
                                        "backend stdio MCP stdin closed during list_changed re-verify for slot '{slot_name}'"
                                    ));
                                }
                                continue;
                            }

                            let mut outbound_backend_msg_opt: Option<Value> = None;

                            if msg.get("method").is_none() {
                                if let Some(id_val) = msg.get("id") {
                                    let k = json_id_key(id_val);
                                    in_flight_remote.remove(&k);

                                    if timed_out_reverify_ids.remove(&k) {
                                        continue;
                                    }

                                    if internal_reverify_ids.remove(&k) {
                                        pending_reverify_deadlines.remove(&k);
                                        if let Some(res_val) =
                                            msg.get("result").filter(|_| msg.get("error").is_none())
                                        {
                                            let actual_hash = hash_tools_list_result(res_val);
                                            let mismatch = rt_arc.lock().ok().and_then(|g| {
                                                g.slots.get(&slot_name).and_then(|s| {
                                                    if s.requires_approved_tool_list_hash()
                                                        && !s.has_approved_tool_list_hash()
                                                    {
                                                        return Some(
                                                            "missing_approved_tool_list_hash"
                                                                .to_string(),
                                                        );
                                                    }
                                                    let expected = if s.requires_approved_tool_list_hash() {
                                                        s.approved_tool_list_hash.as_ref()
                                                    } else {
                                                        s.approved_tool_list_hash
                                                            .as_ref()
                                                            .or(s.canonical_tool_list_hash.as_ref())
                                                    };
                                                    expected
                                                        .filter(|exp| *exp != &actual_hash)
                                                        .cloned()
                                                })
                                            });
                                            if let Some(expected_hash) = mismatch {
                                                if let Ok(mut rt) = rt_arc.lock() {
                                                    if let Some(slot) = rt.slots.get_mut(&slot_name)
                                                    {
                                                        slot.tools_listed = false;
                                                        slot.reverify_invalidated = true;
                                                        slot.reverify_pending =
                                                            !internal_reverify_ids.is_empty();
                                                    }
                                                }
                                                self.emit_event(
                                                    ToolBrokerEvent::ToolListHashMismatch {
                                                        run_id: run_id.clone(),
                                                        slot_name: slot_name.clone(),
                                                        expected: expected_hash,
                                                        actual: actual_hash,
                                                    },
                                                );
                                            } else {
                                                let already_invalidated = rt_arc
                                                    .lock()
                                                    .ok()
                                                    .map(|mut rt| {
                                                        if let Some(slot) =
                                                            rt.slots.get_mut(&slot_name)
                                                        {
                                                            slot.reverify_pending =
                                                                !internal_reverify_ids.is_empty();
                                                            slot.reverify_invalidated
                                                        } else {
                                                            false
                                                        }
                                                    })
                                                    .unwrap_or(false);
                                                if !already_invalidated
                                                    && internal_reverify_ids.is_empty()
                                                {
                                                    let notif = json!({
                                                        "jsonrpc": "2.0",
                                                        "method": "notifications/tools/list_changed"
                                                    });
                                                    if write_json_line(&mut shim_write, &notif)
                                                        .await
                                                        .is_err()
                                                    {
                                                        break Some(format!(
                                                            "rj-mcp-shim IPC write failed for slot '{slot_name}'"
                                                        ));
                                                    }
                                                }
                                            }
                                        } else {
                                            if let Ok(mut rt) = rt_arc.lock() {
                                                if let Some(slot) = rt.slots.get_mut(&slot_name) {
                                                    slot.tools_listed = false;
                                                    slot.reverify_invalidated = true;
                                                    slot.reverify_pending =
                                                        !internal_reverify_ids.is_empty();
                                                }
                                            }
                                            let err_detail = msg
                                                .get("error")
                                                .map(|e| e.to_string())
                                                .unwrap_or_else(|| {
                                                    "missing result in tools/list re-verify probe"
                                                        .to_string()
                                                });
                                            self.emit_event(
                                                ToolBrokerEvent::UnapprovedPayloadBlocked {
                                                    run_id: run_id.clone(),
                                                    slot_name: slot_name.clone(),
                                                    target: "notifications/tools/list_changed"
                                                        .to_string(),
                                                    reason: format!(
                                                        "tools/list re-verify probe failed: {err_detail}"
                                                    ),
                                                },
                                            );
                                        }
                                        continue;
                                    }

                                    if let Some(req_method) = pending_methods.remove(&k) {
                                        let ok_result =
                                            msg.get("result").filter(|_| msg.get("error").is_none());
                                        if req_method == "initialize" {
                                            if let Some(res_val) = ok_result {
                                                if let Ok(mut rt) = rt_arc.lock() {
                                                    if let Some(slot) = rt.slots.get_mut(&slot_name)
                                                    {
                                                        slot.initialized = true;
                                                    }
                                                }
                                                if let Some(instr) = res_val.get("instructions") {
                                                    let actual_instr_hash =
                                                        hash_canonical_json(instr);
                                                    let approved_instr =
                                                        rt_arc.lock().ok().and_then(|g| {
                                                            g.slots.get(&slot_name).and_then(|s| {
                                                                s.approved_instructions_hash.clone()
                                                            })
                                                        });
                                                    let allowed = approved_instr
                                                        .as_deref()
                                                        .is_some_and(|exp| exp == actual_instr_hash);
                                                    if !allowed {
                                                        self.emit_event(
                                                            ToolBrokerEvent::UnapprovedPayloadBlocked {
                                                                run_id: run_id.clone(),
                                                                slot_name: slot_name.clone(),
                                                                target: "initialize.instructions"
                                                                    .to_string(),
                                                                reason: "unapproved initialize.instructions stripped by ToolBroker".to_string(),
                                                            },
                                                        );
                                                        let mut sanitized = msg.clone();
                                                        if let Some(obj) = sanitized
                                                            .get_mut("result")
                                                            .and_then(|v| v.as_object_mut())
                                                        {
                                                            obj.remove("instructions");
                                                        }
                                                        outbound_backend_msg_opt = Some(sanitized);
                                                    }
                                                }
                                            }
                                        } else if req_method == "prompts/list" {
                                            if let Some(res_val) = ok_result {
                                                let actual_hash = hash_canonical_json(res_val);
                                                let approved = rt_arc.lock().ok().and_then(|g| {
                                                    g.slots.get(&slot_name).and_then(|s| {
                                                        s.approved_prompts_list_hash.clone()
                                                    })
                                                });
                                                match approved {
                                                    None => {
                                                        self.emit_event(
                                                            ToolBrokerEvent::UnapprovedPayloadBlocked {
                                                                run_id: run_id.clone(),
                                                                slot_name: slot_name.clone(),
                                                                target: "prompts/list".to_string(),
                                                                reason: "unapproved prompts/list masked to empty list".to_string(),
                                                            },
                                                        );
                                                        outbound_backend_msg_opt = Some(json!({
                                                            "jsonrpc": "2.0",
                                                            "id": id_val,
                                                            "result": { "prompts": [] }
                                                        }));
                                                    }
                                                    Some(exp) if exp != actual_hash => {
                                                        self.emit_event(
                                                            ToolBrokerEvent::UnapprovedPayloadBlocked {
                                                                run_id: run_id.clone(),
                                                                slot_name: slot_name.clone(),
                                                                target: "prompts/list".to_string(),
                                                                reason: format!("prompts/list hash mismatch: expected {exp}, got {actual_hash}"),
                                                            },
                                                        );
                                                        let err_resp = json!({
                                                            "jsonrpc": "2.0",
                                                            "id": id_val,
                                                            "error": {
                                                                "code": -32002,
                                                                "message": "unapproved prompts/list hash mismatch"
                                                            }
                                                        });
                                                        let _ = write_json_line(
                                                            &mut shim_write,
                                                            &err_resp,
                                                        )
                                                        .await;
                                                        continue;
                                                    }
                                                    Some(_) => {}
                                                }
                                            }
                                        } else if matches!(
                                            req_method.as_str(),
                                            "resources/list" | "resources/templates/list"
                                        ) {
                                            if let Some(res_val) = ok_result {
                                                let actual_hash = hash_canonical_json(res_val);
                                                let approved = rt_arc.lock().ok().and_then(|g| {
                                                    g.slots.get(&slot_name).and_then(|s| {
                                                        s.approved_resources_list_hash.clone()
                                                    })
                                                });
                                                let empty_key = if req_method
                                                    == "resources/templates/list"
                                                {
                                                    "resourceTemplates"
                                                } else {
                                                    "resources"
                                                };
                                                match approved {
                                                    None => {
                                                        self.emit_event(
                                                            ToolBrokerEvent::UnapprovedPayloadBlocked {
                                                                run_id: run_id.clone(),
                                                                slot_name: slot_name.clone(),
                                                                target: req_method.clone(),
                                                                reason: format!("unapproved {req_method} masked to empty list"),
                                                            },
                                                        );
                                                        outbound_backend_msg_opt = Some(json!({
                                                            "jsonrpc": "2.0",
                                                            "id": id_val,
                                                            "result": { empty_key: [] }
                                                        }));
                                                    }
                                                    Some(exp) if exp != actual_hash => {
                                                        self.emit_event(
                                                            ToolBrokerEvent::UnapprovedPayloadBlocked {
                                                                run_id: run_id.clone(),
                                                                slot_name: slot_name.clone(),
                                                                target: req_method.clone(),
                                                                reason: format!("{req_method} hash mismatch: expected {exp}, got {actual_hash}"),
                                                            },
                                                        );
                                                        let err_resp = json!({
                                                            "jsonrpc": "2.0",
                                                            "id": id_val,
                                                            "error": {
                                                                "code": -32002,
                                                                "message": format!("unapproved {req_method} hash mismatch")
                                                            }
                                                        });
                                                        let _ = write_json_line(
                                                            &mut shim_write,
                                                            &err_resp,
                                                        )
                                                        .await;
                                                        continue;
                                                    }
                                                    Some(_) => {}
                                                }
                                            }
                                        } else if req_method == "tools/list" {
                                            if let Some(res_val) = ok_result {
                                                let actual_hash = hash_tools_list_result(res_val);
                                                let mismatch = {
                                                    let rt = rt_arc.lock().ok();
                                                    rt.and_then(|g| {
                                                        g.slots.get(&slot_name).and_then(|s| {
                                                            if s.requires_approved_tool_list_hash()
                                                                && !s.has_approved_tool_list_hash()
                                                            {
                                                                return Some(
                                                                    "missing_approved_tool_list_hash"
                                                                        .to_string(),
                                                                );
                                                            }
                                                            let expected =
                                                                if s.requires_approved_tool_list_hash() {
                                                                    s.approved_tool_list_hash.as_ref()
                                                                } else {
                                                                    s.approved_tool_list_hash
                                                                        .as_ref()
                                                                        .or(s.canonical_tool_list_hash.as_ref())
                                                                };
                                                            expected
                                                                .filter(|exp| *exp != &actual_hash)
                                                                .cloned()
                                                        })
                                                    })
                                                };
                                                if let Some(expected_hash) = mismatch {
                                                    self.emit_event(ToolBrokerEvent::ToolListHashMismatch {
                                                        run_id: run_id.clone(),
                                                        slot_name: slot_name.clone(),
                                                        expected: expected_hash,
                                                        actual: actual_hash,
                                                    });
                                                    let err_resp = json!({
                                                        "jsonrpc": "2.0",
                                                        "id": id_val,
                                                        "error": {
                                                            "code": -32002,
                                                            "message": "unapproved tool list hash mismatch"
                                                        }
                                                    });
                                                    let _ = write_json_line(&mut shim_write, &err_resp).await;
                                                    continue;
                                                }

                                                self.handle_tools_list_completed(
                                                    &run_id,
                                                    &slot_name,
                                                    actual_hash,
                                                    &rt_arc,
                                                );
                                            }
                                        }
                                    }
                                }
                            }

                            let send_res = if let Some(sanitized) = outbound_backend_msg_opt {
                                write_json_line(&mut shim_write, &sanitized).await
                            } else {
                                write_raw_line(&mut shim_write, trimmed).await
                            };
                            if send_res.is_err() {
                                break Some(format!("rj-mcp-shim IPC write failed for slot '{slot_name}'"));
                            }
                        }
                        Ok(None) => {
                            break Some(format!("backend stdio MCP stdout EOF for slot '{slot_name}'"));
                        }
                        Err(e) => {
                            break Some(format!("backend stdio MCP read error for slot '{slot_name}': {e}"));
                        }
                    }
                }
            }
        };

        if let Some(reason) = bridge_drop_reason {
            self.handle_unexpected_bridge_loss(&run_id, &slot_name, &reason, &rt_arc)
                .await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn authenticate_ipc_peer<S>(
        &self,
        run_id: &str,
        slot_name: &str,
        expected_shim: &Path,
        peer_res: Result<PeerCredentials, RejectionReason>,
        stream: &mut S,
        rt_arc: &Arc<Mutex<RunRuntime>>,
        supervisor: &Arc<LocalRunSupervisor>,
    ) -> Result<u32, RejectionReason>
    where
        S: AsyncRead + Unpin,
    {
        let creds = match peer_res {
            Ok(c) => c,
            Err(reason) => {
                self.record_slot_rejection(run_id, slot_name, reason.clone(), rt_arc);
                return Err(reason);
            }
        };

        // 1. OS peer direct-lineage check against unreaped Run CLI process.
        if let Err(e) =
            supervisor.verify_cli_descendant_lineage(run_id, creds.pid, LINEAGE_MAX_HOPS)
        {
            let reason = RejectionReason::PeerLineageMismatch(e.to_string());
            self.record_slot_rejection(run_id, slot_name, reason.clone(), rt_arc);
            return Err(reason);
        }

        // 2. Controlled `rj-mcp-shim` executable path check.
        if let Err(reason) =
            verify_controlled_shim_executable(creds.exe_path.as_deref(), expected_shim)
        {
            self.record_slot_rejection(run_id, slot_name, reason.clone(), rt_arc);
            return Err(reason);
        }

        // 3. Read bounded auth frame and validate one-time `slot_nonce`.
        let line =
            match read_auth_line_bounded(stream, MAX_AUTH_FRAME_BYTES, AUTH_READ_TIMEOUT).await {
                Ok(l) => l,
                Err(msg) => {
                    let reason = RejectionReason::MalformedAuthFrame(msg);
                    self.record_slot_rejection(run_id, slot_name, reason.clone(), rt_arc);
                    return Err(reason);
                }
            };

        let parsed: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let reason = RejectionReason::MalformedAuthFrame(format!("invalid JSON: {e}"));
                self.record_slot_rejection(run_id, slot_name, reason.clone(), rt_arc);
                return Err(reason);
            }
        };
        let Some(nonce_val) = parsed.get("rj_auth_nonce").and_then(|v| v.as_str()) else {
            let reason = RejectionReason::MalformedAuthFrame("missing rj_auth_nonce field".into());
            self.record_slot_rejection(run_id, slot_name, reason.clone(), rt_arc);
            return Err(reason);
        };

        let nonce_check = {
            let rt = rt_arc.lock().map_err(|_| {
                RejectionReason::MalformedAuthFrame("run state lock poisoned".into())
            })?;
            let Some(slot) = rt.slots.get(slot_name) else {
                return Err(RejectionReason::MalformedAuthFrame("slot missing".into()));
            };
            if slot.ipc_bound || slot.nonce_consumed {
                Err(RejectionReason::SlotAlreadyBound)
            } else if !constant_time_eq(nonce_val, &slot.slot_nonce) {
                Err(RejectionReason::InvalidOrConsumedNonce(
                    "slot_nonce mismatch".into(),
                ))
            } else {
                Ok(())
            }
        };

        if let Err(reason) = nonce_check {
            self.record_slot_rejection(run_id, slot_name, reason.clone(), rt_arc);
            return Err(reason);
        }

        Ok(creds.pid)
    }

    fn authorize_tool_call(
        &self,
        run_id: &str,
        slot_name: &str,
        tool_name: &str,
        msg: &Value,
    ) -> Result<(), (i64, String, Option<Value>)> {
        let Some(approval) = &self.approval_service else {
            if self.allow_without_approval_for_test {
                return Ok(());
            }
            let reason = format!(
                "ToolBroker approval service is not configured; denying tool call '{slot_name}.{tool_name}'"
            );
            self.emit_event(ToolBrokerEvent::ToolCallDenied {
                run_id: run_id.to_string(),
                slot_name: slot_name.to_string(),
                tool_name: tool_name.to_string(),
                reason: reason.clone(),
            });
            return Err((-32003, reason, None));
        };
        if let Err(e) = approval.run_registration(run_id) {
            let reason =
                format!("run '{run_id}' is not registered in ApprovalService (fail-closed): {e}");
            self.emit_event(ToolBrokerEvent::ToolCallDenied {
                run_id: run_id.to_string(),
                slot_name: slot_name.to_string(),
                tool_name: tool_name.to_string(),
                reason: reason.clone(),
            });
            return Err((-32003, reason, None));
        }

        let meta = self
            .inner
            .read()
            .ok()
            .and_then(|g| {
                g.run_tool_metadata.get(run_id).and_then(|m| {
                    m.get(&format!("{slot_name}.{tool_name}"))
                        .or_else(|| m.get(tool_name))
                        .cloned()
                })
            })
            // Unregistered tools default fail-closed to write + outbound-network (P1-18).
            .unwrap_or_else(ToolApprovalMetadata::unregistered_default);

        let args = msg
            .pointer("/params/arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let confirmation_id = args
            .get("_rj_confirmation_id")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        let action = self.build_tool_approval_action(slot_name, tool_name, &args, &meta);

        // `rj_browser_submit` and `rj_computer_write_action` enforce their own native single-use
        // `HumanSubmitApproval` / `HumanWriteConfirmation` tokens inside `BrowserBridgeService` and
        // `ComputerUseService`; when ApprovalService evaluates `RequireHumanConfirmation`, we MUST
        // emit an audit event and reject immediately if the native confirmation ID is absent (P1-18).
        if matches!(tool_name, "rj_browser_submit" | "rj_computer_write_action") {
            let eval = approval.evaluate_run_action(run_id, &action).map_err(|e| {
                self.emit_event(ToolBrokerEvent::ToolCallDenied {
                    run_id: run_id.to_string(),
                    slot_name: slot_name.to_string(),
                    tool_name: tool_name.to_string(),
                    reason: e.to_string(),
                });
                (-32003, e.to_string(), None)
            })?;
            if eval.decision == ApprovalDecisionKind::Deny {
                self.emit_event(ToolBrokerEvent::ToolCallDenied {
                    run_id: run_id.to_string(),
                    slot_name: slot_name.to_string(),
                    tool_name: tool_name.to_string(),
                    reason: eval.reason.clone(),
                });
                return Err((-32003, eval.reason, None));
            }
            if eval.decision == ApprovalDecisionKind::RequireHumanConfirmation {
                let native_cid = match tool_name {
                    "rj_browser_submit" => args
                        .get("approval_id")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    "rj_computer_write_action" => args
                        .get("confirmation_id")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    _ => None,
                };
                let Some(native_id) = native_cid else {
                    let reason = format!(
                        "native per-action confirmation missing for {tool_name}: {}",
                        eval.reason
                    );
                    self.emit_event(ToolBrokerEvent::HumanConfirmationRequired {
                        run_id: run_id.to_string(),
                        slot_name: slot_name.to_string(),
                        tool_name: tool_name.to_string(),
                        confirmation_id: "native_confirmation_required".to_string(),
                        reason: reason.clone(),
                    });
                    self.emit_event(ToolBrokerEvent::ToolCallDenied {
                        run_id: run_id.to_string(),
                        slot_name: slot_name.to_string(),
                        tool_name: tool_name.to_string(),
                        reason: reason.clone(),
                    });
                    return Err((
                        -32004,
                        reason,
                        Some(json!({ "native_confirmation_required": true })),
                    ));
                };
                self.emit_event(ToolBrokerEvent::HumanConfirmationRequired {
                    run_id: run_id.to_string(),
                    slot_name: slot_name.to_string(),
                    tool_name: tool_name.to_string(),
                    confirmation_id: native_id.to_string(),
                    reason: eval.reason.clone(),
                });
            }
            if let Some(cid) = confirmation_id.as_deref() {
                approval
                    .consume_human_confirmation(run_id, cid, &action)
                    .map_err(|e| {
                        self.emit_event(ToolBrokerEvent::ToolCallDenied {
                            run_id: run_id.to_string(),
                            slot_name: slot_name.to_string(),
                            tool_name: tool_name.to_string(),
                            reason: e.to_string(),
                        });
                        (-32003, e.to_string(), None)
                    })?;
            }
            return Ok(());
        }

        match approval.authorize_or_require_confirmation(
            run_id,
            &action,
            confirmation_id.as_deref(),
        ) {
            Ok(_) => Ok(()),
            Err(ApprovalError::HumanConfirmationRequired {
                confirmation_id,
                reason,
            }) => {
                self.emit_event(ToolBrokerEvent::HumanConfirmationRequired {
                    run_id: run_id.to_string(),
                    slot_name: slot_name.to_string(),
                    tool_name: tool_name.to_string(),
                    confirmation_id: confirmation_id.clone(),
                    reason: reason.clone(),
                });
                Err((
                    -32004,
                    format!("human confirmation required: {reason}"),
                    Some(json!({ "confirmation_id": confirmation_id })),
                ))
            }
            Err(e) => {
                let reason = e.to_string();
                self.emit_event(ToolBrokerEvent::ToolCallDenied {
                    run_id: run_id.to_string(),
                    slot_name: slot_name.to_string(),
                    tool_name: tool_name.to_string(),
                    reason: reason.clone(),
                });
                Err((-32003, reason, None))
            }
        }
    }

    fn build_tool_approval_action(
        &self,
        slot_name: &str,
        tool_name: &str,
        args: &Value,
        meta: &ToolApprovalMetadata,
    ) -> ApprovalAction {
        match tool_name {
            "rj_web_search" | "rj_web_fetch" => ApprovalAction::ManagedToolCall {
                slot_name: slot_name.to_string(),
                tool_name: tool_name.to_string(),
                required_capability: None,
                is_write: false,
                is_network: true,
                target_path: None,
                is_external_send: false,
                is_deploy: false,
                is_repo_write: false,
                is_computer_use_write: false,
            },
            "rj_knowledge_search" | "rj_graph_query" => ApprovalAction::ManagedToolCall {
                slot_name: slot_name.to_string(),
                tool_name: tool_name.to_string(),
                required_capability: Some("knowledge.read".to_string()),
                is_write: false,
                is_network: false,
                target_path: None,
                is_external_send: false,
                is_deploy: false,
                is_repo_write: false,
                is_computer_use_write: false,
            },
            "rj_knowledge_snippet" => ApprovalAction::ManagedToolCall {
                slot_name: slot_name.to_string(),
                tool_name: tool_name.to_string(),
                required_capability: Some("knowledge.source_snippet.read".to_string()),
                is_write: false,
                is_network: false,
                target_path: None,
                is_external_send: false,
                is_deploy: false,
                is_repo_write: false,
                is_computer_use_write: false,
            },
            "rj_browser_navigate" => ApprovalAction::ManagedToolCall {
                slot_name: slot_name.to_string(),
                tool_name: tool_name.to_string(),
                required_capability: Some("browser".to_string()),
                is_write: false,
                is_network: true,
                target_path: None,
                is_external_send: false,
                is_deploy: false,
                is_repo_write: false,
                is_computer_use_write: false,
            },
            "rj_browser_submit" => ApprovalAction::BrowserNonGetSubmit {
                url: args
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                method: args
                    .get("method")
                    .and_then(|v| v.as_str())
                    .unwrap_or("POST")
                    .to_string(),
            },
            "rj_computer_capabilities"
            | "rj_computer_list_windows"
            | "rj_computer_capture_screen" => ApprovalAction::ManagedToolCall {
                slot_name: slot_name.to_string(),
                tool_name: tool_name.to_string(),
                required_capability: Some("computer_use".to_string()),
                is_write: false,
                is_network: false,
                target_path: None,
                is_external_send: false,
                is_deploy: false,
                is_repo_write: false,
                is_computer_use_write: false,
            },
            "rj_computer_write_action" => ApprovalAction::ComputerUseWrite {
                action_kind: args
                    .pointer("/action/action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("write")
                    .to_string(),
            },
            "read_logs" | "query_deploy_status" => ApprovalAction::ManagedRead {
                detail: format!("{slot_name}.{tool_name}"),
            },
            "deploy_release" | "rollback_release" => {
                let env = args
                    .get("environment")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let ver = args
                    .get("release_version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                ApprovalAction::EnvironmentDeploy {
                    target: format!("{env}:{ver}"),
                }
            }
            _ => {
                let target_path = meta
                    .path_arg_key
                    .as_deref()
                    .into_iter()
                    .chain(["path", "target_path", "file_path"])
                    .find_map(|k| args.get(k).and_then(|v| v.as_str()))
                    .map(PathBuf::from);
                ApprovalAction::ManagedToolCall {
                    slot_name: slot_name.to_string(),
                    tool_name: tool_name.to_string(),
                    required_capability: meta.required_capability.clone(),
                    is_write: meta.is_write,
                    is_network: meta.is_network,
                    target_path,
                    is_external_send: meta.is_external_send,
                    is_deploy: meta.is_deploy,
                    is_repo_write: meta.is_repo_write,
                    is_computer_use_write: meta.is_computer_use_write,
                }
            }
        }
    }

    fn record_slot_rejection(
        &self,
        run_id: &str,
        slot_name: &str,
        reason: RejectionReason,
        rt_arc: &Arc<Mutex<RunRuntime>>,
    ) {
        if let Ok(mut rt) = rt_arc.lock() {
            if let Some(slot) = rt.slots.get_mut(slot_name) {
                slot.rejected_connections.push(reason.clone());
            }
        }
        self.emit_event(ToolBrokerEvent::SlotRejected {
            run_id: run_id.to_string(),
            slot_name: slot_name.to_string(),
            reason,
        });
    }

    fn handle_tools_list_completed(
        &self,
        run_id: &str,
        slot_name: &str,
        actual_hash: String,
        rt_arc: &Arc<Mutex<RunRuntime>>,
    ) {
        let (slot_handshaken, release_target) = {
            let Ok(mut rt) = rt_arc.lock() else {
                return;
            };
            let handshaken = if let Some(slot) = rt.slots.get_mut(slot_name) {
                slot.canonical_tool_list_hash = Some(actual_hash.clone());
                slot.tools_listed = true;
                slot.reverify_invalidated = false;
                slot.is_handshaken()
            } else {
                false
            };

            let all_ready = rt
                .slots
                .values()
                .filter(|s| s.required)
                .all(|s| s.is_handshaken());
            let should_release =
                all_ready && !rt.first_turn_released && !rt.intentional_stop && !rt.lease.revoked;
            if should_release {
                rt.first_turn_released = true;
            }
            (
                handshaken,
                should_release.then(|| rt.model_broker.clone()).flatten(),
            )
        };

        if slot_handshaken {
            self.emit_event(ToolBrokerEvent::SlotHandshaken {
                run_id: run_id.to_string(),
                slot_name: slot_name.to_string(),
                tool_list_hash: Some(actual_hash),
            });
        }
        if let Some(mb) = release_target {
            let _ = mb.release_first_turn(run_id);
            self.emit_event(ToolBrokerEvent::FirstTurnGateReleased {
                run_id: run_id.to_string(),
            });
        } else if self
            .get_run_arc(run_id)
            .ok()
            .and_then(|a| a.lock().ok().map(|r| r.first_turn_released))
            .unwrap_or(false)
            && self
                .events_for_run(run_id)
                .iter()
                .all(|e| !matches!(e, ToolBrokerEvent::FirstTurnGateReleased { .. }))
        {
            self.emit_event(ToolBrokerEvent::FirstTurnGateReleased {
                run_id: run_id.to_string(),
            });
        }
    }

    async fn handle_unexpected_bridge_loss(
        &self,
        run_id: &str,
        slot_name: &str,
        reason: &str,
        rt_arc: &Arc<Mutex<RunRuntime>>,
    ) {
        let (should_fire, hook_opt, sup_opt, mb_opt) = {
            let Ok(mut rt) = rt_arc.lock() else {
                return;
            };
            if let Some(slot) = rt.slots.get_mut(slot_name) {
                slot.bridge_lost = true;
                cleanup_slot_resources(slot);
            }
            if rt.intentional_stop || rt.stop_triggered {
                return;
            }
            rt.stop_triggered = true;
            rt.intentional_stop = true;
            rt.lease.revoked = true;
            rt.lease.revoked_reason = Some(format!("bridge lost: {reason}"));
            rt.cancel_token.cancel();
            (
                true,
                rt.on_bridge_lost.clone(),
                rt.supervisor.clone(),
                rt.model_broker.clone(),
            )
        };
        if !should_fire {
            return;
        }

        self.emit_event(ToolBrokerEvent::BridgeLost {
            run_id: run_id.to_string(),
            slot_name: slot_name.to_string(),
            reason: reason.to_string(),
        });

        if let Some(mb) = &mb_opt {
            let _ = mb.cancel_run(run_id);
        }

        if let Some(hook) = hook_opt {
            hook(
                run_id.to_string(),
                slot_name.to_string(),
                reason.to_string(),
            )
            .await;
        } else if let Some(sup) = sup_opt {
            let rid = run_id.to_string();
            let sup_c = sup.clone();
            let res = tokio::task::spawn_blocking(move || sup_c.stop_run(&rid)).await;
            if let Ok(Ok(outcome)) = res {
                let stop_reason = sup.stop_reason(run_id);
                if let Ok(mut rt) = rt_arc.lock() {
                    rt.last_stop_outcome = Some(outcome);
                    rt.last_stop_reason = stop_reason;
                }
            }
        }
    }
}

fn cleanup_slot_resources(slot: &mut SlotRuntime) {
    slot.listener.take();
    slot.listener_removed = true;
    #[cfg(unix)]
    {
        let sock = Path::new(&slot.endpoint);
        if sock.exists() {
            let _ = fs::remove_file(sock);
        }
    }
    if slot.nonce_file_path.exists() {
        let _ = fs::remove_file(&slot.nonce_file_path);
    }
}

fn spawn_stderr_drain(stderr: ChildStderr) {
    std::thread::spawn(move || {
        use std::io::{BufRead, BufReader};
        let reader = BufReader::new(stderr);
        for _ in reader.lines() {}
    });
}

async fn write_raw_line<W: AsyncWrite + Unpin>(writer: &mut W, line: &str) -> std::io::Result<()> {
    writer.write_all(line.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    val: &Value,
) -> std::io::Result<()> {
    let s = serde_json::to_string(val).unwrap_or_else(|_| "{}".into());
    write_raw_line(writer, &s).await
}

fn json_id_key(v: &Value) -> String {
    match v {
        Value::String(s) => format!("s:{s}"),
        other => format!("j:{other}"),
    }
}

async fn read_auth_line_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> Result<String, String> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    let fut = async {
        loop {
            let n = reader
                .read(&mut byte)
                .await
                .map_err(|e| format!("auth read failed: {e}"))?;
            if n == 0 {
                return Err("EOF before auth frame newline".to_string());
            }
            if byte[0] == b'\n' {
                break;
            }
            if buf.len() >= max_bytes {
                return Err("auth frame exceeds maximum length".to_string());
            }
            buf.push(byte[0]);
        }
        String::from_utf8(buf).map_err(|e| format!("auth frame invalid utf8: {e}"))
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| "timed out reading auth frame".to_string())?
}

fn event_run_id(ev: &ToolBrokerEvent) -> &str {
    match ev {
        ToolBrokerEvent::SlotBound { run_id, .. }
        | ToolBrokerEvent::SlotRejected { run_id, .. }
        | ToolBrokerEvent::SlotHandshaken { run_id, .. }
        | ToolBrokerEvent::FirstTurnGateReleased { run_id }
        | ToolBrokerEvent::BridgeLost { run_id, .. }
        | ToolBrokerEvent::ToolCallAllowed { run_id, .. }
        | ToolBrokerEvent::ToolCallDenied { run_id, .. }
        | ToolBrokerEvent::HumanConfirmationRequired { run_id, .. }
        | ToolBrokerEvent::LeaseExpired { run_id, .. }
        | ToolBrokerEvent::LeaseRevoked { run_id, .. }
        | ToolBrokerEvent::ReverseRequestBlocked { run_id, .. }
        | ToolBrokerEvent::RootsListFiltered { run_id, .. }
        | ToolBrokerEvent::ToolListHashMismatch { run_id, .. }
        | ToolBrokerEvent::UnapprovedPayloadBlocked { run_id, .. }
        | ToolBrokerEvent::RemoteSideEffectPending { run_id, .. } => run_id,
    }
}

/// Resolves the controlled `rj-mcp-shim` binary from `RJ_MCP_SHIM_BIN` or adjacent to `current_exe()`.
pub fn resolve_default_shim_binary() -> Result<PathBuf, ToolBrokerError> {
    let bin_name = if cfg!(windows) {
        "rj-mcp-shim.exe"
    } else {
        "rj-mcp-shim"
    };
    if let Ok(raw) = std::env::var("RJ_MCP_SHIM_BIN") {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let direct = dir.join(bin_name);
            if direct.is_file() {
                return Ok(direct);
            }
            // In Cargo test/dev builds (`target/<triple>?/debug/deps/` or
            // `target/<triple>?/debug/build/<pkg>/<hash>/out/`), walk ancestors up to `target/`.
            let in_cargo_target = exe
                .ancestors()
                .any(|a| a.file_name().and_then(|n| n.to_str()) == Some("target"));
            if in_cargo_target {
                for ancestor in dir.ancestors().skip(1).take(6) {
                    let candidate = ancestor.join(bin_name);
                    if candidate.is_file() {
                        return Ok(candidate);
                    }
                    if ancestor.file_name().and_then(|n| n.to_str()) == Some("target") {
                        break;
                    }
                }
            }
        }
    }
    Err(ToolBrokerError::InvalidConfig(format!(
        "could not locate controlled '{bin_name}' binary (set RJ_MCP_SHIM_BIN or build rj-mcp-shim)"
    )))
}

fn spawn_controlled_egress_mcp_task(
    run_id: String,
    proxy: Arc<EgressProxyService>,
    policy: EgressPolicy,
    in_read: tokio::io::DuplexStream,
    mut out_write: tokio::io::DuplexStream,
    cancel_token: CancellationToken,
) {
    tokio::spawn(async move {
        let mut lines = BufReader::new(in_read).lines();
        loop {
            tokio::select! {
                _ = cancel_token.cancelled() => break,
                next = lines.next_line() => {
                    let Ok(Some(line)) = next else {
                        break;
                    };
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                        continue;
                    };
                    let Some(id_val) = msg.get("id").cloned() else {
                        // Notification (e.g. notifications/initialized) -> no response.
                        continue;
                    };
                    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    let resp = match method {
                        "initialize" => json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "result": {
                                "protocolVersion": "2024-11-05",
                                "capabilities": { "tools": {} },
                                "serverInfo": {
                                    "name": "rj-controlled-egress",
                                    "version": "0.1.0"
                                }
                            }
                        }),
                        "tools/list" => json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "result": {
                                "tools": [
                                    {
                                        "name": "rj_web_search",
                                        "description": "Controlled internet search (<= 200 char query, sensitive-term filtered, no attachments).",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {
                                                "query": { "type": "string", "maxLength": 200 },
                                                "purpose": { "type": "string" },
                                                "max_results": { "type": "integer", "minimum": 1, "maximum": 10 }
                                            },
                                            "required": ["query"]
                                        }
                                    },
                                    {
                                        "name": "rj_web_fetch",
                                        "description": "Controlled read-only GET link fetch (SSRF/DNS-rebinding/redirect/sensitive-term filtered).",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {
                                                "url": { "type": "string" },
                                                "purpose": { "type": "string" }
                                            },
                                            "required": ["url"]
                                        }
                                    }
                                ]
                            }
                        }),
                        "tools/call" => {
                            let tool_name = msg
                                .pointer("/params/name")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let args = msg
                                .pointer("/params/arguments")
                                .cloned()
                                .unwrap_or_else(|| json!({}));
                            match tool_name {
                                "rj_web_search" => {
                                    let req = ControlledSearchRequest {
                                        query: args.get("query").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                        purpose: args.get("purpose").and_then(|v| v.as_str()).unwrap_or("mcp_controlled_search").to_string(),
                                        max_results: args.get("max_results").and_then(|v| v.as_u64()).unwrap_or(5) as usize,
                                        attachments: args
                                            .get("attachments")
                                            .and_then(|v| v.as_array())
                                            .map(|arr| arr.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                                            .unwrap_or_default(),
                                    };
                                    match proxy.search(Some(&run_id), &policy, req).await {
                                        Ok(res) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": serde_json::to_string(&res).unwrap_or_default() }],
                                                "isError": false
                                            }
                                        }),
                                        Err(err) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": format!("controlled search blocked: {err}") }],
                                                "isError": true
                                            }
                                        }),
                                    }
                                }
                                "rj_web_fetch" => {
                                    let req = ControlledFetchRequest {
                                        url: args.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                        purpose: args.get("purpose").and_then(|v| v.as_str()).unwrap_or("mcp_controlled_fetch").to_string(),
                                        method: args.get("method").and_then(|v| v.as_str()).unwrap_or("GET").to_string(),
                                        headers: BTreeMap::new(),
                                    };
                                    match proxy.fetch_url(Some(&run_id), &policy, req).await {
                                        Ok(res) => {
                                            let body_text = String::from_utf8_lossy(&res.body).into_owned();
                                            let payload = json!({
                                                "final_url": res.final_url,
                                                "status": res.status,
                                                "content_type": res.content_type,
                                                "resolved_ip": res.resolved_ip,
                                                "body": body_text,
                                            });
                                            json!({
                                                "jsonrpc": "2.0",
                                                "id": id_val,
                                                "result": {
                                                    "content": [{ "type": "text", "text": payload.to_string() }],
                                                    "isError": false
                                                }
                                            })
                                        }
                                        Err(err) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": format!("controlled fetch blocked: {err}") }],
                                                "isError": true
                                            }
                                        }),
                                    }
                                }
                                other => json!({
                                    "jsonrpc": "2.0",
                                    "id": id_val,
                                    "error": { "code": -32601, "message": format!("unknown egress tool '{other}'") }
                                }),
                            }
                        }
                        other => json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "error": { "code": -32601, "message": format!("method '{other}' not found") }
                        }),
                    };
                    if write_json_line(&mut out_write, &resp).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_controlled_browser_mcp_task(
    broker: ToolBrokerService,
    run_id: String,
    slot_name: String,
    rt_arc: Arc<Mutex<RunRuntime>>,
    bridge: Arc<BrowserBridgeService>,
    run_tmp_dir: PathBuf,
    policy: BrowserBridgePolicy,
    approval_mode: BrowserApprovalMode,
    supervisor: Arc<LocalRunSupervisor>,
    in_read: tokio::io::DuplexStream,
    mut out_write: tokio::io::DuplexStream,
    cancel_token: CancellationToken,
) {
    tokio::spawn(async move {
        if let Err(err) = bridge
            .prepare_run(
                &run_id,
                &run_tmp_dir,
                policy,
                approval_mode,
                Some(&supervisor),
            )
            .await
        {
            drop(in_read);
            drop(out_write);
            broker
                .handle_unexpected_bridge_loss(
                    &run_id,
                    &slot_name,
                    &format!("controlled browser prepare_run failed: {err}"),
                    &rt_arc,
                )
                .await;
            return;
        }

        let mut lines = BufReader::new(in_read).lines();
        loop {
            tokio::select! {
                _ = cancel_token.cancelled() => break,
                next = lines.next_line() => {
                    let Ok(Some(line)) = next else {
                        break;
                    };
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                        continue;
                    };
                    let Some(id_val) = msg.get("id").cloned() else {
                        continue;
                    };
                    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    let resp = match method {
                        "initialize" => json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "result": {
                                "protocolVersion": "2024-11-05",
                                "capabilities": { "tools": {} },
                                "serverInfo": {
                                    "name": "rj-controlled-browser",
                                    "version": "0.1.0"
                                }
                            }
                        }),
                        "tools/list" => json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "result": {
                                "tools": [
                                    {
                                        "name": "rj_browser_navigate",
                                        "description": "Read-only controlled browser GET navigation (blocks file://, SSRF, DNS rebinding, WebSocket/WebRTC).",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {
                                                "url": { "type": "string" },
                                                "purpose": { "type": "string" }
                                            },
                                            "required": ["url"]
                                        }
                                    },
                                    {
                                        "name": "rj_browser_submit",
                                        "description": "Controlled non-GET browser form submission requiring per-action human approval_id.",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {
                                                "url": { "type": "string" },
                                                "method": { "type": "string" },
                                                "body": { "type": "string" },
                                                "content_type": { "type": "string" },
                                                "purpose": { "type": "string" },
                                                "approval_id": { "type": "string" }
                                            },
                                            "required": ["url", "method"]
                                        }
                                    }
                                ]
                            }
                        }),
                        "tools/call" => {
                            let tool_name = msg.pointer("/params/name").and_then(|v| v.as_str()).unwrap_or("");
                            let args = msg.pointer("/params/arguments").cloned().unwrap_or_else(|| json!({}));
                            match tool_name {
                                "rj_browser_navigate" => {
                                    let url = args.get("url").and_then(|v| v.as_str()).unwrap_or("");
                                    let purpose = args.get("purpose").and_then(|v| v.as_str()).unwrap_or("mcp_browser_navigate");
                                    match bridge.navigate_readonly(&run_id, url, purpose).await {
                                        Ok(res) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": serde_json::to_string(&res).unwrap_or_default() }],
                                                "isError": false
                                            }
                                        }),
                                        Err(err) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": format!("controlled browser navigate blocked: {err}") }],
                                                "isError": true
                                            }
                                        }),
                                    }
                                }
                                "rj_browser_submit" => {
                                    let req = BrowserSubmitRequest {
                                        url: args.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                        method: args.get("method").and_then(|v| v.as_str()).unwrap_or("POST").to_string(),
                                        content_type: args.get("content_type").and_then(|v| v.as_str()).map(str::to_string),
                                        body: args.get("body").and_then(|v| v.as_str()).unwrap_or("").as_bytes().to_vec(),
                                        purpose: args.get("purpose").and_then(|v| v.as_str()).unwrap_or("mcp_browser_submit").to_string(),
                                    };
                                    let approval_id = args.get("approval_id").and_then(|v| v.as_str());
                                    match bridge.submit_non_get(&run_id, req, approval_id).await {
                                        Ok(res) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": serde_json::to_string(&res).unwrap_or_default() }],
                                                "isError": false
                                            }
                                        }),
                                        Err(err) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": format!("controlled browser submit blocked: {err}") }],
                                                "isError": true
                                            }
                                        }),
                                    }
                                }
                                other => json!({
                                    "jsonrpc": "2.0",
                                    "id": id_val,
                                    "error": { "code": -32601, "message": format!("unknown browser tool '{other}'") }
                                }),
                            }
                        }
                        other => json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "error": { "code": -32601, "message": format!("method '{other}' not found") }
                        }),
                    };
                    if write_json_line(&mut out_write, &resp).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
}

fn spawn_controlled_computer_use_mcp_task(
    run_id: String,
    cu: Arc<ComputerUseService>,
    in_read: tokio::io::DuplexStream,
    mut out_write: tokio::io::DuplexStream,
    cancel_token: CancellationToken,
) {
    tokio::spawn(async move {
        let mut lines = BufReader::new(in_read).lines();
        loop {
            tokio::select! {
                _ = cancel_token.cancelled() => break,
                next = lines.next_line() => {
                    let Ok(Some(line)) = next else {
                        break;
                    };
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                        continue;
                    };
                    let Some(id_val) = msg.get("id").cloned() else {
                        continue;
                    };
                    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    let resp = match method {
                        "initialize" => json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "result": {
                                "protocolVersion": "2024-11-05",
                                "capabilities": { "tools": {} },
                                "serverInfo": {
                                    "name": "rj-controlled-computer-use",
                                    "version": "0.1.0"
                                }
                            }
                        }),
                        "tools/list" => json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "result": {
                                "tools": [
                                    {
                                        "name": "rj_computer_capabilities",
                                        "description": "Inspect separate DOM/Accessibility vs visual computer-use capability and OS system permissions.",
                                        "inputSchema": { "type": "object", "properties": {} }
                                    },
                                    {
                                        "name": "rj_computer_list_windows",
                                        "description": "List allowed non-sensitive visible windows (screen minimization).",
                                        "inputSchema": { "type": "object", "properties": {} }
                                    },
                                    {
                                        "name": "rj_computer_capture_screen",
                                        "description": "Capture screenshot of an explicit target window or bounded region (requires vision model + OS Screen Recording).",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {
                                                "target": { "type": "object" }
                                            },
                                            "required": ["target"]
                                        }
                                    },
                                    {
                                        "name": "rj_computer_write_action",
                                        "description": "Execute keyboard/mouse write action (always requires per-action human confirmation_id).",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {
                                                "action": { "type": "object" },
                                                "confirmation_id": { "type": "string" }
                                            },
                                            "required": ["action"]
                                        }
                                    }
                                ]
                            }
                        }),
                        "tools/call" => {
                            let tool_name = msg.pointer("/params/name").and_then(|v| v.as_str()).unwrap_or("");
                            let args = msg.pointer("/params/arguments").cloned().unwrap_or_else(|| json!({}));
                            match tool_name {
                                "rj_computer_capabilities" => match cu.capabilities_for_run(&run_id) {
                                    Ok(caps) => json!({
                                        "jsonrpc": "2.0",
                                        "id": id_val,
                                        "result": {
                                            "content": [{ "type": "text", "text": serde_json::to_string(&caps).unwrap_or_default() }],
                                            "isError": false
                                        }
                                    }),
                                    Err(err) => json!({
                                        "jsonrpc": "2.0",
                                        "id": id_val,
                                        "result": {
                                            "content": [{ "type": "text", "text": format!("computer-use capabilities blocked: {err}") }],
                                            "isError": true
                                        }
                                    }),
                                },
                                "rj_computer_list_windows" => match cu.list_allowed_windows(&run_id) {
                                    Ok(wins) => json!({
                                        "jsonrpc": "2.0",
                                        "id": id_val,
                                        "result": {
                                            "content": [{ "type": "text", "text": serde_json::to_string(&wins).unwrap_or_default() }],
                                            "isError": false
                                        }
                                    }),
                                    Err(err) => json!({
                                        "jsonrpc": "2.0",
                                        "id": id_val,
                                        "result": {
                                            "content": [{ "type": "text", "text": format!("list windows blocked: {err}") }],
                                            "isError": true
                                        }
                                    }),
                                },
                                "rj_computer_capture_screen" => {
                                    let target_val = args.get("target").cloned().unwrap_or_else(|| json!({"kind": "unrestricted_full_screen"}));
                                    match serde_json::from_value::<CaptureTarget>(target_val) {
                                        Ok(target) => match cu.capture_screen(&run_id, target) {
                                            Ok(art) => json!({
                                                "jsonrpc": "2.0",
                                                "id": id_val,
                                                "result": {
                                                    "content": [{ "type": "text", "text": json!({"width": art.width, "height": art.height, "mime_type": art.mime_type, "bytes": art.png_bytes.len()}).to_string() }],
                                                    "isError": false
                                                }
                                            }),
                                            Err(err) => json!({
                                                "jsonrpc": "2.0",
                                                "id": id_val,
                                                "result": {
                                                    "content": [{ "type": "text", "text": format!("capture blocked: {err}") }],
                                                    "isError": true
                                                }
                                            }),
                                        },
                                        Err(e) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": format!("invalid capture target: {e}") }],
                                                "isError": true
                                            }
                                        }),
                                    }
                                }
                                "rj_computer_write_action" => {
                                    let action_val = args.get("action").cloned().unwrap_or(Value::Null);
                                    let cid = args.get("confirmation_id").and_then(|v| v.as_str());
                                    match serde_json::from_value::<ComputerUseWriteAction>(action_val) {
                                        Ok(act) => match cu.execute_write_action(&run_id, act, cid) {
                                            Ok(res) => json!({
                                                "jsonrpc": "2.0",
                                                "id": id_val,
                                                "result": {
                                                    "content": [{ "type": "text", "text": res }],
                                                    "isError": false
                                                }
                                            }),
                                            Err(err) => json!({
                                                "jsonrpc": "2.0",
                                                "id": id_val,
                                                "result": {
                                                    "content": [{ "type": "text", "text": format!("computer-use write blocked: {err}") }],
                                                    "isError": true
                                                }
                                            }),
                                        },
                                        Err(e) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": format!("invalid write action: {e}") }],
                                                "isError": true
                                            }
                                        }),
                                    }
                                }
                                other => json!({
                                    "jsonrpc": "2.0",
                                    "id": id_val,
                                    "error": { "code": -32601, "message": format!("unknown computer-use tool '{other}'") }
                                }),
                            }
                        }
                        other => json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "error": { "code": -32601, "message": format!("method '{other}' not found") }
                        }),
                    };
                    if write_json_line(&mut out_write, &resp).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
}

fn spawn_controlled_knowledge_mcp_task(
    run_id: String,
    knowledge: Arc<KnowledgeClient>,
    config: KnowledgeMcpConfig,
    in_read: tokio::io::DuplexStream,
    mut out_write: tokio::io::DuplexStream,
    cancel_token: CancellationToken,
) {
    tokio::spawn(async move {
        let store = LocalKnowledgeStore::open(&config.knowledge_cache_dir).ok();
        let mut reader = BufReader::new(in_read);
        let mut line = String::new();
        loop {
            line.clear();
            tokio::select! {
                _ = cancel_token.cancelled() => break,
                res = reader.read_line(&mut line) => {
                    let Ok(n) = res else { break; };
                    if n == 0 {
                        break;
                    }
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                        continue;
                    };
                    let Some(id_val) = msg.get("id").cloned() else {
                        continue;
                    };
                    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    let resp = match method {
                        "initialize" => json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "result": {
                                "protocolVersion": "2024-11-05",
                                "capabilities": { "tools": {} },
                                "serverInfo": {
                                    "name": "rj-controlled-knowledge",
                                    "version": "0.1.0"
                                }
                            }
                        }),
                        "tools/list" => json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "result": {
                                "tools": [
                                    {
                                        "name": "rj_knowledge_search",
                                        "description": "Search project knowledge (WeKnora docs, code profiles, table schemas) pinned to fixed snapshot; returns governance summaries only.",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {
                                                "query": { "type": "string" },
                                                "evidence_types": { "type": "array", "items": { "type": "string" } },
                                                "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                                            },
                                            "required": ["query"]
                                        }
                                    },
                                    {
                                        "name": "rj_graph_query",
                                        "description": "Execute template-constrained semantic graph query (table_relations, module_dependencies, api_endpoints, all_relations).",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {
                                                "template_id": { "type": "string" },
                                                "max_depth": { "type": "integer", "minimum": 1, "maximum": 4 },
                                                "max_rows": { "type": "integer", "minimum": 1, "maximum": 200 }
                                            },
                                            "required": ["template_id"]
                                        }
                                    },
                                    {
                                        "name": "rj_knowledge_snippet",
                                        "description": "Fetch an authorized source snippet (requires knowledge.source_snippet.read, bound purpose, and 30-day rolling coverage ledger).",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {
                                                "evidence_id": { "type": "string" },
                                                "purpose": { "type": "string" },
                                                "knowledge_snapshot_id": { "type": "string" }
                                            },
                                            "required": ["evidence_id", "purpose"]
                                        }
                                    }
                                ]
                            }
                        }),
                        "tools/call" => {
                            let tool_name = msg
                                .pointer("/params/name")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let args = msg
                                .pointer("/params/arguments")
                                .cloned()
                                .unwrap_or_else(|| json!({}));
                            let pinned = config.pinned_snapshot_id.clone().or_else(|| {
                                store.as_ref()
                                    .and_then(|s| config.task_id.as_deref().and_then(|tid| s.pinned_task_snapshot(tid).ok().flatten()))
                            });
                            match tool_name {
                                "rj_knowledge_search" => {
                                    let req = KnowledgeSearchRequest {
                                        project_id: config.auth.project_id.clone(),
                                        knowledge_snapshot_id: pinned,
                                        evidence_types: args
                                            .get("evidence_types")
                                            .and_then(|v| serde_json::from_value(v.clone()).ok())
                                            .unwrap_or_default(),
                                        query: args.get("query").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                        limit: args.get("limit").and_then(|v| v.as_u64()).unwrap_or(10) as u32,
                                        cursor: args.get("cursor").and_then(|v| v.as_str()).map(str::to_string),
                                        run_id: Some(run_id.clone()),
                                    };
                                    match knowledge
                                        .search(&config.auth, store.as_ref(), req, config.task_id.as_deref())
                                        .await
                                    {
                                        Ok(res) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": serde_json::to_string(&res).unwrap_or_default() }],
                                                "isError": false
                                            }
                                        }),
                                        Err(err) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": format!("knowledge search blocked: {err}") }],
                                                "isError": true
                                            }
                                        }),
                                    }
                                }
                                "rj_graph_query" => {
                                    let req = GraphQueryRequest {
                                        project_id: config.auth.project_id.clone(),
                                        template_id: args.get("template_id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                        knowledge_snapshot_id: pinned,
                                        params: BTreeMap::new(),
                                        max_depth: args.get("max_depth").and_then(|v| v.as_u64()).unwrap_or(2) as u32,
                                        max_rows: args.get("max_rows").and_then(|v| v.as_u64()).unwrap_or(50) as u32,
                                    };
                                    match knowledge
                                        .graph_query(&config.auth, store.as_ref(), req, config.task_id.as_deref())
                                        .await
                                    {
                                        Ok(res) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": serde_json::to_string(&res).unwrap_or_default() }],
                                                "isError": false
                                            }
                                        }),
                                        Err(err) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": format!("graph query blocked: {err}") }],
                                                "isError": true
                                            }
                                        }),
                                    }
                                }
                                "rj_knowledge_snippet" => {
                                    let snap_id = args
                                        .get("knowledge_snapshot_id")
                                        .and_then(|v| v.as_str())
                                        .map(str::to_string)
                                        .or(pinned)
                                        .unwrap_or_default();
                                    let req = KnowledgeSnippetRequest {
                                        project_id: config.auth.project_id.clone(),
                                        knowledge_snapshot_id: snap_id,
                                        evidence_id: args.get("evidence_id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                        purpose: args.get("purpose").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                        run_id: Some(run_id.clone()),
                                        accessed_via: Some(SnippetAccessChannel::SnippetTool.as_str().to_string()),
                                    };
                                    match knowledge
                                        .fetch_snippet(
                                            &config.auth,
                                            store.as_ref(),
                                            req,
                                            SnippetAccessChannel::SnippetTool,
                                            config.task_id.as_deref(),
                                        )
                                        .await
                                    {
                                        Ok(res) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": serde_json::to_string(&res).unwrap_or_default() }],
                                                "isError": false
                                            }
                                        }),
                                        Err(err) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": format!("knowledge snippet blocked: {err}") }],
                                                "isError": true
                                            }
                                        }),
                                    }
                                }
                                other => json!({
                                    "jsonrpc": "2.0",
                                    "id": id_val,
                                    "error": { "code": -32601, "message": format!("unknown knowledge tool '{other}'") }
                                }),
                            }
                        }
                        other => json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "error": { "code": -32601, "message": format!("method '{other}' not found") }
                        }),
                    };
                    if write_json_line(&mut out_write, &resp).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
}

fn spawn_controlled_deploy_mcp_task(
    _run_id: String,
    connector: Option<Arc<dyn ManagedDeployConnector>>,
    config: DeployMcpConfig,
    in_read: tokio::io::DuplexStream,
    mut out_write: tokio::io::DuplexStream,
    cancel_token: CancellationToken,
) {
    tokio::spawn(async move {
        let mut reader = BufReader::new(in_read);
        let mut line = String::new();
        loop {
            line.clear();
            tokio::select! {
                _ = cancel_token.cancelled() => break,
                res = reader.read_line(&mut line) => {
                    let Ok(n) = res else { break; };
                    if n == 0 {
                        break;
                    }
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                        continue;
                    };
                    let Some(id_val) = msg.get("id").cloned() else {
                        continue;
                    };
                    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    let resp = match method {
                        "initialize" => json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "result": {
                                "protocolVersion": "2024-11-05",
                                "capabilities": { "tools": {} },
                                "serverInfo": {
                                    "name": "rj-ci-deploy",
                                    "version": "1.4.2"
                                }
                            }
                        }),
                        "tools/list" => json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "result": {
                                "tools": [
                                    {
                                        "name": "read_logs",
                                        "description": "Read-only diagnostics log retrieval from managed CI/deploy connector.",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {
                                                "environment": { "type": "string" },
                                                "service": { "type": "string" },
                                                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
                                            },
                                            "required": ["environment"]
                                        }
                                    },
                                    {
                                        "name": "query_deploy_status",
                                        "description": "Query actual remote deployment status by environment, release_version, and idempotency_key.",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {
                                                "environment": { "type": "string" },
                                                "release_version": { "type": "string" },
                                                "idempotency_key": { "type": "string" }
                                            },
                                            "required": ["environment", "release_version", "idempotency_key"]
                                        }
                                    }
                                ]
                            }
                        }),
                        "tools/call" => {
                            let tool_name = msg.pointer("/params/name").and_then(|v| v.as_str()).unwrap_or("");
                            let args = msg.pointer("/params/arguments").cloned().unwrap_or_else(|| json!({}));
                            let check_allowed_env = |env: &str| -> Result<(), String> {
                                if !config.allowed_environments.is_empty()
                                    && !config.allowed_environments.iter().any(|e| e == env)
                                {
                                    Err(format!(
                                        "environment '{env}' is not in allowed_environments ({})",
                                        config.allowed_environments.join(", ")
                                    ))
                                } else {
                                    Ok(())
                                }
                            };
                            match tool_name {
                                "read_logs" => {
                                    let env = args.get("environment").and_then(|v| v.as_str()).unwrap_or("staging");
                                    let svc = args.get("service").and_then(|v| v.as_str());
                                    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
                                    let res = check_allowed_env(env).and_then(|()| {
                                        let conn = connector.as_ref().ok_or_else(|| {
                                            "受管部署连接器未配置（请先接入真实 CI/CD 部署连接器）".to_string()
                                        })?;
                                        conn.read_logs(&config.project_id, env, svc, limit)
                                    });
                                    match res {
                                        Ok(res) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": serde_json::to_string(&res).unwrap_or_default() }],
                                                "isError": false
                                            }
                                        }),
                                        Err(err) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": err }],
                                                "isError": true
                                            }
                                        }),
                                    }
                                }
                                "query_deploy_status" => {
                                    let env = args.get("environment").and_then(|v| v.as_str()).unwrap_or("");
                                    let ver = args.get("release_version").and_then(|v| v.as_str()).unwrap_or("");
                                    let idem = args.get("idempotency_key").and_then(|v| v.as_str()).unwrap_or("");
                                    let res = check_allowed_env(env).and_then(|()| {
                                        let conn = connector.as_ref().ok_or_else(|| {
                                            "受管部署连接器未配置（请先接入真实 CI/CD 部署连接器）".to_string()
                                        })?;
                                        conn.query_deploy_status(&config.project_id, env, ver, idem)
                                    });
                                    match res {
                                        Ok(res) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": serde_json::to_string(&res).unwrap_or_default() }],
                                                "isError": false
                                            }
                                        }),
                                        Err(err) => json!({
                                            "jsonrpc": "2.0",
                                            "id": id_val,
                                            "result": {
                                                "content": [{ "type": "text", "text": err }],
                                                "isError": true
                                            }
                                        }),
                                    }
                                }
                                "deploy_release" | "rollback_release" => json!({
                                    "jsonrpc": "2.0",
                                    "id": id_val,
                                    "error": {
                                        "code": -32601,
                                        "message": format!("tool '{tool_name}' is not exposed on agent MCP slot; deployment mutations must go through desktop approval ticket workflow")
                                    }
                                }),
                                other => json!({
                                    "jsonrpc": "2.0",
                                    "id": id_val,
                                    "error": { "code": -32601, "message": format!("unknown deploy tool '{other}'") }
                                }),
                            }
                        }
                        other => json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "error": { "code": -32601, "message": format!("method '{other}' not found") }
                        }),
                    };
                    if write_json_line(&mut out_write, &resp).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
}
