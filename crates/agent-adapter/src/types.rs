use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

use rj_env_runtime::RunIsolationLayout;
use rj_run_supervisor::ControlledPointScope;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::error::AdapterError;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CliEngine {
    Codex,
    #[serde(alias = "open_code")]
    OpenCode,
    Hermes,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdapterCapabilities {
    pub supports_resume: bool,
    pub supports_structured_approval: bool,
    pub supports_cancel: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalPolicy {
    Untrusted,
    OnRequest,
    Never,
}

impl ApprovalPolicy {
    pub fn as_codex_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::OnRequest => "on-request",
            Self::Never => "never",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxMode {
    ReadOnly,
    WorkspaceWrite,
    DangerFullAccess,
}

impl SandboxMode {
    pub fn as_codex_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::WorkspaceWrite => "workspace-write",
            Self::DangerFullAccess => "danger-full-access",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpServerSpec {
    pub name: String,
    pub command: String,
    pub args: Vec<String>,
    /// C1b baseline requires `required = true` for managed Codex MCP slots.
    pub required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterPrepareRequest {
    pub task_id: String,
    pub run_id: String,
    pub agent_id: String,
    pub cwd: PathBuf,
    pub project_root: Option<PathBuf>,
    pub workspace_root: Option<PathBuf>,
    pub worktree_path: Option<PathBuf>,
    #[serde(default)]
    pub resource_key: Option<String>,
    pub model_catalog_id: String,
    pub broker_base_url: String,
    pub broker_run_secret: String,
    pub approval_policy: ApprovalPolicy,
    pub sandbox_mode: SandboxMode,
    pub allow_shell: bool,
    pub allow_plugins: bool,
    pub managed_instructions: String,
    pub mcp_servers: Vec<McpServerSpec>,
    pub cli_binary: Option<PathBuf>,
}

impl AdapterPrepareRequest {
    /// Returns the explicit resource lock key when supplied, or derives a real repository/path
    /// lock key from `worktree_path`/`project_root`/`workspace_root`/`cwd`.
    pub fn effective_resource_key(&self) -> String {
        if let Some(key) = self.resource_key.as_deref() {
            let trimmed = key.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        if let Some(p) = self
            .worktree_path
            .as_ref()
            .or(self.project_root.as_ref())
            .or(self.workspace_root.as_ref())
        {
            return format!("repo:{}", p.display());
        }
        format!("repo:{}", self.cwd.display())
    }
}

#[derive(Debug, Clone)]
pub struct PreparedRun {
    pub request: AdapterPrepareRequest,
    pub layout: RunIsolationLayout,
    pub isolated_env: BTreeMap<String, String>,
    pub recheck_scope: ControlledPointScope,
    pub config_path: PathBuf,
    pub instructions_path: Option<PathBuf>,
}

/// Unified event envelope (01 §8): includes task_id/run_id/agent_id/seq/type/time + idempotency_key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentEvent {
    pub task_id: String,
    pub run_id: String,
    pub agent_id: String,
    pub seq: u64,
    pub event_type: String,
    pub time: String,
    pub idempotency_key: String,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Accept,
    Decline,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EffectiveConfigSummary {
    pub model: Option<String>,
    pub approval_policy: Option<String>,
    pub sandbox: Option<String>,
    pub mcp_servers: Vec<String>,
    pub thread_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CollectedArtifacts {
    pub run_id: String,
    pub thread_id: Option<String>,
    pub events_count: u64,
    pub final_text: String,
    pub effective_config: Option<EffectiveConfigSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProbeInfo {
    pub engine: CliEngine,
    pub version: String,
    pub binary_path: String,
}

pub type AdapterFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, AdapterError>> + Send + 'a>>;

/// Core AgentAdapter lifecycle interface (01 §8):
/// probe / prepare / start / stream_events / respond_approval / cancel / recover / collect_artifacts.
pub trait AgentAdapter: Send + Sync {
    fn engine(&self) -> CliEngine;
    fn capabilities(&self) -> AdapterCapabilities;

    fn probe(&self) -> AdapterFuture<'_, ProbeInfo>;
    fn prepare(&self, req: AdapterPrepareRequest) -> AdapterFuture<'_, PreparedRun>;
    fn start(&self, prepared: PreparedRun) -> AdapterFuture<'_, EffectiveConfigSummary>;
    fn stream_events(&self, run_id: &str) -> Result<broadcast::Receiver<AgentEvent>, AdapterError>;
    fn respond_approval(
        &self,
        run_id: &str,
        request_id: &str,
        decision: ApprovalDecision,
    ) -> AdapterFuture<'_, ()>;
    fn cancel(&self, run_id: &str) -> AdapterFuture<'_, ()>;
    fn recover(&self, run_id: &str) -> AdapterFuture<'_, EffectiveConfigSummary>;
    fn collect_artifacts(&self, run_id: &str) -> AdapterFuture<'_, CollectedArtifacts>;
}
