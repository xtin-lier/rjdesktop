use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, Utc};
use rj_run_supervisor::StopOutcome;
use serde::{Deserialize, Serialize};

use crate::error::RejectionReason;

/// Maximum tool lease duration permitted by 01 §8 and 05 §4 (5 minutes = 300 seconds).
pub const MAX_TOOL_LEASE_TTL_SECS: u64 = 300;

/// Tool lease enforcing the 5-minute ceiling, monotonic expiry, and non-extendability (01 §8, 05 §4).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolLease {
    pub lease_id: String,
    pub run_id: String,
    pub max_ttl_secs: u64,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
    pub revoked_reason: Option<String>,
    #[serde(skip)]
    pub(crate) monotonic_deadline: Option<Instant>,
}

/// Backend configuration for built-in enterprise knowledge MCP slot (`rj_knowledge`).
#[derive(Debug, Clone)]
pub struct KnowledgeMcpConfig {
    pub auth: rj_knowledge::KnowledgeAuthContext,
    pub knowledge_cache_dir: PathBuf,
    pub pinned_snapshot_id: Option<String>,
    pub task_id: Option<String>,
}

/// Backend MCP execution definition managed solely by ToolBroker (never exposed to CLI).
#[derive(Debug, Clone)]
pub enum McpBackendConfig {
    /// Managed stdio MCP spawned via `RunSupervisor::spawn_managed_root_with_stdio`.
    Stdio {
        command: PathBuf,
        args: Vec<String>,
        env: BTreeMap<String, String>,
        cwd: Option<PathBuf>,
    },
    /// Built-in controlled internet search & link fetch MCP server backed by `EgressProxyService`.
    ControlledEgress {
        policy: rj_egress_proxy::EgressPolicy,
    },
    /// Built-in controlled browser bridge MCP server backed by `BrowserBridgeService`.
    ControlledBrowser {
        policy: rj_browser_bridge::BrowserBridgePolicy,
        approval_mode: rj_browser_bridge::BrowserApprovalMode,
    },
    /// Built-in controlled computer-use MCP server backed by `ComputerUseService`.
    ControlledComputerUse {
        policy: rj_computer_use::ComputerUsePolicy,
    },
    /// Built-in enterprise knowledge search/graph/snippet MCP server backed by `KnowledgeClient`.
    ControlledKnowledge { config: KnowledgeMcpConfig },
    /// Built-in managed CI/Deployment MCP connector (`rj-ci-deploy`) enforcing D10 & approvals.
    ControlledDeploy {
        config: crate::deploy::DeployMcpConfig,
    },
}

/// Configuration for one MCP slot owned by a Run.
#[derive(Debug, Clone)]
pub struct McpSlotConfig {
    pub name: String,
    pub required: bool,
    pub backend: McpBackendConfig,
    /// Approved canonical `tools/list` SHA-256 hash when pinned (05 §2).
    pub approved_tool_list_hash: Option<String>,
    /// Tool names whose calls may cause remote side effects requiring independent check (01 §8).
    pub remote_side_effect_tools: BTreeSet<String>,
}

/// Per-run configuration submitted to `ToolBrokerService::prepare_run`.
#[derive(Debug, Clone)]
pub struct ToolBrokerRunConfig {
    pub run_id: String,
    pub shim_binary: PathBuf,
    pub slots: Vec<McpSlotConfig>,
    /// Lease TTL in seconds (must satisfy `1..=300`).
    pub lease_ttl_secs: u64,
}

/// Authorized project root entry exposed to `roots/list` MCP queries (05 §2, M08).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthorizedProjectRoot {
    pub uri: String,
    pub name: String,
}

/// Prepared shim launch info returned to `AgentAdapter` (contains only endpoint + nonce file path,
/// never the nonce secret value or backend command/credentials).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreparedMcpSlot {
    pub name: String,
    pub required: bool,
    pub endpoint: String,
    pub nonce_file_path: PathBuf,
    pub shim_command: PathBuf,
    pub shim_args: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PreparedToolBrokerRun {
    pub run_id: String,
    pub slots: Vec<PreparedMcpSlot>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RemoteSideEffectStatus {
    PendingVerification,
    VerifiedClean,
    VerifiedRolledBack,
    ConfirmedCommitted,
}

/// Independent record of a remote side-effecting tool call (01 §8).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteSideEffectRecord {
    pub call_id: String,
    pub run_id: String,
    pub slot_name: String,
    pub tool_name: String,
    pub status: RemoteSideEffectStatus,
    pub detail: String,
    pub recorded_at: DateTime<Utc>,
}

/// Audit snapshot of a single MCP slot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlotAuditSnapshot {
    pub slot_name: String,
    pub required: bool,
    pub ipc_bound: bool,
    pub nonce_consumed: bool,
    pub listener_removed: bool,
    pub initialized: bool,
    pub tools_listed: bool,
    pub handshaken: bool,
    pub bridge_lost: bool,
    pub shim_pid: Option<u32>,
    pub backend_pid: Option<u32>,
    pub canonical_tool_list_hash: Option<String>,
    pub rejected_connections: Vec<RejectionReason>,
    pub tool_calls_allowed: u64,
    pub tool_calls_denied: u64,
}

/// Run-level audit snapshot exposed for verification and UI/coordinator integration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunToolBrokerSnapshot {
    pub run_id: String,
    pub first_turn_released: bool,
    pub lease_revoked: bool,
    pub lease_expired: bool,
    pub stop_triggered: bool,
    pub last_stop_outcome: Option<StopOutcome>,
    pub last_stop_reason: Option<String>,
    pub slots: BTreeMap<String, SlotAuditSnapshot>,
    pub remote_side_effects: Vec<RemoteSideEffectRecord>,
}

/// Audit events emitted by ToolBroker.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolBrokerEvent {
    SlotBound {
        run_id: String,
        slot_name: String,
        shim_pid: u32,
    },
    SlotRejected {
        run_id: String,
        slot_name: String,
        reason: RejectionReason,
    },
    SlotHandshaken {
        run_id: String,
        slot_name: String,
        tool_list_hash: Option<String>,
    },
    FirstTurnGateReleased {
        run_id: String,
    },
    BridgeLost {
        run_id: String,
        slot_name: String,
        reason: String,
    },
    ToolCallAllowed {
        run_id: String,
        slot_name: String,
        tool_name: String,
    },
    ToolCallDenied {
        run_id: String,
        slot_name: String,
        tool_name: String,
        reason: String,
    },
    HumanConfirmationRequired {
        run_id: String,
        slot_name: String,
        tool_name: String,
        confirmation_id: String,
        reason: String,
    },
    LeaseExpired {
        run_id: String,
        stop_outcome: Option<StopOutcome>,
    },
    LeaseRevoked {
        run_id: String,
        reason: String,
        stop_outcome: Option<StopOutcome>,
    },
    ReverseRequestBlocked {
        run_id: String,
        slot_name: String,
        method: String,
    },
    RootsListFiltered {
        run_id: String,
        slot_name: String,
        roots_count: usize,
    },
    ToolListHashMismatch {
        run_id: String,
        slot_name: String,
        expected: String,
        actual: String,
    },
    UnapprovedPayloadBlocked {
        run_id: String,
        slot_name: String,
        target: String,
        reason: String,
    },
    RemoteSideEffectPending {
        run_id: String,
        call_id: String,
        tool_name: String,
    },
}

/// Optional per-tool approval metadata for stdio MCP slots (06 §13, D19).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolApprovalMetadata {
    pub required_capability: Option<String>,
    pub is_write: bool,
    pub is_network: bool,
    pub is_external_send: bool,
    pub is_deploy: bool,
    pub is_repo_write: bool,
    pub is_computer_use_write: bool,
    /// Optional argument key specifying the target filesystem path (defaults to `path`/`target_path`/`file_path`).
    pub path_arg_key: Option<String>,
}

impl ToolApprovalMetadata {
    /// Fail-closed default for tools without explicit registered metadata (P1-18):
    /// treated as BOTH filesystem-write AND outbound-network so Manual and Auto modes require
    /// human confirmation, while FullAccess only auto-approves within granted capabilities.
    pub fn unregistered_default() -> Self {
        Self {
            is_write: true,
            is_network: true,
            ..Default::default()
        }
    }
}

/// Callback notified when an authenticated `rj-mcp-shim` bridge disconnects unexpectedly (G-1).
pub type BridgeLostHook =
    Arc<dyn Fn(String, String, String) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;
