//! ToolBroker boundary: single MCP facade, single-use IPC slots, peer lineage checks,
//! `RunSupervisor::spawn_managed_root` lifecycle, G-4 first-turn handshake gate,
//! G-1 bridge-loss termination, and <= 5 min tool leases.

pub mod artifact_proxy;
pub mod broker;
pub mod deploy;
pub mod error;
pub mod hash;
pub mod ipc;
pub mod types;

pub use artifact_proxy::{
    AllowedNonGetReadEndpoint, ArtifactProxyAuditAction, ArtifactProxyAuditEvent,
    ArtifactProxyService, FallbackCredentialRequest, FallbackCredentialResult, LocalNpmPackage,
    RunArtifactProxyHandle, UNSANDBOXED_FALLBACK_CREDENTIAL_WARNING,
};
pub use broker::{
    resolve_default_shim_binary, RunSlotPolicyOverride, ToolBroker, ToolBrokerService,
};
#[cfg(any(test, feature = "test-utils"))]
pub use deploy::InMemoryDeployConnector;
pub use deploy::{
    DeployExecutionResponse, DeployExecutionStatus, DeployLogResult, DeployMcpConfig,
    DeployReleaseRequest, DeployStatusResponse, ManagedDeployConnector, RemoteDeployState,
};
pub use error::{RejectionReason, ToolBrokerError};
pub use hash::{
    canonicalize_json, hash_canonical_json, hash_tools_list_array, hash_tools_list_result,
};
pub use types::{
    AuthorizedProjectRoot, BridgeLostHook, KnowledgeMcpConfig, McpBackendConfig, McpSlotConfig,
    PreparedMcpSlot, PreparedToolBrokerRun, RemoteSideEffectRecord, RemoteSideEffectStatus,
    RunToolBrokerSnapshot, SlotAuditSnapshot, ToolApprovalMetadata, ToolBrokerEvent,
    ToolBrokerRunConfig, ToolLease, MAX_TOOL_LEASE_TTL_SECS,
};
