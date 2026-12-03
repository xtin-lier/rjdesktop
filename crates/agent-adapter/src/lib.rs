//! AgentAdapter unified boundary for Codex, OpenCode, and Hermes (01 §8).

pub mod codex;
pub(crate) mod common;
pub mod error;
pub mod hermes;
pub mod opencode;
pub mod types;

pub use codex::{
    is_codex_binary_available, validate_codex_tmp_dir_for_os, verify_codex_effective_config,
    CodexAdapter,
};
pub use error::AdapterError;
pub use hermes::{hermes_protected_write_roots, ApprovedHermesSkill, HermesAdapter};
pub use opencode::OpenCodeAdapter;
pub use types::{
    AdapterCapabilities, AdapterFuture, AdapterPrepareRequest, AgentAdapter, AgentEvent,
    ApprovalDecision, ApprovalPolicy, CliEngine, CollectedArtifacts, EffectiveConfigSummary,
    McpServerSpec, PreparedRun, ProbeInfo, SandboxMode,
};
