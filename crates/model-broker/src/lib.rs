//! ModelBroker boundary: loopback-only proxy, two-hop tokens, first-turn MCP gate (G-4),
//! cancellation propagation & revocation (G-2), usage accounting, and 6-class error mapping.

pub mod error;
pub mod server;
pub mod types;
pub mod usage;

pub use error::{classify_upstream_error, ModelBrokerError, UpstreamErrorClass};
pub use server::{build_cli_model_env_vars, BrokerServerHandle, ModelBroker, ModelBrokerService};
pub use types::{
    InferenceRecord, PreInferenceContext, PreInferenceHook, RequestKind, RunRegistration,
    SampledRequest, TerminationReason, TokenUsage, UpstreamAuth, WireProtocol,
};
pub use usage::{extract_from_json_response, is_upstream_model_undisclosed, SseStreamInspector};
