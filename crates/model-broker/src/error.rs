use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ModelBrokerError {
    #[error("first-turn inference blocked until required MCP slots handshake (G-4)")]
    McpSlotsNotReady,
    #[error("run inference revoked (G-2)")]
    RunRevoked,
    #[error("invalid or missing host header")]
    InvalidHostHeader,
    #[error("origin header is not allowed on loopback broker")]
    ForbiddenOriginHeader,
    #[error("missing or invalid broker run secret")]
    Unauthorized,
    #[error("run not found: {0}")]
    RunNotFound(String),
    #[error("model tampering rejected: requested alias '{requested}' not bound to run")]
    ModelMismatch { requested: String },
    #[error("protocol mismatch: expected {expected:?}, got {actual:?}")]
    ProtocolMismatch { expected: String, actual: String },
    #[error("pre-inference hook rejected: {0}")]
    PreInferenceRejected(String),
    #[error("rate limit or budget exceeded: {0}")]
    QuotaExceeded(String),
    #[error("io or server error: {0}")]
    Io(String),
}

/// Six canonical error classes defined in 01 §5.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamErrorClass {
    AuthRevoked,
    ModelRevoked,
    BudgetExceeded,
    RateLimited,
    ProtocolIncompatible,
    UpstreamError,
}

/// Maps an upstream HTTP status code and optional body snippet to one of the 6 canonical classes.
pub fn classify_upstream_error(status: u16, body_text: &str) -> UpstreamErrorClass {
    let lower = body_text.to_ascii_lowercase();
    match status {
        401 => UpstreamErrorClass::AuthRevoked,
        402 => UpstreamErrorClass::BudgetExceeded,
        429 => {
            if lower.contains("budget")
                || lower.contains("quota")
                || lower.contains("insufficient_balance")
                || lower.contains("insufficient_quota")
            {
                UpstreamErrorClass::BudgetExceeded
            } else {
                UpstreamErrorClass::RateLimited
            }
        }
        403 | 409 => {
            if lower.contains("model_binding_changed")
                || lower.contains("model_revoked")
                || lower.contains("model")
                || lower.contains("unsupportedmodel")
                || lower.contains("not_found")
                || lower.contains("revoked")
            {
                UpstreamErrorClass::ModelRevoked
            } else if lower.contains("budget") || lower.contains("quota") {
                UpstreamErrorClass::BudgetExceeded
            } else if status == 403 {
                UpstreamErrorClass::AuthRevoked
            } else {
                UpstreamErrorClass::UpstreamError
            }
        }
        404 => UpstreamErrorClass::ModelRevoked,
        400 | 422 => {
            if lower.contains("model")
                && (lower.contains("not found")
                    || lower.contains("unsupported")
                    || lower.contains("does not exist"))
            {
                UpstreamErrorClass::ModelRevoked
            } else {
                UpstreamErrorClass::ProtocolIncompatible
            }
        }
        _ => UpstreamErrorClass::UpstreamError,
    }
}
