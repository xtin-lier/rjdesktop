use crate::error::UpstreamErrorClass;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WireProtocol {
    OpenAiResponses,
    OpenAiChatCompletions,
    AnthropicMessages,
    GeminiV1Beta,
}

impl WireProtocol {
    /// Parses the protocol from the local request path.
    pub fn from_path(path: &str) -> Option<Self> {
        let normalized = path.trim_end_matches('/');
        if normalized == "/responses" || normalized == "/v1/responses" {
            Some(Self::OpenAiResponses)
        } else if normalized == "/chat/completions" || normalized == "/v1/chat/completions" {
            Some(Self::OpenAiChatCompletions)
        } else if normalized == "/messages" || normalized == "/v1/messages" {
            Some(Self::AnthropicMessages)
        } else if normalized.contains("/models/") && normalized.contains(":generateContent")
            || normalized.contains(":streamGenerateContent")
        {
            Some(Self::GeminiV1Beta)
        } else {
            None
        }
    }

    /// Returns the upstream endpoint suffix appended to the configured upstream base URL.
    pub fn upstream_suffix(&self) -> &'static str {
        match self {
            Self::OpenAiResponses => "/responses",
            Self::OpenAiChatCompletions => "/chat/completions",
            Self::AnthropicMessages => "/v1/messages",
            Self::GeminiV1Beta => "/v1beta/models",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RequestKind {
    Primary,
    Auxiliary,
}

/// Separate termination outcomes required by A10 and G-2.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TerminationReason {
    Completed,
    LocalStop,
    ClientDisconnected,
    UpstreamUnknown,
    DeniedNotReleased,
    DeniedAfterRevocation,
    UpstreamError(UpstreamErrorClass),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
    pub cached_input_tokens: u64,
    pub is_estimated: bool,
    pub raw_usage: Option<serde_json::Value>,
}

impl TokenUsage {
    pub fn add_assign(&mut self, other: &TokenUsage) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.total_tokens = self.total_tokens.saturating_add(other.total_tokens);
        self.cached_input_tokens = self
            .cached_input_tokens
            .saturating_add(other.cached_input_tokens);
        self.is_estimated = self.is_estimated || other.is_estimated;
    }
}

/// Audit record for every inference request handled by ModelBroker.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InferenceRecord {
    pub request_id: String,
    pub run_id: String,
    pub request_kind: RequestKind,
    pub protocol: WireProtocol,
    pub request_alias: String,
    pub upstream_model: Option<String>,
    /// True when upstream returns an opaque alias like "auto" or omits the model field.
    pub upstream_model_undisclosed: bool,
    pub termination: TerminationReason,
    pub usage: TokenUsage,
    pub error_class: Option<UpstreamErrorClass>,
    pub http_status: Option<u16>,
    pub timestamp: DateTime<Utc>,
}

/// Test/debug-only sampled request payload (never contains auth headers or secrets).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SampledRequest {
    pub request_id: String,
    pub run_id: String,
    pub request_kind: RequestKind,
    pub protocol: WireProtocol,
    pub body_json: serde_json::Value,
    pub timestamp: DateTime<Utc>,
}

/// Second-hop upstream credential kept strictly in Rust ModelBroker memory.
#[derive(Clone)]
pub enum UpstreamAuth {
    Bearer(String),
    AnthropicApiKey(String),
    CustomHeader { name: String, value: String },
}

impl std::fmt::Debug for UpstreamAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bearer(_) => f.write_str("UpstreamAuth::Bearer([REDACTED])"),
            Self::AnthropicApiKey(_) => f.write_str("UpstreamAuth::AnthropicApiKey([REDACTED])"),
            Self::CustomHeader { name, .. } => f
                .debug_struct("UpstreamAuth::CustomHeader")
                .field("name", name)
                .field("value", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Per-run registration binding two-hop tokens, model catalog mapping, and gates.
#[derive(Debug, Clone)]
pub struct RunRegistration {
    pub run_id: String,
    pub user_id: String,
    pub project_id: String,
    pub mode: String,
    pub protocol: WireProtocol,
    pub catalog_model_id: String,
    pub allowed_aliases: BTreeSet<String>,
    pub upstream_model: String,
    pub upstream_base_url: String,
    /// First-hop local secret injected into CLI env (audience = 127.0.0.1:<port>).
    pub broker_run_secret: String,
    /// Second-hop cloud/upstream token retained only in ModelBroker memory.
    pub upstream_auth: UpstreamAuth,
    /// If true, first-turn inference is blocked until `release_first_turn(run_id)` is called (G-4).
    pub require_first_turn_gate: bool,
    /// Optional per-run token budget cap.
    pub budget_token_limit: Option<u64>,
}

/// Context passed to `PreInferenceHook::check` containing request headers and parsed JSON body.
#[derive(Debug, Clone)]
pub struct PreInferenceContext<'a> {
    pub run_id: &'a str,
    pub request_kind: RequestKind,
    pub headers: &'a BTreeMap<String, String>,
    pub body_json: &'a serde_json::Value,
}

/// Optional hook invoked before forwarding a primary inference request (03 §2 controlled-point recheck, Step 8a).
pub trait PreInferenceHook: Send + Sync {
    fn check<'a>(
        &'a self,
        ctx: PreInferenceContext<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
}
