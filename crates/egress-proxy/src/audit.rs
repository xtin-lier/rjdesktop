use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EgressAction {
    ControlledSearch,
    ControlledFetch,
    ForwardProxyHttp,
    ForwardProxyConnect,
    UrlEvaluate,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EgressAuditEvent {
    pub event_id: String,
    pub run_id: Option<String>,
    pub project_id: String,
    pub action: EgressAction,
    pub purpose: String,
    /// Redacted target URL or `host:port` (secrets/sensitive identifiers masked).
    pub target: String,
    /// Redacted query string for controlled search requests.
    pub sanitized_query: Option<String>,
    pub resolved_ips: Vec<String>,
    pub pinned_ip: Option<String>,
    pub redirect_hops: usize,
    pub allowed: bool,
    pub filter_result: String,
    pub recorded_at: DateTime<Utc>,
}

impl EgressAuditEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        run_id: Option<String>,
        project_id: impl Into<String>,
        action: EgressAction,
        purpose: impl Into<String>,
        target: impl Into<String>,
        sanitized_query: Option<String>,
        resolved_ips: Vec<String>,
        pinned_ip: Option<String>,
        redirect_hops: usize,
        allowed: bool,
        filter_result: impl Into<String>,
    ) -> Self {
        Self {
            event_id: Uuid::new_v4().to_string(),
            run_id,
            project_id: project_id.into(),
            action,
            purpose: purpose.into(),
            target: target.into(),
            sanitized_query,
            resolved_ips,
            pinned_ip,
            redirect_hops,
            allowed,
            filter_result: filter_result.into(),
            recorded_at: Utc::now(),
        }
    }
}
