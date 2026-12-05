//! EgressProxy boundary: controlled outbound proxy, SSRF/DNS-rebinding protection,
//! hop-by-hop redirect checks, sensitive-term/length filtering, and controlled search/fetch.

pub mod audit;
pub mod dns;
pub mod error;
pub mod filter;
pub mod policy;
pub mod proxy_server;
pub mod service;

pub use audit::{EgressAction, EgressAuditEvent};
pub use dns::{
    resolve_and_validate_all_ips, DnsFuture, DnsResolver, SystemDnsResolver, ValidatedResolution,
};
pub use error::EgressError;
pub use filter::{check_sensitive_content, redact_for_audit, validate_search_query};
pub use policy::{
    classify_blocked_hostname, classify_blocked_ip, is_authorized_internal_target, normalize_host,
    normalize_ip, parse_and_precheck_url, validate_redirect_transition, EgressPolicy, RunModeKind,
    DEFAULT_MAX_QUERY_CHARS, DEFAULT_MAX_REDIRECTS, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_MAX_URL_CHARS,
};
pub use service::{
    ControlledFetchRequest, ControlledFetchResponse, ControlledSearchRequest,
    ControlledSearchResponse, ControlledSearchResultItem, EgressProxyService,
    HttpJsonSearchBackend, SearchBackend, SearchFuture, UnconfiguredSearchBackend,
};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EgressDecision {
    pub allowed: bool,
    pub reason: Option<String>,
}

pub trait EgressProxy: Send + Sync {
    fn evaluate_host(&self, host: &str) -> Result<EgressDecision, EgressError>;
}
