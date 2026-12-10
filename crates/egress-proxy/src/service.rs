use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::redirect::Policy as RedirectPolicy;
use serde::{Deserialize, Serialize};

use crate::audit::{EgressAction, EgressAuditEvent};
use crate::dns::{
    resolve_and_validate_all_ips, DnsResolver, SystemDnsResolver, ValidatedResolution,
};
use crate::error::EgressError;
use crate::filter::{check_sensitive_content, redact_for_audit, validate_search_query};
use crate::policy::{
    classify_blocked_hostname, classify_blocked_ip, normalize_host, parse_and_precheck_url,
    validate_redirect_transition, EgressPolicy,
};
use crate::proxy_server::{start_local_proxy_server, LocalEgressProxyHandle};
use crate::{EgressDecision, EgressProxy};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlledFetchRequest {
    pub url: String,
    pub purpose: String,
    #[serde(default = "default_get_method")]
    pub method: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

fn default_get_method() -> String {
    "GET".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlledFetchResponse {
    pub final_url: String,
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    pub redirect_chain: Vec<String>,
    pub resolved_ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlledSearchRequest {
    pub query: String,
    pub purpose: String,
    #[serde(default = "default_max_results")]
    pub max_results: usize,
    #[serde(default)]
    pub attachments: Vec<String>,
}

fn default_max_results() -> usize {
    5
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlledSearchResultItem {
    pub title: String,
    pub url: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlledSearchResponse {
    pub sanitized_query: String,
    pub provider: String,
    pub results: Vec<ControlledSearchResultItem>,
}

pub type SearchFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ControlledSearchResponse, EgressError>> + Send + 'a>>;

/// Abstracts the external search provider used after `EgressProxyService` validates
/// project outbound state, query length (<= 200 chars), attachments, and sensitive terms.
pub trait SearchBackend: Send + Sync {
    fn search<'a>(
        &'a self,
        sanitized_query: &'a str,
        max_results: usize,
        proxy: &'a EgressProxyService,
        policy: &'a EgressPolicy,
    ) -> SearchFuture<'a>;
}

/// Default backend that fetches JSON search results from a configured endpoint URL
/// through `EgressProxyService::fetch_url` (inheriting all SSRF/DNS/TLS/audit protections).
#[derive(Debug, Clone)]
pub struct HttpJsonSearchBackend {
    pub provider_name: String,
    pub endpoint_template: String,
}

impl HttpJsonSearchBackend {
    pub fn new(provider_name: impl Into<String>, endpoint_template: impl Into<String>) -> Self {
        Self {
            provider_name: provider_name.into(),
            endpoint_template: endpoint_template.into(),
        }
    }
}

impl SearchBackend for HttpJsonSearchBackend {
    fn search<'a>(
        &'a self,
        sanitized_query: &'a str,
        max_results: usize,
        proxy: &'a EgressProxyService,
        policy: &'a EgressPolicy,
    ) -> SearchFuture<'a> {
        Box::pin(async move {
            let encoded: String = percent_encoding::utf8_percent_encode(
                sanitized_query,
                percent_encoding::NON_ALPHANUMERIC,
            )
            .to_string();
            let target_url = self
                .endpoint_template
                .replace("{query}", &encoded)
                .replace("{max_results}", &max_results.to_string());
            let fetched = proxy
                .fetch_url(
                    None,
                    policy,
                    ControlledFetchRequest {
                        url: target_url,
                        purpose: "controlled_web_search_backend".to_string(),
                        method: "GET".to_string(),
                        headers: BTreeMap::new(),
                    },
                )
                .await?;
            let json: serde_json::Value = serde_json::from_slice(&fetched.body)
                .map_err(|e| EgressError::UpstreamHttp(format!("invalid search JSON: {e}")))?;
            let mut results = Vec::new();
            if let Some(items) = json.get("results").and_then(|v| v.as_array()) {
                for item in items.iter().take(max_results) {
                    let title = item
                        .get("title")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let url = item
                        .get("url")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let snippet = item
                        .get("snippet")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    results.push(ControlledSearchResultItem {
                        title,
                        url,
                        snippet,
                    });
                }
            }
            Ok(ControlledSearchResponse {
                sanitized_query: sanitized_query.to_string(),
                provider: self.provider_name.clone(),
                results,
            })
        })
    }
}

/// Fallback backend when no external search endpoint is configured.
#[derive(Debug, Default)]
pub struct UnconfiguredSearchBackend;

impl SearchBackend for UnconfiguredSearchBackend {
    fn search<'a>(
        &'a self,
        _sanitized_query: &'a str,
        _max_results: usize,
        _proxy: &'a EgressProxyService,
        _policy: &'a EgressPolicy,
    ) -> SearchFuture<'a> {
        Box::pin(async move {
            Err(EgressError::UpstreamHttp(
                "no controlled search backend configured".to_string(),
            ))
        })
    }
}

struct StaticPinnedDns {
    expected_host: String,
    pinned_ip: IpAddr,
}

impl reqwest::dns::Resolve for StaticPinnedDns {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = normalize_host(name.as_str());
        let expected = self.expected_host.clone();
        let ip = self.pinned_ip;
        Box::pin(async move {
            if host != expected {
                let err: Box<dyn std::error::Error + Send + Sync> = Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("unexpected DNS lookup for {host} (expected {expected})"),
                ));
                return Err(err);
            }
            let addrs: reqwest::dns::Addrs = Box::new(std::iter::once(SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

pub struct EgressProxyService {
    dns_resolver: Arc<dyn DnsResolver>,
    search_backend: Arc<dyn SearchBackend>,
    default_policy: RwLock<EgressPolicy>,
    run_policies: RwLock<BTreeMap<String, EgressPolicy>>,
    run_proxies: Mutex<BTreeMap<String, LocalEgressProxyHandle>>,
    audit_log: Mutex<Vec<EgressAuditEvent>>,
    #[cfg(any(test, feature = "test-utils"))]
    extra_root_certs: RwLock<Vec<reqwest::Certificate>>,
}

impl Default for EgressProxyService {
    fn default() -> Self {
        Self::new()
    }
}

impl EgressProxyService {
    pub fn new() -> Self {
        Self {
            dns_resolver: Arc::new(SystemDnsResolver),
            search_backend: Arc::new(UnconfiguredSearchBackend),
            default_policy: RwLock::new(EgressPolicy::default()),
            run_policies: RwLock::new(BTreeMap::new()),
            run_proxies: Mutex::new(BTreeMap::new()),
            audit_log: Mutex::new(Vec::new()),
            #[cfg(any(test, feature = "test-utils"))]
            extra_root_certs: RwLock::new(Vec::new()),
        }
    }

    pub fn with_default_policy(self, policy: EgressPolicy) -> Self {
        if let Ok(mut guard) = self.default_policy.write() {
            *guard = policy;
        }
        self
    }

    pub fn with_dns_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
        self.dns_resolver = resolver;
        self
    }

    pub fn with_search_backend(mut self, backend: Arc<dyn SearchBackend>) -> Self {
        self.search_backend = backend;
        self
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn add_test_root_cert(&self, cert: reqwest::Certificate) {
        if let Ok(mut guard) = self.extra_root_certs.write() {
            guard.push(cert);
        }
    }

    pub fn set_default_policy(&self, policy: EgressPolicy) {
        if let Ok(mut guard) = self.default_policy.write() {
            *guard = policy;
        }
    }

    pub fn set_run_policy(&self, run_id: &str, policy: EgressPolicy) {
        if let Ok(mut guard) = self.run_policies.write() {
            guard.insert(run_id.to_string(), policy);
        }
    }

    pub fn policy_for_run(&self, run_id: Option<&str>) -> EgressPolicy {
        if let Some(rid) = run_id {
            if let Ok(guard) = self.run_policies.read() {
                if let Some(p) = guard.get(rid) {
                    return p.clone();
                }
            }
        }
        self.default_policy
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub(crate) fn dns_resolver(&self) -> &Arc<dyn DnsResolver> {
        &self.dns_resolver
    }

    pub(crate) fn record_audit(&self, event: EgressAuditEvent) {
        if let Ok(mut guard) = self.audit_log.lock() {
            guard.push(event);
        }
    }

    pub fn audit_events(&self) -> Vec<EgressAuditEvent> {
        self.audit_log.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn audit_events_for_run(&self, run_id: &str) -> Vec<EgressAuditEvent> {
        self.audit_events()
            .into_iter()
            .filter(|e| e.run_id.as_deref() == Some(run_id))
            .collect()
    }

    /// Starts (or replaces) a loopback forward proxy (`127.0.0.1:0`) bound to `run_id`.
    pub async fn start_run_proxy(
        self: &Arc<Self>,
        run_id: &str,
        policy: Option<EgressPolicy>,
    ) -> Result<String, EgressError> {
        if let Some(p) = policy {
            self.set_run_policy(run_id, p);
        }
        self.stop_run_proxy(run_id);
        let handle = start_local_proxy_server(Arc::clone(self), run_id.to_string()).await?;
        let url = handle.proxy_url.clone();
        if let Ok(mut guard) = self.run_proxies.lock() {
            guard.insert(run_id.to_string(), handle);
        }
        Ok(url)
    }

    /// Returns the existing proxy URL for `run_id`, or starts one if not yet running.
    pub async fn ensure_run_proxy(self: &Arc<Self>, run_id: &str) -> Result<String, EgressError> {
        if let Some(existing) = self.run_proxy_url(run_id) {
            return Ok(existing);
        }
        self.start_run_proxy(run_id, None).await
    }

    pub fn run_proxy_url(&self, run_id: &str) -> Option<String> {
        self.run_proxies
            .lock()
            .ok()
            .and_then(|g| g.get(run_id).map(|h| h.proxy_url.clone()))
    }

    pub fn stop_run_proxy(&self, run_id: &str) {
        if let Ok(mut guard) = self.run_proxies.lock() {
            if let Some(handle) = guard.remove(run_id) {
                handle.shutdown();
            }
        }
    }

    /// Pre-evaluates an outbound URL (policy, scheme, length, sensitive content, DNS, all IPs)
    /// and writes an audit entry.
    pub async fn evaluate_url(
        &self,
        run_id: Option<&str>,
        purpose: &str,
        raw_url: &str,
    ) -> Result<ValidatedResolution, EgressError> {
        let policy = self.policy_for_run(run_id);
        self.evaluate_url_with_policy(run_id, &policy, purpose, raw_url)
            .await
    }

    pub async fn evaluate_url_with_policy(
        &self,
        run_id: Option<&str>,
        policy: &EgressPolicy,
        purpose: &str,
        raw_url: &str,
    ) -> Result<ValidatedResolution, EgressError> {
        let redacted_target = redact_for_audit(raw_url, policy);
        let res = async {
            policy.check_outbound_enabled()?;
            let (_url, host, port) = parse_and_precheck_url(raw_url, policy)?;
            check_sensitive_content(raw_url, policy)?;
            resolve_and_validate_all_ips(&self.dns_resolver, &host, port, policy).await
        }
        .await;

        match &res {
            Ok(resolved) => {
                self.record_audit(EgressAuditEvent::new(
                    run_id.map(str::to_string),
                    &policy.project_id,
                    EgressAction::UrlEvaluate,
                    purpose,
                    redacted_target,
                    None,
                    resolved.all_ips.iter().map(ToString::to_string).collect(),
                    Some(resolved.pinned_ip.to_string()),
                    0,
                    true,
                    "allowed",
                ));
            }
            Err(err) => {
                self.record_audit(EgressAuditEvent::new(
                    run_id.map(str::to_string),
                    &policy.project_id,
                    EgressAction::UrlEvaluate,
                    purpose,
                    redacted_target,
                    None,
                    Vec::new(),
                    None,
                    0,
                    false,
                    format!("blocked: {err}"),
                ));
            }
        }
        res
    }

    /// Executes a controlled GET-only link fetch with hop-by-hop redirect validation,
    /// DNS resolution + all-IP validation + pinned-IP connection, and response size limit.
    pub async fn fetch_url(
        &self,
        run_id: Option<&str>,
        policy: &EgressPolicy,
        req: ControlledFetchRequest,
    ) -> Result<ControlledFetchResponse, EgressError> {
        let redacted_initial = redact_for_audit(&req.url, policy);
        let mut redirect_chain = Vec::new();
        let mut hops = 0usize;
        let mut last_resolved_ips = Vec::new();
        let mut last_pinned_ip = None;

        let outcome: Result<ControlledFetchResponse, EgressError> = async {
            policy.check_outbound_enabled()?;
            if !req.method.eq_ignore_ascii_case("GET") {
                return Err(EgressError::NonGetBlocked(req.method.clone()));
            }
            for (k, v) in &req.headers {
                check_sensitive_content(k, policy)?;
                check_sensitive_content(v, policy)?;
            }

            let (mut current_url, _, _) = parse_and_precheck_url(&req.url, policy)?;
            check_sensitive_content(current_url.as_str(), policy)?;

            loop {
                let (parsed_hop, host, port) =
                    parse_and_precheck_url(current_url.as_str(), policy)?;
                check_sensitive_content(parsed_hop.as_str(), policy)?;

                let resolved =
                    resolve_and_validate_all_ips(&self.dns_resolver, &host, port, policy).await?;
                last_resolved_ips = resolved.all_ips.iter().map(ToString::to_string).collect();
                last_pinned_ip = Some(resolved.pinned_ip.to_string());

                let client =
                    self.build_pinned_client(&resolved.normalized_host, resolved.pinned_ip)?;
                let mut builder = client.get(parsed_hop.clone());
                for (k, v) in &req.headers {
                    builder = builder.header(k.as_str(), v.as_str());
                }

                let resp = builder
                    .send()
                    .await
                    .map_err(|e| EgressError::UpstreamHttp(e.to_string()))?;

                let status = resp.status();
                if status.is_redirection() {
                    let loc = resp
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| {
                            EgressError::UpstreamHttp(format!(
                                "redirect status {status} missing Location header"
                            ))
                        })?;

                    if hops >= policy.max_redirects {
                        return Err(EgressError::TooManyRedirects(policy.max_redirects));
                    }

                    let next_url = parsed_hop
                        .join(loc)
                        .map_err(|e| EgressError::InvalidUrl(format!("invalid redirect: {e}")))?;

                    // Re-check scheme, credentials, length, sensitive content, downgrade & cross-origin.
                    let (validated_next, _, _) = parse_and_precheck_url(next_url.as_str(), policy)?;
                    check_sensitive_content(validated_next.as_str(), policy)?;
                    validate_redirect_transition(&parsed_hop, &validated_next, policy)?;

                    redirect_chain.push(parsed_hop.to_string());
                    current_url = validated_next;
                    hops += 1;
                    continue;
                }

                let content_type = resp
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);

                let body = read_limited_body(resp, policy.max_response_bytes).await?;

                return Ok(ControlledFetchResponse {
                    final_url: parsed_hop.to_string(),
                    status: status.as_u16(),
                    content_type,
                    body,
                    redirect_chain,
                    resolved_ip: resolved.pinned_ip.to_string(),
                });
            }
        }
        .await;

        match &outcome {
            Ok(resp) => {
                self.record_audit(EgressAuditEvent::new(
                    run_id.map(str::to_string),
                    &policy.project_id,
                    EgressAction::ControlledFetch,
                    &req.purpose,
                    redact_for_audit(&resp.final_url, policy),
                    None,
                    last_resolved_ips,
                    last_pinned_ip,
                    hops,
                    true,
                    format!("allowed_status_{}", resp.status),
                ));
            }
            Err(err) => {
                self.record_audit(EgressAuditEvent::new(
                    run_id.map(str::to_string),
                    &policy.project_id,
                    EgressAction::ControlledFetch,
                    &req.purpose,
                    redacted_initial,
                    None,
                    last_resolved_ips,
                    last_pinned_ip,
                    hops,
                    false,
                    format!("blocked: {err}"),
                ));
            }
        }

        outcome
    }

    /// Executes a controlled web search (01 §8: <= 200 chars, sensitive/project-ID/secret filtering,
    /// no attachments/source bodies, full audit).
    pub async fn search(
        &self,
        run_id: Option<&str>,
        policy: &EgressPolicy,
        req: ControlledSearchRequest,
    ) -> Result<ControlledSearchResponse, EgressError> {
        let sanitized_query = redact_for_audit(&req.query, policy);
        let outcome: Result<ControlledSearchResponse, EgressError> = async {
            policy.check_outbound_enabled()?;
            validate_search_query(&req.query, !req.attachments.is_empty(), policy)?;
            self.search_backend
                .search(req.query.trim(), req.max_results.max(1), self, policy)
                .await
        }
        .await;

        match &outcome {
            Ok(resp) => {
                self.record_audit(EgressAuditEvent::new(
                    run_id.map(str::to_string),
                    &policy.project_id,
                    EgressAction::ControlledSearch,
                    &req.purpose,
                    format!("search:{}", resp.provider),
                    Some(sanitized_query),
                    Vec::new(),
                    None,
                    0,
                    true,
                    format!("allowed_results_{}", resp.results.len()),
                ));
            }
            Err(err) => {
                self.record_audit(EgressAuditEvent::new(
                    run_id.map(str::to_string),
                    &policy.project_id,
                    EgressAction::ControlledSearch,
                    &req.purpose,
                    "search:blocked",
                    Some(sanitized_query),
                    Vec::new(),
                    None,
                    0,
                    false,
                    format!("blocked: {err}"),
                ));
            }
        }

        outcome
    }

    fn build_pinned_client(
        &self,
        expected_host: &str,
        pinned_ip: IpAddr,
    ) -> Result<reqwest::Client, EgressError> {
        #[allow(unused_mut)]
        let mut builder = reqwest::Client::builder()
            .redirect(RedirectPolicy::none())
            .no_proxy()
            .timeout(Duration::from_secs(15))
            .dns_resolver(Arc::new(StaticPinnedDns {
                expected_host: expected_host.to_string(),
                pinned_ip,
            }));

        #[cfg(any(test, feature = "test-utils"))]
        if let Ok(certs) = self.extra_root_certs.read() {
            for cert in certs.iter() {
                builder = builder.add_root_certificate(cert.clone());
            }
        }

        builder
            .build()
            .map_err(|e| EgressError::ProxyIo(format!("failed to build HTTP client: {e}")))
    }
}

async fn read_limited_body(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, EgressError> {
    if let Some(len) = resp.content_length() {
        if len as usize > max_bytes {
            return Err(EgressError::ResponseTooLarge {
                limit_bytes: max_bytes,
            });
        }
    }
    let mut out = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| EgressError::UpstreamHttp(e.to_string()))?;
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(EgressError::ResponseTooLarge {
                limit_bytes: max_bytes,
            });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

impl EgressProxy for EgressProxyService {
    fn evaluate_host(&self, host: &str) -> Result<EgressDecision, EgressError> {
        let policy = self.policy_for_run(None);
        if let Err(err) = policy.check_outbound_enabled() {
            return Ok(EgressDecision {
                allowed: false,
                reason: Some(err.to_string()),
            });
        }
        let norm = normalize_host(host);
        if let Ok(ip) = norm.parse::<IpAddr>() {
            if let Some(reason) = classify_blocked_ip(ip) {
                return Ok(EgressDecision {
                    allowed: false,
                    reason: Some(reason),
                });
            }
            return Ok(EgressDecision {
                allowed: true,
                reason: None,
            });
        }
        if let Some(reason) = classify_blocked_hostname(&norm) {
            return Ok(EgressDecision {
                allowed: false,
                reason: Some(reason.to_string()),
            });
        }
        if let Err(err) = check_sensitive_content(&norm, &policy) {
            return Ok(EgressDecision {
                allowed: false,
                reason: Some(err.to_string()),
            });
        }
        Ok(EgressDecision {
            allowed: true,
            reason: None,
        })
    }
}
