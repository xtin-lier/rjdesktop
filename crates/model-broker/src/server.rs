use crate::error::{classify_upstream_error, ModelBrokerError, UpstreamErrorClass};
use crate::types::{
    InferenceRecord, PreInferenceContext, PreInferenceHook, RequestKind, RunRegistration,
    SampledRequest, TerminationReason, TokenUsage, UpstreamAuth, WireProtocol,
};
use crate::usage::{extract_from_json_response, is_upstream_model_undisclosed, SseStreamInspector};
use bytes::Bytes;
use chrono::Utc;
use futures_util::StreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Maximum inbound request body size accepted by local ModelBroker (16 MiB).
pub const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;

type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

fn full_body(bytes: impl Into<Bytes>) -> BoxBody {
    Full::new(bytes.into()).boxed()
}

fn json_error_response(status: StatusCode, code: &str, message: &str) -> Response<BoxBody> {
    let payload = serde_json::json!({
        "error": {
            "code": code,
            "message": message,
        }
    });
    let body = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(full_body(body))
        .unwrap_or_else(|_| Response::new(full_body(Bytes::new())))
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn join_upstream_url(base_url: &str, protocol: WireProtocol) -> String {
    let base = base_url.trim_end_matches('/');
    let suffix = protocol.upstream_suffix();
    if base.ends_with("/v1") && suffix.starts_with("/v1/") {
        format!("{}{}", base, &suffix[3..])
    } else {
        format!("{base}{suffix}")
    }
}

struct RunState {
    registration: RunRegistration,
    first_turn_released: bool,
    revoked: bool,
    cancel_token: CancellationToken,
    total_usage: TokenUsage,
    in_flight_requests: usize,
}

#[derive(Default)]
struct BrokerInner {
    runs: HashMap<String, RunState>,
    records: Vec<InferenceRecord>,
    sampled_requests: Vec<SampledRequest>,
    sampling_enabled: bool,
    pre_inference_hook: Option<Arc<dyn PreInferenceHook>>,
}

/// Core ModelBroker trait for Run lifecycle, first-turn MCP gate (G-4), and revocation (G-2).
pub trait ModelBroker: Send + Sync {
    fn register_run(&self, registration: RunRegistration) -> Result<(), ModelBrokerError>;
    fn release_first_turn(&self, run_id: &str) -> Result<(), ModelBrokerError>;
    fn is_first_turn_released(&self, run_id: &str) -> bool;
    fn cancel_run(&self, run_id: &str) -> Result<(), ModelBrokerError>;
    fn revoke_run(&self, run_id: &str) -> Result<(), ModelBrokerError>;
    fn is_run_revoked(&self, run_id: &str) -> bool;
    fn has_active_inference(&self, _run_id: &str) -> bool {
        false
    }
}

/// Thread-safe ModelBroker state and audit store.
#[derive(Clone)]
pub struct ModelBrokerService {
    inner: Arc<RwLock<BrokerInner>>,
    http_client: Arc<RwLock<reqwest::Client>>,
}

impl Default for ModelBrokerService {
    fn default() -> Self {
        Self::new()
    }
}

fn build_broker_http_client(ca_cert_path: Option<&str>) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(120));
    let resolved = ca_cert_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("RJ_CLOUD_CA_CERT")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    if let Some(path) = resolved {
        if let Ok(pem) = std::fs::read(&path) {
            if let Ok(certs) = reqwest::Certificate::from_pem_bundle(&pem) {
                for cert in certs {
                    builder = builder.add_root_certificate(cert);
                }
            }
        }
    }
    builder.build().unwrap_or_else(|_| reqwest::Client::new())
}

impl ModelBrokerService {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(BrokerInner::default())),
            http_client: Arc::new(RwLock::new(build_broker_http_client(None))),
        }
    }

    pub fn set_ca_cert_path(&self, ca_cert_path: Option<&str>) {
        if let Ok(mut guard) = self.http_client.write() {
            *guard = build_broker_http_client(ca_cert_path);
        }
    }

    fn http_client(&self) -> reqwest::Client {
        self.http_client
            .read()
            .map(|c| c.clone())
            .unwrap_or_else(|_| reqwest::Client::new())
    }

    /// Enables or disables in-memory request body sampling (for tests/explicit debugging only;
    /// never records auth headers or secrets).
    pub fn enable_request_sampling(&self, enabled: bool) {
        if let Ok(mut guard) = self.inner.write() {
            guard.sampling_enabled = enabled;
        }
    }

    pub fn sampled_requests_for_run(&self, run_id: &str) -> Vec<SampledRequest> {
        self.inner
            .read()
            .map(|guard| {
                guard
                    .sampled_requests
                    .iter()
                    .filter(|s| s.run_id == run_id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn push_sampled_request(&self, sampled: SampledRequest) {
        if let Ok(mut guard) = self.inner.write() {
            if guard.sampling_enabled {
                guard.sampled_requests.push(sampled);
            }
        }
    }

    pub fn set_pre_inference_hook(&self, hook: Arc<dyn PreInferenceHook>) {
        if let Ok(mut guard) = self.inner.write() {
            guard.pre_inference_hook = Some(hook);
        }
    }

    pub fn records_for_run(&self, run_id: &str) -> Vec<InferenceRecord> {
        self.inner
            .read()
            .map(|guard| {
                guard
                    .records
                    .iter()
                    .filter(|r| r.run_id == run_id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn has_model_revoked(&self, run_id: &str) -> bool {
        self.records_for_run(run_id)
            .iter()
            .any(|r| r.error_class == Some(UpstreamErrorClass::ModelRevoked))
    }

    pub fn total_usage_for_run(&self, run_id: &str) -> Option<TokenUsage> {
        self.inner
            .read()
            .ok()
            .and_then(|guard| guard.runs.get(run_id).map(|r| r.total_usage.clone()))
    }

    fn push_record(&self, record: InferenceRecord) {
        if let Ok(mut guard) = self.inner.write() {
            if let Some(run) = guard.runs.get_mut(&record.run_id) {
                run.total_usage.add_assign(&record.usage);
            }
            guard.records.push(record);
        }
    }

    fn find_run_by_secret(&self, secret: &str) -> Option<String> {
        let guard = self.inner.read().ok()?;
        for (run_id, state) in &guard.runs {
            if constant_time_eq(&state.registration.broker_run_secret, secret) {
                return Some(run_id.clone());
            }
        }
        None
    }

    /// Starts the loopback-only HTTP/1.1 proxy on `127.0.0.1:0`.
    pub async fn start_loopback_server(&self) -> Result<BrokerServerHandle, ModelBrokerError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| ModelBrokerError::Io(e.to_string()))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| ModelBrokerError::Io(e.to_string()))?;
        let expected_host = format!("127.0.0.1:{}", local_addr.port());
        let shutdown = CancellationToken::new();

        let service = self.clone();
        let server_shutdown = shutdown.clone();
        let accept_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = server_shutdown.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            continue;
                        };
                        let io = TokioIo::new(stream);
                        let svc = service.clone();
                        let host = expected_host.clone();
                        tokio::spawn(async move {
                            let hyper_svc = service_fn(move |req: Request<Incoming>| {
                                let svc = svc.clone();
                                let host = host.clone();
                                async move {
                                    Ok::<_, Infallible>(svc.handle_http_request(req, &host).await)
                                }
                            });
                            let _ = http1::Builder::new().serve_connection(io, hyper_svc).await;
                        });
                    }
                }
            }
        });

        Ok(BrokerServerHandle {
            local_addr,
            shutdown,
            _accept_handle: Arc::new(accept_handle),
        })
    }

    async fn handle_http_request(
        &self,
        req: Request<Incoming>,
        expected_host: &str,
    ) -> Response<BoxBody> {
        // 1. Strict literal Host check (127.0.0.1:<port>) to prevent DNS Rebinding.
        let host_ok = req
            .headers()
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|h| h == expected_host);
        if !host_ok {
            return json_error_response(
                StatusCode::FORBIDDEN,
                "invalid_host",
                "Host header must strictly match loopback literal 127.0.0.1:<port>",
            );
        }

        // 2. Reject any Origin header.
        if req.headers().contains_key(http::header::ORIGIN) {
            return json_error_response(
                StatusCode::FORBIDDEN,
                "forbidden_origin",
                "Origin header is not allowed on local ModelBroker",
            );
        }

        // 3. Extract first-hop broker_run_secret.
        let Some(secret) = extract_first_hop_secret(req.headers()) else {
            return json_error_response(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "missing first-hop broker_run_secret",
            );
        };

        let Some(run_id) = self.find_run_by_secret(&secret) else {
            return json_error_response(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "invalid broker_run_secret",
            );
        };

        if req.method() != Method::POST {
            return json_error_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "only POST inference requests are supported",
            );
        }

        let path = req.uri().path().to_string();
        let Some(protocol) = WireProtocol::from_path(&path) else {
            return json_error_response(
                StatusCode::NOT_FOUND,
                "unknown_endpoint",
                "unsupported model protocol path",
            );
        };

        let explicit_kind = req
            .headers()
            .get("x-rj-request-kind")
            .and_then(|v| v.to_str().ok())
            .map(|v| {
                if v.eq_ignore_ascii_case("auxiliary") {
                    RequestKind::Auxiliary
                } else {
                    RequestKind::Primary
                }
            });

        //Snapshot run state for gate & binding checks.
        let (
            reg,
            released,
            revoked,
            cancel_token,
            total_tokens,
            hook,
            has_prior_primary,
            sampling_enabled,
        ) = {
            let Ok(guard) = self.inner.read() else {
                return json_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "broker lock poisoned",
                );
            };
            let Some(state) = guard.runs.get(&run_id) else {
                return json_error_response(
                    StatusCode::UNAUTHORIZED,
                    "run_not_found",
                    "run is not registered",
                );
            };
            let has_prior_primary = guard.records.iter().any(|r| {
                r.run_id == run_id
                    && r.request_kind == RequestKind::Primary
                    && r.termination == TerminationReason::Completed
            });
            (
                state.registration.clone(),
                state.first_turn_released,
                state.revoked,
                state.cancel_token.child_token(),
                state.total_usage.total_tokens,
                guard.pre_inference_hook.clone(),
                has_prior_primary,
                guard.sampling_enabled,
            )
        };

        let request_id = Uuid::new_v4().to_string();
        let mut request_kind = match explicit_kind {
            Some(k) => k,
            None if revoked || cancel_token.is_cancelled() => RequestKind::Auxiliary,
            None => RequestKind::Primary,
        };

        // 4. G-2: Reject any new inference (primary or auxiliary) after cancel/revocation.
        if revoked || cancel_token.is_cancelled() {
            self.push_record(InferenceRecord {
                request_id,
                run_id,
                request_kind,
                protocol,
                request_alias: reg.catalog_model_id.clone(),
                upstream_model: None,
                upstream_model_undisclosed: true,
                termination: TerminationReason::DeniedAfterRevocation,
                usage: TokenUsage::default(),
                error_class: Some(UpstreamErrorClass::AuthRevoked),
                http_status: Some(StatusCode::FORBIDDEN.as_u16()),
                timestamp: Utc::now(),
            });
            return json_error_response(
                StatusCode::FORBIDDEN,
                "run_revoked",
                "run inference has been cancelled or revoked (G-2)",
            );
        }

        // 5. G-4: Block first-turn inference until required MCP slots handshake.
        if !released {
            self.push_record(InferenceRecord {
                request_id,
                run_id,
                request_kind,
                protocol,
                request_alias: reg.catalog_model_id.clone(),
                upstream_model: None,
                upstream_model_undisclosed: true,
                termination: TerminationReason::DeniedNotReleased,
                usage: TokenUsage::default(),
                error_class: None,
                http_status: Some(StatusCode::FORBIDDEN.as_u16()),
                timestamp: Utc::now(),
            });
            return json_error_response(
                StatusCode::FORBIDDEN,
                "mcp_slots_not_ready",
                "first-turn inference blocked until required MCP slots handshake (G-4)",
            );
        }

        // 6. Enforce protocol binding.
        if protocol != reg.protocol {
            self.push_record(InferenceRecord {
                request_id,
                run_id,
                request_kind,
                protocol,
                request_alias: reg.catalog_model_id.clone(),
                upstream_model: None,
                upstream_model_undisclosed: true,
                termination: TerminationReason::UpstreamError(
                    UpstreamErrorClass::ProtocolIncompatible,
                ),
                usage: TokenUsage::default(),
                error_class: Some(UpstreamErrorClass::ProtocolIncompatible),
                http_status: Some(StatusCode::FORBIDDEN.as_u16()),
                timestamp: Utc::now(),
            });
            return json_error_response(
                StatusCode::FORBIDDEN,
                "protocol_mismatch",
                "request wire protocol does not match run binding",
            );
        }

        // 7. Enforce optional per-run token budget.
        if let Some(limit) = reg.budget_token_limit {
            if total_tokens >= limit {
                self.push_record(InferenceRecord {
                    request_id,
                    run_id,
                    request_kind,
                    protocol,
                    request_alias: reg.catalog_model_id.clone(),
                    upstream_model: None,
                    upstream_model_undisclosed: true,
                    termination: TerminationReason::UpstreamError(
                        UpstreamErrorClass::BudgetExceeded,
                    ),
                    usage: TokenUsage::default(),
                    error_class: Some(UpstreamErrorClass::BudgetExceeded),
                    http_status: Some(StatusCode::TOO_MANY_REQUESTS.as_u16()),
                    timestamp: Utc::now(),
                });
                return json_error_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    "budget_exceeded",
                    "run token budget exceeded",
                );
            }
        }

        // Collect request headers to inspect in pre-inference hook and whitelist-forward upstream.
        let inbound_headers = req.headers().clone();
        let mut hook_headers = BTreeMap::new();
        for (name, val) in &inbound_headers {
            if let Ok(s) = val.to_str() {
                hook_headers.insert(name.as_str().to_ascii_lowercase(), s.to_string());
            }
        }

        // Read request body with size limit.
        let body_bytes = match Limited::new(req.into_body(), MAX_REQUEST_BODY_BYTES)
            .collect()
            .await
        {
            Ok(collected) => collected.to_bytes(),
            Err(e) => {
                let msg = e.to_string();
                let (status, code) = if msg.contains("length limit exceeded") {
                    (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large")
                } else {
                    (StatusCode::BAD_REQUEST, "invalid_body")
                };
                self.push_record(InferenceRecord {
                    request_id,
                    run_id,
                    request_kind,
                    protocol,
                    request_alias: reg.catalog_model_id.clone(),
                    upstream_model: None,
                    upstream_model_undisclosed: true,
                    termination: TerminationReason::UpstreamError(
                        UpstreamErrorClass::ProtocolIncompatible,
                    ),
                    usage: TokenUsage::default(),
                    error_class: Some(UpstreamErrorClass::ProtocolIncompatible),
                    http_status: Some(status.as_u16()),
                    timestamp: Utc::now(),
                });
                return json_error_response(
                    status,
                    code,
                    &format!("failed to read request body: {e}"),
                );
            }
        };

        // 8. Validate model alias and rewrite to upstream_model.
        let (request_alias, is_stream_req, has_tools, parsed_body, outbound_body) =
            match rewrite_request_model(
                &body_bytes,
                &reg.catalog_model_id,
                &reg.allowed_aliases,
                &reg.upstream_model,
            ) {
                Ok(res) => res,
                Err(msg) => {
                    self.push_record(InferenceRecord {
                        request_id,
                        run_id,
                        request_kind,
                        protocol,
                        request_alias: reg.catalog_model_id.clone(),
                        upstream_model: None,
                        upstream_model_undisclosed: true,
                        termination: TerminationReason::UpstreamError(
                            UpstreamErrorClass::ProtocolIncompatible,
                        ),
                        usage: TokenUsage::default(),
                        error_class: Some(UpstreamErrorClass::ProtocolIncompatible),
                        http_status: Some(StatusCode::FORBIDDEN.as_u16()),
                        timestamp: Utc::now(),
                    });
                    return json_error_response(StatusCode::FORBIDDEN, "model_mismatch", &msg);
                }
            };

        if explicit_kind.is_none() && has_prior_primary && !is_stream_req && !has_tools {
            request_kind = RequestKind::Auxiliary;
        }

        // 9. Optional controlled-point recheck hook (Step 8a / P1-05).
        if let Some(hook) = hook {
            struct HookRecordGuard {
                svc: ModelBrokerService,
                request_id: String,
                run_id: String,
                request_kind: RequestKind,
                protocol: WireProtocol,
                request_alias: String,
                armed: bool,
            }
            impl Drop for HookRecordGuard {
                fn drop(&mut self) {
                    if self.armed {
                        self.svc.push_record(InferenceRecord {
                            request_id: self.request_id.clone(),
                            run_id: self.run_id.clone(),
                            request_kind: self.request_kind,
                            protocol: self.protocol,
                            request_alias: self.request_alias.clone(),
                            upstream_model: None,
                            upstream_model_undisclosed: true,
                            termination: TerminationReason::LocalStop,
                            usage: TokenUsage::default(),
                            error_class: Some(UpstreamErrorClass::AuthRevoked),
                            http_status: Some(StatusCode::FORBIDDEN.as_u16()),
                            timestamp: Utc::now(),
                        });
                    }
                }
            }
            let mut hook_guard = HookRecordGuard {
                svc: self.clone(),
                request_id: request_id.clone(),
                run_id: run_id.clone(),
                request_kind,
                protocol,
                request_alias: reg.catalog_model_id.clone(),
                armed: true,
            };
            let ctx = PreInferenceContext {
                run_id: &run_id,
                request_kind,
                headers: &hook_headers,
                body_json: &parsed_body,
            };
            let hook_res = hook.check(ctx).await;
            hook_guard.armed = false;
            if let Err(reason) = hook_res {
                self.push_record(InferenceRecord {
                    request_id,
                    run_id,
                    request_kind,
                    protocol,
                    request_alias: reg.catalog_model_id.clone(),
                    upstream_model: None,
                    upstream_model_undisclosed: true,
                    termination: TerminationReason::LocalStop,
                    usage: TokenUsage::default(),
                    error_class: Some(UpstreamErrorClass::AuthRevoked),
                    http_status: Some(StatusCode::FORBIDDEN.as_u16()),
                    timestamp: Utc::now(),
                });
                return json_error_response(
                    StatusCode::FORBIDDEN,
                    "pre_inference_rejected",
                    &reason,
                );
            }
        }

        if sampling_enabled {
            self.push_sampled_request(SampledRequest {
                request_id: request_id.clone(),
                run_id: run_id.clone(),
                request_kind,
                protocol,
                body_json: parsed_body,
                timestamp: Utc::now(),
            });
        }

        // 10. Forward to upstream with second-hop token, whitelisted headers (P2-35), and cancellation propagation.
        let upstream_url = join_upstream_url(&reg.upstream_base_url, protocol);
        let client = self.http_client();
        let mut builder = client.post(&upstream_url);

        for (name, val) in &inbound_headers {
            let lower = name.as_str().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "accept" | "user-agent" | "anthropic-version" | "anthropic-beta" | "openai-beta"
            ) {
                builder = builder.header(name.clone(), val.clone());
            }
        }
        builder = builder.header(http::header::CONTENT_TYPE, "application/json");
        builder = apply_upstream_auth(builder, &reg.upstream_auth);
        builder = builder.body(outbound_body);

        struct InFlightRequestGuard {
            svc: ModelBrokerService,
            run_id: String,
        }
        impl Drop for InFlightRequestGuard {
            fn drop(&mut self) {
                if let Ok(mut guard) = self.svc.inner.write() {
                    if let Some(state) = guard.runs.get_mut(&self.run_id) {
                        state.in_flight_requests = state.in_flight_requests.saturating_sub(1);
                    }
                }
            }
        }
        if let Ok(mut guard) = self.inner.write() {
            if let Some(state) = guard.runs.get_mut(&run_id) {
                state.in_flight_requests = state.in_flight_requests.saturating_add(1);
            }
        }
        let in_flight_guard = InFlightRequestGuard {
            svc: self.clone(),
            run_id: run_id.clone(),
        };

        let mut disconnect_guard = NonStreamingDisconnectGuard {
            svc: self.clone(),
            request_id: request_id.clone(),
            run_id: run_id.clone(),
            request_kind,
            protocol,
            request_alias: request_alias.clone(),
            armed: true,
        };

        let upstream_resp = tokio::select! {
            biased;
            _ = cancel_token.cancelled() => {
                disconnect_guard.disarm();
                self.push_record(InferenceRecord {
                    request_id,
                    run_id,
                    request_kind,
                    protocol,
                    request_alias,
                    upstream_model: None,
                    upstream_model_undisclosed: true,
                    termination: TerminationReason::LocalStop,
                    usage: TokenUsage::default(),
                    error_class: None,
                    http_status: Some(499),
                    timestamp: Utc::now(),
                });
                return json_error_response(
                    StatusCode::from_u16(499).unwrap_or(StatusCode::REQUEST_TIMEOUT),
                    "local_stop",
                    "request cancelled locally before upstream response",
                );
            }
            resp = builder.send() => match resp {
                Ok(r) => r,
                Err(e) => {
                    disconnect_guard.disarm();
                    let class = UpstreamErrorClass::UpstreamError;
                    self.push_record(InferenceRecord {
                        request_id,
                        run_id,
                        request_kind,
                        protocol,
                        request_alias,
                        upstream_model: None,
                        upstream_model_undisclosed: true,
                        termination: TerminationReason::UpstreamUnknown,
                        usage: TokenUsage::default(),
                        error_class: Some(class),
                        http_status: Some(StatusCode::BAD_GATEWAY.as_u16()),
                        timestamp: Utc::now(),
                    });
                    return json_error_response(
                        StatusCode::BAD_GATEWAY,
                        "upstream_error",
                        &format!("upstream connection failed: {e}"),
                    );
                }
            }
        };

        let status = upstream_resp.status();
        let resp_headers = upstream_resp.headers().clone();

        if !status.is_success() {
            disconnect_guard.disarm();
            let err_bytes = upstream_resp.bytes().await.unwrap_or_default();
            let err_text = String::from_utf8_lossy(&err_bytes).to_string();
            let class = classify_upstream_error(status.as_u16(), &err_text);
            if class == UpstreamErrorClass::ModelRevoked {
                if let Ok(mut guard) = self.inner.write() {
                    if let Some(state) = guard.runs.get_mut(&run_id) {
                        state.revoked = true;
                        state.cancel_token.cancel();
                    }
                }
            }
            self.push_record(InferenceRecord {
                request_id,
                run_id,
                request_kind,
                protocol,
                request_alias,
                upstream_model: None,
                upstream_model_undisclosed: true,
                termination: TerminationReason::UpstreamError(class),
                usage: TokenUsage::default(),
                error_class: Some(class),
                http_status: Some(status.as_u16()),
                timestamp: Utc::now(),
            });
            return build_passthrough_response(status, &resp_headers, full_body(err_bytes));
        }

        let is_sse = is_stream_req
            || resp_headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));

        if is_sse {
            disconnect_guard.disarm();
            let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(32);
            let svc = self.clone();
            let mut upstream_stream = upstream_resp.bytes_stream();

            tokio::spawn(async move {
                let _in_flight_guard = in_flight_guard;
                let mut inspector = SseStreamInspector::default();
                let termination;

                loop {
                    tokio::select! {
                        biased;
                        _ = cancel_token.cancelled() => {
                            // Emit a protocol-level error event so the CLI does not mistake
                            // an aborted stream for a clean EOF, then drop upstream_stream.
                            let err_sse = Bytes::from_static(
                                b"event: error\ndata: {\"error\":{\"code\":\"local_stop\",\"message\":\"run cancelled locally\"}}\n\n",
                            );
                            let _ = tx.send(Ok(Frame::data(err_sse))).await;
                            termination = TerminationReason::LocalStop;
                            break;
                        }
                        _ = tx.closed() => {
                            // Downstream CLI disconnected; drop upstream_stream to propagate.
                            termination = TerminationReason::ClientDisconnected;
                            break;
                        }
                        item = upstream_stream.next() => {
                            match item {
                                Some(Ok(chunk)) => {
                                    inspector.push_chunk(protocol, &chunk);
                                    if tx.send(Ok(Frame::data(chunk))).await.is_err() {
                                        termination = TerminationReason::ClientDisconnected;
                                        break;
                                    }
                                }
                                Some(Err(_)) => {
                                    termination = TerminationReason::UpstreamUnknown;
                                    break;
                                }
                                None => {
                                    inspector.finish(protocol);
                                    termination = TerminationReason::Completed;
                                    break;
                                }
                            }
                        }
                    }
                }

                drop(upstream_stream);
                drop(tx);

                let undisclosed =
                    is_upstream_model_undisclosed(inspector.upstream_model.as_deref());
                svc.push_record(InferenceRecord {
                    request_id,
                    run_id,
                    request_kind,
                    protocol,
                    request_alias,
                    upstream_model: inspector.upstream_model,
                    upstream_model_undisclosed: undisclosed,
                    termination,
                    usage: inspector.usage.unwrap_or_default(),
                    error_class: None,
                    http_status: Some(status.as_u16()),
                    timestamp: Utc::now(),
                });
            });

            let stream_body = StreamBody::new(ReceiverFrameStream(rx));
            return build_passthrough_response(status, &resp_headers, BoxBody::new(stream_body));
        }

        // Non-streaming JSON response
        let body_bytes = tokio::select! {
            biased;
            _ = cancel_token.cancelled() => {
                disconnect_guard.disarm();
                self.push_record(InferenceRecord {
                    request_id,
                    run_id,
                    request_kind,
                    protocol,
                    request_alias,
                    upstream_model: None,
                    upstream_model_undisclosed: true,
                    termination: TerminationReason::LocalStop,
                    usage: TokenUsage::default(),
                    error_class: None,
                    http_status: Some(499),
                    timestamp: Utc::now(),
                });
                return json_error_response(
                    StatusCode::from_u16(499).unwrap_or(StatusCode::REQUEST_TIMEOUT),
                    "local_stop",
                    "request cancelled locally while reading upstream response",
                );
            }
            res = upstream_resp.bytes() => match res {
                Ok(b) => b,
                Err(e) => {
                    disconnect_guard.disarm();
                    self.push_record(InferenceRecord {
                        request_id,
                        run_id,
                        request_kind,
                        protocol,
                        request_alias,
                        upstream_model: None,
                        upstream_model_undisclosed: true,
                        termination: TerminationReason::UpstreamUnknown,
                        usage: TokenUsage::default(),
                        error_class: Some(UpstreamErrorClass::UpstreamError),
                        http_status: Some(StatusCode::BAD_GATEWAY.as_u16()),
                        timestamp: Utc::now(),
                    });
                    return json_error_response(
                        StatusCode::BAD_GATEWAY,
                        "upstream_unknown",
                        &format!("upstream response interrupted: {e}"),
                    );
                }
            }
        };

        disconnect_guard.disarm();
        let (upstream_model, usage) = extract_from_json_response(protocol, &body_bytes);
        drop(in_flight_guard);
        let undisclosed = is_upstream_model_undisclosed(upstream_model.as_deref());
        self.push_record(InferenceRecord {
            request_id,
            run_id,
            request_kind,
            protocol,
            request_alias,
            upstream_model,
            upstream_model_undisclosed: undisclosed,
            termination: TerminationReason::Completed,
            usage: usage.unwrap_or_default(),
            error_class: None,
            http_status: Some(status.as_u16()),
            timestamp: Utc::now(),
        });

        build_passthrough_response(status, &resp_headers, full_body(body_bytes))
    }
}

impl ModelBroker for ModelBrokerService {
    fn register_run(&self, registration: RunRegistration) -> Result<(), ModelBrokerError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| ModelBrokerError::Io("broker lock poisoned".to_string()))?;
        let first_turn_released = !registration.require_first_turn_gate;
        let run_id = registration.run_id.clone();
        guard.runs.insert(
            run_id,
            RunState {
                registration,
                first_turn_released,
                revoked: false,
                cancel_token: CancellationToken::new(),
                total_usage: TokenUsage::default(),
                in_flight_requests: 0,
            },
        );
        Ok(())
    }

    fn release_first_turn(&self, run_id: &str) -> Result<(), ModelBrokerError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| ModelBrokerError::Io("broker lock poisoned".to_string()))?;
        let state = guard
            .runs
            .get_mut(run_id)
            .ok_or_else(|| ModelBrokerError::RunNotFound(run_id.to_string()))?;
        state.first_turn_released = true;
        Ok(())
    }

    fn is_first_turn_released(&self, run_id: &str) -> bool {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.runs.get(run_id).map(|s| s.first_turn_released))
            .unwrap_or(false)
    }

    fn cancel_run(&self, run_id: &str) -> Result<(), ModelBrokerError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| ModelBrokerError::Io("broker lock poisoned".to_string()))?;
        let state = guard
            .runs
            .get_mut(run_id)
            .ok_or_else(|| ModelBrokerError::RunNotFound(run_id.to_string()))?;
        state.revoked = true;
        state.cancel_token.cancel();
        Ok(())
    }

    fn revoke_run(&self, run_id: &str) -> Result<(), ModelBrokerError> {
        self.cancel_run(run_id)
    }

    fn is_run_revoked(&self, run_id: &str) -> bool {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.runs.get(run_id).map(|s| s.revoked))
            .unwrap_or(false)
    }

    fn has_active_inference(&self, run_id: &str) -> bool {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.runs.get(run_id).map(|s| s.in_flight_requests > 0))
            .unwrap_or(false)
    }
}

/// Handle to a running loopback ModelBroker HTTP server.
pub struct BrokerServerHandle {
    local_addr: SocketAddr,
    shutdown: CancellationToken,
    _accept_handle: Arc<tokio::task::JoinHandle<()>>,
}

impl BrokerServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.local_addr.port())
    }

    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }
}

impl Drop for BrokerServerHandle {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

struct ReceiverFrameStream(mpsc::Receiver<Result<Frame<Bytes>, Infallible>>);

impl futures_util::Stream for ReceiverFrameStream {
    type Item = Result<Frame<Bytes>, Infallible>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

fn extract_first_hop_secret(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(token) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    if let Some(key) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        let trimmed = key.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

struct NonStreamingDisconnectGuard {
    svc: ModelBrokerService,
    request_id: String,
    run_id: String,
    request_kind: RequestKind,
    protocol: WireProtocol,
    request_alias: String,
    armed: bool,
}

impl NonStreamingDisconnectGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for NonStreamingDisconnectGuard {
    fn drop(&mut self) {
        if self.armed {
            self.svc.push_record(InferenceRecord {
                request_id: std::mem::take(&mut self.request_id),
                run_id: std::mem::take(&mut self.run_id),
                request_kind: self.request_kind,
                protocol: self.protocol,
                request_alias: std::mem::take(&mut self.request_alias),
                upstream_model: None,
                upstream_model_undisclosed: true,
                termination: TerminationReason::ClientDisconnected,
                usage: TokenUsage::default(),
                error_class: None,
                http_status: Some(499),
                timestamp: Utc::now(),
            });
        }
    }
}

fn rewrite_request_model(
    body_bytes: &[u8],
    catalog_model_id: &str,
    allowed_aliases: &std::collections::BTreeSet<String>,
    upstream_model: &str,
) -> Result<(String, bool, bool, Value, Bytes), String> {
    let mut val: Value =
        serde_json::from_slice(body_bytes).map_err(|e| format!("invalid JSON body: {e}"))?;
    let Some(obj) = val.as_object_mut() else {
        return Err("request body must be a JSON object".to_string());
    };
    let requested = obj
        .get("model")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing 'model' field in request body".to_string())?
        .to_string();

    if requested != catalog_model_id && !allowed_aliases.contains(&requested) {
        return Err(format!(
            "requested model '{requested}' is not authorized for this run"
        ));
    }

    let is_stream = obj.get("stream").and_then(Value::as_bool).unwrap_or(false);
    let has_tools = obj
        .get("tools")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    obj.insert(
        "model".to_string(),
        Value::String(upstream_model.to_string()),
    );

    let parsed_body = val.clone();
    let encoded = serde_json::to_vec(&val).map_err(|e| format!("failed to serialize body: {e}"))?;
    Ok((
        requested,
        is_stream,
        has_tools,
        parsed_body,
        Bytes::from(encoded),
    ))
}

fn apply_upstream_auth(
    builder: reqwest::RequestBuilder,
    auth: &UpstreamAuth,
) -> reqwest::RequestBuilder {
    match auth {
        UpstreamAuth::Bearer(token) => builder.bearer_auth(token),
        UpstreamAuth::AnthropicApiKey(key) => builder.header("x-api-key", key),
        UpstreamAuth::CustomHeader { name, value } => builder.header(name.as_str(), value.as_str()),
    }
}

fn build_passthrough_response(
    status: StatusCode,
    headers: &HeaderMap,
    body: BoxBody,
) -> Response<BoxBody> {
    let mut resp = Response::builder().status(status);
    for (name, val) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "transfer-encoding" | "connection" | "content-length" | "keep-alive"
        ) {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(val.as_bytes()),
        ) {
            resp = resp.header(hn, hv);
        }
    }
    resp.body(body)
        .unwrap_or_else(|_| Response::new(full_body(Bytes::new())))
}

/// Helper for building CLI environment variables pointing at the local ModelBroker.
pub fn build_cli_model_env_vars(
    base_url: &str,
    protocol: WireProtocol,
    broker_run_secret: &str,
) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    match protocol {
        WireProtocol::OpenAiResponses | WireProtocol::OpenAiChatCompletions => {
            vars.insert("OPENAI_BASE_URL".to_string(), base_url.to_string());
            vars.insert(
                "RJ_BROKER_RUN_SECRET".to_string(),
                broker_run_secret.to_string(),
            );
        }
        WireProtocol::AnthropicMessages => {
            vars.insert("ANTHROPIC_BASE_URL".to_string(), base_url.to_string());
            vars.insert(
                "RJ_BROKER_RUN_SECRET".to_string(),
                broker_run_secret.to_string(),
            );
        }
        WireProtocol::GeminiV1Beta => {
            vars.insert("GEMINI_API_BASE_URL".to_string(), base_url.to_string());
            vars.insert(
                "RJ_BROKER_RUN_SECRET".to_string(),
                broker_run_secret.to_string(),
            );
        }
    }
    vars
}
