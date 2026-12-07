use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::audit::{EgressAction, EgressAuditEvent};
use crate::dns::resolve_and_validate_all_ips;
use crate::error::EgressError;
use crate::filter::{check_sensitive_content, redact_for_audit};
use crate::policy::{
    normalize_host, parse_and_precheck_url, validate_redirect_transition, EgressPolicy,
};
use crate::service::EgressProxyService;

type ProxyBody = BoxBody<Bytes, hyper::Error>;

pub(crate) struct LocalEgressProxyHandle {
    pub proxy_url: String,
    cancel: CancellationToken,
    join_handle: Option<JoinHandle<()>>,
}

impl LocalEgressProxyHandle {
    pub fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(h) = self.join_handle.take() {
            h.abort();
        }
    }
}

impl Drop for LocalEgressProxyHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(h) = self.join_handle.take() {
            h.abort();
        }
    }
}

pub(crate) async fn start_local_proxy_server(
    service: Arc<EgressProxyService>,
    run_id: String,
) -> Result<LocalEgressProxyHandle, EgressError> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| EgressError::ProxyIo(format!("bind 127.0.0.1:0 failed: {e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| EgressError::ProxyIo(format!("local_addr failed: {e}")))?
        .port();
    let proxy_url = format!("http://127.0.0.1:{port}");
    let cancel = CancellationToken::new();
    let cancel_child = cancel.clone();

    let join_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_child.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
                        break;
                    };
                    let svc = Arc::clone(&service);
                    let rid = run_id.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let conn_svc = service_fn(move |req| {
                            handle_proxy_request(Arc::clone(&svc), rid.clone(), req)
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .preserve_header_case(true)
                            .title_case_headers(true)
                            .serve_connection(io, conn_svc)
                            .with_upgrades()
                            .await;
                    });
                }
            }
        }
    });

    Ok(LocalEgressProxyHandle {
        proxy_url,
        cancel,
        join_handle: Some(join_handle),
    })
}

async fn handle_proxy_request(
    service: Arc<EgressProxyService>,
    run_id: String,
    req: Request<Incoming>,
) -> Result<Response<ProxyBody>, hyper::Error> {
    let policy = service.policy_for_run(Some(&run_id));
    if req.method() == Method::CONNECT {
        return Ok(handle_connect(service, run_id, policy, req).await);
    }
    Ok(handle_http_forward(service, run_id, policy, req).await)
}

fn text_response(status: StatusCode, body: impl Into<String>) -> Response<ProxyBody> {
    let bytes = Bytes::from(body.into());
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(bytes).map_err(|never| match never {}).boxed())
        .expect("valid error response")
}

fn parse_connect_authority(authority: &str) -> Result<(String, u16), EgressError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (addr, after) = rest
            .split_once(']')
            .ok_or_else(|| EgressError::InvalidUrl(format!("invalid IPv6 CONNECT: {authority}")))?;
        let port = if let Some(port_str) = after.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| EgressError::InvalidUrl(format!("invalid port in {authority}")))?
        } else if after.is_empty() {
            443
        } else {
            return Err(EgressError::InvalidUrl(format!(
                "invalid CONNECT authority: {authority}"
            )));
        };
        if port == 0 {
            return Err(EgressError::InvalidUrl("port 0 forbidden".into()));
        }
        return Ok((normalize_host(addr), port));
    }

    if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| EgressError::InvalidUrl(format!("invalid port in {authority}")))?;
        if port == 0 {
            return Err(EgressError::InvalidUrl("port 0 forbidden".into()));
        }
        return Ok((normalize_host(host), port));
    }

    Ok((normalize_host(authority), 443))
}

async fn handle_connect(
    service: Arc<EgressProxyService>,
    run_id: String,
    policy: EgressPolicy,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    let raw_target = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .unwrap_or_else(|| req.uri().to_string());
    let redacted_target = redact_for_audit(&raw_target, &policy);

    let result: Result<(Vec<String>, String, TcpStream), EgressError> = async {
        policy.check_outbound_enabled()?;
        if raw_target.chars().count() > policy.max_url_chars {
            return Err(EgressError::UrlTooLong {
                len: raw_target.chars().count(),
                max: policy.max_url_chars,
            });
        }
        check_sensitive_content(&raw_target, &policy)?;
        let (host, port) = parse_connect_authority(&raw_target)?;
        let port_allowed = policy.allowed_connect_ports.contains(&port)
            || (policy.mode.allows_explicit_internal_targets()
                && policy
                    .authorized_internal_targets
                    .contains(&format!("{host}:{port}")));
        if !port_allowed {
            return Err(EgressError::BlockedHost {
                host,
                reason: format!(
                    "CONNECT port {port} is not in allowed_connect_ports (default 443 only)"
                ),
            });
        }
        let resolved =
            resolve_and_validate_all_ips(service.dns_resolver(), &host, port, &policy).await?;
        let addr = SocketAddr::new(resolved.pinned_ip, port);
        let upstream = TcpStream::connect(addr)
            .await
            .map_err(|e| EgressError::UpstreamHttp(format!("connect {addr} failed: {e}")))?;
        Ok((
            resolved.all_ips.iter().map(ToString::to_string).collect(),
            resolved.pinned_ip.to_string(),
            upstream,
        ))
    }
    .await;

    match result {
        Ok((resolved_ips, pinned_ip, mut upstream)) => {
            service.record_audit(EgressAuditEvent::new(
                Some(run_id),
                &policy.project_id,
                EgressAction::ForwardProxyConnect,
                "proxy_connect_tunnel",
                redacted_target,
                None,
                resolved_ips,
                Some(pinned_ip),
                0,
                true,
                "allowed",
            ));

            tokio::spawn(async move {
                if let Ok(upgraded) = hyper::upgrade::on(req).await {
                    let mut client_io = TokioIo::new(upgraded);
                    let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream).await;
                }
            });

            Response::builder()
                .status(StatusCode::OK)
                .body(
                    Full::new(Bytes::new())
                        .map_err(|never| match never {})
                        .boxed(),
                )
                .expect("valid 200 CONNECT response")
        }
        Err(err) => {
            service.record_audit(EgressAuditEvent::new(
                Some(run_id),
                &policy.project_id,
                EgressAction::ForwardProxyConnect,
                "proxy_connect_tunnel",
                redacted_target,
                None,
                Vec::new(),
                None,
                0,
                false,
                format!("blocked: {err}"),
            ));
            text_response(StatusCode::FORBIDDEN, format!("egress blocked: {err}"))
        }
    }
}

async fn handle_http_forward(
    service: Arc<EgressProxyService>,
    run_id: String,
    policy: EgressPolicy,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    let raw_uri = req.uri().to_string();
    let redacted_target = redact_for_audit(&raw_uri, &policy);
    let method = req.method().clone();

    if req.uri().scheme().is_none() || req.uri().authority().is_none() {
        return text_response(
            StatusCode::BAD_REQUEST,
            "proxy expects absolute-form URI or CONNECT",
        );
    }

    let check_res: Result<(Response<ProxyBody>, Vec<String>, String), EgressError> = async {
        policy.check_outbound_enabled()?;

        if !policy.allow_non_get && method != Method::GET && method != Method::HEAD {
            return Err(EgressError::NonGetBlocked(method.to_string()));
        }

        // Block WebSocket upgrade attempts on HTTP forward proxy (01 §8 / A02).
        let is_ws_upgrade = req
            .headers()
            .get(http::header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
            || req.headers().contains_key("sec-websocket-key");
        if is_ws_upgrade {
            return Err(EgressError::WebSocketBlocked);
        }

        let (parsed_url, host, port) = parse_and_precheck_url(&raw_uri, &policy)?;
        if parsed_url.scheme() != "http" {
            return Err(EgressError::BlockedScheme(parsed_url.scheme().to_string()));
        }
        check_sensitive_content(parsed_url.as_str(), &policy)?;

        for (name, val) in req.headers() {
            if let Ok(val_str) = val.to_str() {
                check_sensitive_content(name.as_str(), &policy)?;
                check_sensitive_content(val_str, &policy)?;
            }
        }

        let resolved =
            resolve_and_validate_all_ips(service.dns_resolver(), &host, port, &policy).await?;
        let resolved_ips: Vec<String> = resolved.all_ips.iter().map(ToString::to_string).collect();
        let pinned_ip = resolved.pinned_ip.to_string();

        let (parts, body) = req.into_parts();
        let collected = body
            .collect()
            .await
            .map_err(|e| EgressError::ProxyIo(format!("read request body failed: {e}")))?
            .to_bytes();

        if !collected.is_empty() {
            if !policy.allow_non_get {
                return Err(EgressError::NonGetBlocked(format!(
                    "{method} with request body"
                )));
            }
            let text_lossy = String::from_utf8_lossy(&collected);
            check_sensitive_content(&text_lossy, &policy)?;
        }

        let addr = SocketAddr::new(resolved.pinned_ip, port);
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|e| EgressError::UpstreamHttp(format!("connect {addr} failed: {e}")))?;

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| EgressError::UpstreamHttp(format!("http1 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let path_and_query = parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        let forward_uri: Uri = path_and_query
            .parse()
            .map_err(|e| EgressError::InvalidUrl(format!("invalid path: {e}")))?;

        let mut out_builder = Request::builder().method(parts.method).uri(forward_uri);
        for (name, value) in &parts.headers {
            let lower = name.as_str().to_ascii_lowercase();
            if lower == "proxy-connection"
                || lower == "proxy-authorization"
                || lower == "connection"
            {
                continue;
            }
            out_builder = out_builder.header(name, value);
        }
        if !parts.headers.contains_key(http::header::HOST) {
            let host_hdr = if port == 80 {
                resolved.normalized_host.clone()
            } else {
                format!("{}:{port}", resolved.normalized_host)
            };
            out_builder = out_builder.header(http::header::HOST, host_hdr);
        }
        out_builder = out_builder.header(http::header::CONNECTION, "close");

        let out_req = out_builder
            .body(Full::new(collected))
            .map_err(|e| EgressError::ProxyIo(format!("build upstream request failed: {e}")))?;

        let upstream_resp = sender
            .send_request(out_req)
            .await
            .map_err(|e| EgressError::UpstreamHttp(format!("upstream send failed: {e}")))?;

        // Validate 3xx redirect Location at proxy boundary to block SSRF/downgrade/cross-origin redirects.
        if upstream_resp.status().is_redirection() {
            if let Some(loc_val) = upstream_resp.headers().get(http::header::LOCATION) {
                if let Ok(loc_str) = loc_val.to_str() {
                    let next_url = parsed_url.join(loc_str).map_err(|e| {
                        EgressError::InvalidUrl(format!("invalid upstream redirect: {e}"))
                    })?;
                    let (_, next_host, next_port) =
                        parse_and_precheck_url(next_url.as_str(), &policy)?;
                    check_sensitive_content(next_url.as_str(), &policy)?;
                    validate_redirect_transition(&parsed_url, &next_url, &policy)?;
                    let _ = resolve_and_validate_all_ips(
                        service.dns_resolver(),
                        &next_host,
                        next_port,
                        &policy,
                    )
                    .await?;
                }
            }
        }

        let (resp_parts, resp_body) = upstream_resp.into_parts();
        let boxed = resp_body.boxed();
        Ok((
            Response::from_parts(resp_parts, boxed),
            resolved_ips,
            pinned_ip,
        ))
    }
    .await;

    match check_res {
        Ok((resp, resolved_ips, pinned_ip)) => {
            service.record_audit(EgressAuditEvent::new(
                Some(run_id),
                &policy.project_id,
                EgressAction::ForwardProxyHttp,
                format!("proxy_http_{method}"),
                redacted_target,
                None,
                resolved_ips,
                Some(pinned_ip),
                0,
                true,
                format!("allowed_status_{}", resp.status().as_u16()),
            ));
            resp
        }
        Err(err) => {
            service.record_audit(EgressAuditEvent::new(
                Some(run_id),
                &policy.project_id,
                EgressAction::ForwardProxyHttp,
                format!("proxy_http_{method}"),
                redacted_target,
                None,
                Vec::new(),
                None,
                0,
                false,
                format!("blocked: {err}"),
            ));
            text_response(StatusCode::FORBIDDEN, format!("egress blocked: {err}"))
        }
    }
}
