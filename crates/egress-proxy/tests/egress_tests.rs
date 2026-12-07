use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rj_egress_proxy::{
    classify_blocked_ip, validate_redirect_transition, ControlledFetchRequest,
    ControlledSearchRequest, DnsFuture, DnsResolver, EgressError, EgressPolicy, EgressProxy,
    EgressProxyService, HttpJsonSearchBackend, RunModeKind,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

struct ScriptedDnsResolver {
    responses: Mutex<BTreeMap<String, Vec<Vec<IpAddr>>>>,
    calls: AtomicUsize,
}

impl ScriptedDnsResolver {
    fn new(map: BTreeMap<String, Vec<Vec<IpAddr>>>) -> Self {
        Self {
            responses: Mutex::new(map),
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl DnsResolver for ScriptedDnsResolver {
    fn resolve<'a>(&'a self, host: &'a str, _port: u16) -> DnsFuture<'a> {
        let host = host.to_string();
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut guard = self.responses.lock().expect("dns lock");
            if let Some(seq) = guard.get_mut(&host) {
                if seq.len() > 1 {
                    return Ok(seq.remove(0));
                }
                if let Some(last) = seq.first() {
                    return Ok(last.clone());
                }
            }
            Err(EgressError::DnsResolutionFailed {
                host,
                reason: "no mock record".to_string(),
            })
        })
    }
}

async fn spawn_http_test_server<F>(handler: F) -> (u16, tokio::task::JoinHandle<()>)
where
    F: Fn(Request<Incoming>) -> Response<Full<Bytes>> + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handler = Arc::new(handler);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let h = Arc::clone(&h);
                    async move { Ok::<_, hyper::Error>(h(req)) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
    (port, handle)
}

fn enabled_research_policy() -> EgressPolicy {
    EgressPolicy {
        project_id: "proj-alpha".to_string(),
        mode: RunModeKind::Research,
        external_network_enabled: true,
        high_sensitivity: false,
        high_sensitivity_exception_approved: false,
        project_identifiers: vec!["proj-alpha".to_string(), "AcmeSecretCodename".to_string()],
        sensitive_terms: vec!["top-secret-phrase".to_string()],
        ..EgressPolicy::default()
    }
}

#[tokio::test]
async fn ssrf_and_ip_normalization_blocks_all_forbidden_ranges_and_obfuscations() {
    let blocked_ips = [
        "127.0.0.1",
        "127.0.0.254",
        "::1",
        "169.254.169.254",
        "169.254.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "0.0.0.0",
        "0.1.2.3",
        "::",
        "::ffff:169.254.169.254",
        "::ffff:127.0.0.1",
        "::ffff:8.8.8.8",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "100.64.0.1",
        "100.127.255.254",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
    ];
    for ip_str in blocked_ips {
        let ip: IpAddr = ip_str.parse().expect("valid IP");
        assert!(
            classify_blocked_ip(ip).is_some(),
            "expected {ip_str} to be blocked"
        );
    }

    let svc = EgressProxyService::new().with_default_policy(enabled_research_policy());
    let urls = [
        "http://127.0.0.1/admin",
        "http://[::1]/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://localhost./",
        "http://sub.localhost/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://10.1.2.3/",
        "http://172.20.0.5/",
        "http://192.168.0.10/",
        "http://100.64.1.1/",
        "http://[fc00::1]/",
        "http://[fe80::1]/",
        "http://allowed.example@127.0.0.1/",
        "file:///etc/passwd",
        "ftp://example.com/file",
    ];

    for raw in urls {
        let res = svc.evaluate_url(Some("run-ssrf"), "test_ssrf", raw).await;
        assert!(res.is_err(), "expected {raw} to be blocked");
    }

    // Also verify Research mode ignores `authorized_internal_targets` (01 §8).
    let mut research_with_internal = enabled_research_policy();
    research_with_internal
        .authorized_internal_targets
        .insert("127.0.0.1:8080".into());
    let err = svc
        .evaluate_url_with_policy(
            Some("run-ssrf"),
            &research_with_internal,
            "test_mode_gate",
            "http://127.0.0.1:8080/health",
        )
        .await
        .expect_err("Research mode must never honor authorized_internal_targets");
    assert!(matches!(err, EgressError::BlockedAddress { .. }));

    // Audit records exist for all rejections.
    let audits = svc.audit_events_for_run("run-ssrf");
    assert_eq!(audits.len(), urls.len() + 1);
    assert!(audits.iter().all(|a| !a.allowed));
}

#[tokio::test]
async fn multi_a_record_with_one_private_ip_is_rejected() {
    let mut records = BTreeMap::new();
    records.insert(
        "dual.example".to_string(),
        vec![vec![
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        ]],
    );
    let dns = Arc::new(ScriptedDnsResolver::new(records));
    let svc = EgressProxyService::new()
        .with_default_policy(enabled_research_policy())
        .with_dns_resolver(dns);

    let err = svc
        .evaluate_url(Some("run-multi"), "multi_a", "https://dual.example/data")
        .await
        .expect_err("mixed public+loopback DNS answer must be rejected");
    assert!(matches!(err, EgressError::BlockedAddress { .. }));
}

#[tokio::test]
async fn dns_rebinding_single_resolution_pin_and_redirect_rebinding_blocked() {
    let (port, server) = spawn_http_test_server(|req| {
        if req.uri().path() == "/ok" {
            return Response::new(Full::new(Bytes::from("PINNED_OK")));
        }
        if req.uri().path() == "/rebind-hop" {
            return Response::builder()
                .status(StatusCode::FOUND)
                .header("location", "/after-rebind")
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
        Response::new(Full::new(Bytes::from("UNEXPECTED")))
    })
    .await;

    // Case 1: DNS resolver would flip from authorized 127.0.0.1 (call 1) to 169.254.169.254 (call 2).
    // A single-hop fetch MUST call DNS only once and connect directly to the pinned IP from call 1.
    let mut records = BTreeMap::new();
    records.insert(
        "pinned.example".to_string(),
        vec![
            vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
            vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
        ],
    );
    records.insert(
        "rebind.example".to_string(),
        vec![
            vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
            vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
        ],
    );
    let dns = Arc::new(ScriptedDnsResolver::new(records));
    let mut testing_policy = enabled_research_policy();
    testing_policy.mode = RunModeKind::Testing;
    testing_policy
        .authorized_internal_targets
        .insert(format!("pinned.example:{port}"));
    testing_policy
        .authorized_internal_targets
        .insert(format!("rebind.example:{port}"));

    let svc = EgressProxyService::new().with_dns_resolver(dns.clone());
    let resp = svc
        .fetch_url(
            Some("run-pin"),
            &testing_policy,
            ControlledFetchRequest {
                url: format!("http://pinned.example:{port}/ok"),
                purpose: "dns_pin_test".into(),
                method: "GET".into(),
                headers: BTreeMap::new(),
            },
        )
        .await
        .expect("single-hop pinned fetch should succeed without second DNS query");
    assert_eq!(resp.body, b"PINNED_OK");
    assert_eq!(dns.call_count(), 1);

    // Case 2: Redirect causes a second hop where DNS rebinds to 169.254.169.254 -> MUST block!
    let err = svc
        .fetch_url(
            Some("run-rebind"),
            &testing_policy,
            ControlledFetchRequest {
                url: format!("http://rebind.example:{port}/rebind-hop"),
                purpose: "dns_rebind_redirect".into(),
                method: "GET".into(),
                headers: BTreeMap::new(),
            },
        )
        .await
        .expect_err("redirect DNS rebinding to metadata IP must be blocked");
    assert!(matches!(err, EgressError::BlockedAddress { .. }));
    assert_eq!(dns.call_count(), 3);

    server.abort();
}

#[tokio::test]
async fn redirect_cross_origin_and_downgrade_are_blocked() {
    let (port, server) = spawn_http_test_server(|req| match req.uri().path() {
        "/cross" => Response::builder()
            .status(StatusCode::FOUND)
            .header("location", "http://other.example/steal")
            .body(Full::new(Bytes::new()))
            .unwrap(),
        "/file-redir" => Response::builder()
            .status(StatusCode::FOUND)
            .header("location", "file:///etc/passwd")
            .body(Full::new(Bytes::new()))
            .unwrap(),
        "/loop" => Response::builder()
            .status(StatusCode::FOUND)
            .header("location", "/loop")
            .body(Full::new(Bytes::new()))
            .unwrap(),
        _ => Response::new(Full::new(Bytes::from("OK"))),
    })
    .await;

    let mut records = BTreeMap::new();
    records.insert(
        "origin.example".to_string(),
        vec![vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]],
    );
    let dns = Arc::new(ScriptedDnsResolver::new(records));
    let mut policy = enabled_research_policy();
    policy.mode = RunModeKind::Testing;
    policy
        .authorized_internal_targets
        .insert(format!("origin.example:{port}"));
    policy.max_redirects = 2;

    let svc = EgressProxyService::new().with_dns_resolver(dns);

    let err_cross = svc
        .fetch_url(
            Some("run-redir"),
            &policy,
            ControlledFetchRequest {
                url: format!("http://origin.example:{port}/cross"),
                purpose: "cross_origin_test".into(),
                method: "GET".into(),
                headers: BTreeMap::new(),
            },
        )
        .await
        .expect_err("cross-origin redirect must be blocked");
    assert!(matches!(
        err_cross,
        EgressError::CrossOriginRedirectBlocked { .. }
    ));

    let err_file = svc
        .fetch_url(
            Some("run-redir"),
            &policy,
            ControlledFetchRequest {
                url: format!("http://origin.example:{port}/file-redir"),
                purpose: "file_redir_test".into(),
                method: "GET".into(),
                headers: BTreeMap::new(),
            },
        )
        .await
        .expect_err("redirect to file:// must be blocked");
    assert!(matches!(err_file, EgressError::BlockedScheme(_)));

    let err_loop = svc
        .fetch_url(
            Some("run-redir"),
            &policy,
            ControlledFetchRequest {
                url: format!("http://origin.example:{port}/loop"),
                purpose: "loop_test".into(),
                method: "GET".into(),
                headers: BTreeMap::new(),
            },
        )
        .await
        .expect_err("redirect loop must be capped");
    assert!(matches!(err_loop, EgressError::TooManyRedirects(2)));

    // Direct check of HTTPS -> HTTP downgrade transition (A18).
    let https_u = Url::parse("https://origin.example/a").unwrap();
    let http_u = Url::parse("http://origin.example/b").unwrap();
    let err_down = validate_redirect_transition(&https_u, &http_u, &policy)
        .expect_err("https -> http downgrade must be blocked");
    assert!(matches!(
        err_down,
        EgressError::DowngradeRedirectBlocked { .. }
    ));

    server.abort();
}

#[tokio::test]
async fn search_length_sensitive_terms_attachments_and_project_switch_enforced() {
    let (port, server) = spawn_http_test_server(|_req| {
        let payload = json!({
            "results": [
                { "title": "Result 1", "url": "https://docs.example.com/1", "snippet": "Clean snippet" }
            ]
        });
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(payload.to_string())))
            .unwrap()
    })
    .await;

    let mut records = BTreeMap::new();
    records.insert(
        "search.example".to_string(),
        vec![vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]],
    );
    let dns = Arc::new(ScriptedDnsResolver::new(records));
    let backend = Arc::new(HttpJsonSearchBackend::new(
        "test-search",
        format!("http://search.example:{port}/search?q={{query}}&n={{max_results}}"),
    ));
    let svc = EgressProxyService::new()
        .with_dns_resolver(dns)
        .with_search_backend(backend);

    let mut policy = enabled_research_policy();
    policy.mode = RunModeKind::Testing;
    policy
        .authorized_internal_targets
        .insert(format!("search.example:{port}"));

    // 1. > 200 chars query rejected.
    let long_q = "a".repeat(201);
    let err = svc
        .search(
            Some("run-s"),
            &policy,
            ControlledSearchRequest {
                query: long_q,
                purpose: "market_research".into(),
                max_results: 5,
                attachments: vec![],
            },
        )
        .await
        .expect_err("query > 200 chars must be rejected");
    assert!(matches!(
        err,
        EgressError::QueryTooLong { len: 201, max: 200 }
    ));

    // 2. Attachments rejected.
    let err_att = svc
        .search(
            Some("run-s"),
            &policy,
            ControlledSearchRequest {
                query: "rust tauri".into(),
                purpose: "market_research".into(),
                max_results: 5,
                attachments: vec!["/workspace/secret.pdf".into()],
            },
        )
        .await
        .expect_err("attachments must be rejected");
    assert!(matches!(err_att, EgressError::AttachmentsNotAllowed));

    // 3. Project identifier & secret patterns rejected and redacted in audit.
    let secret_query = "how to use glpat-secret1234567890abcd token";
    let err_sec = svc
        .search(
            Some("run-s"),
            &policy,
            ControlledSearchRequest {
                query: secret_query.into(),
                purpose: "secret_leak_check".into(),
                max_results: 5,
                attachments: vec![],
            },
        )
        .await
        .expect_err("secret pattern must be blocked");
    assert!(matches!(
        err_sec,
        EgressError::SensitiveContentBlocked { .. }
    ));

    let err_proj = svc
        .search(
            Some("run-s"),
            &policy,
            ControlledSearchRequest {
                query: "find info about AcmeSecretCodename architecture".into(),
                purpose: "proj_leak_check".into(),
                max_results: 5,
                attachments: vec![],
            },
        )
        .await
        .expect_err("project identifier must be blocked");
    assert!(matches!(
        err_proj,
        EgressError::SensitiveContentBlocked { .. }
    ));

    // Verify raw secret & project identifier NEVER appear in audit log!
    let audits = svc.audit_events_for_run("run-s");
    for ev in &audits {
        let raw_json = serde_json::to_string(ev).unwrap();
        assert!(!raw_json.contains("glpat-secret1234567890abcd"));
        assert!(!raw_json.contains("AcmeSecretCodename"));
    }

    // 4. High-sensitivity project blocks outbound until exception approved.
    let mut hi_sens = policy.clone();
    hi_sens.high_sensitivity = true;
    hi_sens.high_sensitivity_exception_approved = false;
    let err_hi = svc
        .search(
            Some("run-s"),
            &hi_sens,
            ControlledSearchRequest {
                query: "rust async patterns".into(),
                purpose: "research".into(),
                max_results: 5,
                attachments: vec![],
            },
        )
        .await
        .expect_err("high sensitivity without exception must block");
    assert!(matches!(err_hi, EgressError::HighSensitivityBlocked));

    // 5. External network disabled blocks search & fetch.
    let mut disabled = policy.clone();
    disabled.external_network_enabled = false;
    let err_off = svc
        .search(
            Some("run-s"),
            &disabled,
            ControlledSearchRequest {
                query: "rust async patterns".into(),
                purpose: "research".into(),
                max_results: 5,
                attachments: vec![],
            },
        )
        .await
        .expect_err("disabled external network must block");
    assert!(matches!(err_off, EgressError::ExternalNetworkDisabled));

    // 6. Clean 200-char query succeeds.
    let exact_200 = "x".repeat(200);
    let ok = svc
        .search(
            Some("run-s"),
            &policy,
            ControlledSearchRequest {
                query: exact_200,
                purpose: "research".into(),
                max_results: 3,
                attachments: vec![],
            },
        )
        .await
        .expect("clean 200-char search should succeed");
    assert_eq!(ok.results.len(), 1);
    assert_eq!(ok.provider, "test-search");

    server.abort();
}

#[tokio::test]
async fn forward_proxy_server_filters_ssrf_redirects_non_get_and_allows_connect_tunnel() {
    let (http_port, http_server) = spawn_http_test_server(|req| match req.uri().path() {
        "/hello" => Response::new(Full::new(Bytes::from("PROXY_HTTP_OK"))),
        "/evil-redir" => Response::builder()
            .status(StatusCode::FOUND)
            .header("location", "http://169.254.169.254/latest")
            .body(Full::new(Bytes::new()))
            .unwrap(),
        _ => Response::new(Full::new(Bytes::from("OTHER"))),
    })
    .await;

    // Echo TCP server for CONNECT tunnel test.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = echo_listener.accept().await {
            let mut buf = [0u8; 32];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        }
    });

    let mut records = BTreeMap::new();
    records.insert(
        "allowed.example".to_string(),
        vec![vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]],
    );
    records.insert(
        "echo.example".to_string(),
        vec![vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]],
    );
    let dns = Arc::new(ScriptedDnsResolver::new(records));

    let mut policy = enabled_research_policy();
    policy.mode = RunModeKind::Testing;
    policy
        .authorized_internal_targets
        .insert(format!("allowed.example:{http_port}"));
    policy
        .authorized_internal_targets
        .insert(format!("echo.example:{echo_port}"));

    let svc = Arc::new(EgressProxyService::new().with_dns_resolver(dns));
    let proxy_url = svc
        .start_run_proxy("run-proxy", Some(policy))
        .await
        .expect("start proxy");

    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&proxy_url).unwrap())
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Allowed HTTP GET through proxy.
    let ok = client
        .get(format!("http://allowed.example:{http_port}/hello"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(ok.text().await.unwrap(), "PROXY_HTTP_OK");

    // 2. Non-GET POST blocked by proxy.
    let post_resp = client
        .post(format!("http://allowed.example:{http_port}/hello"))
        .body("workspace file leak")
        .send()
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::FORBIDDEN);

    // 3. Sensitive URL blocked by proxy.
    let sens_resp = client
        .get(format!(
            "http://allowed.example:{http_port}/hello?token=%67%6c%70%61%74%2dabcdefghijkl"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(sens_resp.status(), StatusCode::FORBIDDEN);

    // 4. SSRF to 169.254.169.254 blocked by proxy.
    let ssrf_resp = client
        .get("http://169.254.169.254/latest/meta-data/")
        .send()
        .await
        .unwrap();
    assert_eq!(ssrf_resp.status(), StatusCode::FORBIDDEN);

    // 5. Upstream 302 redirect to metadata IP blocked at proxy boundary.
    let redir_resp = client
        .get(format!("http://allowed.example:{http_port}/evil-redir"))
        .send()
        .await
        .unwrap();
    assert_eq!(redir_resp.status(), StatusCode::FORBIDDEN);

    // 6. CONNECT tunnel to 169.254.169.254:80 rejected with 403.
    let proxy_addr: SocketAddr = proxy_url.strip_prefix("http://").unwrap().parse().unwrap();
    let mut raw_bad = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    raw_bad
        .write_all(b"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n")
        .await
        .unwrap();
    let mut bad_buf = [0u8; 256];
    let n = raw_bad.read(&mut bad_buf).await.unwrap();
    let bad_str = String::from_utf8_lossy(&bad_buf[..n]);
    assert!(
        bad_str.starts_with("HTTP/1.1 403"),
        "expected 403 for CONNECT 169.254.169.254, got: {bad_str}"
    );

    // 7. CONNECT tunnel to authorized target succeeds and relays bytes.
    let mut raw_ok = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let connect_req = format!(
        "CONNECT echo.example:{echo_port} HTTP/1.1\r\nHost: echo.example:{echo_port}\r\n\r\n"
    );
    raw_ok.write_all(connect_req.as_bytes()).await.unwrap();
    let mut ok_buf = [0u8; 256];
    let n = raw_ok.read(&mut ok_buf).await.unwrap();
    let ok_str = String::from_utf8_lossy(&ok_buf[..n]);
    assert!(
        ok_str.starts_with("HTTP/1.1 200"),
        "expected 200 for authorized CONNECT, got: {ok_str}"
    );
    raw_ok.write_all(b"PING_TUNNEL").await.unwrap();
    let n2 = raw_ok.read(&mut ok_buf).await.unwrap();
    assert_eq!(&ok_buf[..n2], b"PING_TUNNEL");

    // Verify EgressProxy trait synchronous check as well.
    assert!(!svc.evaluate_host("127.0.0.1").unwrap().allowed);

    svc.stop_run_proxy("run-proxy");
    echo_task.abort();
    http_server.abort();
}

#[tokio::test]
async fn p2_62_connect_blocks_arbitrary_ports_by_default_and_allows_policy_registered_ports() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let custom_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = echo_listener.accept().await {
            let mut buf = [0u8; 32];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        }
    });

    let mut records = BTreeMap::new();
    records.insert(
        "public.example".to_string(),
        vec![vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]],
    );
    records.insert(
        "custom.example".to_string(),
        vec![vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]],
    );
    let dns = Arc::new(ScriptedDnsResolver::new(records));

    let policy = enabled_research_policy();
    assert_eq!(policy.allowed_connect_ports, BTreeSet::from([443]));

    let svc = Arc::new(EgressProxyService::new().with_dns_resolver(dns));
    let proxy_url = svc
        .start_run_proxy("run-p262", Some(policy))
        .await
        .expect("start proxy");
    let proxy_addr: SocketAddr = proxy_url.strip_prefix("http://").unwrap().parse().unwrap();

    // Ports 22, 25, and 8080 MUST be blocked with 403 and audited.
    for blocked_port in [22u16, 25, 8080] {
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT public.example:{blocked_port} HTTP/1.1\r\nHost: public.example:{blocked_port}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 256];
        let n = s.read(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "port {blocked_port} must be rejected with 403, got: {resp}"
        );
    }

    let audits = svc.audit_events_for_run("run-p262");
    assert_eq!(
        audits
            .iter()
            .filter(|e| !e.allowed && e.filter_result.contains("allowed_connect_ports"))
            .count(),
        3
    );

    // Explicitly registering a custom port in policy (alongside Testing internal target) allows it.
    let mut custom_policy = enabled_research_policy();
    custom_policy.mode = RunModeKind::Testing;
    custom_policy
        .authorized_internal_targets
        .insert(format!("custom.example:{custom_port}"));
    custom_policy.allowed_connect_ports.insert(custom_port);
    svc.set_run_policy("run-p262", custom_policy);

    let mut s_ok = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let req_ok = format!(
        "CONNECT custom.example:{custom_port} HTTP/1.1\r\nHost: custom.example:{custom_port}\r\n\r\n"
    );
    s_ok.write_all(req_ok.as_bytes()).await.unwrap();
    let mut ok_buf = [0u8; 256];
    let n = s_ok.read(&mut ok_buf).await.unwrap();
    let resp_ok = String::from_utf8_lossy(&ok_buf[..n]);
    assert!(
        resp_ok.starts_with("HTTP/1.1 200"),
        "policy-registered port must succeed, got: {resp_ok}"
    );
    s_ok.write_all(b"OK_PORT").await.unwrap();
    let n2 = s_ok.read(&mut ok_buf).await.unwrap();
    assert_eq!(&ok_buf[..n2], b"OK_PORT");

    svc.stop_run_proxy("run-p262");
    echo_task.abort();
}
