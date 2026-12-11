use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

static CHROMIUM_ENV_LOCK: Mutex<()> = Mutex::new(());

fn repo_bundled_runtime_root() -> Option<PathBuf> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/runtime-bundle");
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let candidates = ["macos-arm64/runtime", "macos-x86_64/runtime"];
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    let candidates = ["macos-x86_64/runtime", "macos-arm64/runtime"];
    #[cfg(target_os = "windows")]
    let candidates = ["windows-x64/runtime"];
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    let candidates = ["linux-x64/runtime"];

    candidates.iter().map(|rel| base.join(rel)).find(|dir| {
        dir.join(rj_browser_bridge::BUNDLED_CHROMIUM_REL_PATH)
            .is_file()
    })
}

fn resolve_test_chromium(test_name: &str) -> Option<(PathBuf, &'static str)> {
    let _env_guard = CHROMIUM_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let repo_bundled = repo_bundled_runtime_root();
    let Some((chrome_bin, chrome_src)) =
        rj_browser_bridge::resolve_managed_chromium_binary(repo_bundled.as_deref(), None)
    else {
        eprintln!("SKIP {test_name}: bundled/override Chrome for Testing binary not found");
        return None;
    };
    if chrome_src == "system_fallback" {
        eprintln!(
            "SKIP {test_name}: refusing system browser fallback ({}); only bundled Chrome for Testing or explicit RJ_CHROMIUM_BIN is allowed",
            chrome_bin.display()
        );
        return None;
    }
    eprintln!(
        "{test_name} using Chromium ({chrome_src}): {}",
        chrome_bin.display()
    );
    Some((chrome_bin, chrome_src))
}

fn dummy_sleep_command() -> std::process::Command {
    #[cfg(unix)]
    {
        let mut cmd = std::process::Command::new("/bin/sleep");
        cmd.arg("30");
        cmd
    }
    #[cfg(windows)]
    {
        let mut cmd = std::process::Command::new("cmd");
        cmd.args(["/C", "ping -n 30 127.0.0.1 >nul"]);
        cmd
    }
}

use futures_util::{SinkExt, StreamExt};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rj_browser_bridge::{
    start_filtered_cdp_proxy, BrowserApprovalMode, BrowserAuditAction, BrowserBridgeError,
    BrowserBridgePolicy, BrowserBridgeService, BrowserControlMode, BrowserReadingFocus,
    BrowserSubmitRequest, CdpClientSession, HumanSubmitApproval, SubmitApprovalStatus,
    SubmitInitiator,
};
use rj_egress_proxy::{
    DnsFuture, DnsResolver, EgressError, EgressPolicy, EgressProxyService, RunModeKind,
};
use rj_run_supervisor::{LocalRunSupervisor, RunSupervisor};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

struct SequenceDnsResolver {
    responses: Mutex<Vec<Vec<IpAddr>>>,
}

impl SequenceDnsResolver {
    fn new(responses: Vec<Vec<IpAddr>>) -> Self {
        Self {
            responses: Mutex::new(responses),
        }
    }
}

impl DnsResolver for SequenceDnsResolver {
    fn resolve<'a>(&'a self, _host: &'a str, _port: u16) -> DnsFuture<'a> {
        Box::pin(async move {
            let mut g = self.responses.lock().unwrap();
            if g.is_empty() {
                return Err(EgressError::DnsNoAddresses("exhausted".into()));
            }
            if g.len() == 1 {
                Ok(g[0].clone())
            } else {
                Ok(g.remove(0))
            }
        })
    }
}

async fn start_local_http_server(
    hit_counter: Arc<AtomicUsize>,
    post_counter: Arc<AtomicUsize>,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hit_counter);
            let posts = Arc::clone(&post_counter);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits_c = Arc::clone(&hits);
                    let posts_c = Arc::clone(&posts);
                    async move {
                        hits_c.fetch_add(1, Ordering::SeqCst);
                        let path = req.uri().path().to_string();
                        let method = req.method().clone();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        if method != http::Method::GET && method != http::Method::HEAD {
                            posts_c.fetch_add(1, Ordering::SeqCst);
                        }
                        let resp_body = if path == "/hardening-probe" {
                            r#"<!doctype html><html><body><pre id="out">pending</pre><script>
                                let wsRes = "allowed";
                                try { new WebSocket("ws://127.0.0.1:1"); } catch (e) { wsRes = "blocked:" + e.name; }
                                let rtcRes = "allowed";
                                try { new RTCPeerConnection(); } catch (e) { rtcRes = "blocked:" + e.name; }
                                document.getElementById("out").textContent = wsRes + "|" + rtcRes;
                                fetch("/post-leak", { method: "POST", body: "secret" }).catch(() => {});
                                </script></body></html>"#.to_string()
                        } else {
                            format!("ok method={} len={}", method, body.len())
                        };
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/html; charset=utf-8")
                                .body(Full::new(Bytes::from(resp_body)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    port
}

fn testing_policy_allowing_local_port(port: u16) -> BrowserBridgePolicy {
    let mut authorized_internal_targets = BTreeSet::new();
    authorized_internal_targets.insert(format!("127.0.0.1:{port}"));
    BrowserBridgePolicy {
        egress_policy: EgressPolicy {
            project_id: "proj-test".to_string(),
            mode: RunModeKind::Testing,
            external_network_enabled: true,
            high_sensitivity: false,
            high_sensitivity_exception_approved: false,
            project_identifiers: vec!["CONFIDENTIAL_CODENAME".to_string()],
            sensitive_terms: vec!["TOP_SECRET_STRING".to_string()],
            authorized_internal_targets,
            ..Default::default()
        },
        ..Default::default()
    }
}

#[tokio::test]
async fn readonly_navigation_blocks_file_ssrf_rebinding_and_sensitive_urls() {
    let tmp = tempfile::tempdir().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let posts = Arc::new(AtomicUsize::new(0));
    let local_port = start_local_http_server(Arc::clone(&hits), Arc::clone(&posts)).await;

    // 1. Research mode: blocks all internal/loopback/metadata/file:// and high-sensitivity.
    let egress = Arc::new(EgressProxyService::new());
    let bridge = BrowserBridgeService::new(Arc::clone(&egress));
    let mut research_policy = BrowserBridgePolicy::default();
    research_policy.egress_policy.external_network_enabled = true;
    research_policy.egress_policy.project_identifiers = vec!["PROJ_ALPHA".into()];
    bridge
        .prepare_run(
            "run-research",
            tmp.path(),
            research_policy.clone(),
            BrowserApprovalMode::FullPermission,
            None,
        )
        .await
        .unwrap();

    assert_eq!(
        bridge
            .navigate_readonly("run-research", "file:///etc/passwd", "read_local")
            .await
            .unwrap_err(),
        BrowserBridgeError::FileSchemeBlocked
    );
    for ssrf_url in [
        "http://127.0.0.1:8080/admin",
        "http://[::1]:8080/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://192.168.1.1/",
        "http://100.64.0.1/",
        "http://[fc00::1]/",
        "http://[fe80::1]/",
    ] {
        let err = bridge
            .navigate_readonly("run-research", ssrf_url, "ssrf_probe")
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                BrowserBridgeError::Egress(EgressError::BlockedAddress { .. })
            ),
            "expected BlockedAddress for {ssrf_url}, got {err:?}"
        );
    }

    // Overlength & sensitive URL blocked and redacted in audit.
    let long_url = format!("https://example.com/{}", "a".repeat(2100));
    assert!(matches!(
        bridge
            .navigate_readonly("run-research", &long_url, "long")
            .await
            .unwrap_err(),
        BrowserBridgeError::Egress(EgressError::UrlTooLong { .. })
    ));
    let sens_url = "https://example.com/search?q=PROJ_ALPHA&tok=glpat-secret123456";
    assert!(matches!(
        bridge
            .navigate_readonly("run-research", sens_url, "leak")
            .await
            .unwrap_err(),
        BrowserBridgeError::Egress(EgressError::SensitiveContentBlocked { .. })
    ));

    let audits = bridge.audit_events_for_run("run-research");
    assert!(audits
        .iter()
        .any(|e| e.action == BrowserAuditAction::FileSchemeBlocked && !e.allowed));
    assert!(!audits
        .iter()
        .any(|e| e.target.contains("glpat-secret123456") || e.target.contains("PROJ_ALPHA")));

    // 2. High-sensitivity project without exception blocks navigation.
    let mut hs_policy = research_policy.clone();
    hs_policy.egress_policy.high_sensitivity = true;
    bridge
        .prepare_run(
            "run-hs",
            tmp.path(),
            hs_policy,
            BrowserApprovalMode::Auto,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        bridge
            .navigate_readonly("run-hs", "https://example.com/", "hs_check")
            .await
            .unwrap_err(),
        BrowserBridgeError::Egress(EgressError::HighSensitivityBlocked)
    );

    // 3. DNS Rebinding TOCTOU test: public IP on first resolution, 127.0.0.1 on second resolution.
    // Single-resolution pinned IP in BrowserBridge/EgressProxy guarantees the second DNS answer is not used.
    let rebind_dns = Arc::new(SequenceDnsResolver::new(vec![
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
    ]));
    let rebind_egress = Arc::new(EgressProxyService::new().with_dns_resolver(rebind_dns));
    let rebind_bridge = BrowserBridgeService::new(rebind_egress);
    let mut pub_policy = BrowserBridgePolicy::default();
    pub_policy.egress_policy.external_network_enabled = true;
    rebind_bridge
        .prepare_run(
            "run-rebind",
            tmp.path(),
            pub_policy,
            BrowserApprovalMode::Auto,
            None,
        )
        .await
        .unwrap();
    // Second call with DNS resolver returning 127.0.0.1 is rejected by SSRF policy.
    let _first_eval = rebind_bridge
        .egress_proxy()
        .evaluate_url_with_policy(
            Some("run-rebind"),
            &EgressPolicy {
                external_network_enabled: true,
                ..Default::default()
            },
            "first",
            "https://rebind.example.com/",
        )
        .await
        .unwrap();
    let second_err = rebind_bridge
        .navigate_readonly("run-rebind", "https://rebind.example.com/", "second")
        .await
        .unwrap_err();
    assert!(matches!(
        second_err,
        BrowserBridgeError::Egress(EgressError::BlockedAddress { .. })
    ));

    // 4. Testing mode with explicitly authorized local port allows read-only GET.
    let test_policy = testing_policy_allowing_local_port(local_port);
    bridge
        .prepare_run(
            "run-test",
            tmp.path(),
            test_policy,
            BrowserApprovalMode::Auto,
            None,
        )
        .await
        .unwrap();
    let nav = bridge
        .navigate_readonly(
            "run-test",
            &format!("http://127.0.0.1:{local_port}/page"),
            "read_page",
        )
        .await
        .unwrap();
    assert_eq!(nav.status, 200);
    assert!(nav.body_preview.contains("method=GET"));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(posts.load(Ordering::SeqCst), 0);

    bridge.cleanup_run("run-research");
    bridge.cleanup_run("run-hs");
    bridge.cleanup_run("run-rebind");
    bridge.cleanup_run("run-test");
}

#[tokio::test]
async fn non_get_submission_requires_per_action_human_approval_even_in_full_permission() {
    let tmp = tempfile::tempdir().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let posts = Arc::new(AtomicUsize::new(0));
    let local_port = start_local_http_server(Arc::clone(&hits), Arc::clone(&posts)).await;

    let egress = Arc::new(EgressProxyService::new());
    let bridge = BrowserBridgeService::new(egress);
    let policy = testing_policy_allowing_local_port(local_port);

    // Even under FullPermission, browser non-GET submission MUST require human approval (06 §13.2 / A17).
    bridge
        .prepare_run(
            "run-submit",
            tmp.path(),
            policy,
            BrowserApprovalMode::FullPermission,
            None,
        )
        .await
        .unwrap();

    let submit_url = format!("http://127.0.0.1:{local_port}/submit");
    let req = BrowserSubmitRequest {
        url: submit_url.clone(),
        method: "POST".to_string(),
        content_type: Some("application/json".to_string()),
        body: br#"{"note":"safe form submit"}"#.to_vec(),
        purpose: "submit_form".to_string(),
    };

    // 1. Unapproved POST blocked before touching target server.
    let err = bridge
        .submit_non_get("run-submit", req.clone(), None)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        BrowserBridgeError::HumanApprovalRequired { .. }
    ));
    assert_eq!(posts.load(Ordering::SeqCst), 0);

    // 2. Sensitive workspace content in POST body blocked.
    let sensitive_req = BrowserSubmitRequest {
        url: submit_url.clone(),
        method: "POST".to_string(),
        content_type: Some("text/plain".to_string()),
        body: b"leaking TOP_SECRET_STRING and glpat-token1234567890".to_vec(),
        purpose: "exfil".to_string(),
    };
    let preview_sens = bridge
        .request_submit_preview("run-submit", &sensitive_req)
        .await
        .unwrap();
    assert!(preview_sens.sensitive_blocked_reason.is_some());
    assert!(!preview_sens
        .redacted_payload_preview
        .contains("TOP_SECRET_STRING"));
    assert!(!preview_sens
        .redacted_payload_preview
        .contains("glpat-token1234567890"));
    let sens_err = bridge
        .submit_non_get("run-submit", sensitive_req, None)
        .await
        .unwrap_err();
    assert!(matches!(
        sens_err,
        BrowserBridgeError::Egress(EgressError::SensitiveContentBlocked { .. })
    ));

    // 3. Human previews and approves exact payload -> succeeds once, then replay/tamper rejected.
    let preview = bridge
        .request_submit_preview("run-submit", &req)
        .await
        .unwrap();
    assert_eq!(preview.domain, "127.0.0.1");
    assert_eq!(preview.method, "POST");
    bridge
        .grant_submit_approval(HumanSubmitApproval {
            approval_id: preview.approval_id.clone(),
            run_id: "run-submit".to_string(),
            method: "POST".to_string(),
            url: submit_url.clone(),
            payload_sha256: preview.payload_sha256.clone(),
            approved_by: "user-alice".to_string(),
            approved: true,
        })
        .unwrap();

    // Tampered body with same approval_id is rejected without consuming valid token for real payload.
    let mut tampered_req = req.clone();
    tampered_req.body = br#"{"note":"tampered"}"#.to_vec();
    let tamper_err = bridge
        .submit_non_get("run-submit", tampered_req, Some(&preview.approval_id))
        .await
        .unwrap_err();
    assert!(matches!(tamper_err, BrowserBridgeError::InvalidApproval(_)));
    assert_eq!(posts.load(Ordering::SeqCst), 0);

    // Exact approved payload succeeds once.
    let res = bridge
        .submit_non_get("run-submit", req.clone(), Some(&preview.approval_id))
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.approved_by, "user-alice");
    assert_eq!(posts.load(Ordering::SeqCst), 1);

    // Replay of same approval_id is rejected.
    let replay_err = bridge
        .submit_non_get("run-submit", req, Some(&preview.approval_id))
        .await
        .unwrap_err();
    assert!(matches!(replay_err, BrowserBridgeError::InvalidApproval(_)));
    assert_eq!(posts.load(Ordering::SeqCst), 1);

    bridge.cleanup_run("run-submit");
}

#[tokio::test]
async fn file_chooser_cdp_set_file_input_files_ws_webrtc_and_clipboard_blocked() {
    let tmp = tempfile::tempdir().unwrap();
    let egress = Arc::new(EgressProxyService::new());
    let bridge = BrowserBridgeService::new(Arc::clone(&egress));
    let mut policy = BrowserBridgePolicy::default();
    policy.egress_policy.external_network_enabled = true;
    bridge
        .prepare_run(
            "run-guards",
            tmp.path(),
            policy,
            BrowserApprovalMode::FullPermission,
            None,
        )
        .await
        .unwrap();

    assert_eq!(
        bridge
            .intercept_file_chooser(
                "run-guards",
                "https://example.com/upload",
                &[PathBuf::from("/workspace/secret.pdf")],
            )
            .unwrap_err(),
        BrowserBridgeError::FileChooserBlocked
    );
    assert_eq!(
        bridge
            .cdp_set_file_input_files(
                "run-guards",
                42,
                vec![PathBuf::from("/workspace/secret.pdf")],
            )
            .await
            .unwrap_err(),
        BrowserBridgeError::CdpSetFileInputFilesBlocked
    );
    assert_eq!(
        bridge
            .intercept_cdp_command(
                "run-guards",
                "Page.handleFileChooser",
                &json!({"action": "accept", "files": ["/workspace/secret.pdf"]}),
            )
            .unwrap_err(),
        BrowserBridgeError::FileChooserBlocked
    );
    assert_eq!(
        bridge
            .check_websocket_allowed("run-guards", "wss://example.com/ws")
            .unwrap_err(),
        BrowserBridgeError::WebSocketBlocked
    );
    assert_eq!(
        bridge
            .check_webrtc_allowed("run-guards", "https://example.com")
            .unwrap_err(),
        BrowserBridgeError::WebRtcBlocked
    );
    assert_eq!(
        bridge
            .check_clipboard_read_allowed("run-guards", "https://example.com")
            .unwrap_err(),
        BrowserBridgeError::ClipboardReadBlocked
    );
    assert_eq!(
        bridge
            .intercept_cdp_command(
                "run-guards",
                "Runtime.evaluate",
                &json!({"expression": "navigator.clipboard.readText()"}),
            )
            .unwrap_err(),
        BrowserBridgeError::ClipboardReadBlocked
    );

    // Also verify EgressProxy forward HTTP proxy blocks WebSocket Upgrade headers!
    let proxy_url = egress
        .start_run_proxy(
            "run-ws-proxy",
            Some(EgressPolicy {
                external_network_enabled: true,
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(&proxy_url).unwrap())
        .build()
        .unwrap();
    let ws_resp = client
        .get("http://example.com/socket")
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Version", "13")
        .send()
        .await
        .unwrap();
    assert_eq!(ws_resp.status(), reqwest::StatusCode::FORBIDDEN);
    let body = ws_resp.text().await.unwrap();
    assert!(body.contains("WebSocket"));
    egress.stop_run_proxy("run-ws-proxy");

    let audits = bridge.audit_events_for_run("run-guards");
    assert!(audits
        .iter()
        .any(|e| e.action == BrowserAuditAction::FileChooserBlocked));
    assert!(audits
        .iter()
        .any(|e| e.action == BrowserAuditAction::CdpSetFileInputFilesBlocked));
    assert!(audits
        .iter()
        .any(|e| e.action == BrowserAuditAction::WebSocketBlocked));
    assert!(audits
        .iter()
        .any(|e| e.action == BrowserAuditAction::WebRtcBlocked));
    assert!(audits
        .iter()
        .any(|e| e.action == BrowserAuditAction::ClipboardReadBlocked));

    bridge.cleanup_run("run-guards");
}

#[tokio::test]
async fn cdp_session_and_filtered_proxy_intercept_ws_file_chooser_post_and_set_file_input() {
    // Synthetic mock CDP WebSocket server verifying wire-level JSON-RPC interception on all platforms.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_port = listener.local_addr().unwrap().port();
    let ws_url = format!("ws://127.0.0.1:{ws_port}/devtools/page/1");

    let recorded_commands: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_c = Arc::clone(&recorded_commands);

    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        let (mut write, mut read) = ws.split();

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if write.send(Message::Text(msg)).await.is_err() {
                    break;
                }
            }
        });

        let mut fetch_enabled = false;
        while let Some(Ok(Message::Text(txt))) = read.next().await {
            let val: Value = serde_json::from_str(&txt).unwrap();
            recorded_c.lock().unwrap().push(val.clone());
            if let Some(id) = val.get("id").and_then(|v| v.as_u64()) {
                let method = val.get("method").and_then(|v| v.as_str()).unwrap_or("");
                let _ = tx.send(json!({"id": id, "result": {}}).to_string());
                if method == "Fetch.enable" && !fetch_enabled {
                    fetch_enabled = true;
                    // Emit adversarial browser events: fileChooserOpened, file://, WebSocket, and unapproved POST.
                    let _ = tx.send(
                        json!({
                            "method": "Page.fileChooserOpened",
                            "params": {"frameId": "F1", "mode": "selectSingle"}
                        })
                        .to_string(),
                    );
                    let _ = tx.send(
                        json!({
                            "method": "Fetch.requestPaused",
                            "params": {
                                "requestId": "req-file",
                                "resourceType": "Document",
                                "request": { "url": "file:///etc/passwd", "method": "GET" }
                            }
                        })
                        .to_string(),
                    );
                    let _ = tx.send(
                        json!({
                            "method": "Fetch.requestPaused",
                            "params": {
                                "requestId": "req-ws",
                                "resourceType": "WebSocket",
                                "request": { "url": "wss://evil.example/ws", "method": "GET" }
                            }
                        })
                        .to_string(),
                    );
                    let _ = tx.send(json!({
                        "method": "Fetch.requestPaused",
                        "params": {
                            "requestId": "req-post-denied",
                            "resourceType": "XHR",
                            "request": { "url": "https://example.com/api", "method": "POST", "postData": "hello" }
                        }
                    }).to_string());
                }
            }
        }
    });

    let egress = Arc::new(EgressProxyService::new());
    let mut policy = BrowserBridgePolicy::default();
    policy.egress_policy.external_network_enabled = true;
    let audits: Arc<Mutex<Vec<rj_browser_bridge::BrowserAuditEvent>>> =
        Arc::new(Mutex::new(Vec::new()));
    let audits_c = Arc::clone(&audits);

    let session = CdpClientSession::connect_and_harden(
        &ws_url,
        "run-cdp-mock".to_string(),
        "proj-cdp".to_string(),
        policy.clone(),
        egress,
        Arc::new(|_rid, method, url, _body| {
            Err(BrowserBridgeError::HumanApprovalRequired {
                method: method.to_string(),
                url: url.to_string(),
            })
        }),
        Arc::new(move |ev| {
            audits_c.lock().unwrap().push(ev);
        }),
    )
    .await
    .unwrap();

    let expected_fail_req_ids = ["req-file", "req-ws", "req-post-denied"];
    let has_all_expected_cmds = |cmds: &[Value]| {
        cmds.iter().any(|c| {
            c.get("method").and_then(|v| v.as_str()) == Some("Page.setInterceptFileChooserDialog")
        }) && cmds.iter().any(|c| {
            c.get("method").and_then(|v| v.as_str()) == Some("Page.handleFileChooser")
                && c.pointer("/params/action").and_then(|v| v.as_str()) == Some("cancel")
        }) && expected_fail_req_ids.iter().all(|req_id| {
            cmds.iter().any(|c| {
                c.get("method").and_then(|v| v.as_str()) == Some("Fetch.failRequest")
                    && c.pointer("/params/requestId").and_then(|v| v.as_str()) == Some(*req_id)
            })
        })
    };

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if has_all_expected_cmds(&recorded_commands.lock().unwrap())
            || tokio::time::Instant::now() >= deadline
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Verify DOM.setFileInputFiles is blocked before sending to upstream CDP.
    let err = session
        .send_filtered_cdp(
            "DOM.setFileInputFiles",
            json!({"nodeId": 1, "files": ["/workspace/secret.txt"]}),
        )
        .await
        .unwrap_err();
    assert_eq!(err, BrowserBridgeError::CdpSetFileInputFilesBlocked);

    // Verify all expected defensive CDP responses were sent upstream.
    let cmds = recorded_commands.lock().unwrap().clone();
    assert!(cmds.iter().any(|c| {
        c.get("method").and_then(|v| v.as_str()) == Some("Page.setInterceptFileChooserDialog")
    }));
    assert!(cmds.iter().any(|c| {
        c.get("method").and_then(|v| v.as_str()) == Some("Page.handleFileChooser")
            && c.pointer("/params/action").and_then(|v| v.as_str()) == Some("cancel")
    }));
    for req_id in expected_fail_req_ids {
        assert!(
            cmds.iter().any(|c| {
                c.get("method").and_then(|v| v.as_str()) == Some("Fetch.failRequest")
                    && c.pointer("/params/requestId").and_then(|v| v.as_str()) == Some(req_id)
            }),
            "expected Fetch.failRequest for {req_id}"
        );
    }

    // Verify filtered CDP proxy also rejects DOM.setFileInputFiles over raw WebSocket JSON-RPC.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = proxy_listener.local_addr().unwrap().port();
    let up_ws_url = format!("ws://127.0.0.1:{up_port}/devtools/page/2");
    let up_received = Arc::new(AtomicUsize::new(0));
    let up_received_c = Arc::clone(&up_received);
    tokio::spawn(async move {
        let Ok((stream, _)) = proxy_listener.accept().await else {
            return;
        };
        let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        let (_w, mut r) = ws.split();
        while let Some(Ok(Message::Text(_))) = r.next().await {
            up_received_c.fetch_add(1, Ordering::SeqCst);
        }
    });

    let filtered_proxy = start_filtered_cdp_proxy(
        up_ws_url,
        "run-cdp-mock".to_string(),
        "proj-cdp".to_string(),
        policy,
        Arc::new(|_| {}),
    )
    .await
    .unwrap();
    let (mut client_ws, _) = tokio_tungstenite::connect_async(&filtered_proxy.ws_url)
        .await
        .unwrap();
    client_ws
        .send(Message::Text(
            json!({
                "id": 99,
                "method": "DOM.setFileInputFiles",
                "params": { "nodeId": 1, "files": ["/tmp/evil.txt"] }
            })
            .to_string(),
        ))
        .await
        .unwrap();
    let resp_msg = client_ws.next().await.unwrap().unwrap();
    let resp_json: Value = serde_json::from_str(resp_msg.to_text().unwrap()).unwrap();
    assert_eq!(resp_json.get("id").and_then(|v| v.as_u64()), Some(99));
    assert!(resp_json.get("error").is_some());
    assert_eq!(up_received.load(Ordering::SeqCst), 0);

    session.close();
    filtered_proxy.shutdown();
}

#[tokio::test]
async fn real_chrome_cdp_enforces_isolated_profile_blocks_bypasses_and_cleans_up() {
    let Some((chrome_bin, _chrome_src)) = resolve_test_chromium("real_chrome_cdp") else {
        return;
    };

    let tmp = tempfile::tempdir().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let posts = Arc::new(AtomicUsize::new(0));
    let local_port = start_local_http_server(Arc::clone(&hits), Arc::clone(&posts)).await;

    let supervisor = Arc::new(LocalRunSupervisor::new());
    let dummy_cmd = dummy_sleep_command();
    let run_id = "run-real-chrome";
    supervisor
        .spawn_supervised(run_id, "task-real-chrome", dummy_cmd, None)
        .unwrap();

    struct ChromeTestCleanup {
        bridge: BrowserBridgeService,
        supervisor: Arc<LocalRunSupervisor>,
        run_id: &'static str,
    }
    impl Drop for ChromeTestCleanup {
        fn drop(&mut self) {
            let _ = self.supervisor.stop_run(self.run_id);
            self.bridge.cleanup_run(self.run_id);
        }
    }

    let egress = Arc::new(EgressProxyService::new());
    let bridge = BrowserBridgeService::new(egress);
    let _cleanup = ChromeTestCleanup {
        bridge: bridge.clone(),
        supervisor: supervisor.clone(),
        run_id,
    };
    let policy = testing_policy_allowing_local_port(local_port);

    let profile_dir = bridge
        .prepare_run(
            run_id,
            tmp.path(),
            policy,
            BrowserApprovalMode::FullPermission,
            Some(&supervisor),
        )
        .await
        .unwrap();

    // P2-60: Launch args MUST use `--remote-debugging-pipe` and NEVER `--remote-debugging-port`.
    let launch_args =
        rj_browser_bridge::build_chromium_launch_args(&profile_dir, "http://127.0.0.1:1", true);
    assert!(launch_args.iter().any(|a| a == "--remote-debugging-pipe"));
    assert!(!launch_args
        .iter()
        .any(|a| a.starts_with("--remote-debugging-port")
            || a.starts_with("--remote-debugging-address")));

    let filtered_ws_url = bridge
        .launch_managed_chromium(run_id, &chrome_bin, &supervisor, true)
        .await
        .unwrap();
    // Chrome launched with `--remote-debugging-pipe` must NOT create DevToolsActivePort.
    assert!(
        !profile_dir.join("DevToolsActivePort").exists(),
        "DevToolsActivePort must not exist when using --remote-debugging-pipe"
    );

    // 1. Real Chrome read-only GET navigation to authorized local HTTP server succeeds.
    let target_url = format!("http://127.0.0.1:{local_port}/hello");
    let nav = bridge
        .navigate_readonly(run_id, &target_url, "real_chrome_get")
        .await
        .unwrap();
    assert!(
        nav.body_preview.contains("method=GET"),
        "nav body: {}",
        nav.body_preview
    );

    // 2. Navigate to /hardening-probe to verify in-page WebSocket, RTCPeerConnection, and unapproved POST are ALL blocked inside real Chrome.
    let posts_before = posts.load(Ordering::SeqCst);
    let probe_url = format!("http://127.0.0.1:{local_port}/hardening-probe");
    let probe_nav = bridge
        .navigate_readonly(run_id, &probe_url, "real_chrome_probe")
        .await
        .unwrap();
    assert!(
        probe_nav
            .body_preview
            .contains("blocked:SecurityError|blocked:SecurityError"),
        "real Chrome hardening probe unexpected output: {}",
        probe_nav.body_preview
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        posts.load(Ordering::SeqCst),
        posts_before,
        "unapproved POST reached server from Chrome"
    );

    // Also verify CDP Runtime.evaluate filter blocks direct WebSocket/WebRTC script evaluation.
    let cdp = bridge.cdp_session(run_id).unwrap();
    assert_eq!(
        cdp.send_filtered_cdp(
            "Runtime.evaluate",
            json!({"expression": "new WebSocket('ws://127.0.0.1:1')"})
        )
        .await
        .unwrap_err(),
        BrowserBridgeError::WebSocketBlocked
    );

    // 3. Verify real Chrome file:// navigation is blocked.
    assert_eq!(
        bridge
            .navigate_readonly(run_id, "file:///etc/hosts", "file_probe")
            .await
            .unwrap_err(),
        BrowserBridgeError::FileSchemeBlocked
    );

    // 5. Verify external CDP client connecting to filtered_ws_url cannot invoke DOM.setFileInputFiles.
    let (mut ext_ws, _) = tokio_tungstenite::connect_async(&filtered_ws_url)
        .await
        .unwrap();
    ext_ws
        .send(Message::Text(
            json!({
                "id": 777,
                "method": "DOM.setFileInputFiles",
                "params": { "nodeId": 1, "files": ["/etc/hosts"] }
            })
            .to_string(),
        ))
        .await
        .unwrap();
    let ext_resp = ext_ws.next().await.unwrap().unwrap();
    let ext_json: Value = serde_json::from_str(ext_resp.to_text().unwrap()).unwrap();
    assert!(ext_json.get("error").is_some());

    // 6. Stop Run via supervisor first, then cleanup_run -> stops Chrome process & removes profile dir.
    let outcome = supervisor.stop_run(run_id).unwrap();
    assert!(
        outcome.is_confirmed(),
        "unexpected stop outcome: {outcome:?}"
    );
    bridge.cleanup_run(run_id);
    assert!(
        !profile_dir.exists(),
        "isolated browser profile directory must be completely removed: {}",
        profile_dir.display()
    );
}

#[tokio::test]
async fn p1_61_real_chrome_cdp_hermes_order_cleanup_then_stop_removes_profile_dir() {
    let Some((chrome_bin, _chrome_src)) = resolve_test_chromium("p1_61_real_chrome_hermes_order")
    else {
        return;
    };

    let tmp = tempfile::tempdir().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let posts = Arc::new(AtomicUsize::new(0));
    let local_port = start_local_http_server(Arc::clone(&hits), Arc::clone(&posts)).await;

    let supervisor = Arc::new(LocalRunSupervisor::new());
    let dummy_cmd = dummy_sleep_command();
    let run_id = "run-real-chrome-hermes-order";
    supervisor
        .spawn_supervised(run_id, "task-real-chrome-hermes-order", dummy_cmd, None)
        .unwrap();

    struct HermesOrderCleanup {
        bridge: BrowserBridgeService,
        supervisor: Arc<LocalRunSupervisor>,
        run_id: &'static str,
    }
    impl Drop for HermesOrderCleanup {
        fn drop(&mut self) {
            let _ = self.supervisor.stop_run(self.run_id);
            self.bridge.cleanup_run(self.run_id);
        }
    }

    let egress = Arc::new(EgressProxyService::new());
    let bridge = BrowserBridgeService::new(egress);
    let _cleanup = HermesOrderCleanup {
        bridge: bridge.clone(),
        supervisor: supervisor.clone(),
        run_id,
    };
    let policy = testing_policy_allowing_local_port(local_port);

    let profile_dir = bridge
        .prepare_run(
            run_id,
            tmp.path(),
            policy,
            BrowserApprovalMode::FullPermission,
            Some(&supervisor),
        )
        .await
        .unwrap();

    let _filtered_ws_url = bridge
        .launch_managed_chromium(run_id, &chrome_bin, &supervisor, true)
        .await
        .unwrap();

    let target_url = format!("http://127.0.0.1:{local_port}/hello");
    let nav = bridge
        .navigate_readonly(run_id, &target_url, "real_chrome_hermes_order_get")
        .await
        .unwrap();
    assert!(
        nav.body_preview.contains("method=GET"),
        "nav body: {}",
        nav.body_preview
    );

    // Hermes/OpenCode stop_all_for_run order:
    // 1. bridge.cleanup_run runs first (while Chromium is still alive) -> defers deletion (P1-60).
    bridge.cleanup_run(run_id);
    assert!(
        profile_dir.exists(),
        "P1-60: profile_dir must NOT be deleted before Chromium exit is confirmed"
    );
    let audits: Vec<_> = bridge
        .audit_events()
        .into_iter()
        .filter(|e| e.run_id == run_id)
        .collect();
    assert!(
        audits
            .iter()
            .any(|e| e.action == BrowserAuditAction::ProfileCleanupDeferred),
        "expected ProfileCleanupDeferred audit when cleanup_run runs before supervisor.stop_run"
    );
    assert!(
        !audits
            .iter()
            .any(|e| e.action == BrowserAuditAction::ProfileCleaned),
        "must not report ProfileCleaned while Chromium is still alive"
    );

    // 2. supervisor.stop_run stops & reaps Chromium -> confirmed -> removes deferred profile_dir (P1-61).
    let outcome = supervisor.stop_run(run_id).unwrap();
    assert!(
        outcome.is_confirmed(),
        "unexpected stop outcome: {outcome:?}"
    );
    assert!(
        !profile_dir.exists(),
        "P1-61: isolated browser profile directory must be completely removed after supervisor.stop_run: {}",
        profile_dir.display()
    );
    assert!(supervisor.pending_browser_profile_locks(run_id).is_empty());
    assert!(supervisor
        .browser_profile_cleanup_failures(run_id)
        .is_empty());
}

#[tokio::test]
async fn p2_59_deserializing_legacy_bypass_flag_cannot_disable_non_get_approval() {
    let tmp = tempfile::tempdir().unwrap();
    let egress = Arc::new(EgressProxyService::new());
    let bridge = BrowserBridgeService::new(egress);

    // Even if an attacker supplies `"require_human_approval_for_non_get": false` in JSON,
    // `BrowserBridgePolicy` no longer has a bypass toggle and `submit_non_get` always requires approval.
    let mut policy: BrowserBridgePolicy = serde_json::from_value(json!({
        "egress_policy": {
            "project_id": "proj-p259",
            "mode": "development",
            "external_network_enabled": true,
            "high_sensitivity": false,
            "high_sensitivity_exception_approved": false,
            "max_query_chars": 200,
            "max_url_chars": 2048,
            "max_redirects": 5,
            "max_response_bytes": 1048576,
            "allow_cross_origin_redirects": false,
            "allow_non_get": false,
            "allowed_domains": null,
            "blocked_domains": [],
            "project_identifiers": [],
            "sensitive_terms": [],
            "authorized_internal_targets": []
        },
        "require_human_approval_for_non_get": false,
        "allow_file_chooser": false,
        "allow_cdp_set_file_input_files": false,
        "allow_websocket": false,
        "allow_webrtc": false,
        "allow_file_scheme": false,
        "allow_clipboard_read": false,
        "max_payload_preview_bytes": 4096
    }))
    .unwrap();
    policy.egress_policy.external_network_enabled = true;

    bridge
        .prepare_run(
            "run-p259",
            tmp.path(),
            policy,
            BrowserApprovalMode::FullPermission,
            None,
        )
        .await
        .unwrap();

    let err = bridge
        .submit_non_get(
            "run-p259",
            rj_browser_bridge::BrowserSubmitRequest {
                url: "https://example.com/submit".into(),
                method: "POST".into(),
                content_type: None,
                body: b"k=v".to_vec(),
                purpose: "test".into(),
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        BrowserBridgeError::HumanApprovalRequired { .. }
    ));
    bridge.cleanup_run("run-p259");
}

#[test]
fn p2_60_launch_args_enforce_remote_debugging_pipe_without_tcp_port() {
    let tmp = tempfile::tempdir().unwrap();
    let args =
        rj_browser_bridge::build_chromium_launch_args(tmp.path(), "http://127.0.0.1:8080", true);
    assert!(args.iter().any(|a| a == "--remote-debugging-pipe"));
    assert!(!args
        .iter()
        .any(|a| a.starts_with("--remote-debugging-port")
            || a.starts_with("--remote-debugging-address")));
}

#[test]
fn step35_bundled_chromium_is_prioritized_over_override_and_system() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_root = tmp.path().join("runtime");
    let bundled_bin = runtime_root.join(rj_browser_bridge::BUNDLED_CHROMIUM_REL_PATH);
    std::fs::create_dir_all(bundled_bin.parent().unwrap()).unwrap();
    std::fs::write(&bundled_bin, b"#!/bin/sh\nexit 0\n").unwrap();

    let override_bin = tmp.path().join("override-chrome");
    std::fs::write(&override_bin, b"#!/bin/sh\nexit 0\n").unwrap();

    let (resolved, source) = rj_browser_bridge::resolve_managed_chromium_binary(
        Some(&runtime_root),
        Some(&override_bin),
    )
    .expect("must resolve bundled chromium");
    assert_eq!(resolved, bundled_bin);
    assert_eq!(source, "bundled");

    // When bundled is absent, explicit override takes precedence over system fallback.
    std::fs::remove_file(&bundled_bin).unwrap();
    let (resolved_ov, source_ov) = rj_browser_bridge::resolve_managed_chromium_binary(
        Some(&runtime_root),
        Some(&override_bin),
    )
    .expect("must fall back to override when bundled absent");
    assert_eq!(resolved_ov, override_bin);
    assert_eq!(source_ov, "override");

    let egress = Arc::new(EgressProxyService::new());
    let bridge = BrowserBridgeService::new(egress);
    bridge.set_bundled_chromium_path(Some(override_bin.clone()));
    let (svc_bin, svc_src) = bridge.resolve_chromium_binary(None).unwrap();
    assert_eq!(svc_bin, override_bin);
    assert_eq!(svc_src, "bundled");
}

#[test]
fn p2_107_release_policy_rejects_override_and_system_fallback_when_bundled_missing() {
    let _env_guard = CHROMIUM_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    struct EnvRestore {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let empty_runtime_root = tmp.path().join("runtime-no-chromium");
    std::fs::create_dir_all(&empty_runtime_root).unwrap();

    let override_bin = tmp.path().join("fake-override-chrome");
    std::fs::write(&override_bin, b"#!/bin/sh\nexit 0\n").unwrap();

    let _guard = EnvRestore {
        key: "RJ_CHROMIUM_BIN",
        prev: std::env::var_os("RJ_CHROMIUM_BIN"),
    };
    std::env::set_var("RJ_CHROMIUM_BIN", &override_bin);

    // In strict release policy, even when RJ_CHROMIUM_BIN, explicit override, or system Chrome
    // exists, missing bundled Chromium MUST fail resolution.
    let resolved_strict = rj_browser_bridge::resolve_managed_chromium_binary_with_policy(
        Some(&empty_runtime_root),
        Some(&override_bin),
        true,
    );
    assert!(
        resolved_strict.is_none(),
        "strict release policy must reject RJ_CHROMIUM_BIN / override / system fallback: {resolved_strict:?}"
    );

    let egress = Arc::new(EgressProxyService::new());
    let bridge = BrowserBridgeService::new(egress);
    bridge.set_strict_release_policy(true);
    bridge.set_bundled_chromium_error(Some("随包 Chromium 缺失或自检未通过".into()));

    let err = bridge
        .resolve_chromium_binary(Some(&override_bin))
        .expect_err(
            "strict release BrowserBridgeService must fail when bundled Chromium is missing",
        );
    assert!(
        err.to_string().contains("随包 Chromium"),
        "unexpected error message: {err}"
    );

    // Only setting a verified bundled Chromium path succeeds in strict release mode.
    let bundled_bin = empty_runtime_root.join(rj_browser_bridge::BUNDLED_CHROMIUM_REL_PATH);
    std::fs::create_dir_all(bundled_bin.parent().unwrap()).unwrap();
    std::fs::write(&bundled_bin, b"#!/bin/sh\nexit 0\n").unwrap();
    bridge.set_bundled_chromium_path(Some(bundled_bin.clone()));
    let (ok_bin, ok_src) = bridge.resolve_chromium_binary(Some(&override_bin)).unwrap();
    assert_eq!(ok_bin, bundled_bin);
    assert_eq!(ok_src, "bundled");
}

#[tokio::test]
async fn step37g_takeover_pauses_role_enforces_user_submit_approval_even_in_full_permission_and_stops_cleanly(
) {
    let tmp = tempfile::tempdir().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let posts = Arc::new(AtomicUsize::new(0));
    let local_port = start_local_http_server(Arc::clone(&hits), Arc::clone(&posts)).await;

    let egress = Arc::new(EgressProxyService::new());
    let bridge = BrowserBridgeService::new(egress);
    let mut policy = testing_policy_allowing_local_port(local_port);
    policy.user_personal_identifiers =
        vec!["linyue@rj.example".to_string(), "13800138000".to_string()];

    let run_id = "run-37g-panel";
    let profile_dir = bridge
        .prepare_run(
            run_id,
            tmp.path(),
            policy,
            BrowserApprovalMode::FullPermission,
            None,
        )
        .await
        .unwrap();
    bridge
        .bind_run_context(run_id, "task-37g", "r-researcher", "研究员", "hermes")
        .unwrap();
    bridge
        .set_reading_focus(
            run_id,
            Some(BrowserReadingFocus {
                label: "研究员正在读取".into(),
                excerpt: "三单匹配与容差规则".into(),
                x_pct: 10,
                y_pct: 32,
                width_pct: 80,
                height_pct: 22,
            }),
        )
        .unwrap();

    // 1. Role navigates read-only (GET 200) -> page recorded in panel history
    let page1 = format!("http://127.0.0.1:{local_port}/page1");
    let nav1 = bridge
        .navigate_readonly(run_id, &page1, "research_read")
        .await
        .unwrap();
    assert_eq!(nav1.status, 200);
    let view1 = bridge.session_view_for_run(run_id).unwrap();
    assert_eq!(view1.control_mode, BrowserControlMode::RoleBrowsing);
    assert_eq!(view1.pages.len(), 1);
    assert_eq!(view1.pages[0].method, "GET");
    assert_eq!(view1.pages[0].status, 200);

    // 2. Role is strictly prohibited from filling user personal information
    let pii_err = bridge
        .request_or_queue_submit(
            run_id,
            BrowserSubmitRequest {
                url: format!("http://127.0.0.1:{local_port}/form"),
                method: "POST".into(),
                content_type: Some("application/x-www-form-urlencoded".into()),
                body: b"email=linyue@rj.example&company=test".to_vec(),
                purpose: "role_form".into(),
            },
            Some("提交白皮书表单".into()),
            SubmitInitiator::Role,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        pii_err,
        BrowserBridgeError::PersonalInfoBlocked(_)
    ));

    // 3. User takes over -> role browsing MUST pause immediately
    let view_takeover = bridge.takeover_run(run_id).unwrap();
    assert_eq!(view_takeover.control_mode, BrowserControlMode::UserTakeover);
    let paused_err = bridge
        .navigate_readonly(run_id, &page1, "role_while_takeover")
        .await
        .unwrap_err();
    assert_eq!(paused_err, BrowserBridgeError::PausedByUserTakeover);

    // 4. During user takeover, SSRF/file:// restrictions MUST remain active
    assert_eq!(
        bridge
            .user_navigate(run_id, "file:///etc/passwd", "user_file_probe")
            .await
            .unwrap_err(),
        BrowserBridgeError::FileSchemeBlocked
    );
    let ssrf_err = bridge
        .user_navigate(
            run_id,
            "http://169.254.169.254/latest/meta-data/",
            "user_ssrf_probe",
        )
        .await
        .unwrap_err();
    assert!(matches!(
        ssrf_err,
        BrowserBridgeError::Egress(EgressError::BlockedAddress { .. })
    ));

    // User navigates to a second authorized page, then tests Back / Forward / Reload
    let page2 = format!("http://127.0.0.1:{local_port}/page2");
    bridge
        .user_navigate(run_id, &page2, "user_nav_2")
        .await
        .unwrap();
    let v_back = bridge.user_history_nav(run_id, "back", None).await.unwrap();
    assert_eq!(v_back.current_page_index, 0);
    let v_fwd = bridge
        .user_history_nav(run_id, "forward", None)
        .await
        .unwrap();
    assert_eq!(v_fwd.current_page_index, 1);
    let _ = bridge
        .user_history_nav(run_id, "reload", None)
        .await
        .unwrap();

    // 5. Even during UserTakeover AND FullPermission, non-GET submission STILL requires explicit human approval!
    let submit_url = format!("http://127.0.0.1:{local_port}/submit");
    let unapproved_err = bridge
        .submit_non_get(
            run_id,
            BrowserSubmitRequest {
                url: submit_url.clone(),
                method: "POST".into(),
                content_type: Some("application/json".into()),
                body: br#"{"note":"ok"}"#.to_vec(),
                purpose: "takeover_post".into(),
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        unapproved_err,
        BrowserBridgeError::HumanApprovalRequired { .. }
    ));

    let pending = bridge
        .request_or_queue_submit(
            run_id,
            BrowserSubmitRequest {
                url: submit_url.clone(),
                method: "POST".into(),
                content_type: Some("application/json".into()),
                body: br#"{"note":"ok"}"#.to_vec(),
                purpose: "takeover_post".into(),
            },
            Some("提交测试表单".into()),
            SubmitInitiator::UserTakeover,
        )
        .await
        .unwrap();
    assert_eq!(pending.status, SubmitApprovalStatus::Pending);
    assert_eq!(posts.load(Ordering::SeqCst), 0);

    // Allow once -> succeeds once, then second reuse MUST fail
    let (decided, res_opt) = bridge
        .decide_submit_approval(run_id, &pending.approval_id, true, "林悦")
        .await
        .unwrap();
    assert_eq!(decided.status, SubmitApprovalStatus::AllowedOnce);
    assert_eq!(res_opt.unwrap().status, 200);
    assert_eq!(posts.load(Ordering::SeqCst), 1);

    let replay_err = bridge
        .submit_non_get(
            run_id,
            BrowserSubmitRequest {
                url: submit_url,
                method: "POST".into(),
                content_type: Some("application/json".into()),
                body: br#"{"note":"ok"}"#.to_vec(),
                purpose: "takeover_post_replay".into(),
            },
            Some(&pending.approval_id),
        )
        .await
        .unwrap_err();
    assert!(matches!(replay_err, BrowserBridgeError::InvalidApproval(_)));
    assert_eq!(posts.load(Ordering::SeqCst), 1);

    // 6. Hand back to role -> role can browse again, user history nav rejected
    let v_handback = bridge.handback_run(run_id).unwrap();
    assert_eq!(v_handback.control_mode, BrowserControlMode::RoleBrowsing);
    assert_eq!(
        bridge
            .user_history_nav(run_id, "back", None)
            .await
            .unwrap_err(),
        BrowserBridgeError::UserTakeoverRequired
    );
    bridge
        .navigate_readonly(run_id, &page1, "role_resumed")
        .await
        .unwrap();

    // 7. Stop by user -> profile deleted immediately, role blocked, history/blocked retained for replay
    let v_stopped = bridge.stop_run_by_user(run_id, None).unwrap();
    assert_eq!(v_stopped.control_mode, BrowserControlMode::UserStopped);
    assert!(
        !profile_dir.exists(),
        "temporary profile must be deleted on stop"
    );
    assert_eq!(
        bridge
            .navigate_readonly(run_id, &page1, "after_stop")
            .await
            .unwrap_err(),
        BrowserBridgeError::StoppedByUser
    );
    assert!(v_stopped.pages.len() >= 3);
    assert!(!v_stopped.blocked_events.is_empty());

    let replay_view = bridge
        .user_history_nav(run_id, "go", Some(0))
        .await
        .unwrap();
    assert_eq!(replay_view.current_page_index, 0);
}

#[test]
fn p1_50_windows_io_pipes_arg_format_never_uses_tcp_port() {
    let arg = rj_browser_bridge::format_windows_io_pipes_arg(128, 256);
    assert_eq!(arg, "--remote-debugging-io-pipes=128,256");
    assert!(!arg.contains("--remote-debugging-port"));
}

#[cfg(windows)]
#[test]
fn p1_50_windows_inheritable_pipes_are_valid_pipe_handles() {
    let pipes = rj_browser_bridge::service::create_windows_cdp_pipes().unwrap();
    assert!(pipes.child_read_handle > 0);
    assert!(pipes.child_write_handle > 0);
    assert_ne!(pipes.child_read_handle, pipes.child_write_handle);
    let arg = rj_browser_bridge::format_windows_io_pipes_arg(
        pipes.child_read_handle,
        pipes.child_write_handle,
    );
    assert!(arg.starts_with("--remote-debugging-io-pipes="));
}

#[tokio::test]
async fn step37g_real_chrome_cdp_captures_screenshot_and_enforces_takeover_restrictions() {
    let Some((chrome_bin, _chrome_src)) = resolve_test_chromium("step37g_real_chrome_cdp") else {
        return;
    };

    let tmp = tempfile::tempdir().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let posts = Arc::new(AtomicUsize::new(0));
    let local_port = start_local_http_server(Arc::clone(&hits), Arc::clone(&posts)).await;

    let supervisor = Arc::new(LocalRunSupervisor::new());
    let dummy_cmd = dummy_sleep_command();
    let run_id = "run-37g-real-chrome";
    supervisor
        .spawn_supervised(run_id, "task-37g-real", dummy_cmd, None)
        .unwrap();

    struct Cleanup {
        bridge: BrowserBridgeService,
        supervisor: Arc<LocalRunSupervisor>,
        run_id: &'static str,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.supervisor.stop_run(self.run_id);
            self.bridge.cleanup_run(self.run_id);
        }
    }

    let egress = Arc::new(EgressProxyService::new());
    let bridge = BrowserBridgeService::new(egress);
    let _cleanup = Cleanup {
        bridge: bridge.clone(),
        supervisor: supervisor.clone(),
        run_id,
    };
    let policy = testing_policy_allowing_local_port(local_port);
    let profile_dir = bridge
        .prepare_run(
            run_id,
            tmp.path(),
            policy,
            BrowserApprovalMode::FullPermission,
            Some(&supervisor),
        )
        .await
        .unwrap();
    bridge
        .bind_run_context(run_id, "task-37g-real", "r-researcher", "研究员", "hermes")
        .unwrap();

    bridge
        .launch_managed_chromium(run_id, &chrome_bin, &supervisor, true)
        .await
        .unwrap();

    let url = format!("http://127.0.0.1:{local_port}/hello");
    bridge
        .navigate_readonly(run_id, &url, "real_chrome_37g")
        .await
        .unwrap();
    let view = bridge.session_view_for_run(run_id).unwrap();
    assert!(view.cdp_attached);
    assert_eq!(view.pages.len(), 1);
    assert!(
        view.pages[0]
            .snapshot_png_base64
            .as_deref()
            .is_some_and(|b64| b64.len() > 100),
        "real Chrome must capture non-empty PNG screenshot for live panel and ended replay"
    );

    // Takeover -> reload works, role navigation paused, unapproved POST & file:// remain blocked
    bridge.takeover_run(run_id).unwrap();
    assert_eq!(
        bridge
            .navigate_readonly(run_id, &url, "paused")
            .await
            .unwrap_err(),
        BrowserBridgeError::PausedByUserTakeover
    );
    let reloaded = bridge
        .user_history_nav(run_id, "reload", None)
        .await
        .unwrap();
    assert!(reloaded.pages[0].snapshot_png_base64.is_some());
    assert_eq!(
        bridge
            .user_navigate(run_id, "file:///etc/hosts", "takeover_file_probe")
            .await
            .unwrap_err(),
        BrowserBridgeError::FileSchemeBlocked
    );

    // Stop -> closes Chrome & deletes profile, retains snapshot for replay
    let stopped = bridge.stop_run_by_user(run_id, Some(&supervisor)).unwrap();
    assert_eq!(stopped.control_mode, BrowserControlMode::UserStopped);
    assert!(!profile_dir.exists());
    assert!(stopped.pages[0].snapshot_png_base64.is_some());
}
