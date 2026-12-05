use bytes::Bytes;
use futures_util::StreamExt;
use http::StatusCode;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rj_model_broker::{
    classify_upstream_error, ModelBroker, ModelBrokerService, RequestKind, RunRegistration,
    TerminationReason, UpstreamAuth, UpstreamErrorClass, WireProtocol,
};
use std::collections::BTreeSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Notify};

fn base_registration(
    run_id: &str,
    protocol: WireProtocol,
    upstream_base_url: String,
    require_first_turn_gate: bool,
) -> RunRegistration {
    let mut allowed = BTreeSet::new();
    allowed.insert("rj-coding-default".to_string());
    allowed.insert("ark-code-latest".to_string());
    RunRegistration {
        run_id: run_id.to_string(),
        user_id: "user-1".to_string(),
        project_id: "proj-1".to_string(),
        mode: "development".to_string(),
        protocol,
        catalog_model_id: "rj-coding-default".to_string(),
        allowed_aliases: allowed,
        upstream_model: "ark-code-latest".to_string(),
        upstream_base_url,
        broker_run_secret: format!("hop1-secret-{run_id}"),
        upstream_auth: UpstreamAuth::Bearer("hop2-upstream-secret-xyz".to_string()),
        require_first_turn_gate,
        budget_token_limit: None,
    }
}

async fn start_mock_upstream<F, Fut>(handler: F) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<
            Output = Response<http_body_util::combinators::BoxBody<Bytes, Infallible>>,
        > + Send
        + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let io = TokioIo::new(stream);
            let h = handler.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let h = h.clone();
                    async move { Ok::<_, Infallible>(h(req).await) }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });
    (addr, handle)
}

#[test]
fn six_error_classes_mapping() {
    assert_eq!(
        classify_upstream_error(401, "unauthorized"),
        UpstreamErrorClass::AuthRevoked
    );
    assert_eq!(
        classify_upstream_error(404, "UnsupportedModel"),
        UpstreamErrorClass::ModelRevoked
    );
    assert_eq!(
        classify_upstream_error(402, "insufficient_balance"),
        UpstreamErrorClass::BudgetExceeded
    );
    assert_eq!(
        classify_upstream_error(429, "rate limit exceeded"),
        UpstreamErrorClass::RateLimited
    );
    assert_eq!(
        classify_upstream_error(400, "invalid parameter"),
        UpstreamErrorClass::ProtocolIncompatible
    );
    assert_eq!(
        classify_upstream_error(502, "bad gateway"),
        UpstreamErrorClass::UpstreamError
    );
}

#[tokio::test]
async fn host_origin_auth_tampering_and_two_hop_tokens() {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = upstream_hits.clone();
    let (up_addr, up_task) = start_mock_upstream(move |req| {
        let hits = hits_clone.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            let auth = req
                .headers()
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert_eq!(auth, "Bearer hop2-upstream-secret-xyz");
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(val["model"], "ark-code-latest");

            let resp = serde_json::json!({
                "id": "resp_1",
                "model": "auto",
                "usage": {
                    "input_tokens": 12,
                    "output_tokens": 8,
                    "total_tokens": 20
                },
                "output_text": "ok"
            });
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(serde_json::to_vec(&resp).unwrap())).boxed())
                .unwrap()
        }
    })
    .await;

    let broker = ModelBrokerService::new();
    broker
        .register_run(base_registration(
            "run-sec",
            WireProtocol::OpenAiResponses,
            format!("http://127.0.0.1:{}", up_addr.port()),
            false,
        ))
        .unwrap();

    let server = broker.start_loopback_server().await.unwrap();
    let port = server.local_addr().port();

    // 1. Reject non-literal Host header (localhost instead of 127.0.0.1:<port>)
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let bad_host = client
        .post(format!("http://localhost:{port}/responses"))
        .bearer_auth("hop1-secret-run-sec")
        .json(&serde_json::json!({"model": "rj-coding-default", "input": "hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

    // 2. Reject Origin header
    let bad_origin = client
        .post(format!("{}/responses", server.base_url()))
        .header("Origin", "https://evil.example")
        .bearer_auth("hop1-secret-run-sec")
        .json(&serde_json::json!({"model": "rj-coding-default", "input": "hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    // 3. Reject missing/invalid first-hop secret
    let unauth = client
        .post(format!("{}/responses", server.base_url()))
        .bearer_auth("wrong-secret")
        .json(&serde_json::json!({"model": "rj-coding-default", "input": "hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 4. Reject model tampering
    let tamper = client
        .post(format!("{}/responses", server.base_url()))
        .bearer_auth("hop1-secret-run-sec")
        .json(&serde_json::json!({"model": "gpt-4o-hijack", "input": "hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(tamper.status(), StatusCode::FORBIDDEN);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // 5. Valid primary + auxiliary request
    let ok = client
        .post(format!("{}/responses", server.base_url()))
        .bearer_auth("hop1-secret-run-sec")
        .json(&serde_json::json!({"model": "rj-coding-default", "input": "hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    let aux = client
        .post(format!("{}/responses", server.base_url()))
        .bearer_auth("hop1-secret-run-sec")
        .header("x-rj-request-kind", "auxiliary")
        .json(&serde_json::json!({"model": "rj-coding-default", "input": "summarize"}))
        .send()
        .await
        .unwrap();
    assert_eq!(aux.status(), StatusCode::OK);

    let records = broker.records_for_run("run-sec");
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].http_status, Some(403));
    assert_eq!(
        records[0].error_class,
        Some(UpstreamErrorClass::ProtocolIncompatible)
    );
    assert_eq!(records[1].request_kind, RequestKind::Primary);
    assert_eq!(records[1].request_alias, "rj-coding-default");
    assert_eq!(records[1].upstream_model.as_deref(), Some("auto"));
    assert!(records[1].upstream_model_undisclosed);
    assert_eq!(records[2].request_kind, RequestKind::Auxiliary);

    let total = broker.total_usage_for_run("run-sec").unwrap();
    assert_eq!(total.total_tokens, 40);

    server.shutdown();
    up_task.abort();
}

#[tokio::test]
async fn first_turn_gate_g4_and_revocation_g2_and_cancellation_propagation() {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let upstream_dropped = Arc::new(Notify::new());
    let hits_clone = upstream_hits.clone();
    let dropped_clone = upstream_dropped.clone();

    let (up_addr, up_task) = start_mock_upstream(move |_req| {
        let hits = hits_clone.clone();
        let dropped = dropped_clone.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(4);
            tokio::spawn(async move {
                struct DropNotify(Arc<Notify>);
                impl Drop for DropNotify {
                    fn drop(&mut self) {
                        self.0.notify_one();
                    }
                }
                let _guard = DropNotify(dropped);
                let _ = tx
                    .send(Ok(Bytes::from(
                        "data: {\"model\":\"auto\",\"choices\":[]}\n\n",
                    )))
                    .await;
                // Hold stream open until cancelled/dropped by broker
                tokio::select! {
                    _ = tx.closed() => {},
                    _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {},
                }
            });
            let stream = tokio_stream_from_mpsc(rx);
            let body = http_body_util::StreamBody::new(
                stream.map(|res| res.map(hyper::body::Frame::data)),
            );
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .body(http_body_util::combinators::BoxBody::new(body))
                .unwrap()
        }
    })
    .await;

    let broker = ModelBrokerService::new();
    broker
        .register_run(base_registration(
            "run-g24",
            WireProtocol::OpenAiChatCompletions,
            format!("http://127.0.0.1:{}", up_addr.port()),
            true, // G-4 gate enabled
        ))
        .unwrap();
    let server = broker.start_loopback_server().await.unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. G-4 blocks before release_first_turn
    assert!(!broker.is_first_turn_released("run-g24"));
    let blocked = client
        .post(format!("{}/v1/chat/completions", server.base_url()))
        .bearer_auth("hop1-secret-run-g24")
        .json(&serde_json::json!({"model": "rj-coding-default", "messages": [], "stream": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // 2. Release G-4 and start streaming request, then cancel_run
    broker.release_first_turn("run-g24").unwrap();
    assert!(broker.is_first_turn_released("run-g24"));

    let mut resp = client
        .post(format!("{}/v1/chat/completions", server.base_url()))
        .bearer_auth("hop1-secret-run-g24")
        .json(&serde_json::json!({"model": "rj-coding-default", "messages": [], "stream": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let first_chunk = resp.chunk().await.unwrap();
    assert!(first_chunk.is_some());

    // Cancel run and verify upstream connection is dropped (propagated)
    broker.cancel_run("run-g24").unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        upstream_dropped.notified(),
    )
    .await
    .expect("upstream stream should be dropped upon cancel_run");

    // Allow background task to record LocalStop
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // 3. G-2 rejects new inference (primary & auxiliary) after cancellation
    let post_cancel = client
        .post(format!("{}/v1/chat/completions", server.base_url()))
        .bearer_auth("hop1-secret-run-g24")
        .header("x-rj-request-kind", "auxiliary")
        .json(&serde_json::json!({"model": "rj-coding-default", "messages": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(post_cancel.status(), StatusCode::FORBIDDEN);

    let records = broker.records_for_run("run-g24");
    assert_eq!(records[0].termination, TerminationReason::DeniedNotReleased);
    assert_eq!(records[1].termination, TerminationReason::LocalStop);
    assert_eq!(
        records[2].termination,
        TerminationReason::DeniedAfterRevocation
    );

    server.shutdown();
    up_task.abort();
}

fn tokio_stream_from_mpsc(
    rx: mpsc::Receiver<Result<Bytes, Infallible>>,
) -> impl futures_util::Stream<Item = Result<Bytes, Infallible>> {
    futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    })
}

fn load_volcengine_env_if_present() -> Option<(String, String, String)> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let env_path = manifest_dir.join("../../.env.model.key");
    let content = std::fs::read_to_string(env_path).ok()?;
    let mut api_key = None;
    let mut url1 = None;
    let mut url2 = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            match k.trim() {
                "API_KEY" => api_key = Some(val),
                "URL1" => url1 = Some(val),
                "URL2" => url2 = Some(val),
                _ => {}
            }
        }
    }
    Some((api_key?, url1?, url2?))
}

#[tokio::test]
async fn real_volcengine_calls_via_model_broker() {
    let Some((api_key, url1, url2)) = load_volcengine_env_if_present() else {
        eprintln!("skipping real_volcengine_calls_via_model_broker: .env.model.key not present");
        return;
    };

    let broker = ModelBrokerService::new();
    let server = broker.start_loopback_server().await.unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. OpenAI Responses via URL2 (Codex wire_api="responses")
    let mut reg_resp = base_registration(
        "volc-responses",
        WireProtocol::OpenAiResponses,
        url2.clone(),
        false,
    );
    reg_resp.upstream_auth = UpstreamAuth::Bearer(api_key.clone());
    broker.register_run(reg_resp).unwrap();

    let resp = client
        .post(format!("{}/responses", server.base_url()))
        .bearer_auth("hop1-secret-volc-responses")
        .json(&serde_json::json!({
            "model": "rj-coding-default",
            "input": [{"role": "user", "content": [{"type": "input_text", "text": "Reply with exactly: RJ_OK"}]}]
        }))
        .send()
        .await
        .unwrap();
    let resp_status = resp.status();
    let resp_text = resp.text().await.unwrap();
    assert_eq!(
        resp_status,
        StatusCode::OK,
        "Responses API failed: {resp_text}"
    );
    let rec_resp = broker.records_for_run("volc-responses");
    assert_eq!(rec_resp.len(), 1);
    assert_eq!(rec_resp[0].termination, TerminationReason::Completed);
    assert!(rec_resp[0].usage.total_tokens > 0);
    assert_eq!(rec_resp[0].request_alias, "rj-coding-default");

    // 2. OpenAI Chat Completions via URL2
    let mut reg_chat = base_registration(
        "volc-chat",
        WireProtocol::OpenAiChatCompletions,
        url2.clone(),
        false,
    );
    reg_chat.upstream_auth = UpstreamAuth::Bearer(api_key.clone());
    broker.register_run(reg_chat).unwrap();

    let chat = client
        .post(format!("{}/chat/completions", server.base_url()))
        .bearer_auth("hop1-secret-volc-chat")
        .json(&serde_json::json!({
            "model": "rj-coding-default",
            "messages": [{"role": "user", "content": "Reply with exactly: RJ_CHAT_OK"}],
            "max_tokens": 32
        }))
        .send()
        .await
        .unwrap();
    let chat_status = chat.status();
    let chat_text = chat.text().await.unwrap();
    assert_eq!(
        chat_status,
        StatusCode::OK,
        "Chat Completions failed: {chat_text}"
    );
    let rec_chat = broker.records_for_run("volc-chat");
    assert_eq!(rec_chat.len(), 1);
    assert_eq!(rec_chat[0].termination, TerminationReason::Completed);
    assert!(rec_chat[0].usage.total_tokens > 0);

    // 3. Anthropic Messages via URL1
    let mut reg_anth = base_registration(
        "volc-anthropic",
        WireProtocol::AnthropicMessages,
        url1,
        false,
    );
    reg_anth.upstream_auth = UpstreamAuth::AnthropicApiKey(api_key.clone());
    broker.register_run(reg_anth).unwrap();

    let anth = client
        .post(format!("{}/v1/messages", server.base_url()))
        .header("x-api-key", "hop1-secret-volc-anthropic")
        .header("anthropic-version", "2023-06-01")
        .json(&serde_json::json!({
            "model": "rj-coding-default",
            "max_tokens": 32,
            "messages": [{"role": "user", "content": "Reply with exactly: RJ_ANTH_OK"}]
        }))
        .send()
        .await
        .unwrap();
    let anth_status = anth.status();
    let anth_text = anth.text().await.unwrap();
    assert_eq!(
        anth_status,
        StatusCode::OK,
        "Anthropic Messages failed: {anth_text}"
    );
    let rec_anth = broker.records_for_run("volc-anthropic");
    assert_eq!(rec_anth.len(), 1);
    assert_eq!(rec_anth[0].termination, TerminationReason::Completed);
    assert!(rec_anth[0].usage.total_tokens > 0);

    // 4. Real Volcengine 404 invalid model -> ModelRevoked
    let mut reg_404 =
        base_registration("volc-404", WireProtocol::OpenAiChatCompletions, url2, false);
    reg_404.upstream_model = "nonexistent-model-rj-test".to_string();
    reg_404.upstream_auth = UpstreamAuth::Bearer(api_key);
    broker.register_run(reg_404).unwrap();

    let err_resp = client
        .post(format!("{}/chat/completions", server.base_url()))
        .bearer_auth("hop1-secret-volc-404")
        .json(&serde_json::json!({
            "model": "rj-coding-default",
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert!(!err_resp.status().is_success());
    let rec_404 = broker.records_for_run("volc-404");
    assert_eq!(rec_404.len(), 1);
    assert!(matches!(
        rec_404[0].termination,
        TerminationReason::UpstreamError(UpstreamErrorClass::ModelRevoked)
    ));

    server.shutdown();
}

#[tokio::test]
async fn client_disconnected_and_upstream_unknown_records() {
    // 1. ClientDisconnected: client drops streaming response early
    let upstream_dropped = Arc::new(Notify::new());
    let dropped_clone = upstream_dropped.clone();
    let (up_addr, up_task) = start_mock_upstream(move |_req| {
        let dropped = dropped_clone.clone();
        async move {
            let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(4);
            tokio::spawn(async move {
                struct DropNotify(Arc<Notify>);
                impl Drop for DropNotify {
                    fn drop(&mut self) {
                        self.0.notify_one();
                    }
                }
                let _guard = DropNotify(dropped);
                let _ = tx
                    .send(Ok(Bytes::from(
                        "data: {\"model\":\"auto\",\"choices\":[]}\n\n",
                    )))
                    .await;
                tokio::select! {
                    _ = tx.closed() => {},
                    _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {},
                }
            });
            let stream = tokio_stream_from_mpsc(rx);
            let body = http_body_util::StreamBody::new(
                stream.map(|res| res.map(hyper::body::Frame::data)),
            );
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .body(http_body_util::combinators::BoxBody::new(body))
                .unwrap()
        }
    })
    .await;

    let broker = ModelBrokerService::new();
    broker
        .register_run(base_registration(
            "run-disc",
            WireProtocol::OpenAiChatCompletions,
            format!("http://127.0.0.1:{}", up_addr.port()),
            false,
        ))
        .unwrap();
    let server = broker.start_loopback_server().await.unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let mut resp = client
        .post(format!("{}/chat/completions", server.base_url()))
        .bearer_auth("hop1-secret-run-disc")
        .json(&serde_json::json!({"model": "rj-coding-default", "messages": [], "stream": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.chunk().await.unwrap();
    drop(resp);

    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        upstream_dropped.notified(),
    )
    .await
    .expect("upstream should close when client disconnects");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let rec_disc = broker.records_for_run("run-disc");
    assert_eq!(rec_disc.len(), 1);
    assert_eq!(
        rec_disc[0].termination,
        TerminationReason::ClientDisconnected
    );

    // 2. UpstreamUnknown: unreachable upstream port
    broker
        .register_run(base_registration(
            "run-unknown",
            WireProtocol::OpenAiChatCompletions,
            "http://127.0.0.1:1".to_string(),
            false,
        ))
        .unwrap();
    let err = client
        .post(format!("{}/chat/completions", server.base_url()))
        .bearer_auth("hop1-secret-run-unknown")
        .json(&serde_json::json!({"model": "rj-coding-default", "messages": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(err.status(), StatusCode::BAD_GATEWAY);
    let rec_unknown = broker.records_for_run("run-unknown");
    assert_eq!(rec_unknown.len(), 1);
    assert_eq!(
        rec_unknown[0].termination,
        TerminationReason::UpstreamUnknown
    );

    server.shutdown();
    up_task.abort();
}

#[tokio::test]
async fn broker_whitelists_outbound_headers_and_strips_codex_metadata() {
    let seen_headers = Arc::new(std::sync::Mutex::new(Vec::<Vec<(String, String)>>::new()));
    let seen_headers_c = seen_headers.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    let up_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen_c = seen_headers_c.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let seen_inner = seen_c.clone();
                    async move {
                        let hdrs: Vec<(String, String)> = req
                            .headers()
                            .iter()
                            .map(|(k, v)| {
                                (
                                    k.as_str().to_ascii_lowercase(),
                                    v.to_str().unwrap_or("").to_string(),
                                )
                            })
                            .collect();
                        seen_inner.lock().unwrap().push(hdrs);
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(
                                    r#"{"id":"r1","model":"ark-code-latest","usage":{"input_tokens":1,"output_tokens":1}}"#,
                                )))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let broker = Arc::new(ModelBrokerService::new());
    broker
        .register_run(base_registration(
            "run-hdr",
            WireProtocol::OpenAiResponses,
            format!("http://127.0.0.1:{}", up_addr.port()),
            false,
        ))
        .unwrap();
    let server = broker.clone().start_loopback_server().await.unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let resp = client
        .post(format!("{}/responses", server.base_url()))
        .bearer_auth("hop1-secret-run-hdr")
        .header("x-codex-turn-metadata", r#"{"installation_id":"inst-1"}"#)
        .header("x-codex-installation-id", "inst-1")
        .header("x-codex-window-id", "win-1")
        .header("x-openai-subagent", "1")
        .header("anthropic-version", "2023-06-01")
        .json(&serde_json::json!({"model": "rj-coding-default", "input": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let captured = seen_headers.lock().unwrap();
    assert_eq!(captured.len(), 1);
    let names: Vec<&str> = captured[0].iter().map(|(k, _)| k.as_str()).collect();
    for forbidden in [
        "x-codex-turn-metadata",
        "x-codex-installation-id",
        "x-codex-window-id",
        "x-openai-subagent",
    ] {
        assert!(
            !names.contains(&forbidden),
            "forbidden header {forbidden} must not be forwarded upstream (P2-35)"
        );
    }
    assert!(names.contains(&"anthropic-version"));

    server.shutdown();
    up_task.abort();
}

#[tokio::test]
async fn p1_26_model_binding_changed_maps_to_model_revoked_and_blocks_retries() {
    assert_eq!(
        classify_upstream_error(
            409,
            r#"{"detail":"model_binding_changed: run bound to volcengine/ark-code-latest"}"#
        ),
        UpstreamErrorClass::ModelRevoked
    );

    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = upstream_hits.clone();
    let (up_addr, up_task) = start_mock_upstream(move |_req| {
        let hits = hits_clone.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::CONFLICT)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(
                    Full::new(Bytes::from_static(
                        br#"{"detail":"model_binding_changed: run bound to volcengine/ark-code-latest"}"#,
                    ))
                    .boxed(),
                )
                .unwrap()
        }
    })
    .await;

    let broker = Arc::new(ModelBrokerService::new());
    broker
        .register_run(base_registration(
            "run-p126",
            WireProtocol::OpenAiChatCompletions,
            format!("http://127.0.0.1:{}", up_addr.port()),
            false,
        ))
        .unwrap();
    let server = broker.clone().start_loopback_server().await.unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let first = client
        .post(format!("{}/chat/completions", server.base_url()))
        .bearer_auth("hop1-secret-run-p126")
        .json(&serde_json::json!({"model": "rj-coding-default", "messages": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::CONFLICT);
    assert!(broker.has_model_revoked("run-p126"));
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // Retry must be blocked locally by broker without hitting upstream again.
    let second = client
        .post(format!("{}/chat/completions", server.base_url()))
        .bearer_auth("hop1-secret-run-p126")
        .json(&serde_json::json!({"model": "rj-coding-default", "messages": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::FORBIDDEN);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    server.shutdown();
    up_task.abort();
}
