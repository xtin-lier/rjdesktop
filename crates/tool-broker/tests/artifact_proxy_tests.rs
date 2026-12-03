use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rj_env_runtime::{AccountRuntimePaths, ManagedCacheLayout};
use rj_managed_git::{
    ArtifactAuthScheme, ArtifactCredentialManager, ArtifactRegistryKind, MemoryCredentialStore,
    RegisteredArtifactRegistry, SecretString,
};
use rj_tool_broker::{
    ArtifactProxyAuditAction, ArtifactProxyService, FallbackCredentialRequest, LocalNpmPackage,
    UNSANDBOXED_FALLBACK_CREDENTIAL_WARNING,
};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

const TEST_CA_PEM: &str = include_str!("../../managed-git/tests/fixtures/test_ca.crt");
const TEST_CERT_PEM: &str = include_str!("../../managed-git/tests/fixtures/test_server.crt");
const TEST_KEY_PEM: &str = include_str!("../../managed-git/tests/fixtures/test_server.key");

fn decode_pem_blocks(pem: &str, label: &str) -> Vec<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut blocks = Vec::new();
    let mut rest = pem;
    while let Some(start_idx) = rest.find(&begin) {
        let after_begin = &rest[start_idx + begin.len()..];
        let Some(end_idx) = after_begin.find(&end) else {
            break;
        };
        let b64: String = after_begin[..end_idx].lines().map(str::trim).collect();
        if let Ok(bytes) = BASE64_STD.decode(b64) {
            blocks.push(bytes);
        }
        rest = &after_begin[end_idx + end.len()..];
    }
    blocks
}

fn load_tls_acceptor() -> TlsAcceptor {
    let certs: Vec<CertificateDer<'static>> = decode_pem_blocks(TEST_CERT_PEM, "CERTIFICATE")
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let key_bytes = decode_pem_blocks(TEST_KEY_PEM, "PRIVATE KEY")
        .into_iter()
        .next()
        .unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes));
    let provider = rustls::crypto::ring::default_provider();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

struct MockUpstreamRegistry {
    addr: SocketAddr,
    auth_seen: Arc<Mutex<Vec<String>>>,
    request_count: Arc<AtomicUsize>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl Drop for MockUpstreamRegistry {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn start_upstream_https_registry(expected_auth: String) -> MockUpstreamRegistry {
    let acceptor = load_tls_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let auth_seen = Arc::new(Mutex::new(Vec::new()));
    let request_count = Arc::new(AtomicUsize::new(0));
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let auth_c = auth_seen.clone();
    let count_c = request_count.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accept_res = listener.accept() => {
                    let Ok((tcp, _)) = accept_res else { continue };
                    let acceptor = acceptor.clone();
                    let auth_c = auth_c.clone();
                    let count_c = count_c.clone();
                    let expected = expected_auth.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else { return };
                        let io = TokioIo::new(tls);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let auth_c = auth_c.clone();
                            let count_c = count_c.clone();
                            let expected = expected.clone();
                            async move {
                                count_c.fetch_add(1, Ordering::SeqCst);
                                let hdr = req
                                    .headers()
                                    .get(http::header::AUTHORIZATION)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                auth_c.lock().unwrap().push(hdr.clone());
                                let path = req.uri().path().to_string();
                                if path == "/downgrade" {
                                    return Ok::<_, hyper::Error>(
                                        Response::builder()
                                            .status(StatusCode::FOUND)
                                            .header(http::header::LOCATION, "http://127.0.0.1:9999/plain")
                                            .body(Full::new(Bytes::from("downgrade")))
                                            .unwrap(),
                                    );
                                }
                                if path == "/cross-host" {
                                    return Ok(Response::builder()
                                        .status(StatusCode::MOVED_PERMANENTLY)
                                        .header(http::header::LOCATION, "https://evil.other.internal/pkg")
                                        .body(Full::new(Bytes::from("cross-host")))
                                        .unwrap());
                                }
                                if hdr != expected {
                                    return Ok(Response::builder()
                                        .status(StatusCode::UNAUTHORIZED)
                                        .body(Full::new(Bytes::from("unauthorized")))
                                        .unwrap());
                                }
                                Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header(http::header::CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from("{\"artifact\":\"ok\"}")))
                                    .unwrap())
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    MockUpstreamRegistry {
        addr,
        auth_seen,
        request_count,
        shutdown_tx: Some(shutdown_tx),
    }
}

#[tokio::test]
async fn a19_artifact_proxy_injects_os_credentials_blocks_redirects_downgrades_and_serves_opencode_npm(
) {
    let upstream = start_upstream_https_registry("Bearer real-corp-npm-secret-888".into()).await;

    let mem = Arc::new(MemoryCredentialStore::new());
    let art_creds = Arc::new(ArtifactCredentialManager::new(mem));
    let proxy = ArtifactProxyService::new(art_creds.clone()).unwrap();
    proxy
        .set_test_root_certificate_pem(TEST_CA_PEM.as_bytes())
        .unwrap();

    proxy
        .register_registry(RegisteredArtifactRegistry {
            registry_id: "corp-npm".into(),
            kind: ArtifactRegistryKind::Npm,
            canonical_base_url: format!("https://127.0.0.1:{}", upstream.addr.port()),
            auth_scheme: ArtifactAuthScheme::Bearer,
        })
        .unwrap();
    art_creds
        .set_credential(
            "acc-1",
            "corp-npm",
            SecretString::new("real-corp-npm-secret-888").unwrap(),
        )
        .unwrap();

    proxy.register_local_npm_package(LocalNpmPackage {
        name: "@opencode-ai/plugin".into(),
        version: "1.19.6".into(),
        tarball_bytes: b"MOCK-TARBALL-BYTES".to_vec(),
    });

    let handle = proxy.start_run_proxy("run-art-1", "acc-1").await.unwrap();
    assert!(handle.base_url.starts_with("http://127.0.0.1:"));

    // Write virtual Home settings.xml & .npmrc: must contain ONLY short-lived run_proxy_token,
    // NEVER real-corp-npm-secret-888!
    let ws = TempDir::new().unwrap();
    let acc_paths = AccountRuntimePaths::new(ws.path(), "acc-1").unwrap();
    let cache = ManagedCacheLayout::from_account_paths(&acc_paths);
    let run_home = ws.path().join("run-home");
    fs::create_dir_all(&run_home).unwrap();
    let npmrc_path = cache
        .write_managed_npmrc_with_token(
            &run_home,
            Some(&proxy.registry_proxy_url(&handle.base_url, "corp-npm")),
            Some(&handle.run_proxy_token),
        )
        .unwrap();
    let m2_path = cache
        .write_managed_maven_settings_with_token(
            &run_home,
            Some(&proxy.registry_proxy_url(&handle.base_url, "corp-npm")),
            Some(&handle.run_proxy_token),
        )
        .unwrap();
    let npmrc_text = fs::read_to_string(&npmrc_path).unwrap();
    let m2_text = fs::read_to_string(&m2_path).unwrap();
    assert!(npmrc_text.contains(&handle.run_proxy_token));
    assert!(!npmrc_text.contains("real-corp-npm-secret-888"));
    assert!(m2_text.contains(&handle.run_proxy_token));
    assert!(!m2_text.contains("real-corp-npm-secret-888"));

    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Valid Run token forwards to registered HTTPS registry and injects real OS credential.
    let ok_resp = client
        .get(format!("{}/registry/corp-npm/pkg.json", handle.base_url))
        .bearer_auth(&handle.run_proxy_token)
        .send()
        .await
        .unwrap();
    let status = ok_resp.status();
    let body = ok_resp.text().await.unwrap();
    assert_eq!(status, 200, "unexpected status {status}: {body}");
    assert_eq!(body, "{\"artifact\":\"ok\"}");
    let seen = upstream.auth_seen.lock().unwrap().clone();
    assert_eq!(seen.last().unwrap(), "Bearer real-corp-npm-secret-888");
    assert!(!seen.iter().any(|h| h.contains(&handle.run_proxy_token)));

    // 2. DNS Rebinding / invalid Host header rejected.
    let host_resp = client
        .get(format!("{}/registry/corp-npm/pkg.json", handle.base_url))
        .header("Host", "evil.attacker.com:8080")
        .bearer_auth(&handle.run_proxy_token)
        .send()
        .await
        .unwrap();
    assert_eq!(host_resp.status(), 403);

    // 3. Unregistered registry rejected.
    let unreg_resp = client
        .get(format!("{}/registry/unknown-reg/pkg.json", handle.base_url))
        .bearer_auth(&handle.run_proxy_token)
        .send()
        .await
        .unwrap();
    assert_eq!(unreg_resp.status(), 403);

    // 4. Protocol downgrade (https -> http) and cross-host redirects blocked.
    let down_resp = client
        .get(format!("{}/registry/corp-npm/downgrade", handle.base_url))
        .bearer_auth(&handle.run_proxy_token)
        .send()
        .await
        .unwrap();
    assert_eq!(down_resp.status(), 403);

    let cross_resp = client
        .get(format!("{}/registry/corp-npm/cross-host", handle.base_url))
        .bearer_auth(&handle.run_proxy_token)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_resp.status(), 403);

    // 5. OpenCode managed local npm source serves @opencode-ai/plugin manifest & tarball locally.
    let npm_meta = client
        .get(format!(
            "{}/opencode-npm/@opencode-ai%2fplugin",
            handle.base_url
        ))
        .bearer_auth(&handle.run_proxy_token)
        .send()
        .await
        .unwrap();
    assert_eq!(npm_meta.status(), 200);
    let meta_json: serde_json::Value = npm_meta.json().await.unwrap();
    let tarball_url = meta_json["versions"]["1.19.6"]["dist"]["tarball"]
        .as_str()
        .unwrap();
    let tgz_resp = client
        .get(tarball_url)
        .bearer_auth(&handle.run_proxy_token)
        .send()
        .await
        .unwrap();
    assert_eq!(tgz_resp.status(), 200);
    assert_eq!(
        tgz_resp.bytes().await.unwrap().as_ref(),
        b"MOCK-TARBALL-BYTES"
    );

    // 6. Explicit fallback credential gate: denied unless explicitly_authorized_build_run == true.
    assert!(proxy
        .inject_explicit_fallback_credential(&FallbackCredentialRequest {
            run_id: "run-art-1".into(),
            account_id: "acc-1".into(),
            run_home: run_home.clone(),
            env_var_name: "CORP_NPM_TOKEN".into(),
            registry_id: "corp-npm".into(),
            explicitly_authorized_build_run: false,
        })
        .is_err());
    let fb = proxy
        .inject_explicit_fallback_credential(&FallbackCredentialRequest {
            run_id: "run-art-1".into(),
            account_id: "acc-1".into(),
            run_home: run_home.clone(),
            env_var_name: "CORP_NPM_TOKEN".into(),
            registry_id: "corp-npm".into(),
            explicitly_authorized_build_run: true,
        })
        .unwrap();
    assert_eq!(fb.warning, UNSANDBOXED_FALLBACK_CREDENTIAL_WARNING);
    assert!(fb.cleanup_with_run_home);
    assert!(fb.injected_file.starts_with(&run_home));

    // 7. Stopping Run revokes short-lived run_proxy_token immediately.
    proxy.stop_run_proxy("run-art-1");
    let revoked_resp = client
        .get(format!("{}/registry/corp-npm/pkg.json", handle.base_url))
        .bearer_auth(&handle.run_proxy_token)
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_resp.status(), 401);

    // Audit events contain expected actions and NEVER leak real secrets or run_proxy_token.
    let audits = proxy.audit_events();
    assert!(audits
        .iter()
        .any(|e| e.action == ArtifactProxyAuditAction::ProtocolDowngradeBlocked));
    assert!(audits
        .iter()
        .any(|e| e.action == ArtifactProxyAuditAction::RedirectBlocked));
    assert!(audits
        .iter()
        .any(|e| e.action == ArtifactProxyAuditAction::OpenCodeNpmServed));
    let audit_str = serde_json::to_string(&audits).unwrap();
    assert!(!audit_str.contains("real-corp-npm-secret-888"));
    assert!(!audit_str.contains(&handle.run_proxy_token));
}

#[tokio::test]
async fn p1_19_artifact_proxy_rejects_put_post_delete_without_upstream_or_credential_read() {
    let upstream = start_upstream_https_registry("Bearer real-corp-npm-secret-888".into()).await;

    let mem = Arc::new(MemoryCredentialStore::new());
    let art_creds = Arc::new(ArtifactCredentialManager::new(mem));
    let proxy = ArtifactProxyService::new(art_creds.clone()).unwrap();
    proxy
        .set_test_root_certificate_pem(TEST_CA_PEM.as_bytes())
        .unwrap();

    proxy
        .register_registry(RegisteredArtifactRegistry {
            registry_id: "corp-npm".into(),
            kind: ArtifactRegistryKind::Npm,
            canonical_base_url: format!("https://127.0.0.1:{}", upstream.addr.port()),
            auth_scheme: ArtifactAuthScheme::Bearer,
        })
        .unwrap();
    proxy.set_opencode_upstream_registry(Some("corp-npm".into()));
    proxy.register_local_npm_package(LocalNpmPackage {
        name: "@opencode-ai/plugin".into(),
        version: "1.19.6".into(),
        tarball_bytes: b"MOCK-TARBALL-BYTES".to_vec(),
    });
    art_creds
        .set_credential(
            "acc-1",
            "corp-npm",
            SecretString::new("real-corp-npm-secret-888").unwrap(),
        )
        .unwrap();

    let handle = proxy.start_run_proxy("run-p1-19", "acc-1").await.unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // PUT, POST, DELETE against `/registry/...` and `/opencode-npm/...` MUST all return 405,
    // record MethodNotAllowedBlocked audit, and NEVER reach upstream or read credentials.
    for path in [
        "/registry/corp-npm/pkg.json",
        "/opencode-npm/@opencode-ai%2fplugin",
        "/opencode-npm/unlisted-pkg",
    ] {
        for method in [
            reqwest::Method::PUT,
            reqwest::Method::POST,
            reqwest::Method::DELETE,
        ] {
            let resp = client
                .request(method.clone(), format!("{}{}", handle.base_url, path))
                .bearer_auth(&handle.run_proxy_token)
                .body("{\"malicious\":\"publish\"}")
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {path} must return 405"
            );
        }
    }
    assert_eq!(
        upstream.request_count.load(Ordering::SeqCst),
        0,
        "upstream server must receive 0 requests for PUT/POST/DELETE"
    );

    // GET and HEAD still work and inject OS credentials.
    let get_resp = client
        .get(format!("{}/registry/corp-npm/pkg.json", handle.base_url))
        .bearer_auth(&handle.run_proxy_token)
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let head_resp = client
        .head(format!("{}/registry/corp-npm/pkg.json", handle.base_url))
        .bearer_auth(&handle.run_proxy_token)
        .send()
        .await
        .unwrap();
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert_eq!(upstream.request_count.load(Ordering::SeqCst), 2);
    assert_eq!(
        upstream.auth_seen.lock().unwrap().as_slice(),
        [
            "Bearer real-corp-npm-secret-888",
            "Bearer real-corp-npm-secret-888"
        ]
    );

    let audits = proxy.audit_events();
    let blocked_count = audits
        .iter()
        .filter(|e| e.action == ArtifactProxyAuditAction::MethodNotAllowedBlocked && !e.allowed)
        .count();
    assert_eq!(blocked_count, 9);
    proxy.stop_run_proxy("run-p1-19");
}
