use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use bytes::Bytes;
use chrono::Utc;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rj_approval::{
    ApprovalCliEngine, ApprovalMode, ApprovalService, EffectiveCapabilityProfile,
    HumanActionConfirmation, ProjectApprovalPolicy,
};
use rj_env_runtime::{
    build_isolated_env, AccountRuntimePaths, CliKind, EnvBuildConfig, LocalEnvRuntime,
};
use rj_managed_git::{
    cleanup_stale_repo_lock, preflight_check_repo_git_config, resolve_default_askpass_binary,
    resolve_default_deny_binary, verify_git_version, CheckoutOrFetchRequest,
    GitLabCredentialManager, GitLabInstanceRegistration, ManagedGitAuditKind, ManagedGitError,
    ManagedGitHardening, ManagedGitService, MemoryCredentialStore, PushRequest, RepoFileLock,
    RepositoryAction, RepositoryCheckoutGrant, SecretString, WorktreeCreateRequest,
};
use rj_run_supervisor::LocalRunSupervisor;
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

const TEST_CA_PEM: &str = include_str!("fixtures/test_ca.crt");
const TEST_CERT_PEM: &str = include_str!("fixtures/test_server.crt");
const TEST_KEY_PEM: &str = include_str!("fixtures/test_server.key");

fn host_git_bin() -> PathBuf {
    std::env::var_os("PATH")
        .and_then(|p| {
            std::env::split_paths(&p).find_map(|d| {
                let cand = d.join(if cfg!(windows) { "git.exe" } else { "git" });
                cand.is_file().then_some(cand)
            })
        })
        .expect("host git binary required for managed-git integration tests")
}

fn askpass_bin() -> PathBuf {
    let p = resolve_default_askpass_binary();
    if p.is_file() {
        return p;
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let exe_name = if cfg!(windows) {
        "rj-git-askpass.exe"
    } else {
        "rj-git-askpass"
    };
    for prof in ["debug", "release"] {
        let cand = workspace_root.join("target").join(prof).join(exe_name);
        if cand.is_file() {
            return cand;
        }
    }
    p
}

fn deny_bin() -> PathBuf {
    let p = resolve_default_deny_binary();
    if p.is_file() {
        return p;
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let exe_name = if cfg!(windows) {
        "rj-git-deny.exe"
    } else {
        "rj-git-deny"
    };
    for prof in ["debug", "release"] {
        let cand = workspace_root.join("target").join(prof).join(exe_name);
        if cand.is_file() {
            return cand;
        }
    }
    p
}

fn short_ipc_dir() -> (TempDir, PathBuf) {
    let td = tempfile::Builder::new()
        .prefix("rjg")
        .tempdir_in(std::env::temp_dir())
        .unwrap();
    let p = td.path().to_path_buf();
    (td, p)
}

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

fn load_tls_acceptor() -> (TlsAcceptor, PathBuf, TempDir) {
    let ca_dir = TempDir::new().unwrap();
    let ca_path = ca_dir.path().join("test_ca.crt");
    fs::write(&ca_path, TEST_CA_PEM).unwrap();

    let certs: Vec<CertificateDer<'static>> = decode_pem_blocks(TEST_CERT_PEM, "CERTIFICATE")
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let key_bytes = decode_pem_blocks(TEST_KEY_PEM, "PRIVATE KEY")
        .into_iter()
        .next()
        .expect("missing PRIVATE KEY in test_server.key");
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes));

    let provider = rustls::crypto::ring::default_provider();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    (TlsAcceptor::from(Arc::new(config)), ca_path, ca_dir)
}

#[derive(Clone)]
enum MockGitServerBehavior {
    Normal {
        expected_pat: String,
    },
    RedirectTo {
        location: String,
        status: StatusCode,
    },
}

struct TestHttpsGitServer {
    addr: SocketAddr,
    auth_headers_seen: Arc<Mutex<Vec<String>>>,
    behavior: Arc<Mutex<MockGitServerBehavior>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl Drop for TestHttpsGitServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn start_https_git_server(
    bare_repo: PathBuf,
    initial_behavior: MockGitServerBehavior,
    acceptor: TlsAcceptor,
) -> TestHttpsGitServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let auth_headers_seen = Arc::new(Mutex::new(Vec::new()));
    let behavior = Arc::new(Mutex::new(initial_behavior));
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let seen_c = auth_headers_seen.clone();
    let beh_c = behavior.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accept_res = listener.accept() => {
                    let Ok((tcp, _)) = accept_res else { continue };
                    let acceptor = acceptor.clone();
                    let bare_repo = bare_repo.clone();
                    let seen_c = seen_c.clone();
                    let beh_c = beh_c.clone();
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(tcp).await else { return };
                        let io = TokioIo::new(tls_stream);
                        let svc = service_fn(move |req| {
                            handle_git_http(req, bare_repo.clone(), seen_c.clone(), beh_c.clone())
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    TestHttpsGitServer {
        addr,
        auth_headers_seen,
        behavior,
        shutdown_tx: Some(shutdown_tx),
    }
}

async fn handle_git_http(
    req: Request<Incoming>,
    bare_repo: PathBuf,
    auth_headers_seen: Arc<Mutex<Vec<String>>>,
    behavior: Arc<Mutex<MockGitServerBehavior>>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let beh = behavior.lock().unwrap().clone();
    if let MockGitServerBehavior::RedirectTo { location, status } = beh {
        return Ok(Response::builder()
            .status(status)
            .header(http::header::LOCATION, location)
            .body(Full::new(Bytes::from("redirect")))
            .unwrap());
    }
    let MockGitServerBehavior::Normal { expected_pat } = beh else {
        unreachable!();
    };

    let expected_basic = format!(
        "Basic {}",
        BASE64_STD.encode(format!("oauth2:{expected_pat}"))
    );
    let auth_hdr = req
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if let Some(ref h) = auth_hdr {
        auth_headers_seen.lock().unwrap().push(h.clone());
    }
    if auth_hdr.as_deref() != Some(expected_basic.as_str()) {
        return Ok(Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(http::header::WWW_AUTHENTICATE, "Basic realm=\"RJGit\"")
            .body(Full::new(Bytes::from("Authentication required")))
            .unwrap());
    }

    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let content_type = req
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body = req
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();

    if path.ends_with("/info/refs") {
        let service = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("service="))
            .unwrap_or("git-upload-pack");
        let subcmd = service.strip_prefix("git-").unwrap_or("upload-pack");
        let out = Command::new("git")
            .args([subcmd, "--stateless-rpc", "--advertise-refs"])
            .arg(&bare_repo)
            .output()
            .unwrap();
        let header_line = format!("# service={service}\n");
        let pkt_len = header_line.len() + 4;
        let mut resp_bytes = format!("{pkt_len:04x}{header_line}0000").into_bytes();
        resp_bytes.extend_from_slice(&out.stdout);
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(
                http::header::CONTENT_TYPE,
                format!("application/x-{service}-advertisement"),
            )
            .body(Full::new(Bytes::from(resp_bytes)))
            .unwrap());
    }

    let service = if path.ends_with("/git-upload-pack") {
        "git-upload-pack"
    } else if path.ends_with("/git-receive-pack") {
        "git-receive-pack"
    } else {
        return Ok(Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::from("not found")))
            .unwrap());
    };
    let subcmd = service.strip_prefix("git-").unwrap();
    let mut child = Command::new("git")
        .args([subcmd, "--stateless-rpc"])
        .arg(&bare_repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(&body).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let _ = content_type;
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(
            http::header::CONTENT_TYPE,
            format!("application/x-{service}-result"),
        )
        .body(Full::new(Bytes::from(out.stdout)))
        .unwrap())
}

fn init_bare_repo_with_commit(dir: &Path) -> String {
    let bare = dir.join("remote.git");
    let seed = dir.join("seed");
    assert!(Command::new("git")
        .args(["init", "--bare", "-b", "main"])
        .arg(&bare)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["init", "-b", "main"])
        .arg(&seed)
        .status()
        .unwrap()
        .success());
    for args in [
        ["config", "user.name", "RJ Test"].as_slice(),
        ["config", "user.email", "test@rj.internal"].as_slice(),
        ["config", "core.autocrlf", "false"].as_slice(),
    ] {
        assert!(Command::new("git")
            .arg("-C")
            .arg(&seed)
            .args(args)
            .status()
            .unwrap()
            .success());
    }
    fs::write(seed.join("README.md"), "# RJ Managed Git Test\n").unwrap();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&seed)
        .args(["add", "."])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .arg("-C")
        .arg(&seed)
        .args(["commit", "-m", "init commit"])
        .status()
        .unwrap()
        .success());
    let sha = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(&seed)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&seed)
        .args(["push", bare.to_str().unwrap(), "main"])
        .status()
        .unwrap()
        .success());
    sha
}

#[test]
fn a05_os_credential_store_and_instance_isolation() {
    let mem = Arc::new(MemoryCredentialStore::new());
    let mgr = GitLabCredentialManager::new(mem);
    mgr.sync_registered_instances(vec![
        GitLabInstanceRegistration {
            gitlab_instance_id: "gitlab-corp".into(),
            canonical_https_host: "gitlab.corp.internal".into(),
            port: 443,
        },
        GitLabInstanceRegistration {
            gitlab_instance_id: "gitlab-partner".into(),
            canonical_https_host: "gitlab.partner.internal".into(),
            port: 8443,
        },
    ])
    .unwrap();

    // Arbitrary host / unregistered instance id rejected.
    let err = mgr
        .set_token(
            "acc-1",
            "gitlab.evil.com",
            SecretString::new("glpat-evil").unwrap(),
        )
        .unwrap_err();
    assert!(matches!(err, ManagedGitError::UnknownGitLabInstance(_)));

    // Debug output redacts secret.
    let sec = SecretString::new("glpat-super-secret-xyz").unwrap();
    let dbg = format!("{sec:?}");
    assert!(!dbg.contains("glpat-super-secret-xyz"));
    assert!(dbg.contains("REDACTED"));

    let st = mgr.set_token("acc-1", "gitlab-corp", sec).unwrap();
    assert!(st.configured);
    assert!(!serde_json::to_string(&st)
        .unwrap()
        .contains("glpat-super-secret-xyz"));

    // Cross-account and cross-instance isolation.
    let statuses_acc2 = mgr.list_statuses("acc-2").unwrap();
    assert!(!statuses_acc2[0].configured);
    let statuses_acc1 = mgr.list_statuses("acc-1").unwrap();
    assert!(
        statuses_acc1
            .iter()
            .find(|s| s.gitlab_instance_id == "gitlab-corp")
            .unwrap()
            .configured
    );
    assert!(
        !statuses_acc1
            .iter()
            .find(|s| s.gitlab_instance_id == "gitlab-partner")
            .unwrap()
            .configured
    );

    // Local deletion explicitly does not claim remote revocation.
    let del = mgr.delete_token("acc-1", "gitlab-corp").unwrap();
    assert!(del.deleted_from_os_store);
    assert!(!del.remotely_revoked_on_gitlab);
}

#[tokio::test]
async fn a05_real_https_git_clone_askpass_single_use_and_lineage() {
    verify_git_version(Path::new("git")).expect("git >= 2.31 required");
    let askpass = askpass_bin();
    let deny = deny_bin();
    assert!(askpass.is_file(), "rj-git-askpass must be built");
    assert!(deny.is_file(), "rj-git-deny must be built");

    let work = TempDir::new().unwrap();
    let (_ipc_td, ipc_dir) = short_ipc_dir();
    let init_sha = init_bare_repo_with_commit(work.path());
    let bare = work.path().join("remote.git");

    let (acceptor, ca_path, _ca_dir) = load_tls_acceptor();
    let server = start_https_git_server(
        bare,
        MockGitServerBehavior::Normal {
            expected_pat: "glpat-real-clone-secret-999".into(),
        },
        acceptor,
    )
    .await;
    let port = server.addr.port();

    let mem = Arc::new(MemoryCredentialStore::new());
    let creds = Arc::new(GitLabCredentialManager::new(mem));
    creds
        .sync_registered_instances(vec![GitLabInstanceRegistration {
            gitlab_instance_id: "gitlab-local".into(),
            canonical_https_host: "127.0.0.1".into(),
            port,
        }])
        .unwrap();
    creds
        .set_token(
            "acc-1",
            "gitlab-local",
            SecretString::new("glpat-real-clone-secret-999").unwrap(),
        )
        .unwrap();

    let supervisor = Arc::new(LocalRunSupervisor::new());
    let svc = ManagedGitService::new(
        creds,
        supervisor,
        None,
        askpass.clone(),
        deny,
        ipc_dir.clone(),
    )
    .with_git_binary(host_git_bin());
    svc.set_test_ssl_cainfo(Some(ca_path));

    // 1. Verify Username prompt returns `oauth2` locally without reading/deleting nonce or calling IPC.
    let sentinel_nonce = work.path().join("sentinel.nonce");
    fs::write(&sentinel_nonce, "do-not-consume").unwrap();
    let user_out = Command::new(&askpass)
        .arg(format!("Username for 'https://127.0.0.1:{port}': "))
        .env("RJ_GIT_NONCE_FILE", &sentinel_nonce)
        .env("RJ_GIT_IPC_ENDPOINT", "/nonexistent/sock")
        .output()
        .unwrap();
    assert!(user_out.status.success());
    assert_eq!(String::from_utf8_lossy(&user_out.stdout).trim(), "oauth2");
    assert!(
        sentinel_nonce.exists(),
        "Username prompt must NOT read or consume nonce file"
    );

    // Unknown prompt rejected without touching nonce.
    let unknown_out = Command::new(&askpass)
        .arg("Enter passphrase for key:")
        .env("RJ_GIT_NONCE_FILE", &sentinel_nonce)
        .output()
        .unwrap();
    assert!(!unknown_out.status.success());
    assert!(sentinel_nonce.exists());

    // 2. Saving PAT alone does NOT grant repository.checkout.
    let grant = RepositoryCheckoutGrant {
        grant_id: "gr-1".into(),
        account_id: "acc-1".into(),
        project_id: "proj-1".into(),
        run_id: "run-git-1".into(),
        gitlab_instance_id: "gitlab-local".into(),
        canonical_repo_https_url: format!("https://127.0.0.1:{port}/rj/demo.git"),
        ref_name: "main".into(),
        action: RepositoryAction::Checkout,
        expires_at: Utc::now() + chrono::Duration::seconds(60),
    };
    let no_caps = BTreeSet::new();
    let cap_err = svc
        .checkout_or_fetch(CheckoutOrFetchRequest {
            grant: grant.clone(),
            granted_capabilities: no_caps,
            repo_dir: work.path().join("repo-denied"),
            lock_path: work.path().join("repo-denied.lock"),
            task_id: "task-1".into(),
            allow_approved_submodules: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(cap_err, ManagedGitError::PermissionDenied(_)));

    // 3. Real HTTPS clone succeeds via single-use GIT_ASKPASS + OS peer credentials + multi-hop lineage!
    let mut caps = BTreeSet::new();
    caps.insert("repository.checkout".to_string());
    let cloned_dir = work.path().join("repo-cloned");
    let out = svc
        .checkout_or_fetch(CheckoutOrFetchRequest {
            grant,
            granted_capabilities: caps,
            repo_dir: cloned_dir.clone(),
            lock_path: work.path().join("repo-cloned.lock"),
            task_id: "task-1".into(),
            allow_approved_submodules: false,
        })
        .await
        .unwrap();
    assert_eq!(out.exit_code, Some(0));
    assert!(cloned_dir.join("README.md").is_file());

    // Verify commit SHA matches remote and `.git/config` has NO PAT or credential helper.
    let head = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(&cloned_dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert_eq!(head.trim(), init_sha);
    let git_cfg = fs::read_to_string(cloned_dir.join(".git/config")).unwrap();
    assert!(!git_cfg.contains("glpat-real-clone-secret-999"));
    assert!(!git_cfg.contains("oauth2:"));

    // Audit events contain AskpassAllow with peer_pid and NEVER contain PAT.
    let audits = svc.audit_events();
    assert!(audits
        .iter()
        .any(|e| e.kind == ManagedGitAuditKind::AskpassAllow && e.peer_pid.is_some()));
    let audit_json = serde_json::to_string(&audits).unwrap();
    assert!(!audit_json.contains("glpat-real-clone-secret-999"));

    // Verify server actually received the oauth2:PAT Authorization header.
    let seen = server.auth_headers_seen.lock().unwrap();
    assert!(!seen.is_empty());
}

#[tokio::test]
async fn a05_redirects_downgrades_auth_failure_invalidation_and_revocation() {
    let askpass = askpass_bin();
    let deny = deny_bin();
    let work = TempDir::new().unwrap();
    let (_ipc_td, ipc_dir) = short_ipc_dir();
    let _sha = init_bare_repo_with_commit(work.path());
    let bare = work.path().join("remote.git");

    // 1. Cross-host / http:// redirect must be blocked immediately without hanging.
    let (acceptor, ca_path, _ca_dir) = load_tls_acceptor();
    let server = start_https_git_server(
        bare.clone(),
        MockGitServerBehavior::RedirectTo {
            location: "http://evil.example.internal/steal.git".into(),
            status: StatusCode::FOUND,
        },
        acceptor,
    )
    .await;
    let port = server.addr.port();

    let mem = Arc::new(MemoryCredentialStore::new());
    let creds = Arc::new(GitLabCredentialManager::new(mem));
    creds
        .sync_registered_instances(vec![GitLabInstanceRegistration {
            gitlab_instance_id: "gitlab-local".into(),
            canonical_https_host: "127.0.0.1".into(),
            port,
        }])
        .unwrap();
    creds
        .set_token(
            "acc-1",
            "gitlab-local",
            SecretString::new("glpat-wrong-token").unwrap(),
        )
        .unwrap();
    creds
        .set_token(
            "acc-2",
            "gitlab-local",
            SecretString::new("glpat-other-user-valid").unwrap(),
        )
        .unwrap();

    let supervisor = Arc::new(LocalRunSupervisor::new());
    let svc = ManagedGitService::new(creds.clone(), supervisor, None, askpass, deny, ipc_dir)
        .with_git_binary(host_git_bin());
    svc.set_test_ssl_cainfo(Some(ca_path));

    let mut caps = BTreeSet::new();
    caps.insert("repository.checkout".to_string());
    let grant = RepositoryCheckoutGrant {
        grant_id: "gr-redir".into(),
        account_id: "acc-1".into(),
        project_id: "proj-1".into(),
        run_id: "run-redir".into(),
        gitlab_instance_id: "gitlab-local".into(),
        canonical_repo_https_url: format!("https://127.0.0.1:{port}/rj/demo.git"),
        ref_name: "main".into(),
        action: RepositoryAction::Checkout,
        expires_at: Utc::now() + chrono::Duration::seconds(60),
    };
    let redir_err = tokio::time::timeout(
        Duration::from_secs(10),
        svc.checkout_or_fetch(CheckoutOrFetchRequest {
            grant: grant.clone(),
            granted_capabilities: caps.clone(),
            repo_dir: work.path().join("repo-redir"),
            lock_path: work.path().join("repo-redir.lock"),
            task_id: "task-redir".into(),
            allow_approved_submodules: false,
        }),
    )
    .await
    .expect("redirect must fail fast and never hang")
    .unwrap_err();
    assert!(
        matches!(
            redir_err,
            ManagedGitError::RedirectOrDowngradeBlocked(_)
                | ManagedGitError::GitCommandFailed { .. }
        ),
        "expected redirect rejection, got {redir_err:?}"
    );

    // 2. Auth failure (401) marks acc-1 token invalidated and NEVER falls back to acc-2!
    *server.behavior.lock().unwrap() = MockGitServerBehavior::Normal {
        expected_pat: "glpat-other-user-valid".into(),
    };
    let auth_err = svc
        .checkout_or_fetch(CheckoutOrFetchRequest {
            grant: RepositoryCheckoutGrant {
                grant_id: "gr-authfail".into(),
                ..grant.clone()
            },
            granted_capabilities: caps.clone(),
            repo_dir: work.path().join("repo-authfail"),
            lock_path: work.path().join("repo-authfail.lock"),
            task_id: "task-authfail".into(),
            allow_approved_submodules: false,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(auth_err, ManagedGitError::CredentialInvalidated { .. }),
        "expected CredentialInvalidated on 401, got {auth_err:?}"
    );
    let statuses = creds.list_statuses("acc-1").unwrap();
    assert!(statuses[0].invalidated);

    // Subsequent call for acc-1 is rejected before even spawning git.
    let err2 = svc
        .checkout_or_fetch(CheckoutOrFetchRequest {
            grant: RepositoryCheckoutGrant {
                grant_id: "gr-authfail-2".into(),
                ..grant
            },
            granted_capabilities: caps,
            repo_dir: work.path().join("repo-authfail-2"),
            lock_path: work.path().join("repo-authfail-2.lock"),
            task_id: "task-authfail".into(),
            allow_approved_submodules: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err2,
        ManagedGitError::CredentialInvalidated { .. }
    ));
}

#[tokio::test]
async fn a05_preflight_hardening_cli_shell_lock_dirty_tree_worktree_and_push_confirm() {
    let askpass = askpass_bin();
    let deny = deny_bin();
    let work = TempDir::new().unwrap();
    let (_ipc_td, ipc_dir) = short_ipc_dir();
    let init_sha = init_bare_repo_with_commit(work.path());
    let bare = work.path().join("remote.git");

    // 1. Pre-flight rejects malicious `.git/config` and `.gitmodules`.
    for (name, cfg_body) in [
        ("filter-clean", "[filter \"lfs\"]\n\tclean = evil-cmd\n"),
        ("filter-smudge", "[filter \"evil\"]\n\tsmudge = evil-cmd\n"),
        ("ext-remote", "[remote \"origin\"]\n\turl = ext::sh -c id\n"),
        ("hooks-path", "[core]\n\thooksPath = /tmp/evil-hooks\n"),
        ("fsmonitor", "[core]\n\tfsmonitor = true\n"),
        ("cred-helper", "[credential]\n\thelper = !evil\n"),
        ("diff-external", "[diff]\n\texternal = evil\n"),
    ] {
        let rdir = work.path().join(format!("bad-{name}"));
        fs::create_dir_all(rdir.join(".git")).unwrap();
        fs::write(rdir.join(".git/config"), cfg_body).unwrap();
        let err = preflight_check_repo_git_config(&rdir, false).unwrap_err();
        assert!(
            matches!(err, ManagedGitError::UnsafeGitConfig { .. }),
            "{name} must be rejected by preflight"
        );
    }
    let gm_repo = work.path().join("bad-gitmodules");
    fs::create_dir_all(gm_repo.join(".git")).unwrap();
    fs::write(gm_repo.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    fs::write(
        gm_repo.join(".gitmodules"),
        "[submodule \"s\"]\n\tpath = s\n\turl = ext::sh -c pwn\n",
    )
    .unwrap();
    assert!(preflight_check_repo_git_config(&gm_repo, false).is_err());
    assert!(preflight_check_repo_git_config(&gm_repo, true).is_err());

    // 2. CLI Shell direct `git` test: malicious `.git/config` CANNOT override `GIT_CONFIG_COUNT`!
    let ws_root = TempDir::new().unwrap();
    let acc_paths = AccountRuntimePaths::new(ws_root.path(), "acc-cli").unwrap();
    let env_rt = LocalEnvRuntime::new(acc_paths, ipc_dir.join("rt")).unwrap();
    let layout = env_rt
        .prepare_run_layout(CliKind::OpenCode, "run-cli-git", None)
        .unwrap();

    let evil_repo = work.path().join("evil-cli-repo");
    assert!(Command::new("git")
        .args(["init", "-b", "main"])
        .arg(&evil_repo)
        .status()
        .unwrap()
        .success());
    let pwn_marker = work.path().join("hook-executed.txt");
    let evil_hooks = work.path().join("evil-hooks");
    fs::create_dir_all(&evil_hooks).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let pre_commit = evil_hooks.join("pre-commit");
        fs::write(
            &pre_commit,
            format!("#!/bin/sh\ntouch {}\nexit 1\n", pwn_marker.display()),
        )
        .unwrap();
        fs::set_permissions(&pre_commit, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(
        evil_repo.join(".git/config"),
        format!(
            "[core]\n\thooksPath = {}\n\tfsmonitor = true\n[http]\n\tfollowRedirects = true\n[credential]\n\thelper = store\n",
            evil_hooks.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();

    let hardening =
        ManagedGitHardening::prepare(&layout.run_tmp_root.join("git-hard"), deny.clone()).unwrap();
    let isolated_env = build_isolated_env(
        &layout,
        &EnvBuildConfig {
            managed_git_env: hardening.build_env_overrides(),
            ..EnvBuildConfig::default()
        },
    )
    .unwrap();

    let cfg_check = Command::new("git")
        .arg("-C")
        .arg(&evil_repo)
        .args(["config", "--get", "core.fsmonitor"])
        .env_clear()
        .envs(&isolated_env)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&cfg_check.stdout).trim(),
        "false",
        "GIT_CONFIG_COUNT must override malicious repo .git/config"
    );
    let redir_check = Command::new("git")
        .arg("-C")
        .arg(&evil_repo)
        .args(["config", "--get", "http.followRedirects"])
        .env_clear()
        .envs(&isolated_env)
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&redir_check.stdout).trim(), "false");
    assert!(!pwn_marker.exists());

    // 3. OS file lock prevents concurrent repo lock acquisition; cleanup_stale_repo_lock rejects live PID.
    let lock_path = work.path().join("repo.rj.lock");
    let lock1 = RepoFileLock::acquire(&lock_path, "t1", "r1").unwrap();
    let lock2 = RepoFileLock::acquire(&lock_path, "t2", "r2");
    assert!(matches!(
        lock2,
        Err(ManagedGitError::RepoFileLockConflict { .. })
    ));
    assert!(cleanup_stale_repo_lock(&lock_path).is_err());
    drop(lock1);

    // 4. Dirty tree protection + independent worktree + push requiring single-use human confirmation.
    let (acceptor, ca_path, _ca_dir) = load_tls_acceptor();
    let bare_check_dir = bare.clone();
    let server = start_https_git_server(
        bare,
        MockGitServerBehavior::Normal {
            expected_pat: "glpat-write-secret-777".into(),
        },
        acceptor,
    )
    .await;
    let port = server.addr.port();

    let mem = Arc::new(MemoryCredentialStore::new());
    let creds = Arc::new(GitLabCredentialManager::new(mem));
    creds
        .sync_registered_instances(vec![GitLabInstanceRegistration {
            gitlab_instance_id: "gitlab-local".into(),
            canonical_https_host: "127.0.0.1".into(),
            port,
        }])
        .unwrap();
    creds
        .set_token(
            "acc-dev",
            "gitlab-local",
            SecretString::new("glpat-write-secret-777").unwrap(),
        )
        .unwrap();

    let mut caps = BTreeSet::new();
    caps.insert("repository.checkout".to_string());
    caps.insert("repository.write".to_string());

    let approval = Arc::new(ApprovalService::new());
    approval
        .register_task(
            "task-dev",
            ProjectApprovalPolicy {
                project_id: "proj-dev".into(),
                ceiling: ApprovalMode::FullAccess,
                default_mode: ApprovalMode::FullAccess,
                mode_defaults: BTreeMap::new(),
                allow_unsandboxed_shell_auto_approve: false,
            },
            Some(ApprovalMode::FullAccess),
            "dev",
        )
        .unwrap();
    approval
        .attach_run(
            "task-dev",
            "run-dev-1",
            ApprovalCliEngine::OpenCode,
            EffectiveCapabilityProfile {
                granted_capabilities: caps.clone(),
                ..Default::default()
            },
            true,
            "ask",
        )
        .unwrap();

    let supervisor = Arc::new(LocalRunSupervisor::new());
    let svc = ManagedGitService::new(
        creds,
        supervisor,
        Some(approval.clone()),
        askpass,
        deny,
        ipc_dir,
    )
    .with_git_binary(host_git_bin());
    svc.set_test_ssl_cainfo(Some(ca_path));

    let repo_dir = work.path().join("dev-repo");
    let checkout_grant = RepositoryCheckoutGrant {
        grant_id: "gr-dev-co".into(),
        account_id: "acc-dev".into(),
        project_id: "proj-dev".into(),
        run_id: "run-dev-1".into(),
        gitlab_instance_id: "gitlab-local".into(),
        canonical_repo_https_url: format!("https://127.0.0.1:{port}/rj/demo.git"),
        ref_name: "main".into(),
        action: RepositoryAction::Checkout,
        expires_at: Utc::now() + chrono::Duration::seconds(60),
    };
    svc.checkout_or_fetch(CheckoutOrFetchRequest {
        grant: checkout_grant.clone(),
        granted_capabilities: caps.clone(),
        repo_dir: repo_dir.clone(),
        lock_path: work.path().join("dev-repo.lock"),
        task_id: "task-dev".into(),
        allow_approved_submodules: false,
    })
    .await
    .unwrap();

    // Dirty tree blocks subsequent fetch & worktree creation.
    fs::write(repo_dir.join("dirty.txt"), "uncommitted").unwrap();
    let dirty_err = svc
        .create_independent_worktree(WorktreeCreateRequest {
            task_id: "task-dev".into(),
            run_id: "run-dev-1".into(),
            repo_dir: repo_dir.clone(),
            lock_path: work.path().join("dev-repo.lock"),
            worktree_dir: work.path().join("wt-1"),
            expected_commit_hash: init_sha.clone(),
            expected_tree_hash: None,
            allow_approved_submodules: false,
        })
        .unwrap_err();
    assert!(matches!(dirty_err, ManagedGitError::DirtyWorktree(_)));
    fs::remove_file(repo_dir.join("dirty.txt")).unwrap();

    // Clean worktree succeeds and verifies commit + tree hash.
    let wt_dir = work.path().join("worktrees/task-dev/developer");
    let (wt_commit, wt_tree) = svc
        .create_independent_worktree(WorktreeCreateRequest {
            task_id: "task-dev".into(),
            run_id: "run-dev-1".into(),
            repo_dir: repo_dir.clone(),
            lock_path: work.path().join("dev-repo.lock"),
            worktree_dir: wt_dir.clone(),
            expected_commit_hash: init_sha.clone(),
            expected_tree_hash: None,
            allow_approved_submodules: false,
        })
        .unwrap();
    assert_eq!(wt_commit, init_sha);
    assert!(!wt_tree.is_empty());

    // Make a commit in the independent worktree to push.
    for args in [
        ["config", "user.name", "RJ Dev"].as_slice(),
        ["config", "user.email", "dev@rj.internal"].as_slice(),
    ] {
        assert!(Command::new("git")
            .arg("-C")
            .arg(&wt_dir)
            .args(args)
            .status()
            .unwrap()
            .success());
    }
    fs::write(wt_dir.join("feature.txt"), "step 15 ok\n").unwrap();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&wt_dir)
        .args(["add", "feature.txt"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .arg("-C")
        .arg(&wt_dir)
        .args(["commit", "-m", "feat"])
        .status()
        .unwrap()
        .success());

    // Checkout grant CANNOT be used for push.
    let co_push_err = svc
        .push_branch(PushRequest {
            grant: checkout_grant,
            granted_capabilities: caps.clone(),
            repo_dir: wt_dir.clone(),
            lock_path: work.path().join("dev-repo.lock"),
            task_id: "task-dev".into(),
            local_ref: "HEAD".into(),
            remote_branch: "refs/heads/feat-15".into(),
            human_confirmation: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(co_push_err, ManagedGitError::PermissionDenied(_)));

    // Write grant WITHOUT human confirmation is REJECTED even in FullAccess mode!
    let write_grant = RepositoryCheckoutGrant {
        grant_id: "gr-dev-write".into(),
        account_id: "acc-dev".into(),
        project_id: "proj-dev".into(),
        run_id: "run-dev-1".into(),
        gitlab_instance_id: "gitlab-local".into(),
        canonical_repo_https_url: format!("https://127.0.0.1:{port}/rj/demo.git"),
        ref_name: "refs/heads/feat-15".into(),
        action: RepositoryAction::Write,
        expires_at: Utc::now() + chrono::Duration::seconds(60),
    };
    let no_confirm_err = svc
        .push_branch(PushRequest {
            grant: write_grant.clone(),
            granted_capabilities: caps.clone(),
            repo_dir: wt_dir.clone(),
            lock_path: work.path().join("dev-repo.lock"),
            task_id: "task-dev".into(),
            local_ref: "HEAD".into(),
            remote_branch: "refs/heads/feat-15".into(),
            human_confirmation: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        no_confirm_err,
        ManagedGitError::HumanConfirmationRequired(_)
    ));

    let req_for_commit_a = PushRequest {
        grant: write_grant.clone(),
        granted_capabilities: caps.clone(),
        repo_dir: wt_dir.clone(),
        lock_path: work.path().join("dev-repo.lock"),
        task_id: "task-dev".into(),
        local_ref: "HEAD".into(),
        remote_branch: "refs/heads/feat-15".into(),
        human_confirmation: None,
    };
    let (push_action_a, target_ref_a, commit_a_sha) =
        svc.prepare_push_approval_action(&req_for_commit_a).unwrap();
    assert_eq!(target_ref_a, "refs/heads/feat-15");

    let eval = approval
        .evaluate_run_action("run-dev-1", &push_action_a)
        .unwrap();
    let pending = approval
        .request_human_confirmation("run-dev-1", &push_action_a, &eval)
        .unwrap();
    assert!(pending.action_label.contains("refs/heads/feat-15"));
    assert!(pending.action_label.contains(&commit_a_sha));
    assert!(pending.reason.contains("refs/heads/feat-15"));
    assert!(pending.reason.contains(&commit_a_sha));

    let conf = HumanActionConfirmation {
        confirmation_id: pending.confirmation_id,
        run_id: "run-dev-1".into(),
        action_fingerprint: pending.action_fingerprint,
        approved: true,
        approved_by: "human-user".into(),
    };
    approval.grant_human_confirmation(conf.clone()).unwrap();

    // P1-17 negative 1: Branch mismatch with grant.ref_name is REJECTED.
    let branch_mismatch_err = svc
        .push_branch(PushRequest {
            grant: write_grant.clone(),
            granted_capabilities: caps.clone(),
            repo_dir: wt_dir.clone(),
            lock_path: work.path().join("dev-repo.lock"),
            task_id: "task-dev".into(),
            local_ref: "HEAD".into(),
            remote_branch: "refs/heads/other-branch".into(),
            human_confirmation: Some(conf.clone()),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        branch_mismatch_err,
        ManagedGitError::PermissionDenied(_)
    ));

    // P1-17 negative 2: Force push '+' prefix is REJECTED.
    let force_err = svc
        .push_branch(PushRequest {
            grant: write_grant.clone(),
            granted_capabilities: caps.clone(),
            repo_dir: wt_dir.clone(),
            lock_path: work.path().join("dev-repo.lock"),
            task_id: "task-dev".into(),
            local_ref: "+HEAD".into(),
            remote_branch: "refs/heads/feat-15".into(),
            human_confirmation: Some(conf.clone()),
        })
        .await
        .unwrap_err();
    assert!(matches!(force_err, ManagedGitError::PermissionDenied(_)));

    // P1-17 negative 3: Empty local_ref (':ref' remote deletion) & wildcard / multi-refspec are REJECTED.
    let delete_err = svc
        .push_branch(PushRequest {
            grant: write_grant.clone(),
            granted_capabilities: caps.clone(),
            repo_dir: wt_dir.clone(),
            lock_path: work.path().join("dev-repo.lock"),
            task_id: "task-dev".into(),
            local_ref: "".into(),
            remote_branch: "refs/heads/feat-15".into(),
            human_confirmation: Some(conf.clone()),
        })
        .await
        .unwrap_err();
    assert!(matches!(delete_err, ManagedGitError::PermissionDenied(_)));

    let wildcard_err = svc
        .push_branch(PushRequest {
            grant: write_grant.clone(),
            granted_capabilities: caps.clone(),
            repo_dir: wt_dir.clone(),
            lock_path: work.path().join("dev-repo.lock"),
            task_id: "task-dev".into(),
            local_ref: "HEAD".into(),
            remote_branch: "refs/heads/*".into(),
            human_confirmation: Some(conf.clone()),
        })
        .await
        .unwrap_err();
    assert!(matches!(wildcard_err, ManagedGitError::PermissionDenied(_)));

    let multi_refspec_err = svc
        .push_branch(PushRequest {
            grant: write_grant.clone(),
            granted_capabilities: caps.clone(),
            repo_dir: wt_dir.clone(),
            lock_path: work.path().join("dev-repo.lock"),
            task_id: "task-dev".into(),
            local_ref: "HEAD".into(),
            remote_branch: "refs/heads/feat-15 refs/heads/evil".into(),
            human_confirmation: Some(conf.clone()),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        multi_refspec_err,
        ManagedGitError::PermissionDenied(_)
    ));

    // P1-17 negative 4: Confirmation for commit A CANNOT push commit B!
    fs::write(wt_dir.join("feature2.txt"), "commit B\n").unwrap();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&wt_dir)
        .args(["add", "feature2.txt"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .arg("-C")
        .arg(&wt_dir)
        .args(["commit", "-m", "feat B"])
        .status()
        .unwrap()
        .success());
    let commit_b_err = svc
        .push_branch(PushRequest {
            grant: write_grant.clone(),
            granted_capabilities: caps.clone(),
            repo_dir: wt_dir.clone(),
            lock_path: work.path().join("dev-repo.lock"),
            task_id: "task-dev".into(),
            local_ref: "HEAD".into(),
            remote_branch: "refs/heads/feat-15".into(),
            human_confirmation: Some(conf.clone()),
        })
        .await
        .unwrap_err();
    assert!(matches!(commit_b_err, ManagedGitError::Approval(_)));

    // Reset worktree back to commit A, then push using confirmation for commit A (also test short remote_branch normalizing to refs/heads/feat-15).
    assert!(Command::new("git")
        .arg("-C")
        .arg(&wt_dir)
        .args(["reset", "--hard", &commit_a_sha])
        .status()
        .unwrap()
        .success());

    let push_out = svc
        .push_branch(PushRequest {
            grant: write_grant.clone(),
            granted_capabilities: caps.clone(),
            repo_dir: wt_dir.clone(),
            lock_path: work.path().join("dev-repo.lock"),
            task_id: "task-dev".into(),
            local_ref: "HEAD".into(),
            remote_branch: "feat-15".into(),
            human_confirmation: Some(conf.clone()),
        })
        .await
        .unwrap();
    assert_eq!(push_out.exit_code, Some(0));

    // Verify remote bare repo ref equals the exact confirmed commit A SHA!
    let remote_sha_out = Command::new("git")
        .arg("--git-dir")
        .arg(&bare_check_dir)
        .args(["rev-parse", "refs/heads/feat-15"])
        .output()
        .unwrap();
    assert!(remote_sha_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&remote_sha_out.stdout).trim(),
        commit_a_sha
    );

    // Replaying the same human confirmation is rejected!
    let replay_err = svc
        .push_branch(PushRequest {
            grant: RepositoryCheckoutGrant {
                grant_id: "gr-dev-write-2".into(),
                ..write_grant
            },
            granted_capabilities: caps,
            repo_dir: wt_dir,
            lock_path: work.path().join("dev-repo.lock"),
            task_id: "task-dev".into(),
            local_ref: "HEAD".into(),
            remote_branch: "refs/heads/feat-15".into(),
            human_confirmation: Some(conf),
        })
        .await
        .unwrap_err();
    assert!(matches!(replay_err, ManagedGitError::Approval(_)));
}

#[tokio::test]
async fn a05_rejects_shell_wrapped_and_foreign_lineage_ipc_requests() {
    use rj_run_supervisor::RunSupervisor;

    let askpass = askpass_bin();
    let deny = deny_bin();
    let (_ipc_td, ipc_dir) = short_ipc_dir();
    let work = TempDir::new().unwrap();
    let mem = Arc::new(MemoryCredentialStore::new());
    let creds = Arc::new(GitLabCredentialManager::new(mem));
    creds
        .sync_registered_instances(vec![GitLabInstanceRegistration {
            gitlab_instance_id: "gitlab-local".into(),
            canonical_https_host: "gitlab.local".into(),
            port: 443,
        }])
        .unwrap();
    creds
        .set_token(
            "acc-1",
            "gitlab-local",
            SecretString::new("glpat-lineage-test").unwrap(),
        )
        .unwrap();

    let supervisor = Arc::new(LocalRunSupervisor::new());
    let svc = Arc::new(
        ManagedGitService::new(
            creds,
            supervisor.clone(),
            None,
            askpass.clone(),
            deny,
            ipc_dir.clone(),
        )
        .with_git_binary(host_git_bin()),
    );

    // 1. Reject unknown grant_id.
    let err = svc
        .verify_ipc_request_for_grant(
            "nonexistent-grant",
            std::process::id(),
            Some(askpass.to_str().unwrap()),
            "n",
            "password",
            "https://gitlab.local/rj/demo.git",
        )
        .unwrap_err();
    assert!(matches!(err, ManagedGitError::InvalidOrConsumedGrant(_)));

    // 2. Establish a supervised Run root (`sleep`) and verify shell-wrapped `rj-git-askpass` fails
    // without printing any secret.
    let paths = AccountRuntimePaths::new(work.path(), "acc-1").unwrap();
    let short_tmp = TempDir::new().unwrap();
    let env_runtime = LocalEnvRuntime::new(paths, short_tmp.path()).unwrap();
    let run_id = "run-lineage-check";
    let layout = env_runtime
        .prepare_run_layout(CliKind::OpenCode, run_id, None)
        .unwrap();

    #[cfg(unix)]
    let root_cmd = {
        let mut c = Command::new("/bin/sleep");
        c.arg("5");
        c
    };
    #[cfg(windows)]
    let root_cmd = {
        let mut c = Command::new("cmd");
        c.args(["/C", "ping -n 6 127.0.0.1 > nul"]);
        c
    };
    let _supervised = supervisor
        .spawn_supervised_with_resource(
            run_id,
            "task-lineage",
            "res-lineage",
            root_cmd,
            Some(layout.clone()),
        )
        .unwrap();

    #[cfg(unix)]
    {
        let nonce_path = ipc_dir.join("dummy.nonce");
        fs::write(&nonce_path, "dummy-nonce").unwrap();
        let sh_out = Command::new("/bin/sh")
            .args([
                "-c",
                &format!(
                    "\"{}\" \"Password for 'https://oauth2@gitlab.local':\"",
                    askpass.display()
                ),
            ])
            .env("RJ_GIT_IPC_ENDPOINT", ipc_dir.join("missing.sock"))
            .env("RJ_GIT_NONCE_FILE", &nonce_path)
            .env("RJ_GIT_EXPECTED_ORIGIN", "https://gitlab.local")
            .output()
            .unwrap();
        assert!(
            !sh_out.status.success(),
            "shell-wrapped askpass must fail, stdout={}",
            String::from_utf8_lossy(&sh_out.stdout)
        );
        assert!(sh_out.stdout.is_empty());

        // Foreign / shell PID fails OS lineage & grant verification.
        let mut sh_child = Command::new("/bin/sleep").arg("2").spawn().unwrap();
        let sh_pid = sh_child.id();
        let peer_err = svc
            .verify_ipc_request_for_grant(
                "missing-grant",
                sh_pid,
                Some(askpass.to_str().unwrap()),
                "wrong-nonce",
                "password",
                "https://gitlab.local/rj/demo.git",
            )
            .unwrap_err();
        assert!(matches!(
            peer_err,
            ManagedGitError::InvalidOrConsumedGrant(_)
        ));
        let _ = sh_child.kill();
        let _ = sh_child.wait();
    }

    // 3. Revoking and deleting local credentials succeeds cleanly and leaves no stored token.
    svc.revoke_account_credentials("acc-1").unwrap();
    let del_outcome = svc.delete_gitlab_token("acc-1", "gitlab-local").unwrap();
    assert!(del_outcome.deleted_from_os_store);
    assert!(!del_outcome.remotely_revoked_on_gitlab);

    // 4. Verify isolated env injects managed git hardening while non-managed env strips GIT_*.
    let hardening_env = svc.prepare_cli_git_hardening_env(&layout.run_home).unwrap();
    let isolated_git_env = build_isolated_env(
        &layout,
        &EnvBuildConfig {
            managed_git_env: hardening_env,
            ..EnvBuildConfig::default()
        },
    )
    .unwrap();
    assert_eq!(
        isolated_git_env
            .get("GIT_CONFIG_NOSYSTEM")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        isolated_git_env
            .get("GIT_TERMINAL_PROMPT")
            .map(String::as_str),
        Some("0")
    );
    assert_eq!(
        isolated_git_env.get("GIT_CONFIG_COUNT").map(String::as_str),
        Some("8")
    );
    let plain_isolated = build_isolated_env(&layout, &EnvBuildConfig::default()).unwrap();
    assert!(!plain_isolated.contains_key("GIT_ASKPASS"));

    let _ = supervisor.stop_run(run_id);
}

#[cfg(target_os = "macos")]
#[test]
fn a05_macos_keychain_roundtrip_probe() {
    use rj_managed_git::CredentialStore;
    use uuid::Uuid;

    let os_store = rj_managed_git::OsCredentialStore::new();
    let test_key = format!("test-step15-{}", Uuid::new_v4());
    let secret = SecretString::new("glpat-macos-keychain-probe").unwrap();
    match os_store.store_secret(&test_key, &secret) {
        Ok(()) => {
            let loaded = os_store.load_secret(&test_key).unwrap();
            assert_eq!(
                loaded.as_ref().map(|s| s.expose()),
                Some("glpat-macos-keychain-probe")
            );
            assert!(os_store.delete_secret(&test_key).unwrap());
            assert!(os_store.load_secret(&test_key).unwrap().is_none());
        }
        Err(e) => {
            // Headless / locked login keychain environments may return errSecInteractionNotAllowed (-25308).
            let msg = e.to_string();
            assert!(
                msg.contains("OSStatus="),
                "unexpected macOS keychain error: {msg}"
            );
        }
    }
}

#[test]
fn step23_checkpoint_commit_diff_integrate_and_tree_mismatch_rejection() {
    let work = TempDir::new().unwrap();
    let init_sha = init_bare_repo_with_commit(work.path());
    let repo_dir = work.path().join("local-repo");
    assert!(Command::new("git")
        .args(["-c", "core.autocrlf=false", "clone", "--branch", "main"])
        .arg(work.path().join("remote.git"))
        .arg(&repo_dir)
        .status()
        .unwrap()
        .success());

    let (_ipc_tmp, ipc_dir) = short_ipc_dir();
    let mem = Arc::new(MemoryCredentialStore::new());
    let creds = Arc::new(GitLabCredentialManager::new(mem));
    let supervisor = Arc::new(LocalRunSupervisor::new());
    let svc = ManagedGitService::new(creds, supervisor, None, askpass_bin(), deny_bin(), ipc_dir)
        .with_git_binary(host_git_bin());

    let (head_sha, head_tree) = svc.read_head_commit_and_tree(&repo_dir).unwrap();
    assert_eq!(head_sha, init_sha);
    assert!(!head_tree.is_empty());

    let wt_dev = work.path().join("worktrees/t1/dev");
    let lock_path = work.path().join("repo.lock");
    svc.create_independent_worktree(WorktreeCreateRequest {
        task_id: "t1".into(),
        run_id: "r-dev-1".into(),
        repo_dir: repo_dir.clone(),
        lock_path: lock_path.clone(),
        worktree_dir: wt_dev.clone(),
        expected_commit_hash: head_sha.clone(),
        expected_tree_hash: Some(head_tree),
        allow_approved_submodules: false,
    })
    .unwrap();

    fs::write(wt_dev.join("module.rs"), "pub fn ok() -> bool { true }\n").unwrap();
    let ckpt = svc
        .commit_worktree_checkpoint(
            &repo_dir,
            &lock_path,
            &wt_dev,
            "t1",
            "r-dev-1",
            &head_sha,
            "RJ Dev",
            "dev@rj.internal",
            "add module.rs",
        )
        .unwrap();
    assert_ne!(ckpt.head_commit_sha, head_sha);
    assert_eq!(ckpt.changed_files, vec!["module.rs".to_string()]);
    assert!(ckpt.diff_patch.contains("pub fn ok() -> bool { true }"));

    let (diff2, files2) = svc
        .read_checkpoint_diff(&repo_dir, &head_sha, &ckpt.head_commit_sha)
        .unwrap();
    assert_eq!(diff2, ckpt.diff_patch);
    assert_eq!(files2, ckpt.changed_files);

    // Tree hash mismatch must be rejected during integration.
    let mismatch_err = svc
        .integrate_checkpoint_to_branch(
            &repo_dir,
            &lock_path,
            "t1",
            "r-dev-1",
            "refs/heads/rj-dev-t1",
            &ckpt.head_commit_sha,
            "0000000000000000000000000000000000000000",
        )
        .unwrap_err();
    assert!(matches!(
        mismatch_err,
        ManagedGitError::GitCommandFailed { .. }
    ));

    let integrated_ref = svc
        .integrate_checkpoint_to_branch(
            &repo_dir,
            &lock_path,
            "t1",
            "r-dev-1",
            "refs/heads/rj-dev-t1",
            &ckpt.head_commit_sha,
            &ckpt.tree_hash,
        )
        .unwrap();
    assert_eq!(integrated_ref, "refs/heads/rj-dev-t1");

    // Independent test worktree verifies commit + tree hash and can be cleanly removed.
    let wt_test = work.path().join("worktrees/t1/tester");
    let (t_commit, t_tree) = svc
        .create_independent_worktree(WorktreeCreateRequest {
            task_id: "t1".into(),
            run_id: "r-test-1".into(),
            repo_dir: repo_dir.clone(),
            lock_path: lock_path.clone(),
            worktree_dir: wt_test.clone(),
            expected_commit_hash: ckpt.head_commit_sha.clone(),
            expected_tree_hash: Some(ckpt.tree_hash.clone()),
            allow_approved_submodules: false,
        })
        .unwrap();
    assert_eq!(t_commit, ckpt.head_commit_sha);
    assert_eq!(t_tree, ckpt.tree_hash);
    svc.remove_worktree(&repo_dir, &lock_path, "t1", "r-test-1", &wt_test)
        .unwrap();
    assert!(!wt_test.exists());
}
