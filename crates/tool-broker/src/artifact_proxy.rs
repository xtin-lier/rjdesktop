use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use bytes::Bytes;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rj_managed_git::ipc::constant_time_eq;
use rj_managed_git::{
    ArtifactAuthScheme, ArtifactCredentialManager, ArtifactRegistryKind,
    RegisteredArtifactRegistry, SecretString,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::ToolBrokerError;

pub const DEFAULT_PROXY_TOKEN_TTL_SECS: i64 = 1800;
pub const UNSANDBOXED_FALLBACK_CREDENTIAL_WARNING: &str =
    "该凭据对本 Run 的非沙箱 Shell 与构建脚本可见，不具备受管 Git 凭据通道那样的隔离";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactProxyAuditAction {
    ForwardAllowed,
    UnauthorizedTokenRejected,
    UnregisteredRegistryBlocked,
    MethodNotAllowedBlocked,
    RedirectBlocked,
    ProtocolDowngradeBlocked,
    OpenCodeNpmServed,
    FallbackCredentialInjected,
}

/// Explicit read-only non-GET exception entry (`host + path_prefix`, empty by default per P1-19).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllowedNonGetReadEndpoint {
    pub registry_id: String,
    pub canonical_host: String,
    pub method: String,
    pub path_prefix: String,
    pub read_only_justification: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactProxyAuditEvent {
    pub event_id: String,
    pub timestamp: DateTime<Utc>,
    pub action: ArtifactProxyAuditAction,
    pub run_id: Option<String>,
    pub account_id: Option<String>,
    pub registry_id: Option<String>,
    pub redacted_target: String,
    pub allowed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunArtifactProxyHandle {
    pub run_id: String,
    pub base_url: String,
    pub opencode_npm_registry_url: String,
    pub run_proxy_token: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct ActiveRunToken {
    run_id: String,
    account_id: String,
    token: String,
    expires_at: DateTime<Utc>,
    revoked: bool,
}

#[derive(Debug, Clone)]
pub struct LocalNpmPackage {
    pub name: String,
    pub version: String,
    pub tarball_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct FallbackCredentialRequest {
    pub run_id: String,
    pub account_id: String,
    pub run_home: PathBuf,
    pub env_var_name: String,
    pub registry_id: String,
    pub explicitly_authorized_build_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FallbackCredentialResult {
    pub warning: String,
    pub injected_file: PathBuf,
    pub cleanup_with_run_home: bool,
}

struct ServerHandle {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Local loopback-only `ArtifactProxy` (06 §15.3, A19):
/// - Listens ONLY on `127.0.0.1:0`.
/// - Accepts ONLY active per-Run short-lived tokens (`run_proxy_token`).
/// - Reads real registry credentials strictly from `ArtifactCredentialManager` (OS store) and
///   injects them ONLY when forwarding to registered upstream registry hosts.
/// - Blocks unregistered hosts, cross-host redirects, and `https -> http` downgrades.
/// - Hosts a managed local npm source (`/opencode-npm/`) for OpenCode `@opencode-ai/plugin` deps.
pub struct ArtifactProxyService {
    credentials: Arc<ArtifactCredentialManager>,
    run_tokens: Arc<Mutex<BTreeMap<String, ActiveRunToken>>>,
    local_npm_packages: Arc<RwLock<BTreeMap<String, LocalNpmPackage>>>,
    opencode_upstream_registry_id: RwLock<Option<String>>,
    audit_events: Arc<Mutex<Vec<ArtifactProxyAuditEvent>>>,
    server: Mutex<Option<ServerHandle>>,
    http_client: RwLock<reqwest::Client>,
}

impl ArtifactProxyService {
    pub fn new(credentials: Arc<ArtifactCredentialManager>) -> Result<Self, ToolBrokerError> {
        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| ToolBrokerError::InvalidConfig(e.to_string()))?;

        Ok(Self {
            credentials,
            run_tokens: Arc::new(Mutex::new(BTreeMap::new())),
            local_npm_packages: Arc::new(RwLock::new(BTreeMap::new())),
            opencode_upstream_registry_id: RwLock::new(None),
            audit_events: Arc::new(Mutex::new(Vec::new())),
            server: Mutex::new(None),
            http_client: RwLock::new(http_client),
        })
    }

    pub fn credentials(&self) -> &Arc<ArtifactCredentialManager> {
        &self.credentials
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_test_root_certificate_pem(&self, pem_bytes: &[u8]) -> Result<(), ToolBrokerError> {
        let cert = reqwest::Certificate::from_pem(pem_bytes)
            .map_err(|e| ToolBrokerError::InvalidConfig(format!("invalid test CA cert: {e}")))?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .add_root_certificate(cert)
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| ToolBrokerError::InvalidConfig(e.to_string()))?;
        if let Ok(mut g) = self.http_client.write() {
            *g = client;
        }
        Ok(())
    }

    pub fn register_registry(
        &self,
        reg: RegisteredArtifactRegistry,
    ) -> Result<(), ToolBrokerError> {
        self.credentials
            .register_registry(reg)
            .map_err(|e| ToolBrokerError::InvalidConfig(e.to_string()))
    }

    pub fn set_opencode_upstream_registry(&self, registry_id: Option<String>) {
        if let Ok(mut g) = self.opencode_upstream_registry_id.write() {
            *g = registry_id;
        }
    }

    /// Registers a pre-staged local npm package (e.g. `@opencode-ai/plugin` `1.19.6`) served by
    /// the managed `/opencode-npm/` endpoint so OpenCode never contacts `registry.npmjs.org`.
    pub fn register_local_npm_package(&self, pkg: LocalNpmPackage) {
        if let Ok(mut g) = self.local_npm_packages.write() {
            g.insert(pkg.name.clone(), pkg);
        }
    }

    /// Loads pre-staged `@opencode-ai/plugin` metadata from a staging directory if present.
    pub fn load_local_npm_from_dir(
        &self,
        pkg_name: &str,
        pkg_dir: &Path,
    ) -> Result<bool, ToolBrokerError> {
        let pkg_json = pkg_dir.join("package.json");
        if !pkg_json.is_file() {
            return Ok(false);
        }
        let raw = fs::read_to_string(&pkg_json)?;
        let parsed: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| ToolBrokerError::InvalidConfig(format!("invalid package.json: {e}")))?;
        let version = parsed
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("0.0.0")
            .to_string();
        let tarball_bytes = raw.into_bytes();
        self.register_local_npm_package(LocalNpmPackage {
            name: pkg_name.to_string(),
            version,
            tarball_bytes,
        });
        Ok(true)
    }

    pub fn audit_events(&self) -> Vec<ArtifactProxyAuditEvent> {
        self.audit_events
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Starts (or returns existing) loopback-only `127.0.0.1:0` HTTP proxy server.
    pub async fn ensure_started(&self) -> Result<SocketAddr, ToolBrokerError> {
        if let Ok(g) = self.server.lock() {
            if let Some(h) = g.as_ref() {
                return Ok(h.addr);
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let creds = self.credentials.clone();
        let tokens = self.run_tokens.clone();
        let npm_pkgs = self.local_npm_packages.clone();
        let upstream_id = self
            .opencode_upstream_registry_id
            .read()
            .ok()
            .and_then(|g| g.clone());
        let audit = self.audit_events.clone();
        let client = self
            .http_client
            .read()
            .map_err(|_| ToolBrokerError::InvalidConfig("http client lock poisoned".into()))?
            .clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept_res = listener.accept() => {
                        let Ok((stream, _)) = accept_res else {
                            continue;
                        };
                        let io = TokioIo::new(stream);
                        let creds = creds.clone();
                        let tokens = tokens.clone();
                        let npm_pkgs = npm_pkgs.clone();
                        let upstream_id = upstream_id.clone();
                        let audit = audit.clone();
                        let client = client.clone();

                        tokio::spawn(async move {
                            let svc = service_fn(move |req| {
                                handle_proxy_request(
                                    req,
                                    addr,
                                    creds.clone(),
                                    tokens.clone(),
                                    npm_pkgs.clone(),
                                    upstream_id.clone(),
                                    audit.clone(),
                                    client.clone(),
                                )
                            });
                            let _ = http1::Builder::new().serve_connection(io, svc).await;
                        });
                    }
                }
            }
        });

        let mut g = self
            .server
            .lock()
            .map_err(|_| ToolBrokerError::InvalidConfig("server lock poisoned".into()))?;
        if let Some(existing) = g.as_ref() {
            let _ = shutdown_tx.send(());
            return Ok(existing.addr);
        }
        *g = Some(ServerHandle {
            addr,
            shutdown_tx: Some(shutdown_tx),
        });
        Ok(addr)
    }

    /// Issues an ephemeral per-Run proxy token and returns the loopback proxy URLs (no real
    /// credentials ever appear in the returned URLs, `.npmrc`, `settings.xml`, or env).
    pub async fn start_run_proxy(
        &self,
        run_id: &str,
        account_id: &str,
    ) -> Result<RunArtifactProxyHandle, ToolBrokerError> {
        rj_env_runtime::validate_safe_id(run_id)
            .map_err(|e| ToolBrokerError::InvalidConfig(e.to_string()))?;
        rj_env_runtime::validate_safe_id(account_id)
            .map_err(|e| ToolBrokerError::InvalidConfig(e.to_string()))?;

        let addr = self.ensure_started().await?;
        let token = Uuid::new_v4().simple().to_string();
        let expires_at = Utc::now() + ChronoDuration::seconds(DEFAULT_PROXY_TOKEN_TTL_SECS);
        {
            let mut g = self
                .run_tokens
                .lock()
                .map_err(|_| ToolBrokerError::InvalidConfig("run_tokens lock poisoned".into()))?;
            g.insert(
                run_id.to_string(),
                ActiveRunToken {
                    run_id: run_id.to_string(),
                    account_id: account_id.to_string(),
                    token: token.clone(),
                    expires_at,
                    revoked: false,
                },
            );
        }
        let base_url = format!("http://{addr}");
        let opencode_npm_registry_url = format!("{base_url}/opencode-npm");
        Ok(RunArtifactProxyHandle {
            run_id: run_id.to_string(),
            base_url,
            opencode_npm_registry_url,
            run_proxy_token: token,
            expires_at,
        })
    }

    /// Revokes the short-lived proxy token for `run_id`; subsequent requests are rejected with 401.
    pub fn stop_run_proxy(&self, run_id: &str) {
        if let Ok(mut g) = self.run_tokens.lock() {
            if let Some(entry) = g.get_mut(run_id) {
                entry.revoked = true;
            }
            g.remove(run_id);
        }
    }

    pub fn registry_proxy_url(&self, base_url: &str, registry_id: &str) -> String {
        format!("{}/registry/{registry_id}", base_url.trim_end_matches('/'))
    }

    /// Explicit fallback gate (06 §15.3, A19): when a build ecosystem cannot inject credentials via
    /// HTTP proxy, only permits writing a temporary credential file inside `run_home` on an
    /// explicitly authorized build/test Run, returning `UNSANDBOXED_FALLBACK_CREDENTIAL_WARNING`
    /// and never echoing the secret in logs or audit.
    pub fn inject_explicit_fallback_credential(
        &self,
        req: &FallbackCredentialRequest,
    ) -> Result<FallbackCredentialResult, ToolBrokerError> {
        if !req.explicitly_authorized_build_run {
            return Err(ToolBrokerError::InvalidConfig(
                "fallback credential injection rejected: Run is not an explicitly authorized build/test Run"
                    .into(),
            ));
        }
        let secret: SecretString = self
            .credentials
            .load_credential(&req.account_id, &req.registry_id)
            .map_err(|e| ToolBrokerError::InvalidConfig(e.to_string()))?
            .ok_or_else(|| {
                ToolBrokerError::InvalidConfig(format!(
                    "no OS-stored credential for registry '{}'",
                    req.registry_id
                ))
            })?;

        fs::create_dir_all(&req.run_home)?;
        let file_path = req
            .run_home
            .join(format!(".rj-fallback-{}.env", req.registry_id));
        let mut content = format!("{}={}\n", req.env_var_name, secret.expose());
        write_0600_file(&file_path, content.as_bytes())?;
        content.zeroize();

        push_proxy_audit(
            &self.audit_events,
            ArtifactProxyAuditAction::FallbackCredentialInjected,
            Some(&req.run_id),
            Some(&req.account_id),
            Some(&req.registry_id),
            format!("fallback://{}", req.registry_id),
            true,
            format!(
                "injected temporary fallback file for authorized build Run (secret redacted); warning: {}",
                UNSANDBOXED_FALLBACK_CREDENTIAL_WARNING
            ),
        );

        Ok(FallbackCredentialResult {
            warning: UNSANDBOXED_FALLBACK_CREDENTIAL_WARNING.to_string(),
            injected_file: file_path,
            cleanup_with_run_home: true,
        })
    }
}

fn write_0600_file(path: &Path, bytes: &[u8]) -> Result<(), ToolBrokerError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        f.flush()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes).map_err(ToolBrokerError::Io)
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_proxy_request(
    req: Request<Incoming>,
    listen_addr: SocketAddr,
    credentials: Arc<ArtifactCredentialManager>,
    run_tokens: Arc<Mutex<BTreeMap<String, ActiveRunToken>>>,
    local_npm_packages: Arc<RwLock<BTreeMap<String, LocalNpmPackage>>>,
    opencode_upstream_registry_id: Option<String>,
    audit: Arc<Mutex<Vec<ArtifactProxyAuditEvent>>>,
    client: reqwest::Client,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    // 1. Validate Host header strictly against loopback listener (DNS Rebinding defense).
    let expected_host_ip = format!("127.0.0.1:{}", listen_addr.port());
    let expected_host_lh = format!("localhost:{}", listen_addr.port());
    let host_ok = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| h == expected_host_ip || h == expected_host_lh);
    if !host_ok {
        return Ok(json_error_resp(
            StatusCode::FORBIDDEN,
            "invalid Host header (loopback only)",
        ));
    }

    let raw_path = req.uri().path().to_string();
    let raw_query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();

    // 2. Reject raw URL proxy attempts or arbitrary targets.
    if req.method() == Method::CONNECT || req.uri().scheme().is_some() {
        push_proxy_audit(
            &audit,
            ArtifactProxyAuditAction::UnregisteredRegistryBlocked,
            None,
            None,
            None,
            redact_path(&raw_path),
            false,
            "direct CONNECT / absolute-URI forwarding forbidden on ArtifactProxy",
        );
        return Ok(json_error_resp(
            StatusCode::FORBIDDEN,
            "arbitrary target forwarding forbidden",
        ));
    }

    // 3. Extract and verify short-lived per-Run proxy token.
    let (auth_token, effective_path) = extract_run_token_and_path(req.headers(), &raw_path);
    let Some(token_str) = auth_token else {
        push_proxy_audit(
            &audit,
            ArtifactProxyAuditAction::UnauthorizedTokenRejected,
            None,
            None,
            None,
            redact_path(&raw_path),
            false,
            "missing per-Run proxy token",
        );
        return Ok(json_error_resp(
            StatusCode::UNAUTHORIZED,
            "missing per-Run artifact proxy token",
        ));
    };

    let active_run = verify_active_run_token(&run_tokens, &token_str);
    let Some((run_id, account_id)) = active_run else {
        push_proxy_audit(
            &audit,
            ArtifactProxyAuditAction::UnauthorizedTokenRejected,
            None,
            None,
            None,
            redact_path(&effective_path),
            false,
            "invalid, expired, or revoked per-Run proxy token",
        );
        return Ok(json_error_resp(
            StatusCode::UNAUTHORIZED,
            "invalid or revoked per-Run artifact proxy token",
        ));
    };

    // 4. Read-only HTTP method enforcement (P1-19): only GET and HEAD are allowed by default.
    // Non-GET/HEAD requests on `/opencode-npm/` and `/registry/` MUST be rejected with 405,
    // audited, and MUST NEVER read credentials from the OS store or contact upstream.
    let is_read_only_method = req.method() == Method::GET || req.method() == Method::HEAD;
    if !is_read_only_method {
        let inferred_reg = effective_path
            .strip_prefix("/registry/")
            .and_then(|rest| rest.split('/').next())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                if effective_path.starts_with("/opencode-npm") {
                    Some("opencode-npm")
                } else {
                    None
                }
            });
        push_proxy_audit(
            &audit,
            ArtifactProxyAuditAction::MethodNotAllowedBlocked,
            Some(&run_id),
            Some(&account_id),
            inferred_reg,
            redact_path(&effective_path),
            false,
            format!(
                "HTTP method {} rejected by ArtifactProxy (only GET and HEAD are permitted)",
                req.method()
            ),
        );
        return Ok(method_not_allowed_resp());
    }

    // 5. Managed local npm source for OpenCode plugin dependencies (`/opencode-npm/...`).
    if let Some(npm_subpath) = effective_path.strip_prefix("/opencode-npm") {
        let sub = npm_subpath.trim_start_matches('/');
        if let Some(resp) = try_serve_local_npm(
            sub,
            listen_addr,
            &local_npm_packages,
            &run_id,
            &account_id,
            &audit,
        ) {
            return Ok(resp);
        }
        if let Some(ref reg_id) = opencode_upstream_registry_id {
            return forward_to_registered_registry(
                req,
                reg_id,
                sub,
                &raw_query,
                &run_id,
                &account_id,
                &credentials,
                &audit,
                &client,
            )
            .await;
        }
        push_proxy_audit(
            &audit,
            ArtifactProxyAuditAction::OpenCodeNpmServed,
            Some(&run_id),
            Some(&account_id),
            Some("opencode-npm"),
            format!("/opencode-npm/{sub}"),
            true,
            "managed local npm source returned offline 404 (public registry.npmjs.org blocked)",
        );
        return Ok(json_error_resp(
            StatusCode::NOT_FOUND,
            "package not present in managed local npm source",
        ));
    }

    // 5. Registered private artifact registry forwarding (`/registry/<registry_id>/...`).
    if let Some(rest) = effective_path.strip_prefix("/registry/") {
        let (registry_id, rel_path) = match rest.split_once('/') {
            Some((id, p)) => (id, p),
            None => (rest, ""),
        };
        return forward_to_registered_registry(
            req,
            registry_id,
            rel_path,
            &raw_query,
            &run_id,
            &account_id,
            &credentials,
            &audit,
            &client,
        )
        .await;
    }

    push_proxy_audit(
        &audit,
        ArtifactProxyAuditAction::UnregisteredRegistryBlocked,
        Some(&run_id),
        Some(&account_id),
        None,
        redact_path(&effective_path),
        false,
        "unknown ArtifactProxy route",
    );
    Ok(json_error_resp(
        StatusCode::FORBIDDEN,
        "unregistered artifact proxy route",
    ))
}

fn try_serve_local_npm(
    subpath: &str,
    listen_addr: SocketAddr,
    local_npm_packages: &Arc<RwLock<BTreeMap<String, LocalNpmPackage>>>,
    run_id: &str,
    account_id: &str,
    audit: &Arc<Mutex<Vec<ArtifactProxyAuditEvent>>>,
) -> Option<Response<Full<Bytes>>> {
    let decoded = subpath.replace("%2f", "/").replace("%2F", "/");
    let g = local_npm_packages.read().ok()?;

    for (pkg_name, pkg) in g.iter() {
        if decoded == *pkg_name || decoded == format!("{pkg_name}/{}", pkg.version) {
            let tarball_url = format!(
                "http://127.0.0.1:{}/opencode-npm/{}/-/pkg-{}.tgz",
                listen_addr.port(),
                pkg.name,
                pkg.version
            );
            let mut hasher = Sha256::new();
            hasher.update(&pkg.tarball_bytes);
            let sha256_hex = format!("{:x}", hasher.finalize());

            let manifest = serde_json::json!({
                "name": pkg.name,
                "dist-tags": { "latest": pkg.version },
                "versions": {
                    pkg.version.clone(): {
                        "name": pkg.name,
                        "version": pkg.version,
                        "dist": {
                            "tarball": tarball_url,
                            "integrity": format!("sha256-{sha256_hex}"),
                        }
                    }
                }
            });
            push_proxy_audit(
                audit,
                ArtifactProxyAuditAction::OpenCodeNpmServed,
                Some(run_id),
                Some(account_id),
                Some("opencode-npm"),
                format!("/opencode-npm/{decoded}"),
                true,
                format!(
                    "served local managed npm manifest for {}@{}",
                    pkg.name, pkg.version
                ),
            );
            return Some(
                Response::builder()
                    .status(StatusCode::OK)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(manifest.to_string())))
                    .unwrap(),
            );
        }

        let tarball_suffix = format!("{pkg_name}/-/pkg-{}.tgz", pkg.version);
        if decoded == tarball_suffix {
            push_proxy_audit(
                audit,
                ArtifactProxyAuditAction::OpenCodeNpmServed,
                Some(run_id),
                Some(account_id),
                Some("opencode-npm"),
                format!("/opencode-npm/{decoded}"),
                true,
                format!(
                    "served local managed npm tarball for {}@{}",
                    pkg.name, pkg.version
                ),
            );
            return Some(
                Response::builder()
                    .status(StatusCode::OK)
                    .header(http::header::CONTENT_TYPE, "application/octet-stream")
                    .body(Full::new(Bytes::from(pkg.tarball_bytes.clone())))
                    .unwrap(),
            );
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn forward_to_registered_registry(
    req: Request<Incoming>,
    registry_id: &str,
    rel_path: &str,
    raw_query: &str,
    run_id: &str,
    account_id: &str,
    credentials: &Arc<ArtifactCredentialManager>,
    audit: &Arc<Mutex<Vec<ArtifactProxyAuditEvent>>>,
    client: &reqwest::Client,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let reg = match credentials.get_registry(registry_id) {
        Ok(r) => r,
        Err(_) => {
            push_proxy_audit(
                audit,
                ArtifactProxyAuditAction::UnregisteredRegistryBlocked,
                Some(run_id),
                Some(account_id),
                Some(registry_id),
                format!("/registry/{registry_id}/{rel_path}"),
                false,
                format!("unregistered registry '{registry_id}' blocked"),
            );
            return Ok(json_error_resp(
                StatusCode::FORBIDDEN,
                "unregistered artifact registry blocked",
            ));
        }
    };

    let Ok(base_url) = Url::parse(&reg.canonical_base_url) else {
        return Ok(json_error_resp(
            StatusCode::FORBIDDEN,
            "invalid registered base URL",
        ));
    };
    let clean_rel = rel_path.trim_start_matches('/');
    if clean_rel.contains("..") {
        return Ok(json_error_resp(
            StatusCode::FORBIDDEN,
            "path traversal rejected",
        ));
    }
    let upstream_url_str = if clean_rel.is_empty() {
        format!(
            "{}{}",
            reg.canonical_base_url.trim_end_matches('/'),
            raw_query
        )
    } else {
        format!(
            "{}/{clean_rel}{raw_query}",
            reg.canonical_base_url.trim_end_matches('/')
        )
    };
    let Ok(upstream_url) = Url::parse(&upstream_url_str) else {
        return Ok(json_error_resp(
            StatusCode::BAD_REQUEST,
            "malformed upstream URL",
        ));
    };
    if upstream_url.host_str() != base_url.host_str()
        || upstream_url.port_or_known_default() != base_url.port_or_known_default()
        || upstream_url.scheme() != base_url.scheme()
    {
        return Ok(json_error_resp(
            StatusCode::FORBIDDEN,
            "upstream target host/scheme mismatch",
        ));
    }

    let method = req.method().clone();
    if method != Method::GET && method != Method::HEAD {
        push_proxy_audit(
            audit,
            ArtifactProxyAuditAction::MethodNotAllowedBlocked,
            Some(run_id),
            Some(account_id),
            Some(registry_id),
            format!("/registry/{registry_id}/{clean_rel}"),
            false,
            format!(
                "HTTP method {method} rejected before credential lookup (only GET and HEAD permitted)"
            ),
        );
        return Ok(method_not_allowed_resp());
    }
    let req_headers = req.headers().clone();
    let body_bytes = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(e) => {
            return Ok(json_error_resp(
                StatusCode::BAD_REQUEST,
                &format!("failed to read request body: {e}"),
            ));
        }
    };

    let mut builder = client.request(
        reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::GET),
        upstream_url.clone(),
    );
    for (name, value) in req_headers.iter() {
        if name == http::header::HOST
            || name == http::header::AUTHORIZATION
            || name == http::header::PROXY_AUTHORIZATION
            || name == http::header::CONTENT_LENGTH
        {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_bytes());
    }

    // Load real OS-stored credential ONLY at forward time, never exposing to virtual Home/env.
    match credentials.load_credential(account_id, registry_id) {
        Ok(Some(secret)) => {
            let mut header_val = match reg.auth_scheme {
                ArtifactAuthScheme::Bearer => format!("Bearer {}", secret.expose()),
                ArtifactAuthScheme::Basic => {
                    let raw = if secret.expose().contains(':') {
                        secret.expose().to_string()
                    } else {
                        format!("rj:{}", secret.expose())
                    };
                    let out = format!("Basic {}", BASE64_STD.encode(raw.as_bytes()));
                    drop(raw);
                    out
                }
            };
            builder = builder.header(reqwest::header::AUTHORIZATION, &header_val);
            header_val.zeroize();
        }
        Ok(None) => {}
        Err(e) => {
            return Ok(json_error_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("failed loading OS registry credential: {e}"),
            ));
        }
    }

    if !body_bytes.is_empty() {
        builder = builder.body(body_bytes.to_vec());
    }

    let upstream_resp = match builder.send().await {
        Ok(r) => r,
        Err(e) => {
            return Ok(json_error_resp(
                StatusCode::BAD_GATEWAY,
                &format!("upstream artifact registry error: {e:?}"),
            ));
        }
    };

    if upstream_resp.status().is_redirection() {
        let loc_raw = upstream_resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if let Ok(loc_url) = upstream_url.join(loc_raw) {
            if upstream_url.scheme() == "https" && loc_url.scheme() != "https" {
                push_proxy_audit(
                    audit,
                    ArtifactProxyAuditAction::ProtocolDowngradeBlocked,
                    Some(run_id),
                    Some(account_id),
                    Some(registry_id),
                    format!(
                        "{} -> {}",
                        upstream_url.origin().ascii_serialization(),
                        loc_url
                    ),
                    false,
                    "blocked https -> http protocol downgrade redirect",
                );
                return Ok(json_error_resp(
                    StatusCode::FORBIDDEN,
                    "protocol downgrade redirect blocked by ArtifactProxy",
                ));
            }
            if loc_url.host_str() != base_url.host_str()
                || loc_url.port_or_known_default() != base_url.port_or_known_default()
            {
                push_proxy_audit(
                    audit,
                    ArtifactProxyAuditAction::RedirectBlocked,
                    Some(run_id),
                    Some(account_id),
                    Some(registry_id),
                    format!(
                        "{} -> {}",
                        upstream_url.origin().ascii_serialization(),
                        loc_url
                    ),
                    false,
                    "blocked cross-host redirect from artifact registry",
                );
                return Ok(json_error_resp(
                    StatusCode::FORBIDDEN,
                    "cross-host redirect blocked by ArtifactProxy",
                ));
            }
        }
        push_proxy_audit(
            audit,
            ArtifactProxyAuditAction::RedirectBlocked,
            Some(run_id),
            Some(account_id),
            Some(registry_id),
            upstream_url.to_string(),
            false,
            "redirect from artifact registry blocked",
        );
        return Ok(json_error_resp(
            StatusCode::FORBIDDEN,
            "redirect blocked by ArtifactProxy",
        ));
    }

    let status = StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::OK);
    let content_type = upstream_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let bytes = upstream_resp.bytes().await.unwrap_or_default();

    let kind_label = match reg.kind {
        ArtifactRegistryKind::Maven => "maven",
        ArtifactRegistryKind::Npm => "npm",
        ArtifactRegistryKind::Generic => "generic",
    };
    push_proxy_audit(
        audit,
        ArtifactProxyAuditAction::ForwardAllowed,
        Some(run_id),
        Some(account_id),
        Some(registry_id),
        format!(
            "{}{}",
            base_url.origin().ascii_serialization(),
            upstream_url.path()
        ),
        true,
        format!("forwarded {kind_label} request -> status {status}"),
    );

    let mut resp_builder = Response::builder().status(status);
    if let Some(ct) = content_type {
        if let Ok(hv) = HeaderValue::from_str(&ct) {
            resp_builder = resp_builder.header(http::header::CONTENT_TYPE, hv);
        }
    }
    Ok(resp_builder.body(Full::new(bytes)).unwrap())
}

fn extract_run_token_and_path(headers: &HeaderMap, raw_path: &str) -> (Option<String>, String) {
    if let Some(auth) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            return (Some(tok.trim().to_string()), raw_path.to_string());
        }
        if let Some(b64) = auth
            .strip_prefix("Basic ")
            .or_else(|| auth.strip_prefix("basic "))
        {
            if let Ok(decoded) = BASE64_STD.decode(b64.trim()) {
                if let Ok(s) = String::from_utf8(decoded) {
                    if let Some((_, pass)) = s.split_once(':') {
                        return (Some(pass.to_string()), raw_path.to_string());
                    }
                }
            }
        }
    }
    if let Some(rest) = raw_path.strip_prefix("/r/") {
        if let Some((tok, tail)) = rest.split_once('/') {
            return (Some(tok.to_string()), format!("/{tail}"));
        }
    }
    (None, raw_path.to_string())
}

fn verify_active_run_token(
    run_tokens: &Arc<Mutex<BTreeMap<String, ActiveRunToken>>>,
    candidate: &str,
) -> Option<(String, String)> {
    let now = Utc::now();
    let g = run_tokens.lock().ok()?;
    for entry in g.values() {
        if !entry.revoked && entry.expires_at > now && constant_time_eq(candidate, &entry.token) {
            return Some((entry.run_id.clone(), entry.account_id.clone()));
        }
    }
    None
}

fn redact_path(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("/r/") {
        if let Some((_, tail)) = rest.split_once('/') {
            return format!("/r/[REDACTED]/{tail}");
        }
        return "/r/[REDACTED]".into();
    }
    path.to_string()
}

fn json_error_resp(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    let body = serde_json::json!({ "error": msg }).to_string();
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

fn method_not_allowed_resp() -> Response<Full<Bytes>> {
    let body = serde_json::json!({
        "error": "HTTP method not allowed on ArtifactProxy (read-only GET and HEAD only)"
    })
    .to_string();
    Response::builder()
        .status(StatusCode::METHOD_NOT_ALLOWED)
        .header(http::header::ALLOW, "GET, HEAD")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn push_proxy_audit(
    audit: &Arc<Mutex<Vec<ArtifactProxyAuditEvent>>>,
    action: ArtifactProxyAuditAction,
    run_id: Option<&str>,
    account_id: Option<&str>,
    registry_id: Option<&str>,
    redacted_target: String,
    allowed: bool,
    detail: impl Into<String>,
) {
    if let Ok(mut g) = audit.lock() {
        g.push(ArtifactProxyAuditEvent {
            event_id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            action,
            run_id: run_id.map(str::to_string),
            account_id: account_id.map(str::to_string),
            registry_id: registry_id.map(str::to_string),
            redacted_target,
            allowed,
            detail: detail.into(),
        });
    }
}
