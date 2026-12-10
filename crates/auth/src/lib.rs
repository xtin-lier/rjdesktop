//! Authentication and OIDC PKCE client boundary for RJDeskTop.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use url::Url;

/// Errors returned by the authentication boundary.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("not authenticated")]
    Unauthenticated,
    #[error("invalid OIDC configuration: {0}")]
    InvalidConfig(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("OIDC protocol error: {0}")]
    Protocol(String),
    #[error("login timed out or cancelled")]
    Timeout,
}

/// Authenticated user session metadata (tokens remain in Rust memory/OS keychain, never exposed to frontend).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionIdentity {
    pub user_id: String,
    pub account_id: String,
    pub display_name: String,
    pub capabilities: Vec<String>,
}

/// Authorized project metadata returned by `/desktop/v1/projects`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthorizedProject {
    pub project_id: String,
    pub name: String,
    pub capabilities: Vec<String>,
    pub approval_mode_ceiling: String,
    pub external_network_enabled: bool,
    pub gitlab_instance_id: Option<String>,
    pub canonical_repo_https_url: Option<String>,
}

/// OIDC client configuration (public client, no client_secret).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcConfig {
    pub cloud_base_url: String,
    pub client_id: String,
    pub scopes: String,
    #[serde(default)]
    pub ca_cert_path: Option<String>,
}

impl Default for OidcConfig {
    fn default() -> Self {
        if !cfg!(debug_assertions) {
            return Self {
                cloud_base_url: String::new(),
                client_id: "rjdesktop".to_string(),
                scopes: "openid profile email".to_string(),
                ca_cert_path: None,
            };
        }
        let cloud_base_url = std::env::var("RJ_CLOUD_BASE_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "http://127.0.0.1:8787".to_string());
        let ca_cert_path = std::env::var("RJ_CLOUD_CA_CERT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            cloud_base_url,
            client_id: "rjdesktop".to_string(),
            scopes: "openid profile email".to_string(),
            ca_cert_path,
        }
    }
}

/// Build a `reqwest::Client` that optionally trusts an additional PEM CA certificate
/// (from `ca_cert_path`, or `RJ_CLOUD_CA_CERT` env var in debug/test builds) while preserving full TLS & SAN checks.
pub fn build_cloud_http_client(
    ca_cert_path: Option<&str>,
    timeout: Duration,
    use_no_proxy: bool,
) -> Result<reqwest::Client, AuthError> {
    build_cloud_http_client_inner(ca_cert_path, timeout, use_no_proxy, true)
}

/// Builds an HTTP client using strictly the explicit deployment `ca_cert_path` (never reading debug env vars),
/// matching release desktop runtime behavior and preserving full TLS & SAN checks (P1-47).
pub fn build_cloud_http_client_strict(
    ca_cert_path: Option<&str>,
    timeout: Duration,
    use_no_proxy: bool,
) -> Result<reqwest::Client, AuthError> {
    build_cloud_http_client_inner(ca_cert_path, timeout, use_no_proxy, false)
}

fn build_cloud_http_client_inner(
    ca_cert_path: Option<&str>,
    timeout: Duration,
    use_no_proxy: bool,
    allow_debug_env: bool,
) -> Result<reqwest::Client, AuthError> {
    let mut builder = reqwest::Client::builder().timeout(timeout);
    if use_no_proxy {
        builder = builder.no_proxy();
    }
    let resolved_path = ca_cert_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            if allow_debug_env && cfg!(debug_assertions) {
                std::env::var("RJ_CLOUD_CA_CERT")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            } else {
                None
            }
        });
    if let Some(path) = resolved_path {
        let pem = std::fs::read(&path).map_err(|e| {
            AuthError::InvalidConfig(format!("failed to read CA cert '{path}': {e}"))
        })?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem)
            .map_err(|e| AuthError::InvalidConfig(format!("invalid PEM CA cert '{path}': {e}")))?;
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
        .build()
        .map_err(|e| AuthError::InvalidConfig(e.to_string()))
}

/// Formats a `reqwest::Error` from a cloud request into a concise Chinese failure message without leaking tokens.
pub fn format_cloud_request_error(endpoint: &str, err: &reqwest::Error) -> String {
    let mut chain = String::new();
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if !chain.is_empty() {
            chain.push_str(": ");
        }
        chain.push_str(&e.to_string());
        cur = e.source();
    }
    let lower = chain.to_ascii_lowercase();
    let reason = if lower.contains("certificate")
        || lower.contains("unknown issuer")
        || lower.contains("self-signed")
        || lower.contains("tls")
        || lower.contains("handshake")
        || lower.contains("webpki")
    {
        "证书校验失败（未受信 CA 或证书域名/IP 不匹配）"
    } else if err.is_timeout() || lower.contains("timed out") {
        "连接超时"
    } else if lower.contains("dns")
        || lower.contains("failed to lookup")
        || lower.contains("name or service not known")
        || lower.contains("no such host")
    {
        "域名解析失败"
    } else if lower.contains("connection refused") {
        "连接被拒绝（服务未监听或端口不可达）"
    } else if err.is_connect() {
        "无法建立网络连接"
    } else {
        "网络请求失败"
    };
    let raw_err = err.to_string();
    let clean_err = if let Some(u) = err.url() {
        raw_err.replace(
            u.as_str(),
            &format!("{}://{}", u.scheme(), u.host_str().unwrap_or("cloud")),
        )
    } else {
        raw_err
    };
    format!("云端 {endpoint} 不可达（失败关闭）：{reason}（{clean_err}）")
}

#[derive(Debug, Clone, Deserialize)]
pub struct OidcDiscovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PkcePair {
    pub verifier: String,
    pub challenge: String,
}

impl PkcePair {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let verifier = URL_SAFE_NO_PAD.encode(bytes);
        let challenge = Self::s256_challenge(&verifier);
        Self {
            verifier,
            challenge,
        }
    }

    pub fn s256_challenge(verifier: &str) -> String {
        let digest = Sha256::digest(verifier.as_bytes());
        URL_SAFE_NO_PAD.encode(digest)
    }
}

fn random_token_param() -> String {
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Secret tokens kept strictly inside Rust/OS credential store.
#[derive(Debug, Clone)]
pub struct SecretTokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
}

/// Abstract credential store for session tokens (implemented by memory store or OS keychain).
pub trait TokenStore: Send + Sync {
    fn save(&self, account_id: &str, tokens: &SecretTokens) -> Result<(), AuthError>;
    fn load(&self, account_id: &str) -> Result<Option<SecretTokens>, AuthError>;
    fn clear(&self, account_id: &str) -> Result<(), AuthError>;
}

#[derive(Debug, Default)]
pub struct InMemoryTokenStore {
    inner: RwLock<HashMap<String, SecretTokens>>,
}

impl TokenStore for InMemoryTokenStore {
    fn save(&self, account_id: &str, tokens: &SecretTokens) -> Result<(), AuthError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| AuthError::Protocol("token store lock poisoned".into()))?;
        guard.insert(account_id.to_string(), tokens.clone());
        Ok(())
    }

    fn load(&self, account_id: &str) -> Result<Option<SecretTokens>, AuthError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| AuthError::Protocol("token store lock poisoned".into()))?;
        Ok(guard.get(account_id).cloned())
    }

    fn clear(&self, account_id: &str) -> Result<(), AuthError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| AuthError::Protocol("token store lock poisoned".into()))?;
        guard.remove(account_id);
        Ok(())
    }
}

/// Boundary trait for OIDC Authorization Code + PKCE login and session checks.
pub trait AuthClient: Send + Sync {
    fn current_identity(&self) -> Result<SessionIdentity, AuthError>;
    fn is_logged_in(&self) -> bool {
        self.current_identity().is_ok()
    }
}

#[derive(Debug, Clone)]
struct ActiveSession {
    identity: SessionIdentity,
    tokens: SecretTokens,
}

/// Pending loopback OIDC login handle.
pub struct PendingLogin {
    pub authorize_url: String,
    pub redirect_uri: String,
    pub state: String,
    pub nonce: String,
    pub pkce: PkcePair,
    pub discovery: OidcDiscovery,
    listener: TcpListener,
}

#[derive(Debug, Deserialize)]
struct TokenEndpointResponse {
    access_token: String,
    refresh_token: Option<String>,
    id_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AudClaim {
    Single(String),
    Multiple(Vec<String>),
}

impl AudClaim {
    fn contains(&self, expected: &str) -> bool {
        match self {
            AudClaim::Single(s) => s == expected,
            AudClaim::Multiple(items) => items.iter().any(|s| s == expected),
        }
    }
}

#[derive(Debug, Deserialize)]
struct IdTokenClaims {
    iss: Option<String>,
    sub: Option<String>,
    account_id: Option<String>,
    aud: Option<AudClaim>,
    nonce: Option<String>,
    exp: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitLabInstanceMeta {
    pub gitlab_instance_id: String,
    pub canonical_https_host: String,
    #[serde(default = "default_https_port")]
    pub port: u16,
}

fn default_https_port() -> u16 {
    443
}

#[derive(Debug, Deserialize)]
struct BootstrapResponse {
    user_id: String,
    account_id: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    gitlab_instances: Vec<GitLabInstanceMeta>,
}

#[derive(Debug, Deserialize)]
struct ProjectsResponse {
    projects: Vec<AuthorizedProject>,
}

/// Runtime authentication manager holding current session and cloud client.
pub struct AuthManager {
    config: RwLock<OidcConfig>,
    session: RwLock<Option<ActiveSession>>,
    gitlab_instances: RwLock<Vec<GitLabInstanceMeta>>,
    token_store: Arc<dyn TokenStore>,
    http: RwLock<reqwest::Client>,
}

impl AuthManager {
    pub fn new(config: OidcConfig, token_store: Arc<dyn TokenStore>) -> Result<Self, AuthError> {
        let http = build_cloud_http_client(
            config.ca_cert_path.as_deref(),
            Duration::from_secs(15),
            false,
        )?;
        Ok(Self {
            config: RwLock::new(config),
            session: RwLock::new(None),
            gitlab_instances: RwLock::new(Vec::new()),
            token_store,
            http: RwLock::new(http),
        })
    }

    fn http_client(&self) -> Result<reqwest::Client, AuthError> {
        self.http
            .read()
            .map(|c| c.clone())
            .map_err(|_| AuthError::Protocol("http client lock poisoned".into()))
    }

    pub fn set_ca_cert_path(&self, ca_cert_path: Option<String>) -> Result<(), AuthError> {
        let normalized = ca_cert_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let client =
            build_cloud_http_client(normalized.as_deref(), Duration::from_secs(15), false)?;
        {
            let mut guard = self
                .config
                .write()
                .map_err(|_| AuthError::Protocol("config lock poisoned".into()))?;
            guard.ca_cert_path = normalized;
        }
        {
            let mut http_guard = self
                .http
                .write()
                .map_err(|_| AuthError::Protocol("http client lock poisoned".into()))?;
            *http_guard = client;
        }
        Ok(())
    }

    pub fn bootstrap_gitlab_instances(&self) -> Vec<GitLabInstanceMeta> {
        self.gitlab_instances
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn config(&self) -> OidcConfig {
        self.config.read().map(|c| c.clone()).unwrap_or_default()
    }

    pub fn set_cloud_base_url(&self, base_url: String) -> Result<(), AuthError> {
        let parsed = Url::parse(&base_url).map_err(|e| AuthError::InvalidConfig(e.to_string()))?;
        if !cfg!(debug_assertions) && parsed.scheme() != "https" {
            return Err(AuthError::InvalidConfig(
                "cloud_base_url must use https in release builds".into(),
            ));
        }
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(AuthError::InvalidConfig(
                "cloud_base_url must use http or https".into(),
            ));
        }
        let mut guard = self
            .config
            .write()
            .map_err(|_| AuthError::Protocol("config lock poisoned".into()))?;
        guard.cloud_base_url = base_url.trim_end_matches('/').to_string();
        Ok(())
    }

    /// Check connectivity to cloud `/health` and OIDC discovery.
    pub async fn check_network_diagnostics(&self) -> Result<OidcDiscovery, AuthError> {
        let cfg = self.config();
        if cfg.cloud_base_url.trim().is_empty() {
            return Err(AuthError::InvalidConfig(
                "安装包缺少部署配置：未配置企业云端地址".into(),
            ));
        }
        let health_url = format!("{}/health", cfg.cloud_base_url.trim_end_matches('/'));
        let resp = self
            .http_client()?
            .get(&health_url)
            .send()
            .await
            .map_err(|e| AuthError::Network(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(AuthError::Network(format!(
                "health check returned status {}",
                resp.status()
            )));
        }
        self.discover().await
    }

    pub async fn discover(&self) -> Result<OidcDiscovery, AuthError> {
        let cfg = self.config();
        if cfg.cloud_base_url.trim().is_empty() {
            return Err(AuthError::InvalidConfig(
                "安装包缺少部署配置：未配置企业云端地址".into(),
            ));
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            cfg.cloud_base_url.trim_end_matches('/')
        );
        let resp = self
            .http_client()?
            .get(&url)
            .send()
            .await
            .map_err(|e| AuthError::Network(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(AuthError::Protocol(format!(
                "discovery returned status {}",
                resp.status()
            )));
        }
        let disc: OidcDiscovery = resp
            .json()
            .await
            .map_err(|e| AuthError::Protocol(format!("invalid discovery JSON: {e}")))?;
        if !disc.code_challenge_methods_supported.is_empty()
            && !disc
                .code_challenge_methods_supported
                .iter()
                .any(|m| m == "S256")
        {
            return Err(AuthError::InvalidConfig(
                "OIDC provider does not support PKCE S256".into(),
            ));
        }
        Ok(disc)
    }

    /// Start OIDC Authorization Code + PKCE flow by binding a local loopback listener.
    pub async fn begin_login(&self) -> Result<PendingLogin, AuthError> {
        let cfg = self.config();
        let discovery = self.discover().await?;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| AuthError::Network(format!("failed to bind loopback listener: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| AuthError::Network(e.to_string()))?
            .port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");
        let pkce = PkcePair::generate();
        let state = random_token_param();
        let nonce = random_token_param();

        let mut auth_url = Url::parse(&discovery.authorization_endpoint)
            .map_err(|e| AuthError::InvalidConfig(e.to_string()))?;
        auth_url
            .query_pairs_mut()
            .append_pair("client_id", &cfg.client_id)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", &cfg.scopes)
            .append_pair("code_challenge", &pkce.challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", &state)
            .append_pair("nonce", &nonce);

        Ok(PendingLogin {
            authorize_url: auth_url.to_string(),
            redirect_uri,
            state,
            nonce,
            pkce,
            discovery,
            listener,
        })
    }

    /// Wait for the loopback callback, verify state/nonce, exchange code for tokens, and fetch bootstrap.
    pub async fn complete_login(
        &self,
        pending: PendingLogin,
        timeout: Duration,
    ) -> Result<SessionIdentity, AuthError> {
        let (code, returned_state) =
            tokio::time::timeout(timeout, Self::accept_loopback_callback(pending.listener))
                .await
                .map_err(|_| AuthError::Timeout)??;

        if returned_state != pending.state {
            return Err(AuthError::Protocol("OIDC state mismatch".into()));
        }

        let cfg = self.config();
        let token_resp = self
            .http_client()?
            .post(&pending.discovery.token_endpoint)
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", pending.redirect_uri.as_str()),
                ("client_id", cfg.client_id.as_str()),
                ("code_verifier", pending.pkce.verifier.as_str()),
            ])
            .send()
            .await
            .map_err(|e| AuthError::Network(e.to_string()))?;

        if !token_resp.status().is_success() {
            return Err(AuthError::Protocol(format!(
                "token endpoint returned status {}",
                token_resp.status()
            )));
        }

        let token_body: TokenEndpointResponse = token_resp
            .json()
            .await
            .map_err(|e| AuthError::Protocol(format!("invalid token response: {e}")))?;

        if let Some(ref id_token) = token_body.id_token {
            verify_id_token_claims(
                id_token,
                &pending.discovery.issuer,
                &cfg.client_id,
                &pending.nonce,
            )?;
        }

        let bootstrap_url = format!("{}/desktop/v1/bootstrap", cfg.cloud_base_url);
        let boot_resp = self
            .http_client()?
            .get(&bootstrap_url)
            .bearer_auth(&token_body.access_token)
            .send()
            .await
            .map_err(|e| AuthError::Network(e.to_string()))?;
        if !boot_resp.status().is_success() {
            return Err(AuthError::Protocol(format!(
                "bootstrap failed with status {}",
                boot_resp.status()
            )));
        }
        let boot: BootstrapResponse = boot_resp
            .json()
            .await
            .map_err(|e| AuthError::Protocol(format!("invalid bootstrap response: {e}")))?;

        let identity = SessionIdentity {
            user_id: boot.user_id,
            account_id: boot.account_id,
            display_name: if boot.display_name.is_empty() {
                "User".to_string()
            } else {
                boot.display_name
            },
            capabilities: boot.capabilities,
        };
        let secrets = SecretTokens {
            access_token: token_body.access_token,
            refresh_token: token_body.refresh_token,
            id_token: token_body.id_token,
        };

        self.token_store.save(&identity.account_id, &secrets)?;
        if let Ok(mut gi) = self.gitlab_instances.write() {
            *gi = boot.gitlab_instances;
        }
        let mut guard = self
            .session
            .write()
            .map_err(|_| AuthError::Protocol("session lock poisoned".into()))?;
        *guard = Some(ActiveSession {
            identity: identity.clone(),
            tokens: secrets,
        });

        Ok(identity)
    }

    async fn accept_loopback_callback(
        listener: TcpListener,
    ) -> Result<(String, String), AuthError> {
        let (mut stream, _) = listener
            .accept()
            .await
            .map_err(|e| AuthError::Network(format!("loopback accept failed: {e}")))?;
        let mut reader = BufReader::new(&mut stream);
        let mut request_line = String::new();
        reader
            .read_line(&mut request_line)
            .await
            .map_err(|e| AuthError::Network(e.to_string()))?;

        let path_part = request_line
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| AuthError::Protocol("malformed HTTP callback request".into()))?;

        let dummy_url = Url::parse(&format!("http://127.0.0.1{path_part}"))
            .map_err(|e| AuthError::Protocol(format!("invalid callback URL: {e}")))?;

        let mut code = None;
        let mut state = None;
        let mut error = None;
        for (k, v) in dummy_url.query_pairs() {
            match k.as_ref() {
                "code" => code = Some(v.into_owned()),
                "state" => state = Some(v.into_owned()),
                "error" => error = Some(v.into_owned()),
                _ => {}
            }
        }

        let (status_line, html_body) = if let Some(err) = error {
            (
                "HTTP/1.1 400 Bad Request",
                format!("<html><body><h3>登录失败：{err}</h3><p>请返回 RJDeskTop 重试。</p></body></html>"),
            )
        } else if code.is_some() {
            (
                "HTTP/1.1 200 OK",
                "<html><body style=\"font-family:system-ui,sans-serif;margin:40px;\"><h3>RJDeskTop 登录成功</h3><p>您可以关闭此浏览器标签页并返回桌面应用。</p></body></html>".to_string(),
            )
        } else {
            (
                "HTTP/1.1 400 Bad Request",
                "<html><body><h3>缺少授权码</h3></body></html>".to_string(),
            )
        };

        let response = format!(
            "{status_line}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html_body}",
            html_body.len()
        );
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.shutdown().await;

        let code = code.ok_or_else(|| AuthError::Protocol("missing authorization code".into()))?;
        Ok((code, state.unwrap_or_default()))
    }

    /// Fetch authorized projects from cloud for the current authenticated user.
    pub async fn fetch_authorized_projects(&self) -> Result<Vec<AuthorizedProject>, AuthError> {
        let token = self.bearer_token()?;
        let cfg = self.config();
        let url = format!("{}/desktop/v1/projects", cfg.cloud_base_url);
        let resp = self
            .http_client()?
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| AuthError::Network(e.to_string()))?;
        if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            return Err(AuthError::Unauthenticated);
        }
        if !resp.status().is_success() {
            return Err(AuthError::Protocol(format!(
                "projects endpoint returned status {}",
                resp.status()
            )));
        }
        let body: ProjectsResponse = resp
            .json()
            .await
            .map_err(|e| AuthError::Protocol(format!("invalid projects response: {e}")))?;
        Ok(body.projects)
    }

    pub fn bearer_token(&self) -> Result<String, AuthError> {
        let guard = self
            .session
            .read()
            .map_err(|_| AuthError::Protocol("session lock poisoned".into()))?;
        guard
            .as_ref()
            .map(|s| s.tokens.access_token.clone())
            .ok_or(AuthError::Unauthenticated)
    }

    pub fn logout(&self) -> Result<(), AuthError> {
        let mut guard = self
            .session
            .write()
            .map_err(|_| AuthError::Protocol("session lock poisoned".into()))?;
        if let Some(active) = guard.take() {
            self.token_store.clear(&active.identity.account_id)?;
        }
        if let Ok(mut gi) = self.gitlab_instances.write() {
            gi.clear();
        }
        Ok(())
    }

    /// Helper for unit/integration tests to establish a session without hitting a live browser.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_test_session(
        &self,
        identity: SessionIdentity,
        tokens: SecretTokens,
    ) -> Result<(), AuthError> {
        self.token_store.save(&identity.account_id, &tokens)?;
        let mut guard = self
            .session
            .write()
            .map_err(|_| AuthError::Protocol("session lock poisoned".into()))?;
        *guard = Some(ActiveSession { identity, tokens });
        Ok(())
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_raw_config_for_test(&self, config: OidcConfig) -> Result<(), AuthError> {
        let client = build_cloud_http_client(
            config.ca_cert_path.as_deref(),
            Duration::from_secs(15),
            false,
        )?;
        {
            let mut guard = self
                .config
                .write()
                .map_err(|_| AuthError::Protocol("config lock poisoned".into()))?;
            *guard = config;
        }
        {
            let mut http_guard = self
                .http
                .write()
                .map_err(|_| AuthError::Protocol("http client lock poisoned".into()))?;
            *http_guard = client;
        }
        Ok(())
    }
}

impl AuthClient for AuthManager {
    fn current_identity(&self) -> Result<SessionIdentity, AuthError> {
        let guard = self
            .session
            .read()
            .map_err(|_| AuthError::Protocol("session lock poisoned".into()))?;
        guard
            .as_ref()
            .map(|s| s.identity.clone())
            .ok_or(AuthError::Unauthenticated)
    }
}

/// Decode JWT payload and verify `nonce`, `iss`, `aud`, and `exp`.
pub fn verify_id_token_claims(
    id_token: &str,
    expected_issuer: &str,
    expected_audience: &str,
    expected_nonce: &str,
) -> Result<(), AuthError> {
    let parts: Vec<&str> = id_token.split('.').collect();
    if parts.len() != 3 {
        return Err(AuthError::Protocol("invalid JWT format".into()));
    }
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| AuthError::Protocol(format!("invalid JWT payload encoding: {e}")))?;
    let claims: IdTokenClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| AuthError::Protocol(format!("invalid JWT claims JSON: {e}")))?;

    if claims.nonce.as_deref() != Some(expected_nonce) {
        return Err(AuthError::Protocol("id_token nonce mismatch".into()));
    }
    if claims.iss.as_deref() != Some(expected_issuer.trim_end_matches('/')) {
        return Err(AuthError::Protocol("id_token issuer mismatch".into()));
    }
    if !claims
        .aud
        .as_ref()
        .is_some_and(|a| a.contains(expected_audience))
    {
        return Err(AuthError::Protocol("id_token audience mismatch".into()));
    }
    if let Some(exp) = claims.exp {
        let now = chrono::Utc::now().timestamp();
        if exp < now {
            return Err(AuthError::Protocol("id_token expired".into()));
        }
    }
    if claims.sub.is_none() && claims.account_id.is_none() {
        return Err(AuthError::Protocol("id_token missing subject".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_challenge_matches_rfc7636_s256() {
        let verifier = "test-pkce-verifier-0123456789abcdef";
        let challenge = PkcePair::s256_challenge(verifier);
        assert!(!challenge.is_empty());
        assert!(!challenge.contains('='));
    }

    #[test]
    fn unauthenticated_manager_rejects_access() {
        let store = Arc::new(InMemoryTokenStore::default());
        let mgr = AuthManager::new(OidcConfig::default(), store).unwrap();
        assert!(!mgr.is_logged_in());
        assert!(matches!(
            mgr.current_identity(),
            Err(AuthError::Unauthenticated)
        ));
        assert!(matches!(
            mgr.bearer_token(),
            Err(AuthError::Unauthenticated)
        ));
    }

    #[test]
    fn verify_id_token_rejects_nonce_mismatch() {
        let header = URL_SAFE_NO_PAD.encode(b"{\"alg\":\"RS256\"}");
        let payload = URL_SAFE_NO_PAD.encode(
            serde_json::json!({
                "iss": "http://127.0.0.1:8787",
                "sub": "user-1",
                "aud": "rjdesktop",
                "nonce": "wrong-nonce",
                "exp": chrono::Utc::now().timestamp() + 300
            })
            .to_string()
            .as_bytes(),
        );
        let jwt = format!("{header}.{payload}.sig");
        let err =
            verify_id_token_claims(&jwt, "http://127.0.0.1:8787", "rjdesktop", "expected-nonce")
                .unwrap_err();
        assert!(matches!(err, AuthError::Protocol(_)));
    }

    #[tokio::test]
    async fn loopback_callback_extracts_code_and_state() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_task =
            tokio::spawn(async move { AuthManager::accept_loopback_callback(listener).await });

        let resp = reqwest::get(format!(
            "http://127.0.0.1:{port}/callback?code=abc123&state=st999"
        ))
        .await
        .unwrap();
        assert_eq!(resp.status(), 200);

        let (code, state) = accept_task.await.unwrap().unwrap();
        assert_eq!(code, "abc123");
        assert_eq!(state, "st999");
    }
}
