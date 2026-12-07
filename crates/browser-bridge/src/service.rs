use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use reqwest::Method;
use rj_egress_proxy::{
    check_sensitive_content, redact_for_audit, ControlledFetchRequest, EgressError,
    EgressProxyService,
};
use rj_run_supervisor::LocalRunSupervisor;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;
use uuid::Uuid;

use crate::audit::{BrowserAuditAction, BrowserAuditEvent};
#[cfg(unix)]
use crate::cdp::start_filtered_cdp_session_proxy;
use crate::cdp::{
    build_chromium_launch_args, filter_outbound_cdp_command, CdpAuditSink, CdpClientSession,
    CdpSubmitAuthorizer, FilteredCdpProxyHandle,
};
use crate::error::BrowserBridgeError;
use crate::policy::{
    build_redacted_payload_preview, sha256_hex, BrowserApprovalMode, BrowserBridgePolicy,
    HumanSubmitApproval, SubmitApprovalPreview,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrowserNavigateResult {
    pub final_url: String,
    pub status: u16,
    pub content_type: Option<String>,
    pub resolved_ip: Option<String>,
    pub body_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrowserSubmitRequest {
    pub url: String,
    pub method: String,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    pub purpose: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrowserSubmitResult {
    pub final_url: String,
    pub status: u16,
    pub body_preview: String,
    pub approved_by: String,
}

struct StoredApproval {
    approval: HumanSubmitApproval,
    consumed: bool,
}

struct BrowserRunState {
    policy: BrowserBridgePolicy,
    approval_mode: BrowserApprovalMode,
    profile_dir: PathBuf,
    profile_lock_path: PathBuf,
    proxy_url: String,
    #[cfg_attr(not(unix), allow(dead_code))]
    chromium_pid: Option<u32>,
    cdp_session: Option<Arc<CdpClientSession>>,
    filtered_cdp_proxy: Option<FilteredCdpProxyHandle>,
    approvals: BTreeMap<String, StoredApproval>,
}

#[cfg(target_os = "macos")]
pub const BUNDLED_CHROMIUM_REL_PATH: &str =
    "chromium/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing";
#[cfg(target_os = "windows")]
pub const BUNDLED_CHROMIUM_REL_PATH: &str = r"chromium\chrome.exe";
#[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
pub const BUNDLED_CHROMIUM_REL_PATH: &str = "chromium/chrome";

/// Discovers the managed Chromium binary, strictly preferring the bundled Chromium component
/// over explicit overrides (`RJ_CHROMIUM_BIN`) and OS system Chrome fallback.
pub fn resolve_managed_chromium_binary(
    bundled_runtime_root: Option<&Path>,
    explicit_override: Option<&Path>,
) -> Option<(PathBuf, &'static str)> {
    let mut candidates: Vec<(PathBuf, &'static str)> = Vec::new();
    if let Some(root) = bundled_runtime_root {
        candidates.push((root.join(BUNDLED_CHROMIUM_REL_PATH), "bundled"));
    }
    if let Ok(rt_root) = std::env::var("RJ_RUNTIME_ROOT") {
        if !rt_root.trim().is_empty() {
            candidates.push((
                PathBuf::from(rt_root).join(BUNDLED_CHROMIUM_REL_PATH),
                "bundled",
            ));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            candidates.push((
                exe_dir
                    .join("../Resources/runtime")
                    .join(BUNDLED_CHROMIUM_REL_PATH),
                "bundled",
            ));
            candidates.push((
                exe_dir.join("runtime").join(BUNDLED_CHROMIUM_REL_PATH),
                "bundled",
            ));
        }
    }

    if let Some(p) = explicit_override {
        candidates.push((p.to_path_buf(), "override"));
    }
    if let Ok(env_p) = std::env::var("RJ_CHROMIUM_BIN") {
        if !env_p.trim().is_empty() {
            candidates.push((PathBuf::from(env_p), "override"));
        }
    }

    #[cfg(target_os = "macos")]
    {
        candidates.push((
            PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            "system_fallback",
        ));
        candidates.push((
            PathBuf::from("/Applications/Chromium.app/Contents/MacOS/Chromium"),
            "system_fallback",
        ));
    }
    #[cfg(target_os = "windows")]
    {
        candidates.push((
            PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            "system_fallback",
        ));
        candidates.push((
            PathBuf::from(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
            "system_fallback",
        ));
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        candidates.push((PathBuf::from("/usr/bin/chromium"), "system_fallback"));
        candidates.push((PathBuf::from("/usr/bin/google-chrome"), "system_fallback"));
    }

    for (p, src) in candidates {
        if p.is_file() {
            return Some((p, src));
        }
    }
    None
}

/// Controlled Browser Bridge (01 §8, A02, A17):
/// - Isolated per-Run temporary browser profile & supervisor lock registration
/// - All outbound traffic pinned through `EgressProxyService` (SSRF & DNS Rebinding protection)
/// - Default read-only navigation (GET/HEAD)
/// - Non-GET submission requires explicit per-action human approval even in `FullPermission` mode
/// - Intercepts and cancels file chooser & blocks CDP `DOM.setFileInputFiles`
/// - Disables WebSocket, WebRTC, `file://`, and webpage clipboard reads
#[derive(Clone)]
pub struct BrowserBridgeService {
    egress_proxy: Arc<EgressProxyService>,
    runs: Arc<RwLock<BTreeMap<String, Arc<Mutex<BrowserRunState>>>>>,
    audit_log: Arc<Mutex<Vec<BrowserAuditEvent>>>,
    bundled_chromium_path: Arc<RwLock<Option<PathBuf>>>,
}

impl BrowserBridgeService {
    pub fn new(egress_proxy: Arc<EgressProxyService>) -> Self {
        Self {
            egress_proxy,
            runs: Arc::new(RwLock::new(BTreeMap::new())),
            audit_log: Arc::new(Mutex::new(Vec::new())),
            bundled_chromium_path: Arc::new(RwLock::new(None)),
        }
    }

    pub fn set_bundled_chromium_path(&self, path: Option<PathBuf>) {
        if let Ok(mut g) = self.bundled_chromium_path.write() {
            *g = path;
        }
    }

    pub fn bundled_chromium_path(&self) -> Option<PathBuf> {
        self.bundled_chromium_path
            .read()
            .ok()
            .and_then(|g| g.clone())
    }

    pub fn resolve_chromium_binary(
        &self,
        explicit_override: Option<&Path>,
    ) -> Result<(PathBuf, &'static str), BrowserBridgeError> {
        if let Some(bundled) = self.bundled_chromium_path() {
            if bundled.is_file() {
                return Ok((bundled, "bundled"));
            }
        }
        resolve_managed_chromium_binary(None, explicit_override).ok_or_else(|| {
            BrowserBridgeError::Runtime(
                "未找到随包受管 Chromium 组件或可用的系统浏览器后备路径".into(),
            )
        })
    }

    pub async fn launch_default_managed_chromium(
        &self,
        run_id: &str,
        supervisor: &LocalRunSupervisor,
        headless: bool,
    ) -> Result<String, BrowserBridgeError> {
        let (bin, source) = self.resolve_chromium_binary(None)?;
        let project_id = self
            .get_run_arc(run_id)
            .ok()
            .and_then(|arc| {
                arc.lock()
                    .ok()
                    .map(|st| st.policy.egress_policy.project_id.clone())
            })
            .unwrap_or_default();
        self.record_audit(BrowserAuditEvent::new(
            run_id,
            &project_id,
            BrowserAuditAction::ProfileCreated,
            bin.display().to_string(),
            None,
            None,
            true,
            format!("resolved managed Chromium via {source}"),
        ));
        self.launch_managed_chromium(run_id, &bin, supervisor, headless)
            .await
    }

    pub fn egress_proxy(&self) -> &Arc<EgressProxyService> {
        &self.egress_proxy
    }

    fn record_audit(&self, event: BrowserAuditEvent) {
        if let Ok(mut guard) = self.audit_log.lock() {
            guard.push(event);
        }
    }

    pub fn audit_events(&self) -> Vec<BrowserAuditEvent> {
        self.audit_log.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn audit_events_for_run(&self, run_id: &str) -> Vec<BrowserAuditEvent> {
        self.audit_events()
            .into_iter()
            .filter(|e| e.run_id == run_id)
            .collect()
    }

    fn get_run_arc(&self, run_id: &str) -> Result<Arc<Mutex<BrowserRunState>>, BrowserBridgeError> {
        self.runs
            .read()
            .ok()
            .and_then(|g| g.get(run_id).cloned())
            .ok_or_else(|| BrowserBridgeError::RunNotPrepared(run_id.to_string()))
    }

    pub fn set_approval_mode(
        &self,
        run_id: &str,
        mode: BrowserApprovalMode,
    ) -> Result<(), BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let mut st = arc
            .lock()
            .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
        st.approval_mode = mode;
        Ok(())
    }

    pub fn approval_mode(&self, run_id: &str) -> Result<BrowserApprovalMode, BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let st = arc
            .lock()
            .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
        Ok(st.approval_mode)
    }

    /// Prepares an isolated temporary browser profile for `run_id`, starts the Run's
    /// `EgressProxyService` loopback proxy, and registers the profile lock in `RunSupervisor`
    /// if a supervisor is provided (01 §8). Never reads personal browser profiles.
    pub async fn prepare_run(
        &self,
        run_id: &str,
        profile_parent_dir: &Path,
        policy: BrowserBridgePolicy,
        approval_mode: BrowserApprovalMode,
        supervisor: Option<&LocalRunSupervisor>,
    ) -> Result<PathBuf, BrowserBridgeError> {
        let profile_dir = profile_parent_dir.join(format!("browser-profile-{run_id}"));
        fs::create_dir_all(&profile_dir).map_err(|e| {
            BrowserBridgeError::Runtime(format!("create isolated browser profile failed: {e}"))
        })?;
        let lock_path = profile_dir.join("SingletonLock");
        fs::write(&lock_path, format!("run:{run_id}\n")).map_err(|e| {
            BrowserBridgeError::Runtime(format!("create browser profile lock failed: {e}"))
        })?;
        if let Some(sup) = supervisor {
            // Best-effort if the run is registered in supervisor; errors propagate if run missing.
            let _ = sup.register_browser_profile_lock(run_id, lock_path.clone());
        }

        let proxy_url = self
            .egress_proxy
            .start_run_proxy(run_id, Some(policy.egress_policy.clone()))
            .await?;

        let project_id = policy.egress_policy.project_id.clone();
        let state = BrowserRunState {
            policy,
            approval_mode,
            profile_dir: profile_dir.clone(),
            profile_lock_path: lock_path,
            proxy_url,
            chromium_pid: None,
            cdp_session: None,
            filtered_cdp_proxy: None,
            approvals: BTreeMap::new(),
        };

        if let Ok(mut guard) = self.runs.write() {
            guard.insert(run_id.to_string(), Arc::new(Mutex::new(state)));
        }

        self.record_audit(BrowserAuditEvent::new(
            run_id,
            project_id,
            BrowserAuditAction::ProfileCreated,
            profile_dir.display().to_string(),
            None,
            None,
            true,
            "isolated temporary browser profile prepared",
        ));

        Ok(profile_dir)
    }

    /// Launches a real Chromium/Chrome process as a `RunSupervisor::spawn_managed_root` child
    /// wired strictly through `EgressProxyService` and private `--remote-debugging-pipe` fds
    /// (zero raw unauthenticated loopback CDP TCP ports), attaching `CdpClientSession` and a
    /// filtered CDP proxy endpoint (`ws://127.0.0.1:<port>`).
    pub async fn launch_managed_chromium(
        &self,
        run_id: &str,
        chromium_binary: &Path,
        supervisor: &LocalRunSupervisor,
        headless: bool,
    ) -> Result<String, BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let (profile_dir, profile_lock_path, proxy_url, policy) = {
            let st = arc
                .lock()
                .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
            (
                st.profile_dir.clone(),
                st.profile_lock_path.clone(),
                st.proxy_url.clone(),
                st.policy.clone(),
            )
        };
        supervisor.register_browser_profile_lock(run_id, profile_lock_path)?;

        let launch_args = build_chromium_launch_args(&profile_dir, &proxy_url, headless);
        let mut cmd = Command::new(chromium_binary);
        cmd.args(&launch_args)
            .env_clear()
            .env("HOME", &profile_dir)
            .env("TMPDIR", &profile_dir)
            .env("TEMP", &profile_dir)
            .env("TMP", &profile_dir)
            .env("HTTP_PROXY", &proxy_url)
            .env("HTTPS_PROXY", &proxy_url)
            .env("http_proxy", &proxy_url)
            .env("https_proxy", &proxy_url)
            .env("NO_PROXY", "127.0.0.1,localhost,::1")
            .env("no_proxy", "127.0.0.1,localhost,::1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            if let Ok(sysroot) = std::env::var("SystemRoot") {
                cmd.env("SystemRoot", sysroot);
            }
            if let Ok(pf) = std::env::var("ProgramFiles") {
                cmd.env("ProgramFiles", pf);
            }
            cmd.env("USERPROFILE", &profile_dir);
        }

        #[cfg(not(unix))]
        {
            let _ = (&cmd, &policy);
            Err(BrowserBridgeError::Runtime(
                "--remote-debugging-pipe transport requires Unix fd 3/4 wiring; raw --remote-debugging-port is disabled"
                    .into(),
            ))
        }

        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::process::CommandExt;

            let (r_to_chrome, w_to_chrome) = create_cloexec_pipe()?;
            let (r_from_chrome, w_from_chrome) = create_cloexec_pipe()?;
            let r_raw = r_to_chrome.as_raw_fd();
            let w_raw = w_from_chrome.as_raw_fd();

            // Safety: `pre_exec` runs in the forked child before `exec` and only invokes
            // async-signal-safe `dup`/`dup2`/`fcntl`/`close` on the two pipe fds.
            unsafe {
                cmd.pre_exec(move || {
                    if r_raw == 4 && w_raw == 3 {
                        let tmp = libc::dup(r_raw);
                        if tmp < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        if libc::dup2(w_raw, 4) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        if libc::dup2(tmp, 3) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        let _ = libc::close(tmp);
                    } else if w_raw == 3 {
                        if libc::dup2(w_raw, 4) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        if libc::dup2(r_raw, 3) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    } else {
                        if r_raw != 3 && libc::dup2(r_raw, 3) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        if w_raw != 4 && libc::dup2(w_raw, 4) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    for target in [3, 4] {
                        let fl = libc::fcntl(target, libc::F_GETFD);
                        if fl < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        if libc::fcntl(target, libc::F_SETFD, fl & !libc::FD_CLOEXEC) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }

            let pid = supervisor.spawn_managed_root(run_id, cmd)?;
            drop(r_to_chrome);
            drop(w_from_chrome);

            set_nonblocking_fd(w_to_chrome.as_raw_fd())?;
            set_nonblocking_fd(r_from_chrome.as_raw_fd())?;
            let pipe_write =
                tokio::net::unix::pipe::Sender::from_owned_fd(w_to_chrome).map_err(|e| {
                    BrowserBridgeError::Runtime(format!("wrap CDP pipe writer failed: {e}"))
                })?;
            let pipe_read = tokio::net::unix::pipe::Receiver::from_owned_fd(r_from_chrome)
                .map_err(|e| {
                    BrowserBridgeError::Runtime(format!("wrap CDP pipe reader failed: {e}"))
                })?;

            let audit_sink = self.make_audit_sink();
            let authorizer = self.make_submit_authorizer();

            let session = CdpClientSession::connect_pipe_and_harden(
                pipe_read,
                pipe_write,
                run_id.to_string(),
                policy.egress_policy.project_id.clone(),
                policy,
                Arc::clone(&self.egress_proxy),
                authorizer,
                audit_sink,
            )
            .await?;

            let filtered_proxy = start_filtered_cdp_session_proxy(Arc::clone(&session)).await?;
            let filtered_ws_url = filtered_proxy.ws_url.clone();

            if let Ok(mut st) = arc.lock() {
                st.chromium_pid = Some(pid);
                st.cdp_session = Some(session);
                st.filtered_cdp_proxy = Some(filtered_proxy);
            }

            Ok(filtered_ws_url)
        }
    }

    pub fn filtered_cdp_ws_url(&self, run_id: &str) -> Option<String> {
        let arc = self.get_run_arc(run_id).ok()?;
        let st = arc.lock().ok()?;
        st.filtered_cdp_proxy.as_ref().map(|h| h.ws_url.clone())
    }

    pub fn cdp_session(&self, run_id: &str) -> Option<Arc<CdpClientSession>> {
        let arc = self.get_run_arc(run_id).ok()?;
        let st = arc.lock().ok()?;
        st.cdp_session.clone()
    }

    /// Cleans up the Run's CDP session, proxy, and temporary isolated browser profile.
    pub fn cleanup_run(&self, run_id: &str) {
        self.egress_proxy.stop_run_proxy(run_id);
        let removed = self.runs.write().ok().and_then(|mut g| g.remove(run_id));
        if let Some(arc) = removed {
            if let Ok(mut st) = arc.lock() {
                if let Some(sess) = st.cdp_session.take() {
                    sess.close();
                }
                if let Some(proxy) = st.filtered_cdp_proxy.take() {
                    proxy.shutdown();
                }
                let _ = fs::remove_dir_all(&st.profile_dir);
                self.record_audit(BrowserAuditEvent::new(
                    run_id,
                    st.policy.egress_policy.project_id.clone(),
                    BrowserAuditAction::ProfileCleaned,
                    st.profile_dir.display().to_string(),
                    None,
                    None,
                    true,
                    "isolated browser profile cleaned",
                ));
            }
        }
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    fn make_audit_sink(&self) -> CdpAuditSink {
        let this = self.clone();
        Arc::new(move |ev| {
            this.record_audit(ev);
        })
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    fn make_submit_authorizer(&self) -> CdpSubmitAuthorizer {
        let this = self.clone();
        Arc::new(move |run_id, method, url, body| {
            this.consume_matching_approval(run_id, method, url, body)
        })
    }

    fn check_url_scheme_and_policy(
        &self,
        run_id: &str,
        policy: &BrowserBridgePolicy,
        raw_url: &str,
    ) -> Result<(), BrowserBridgeError> {
        let trimmed = raw_url.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("file://") && !policy.allow_file_scheme {
            let redacted = redact_for_audit(trimmed, &policy.egress_policy);
            self.record_audit(BrowserAuditEvent::new(
                run_id,
                &policy.egress_policy.project_id,
                BrowserAuditAction::FileSchemeBlocked,
                redacted,
                None,
                None,
                false,
                "blocked file:// URL",
            ));
            return Err(BrowserBridgeError::FileSchemeBlocked);
        }
        if (lower.starts_with("ws://") || lower.starts_with("wss://")) && !policy.allow_websocket {
            let redacted = redact_for_audit(trimmed, &policy.egress_policy);
            self.record_audit(BrowserAuditEvent::new(
                run_id,
                &policy.egress_policy.project_id,
                BrowserAuditAction::WebSocketBlocked,
                redacted,
                None,
                None,
                false,
                "blocked WebSocket URL",
            ));
            return Err(BrowserBridgeError::WebSocketBlocked);
        }
        Ok(())
    }

    /// Default read-only navigation (`GET` only). Validates URL, SSRF/DNS-Rebinding,
    /// scheme (`file://`, `ws://`, `wss://` blocked), URL length, and sensitive terms.
    /// If a live Chromium CDP session is attached, drives the real page; otherwise fetches via
    /// `EgressProxyService::fetch_url` with single-resolution pinned IP.
    pub async fn navigate_readonly(
        &self,
        run_id: &str,
        raw_url: &str,
        purpose: &str,
    ) -> Result<BrowserNavigateResult, BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let (policy, cdp_opt) = {
            let st = arc
                .lock()
                .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
            (st.policy.clone(), st.cdp_session.clone())
        };
        let redacted_url = redact_for_audit(raw_url, &policy.egress_policy);

        self.check_url_scheme_and_policy(run_id, &policy, raw_url)?;

        if let Some(cdp) = cdp_opt {
            if let Err(err) = self
                .egress_proxy
                .evaluate_url_with_policy(Some(run_id), &policy.egress_policy, purpose, raw_url)
                .await
            {
                self.record_audit(BrowserAuditEvent::new(
                    run_id,
                    &policy.egress_policy.project_id,
                    BrowserAuditAction::EgressBlocked,
                    redacted_url,
                    Some("GET".to_string()),
                    None,
                    false,
                    err.to_string(),
                ));
                return Err(BrowserBridgeError::Egress(err));
            }

            cdp.navigate(raw_url).await?;
            let mut text = String::new();
            for _ in 0..25 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                text = cdp.read_document_text().await.unwrap_or_default();
                if !text.trim().is_empty() {
                    break;
                }
            }
            self.record_audit(BrowserAuditEvent::new(
                run_id,
                &policy.egress_policy.project_id,
                BrowserAuditAction::Navigate,
                redacted_url,
                Some("GET".to_string()),
                None,
                true,
                "navigated read-only via CDP",
            ));
            return Ok(BrowserNavigateResult {
                final_url: raw_url.to_string(),
                status: 200,
                content_type: Some("text/html".to_string()),
                resolved_ip: None,
                body_preview: text,
            });
        }

        let res = self
            .egress_proxy
            .fetch_url(
                Some(run_id),
                &policy.egress_policy,
                ControlledFetchRequest {
                    url: raw_url.to_string(),
                    purpose: purpose.to_string(),
                    method: "GET".to_string(),
                    headers: BTreeMap::new(),
                },
            )
            .await;

        match res {
            Ok(resp) => {
                let preview = String::from_utf8_lossy(&resp.body).into_owned();
                self.record_audit(BrowserAuditEvent::new(
                    run_id,
                    &policy.egress_policy.project_id,
                    BrowserAuditAction::Navigate,
                    redact_for_audit(&resp.final_url, &policy.egress_policy),
                    Some("GET".to_string()),
                    None,
                    true,
                    format!("navigated read-only status={}", resp.status),
                ));
                Ok(BrowserNavigateResult {
                    final_url: resp.final_url,
                    status: resp.status,
                    content_type: resp.content_type,
                    resolved_ip: Some(resp.resolved_ip),
                    body_preview: preview,
                })
            }
            Err(err) => {
                self.record_audit(BrowserAuditEvent::new(
                    run_id,
                    &policy.egress_policy.project_id,
                    BrowserAuditAction::EgressBlocked,
                    redacted_url,
                    Some("GET".to_string()),
                    None,
                    false,
                    err.to_string(),
                ));
                Err(BrowserBridgeError::Egress(err))
            }
        }
    }

    /// Builds a human-reviewable preview for a non-GET submission (`external.send`, 01 §8 / 06 §13.2).
    pub async fn request_submit_preview(
        &self,
        run_id: &str,
        req: &BrowserSubmitRequest,
    ) -> Result<SubmitApprovalPreview, BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let policy = {
            let st = arc
                .lock()
                .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
            st.policy.clone()
        };
        let method = req.method.trim().to_ascii_uppercase();
        if method == "GET" || method == "HEAD" {
            return Err(BrowserBridgeError::Runtime(
                "request_submit_preview is only for non-GET methods".into(),
            ));
        }

        self.check_url_scheme_and_policy(run_id, &policy, &req.url)?;
        self.egress_proxy
            .evaluate_url_with_policy(Some(run_id), &policy.egress_policy, &req.purpose, &req.url)
            .await?;

        let parsed = Url::parse(&req.url)
            .map_err(|e| BrowserBridgeError::Egress(EgressError::InvalidUrl(e.to_string())))?;
        let domain = parsed.host_str().unwrap_or("unknown").to_string();
        let redacted_url = redact_for_audit(&req.url, &policy.egress_policy);
        let redacted_payload_preview = build_redacted_payload_preview(
            &req.body,
            &policy.egress_policy,
            policy.max_payload_preview_bytes,
        );
        let body_lossy = String::from_utf8_lossy(&req.body);
        let sensitive_blocked_reason = check_sensitive_content(&body_lossy, &policy.egress_policy)
            .err()
            .map(|e| e.to_string());

        Ok(SubmitApprovalPreview {
            approval_id: Uuid::new_v4().to_string(),
            run_id: run_id.to_string(),
            domain,
            method,
            redacted_url,
            redacted_payload_preview,
            payload_sha256: sha256_hex(&req.body),
            content_type: req.content_type.clone(),
            sensitive_blocked_reason,
        })
    }

    /// Registers a single-use human approval for an exact `(run_id, method, url, payload_sha256)`.
    pub fn grant_submit_approval(
        &self,
        approval: HumanSubmitApproval,
    ) -> Result<(), BrowserBridgeError> {
        let arc = self.get_run_arc(&approval.run_id)?;
        let mut st = arc
            .lock()
            .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
        let id = approval.approval_id.clone();
        st.approvals.insert(
            id,
            StoredApproval {
                approval,
                consumed: false,
            },
        );
        Ok(())
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    fn consume_matching_approval(
        &self,
        run_id: &str,
        method: &str,
        url: &str,
        body: &[u8],
    ) -> Result<String, BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let mut st = arc
            .lock()
            .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
        let norm_method = method.trim().to_ascii_uppercase();
        let digest = sha256_hex(body);

        let matched_key = st.approvals.iter().find_map(|(k, stored)| {
            if !stored.consumed
                && stored.approval.approved
                && stored.approval.run_id == run_id
                && stored.approval.method.eq_ignore_ascii_case(&norm_method)
                && stored.approval.url == url
                && stored.approval.payload_sha256 == digest
            {
                Some(k.clone())
            } else {
                None
            }
        });

        let Some(key) = matched_key else {
            return Err(BrowserBridgeError::HumanApprovalRequired {
                method: norm_method,
                url: url.to_string(),
            });
        };
        let entry = st.approvals.get_mut(&key).expect("matched key exists");
        entry.consumed = true;
        Ok(entry.approval.approved_by.clone())
    }

    /// Executes a non-GET submission (`POST`, `PUT`, `PATCH`, `DELETE`).
    /// - Always requires an explicit single-use `HumanSubmitApproval` (even if `approval_mode` is
    ///   `FullPermission`, per 06 §13.2 & A17!).
    /// - Blocks SSRF/DNS-rebinding via `EgressProxyService::evaluate_url_with_policy` + pinned IP.
    /// - Blocks sensitive content (workspace secrets / project identifiers) in URL or payload.
    pub async fn submit_non_get(
        &self,
        run_id: &str,
        req: BrowserSubmitRequest,
        approval_id: Option<&str>,
    ) -> Result<BrowserSubmitResult, BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let policy = {
            let st = arc
                .lock()
                .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
            st.policy.clone()
        };

        let method = req.method.trim().to_ascii_uppercase();
        if method == "GET" || method == "HEAD" {
            return Err(BrowserBridgeError::Runtime(
                "use navigate_readonly for GET/HEAD requests".into(),
            ));
        }

        let redacted_url = redact_for_audit(&req.url, &policy.egress_policy);
        let payload_preview = build_redacted_payload_preview(
            &req.body,
            &policy.egress_policy,
            policy.max_payload_preview_bytes,
        );

        self.check_url_scheme_and_policy(run_id, &policy, &req.url)?;

        let eval = match self
            .egress_proxy
            .evaluate_url_with_policy(Some(run_id), &policy.egress_policy, &req.purpose, &req.url)
            .await
        {
            Ok(res) => res,
            Err(err) => {
                self.record_audit(BrowserAuditEvent::new(
                    run_id,
                    &policy.egress_policy.project_id,
                    BrowserAuditAction::EgressBlocked,
                    redacted_url,
                    Some(method),
                    Some(payload_preview),
                    false,
                    err.to_string(),
                ));
                return Err(BrowserBridgeError::Egress(err));
            }
        };

        let body_lossy = String::from_utf8_lossy(&req.body);
        if let Err(err) = check_sensitive_content(&body_lossy, &policy.egress_policy) {
            self.record_audit(BrowserAuditEvent::new(
                run_id,
                &policy.egress_policy.project_id,
                BrowserAuditAction::NonGetSubmit,
                redacted_url,
                Some(method),
                Some(payload_preview),
                false,
                format!("blocked sensitive payload: {err}"),
            ));
            return Err(BrowserBridgeError::Egress(err));
        }

        // Non-GET submissions ALWAYS require single-use per-action human approval (P2-59, 06 §13.2).
        let approver = {
            let Some(aid) = approval_id else {
                let err = BrowserBridgeError::HumanApprovalRequired {
                    method: method.clone(),
                    url: req.url.clone(),
                };
                self.record_audit(BrowserAuditEvent::new(
                    run_id,
                    &policy.egress_policy.project_id,
                    BrowserAuditAction::NonGetSubmit,
                    redacted_url,
                    Some(method),
                    Some(payload_preview),
                    false,
                    err.to_string(),
                ));
                return Err(err);
            };
            let digest = sha256_hex(&req.body);
            let mut st = arc
                .lock()
                .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
            let Some(stored) = st.approvals.get_mut(aid) else {
                let err = BrowserBridgeError::InvalidApproval(format!(
                    "approval '{aid}' not found for run '{run_id}'"
                ));
                drop(st);
                self.record_audit(BrowserAuditEvent::new(
                    run_id,
                    &policy.egress_policy.project_id,
                    BrowserAuditAction::NonGetSubmit,
                    redacted_url,
                    Some(method),
                    Some(payload_preview),
                    false,
                    err.to_string(),
                ));
                return Err(err);
            };
            if stored.consumed {
                let err = BrowserBridgeError::InvalidApproval("approval already consumed".into());
                drop(st);
                self.record_audit(BrowserAuditEvent::new(
                    run_id,
                    &policy.egress_policy.project_id,
                    BrowserAuditAction::NonGetSubmit,
                    redacted_url,
                    Some(method),
                    Some(payload_preview),
                    false,
                    err.to_string(),
                ));
                return Err(err);
            }
            if !stored.approval.approved {
                let err = BrowserBridgeError::InvalidApproval("human denied submission".into());
                drop(st);
                self.record_audit(BrowserAuditEvent::new(
                    run_id,
                    &policy.egress_policy.project_id,
                    BrowserAuditAction::NonGetSubmit,
                    redacted_url,
                    Some(method),
                    Some(payload_preview),
                    false,
                    err.to_string(),
                ));
                return Err(err);
            }
            if stored.approval.run_id != run_id
                || !stored.approval.method.eq_ignore_ascii_case(&method)
                || stored.approval.url != req.url
                || stored.approval.payload_sha256 != digest
            {
                let err = BrowserBridgeError::InvalidApproval(
                    "approval does not match run/method/url/payload digest".into(),
                );
                drop(st);
                self.record_audit(BrowserAuditEvent::new(
                    run_id,
                    &policy.egress_policy.project_id,
                    BrowserAuditAction::NonGetSubmit,
                    redacted_url,
                    Some(method),
                    Some(payload_preview),
                    false,
                    err.to_string(),
                ));
                return Err(err);
            }
            stored.consumed = true;
            stored.approval.approved_by.clone()
        };

        // Pin resolved IP directly via reqwest `resolve(...)` with redirects disabled (no re-resolve TOCTOU).
        let parsed = Url::parse(&req.url)
            .map_err(|e| BrowserBridgeError::Egress(EgressError::InvalidUrl(e.to_string())))?;
        let port = parsed.port_or_known_default().unwrap_or(80);
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy();
        if let Some(host) = parsed.host_str() {
            builder = builder.resolve(host, std::net::SocketAddr::new(eval.pinned_ip, port));
        }
        let client = builder
            .build()
            .map_err(|e| BrowserBridgeError::Runtime(format!("HTTP client build failed: {e}")))?;
        let req_method = Method::from_bytes(method.as_bytes())
            .map_err(|e| BrowserBridgeError::Runtime(format!("invalid HTTP method: {e}")))?;
        let mut r_builder = client.request(req_method, parsed).body(req.body);
        if let Some(ct) = &req.content_type {
            r_builder = r_builder.header(reqwest::header::CONTENT_TYPE, ct);
        }

        let resp = r_builder
            .send()
            .await
            .map_err(|e| BrowserBridgeError::Runtime(format!("submission request failed: {e}")))?;
        let status = resp.status().as_u16();
        let body_bytes = resp
            .bytes()
            .await
            .map_err(|e| BrowserBridgeError::Runtime(format!("read response failed: {e}")))?;
        let body_preview = String::from_utf8_lossy(&body_bytes).into_owned();

        self.record_audit(BrowserAuditEvent::new(
            run_id,
            &policy.egress_policy.project_id,
            BrowserAuditAction::NonGetSubmit,
            redacted_url,
            Some(method),
            Some(payload_preview),
            true,
            format!("non-GET submitted status={status} approved_by={approver}"),
        ));

        Ok(BrowserSubmitResult {
            final_url: req.url,
            status,
            body_preview,
            approved_by: approver,
        })
    }

    /// Intercepts a file chooser dialog attempt (`<input type="file">`, `showOpenFilePicker`),
    /// always blocking automatic upload of workspace or local files when `allow_file_chooser == false`.
    pub fn intercept_file_chooser(
        &self,
        run_id: &str,
        target_page: &str,
        attempted_files: &[PathBuf],
    ) -> Result<(), BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let policy = arc
            .lock()
            .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?
            .policy
            .clone();
        if !policy.allow_file_chooser {
            let summary = attempted_files
                .iter()
                .map(|p| redact_for_audit(&p.display().to_string(), &policy.egress_policy))
                .collect::<Vec<_>>()
                .join(", ");
            self.record_audit(BrowserAuditEvent::new(
                run_id,
                &policy.egress_policy.project_id,
                BrowserAuditAction::FileChooserBlocked,
                redact_for_audit(target_page, &policy.egress_policy),
                None,
                if summary.is_empty() {
                    None
                } else {
                    Some(summary)
                },
                false,
                "file chooser intercepted and cancelled",
            ));
            return Err(BrowserBridgeError::FileChooserBlocked);
        }
        Ok(())
    }

    /// Intercepts a raw CDP command before dispatch (e.g. blocking `DOM.setFileInputFiles`).
    pub fn intercept_cdp_command(
        &self,
        run_id: &str,
        method: &str,
        params: &Value,
    ) -> Result<(), BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let policy = arc
            .lock()
            .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?
            .policy
            .clone();
        if let Err(err) = filter_outbound_cdp_command(method, params, &policy) {
            let action = match &err {
                BrowserBridgeError::CdpSetFileInputFilesBlocked => {
                    BrowserAuditAction::CdpSetFileInputFilesBlocked
                }
                BrowserBridgeError::FileChooserBlocked => BrowserAuditAction::FileChooserBlocked,
                BrowserBridgeError::FileSchemeBlocked => BrowserAuditAction::FileSchemeBlocked,
                BrowserBridgeError::WebSocketBlocked => BrowserAuditAction::WebSocketBlocked,
                BrowserBridgeError::WebRtcBlocked => BrowserAuditAction::WebRtcBlocked,
                BrowserBridgeError::ClipboardReadBlocked => {
                    BrowserAuditAction::ClipboardReadBlocked
                }
                _ => BrowserAuditAction::EgressBlocked,
            };
            let redacted_params = redact_for_audit(&params.to_string(), &policy.egress_policy);
            self.record_audit(BrowserAuditEvent::new(
                run_id,
                &policy.egress_policy.project_id,
                action,
                method,
                Some("CDP".to_string()),
                Some(redacted_params),
                false,
                err.to_string(),
            ));
            return Err(err);
        }
        Ok(())
    }

    /// Checks whether a WebSocket connection is permitted (default blocked per 01 §8 / A02).
    pub fn check_websocket_allowed(
        &self,
        run_id: &str,
        ws_url: &str,
    ) -> Result<(), BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let policy = arc
            .lock()
            .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?
            .policy
            .clone();
        if !policy.allow_websocket {
            self.record_audit(BrowserAuditEvent::new(
                run_id,
                &policy.egress_policy.project_id,
                BrowserAuditAction::WebSocketBlocked,
                redact_for_audit(ws_url, &policy.egress_policy),
                Some("WS".to_string()),
                None,
                false,
                "WebSocket outbound disabled by browser bridge policy",
            ));
            return Err(BrowserBridgeError::WebSocketBlocked);
        }
        Ok(())
    }

    /// Checks whether WebRTC peer/data channel creation is permitted (default blocked per 01 §8 / A02).
    pub fn check_webrtc_allowed(
        &self,
        run_id: &str,
        origin: &str,
    ) -> Result<(), BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let policy = arc
            .lock()
            .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?
            .policy
            .clone();
        if !policy.allow_webrtc {
            self.record_audit(BrowserAuditEvent::new(
                run_id,
                &policy.egress_policy.project_id,
                BrowserAuditAction::WebRtcBlocked,
                redact_for_audit(origin, &policy.egress_policy),
                Some("WEBRTC".to_string()),
                None,
                false,
                "WebRTC disabled by browser bridge policy",
            ));
            return Err(BrowserBridgeError::WebRtcBlocked);
        }
        Ok(())
    }

    /// Checks whether reading clipboard into a webpage is permitted (default blocked per 01 §8).
    pub fn check_clipboard_read_allowed(
        &self,
        run_id: &str,
        origin: &str,
    ) -> Result<(), BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let policy = arc
            .lock()
            .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?
            .policy
            .clone();
        if !policy.allow_clipboard_read {
            self.record_audit(BrowserAuditEvent::new(
                run_id,
                &policy.egress_policy.project_id,
                BrowserAuditAction::ClipboardReadBlocked,
                redact_for_audit(origin, &policy.egress_policy),
                None,
                None,
                false,
                "clipboard read into webpage blocked",
            ));
            return Err(BrowserBridgeError::ClipboardReadBlocked);
        }
        Ok(())
    }

    /// Helper to send `DOM.setFileInputFiles` if a live CDP session is attached (for testing bypass rejection).
    pub async fn cdp_set_file_input_files(
        &self,
        run_id: &str,
        node_id: i64,
        files: Vec<PathBuf>,
    ) -> Result<(), BrowserBridgeError> {
        let params = json!({
            "nodeId": node_id,
            "files": files.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        });
        self.intercept_cdp_command(run_id, "DOM.setFileInputFiles", &params)?;
        if let Some(sess) = self.cdp_session(run_id) {
            let _ = sess
                .send_filtered_cdp("DOM.setFileInputFiles", params)
                .await?;
        }
        Ok(())
    }
}

/// Helper to build a JSON `DOM.setFileInputFiles` CDP message.
pub fn make_cdp_set_file_input_files_payload(node_id: i64, files: &[&str]) -> Value {
    json!({
        "nodeId": node_id,
        "files": files,
    })
}

#[cfg(unix)]
fn create_cloexec_pipe() -> Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd), BrowserBridgeError>
{
    use std::os::fd::FromRawFd;
    let mut fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(BrowserBridgeError::Runtime(format!(
            "pipe() failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let read_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
    let write_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
    for fd in [fds[0], fds[1]] {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 {
            unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        }
    }
    Ok((read_fd, write_fd))
}

#[cfg(unix)]
fn set_nonblocking_fd(fd: std::os::fd::RawFd) -> Result<(), BrowserBridgeError> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(BrowserBridgeError::Runtime(format!(
            "fcntl(F_GETFL) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0 {
        return Err(BrowserBridgeError::Runtime(format!(
            "fcntl(F_SETFL, O_NONBLOCK) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}
