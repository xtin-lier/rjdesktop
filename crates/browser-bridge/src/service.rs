use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::Method;
use rj_egress_proxy::{
    check_sensitive_content, redact_for_audit, ControlledFetchRequest, EgressError,
    EgressProxyService,
};
use rj_run_supervisor::{LocalRunSupervisor, RunSupervisor};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::oneshot;
use url::Url;
use uuid::Uuid;

use crate::audit::{BrowserAuditAction, BrowserAuditEvent};
use crate::cdp::{
    build_chromium_launch_args, filter_outbound_cdp_command, start_filtered_cdp_session_proxy,
    CdpAuditSink, CdpClientSession, CdpInteractiveSubmitHook, CdpSubmitAuthorizer,
    FilteredCdpProxyHandle,
};
use crate::error::BrowserBridgeError;
use crate::policy::{
    build_redacted_payload_preview, check_role_personal_info, parse_submit_fields_for_display,
    sha256_hex, BrowserApprovalMode, BrowserBridgePolicy, BrowserControlMode, HumanSubmitApproval,
    SubmitApprovalPreview, SubmitApprovalStatus, SubmitInitiator,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrowserReadingFocus {
    pub label: String,
    pub excerpt: String,
    #[serde(default)]
    pub x_pct: u16,
    #[serde(default)]
    pub y_pct: u16,
    #[serde(default)]
    pub width_pct: u16,
    #[serde(default)]
    pub height_pct: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrowserPageRecord {
    pub page_id: String,
    pub timestamp: DateTime<Utc>,
    pub url: String,
    pub title: String,
    pub method: String,
    pub status: u16,
    pub body_preview: String,
    #[serde(default)]
    pub snapshot_png_base64: Option<String>,
    #[serde(default)]
    pub reading_focus: Option<BrowserReadingFocus>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrowserBlockedRecord {
    pub event_id: String,
    pub timestamp: DateTime<Utc>,
    pub kind: String,
    pub target: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrowserSubmitApprovalRecord {
    pub approval_id: String,
    pub run_id: String,
    pub timestamp: DateTime<Utc>,
    pub title: String,
    pub method: String,
    pub domain: String,
    pub url: String,
    pub fields: Vec<(String, String)>,
    pub payload_sha256: String,
    pub status: SubmitApprovalStatus,
    pub initiated_by: SubmitInitiator,
    #[serde(default)]
    pub sensitive_blocked_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrowserSessionView {
    pub run_id: String,
    pub task_id: String,
    pub project_id: String,
    pub role_id: String,
    pub role_name: String,
    pub cli: String,
    pub engine_label: String,
    pub control_mode: BrowserControlMode,
    pub cdp_attached: bool,
    pub started_at: DateTime<Utc>,
    #[serde(default)]
    pub ended_at: Option<DateTime<Utc>>,
    pub current_page_index: usize,
    #[serde(default)]
    pub reading_focus: Option<BrowserReadingFocus>,
    #[serde(default)]
    pub pages: Vec<BrowserPageRecord>,
    #[serde(default)]
    pub blocked_events: Vec<BrowserBlockedRecord>,
    #[serde(default)]
    pub submit_requests: Vec<BrowserSubmitApprovalRecord>,
}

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

struct PendingSubmitEntry {
    record: BrowserSubmitApprovalRecord,
    raw_request: BrowserSubmitRequest,
    waiter_tx: Option<oneshot::Sender<Result<String, String>>>,
}

struct BrowserRunState {
    policy: BrowserBridgePolicy,
    approval_mode: BrowserApprovalMode,
    profile_dir: PathBuf,
    profile_lock_path: PathBuf,
    proxy_url: String,
    task_id: String,
    role_id: String,
    role_name: String,
    cli: String,
    started_at: DateTime<Utc>,
    ended_at: Option<DateTime<Utc>>,
    control_mode: BrowserControlMode,
    interactive_submit_wait: bool,
    reading_focus: Option<BrowserReadingFocus>,
    pages: Vec<BrowserPageRecord>,
    current_page_index: usize,
    pending_submits: Vec<PendingSubmitEntry>,
    chromium_pid: Option<u32>,
    chromium_start_time: Option<String>,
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

/// Discovers the managed Chromium binary according to build policy:
/// - In strict release builds (`strict_release == true`), ONLY accepts bundled Chromium under
///   explicit `bundled_runtime_root` or executable-adjacent `runtime/` directories.
/// - In debug/test builds (`strict_release == false`), prefers bundled Chromium and allows
///   `RJ_RUNTIME_ROOT`, explicit override (`RJ_CHROMIUM_BIN`), and OS system fallback.
pub fn resolve_managed_chromium_binary_with_policy(
    bundled_runtime_root: Option<&Path>,
    explicit_override: Option<&Path>,
    strict_release: bool,
) -> Option<(PathBuf, &'static str)> {
    let mut candidates: Vec<(PathBuf, &'static str)> = Vec::new();
    if let Some(root) = bundled_runtime_root {
        candidates.push((root.join(BUNDLED_CHROMIUM_REL_PATH), "bundled"));
    }
    if !strict_release {
        if let Ok(rt_root) = std::env::var("RJ_RUNTIME_ROOT") {
            if !rt_root.trim().is_empty() {
                candidates.push((
                    PathBuf::from(rt_root).join(BUNDLED_CHROMIUM_REL_PATH),
                    "bundled",
                ));
            }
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

    if !strict_release {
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
    }

    for (p, src) in candidates {
        if p.is_file() {
            return Some((p, src));
        }
    }
    None
}

/// Discovers the managed Chromium binary using the current build profile's default policy
/// (strict bundled-only in release builds; override + system fallback allowed in debug/test).
pub fn resolve_managed_chromium_binary(
    bundled_runtime_root: Option<&Path>,
    explicit_override: Option<&Path>,
) -> Option<(PathBuf, &'static str)> {
    resolve_managed_chromium_binary_with_policy(
        bundled_runtime_root,
        explicit_override,
        !cfg!(debug_assertions),
    )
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
    archived_sessions: Arc<RwLock<BTreeMap<String, BrowserSessionView>>>,
    audit_log: Arc<Mutex<Vec<BrowserAuditEvent>>>,
    bundled_chromium_path: Arc<RwLock<Option<PathBuf>>>,
    bundled_chromium_error: Arc<RwLock<Option<String>>>,
    strict_release_policy: Arc<AtomicBool>,
}

impl BrowserBridgeService {
    pub fn new(egress_proxy: Arc<EgressProxyService>) -> Self {
        Self {
            egress_proxy,
            runs: Arc::new(RwLock::new(BTreeMap::new())),
            archived_sessions: Arc::new(RwLock::new(BTreeMap::new())),
            audit_log: Arc::new(Mutex::new(Vec::new())),
            bundled_chromium_path: Arc::new(RwLock::new(None)),
            bundled_chromium_error: Arc::new(RwLock::new(None)),
            strict_release_policy: Arc::new(AtomicBool::new(!cfg!(debug_assertions))),
        }
    }

    pub fn set_strict_release_policy(&self, strict: bool) {
        self.strict_release_policy.store(strict, Ordering::SeqCst);
    }

    pub fn is_strict_release_policy(&self) -> bool {
        self.strict_release_policy.load(Ordering::SeqCst)
    }

    pub fn set_bundled_chromium_path(&self, path: Option<PathBuf>) {
        if let Ok(mut g) = self.bundled_chromium_path.write() {
            *g = path;
        }
    }

    pub fn set_bundled_chromium_error(&self, err: Option<String>) {
        if let Ok(mut g) = self.bundled_chromium_error.write() {
            *g = err;
        }
    }

    pub fn bundled_chromium_error(&self) -> Option<String> {
        self.bundled_chromium_error
            .read()
            .ok()
            .and_then(|g| g.clone())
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
        if self.is_strict_release_policy() {
            let reason = self.bundled_chromium_error().unwrap_or_else(|| {
                "随包受管 Chromium 未就绪或未通过完整性自检（发布构建禁止回退 RJ_CHROMIUM_BIN 或系统浏览器）"
                    .to_string()
            });
            return Err(BrowserBridgeError::Runtime(reason));
        }
        resolve_managed_chromium_binary_with_policy(None, explicit_override, false).ok_or_else(
            || {
                BrowserBridgeError::Runtime(self.bundled_chromium_error().unwrap_or_else(|| {
                    "未找到随包受管 Chromium 组件或可用的系统浏览器后备路径".into()
                }))
            },
        )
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
        if let Some(arc) = self.runs.read().ok().and_then(|g| g.get(run_id).cloned()) {
            return Ok(arc);
        }
        if self
            .archived_sessions
            .read()
            .ok()
            .is_some_and(|g| g.contains_key(run_id))
        {
            return Err(BrowserBridgeError::StoppedByUser);
        }
        Err(BrowserBridgeError::RunNotPrepared(run_id.to_string()))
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
            let _ = sup.register_browser_profile_lock(run_id, profile_dir.clone());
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
            task_id: String::new(),
            role_id: String::new(),
            role_name: "角色".to_string(),
            cli: "hermes".to_string(),
            started_at: Utc::now(),
            ended_at: None,
            control_mode: BrowserControlMode::RoleBrowsing,
            interactive_submit_wait: false,
            reading_focus: None,
            pages: Vec::new(),
            current_page_index: 0,
            pending_submits: Vec::new(),
            chromium_pid: None,
            chromium_start_time: None,
            cdp_session: None,
            filtered_cdp_proxy: None,
            approvals: BTreeMap::new(),
        };

        if let Ok(mut guard) = self.runs.write() {
            guard.insert(run_id.to_string(), Arc::new(Mutex::new(state)));
        }
        if let Ok(mut arch) = self.archived_sessions.write() {
            arch.remove(run_id);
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
        supervisor.register_browser_profile_lock(run_id, profile_dir.clone())?;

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
            for var in [
                "SystemRoot",
                "WINDIR",
                "SystemDrive",
                "ProgramFiles",
                "ProgramFiles(x86)",
                "CommonProgramFiles",
                "CommonProgramFiles(x86)",
                "PATHEXT",
            ] {
                if let Ok(val) = std::env::var(var) {
                    cmd.env(var, val);
                }
            }
            let local_appdata = profile_dir.join("localappdata");
            let appdata = profile_dir.join("appdata");
            let _ = fs::create_dir_all(&local_appdata);
            let _ = fs::create_dir_all(&appdata);
            cmd.env("USERPROFILE", &profile_dir);
            cmd.env("LOCALAPPDATA", local_appdata);
            cmd.env("APPDATA", appdata);
        }

        let audit_sink = self.make_audit_sink();
        let authorizer = self.make_submit_authorizer();

        #[cfg(unix)]
        let (pid, session) = {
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
            (pid, session)
        };

        #[cfg(windows)]
        let (pid, session) = {
            let mut parent_pipes = None;
            let pid = supervisor.spawn_managed_root_with_windows_inherit_setup(run_id, || {
                let pipes = create_windows_cdp_pipes()?;
                cmd.arg(format_windows_io_pipes_arg(
                    pipes.child_read_handle,
                    pipes.child_write_handle,
                ));
                parent_pipes = Some((pipes.parent_read, pipes.parent_write));
                Ok::<_, BrowserBridgeError>((
                    cmd,
                    (pipes.child_read_owned, pipes.child_write_owned),
                ))
            })?;
            let (parent_read, parent_write) = parent_pipes.ok_or_else(|| {
                BrowserBridgeError::Runtime("missing Windows CDP parent pipe handles".into())
            })?;

            let session = CdpClientSession::connect_windows_pipe_and_harden(
                parent_read,
                parent_write,
                run_id.to_string(),
                policy.egress_policy.project_id.clone(),
                policy,
                Arc::clone(&self.egress_proxy),
                authorizer,
                audit_sink,
            )
            .await?;
            (pid, session)
        };

        #[cfg(all(not(unix), not(windows)))]
        {
            let _ = (&cmd, &policy, &audit_sink, &authorizer);
            return Err(BrowserBridgeError::Runtime(
                "managed Chromium pipe transport is only supported on Unix and Windows".into(),
            ));
        }

        session.set_interactive_submit_hook(Some(self.make_interactive_submit_hook()));

        let filtered_proxy = start_filtered_cdp_session_proxy(Arc::clone(&session)).await?;
        let filtered_ws_url = filtered_proxy.ws_url.clone();

        let chromium_start_time = rj_run_supervisor::read_process_start_time(pid);
        if let Ok(mut st) = arc.lock() {
            st.chromium_pid = Some(pid);
            st.chromium_start_time = chromium_start_time;
            st.cdp_session = Some(session);
            st.filtered_cdp_proxy = Some(filtered_proxy);
        }

        Ok(filtered_ws_url)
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

    /// Cleans up the Run's CDP session, proxy, and temporary isolated browser profile,
    /// while preserving an immutable read-only snapshot view for ended-session replay.
    pub fn cleanup_run(&self, run_id: &str) {
        self.cleanup_run_with_mode(run_id, BrowserControlMode::Ended, None);
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn attach_cdp_session_for_test(
        &self,
        run_id: &str,
        session: Arc<CdpClientSession>,
    ) -> Result<(), BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let mut st = arc
            .lock()
            .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
        st.cdp_session = Some(session);
        Ok(())
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn make_audit_sink_for_test(&self) -> CdpAuditSink {
        self.make_audit_sink()
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn make_submit_authorizer_for_test(&self) -> CdpSubmitAuthorizer {
        self.make_submit_authorizer()
    }

    fn cleanup_run_with_mode(
        &self,
        run_id: &str,
        end_mode: BrowserControlMode,
        supervisor: Option<&LocalRunSupervisor>,
    ) {
        self.cleanup_run_with_mode_impl(
            run_id,
            end_mode,
            supervisor,
            PROFILE_REMOVE_BACKOFFS_MS,
            |path| fs::remove_dir_all(path),
        );
    }

    fn cleanup_run_with_mode_impl<F>(
        &self,
        run_id: &str,
        end_mode: BrowserControlMode,
        supervisor: Option<&LocalRunSupervisor>,
        backoffs_ms: &[u64],
        remove_fn: F,
    ) where
        F: FnMut(&Path) -> std::io::Result<()>,
    {
        self.egress_proxy.stop_run_proxy(run_id);
        let removed = self.runs.write().ok().and_then(|mut g| g.remove(run_id));
        if let Some(arc) = removed {
            let mut snapshot_opt = None;
            let mut cleanup_ctx = None;
            if let Ok(mut st) = arc.lock() {
                if st.ended_at.is_none() {
                    st.ended_at = Some(Utc::now());
                }
                if !matches!(
                    st.control_mode,
                    BrowserControlMode::Ended | BrowserControlMode::UserStopped
                ) {
                    st.control_mode = end_mode;
                }
                let is_user_stopped = st.control_mode == BrowserControlMode::UserStopped;
                for p in st.pending_submits.iter_mut() {
                    if let Some(tx) = p.waiter_tx.take() {
                        let _ = tx.send(Err("浏览器已关闭".into()));
                    }
                    if p.record.status == SubmitApprovalStatus::Pending && is_user_stopped {
                        p.record.status = SubmitApprovalStatus::Denied;
                    }
                }
                let cdp_sess = st.cdp_session.take();
                let proxy = st.filtered_cdp_proxy.take();
                let profile_dir = st.profile_dir.clone();
                let chromium_pid = st.chromium_pid;
                let chromium_start_time = st.chromium_start_time.clone();
                let project_id = st.policy.egress_policy.project_id.clone();
                snapshot_opt = Some(self.build_session_view_from_state(run_id, &st));
                cleanup_ctx = Some((
                    cdp_sess,
                    proxy,
                    profile_dir,
                    chromium_pid,
                    chromium_start_time,
                    project_id,
                ));
            }
            if let Some((
                cdp_sess,
                proxy,
                profile_dir,
                chromium_pid,
                chromium_start_time,
                project_id,
            )) = cleanup_ctx
            {
                if let Some(sess) = cdp_sess {
                    sess.close();
                }
                if let Some(proxy) = proxy {
                    proxy.shutdown();
                }
                let stop_confirmed = match supervisor {
                    Some(sup) => match sup.stop_run(run_id) {
                        Ok(outcome) => outcome.is_confirmed(),
                        Err(rj_run_supervisor::SupervisorError::RunNotFound(_)) => true,
                        Err(_) => false,
                    },
                    None => true,
                };
                let chromium_alive = chromium_pid.is_some_and(|pid| {
                    is_managed_process_still_alive(pid, chromium_start_time.as_deref())
                });
                let profile_disp = profile_dir.display().to_string();
                if !stop_confirmed || chromium_alive {
                    if let Some(sup) = supervisor {
                        let _ = sup.register_browser_profile_lock(run_id, profile_dir.clone());
                    }
                    eprintln!(
                        "[browser-bridge] profile cleanup deferred (run_id={run_id}): directory {profile_disp} still present (stop_confirmed={stop_confirmed}, chromium_alive={chromium_alive})"
                    );
                    self.record_audit(BrowserAuditEvent::new(
                        run_id,
                        project_id,
                        BrowserAuditAction::ProfileCleanupDeferred,
                        profile_disp,
                        None,
                        None,
                        false,
                        format!(
                            "isolated browser profile directory still present; deferred until Chromium exits (stop_confirmed={stop_confirmed}, chromium_alive={chromium_alive})"
                        ),
                    ));
                } else {
                    match remove_dir_with_backoff_using(&profile_dir, backoffs_ms, remove_fn) {
                        Ok(()) => {
                            self.record_audit(BrowserAuditEvent::new(
                                run_id,
                                project_id,
                                BrowserAuditAction::ProfileCleaned,
                                profile_disp,
                                None,
                                None,
                                true,
                                "isolated browser profile cleaned",
                            ));
                        }
                        Err(err) => {
                            if let Some(sup) = supervisor {
                                let _ =
                                    sup.register_browser_profile_lock(run_id, profile_dir.clone());
                            }
                            eprintln!(
                                "[browser-bridge] profile cleanup failed after backoff retries (run_id={run_id}): directory {profile_disp} still present: {err}"
                            );
                            self.record_audit(BrowserAuditEvent::new(
                                run_id,
                                project_id,
                                BrowserAuditAction::ProfileCleanupFailed,
                                profile_disp,
                                None,
                                None,
                                false,
                                format!(
                                    "isolated browser profile directory still present after backoff retries (delegated to post-run cleanup): {err}"
                                ),
                            ));
                        }
                    }
                }
            }
            if let Some(snap) = snapshot_opt {
                if let Ok(mut arch) = self.archived_sessions.write() {
                    arch.insert(run_id.to_string(), snap);
                }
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

    #[cfg_attr(not(unix), allow(dead_code))]
    fn make_interactive_submit_hook(&self) -> CdpInteractiveSubmitHook {
        let this = self.clone();
        Arc::new(move |run_id, method, url, body| {
            let Ok(arc) = this.get_run_arc(&run_id) else {
                return None;
            };
            let mut st = arc.lock().ok()?;
            if !st.interactive_submit_wait {
                return None;
            }
            let initiated_by = match st.control_mode {
                BrowserControlMode::UserTakeover => SubmitInitiator::UserTakeover,
                BrowserControlMode::RoleBrowsing => SubmitInitiator::Role,
                _ => return None,
            };
            if initiated_by == SubmitInitiator::Role
                && check_role_personal_info(&body, &st.policy).is_err()
            {
                return None;
            }
            let parsed = Url::parse(&url).ok()?;
            let domain = parsed.host_str().unwrap_or("unknown").to_string();
            let redacted_url = redact_for_audit(&url, &st.policy.egress_policy);
            let fields = parse_submit_fields_for_display(&body, None, &st.policy, initiated_by);
            let approval_id = Uuid::new_v4().to_string();
            let (tx, rx) = oneshot::channel();
            let record = BrowserSubmitApprovalRecord {
                approval_id: approval_id.clone(),
                run_id: run_id.clone(),
                timestamp: Utc::now(),
                title: "页面非 GET 提交请求".to_string(),
                method: method.clone(),
                domain,
                url: redacted_url,
                fields,
                payload_sha256: sha256_hex(&body),
                status: SubmitApprovalStatus::Pending,
                initiated_by,
                sensitive_blocked_reason: None,
            };
            st.pending_submits.push(PendingSubmitEntry {
                record,
                raw_request: BrowserSubmitRequest {
                    url,
                    method,
                    content_type: None,
                    body,
                    purpose: "cdp_interactive_submit".into(),
                },
                waiter_tx: Some(tx),
            });
            Some(rx)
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
        let (policy, cdp_opt, control_mode) = {
            let st = arc
                .lock()
                .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
            (st.policy.clone(), st.cdp_session.clone(), st.control_mode)
        };
        if control_mode == BrowserControlMode::UserTakeover {
            return Err(BrowserBridgeError::PausedByUserTakeover);
        }
        if matches!(
            control_mode,
            BrowserControlMode::UserStopped | BrowserControlMode::Ended
        ) {
            return Err(BrowserBridgeError::StoppedByUser);
        }
        self.navigate_internal(run_id, &arc, &policy, cdp_opt, raw_url, purpose)
            .await
    }

    async fn navigate_internal(
        &self,
        run_id: &str,
        arc: &Arc<Mutex<BrowserRunState>>,
        policy: &BrowserBridgePolicy,
        cdp_opt: Option<Arc<CdpClientSession>>,
        raw_url: &str,
        purpose: &str,
    ) -> Result<BrowserNavigateResult, BrowserBridgeError> {
        let redacted_url = redact_for_audit(raw_url, &policy.egress_policy);

        self.check_url_scheme_and_policy(run_id, policy, raw_url)?;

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
            let (meta_url, meta_title) = cdp
                .read_page_metadata()
                .await
                .unwrap_or_else(|_| (raw_url.to_string(), String::new()));
            let final_url = if meta_url.is_empty() || meta_url == "about:blank" {
                raw_url.to_string()
            } else {
                meta_url
            };
            let title = if meta_title.trim().is_empty() {
                fallback_title_from_url(&final_url)
            } else {
                meta_title
            };
            let snapshot_png = cdp.capture_screenshot_png_base64().await.ok();
            self.record_page_visit(
                arc,
                redact_for_audit(&final_url, &policy.egress_policy),
                title,
                "GET".to_string(),
                200,
                text.chars().take(1200).collect(),
                snapshot_png,
            );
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
                final_url,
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
                let safe_final_url = redact_for_audit(&resp.final_url, &policy.egress_policy);
                let title = extract_html_title(&preview)
                    .unwrap_or_else(|| fallback_title_from_url(&safe_final_url));
                self.record_page_visit(
                    arc,
                    safe_final_url.clone(),
                    title,
                    "GET".to_string(),
                    resp.status,
                    strip_html_preview(&preview),
                    None,
                );
                self.record_audit(BrowserAuditEvent::new(
                    run_id,
                    &policy.egress_policy.project_id,
                    BrowserAuditAction::Navigate,
                    safe_final_url,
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

        // Check control mode and role personal info boundary before consuming approval.
        let control_mode = {
            let st = arc
                .lock()
                .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
            st.control_mode
        };
        if matches!(
            control_mode,
            BrowserControlMode::UserStopped | BrowserControlMode::Ended
        ) {
            return Err(BrowserBridgeError::StoppedByUser);
        }
        if control_mode == BrowserControlMode::RoleBrowsing {
            if let Err(reason) = check_role_personal_info(&req.body, &policy) {
                self.record_audit(BrowserAuditEvent::new(
                    run_id,
                    &policy.egress_policy.project_id,
                    BrowserAuditAction::PersonalInfoBlocked,
                    redacted_url,
                    Some(method),
                    Some(payload_preview),
                    false,
                    reason.clone(),
                ));
                return Err(BrowserBridgeError::PersonalInfoBlocked(reason));
            }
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

    /// Associates a prepared browser Run with task/role/CLI metadata for UI panel rendering.
    pub fn bind_run_context(
        &self,
        run_id: &str,
        task_id: impl Into<String>,
        role_id: impl Into<String>,
        role_name: impl Into<String>,
        cli: impl Into<String>,
    ) -> Result<(), BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let mut st = arc
            .lock()
            .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
        st.task_id = task_id.into();
        st.role_id = role_id.into();
        st.role_name = role_name.into();
        st.cli = cli.into();
        Ok(())
    }

    pub fn set_interactive_submit_wait(
        &self,
        run_id: &str,
        enabled: bool,
    ) -> Result<(), BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let mut st = arc
            .lock()
            .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
        st.interactive_submit_wait = enabled;
        Ok(())
    }

    pub fn set_reading_focus(
        &self,
        run_id: &str,
        focus: Option<BrowserReadingFocus>,
    ) -> Result<(), BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let mut st = arc
            .lock()
            .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
        st.reading_focus = focus.clone();
        if let Some(last) = st.pages.last_mut() {
            last.reading_focus = focus;
        }
        Ok(())
    }

    /// Transitions an active browser Run into User Takeover mode ("你在操作"), pausing role actions.
    pub fn takeover_run(&self, run_id: &str) -> Result<BrowserSessionView, BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let view = {
            let mut st = arc
                .lock()
                .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
            if matches!(
                st.control_mode,
                BrowserControlMode::UserStopped | BrowserControlMode::Ended
            ) {
                return Err(BrowserBridgeError::StoppedByUser);
            }
            st.control_mode = BrowserControlMode::UserTakeover;
            let project_id = st.policy.egress_policy.project_id.clone();
            let view = self.build_session_view_from_state(run_id, &st);
            drop(st);
            self.record_audit(BrowserAuditEvent::new(
                run_id,
                project_id,
                BrowserAuditAction::UserTakeover,
                "browser_panel",
                None,
                None,
                true,
                "user took over browser; role actions paused",
            ));
            view
        };
        Ok(view)
    }

    /// Hands control back from the user to the role ("角色在浏览") from the current page.
    pub fn handback_run(&self, run_id: &str) -> Result<BrowserSessionView, BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let view = {
            let mut st = arc
                .lock()
                .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
            if matches!(
                st.control_mode,
                BrowserControlMode::UserStopped | BrowserControlMode::Ended
            ) {
                return Err(BrowserBridgeError::StoppedByUser);
            }
            st.control_mode = BrowserControlMode::RoleBrowsing;
            let project_id = st.policy.egress_policy.project_id.clone();
            let view = self.build_session_view_from_state(run_id, &st);
            drop(st);
            self.record_audit(BrowserAuditEvent::new(
                run_id,
                project_id,
                BrowserAuditAction::UserHandback,
                "browser_panel",
                None,
                None,
                true,
                "user handed browser control back to role",
            ));
            view
        };
        Ok(view)
    }

    /// User clicks "停止浏览": immediately terminates Chromium, cleans temporary profile & proxy,
    /// and retains archived snapshot/history with status `UserStopped`.
    pub fn stop_run_by_user(
        &self,
        run_id: &str,
        supervisor: Option<&LocalRunSupervisor>,
    ) -> Result<BrowserSessionView, BrowserBridgeError> {
        if let Ok(arc) = self.get_run_arc(run_id) {
            if let Ok(mut st) = arc.lock() {
                st.control_mode = BrowserControlMode::UserStopped;
                st.ended_at = Some(Utc::now());
                let project_id = st.policy.egress_policy.project_id.clone();
                drop(st);
                self.record_audit(BrowserAuditEvent::new(
                    run_id,
                    project_id,
                    BrowserAuditAction::UserStopped,
                    "browser_panel",
                    None,
                    None,
                    true,
                    "user stopped browser session",
                ));
            }
            self.cleanup_run_with_mode(run_id, BrowserControlMode::UserStopped, supervisor);
            return self
                .session_view_for_run(run_id)
                .ok_or_else(|| BrowserBridgeError::RunNotPrepared(run_id.to_string()));
        }
        self.session_view_for_run(run_id)
            .ok_or_else(|| BrowserBridgeError::RunNotPrepared(run_id.to_string()))
    }

    /// Marks an active Run's browser session as normally `Ended` (when role completes),
    /// closing live Chromium + cleaning temporary profile while retaining snapshot replay.
    pub fn finish_run_session(&self, run_id: &str) -> Option<BrowserSessionView> {
        self.cleanup_run_with_mode(run_id, BrowserControlMode::Ended, None);
        self.session_view_for_run(run_id)
    }

    /// User-initiated GET navigation while in `UserTakeover` mode (strictly enforces egress proxy).
    pub async fn user_navigate(
        &self,
        run_id: &str,
        raw_url: &str,
        purpose: &str,
    ) -> Result<BrowserNavigateResult, BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let (policy, cdp_opt, control_mode) = {
            let st = arc
                .lock()
                .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
            (st.policy.clone(), st.cdp_session.clone(), st.control_mode)
        };
        if control_mode != BrowserControlMode::UserTakeover {
            return Err(BrowserBridgeError::UserTakeoverRequired);
        }
        self.navigate_internal(run_id, &arc, &policy, cdp_opt, raw_url, purpose)
            .await
    }

    /// Navigates Back / Forward / Reload (requires `UserTakeover`) or jumps to a recorded page/snapshot
    /// index (`go`, allowed in `UserTakeover`, `Ended`, or `UserStopped` for snapshot replay).
    pub async fn user_history_nav(
        &self,
        run_id: &str,
        action: &str,
        target_index: Option<usize>,
    ) -> Result<BrowserSessionView, BrowserBridgeError> {
        let action_norm = action.trim().to_ascii_lowercase();
        if let Ok(arc) = self.get_run_arc(run_id) {
            let (mode, cdp_opt, policy, pages, cur_idx) = {
                let st = arc
                    .lock()
                    .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
                (
                    st.control_mode,
                    st.cdp_session.clone(),
                    st.policy.clone(),
                    st.pages.clone(),
                    st.current_page_index,
                )
            };
            if action_norm == "go" {
                if mode == BrowserControlMode::RoleBrowsing {
                    return Err(BrowserBridgeError::UserTakeoverRequired);
                }
                if let Some(idx) = target_index {
                    if idx < pages.len() {
                        if let Ok(mut st) = arc.lock() {
                            st.current_page_index = idx;
                        }
                    }
                }
                return self
                    .session_view_for_run(run_id)
                    .ok_or_else(|| BrowserBridgeError::RunNotPrepared(run_id.to_string()));
            }
            if mode != BrowserControlMode::UserTakeover {
                return Err(BrowserBridgeError::UserTakeoverRequired);
            }
            match action_norm.as_str() {
                "back" => {
                    if let Some(cdp) = cdp_opt {
                        let _ = cdp.navigate_history_step(-1).await?;
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        let snap = cdp.capture_screenshot_png_base64().await.ok();
                        let (url, title) = cdp.read_page_metadata().await.unwrap_or_default();
                        if let Ok(mut st) = arc.lock() {
                            if st.current_page_index > 0 {
                                st.current_page_index -= 1;
                            }
                            let idx = st.current_page_index;
                            if let Some(p) = st.pages.get_mut(idx) {
                                if !url.is_empty() && url != "about:blank" {
                                    p.url = redact_for_audit(&url, &policy.egress_policy);
                                }
                                if !title.is_empty() {
                                    p.title = title;
                                }
                                if snap.is_some() {
                                    p.snapshot_png_base64 = snap;
                                }
                            }
                        }
                    } else if let Ok(mut st) = arc.lock() {
                        if st.current_page_index > 0 {
                            st.current_page_index -= 1;
                        }
                    }
                }
                "forward" => {
                    if let Some(cdp) = cdp_opt {
                        let _ = cdp.navigate_history_step(1).await?;
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        let snap = cdp.capture_screenshot_png_base64().await.ok();
                        let (url, title) = cdp.read_page_metadata().await.unwrap_or_default();
                        if let Ok(mut st) = arc.lock() {
                            if st.current_page_index + 1 < st.pages.len() {
                                st.current_page_index += 1;
                            }
                            let idx = st.current_page_index;
                            if let Some(p) = st.pages.get_mut(idx) {
                                if !url.is_empty() && url != "about:blank" {
                                    p.url = redact_for_audit(&url, &policy.egress_policy);
                                }
                                if !title.is_empty() {
                                    p.title = title;
                                }
                                if snap.is_some() {
                                    p.snapshot_png_base64 = snap;
                                }
                            }
                        }
                    } else if let Ok(mut st) = arc.lock() {
                        if st.current_page_index + 1 < st.pages.len() {
                            st.current_page_index += 1;
                        }
                    }
                }
                "reload" => {
                    if let Some(cdp) = cdp_opt {
                        cdp.reload_page().await?;
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        let snap = cdp.capture_screenshot_png_base64().await.ok();
                        if let Ok(mut st) = arc.lock() {
                            let idx = st.current_page_index;
                            if let Some(p) = st.pages.get_mut(idx) {
                                if snap.is_some() {
                                    p.snapshot_png_base64 = snap;
                                }
                            }
                        }
                    } else if let Some(page) = pages.get(cur_idx) {
                        if page.url.starts_with("http://") || page.url.starts_with("https://") {
                            let _ = self
                                .egress_proxy
                                .evaluate_url_with_policy(
                                    Some(run_id),
                                    &policy.egress_policy,
                                    "user_reload",
                                    &page.url,
                                )
                                .await?;
                        }
                    }
                }
                _ => {
                    return Err(BrowserBridgeError::Runtime(format!(
                        "unsupported history nav action '{action}'"
                    )));
                }
            }
            return self
                .session_view_for_run(run_id)
                .ok_or_else(|| BrowserBridgeError::RunNotPrepared(run_id.to_string()));
        }

        // Archived (Ended / UserStopped) snapshot replay
        if action_norm == "go" {
            if let Ok(mut arch) = self.archived_sessions.write() {
                if let Some(sess) = arch.get_mut(run_id) {
                    if let Some(idx) = target_index {
                        if idx < sess.pages.len() {
                            sess.current_page_index = idx;
                        }
                    }
                    return Ok(sess.clone());
                }
            }
        }
        Err(BrowserBridgeError::RunNotPrepared(run_id.to_string()))
    }

    /// Forwards user pointer/scroll/text events to live Chromium CDP while in `UserTakeover` mode.
    pub async fn user_interact_cdp(
        &self,
        run_id: &str,
        kind: &str,
        x: Option<f64>,
        y: Option<f64>,
        delta_y: Option<f64>,
        text: Option<&str>,
    ) -> Result<BrowserSessionView, BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let (mode, cdp_opt, policy) = {
            let st = arc
                .lock()
                .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
            (st.control_mode, st.cdp_session.clone(), st.policy.clone())
        };
        if mode != BrowserControlMode::UserTakeover {
            return Err(BrowserBridgeError::UserTakeoverRequired);
        }
        let Some(cdp) = cdp_opt else {
            return self
                .session_view_for_run(run_id)
                .ok_or_else(|| BrowserBridgeError::RunNotPrepared(run_id.to_string()));
        };
        match kind {
            "click" => {
                cdp.dispatch_mouse_click(x.unwrap_or(0.0), y.unwrap_or(0.0))
                    .await?;
            }
            "scroll" => {
                cdp.dispatch_scroll(
                    x.unwrap_or(100.0),
                    y.unwrap_or(100.0),
                    delta_y.unwrap_or(240.0),
                )
                .await?;
            }
            "text" => {
                if let Some(t) = text {
                    cdp.insert_text(t).await?;
                }
            }
            _ => {
                return Err(BrowserBridgeError::Runtime(format!(
                    "unsupported user interaction '{kind}'"
                )));
            }
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        let snap = cdp.capture_screenshot_png_base64().await.ok();
        let (url, title) = cdp.read_page_metadata().await.unwrap_or_default();
        if let Ok(mut st) = arc.lock() {
            let idx = st.current_page_index;
            if let Some(p) = st.pages.get_mut(idx) {
                if !url.is_empty() && url != "about:blank" {
                    p.url = redact_for_audit(&url, &policy.egress_policy);
                }
                if !title.is_empty() {
                    p.title = title;
                }
                if snap.is_some() {
                    p.snapshot_png_base64 = snap;
                }
            }
        }
        self.session_view_for_run(run_id)
            .ok_or_else(|| BrowserBridgeError::RunNotPrepared(run_id.to_string()))
    }

    /// Captures a fresh screenshot from live Chromium CDP if attached.
    pub async fn refresh_live_screenshot(
        &self,
        run_id: &str,
    ) -> Result<BrowserSessionView, BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let cdp_opt = {
            let st = arc
                .lock()
                .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
            st.cdp_session.clone()
        };
        if let Some(cdp) = cdp_opt {
            if let Ok(snap) = cdp.capture_screenshot_png_base64().await {
                if let Ok(mut st) = arc.lock() {
                    let idx = st.current_page_index;
                    if let Some(p) = st.pages.get_mut(idx) {
                        p.snapshot_png_base64 = Some(snap);
                    }
                }
            }
        }
        self.session_view_for_run(run_id)
            .ok_or_else(|| BrowserBridgeError::RunNotPrepared(run_id.to_string()))
    }

    /// Queues a non-GET request for explicit per-action human approval ("拒绝 / 允许一次").
    /// Always requires approval even in `FullPermission` and during `UserTakeover`, and blocks
    /// role submissions that attempt to fill user personal information.
    pub async fn request_or_queue_submit(
        &self,
        run_id: &str,
        req: BrowserSubmitRequest,
        title: Option<String>,
        initiated_by: SubmitInitiator,
    ) -> Result<BrowserSubmitApprovalRecord, BrowserBridgeError> {
        let arc = self.get_run_arc(run_id)?;
        let (policy, mode) = {
            let st = arc
                .lock()
                .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
            (st.policy.clone(), st.control_mode)
        };
        if matches!(
            mode,
            BrowserControlMode::UserStopped | BrowserControlMode::Ended
        ) {
            return Err(BrowserBridgeError::StoppedByUser);
        }
        if initiated_by == SubmitInitiator::Role && mode == BrowserControlMode::UserTakeover {
            return Err(BrowserBridgeError::PausedByUserTakeover);
        }
        if initiated_by == SubmitInitiator::Role {
            if let Err(reason) = check_role_personal_info(&req.body, &policy) {
                self.record_audit(BrowserAuditEvent::new(
                    run_id,
                    &policy.egress_policy.project_id,
                    BrowserAuditAction::PersonalInfoBlocked,
                    redact_for_audit(&req.url, &policy.egress_policy),
                    Some(req.method.trim().to_ascii_uppercase()),
                    None,
                    false,
                    reason.clone(),
                ));
                return Err(BrowserBridgeError::PersonalInfoBlocked(reason));
            }
        }
        let preview = self.request_submit_preview(run_id, &req).await?;
        let fields = parse_submit_fields_for_display(
            &req.body,
            req.content_type.as_deref(),
            &policy,
            initiated_by,
        );
        let record = BrowserSubmitApprovalRecord {
            approval_id: preview.approval_id.clone(),
            run_id: run_id.to_string(),
            timestamp: Utc::now(),
            title: title.unwrap_or_else(|| format!("提交 {} 请求", preview.method)),
            method: preview.method.clone(),
            domain: preview.domain.clone(),
            url: preview.redacted_url.clone(),
            fields,
            payload_sha256: preview.payload_sha256.clone(),
            status: SubmitApprovalStatus::Pending,
            initiated_by,
            sensitive_blocked_reason: preview.sensitive_blocked_reason.clone(),
        };
        if let Ok(mut st) = arc.lock() {
            st.pending_submits.push(PendingSubmitEntry {
                record: record.clone(),
                raw_request: req,
                waiter_tx: None,
            });
        }
        Ok(record)
    }

    /// Decides a pending non-GET approval card ("拒绝" or "允许一次", never "始终允许").
    pub async fn decide_submit_approval(
        &self,
        run_id: &str,
        approval_id: &str,
        allow_once: bool,
        approved_by: &str,
    ) -> Result<(BrowserSubmitApprovalRecord, Option<BrowserSubmitResult>), BrowserBridgeError>
    {
        let arc = self.get_run_arc(run_id)?;
        enum ActionPlan {
            Denied(BrowserSubmitApprovalRecord),
            WakeCdp(BrowserSubmitApprovalRecord),
            ExecuteHttp(BrowserSubmitApprovalRecord, BrowserSubmitRequest),
        }
        let plan = {
            let mut st = arc
                .lock()
                .map_err(|_| BrowserBridgeError::Runtime("run state poisoned".into()))?;
            if matches!(
                st.control_mode,
                BrowserControlMode::UserStopped | BrowserControlMode::Ended
            ) {
                return Err(BrowserBridgeError::StoppedByUser);
            }
            let pos = st
                .pending_submits
                .iter()
                .position(|p| p.record.approval_id == approval_id)
                .ok_or_else(|| {
                    BrowserBridgeError::InvalidApproval(format!(
                        "pending submit '{approval_id}' not found"
                    ))
                })?;
            if st.pending_submits[pos].record.status != SubmitApprovalStatus::Pending {
                return Err(BrowserBridgeError::InvalidApproval(
                    "submit approval already decided".into(),
                ));
            }
            if !allow_once {
                st.pending_submits[pos].record.status = SubmitApprovalStatus::Denied;
                if let Some(tx) = st.pending_submits[pos].waiter_tx.take() {
                    let _ = tx.send(Err("用户拒绝提交".into()));
                }
                ActionPlan::Denied(st.pending_submits[pos].record.clone())
            } else if st.pending_submits[pos].waiter_tx.is_some() {
                st.pending_submits[pos].record.status = SubmitApprovalStatus::AllowedOnce;
                if let Some(tx) = st.pending_submits[pos].waiter_tx.take() {
                    let _ = tx.send(Ok(approved_by.to_string()));
                }
                ActionPlan::WakeCdp(st.pending_submits[pos].record.clone())
            } else {
                let raw = st.pending_submits[pos].raw_request.clone();
                let rec_before = st.pending_submits[pos].record.clone();
                if let Some(reason) = rec_before.sensitive_blocked_reason.clone() {
                    return Err(BrowserBridgeError::Runtime(reason));
                }
                let approval = HumanSubmitApproval {
                    approval_id: approval_id.to_string(),
                    run_id: run_id.to_string(),
                    method: raw.method.clone(),
                    url: raw.url.clone(),
                    payload_sha256: sha256_hex(&raw.body),
                    approved_by: approved_by.to_string(),
                    approved: true,
                };
                st.approvals.insert(
                    approval_id.to_string(),
                    StoredApproval {
                        approval,
                        consumed: false,
                    },
                );
                st.pending_submits[pos].record.status = SubmitApprovalStatus::AllowedOnce;
                ActionPlan::ExecuteHttp(st.pending_submits[pos].record.clone(), raw)
            }
        };

        match plan {
            ActionPlan::Denied(rec) => {
                self.record_audit(BrowserAuditEvent::new(
                    run_id,
                    "",
                    BrowserAuditAction::NonGetSubmit,
                    rec.url.clone(),
                    Some(rec.method.clone()),
                    None,
                    false,
                    "human denied non-GET submission",
                ));
                Ok((rec, None))
            }
            ActionPlan::WakeCdp(rec) => Ok((rec, None)),
            ActionPlan::ExecuteHttp(rec, raw) => {
                let res = self.submit_non_get(run_id, raw, Some(approval_id)).await?;
                Ok((rec, Some(res)))
            }
        }
    }

    pub fn session_view_for_run(&self, run_id: &str) -> Option<BrowserSessionView> {
        if let Ok(runs) = self.runs.read() {
            if let Some(arc) = runs.get(run_id) {
                if let Ok(st) = arc.lock() {
                    return Some(self.build_session_view_from_state(run_id, &st));
                }
            }
        }
        self.archived_sessions
            .read()
            .ok()
            .and_then(|g| g.get(run_id).cloned())
    }

    pub fn sessions_for_task(&self, task_id: &str) -> Vec<BrowserSessionView> {
        let mut out = BTreeMap::new();
        if let Ok(arch) = self.archived_sessions.read() {
            for (rid, v) in arch.iter() {
                if v.task_id == task_id {
                    out.insert(rid.clone(), v.clone());
                }
            }
        }
        if let Ok(runs) = self.runs.read() {
            for (rid, arc) in runs.iter() {
                if let Ok(st) = arc.lock() {
                    if st.task_id == task_id {
                        out.insert(rid.clone(), self.build_session_view_from_state(rid, &st));
                    }
                }
            }
        }
        let mut list: Vec<BrowserSessionView> = out.into_values().collect();
        list.sort_by_key(|a| a.started_at);
        list
    }

    #[allow(clippy::too_many_arguments)]
    fn record_page_visit(
        &self,
        arc: &Arc<Mutex<BrowserRunState>>,
        url: String,
        title: String,
        method: String,
        status: u16,
        body_preview: String,
        snapshot_png_base64: Option<String>,
    ) {
        if let Ok(mut st) = arc.lock() {
            let focus = st.reading_focus.clone();
            st.pages.push(BrowserPageRecord {
                page_id: format!("pg-{}", &Uuid::new_v4().simple().to_string()[..8]),
                timestamp: Utc::now(),
                url,
                title,
                method,
                status,
                body_preview,
                snapshot_png_base64,
                reading_focus: focus,
            });
            st.current_page_index = st.pages.len().saturating_sub(1);
        }
    }

    fn build_session_view_from_state(
        &self,
        run_id: &str,
        st: &BrowserRunState,
    ) -> BrowserSessionView {
        let blocked_events =
            self.audit_events_for_run(run_id)
                .into_iter()
                .filter(|ev| !ev.allowed)
                .filter_map(|ev| {
                    let kind = match ev.action {
                        BrowserAuditAction::FileChooserBlocked
                        | BrowserAuditAction::CdpSetFileInputFilesBlocked => "文件选择",
                        BrowserAuditAction::FileSchemeBlocked => "本地文件",
                        BrowserAuditAction::WebSocketBlocked
                        | BrowserAuditAction::WebRtcBlocked => "实时连接",
                        BrowserAuditAction::ClipboardReadBlocked => "剪贴板",
                        BrowserAuditAction::EgressBlocked => "内网/出网拦截",
                        BrowserAuditAction::PersonalInfoBlocked => "个人信息",
                        _ => return None,
                    };
                    Some(BrowserBlockedRecord {
                        event_id: ev.event_id,
                        timestamp: ev.recorded_at,
                        kind: kind.to_string(),
                        target: ev.target,
                        reason: ev.detail,
                    })
                })
                .collect();

        BrowserSessionView {
            run_id: run_id.to_string(),
            task_id: st.task_id.clone(),
            project_id: st.policy.egress_policy.project_id.clone(),
            role_id: st.role_id.clone(),
            role_name: st.role_name.clone(),
            cli: st.cli.clone(),
            engine_label: "内置 Chromium（随安装包）".to_string(),
            control_mode: st.control_mode,
            cdp_attached: st.cdp_session.is_some(),
            started_at: st.started_at,
            ended_at: st.ended_at,
            current_page_index: st.current_page_index,
            reading_focus: st.reading_focus.clone(),
            pages: st.pages.clone(),
            blocked_events,
            submit_requests: st
                .pending_submits
                .iter()
                .map(|p| p.record.clone())
                .collect(),
        }
    }
}

fn fallback_title_from_url(raw: &str) -> String {
    Url::parse(raw)
        .ok()
        .and_then(|u| {
            let host = u.host_str()?.to_string();
            let path = u.path();
            if path == "/" || path.is_empty() {
                Some(host)
            } else {
                Some(format!("{host}{path}"))
            }
        })
        .unwrap_or_else(|| raw.to_string())
}

fn extract_html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let after_tag = lower[start..].find('>')? + start + 1;
    let end = lower[after_tag..].find("</title>")? + after_tag;
    let raw = html[after_tag..end].trim();
    if raw.is_empty() {
        None
    } else {
        Some(raw.chars().take(120).collect())
    }
}

fn strip_html_preview(html: &str) -> String {
    let mut out = String::with_capacity(html.len().min(1200));
    let mut in_tag = false;
    for ch in html.chars() {
        if out.len() >= 1000 {
            break;
        }
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                if !out.ends_with(' ') {
                    out.push(' ');
                }
            }
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Helper to build a JSON `DOM.setFileInputFiles` CDP message.
pub fn make_cdp_set_file_input_files_payload(node_id: i64, files: &[&str]) -> Value {
    json!({
        "nodeId": node_id,
        "files": files,
    })
}

/// Formats Chromium's Windows `--remote-debugging-io-pipes=<in>,<out>` switch
/// (`content/browser/devtools/devtools_agent_host_impl.cc` `AdoptPipes`).
pub fn format_windows_io_pipes_arg(in_pipe_handle: u32, out_pipe_handle: u32) -> String {
    format!("--remote-debugging-io-pipes={in_pipe_handle},{out_pipe_handle}")
}

#[cfg(windows)]
pub struct WindowsCdpPipes {
    pub child_read_handle: u32,
    pub child_write_handle: u32,
    pub child_read_owned: std::os::windows::io::OwnedHandle,
    pub child_write_owned: std::os::windows::io::OwnedHandle,
    pub parent_read: std::fs::File,
    pub parent_write: std::fs::File,
}

#[cfg(windows)]
pub fn create_windows_cdp_pipes() -> Result<WindowsCdpPipes, BrowserBridgeError> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::Pipes::CreatePipe;

    fn create_pair(
        child_is_read: bool,
    ) -> Result<(OwnedHandle, OwnedHandle, u32), BrowserBridgeError> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 1,
        };
        let mut r_raw: HANDLE = 0;
        let mut w_raw: HANDLE = 0;
        let ok = unsafe { CreatePipe(&mut r_raw, &mut w_raw, &sa, 0) };
        if ok == 0 {
            return Err(BrowserBridgeError::Runtime(format!(
                "CreatePipe failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let r_owned = unsafe { OwnedHandle::from_raw_handle(r_raw as RawHandle) };
        let w_owned = unsafe { OwnedHandle::from_raw_handle(w_raw as RawHandle) };
        let (child_handle, parent_handle) = if child_is_read {
            (r_owned, w_owned)
        } else {
            (w_owned, r_owned)
        };
        let cleared = unsafe {
            SetHandleInformation(
                parent_handle.as_raw_handle() as HANDLE,
                HANDLE_FLAG_INHERIT,
                0,
            )
        };
        if cleared == 0 {
            return Err(BrowserBridgeError::Runtime(format!(
                "SetHandleInformation(clear inherit) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let child_u32 = u32::try_from(child_handle.as_raw_handle() as usize).map_err(|_| {
            BrowserBridgeError::Runtime("inherited Windows pipe handle exceeds u32 range".into())
        })?;
        Ok((child_handle, parent_handle, child_u32))
    }

    let (child_read_owned, parent_write_owned, child_read_handle) = create_pair(true)?;
    let (child_write_owned, parent_read_owned, child_write_handle) = create_pair(false)?;

    Ok(WindowsCdpPipes {
        child_read_handle,
        child_write_handle,
        child_read_owned,
        child_write_owned,
        parent_read: std::fs::File::from(parent_read_owned),
        parent_write: std::fs::File::from(parent_write_owned),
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

const PROFILE_REMOVE_BACKOFFS_MS: &[u64] = &[0, 50, 100, 200];

fn is_managed_process_still_alive(pid: u32, start_time: Option<&str>) -> bool {
    if !rj_run_supervisor::is_pid_alive(pid) {
        return false;
    }
    match start_time {
        Some(expected) => {
            rj_run_supervisor::read_process_start_time(pid).as_deref() == Some(expected)
        }
        None => true,
    }
}

fn remove_dir_with_backoff_using<F>(
    path: &Path,
    backoffs_ms: &[u64],
    mut remove_fn: F,
) -> std::io::Result<()>
where
    F: FnMut(&Path) -> std::io::Result<()>,
{
    let mut last_err = None;
    for &delay_ms in backoffs_ms {
        if delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
        if !path.exists() {
            return Ok(());
        }
        match remove_fn(path) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("remove_dir_all failed")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn p1_60_profile_cleanup_retries_on_first_failure_and_audits_when_retries_exhausted() {
        let tmp = tempfile::tempdir().unwrap();
        let egress = Arc::new(EgressProxyService::new());

        // Case 1: First deletion attempt fails, retry succeeds -> directory removed, ProfileCleaned emitted.
        {
            let bridge = BrowserBridgeService::new(Arc::clone(&egress));
            let run_id = "run-p160-retry-ok";
            let profile_dir = bridge
                .prepare_run(
                    run_id,
                    tmp.path(),
                    BrowserBridgePolicy::default(),
                    BrowserApprovalMode::Manual,
                    None,
                )
                .await
                .unwrap();
            assert!(profile_dir.exists());

            let attempts = AtomicUsize::new(0);
            bridge.cleanup_run_with_mode_impl(
                run_id,
                BrowserControlMode::Ended,
                None,
                &[0, 1, 1],
                |path| {
                    let n = attempts.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::WouldBlock,
                            "simulated transient open handle",
                        ))
                    } else {
                        fs::remove_dir_all(path)
                    }
                },
            );

            assert_eq!(attempts.load(Ordering::SeqCst), 2);
            assert!(!profile_dir.exists());
            let audits = bridge.audit_events_for_run(run_id);
            assert!(audits
                .iter()
                .any(|ev| ev.action == BrowserAuditAction::ProfileCleaned && ev.allowed));
            assert!(!audits
                .iter()
                .any(|ev| ev.action == BrowserAuditAction::ProfileCleanupFailed));
        }

        // Case 2: All retries fail -> directory stays, ProfileCleanupFailed audit recorded, NEVER reports ProfileCleaned.
        {
            let bridge = BrowserBridgeService::new(Arc::clone(&egress));
            let run_id = "run-p160-retry-fail";
            let profile_dir = bridge
                .prepare_run(
                    run_id,
                    tmp.path(),
                    BrowserBridgePolicy::default(),
                    BrowserApprovalMode::Manual,
                    None,
                )
                .await
                .unwrap();
            assert!(profile_dir.exists());

            let attempts = AtomicUsize::new(0);
            bridge.cleanup_run_with_mode_impl(
                run_id,
                BrowserControlMode::Ended,
                None,
                &[0, 1, 1, 1],
                |_path| {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "simulated persistent locked file",
                    ))
                },
            );

            assert_eq!(attempts.load(Ordering::SeqCst), 4);
            assert!(
                profile_dir.exists(),
                "profile_dir must remain when all removal attempts fail"
            );
            let audits = bridge.audit_events_for_run(run_id);
            assert!(
                !audits
                    .iter()
                    .any(|ev| ev.action == BrowserAuditAction::ProfileCleaned),
                "must NOT report ProfileCleaned when directory removal failed: {audits:?}"
            );
            assert!(audits.iter().any(|ev| {
                ev.action == BrowserAuditAction::ProfileCleanupFailed
                    && !ev.allowed
                    && ev.detail.contains("still present")
                    && ev.detail.contains("simulated persistent locked file")
            }));
        }
    }

    #[tokio::test]
    async fn p1_60_profile_cleanup_defers_while_managed_process_is_still_alive() {
        let tmp = tempfile::tempdir().unwrap();
        let egress = Arc::new(EgressProxyService::new());
        let bridge = BrowserBridgeService::new(egress);
        let run_id = "run-p160-alive";

        let profile_dir = bridge
            .prepare_run(
                run_id,
                tmp.path(),
                BrowserBridgePolicy::default(),
                BrowserApprovalMode::Manual,
                None,
            )
            .await
            .unwrap();

        #[cfg(unix)]
        let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        #[cfg(windows)]
        let mut child = Command::new("cmd")
            .args(["/C", "ping -n 30 127.0.0.1 >nul"])
            .spawn()
            .unwrap();

        let pid = child.id();
        let start_tok = rj_run_supervisor::read_process_start_time(pid);
        {
            let arc = bridge.get_run_arc(run_id).unwrap();
            let mut st = arc.lock().unwrap();
            st.chromium_pid = Some(pid);
            st.chromium_start_time = start_tok;
        }

        let attempts = AtomicUsize::new(0);
        bridge.cleanup_run_with_mode_impl(
            run_id,
            BrowserControlMode::Ended,
            None,
            &[0, 1],
            |path| {
                attempts.fetch_add(1, Ordering::SeqCst);
                fs::remove_dir_all(path)
            },
        );

        let _ = child.kill();
        let _ = child.wait();

        assert_eq!(
            attempts.load(Ordering::SeqCst),
            0,
            "must not attempt directory deletion while Chromium process is still alive"
        );
        assert!(profile_dir.exists());
        let audits = bridge.audit_events_for_run(run_id);
        assert!(!audits
            .iter()
            .any(|ev| ev.action == BrowserAuditAction::ProfileCleaned));
        assert!(audits.iter().any(|ev| {
            ev.action == BrowserAuditAction::ProfileCleanupDeferred
                && !ev.allowed
                && ev.detail.contains("still present")
        }));
    }

    #[tokio::test]
    async fn p2_163_browser_session_view_excludes_connection_closed_and_cleanup_audits_from_panel()
    {
        let tmp = tempfile::tempdir().unwrap();
        let egress = Arc::new(EgressProxyService::new());
        let bridge = BrowserBridgeService::new(egress);
        let run_id = "run-p2163-view";

        bridge
            .prepare_run(
                run_id,
                tmp.path(),
                BrowserBridgePolicy::default(),
                BrowserApprovalMode::Manual,
                None,
            )
            .await
            .unwrap();

        bridge.record_audit(BrowserAuditEvent::new(
            run_id,
            "proj",
            BrowserAuditAction::ConnectionClosed,
            "cdp_transport",
            Some("CDP".into()),
            None,
            false,
            "读线程发生 panic: there is no reactor running",
        ));
        bridge.record_audit(BrowserAuditEvent::new(
            run_id,
            "proj",
            BrowserAuditAction::ProfileCleanupFailed,
            "/tmp/profile",
            None,
            None,
            false,
            "isolated browser profile directory still present: PermissionDenied",
        ));

        let view = bridge.session_view_for_run(run_id).unwrap();
        assert!(
            view.blocked_events.is_empty(),
            "ConnectionClosed / ProfileCleanupFailed must not surface in panel blocked_events: {:?}",
            view.blocked_events
        );
        assert_eq!(
            BrowserBridgeError::ConnectionClosed.to_string(),
            "浏览器连接已断开，请重新打开浏览器面板"
        );

        bridge.cleanup_run(run_id);
    }
}
