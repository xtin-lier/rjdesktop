use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rj_egress_proxy::{check_sensitive_content, redact_for_audit, EgressProxyService};
use serde_json::{json, Value};
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

use crate::audit::{BrowserAuditAction, BrowserAuditEvent};
use crate::error::BrowserBridgeError;
use crate::policy::{build_redacted_payload_preview, sha256_hex, BrowserBridgePolicy};

/// Callback invoked during CDP `Fetch.requestPaused` for non-GET submissions to verify and consume
/// a single-use `HumanSubmitApproval` bound to `(run_id, method, url, payload_sha256)`.
pub type CdpSubmitAuthorizer =
    Arc<dyn Fn(&str, &str, &str, &[u8]) -> Result<String, BrowserBridgeError> + Send + Sync>;

/// Callback invoked whenever the CDP layer emits an audit event.
pub type CdpAuditSink = Arc<dyn Fn(BrowserAuditEvent) + Send + Sync>;

/// Optional callback invoked when CDP `Fetch.requestPaused` intercepts a non-GET request without a
/// pre-existing approval. When `wait_for_human_decision` is enabled, it returns a oneshot receiver
/// yielding `Ok(approver)` if the human clicked "允许一次" or `Err(reason)` if denied/timed out.
pub type CdpInteractiveSubmitHook = Arc<
    dyn Fn(String, String, String, Vec<u8>) -> Option<oneshot::Receiver<Result<String, String>>>
        + Send
        + Sync,
>;

#[derive(Default)]
struct PendingCdpState {
    closed_detail: Option<String>,
    waiters: BTreeMap<u64, oneshot::Sender<Result<Value, BrowserBridgeError>>>,
}

type PendingCdpMap = Arc<Mutex<PendingCdpState>>;

#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PipeReaderExitReason {
    Cancelled,
    Eof,
    ReadError(String),
    Panicked(String),
}

#[cfg_attr(not(windows), allow(dead_code))]
fn panic_payload_to_string(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

fn process_nul_framed_chunk(
    session: &Arc<CdpClientSession>,
    buf: &mut Vec<u8>,
    chunk: &[u8],
    submit_authorizer: &CdpSubmitAuthorizer,
    rt_handle: &tokio::runtime::Handle,
) {
    buf.extend_from_slice(chunk);
    while let Some(pos) = buf.iter().position(|&b| b == 0) {
        let frame: Vec<u8> = buf.drain(..=pos).collect();
        let slice = &frame[..frame.len().saturating_sub(1)];
        if let Ok(text) = std::str::from_utf8(slice) {
            if !text.trim().is_empty() {
                session.handle_incoming_json(text, submit_authorizer, rt_handle);
            }
        }
    }
}

/// Filters an outbound CDP JSON-RPC command against `BrowserBridgePolicy` before it can reach Chromium.
pub fn filter_outbound_cdp_command(
    method: &str,
    params: &Value,
    policy: &BrowserBridgePolicy,
) -> Result<(), BrowserBridgeError> {
    match method {
        "DOM.setFileInputFiles" => {
            if !policy.allow_cdp_set_file_input_files {
                return Err(BrowserBridgeError::CdpSetFileInputFilesBlocked);
            }
        }
        "Page.handleFileChooser" => {
            if !policy.allow_file_chooser {
                let action = params.get("action").and_then(|v| v.as_str()).unwrap_or("");
                let has_files = params
                    .get("files")
                    .and_then(|v| v.as_array())
                    .is_some_and(|arr| !arr.is_empty());
                if action != "cancel" || has_files {
                    return Err(BrowserBridgeError::FileChooserBlocked);
                }
            }
        }
        "Page.navigate" => {
            if let Some(url) = params.get("url").and_then(|v| v.as_str()) {
                let lower = url.trim().to_ascii_lowercase();
                if lower.starts_with("file://") && !policy.allow_file_scheme {
                    return Err(BrowserBridgeError::FileSchemeBlocked);
                }
                if (lower.starts_with("ws://") || lower.starts_with("wss://"))
                    && !policy.allow_websocket
                {
                    return Err(BrowserBridgeError::WebSocketBlocked);
                }
            }
        }
        "Runtime.evaluate" | "Runtime.callFunctionOn" => {
            let expr = params
                .get("expression")
                .or_else(|| params.get("functionDeclaration"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let lower = expr.to_ascii_lowercase();
            if !policy.allow_cdp_set_file_input_files && lower.contains("setfileinputfiles") {
                return Err(BrowserBridgeError::CdpSetFileInputFilesBlocked);
            }
            if !policy.allow_file_chooser && lower.contains("showopenfilepicker") {
                return Err(BrowserBridgeError::FileChooserBlocked);
            }
            if !policy.allow_clipboard_read
                && (lower.contains("navigator.clipboard.read")
                    || lower.contains("clipboard.readtext"))
            {
                return Err(BrowserBridgeError::ClipboardReadBlocked);
            }
            if !policy.allow_websocket && lower.contains("new websocket") {
                return Err(BrowserBridgeError::WebSocketBlocked);
            }
            if !policy.allow_webrtc
                && (lower.contains("rtcpeerconnection") || lower.contains("rtcdatachannel"))
            {
                return Err(BrowserBridgeError::WebRtcBlocked);
            }
        }
        "Network.enable" | "Fetch.enable" | "Page.setInterceptFileChooserDialog" => {}
        "Page.setDownloadBehavior" | "Browser.setDownloadBehavior" => {
            let behavior = params
                .get("behavior")
                .and_then(|v| v.as_str())
                .unwrap_or("default");
            if behavior == "allow" || behavior == "allowAndName" {
                return Err(BrowserBridgeError::CdpCommandBlocked(
                    "uncontrolled browser download behavior override is blocked".into(),
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Builds Chromium launch arguments enforcing isolated profile, proxy-only DNS/egress,
/// `--remote-debugging-pipe` (never opening an unauthenticated loopback TCP CDP port, P2-60),
/// disabled WebRTC, and disabled background networking.
pub fn build_chromium_launch_args(
    profile_dir: &Path,
    egress_proxy_url: &str,
    headless: bool,
) -> Vec<String> {
    let mut args = vec![
        format!("--user-data-dir={}", profile_dir.display()),
        format!("--proxy-server={egress_proxy_url}"),
        // Force DNS resolution exclusively through the local EgressProxyService to prevent
        // browser-side DNS Rebinding TOCTOU (01 §8). Only loopback 127.0.0.1 is excluded for proxy.
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_string(),
        "--remote-debugging-pipe".to_string(),
        "--disable-webrtc".to_string(),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
        "--webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
        "--disable-features=WebRtcHideLocalIpsWithMdns,AudioServiceOutOfProcess".to_string(),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
        "--disable-background-networking".to_string(),
        "--disable-component-update".to_string(),
        "--disable-domain-reliability".to_string(),
        "--disable-extensions".to_string(),
        "--disable-sync".to_string(),
        "--disable-translate".to_string(),
        "--metrics-recording-only".to_string(),
        "--mute-audio".to_string(),
        "--password-store=basic".to_string(),
        "--use-mock-keychain".to_string(),
    ];
    if headless {
        args.push("--headless=new".to_string());
    }
    args
}

/// Generates the defense-in-depth `Page.addScriptToEvaluateOnNewDocument` script injected into
/// every controlled page to block WebSocket, WebRTC, clipboard exfiltration, and file picker APIs.
pub fn hardening_init_script(policy: &BrowserBridgePolicy) -> String {
    let mut chunks = Vec::new();
    if !policy.allow_websocket {
        chunks.push(
            r#"
            (function() {
                const blockedWs = function() {
                    throw new DOMException("WebSocket is disabled by RJDeskTop policy", "SecurityError");
                };
                Object.defineProperty(window, "WebSocket", { value: blockedWs, writable: false, configurable: false });
            })();
            "#,
        );
    }
    if !policy.allow_webrtc {
        chunks.push(
            r#"
            (function() {
                const blockedRtc = function() {
                    throw new DOMException("WebRTC is disabled by RJDeskTop policy", "SecurityError");
                };
                for (const key of ["RTCPeerConnection", "webkitRTCPeerConnection", "mozRTCPeerConnection", "RTCDataChannel"]) {
                    if (key in window) {
                        Object.defineProperty(window, key, { value: blockedRtc, writable: false, configurable: false });
                    }
                }
            })();
            "#,
        );
    }
    if !policy.allow_clipboard_read {
        chunks.push(
            r#"
            (function() {
                if (navigator.clipboard) {
                    const denied = () => Promise.reject(new DOMException("Clipboard read disabled by RJDeskTop policy", "NotAllowedError"));
                    try {
                        Object.defineProperty(navigator.clipboard, "read", { value: denied, configurable: false });
                        Object.defineProperty(navigator.clipboard, "readText", { value: denied, configurable: false });
                    } catch (_) {}
                }
            })();
            "#,
        );
    }
    if !policy.allow_file_chooser {
        chunks.push(
            r#"
            (function() {
                if (typeof HTMLInputElement !== "undefined" && HTMLInputElement.prototype.showPicker) {
                    HTMLInputElement.prototype.showPicker = function() {
                        if (this.type === "file") {
                            throw new DOMException("File chooser is blocked by RJDeskTop policy", "NotAllowedError");
                        }
                    };
                }
                if (window.showOpenFilePicker) {
                    window.showOpenFilePicker = () => Promise.reject(new DOMException("File picker blocked", "NotAllowedError"));
                }
            })();
            "#,
        );
    }
    chunks.join("\n")
}

/// Active CDP control session attached to a browser page target (over WebSocket or `--remote-debugging-pipe`).
pub struct CdpClientSession {
    run_id: String,
    project_id: String,
    policy: BrowserBridgePolicy,
    egress_proxy: Arc<EgressProxyService>,
    audit_sink: CdpAuditSink,
    interactive_submit_hook: RwLock<Option<CdpInteractiveSubmitHook>>,
    next_id: AtomicU64,
    tx: mpsc::UnboundedSender<String>,
    pending: PendingCdpMap,
    attached_session_id: RwLock<Option<String>>,
    cancel: CancellationToken,
}

impl CdpClientSession {
    fn handle_incoming_json(
        self: &Arc<Self>,
        text: &str,
        submit_authorizer: &CdpSubmitAuthorizer,
        rt_handle: &tokio::runtime::Handle,
    ) {
        let Ok(val) = serde_json::from_str::<Value>(text) else {
            return;
        };
        if let Some(id_val) = val.get("id").and_then(|v| v.as_u64()) {
            let waiter = self
                .pending
                .lock()
                .ok()
                .and_then(|mut g| g.waiters.remove(&id_val));
            if let Some(w) = waiter {
                if let Some(err) = val.get("error") {
                    let msg = err
                        .get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("CDP error")
                        .to_string();
                    let _ = w.send(Err(BrowserBridgeError::Runtime(msg)));
                } else {
                    let _ = w.send(Ok(val.get("result").cloned().unwrap_or(Value::Null)));
                }
            }
        } else if let Some(method) = val.get("method").and_then(|v| v.as_str()) {
            let params = val.get("params").cloned().unwrap_or(Value::Null);
            let s_handle = Arc::clone(self);
            let auth_c = Arc::clone(submit_authorizer);
            let method_s = method.to_string();
            rt_handle.spawn(async move {
                s_handle.handle_cdp_event(&method_s, params, auth_c).await;
            });
        }
    }

    fn disconnect_pending(&self, detail: &str, is_abnormal: bool) {
        let (should_log, waiters) = match self.pending.lock() {
            Ok(mut state) => {
                if state.closed_detail.is_some() {
                    return;
                }
                state.closed_detail = Some(detail.to_string());
                (true, std::mem::take(&mut state.waiters))
            }
            Err(poisoned) => {
                let mut state = poisoned.into_inner();
                if state.closed_detail.is_some() {
                    return;
                }
                state.closed_detail = Some(detail.to_string());
                (true, std::mem::take(&mut state.waiters))
            }
        };
        if should_log {
            if is_abnormal {
                eprintln!(
                    "[browser-bridge] CDP reader terminated (run_id={}): {}",
                    self.run_id, detail
                );
            }
            (self.audit_sink)(BrowserAuditEvent::new(
                &self.run_id,
                &self.project_id,
                BrowserAuditAction::ConnectionClosed,
                "cdp_transport",
                Some("CDP".to_string()),
                None,
                !is_abnormal,
                detail.to_string(),
            ));
        }
        for (_id, tx) in waiters {
            let _ = tx.send(Err(BrowserBridgeError::ConnectionClosed));
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    fn read_nul_framed_loop(
        self: &Arc<Self>,
        reader: &mut impl std::io::Read,
        rt_handle: &tokio::runtime::Handle,
        cancel: &CancellationToken,
        submit_authorizer: &CdpSubmitAuthorizer,
    ) -> PipeReaderExitReason {
        let mut buf = Vec::with_capacity(8192);
        let mut tmp = [0u8; 4096];
        loop {
            if cancel.is_cancelled() {
                return PipeReaderExitReason::Cancelled;
            }
            match reader.read(&mut tmp) {
                Ok(0) => {
                    if cancel.is_cancelled() {
                        return PipeReaderExitReason::Cancelled;
                    }
                    return PipeReaderExitReason::Eof;
                }
                Ok(n) => {
                    process_nul_framed_chunk(
                        self,
                        &mut buf,
                        &tmp[..n],
                        submit_authorizer,
                        rt_handle,
                    );
                }
                Err(err) => {
                    if cancel.is_cancelled() {
                        return PipeReaderExitReason::Cancelled;
                    }
                    return PipeReaderExitReason::ReadError(err.to_string());
                }
            }
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn run_blocking_pipe_reader(
        self: &Arc<Self>,
        mut reader: impl std::io::Read,
        rt_handle: &tokio::runtime::Handle,
        cancel: &CancellationToken,
        submit_authorizer: &CdpSubmitAuthorizer,
    ) -> PipeReaderExitReason {
        let loop_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.read_nul_framed_loop(&mut reader, rt_handle, cancel, submit_authorizer)
        }));
        let exit_reason = match loop_res {
            Ok(reason) => reason,
            Err(payload) => PipeReaderExitReason::Panicked(panic_payload_to_string(payload)),
        };
        let (disconnect_detail, is_abnormal) = match &exit_reason {
            PipeReaderExitReason::Cancelled => ("会话已取消".to_string(), false),
            PipeReaderExitReason::Eof => ("管道已关闭 / EOF".to_string(), true),
            PipeReaderExitReason::ReadError(err) => (format!("读取失败: {err}"), true),
            PipeReaderExitReason::Panicked(msg) => (format!("读线程发生 panic: {msg}"), true),
        };
        self.disconnect_pending(&disconnect_detail, is_abnormal);
        exit_reason
    }

    async fn enable_hardening(&self) -> Result<(), BrowserBridgeError> {
        self.send_raw_internal("Page.enable", json!({})).await?;
        self.send_raw_internal("DOM.enable", json!({})).await?;
        self.send_raw_internal("Network.enable", json!({})).await?;
        if !self.policy.allow_file_chooser {
            let _ = self
                .send_raw_internal(
                    "Page.setInterceptFileChooserDialog",
                    json!({ "enabled": true }),
                )
                .await;
        }
        let init_js = hardening_init_script(&self.policy);
        if !init_js.is_empty() {
            let _ = self
                .send_raw_internal(
                    "Page.addScriptToEvaluateOnNewDocument",
                    json!({ "source": init_js }),
                )
                .await;
        }
        self.send_raw_internal(
            "Fetch.enable",
            json!({
                "patterns": [{ "urlPattern": "*", "requestStage": "Request" }]
            }),
        )
        .await?;
        Ok(())
    }

    fn new_pipe_session(
        run_id: String,
        project_id: String,
        policy: BrowserBridgePolicy,
        egress_proxy: Arc<EgressProxyService>,
        audit_sink: CdpAuditSink,
    ) -> (Arc<Self>, mpsc::UnboundedReceiver<String>) {
        let (tx, rx) = mpsc::unbounded_channel::<String>();
        let pending: PendingCdpMap = Arc::new(Mutex::new(PendingCdpState::default()));
        let cancel = CancellationToken::new();

        let session = Arc::new(Self {
            run_id,
            project_id,
            policy,
            egress_proxy,
            audit_sink,
            interactive_submit_hook: RwLock::new(None),
            next_id: AtomicU64::new(1),
            tx,
            pending,
            attached_session_id: RwLock::new(None),
            cancel,
        });
        (session, rx)
    }

    async fn attach_page_target_and_harden(self: &Arc<Self>) -> Result<(), BrowserBridgeError> {
        // Discover or create a page target and attach with flattened session routing.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
        let probe_timeout = Duration::from_secs(8);
        let target_id = loop {
            if let Ok(targets_res) = self
                .send_raw_internal_with_timeout("Target.getTargets", json!({}), probe_timeout)
                .await
            {
                if let Some(tid) = targets_res
                    .get("targetInfos")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| {
                        arr.iter()
                            .find(|t| t.get("type").and_then(|v| v.as_str()) == Some("page"))
                            .and_then(|t| t.get("targetId").and_then(|v| v.as_str()))
                    })
                {
                    break tid.to_string();
                }
            }
            if let Ok(created) = self
                .send_raw_internal_with_timeout(
                    "Target.createTarget",
                    json!({ "url": "about:blank" }),
                    probe_timeout,
                )
                .await
            {
                if let Some(tid) = created.get("targetId").and_then(|v| v.as_str()) {
                    break tid.to_string();
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(BrowserBridgeError::Runtime(
                    "timed out attaching to Chromium page target over --remote-debugging-pipe"
                        .into(),
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };

        let attach_res = self
            .send_raw_internal(
                "Target.attachToTarget",
                json!({ "targetId": target_id, "flatten": true }),
            )
            .await?;
        let sid = attach_res
            .get("sessionId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                BrowserBridgeError::Runtime(
                    "Target.attachToTarget response missing sessionId".into(),
                )
            })?
            .to_string();
        if let Ok(mut g) = self.attached_session_id.write() {
            *g = Some(sid);
        }

        self.enable_hardening().await?;
        Ok(())
    }

    /// Connects to a Chromium browser over private `--remote-debugging-pipe` fds (no TCP port open),
    /// attaches to a page target via `Target.attachToTarget { flatten: true }`, and enables hardening.
    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_pipe_and_harden(
        mut pipe_read: tokio::net::unix::pipe::Receiver,
        mut pipe_write: tokio::net::unix::pipe::Sender,
        run_id: String,
        project_id: String,
        policy: BrowserBridgePolicy,
        egress_proxy: Arc<EgressProxyService>,
        submit_authorizer: CdpSubmitAuthorizer,
        audit_sink: CdpAuditSink,
    ) -> Result<Arc<Self>, BrowserBridgeError> {
        let rt_handle = tokio::runtime::Handle::current();
        let (session, mut rx) =
            Self::new_pipe_session(run_id, project_id, policy, egress_proxy, audit_sink);
        let cancel = session.cancel.clone();

        let cancel_w = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_w.cancelled() => break,
                    msg = rx.recv() => {
                        let Some(text) = msg else { break; };
                        let mut bytes = text.into_bytes();
                        bytes.push(0);
                        if pipe_write.write_all(&bytes).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let session_r = Arc::clone(&session);
        let cancel_r = cancel.clone();
        tokio::spawn(async move {
            let mut buf = Vec::with_capacity(8192);
            let mut tmp = [0u8; 4096];
            let (reason, is_abnormal) = loop {
                tokio::select! {
                    _ = cancel_r.cancelled() => {
                        break ("会话已取消".to_string(), false);
                    }
                    read_res = pipe_read.read(&mut tmp) => {
                        match read_res {
                            Err(err) => {
                                if cancel_r.is_cancelled() {
                                    break ("会话已取消".to_string(), false);
                                }
                                break (format!("读取失败: {err}"), true);
                            }
                            Ok(0) => {
                                if cancel_r.is_cancelled() {
                                    break ("会话已取消".to_string(), false);
                                }
                                break ("管道已关闭 / EOF".to_string(), true);
                            }
                            Ok(n) => {
                                process_nul_framed_chunk(
                                    &session_r,
                                    &mut buf,
                                    &tmp[..n],
                                    &submit_authorizer,
                                    &rt_handle,
                                );
                            }
                        }
                    }
                }
            };
            session_r.disconnect_pending(&reason, is_abnormal);
        });

        if let Err(err) = session.attach_page_target_and_harden().await {
            session.close();
            return Err(err);
        }
        Ok(session)
    }

    /// Connects to a Chromium browser on Windows over inherited anonymous pipes passed via
    /// `--remote-debugging-pipe --remote-debugging-io-pipes=<in>,<out>` (no TCP port open),
    /// attaches to a page target via `Target.attachToTarget { flatten: true }`, and enables hardening.
    #[cfg(windows)]
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_windows_pipe_and_harden(
        pipe_read: std::fs::File,
        mut pipe_write: std::fs::File,
        run_id: String,
        project_id: String,
        policy: BrowserBridgePolicy,
        egress_proxy: Arc<EgressProxyService>,
        submit_authorizer: CdpSubmitAuthorizer,
        audit_sink: CdpAuditSink,
    ) -> Result<Arc<Self>, BrowserBridgeError> {
        use std::io::Write;
        use std::os::windows::io::AsRawHandle;

        let rt_handle = tokio::runtime::Handle::current();
        let (session, mut rx) =
            Self::new_pipe_session(run_id, project_id, policy, egress_proxy, audit_sink);
        let cancel = session.cancel.clone();

        let (std_tx, std_rx) = std::sync::mpsc::channel::<String>();
        let cancel_w = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_w.cancelled() => break,
                    msg = rx.recv() => {
                        let Some(text) = msg else { break; };
                        if std_tx.send(text).is_err() {
                            break;
                        }
                    }
                }
            }
            drop(std_tx);
        });

        std::thread::Builder::new()
            .name("rj-cdp-win-pipe-writer".to_string())
            .spawn(move || {
                while let Ok(text) = std_rx.recv() {
                    let mut bytes = text.into_bytes();
                    bytes.push(0);
                    if pipe_write.write_all(&bytes).is_err() {
                        break;
                    }
                    let _ = pipe_write.flush();
                }
            })
            .map_err(|e| {
                BrowserBridgeError::Runtime(format!("spawn Windows CDP pipe writer failed: {e}"))
            })?;

        let session_r = Arc::clone(&session);
        let cancel_r = cancel.clone();
        let reader_join = std::thread::Builder::new()
            .name("rj-cdp-win-pipe-reader".to_string())
            .spawn(move || {
                session_r.run_blocking_pipe_reader(
                    pipe_read,
                    &rt_handle,
                    &cancel_r,
                    &submit_authorizer,
                );
            })
            .map_err(|e| {
                BrowserBridgeError::Runtime(format!("spawn Windows CDP pipe reader failed: {e}"))
            })?;

        let thread_raw_handle = reader_join.as_raw_handle() as usize;
        let cancel_abort = cancel.clone();
        tokio::spawn(async move {
            cancel_abort.cancelled().await;
            unsafe {
                windows_sys::Win32::System::IO::CancelSynchronousIo(
                    thread_raw_handle as windows_sys::Win32::Foundation::HANDLE,
                );
            }
            drop(reader_join);
        });

        if let Err(err) = session.attach_page_target_and_harden().await {
            session.close();
            return Err(err);
        }
        Ok(session)
    }

    /// Connects to a Chromium page target WebSocket URL (`ws://127.0.0.1:<port>/devtools/page/<id>`),
    /// enables `Page`/`DOM`/`Network`/`Fetch` interception and file chooser interception, and
    /// installs hardening scripts.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_and_harden(
        ws_url: &str,
        run_id: String,
        project_id: String,
        policy: BrowserBridgePolicy,
        egress_proxy: Arc<EgressProxyService>,
        submit_authorizer: CdpSubmitAuthorizer,
        audit_sink: CdpAuditSink,
    ) -> Result<Arc<Self>, BrowserBridgeError> {
        let rt_handle = tokio::runtime::Handle::current();
        let (ws_stream, _) = tokio_tungstenite::connect_async(ws_url)
            .await
            .map_err(|e| {
                BrowserBridgeError::Runtime(format!("CDP WebSocket connect failed: {e}"))
            })?;

        let (mut ws_write, mut ws_read) = ws_stream.split();
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let pending: PendingCdpMap = Arc::new(Mutex::new(PendingCdpState::default()));
        let cancel = CancellationToken::new();

        let session = Arc::new(Self {
            run_id: run_id.clone(),
            project_id: project_id.clone(),
            policy: policy.clone(),
            egress_proxy: Arc::clone(&egress_proxy),
            audit_sink: Arc::clone(&audit_sink),
            interactive_submit_hook: RwLock::new(None),
            next_id: AtomicU64::new(1),
            tx: tx.clone(),
            pending: Arc::clone(&pending),
            attached_session_id: RwLock::new(None),
            cancel: cancel.clone(),
        });

        // Writer task
        let cancel_w = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_w.cancelled() => break,
                    msg = rx.recv() => {
                        let Some(text) = msg else { break; };
                        if ws_write.send(Message::Text(text)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        // Reader / event interceptor task
        let session_r = Arc::clone(&session);
        let cancel_r = cancel.clone();
        tokio::spawn(async move {
            let (reason, is_abnormal) = loop {
                tokio::select! {
                    _ = cancel_r.cancelled() => {
                        break ("会话已取消".to_string(), false);
                    }
                    frame = ws_read.next() => {
                        let msg = match frame {
                            None => {
                                if cancel_r.is_cancelled() {
                                    break ("会话已取消".to_string(), false);
                                }
                                break ("WebSocket 已关闭 / EOF".to_string(), true);
                            }
                            Some(Err(err)) => {
                                if cancel_r.is_cancelled() {
                                    break ("会话已取消".to_string(), false);
                                }
                                break (format!("WebSocket 读取失败: {err}"), true);
                            }
                            Some(Ok(msg)) => msg,
                        };
                        let text = match msg {
                            Message::Text(t) => t,
                            Message::Binary(b) => String::from_utf8_lossy(&b).into_owned(),
                            Message::Close(_) => {
                                if cancel_r.is_cancelled() {
                                    break ("会话已取消".to_string(), false);
                                }
                                break ("收到 WebSocket Close 帧".to_string(), true);
                            }
                            _ => continue,
                        };
                        session_r.handle_incoming_json(&text, &submit_authorizer, &rt_handle);
                    }
                }
            };
            session_r.disconnect_pending(&reason, is_abnormal);
        });

        if let Err(err) = session.enable_hardening().await {
            session.close();
            return Err(err);
        }
        Ok(session)
    }

    async fn send_raw_internal(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, BrowserBridgeError> {
        self.send_raw_internal_with_timeout(method, params, Duration::from_secs(15))
            .await
    }

    async fn send_raw_internal_with_timeout(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, BrowserBridgeError> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (wait_tx, wait_rx) = oneshot::channel();
        {
            let mut g = self
                .pending
                .lock()
                .map_err(|_| BrowserBridgeError::Runtime("CDP pending map lock poisoned".into()))?;
            if g.closed_detail.is_some() {
                return Err(BrowserBridgeError::ConnectionClosed);
            }
            g.waiters.insert(id, wait_tx);
        }
        let mut payload = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if !method.starts_with("Target.") && !method.starts_with("Browser.") {
            if let Some(sid) = self.attached_session_id.read().ok().and_then(|g| g.clone()) {
                payload["sessionId"] = Value::String(sid);
            }
        }
        if self.tx.send(payload.to_string()).is_err() {
            let already_closed = if let Ok(mut g) = self.pending.lock() {
                g.waiters.remove(&id);
                g.closed_detail.is_some()
            } else {
                false
            };
            if !already_closed {
                self.disconnect_pending("发送通道已关闭", true);
            }
            return Err(BrowserBridgeError::ConnectionClosed);
        }
        match tokio::time::timeout(timeout, wait_rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => {
                let already_closed = self
                    .pending
                    .lock()
                    .ok()
                    .is_some_and(|g| g.closed_detail.is_some());
                if !already_closed {
                    self.disconnect_pending("CDP 响应通道已关闭", true);
                }
                Err(BrowserBridgeError::ConnectionClosed)
            }
            Err(_) => {
                if let Ok(mut g) = self.pending.lock() {
                    g.waiters.remove(&id);
                }
                Err(BrowserBridgeError::Runtime(format!(
                    "CDP command '{method}' timed out"
                )))
            }
        }
    }

    /// Sends a CDP command only after verifying it passes `filter_outbound_cdp_command`.
    pub async fn send_filtered_cdp(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, BrowserBridgeError> {
        if let Err(err) = filter_outbound_cdp_command(method, &params, &self.policy) {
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
            (self.audit_sink)(BrowserAuditEvent::new(
                &self.run_id,
                &self.project_id,
                action,
                method,
                Some("CDP".to_string()),
                None,
                false,
                err.to_string(),
            ));
            return Err(err);
        }
        if method == "Page.navigate" {
            if let Some(url) = params.get("url").and_then(|v| v.as_str()) {
                self.egress_proxy
                    .evaluate_url_with_policy(
                        Some(&self.run_id),
                        &self.policy.egress_policy,
                        "cdp_page_navigate",
                        url,
                    )
                    .await?;
            }
        }
        self.send_raw_internal(method, params).await
    }

    async fn handle_cdp_event(
        &self,
        method: &str,
        params: Value,
        submit_authorizer: CdpSubmitAuthorizer,
    ) {
        match method {
            "Page.fileChooserOpened" => {
                if !self.policy.allow_file_chooser {
                    let _ = self
                        .send_raw_internal("Page.handleFileChooser", json!({ "action": "cancel" }))
                        .await;
                    (self.audit_sink)(BrowserAuditEvent::new(
                        &self.run_id,
                        &self.project_id,
                        BrowserAuditAction::FileChooserBlocked,
                        "Page.fileChooserOpened",
                        None,
                        None,
                        false,
                        "intercepted and cancelled file chooser dialog",
                    ));
                }
            }
            "Network.webSocketCreated" => {
                if !self.policy.allow_websocket {
                    let raw_url = params
                        .get("url")
                        .and_then(|v| v.as_str())
                        .unwrap_or("ws://unknown");
                    let redacted = redact_for_audit(raw_url, &self.policy.egress_policy);
                    (self.audit_sink)(BrowserAuditEvent::new(
                        &self.run_id,
                        &self.project_id,
                        BrowserAuditAction::WebSocketBlocked,
                        redacted,
                        Some("WS".to_string()),
                        None,
                        false,
                        "blocked WebSocket creation event",
                    ));
                }
            }
            "Fetch.requestPaused" => {
                let Some(request_id) = params.get("requestId").and_then(|v| v.as_str()) else {
                    return;
                };
                let url = params
                    .pointer("/request/url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let http_method = params
                    .pointer("/request/method")
                    .and_then(|v| v.as_str())
                    .unwrap_or("GET")
                    .to_ascii_uppercase();
                let resource_type = params
                    .get("resourceType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let post_data = params
                    .pointer("/request/postData")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let redacted_url = redact_for_audit(url, &self.policy.egress_policy);
                let lower_url = url.trim().to_ascii_lowercase();

                if lower_url.starts_with("file://") && !self.policy.allow_file_scheme {
                    let _ = self
                        .send_raw_internal(
                            "Fetch.failRequest",
                            json!({ "requestId": request_id, "errorReason": "AccessDenied" }),
                        )
                        .await;
                    (self.audit_sink)(BrowserAuditEvent::new(
                        &self.run_id,
                        &self.project_id,
                        BrowserAuditAction::FileSchemeBlocked,
                        redacted_url,
                        Some(http_method),
                        None,
                        false,
                        "blocked file:// navigation/request",
                    ));
                    return;
                }

                if (resource_type.eq_ignore_ascii_case("WebSocket")
                    || lower_url.starts_with("ws://")
                    || lower_url.starts_with("wss://"))
                    && !self.policy.allow_websocket
                {
                    let _ = self
                        .send_raw_internal(
                            "Fetch.failRequest",
                            json!({ "requestId": request_id, "errorReason": "BlockedByClient" }),
                        )
                        .await;
                    (self.audit_sink)(BrowserAuditEvent::new(
                        &self.run_id,
                        &self.project_id,
                        BrowserAuditAction::WebSocketBlocked,
                        redacted_url,
                        Some(http_method),
                        None,
                        false,
                        "blocked WebSocket request in CDP Fetch interceptor",
                    ));
                    return;
                }

                if let Err(err) = self
                    .egress_proxy
                    .evaluate_url_with_policy(
                        Some(&self.run_id),
                        &self.policy.egress_policy,
                        "cdp_fetch_request",
                        url,
                    )
                    .await
                {
                    let _ = self
                        .send_raw_internal(
                            "Fetch.failRequest",
                            json!({ "requestId": request_id, "errorReason": "BlockedByClient" }),
                        )
                        .await;
                    (self.audit_sink)(BrowserAuditEvent::new(
                        &self.run_id,
                        &self.project_id,
                        BrowserAuditAction::EgressBlocked,
                        redacted_url,
                        Some(http_method),
                        None,
                        false,
                        format!("blocked by egress policy: {err}"),
                    ));
                    return;
                }

                if http_method != "GET" && http_method != "HEAD" {
                    if let Err(sens_err) =
                        check_sensitive_content(post_data, &self.policy.egress_policy)
                    {
                        let _ = self
                            .send_raw_internal(
                                "Fetch.failRequest",
                                json!({ "requestId": request_id, "errorReason": "BlockedByClient" }),
                            )
                            .await;
                        (self.audit_sink)(BrowserAuditEvent::new(
                            &self.run_id,
                            &self.project_id,
                            BrowserAuditAction::NonGetSubmit,
                            redacted_url,
                            Some(http_method),
                            Some(format!("sha256:{}", sha256_hex(post_data.as_bytes()))),
                            false,
                            format!("non-GET payload blocked by sensitive filter: {sens_err}"),
                        ));
                        return;
                    }

                    let preview = build_redacted_payload_preview(
                        post_data.as_bytes(),
                        &self.policy.egress_policy,
                        self.policy.max_payload_preview_bytes,
                    );
                    match submit_authorizer(&self.run_id, &http_method, url, post_data.as_bytes()) {
                        Ok(approver) => {
                            let _ = self
                                .send_raw_internal(
                                    "Fetch.continueRequest",
                                    json!({ "requestId": request_id }),
                                )
                                .await;
                            (self.audit_sink)(BrowserAuditEvent::new(
                                &self.run_id,
                                &self.project_id,
                                BrowserAuditAction::NonGetSubmit,
                                redacted_url,
                                Some(http_method),
                                Some(preview),
                                true,
                                format!("non-GET request approved by {approver}"),
                            ));
                        }
                        Err(err) => {
                            let hook = self
                                .interactive_submit_hook
                                .read()
                                .ok()
                                .and_then(|g| g.clone());
                            let waiter = hook.and_then(|h| {
                                h(
                                    self.run_id.clone(),
                                    http_method.clone(),
                                    url.to_string(),
                                    post_data.as_bytes().to_vec(),
                                )
                            });
                            if let Some(rx) = waiter {
                                match tokio::time::timeout(Duration::from_secs(180), rx).await {
                                    Ok(Ok(Ok(approver))) => {
                                        let _ = self
                                            .send_raw_internal(
                                                "Fetch.continueRequest",
                                                json!({ "requestId": request_id }),
                                            )
                                            .await;
                                        (self.audit_sink)(BrowserAuditEvent::new(
                                            &self.run_id,
                                            &self.project_id,
                                            BrowserAuditAction::NonGetSubmit,
                                            redacted_url,
                                            Some(http_method),
                                            Some(preview),
                                            true,
                                            format!("non-GET request approved once by {approver}"),
                                        ));
                                    }
                                    Ok(Ok(Err(deny_reason))) => {
                                        let _ = self
                                            .send_raw_internal(
                                                "Fetch.failRequest",
                                                json!({ "requestId": request_id, "errorReason": "BlockedByClient" }),
                                            )
                                            .await;
                                        (self.audit_sink)(BrowserAuditEvent::new(
                                            &self.run_id,
                                            &self.project_id,
                                            BrowserAuditAction::NonGetSubmit,
                                            redacted_url,
                                            Some(http_method),
                                            Some(preview),
                                            false,
                                            format!(
                                                "non-GET request denied by human: {deny_reason}"
                                            ),
                                        ));
                                    }
                                    _ => {
                                        let _ = self
                                            .send_raw_internal(
                                                "Fetch.failRequest",
                                                json!({ "requestId": request_id, "errorReason": "BlockedByClient" }),
                                            )
                                            .await;
                                        (self.audit_sink)(BrowserAuditEvent::new(
                                            &self.run_id,
                                            &self.project_id,
                                            BrowserAuditAction::NonGetSubmit,
                                            redacted_url,
                                            Some(http_method),
                                            Some(preview),
                                            false,
                                            "non-GET request timed out awaiting human approval",
                                        ));
                                    }
                                }
                            } else {
                                let _ = self
                                    .send_raw_internal(
                                        "Fetch.failRequest",
                                        json!({ "requestId": request_id, "errorReason": "BlockedByClient" }),
                                    )
                                    .await;
                                (self.audit_sink)(BrowserAuditEvent::new(
                                    &self.run_id,
                                    &self.project_id,
                                    BrowserAuditAction::NonGetSubmit,
                                    redacted_url,
                                    Some(http_method),
                                    Some(preview),
                                    false,
                                    format!("non-GET request blocked: {err}"),
                                ));
                            }
                        }
                    }
                    return;
                }

                let _ = self
                    .send_raw_internal("Fetch.continueRequest", json!({ "requestId": request_id }))
                    .await;
            }
            _ => {}
        }
    }

    pub fn set_interactive_submit_hook(&self, hook: Option<CdpInteractiveSubmitHook>) {
        if let Ok(mut g) = self.interactive_submit_hook.write() {
            *g = hook;
        }
    }

    pub async fn navigate(&self, url: &str) -> Result<Value, BrowserBridgeError> {
        self.send_filtered_cdp("Page.navigate", json!({ "url": url }))
            .await
    }

    pub async fn read_document_text(&self) -> Result<String, BrowserBridgeError> {
        let res = self
            .send_filtered_cdp(
                "Runtime.evaluate",
                json!({
                    "expression": "document.body ? document.body.innerText : ''",
                    "returnByValue": true
                }),
            )
            .await?;
        Ok(res
            .pointer("/result/value")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string())
    }

    pub async fn read_page_metadata(&self) -> Result<(String, String), BrowserBridgeError> {
        let res = self
            .send_filtered_cdp(
                "Runtime.evaluate",
                json!({
                    "expression": "JSON.stringify({ url: location.href || '', title: document.title || '' })",
                    "returnByValue": true
                }),
            )
            .await?;
        let raw = res
            .pointer("/result/value")
            .and_then(|v| v.as_str())
            .unwrap_or("{}");
        let parsed: Value = serde_json::from_str(raw).unwrap_or_else(|_| json!({}));
        let url = parsed
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let title = parsed
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        Ok((url, title))
    }

    pub async fn capture_screenshot_png_base64(&self) -> Result<String, BrowserBridgeError> {
        let res = self
            .send_filtered_cdp(
                "Page.captureScreenshot",
                json!({ "format": "png", "fromSurface": true }),
            )
            .await?;
        res.get("data")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| BrowserBridgeError::Runtime("missing screenshot data".into()))
    }

    pub async fn navigate_history_step(
        &self,
        delta: i64,
    ) -> Result<Option<String>, BrowserBridgeError> {
        let hist = self
            .send_filtered_cdp("Page.getNavigationHistory", json!({}))
            .await?;
        let cur_idx = hist
            .get("currentIndex")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let Some(entries) = hist.get("entries").and_then(|v| v.as_array()) else {
            return Ok(None);
        };
        let target_idx = cur_idx + delta;
        if target_idx < 0 || (target_idx as usize) >= entries.len() {
            return Ok(None);
        }
        let entry = &entries[target_idx as usize];
        let entry_id = entry
            .get("id")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| BrowserBridgeError::Runtime("history entry missing id".into()))?;
        let target_url = entry
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if !target_url.is_empty() && target_url != "about:blank" {
            let lower = target_url.trim().to_ascii_lowercase();
            if lower.starts_with("file://") && !self.policy.allow_file_scheme {
                return Err(BrowserBridgeError::FileSchemeBlocked);
            }
            self.egress_proxy
                .evaluate_url_with_policy(
                    Some(&self.run_id),
                    &self.policy.egress_policy,
                    "cdp_history_navigate",
                    &target_url,
                )
                .await?;
        }
        self.send_filtered_cdp(
            "Page.navigateToHistoryEntry",
            json!({ "entryId": entry_id }),
        )
        .await?;
        Ok(Some(target_url))
    }

    pub async fn reload_page(&self) -> Result<(), BrowserBridgeError> {
        let _ = self
            .send_filtered_cdp("Page.reload", json!({ "ignoreCache": false }))
            .await?;
        Ok(())
    }

    pub async fn dispatch_mouse_click(&self, x: f64, y: f64) -> Result<(), BrowserBridgeError> {
        self.send_filtered_cdp(
            "Input.dispatchMouseEvent",
            json!({
                "type": "mousePressed",
                "x": x,
                "y": y,
                "button": "left",
                "clickCount": 1
            }),
        )
        .await?;
        self.send_filtered_cdp(
            "Input.dispatchMouseEvent",
            json!({
                "type": "mouseReleased",
                "x": x,
                "y": y,
                "button": "left",
                "clickCount": 1
            }),
        )
        .await?;
        Ok(())
    }

    pub async fn dispatch_scroll(
        &self,
        x: f64,
        y: f64,
        delta_y: f64,
    ) -> Result<(), BrowserBridgeError> {
        self.send_filtered_cdp(
            "Input.dispatchMouseEvent",
            json!({
                "type": "mouseWheel",
                "x": x,
                "y": y,
                "deltaX": 0.0,
                "deltaY": delta_y
            }),
        )
        .await?;
        Ok(())
    }

    pub async fn insert_text(&self, text: &str) -> Result<(), BrowserBridgeError> {
        self.send_filtered_cdp("Input.insertText", json!({ "text": text }))
            .await?;
        Ok(())
    }

    pub fn close(&self) {
        self.cancel.cancel();
        self.disconnect_pending("会话已关闭", false);
    }
}

/// Handle to a filtering WebSocket CDP proxy that sits between an external CDP client and Chromium,
/// blocking forbidden commands such as `DOM.setFileInputFiles`, `file://` navigation, and unsafe
/// file chooser actions before they ever reach the browser.
pub struct FilteredCdpProxyHandle {
    pub ws_url: String,
    cancel: CancellationToken,
}

impl FilteredCdpProxyHandle {
    pub fn shutdown(&self) {
        self.cancel.cancel();
    }
}

impl Drop for FilteredCdpProxyHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

pub async fn start_filtered_cdp_proxy(
    upstream_ws_url: String,
    run_id: String,
    project_id: String,
    policy: BrowserBridgePolicy,
    audit_sink: CdpAuditSink,
) -> Result<FilteredCdpProxyHandle, BrowserBridgeError> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| BrowserBridgeError::Runtime(format!("bind CDP filter proxy failed: {e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| BrowserBridgeError::Runtime(format!("CDP proxy local_addr failed: {e}")))?
        .port();
    let ws_url = format!("ws://127.0.0.1:{port}");
    let cancel = CancellationToken::new();
    let cancel_c = cancel.clone();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_c.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let up_url = upstream_ws_url.clone();
                    let rid = run_id.clone();
                    let pid = project_id.clone();
                    let pol = policy.clone();
                    let sink = Arc::clone(&audit_sink);
                    tokio::spawn(async move {
                        let Ok(client_ws) = tokio_tungstenite::accept_async(stream).await else { return; };
                        let Ok((upstream_ws, _)) = tokio_tungstenite::connect_async(&up_url).await else { return; };
                        let (mut c_write, mut c_read) = client_ws.split();
                        let (mut u_write, mut u_read) = upstream_ws.split();

                        loop {
                            tokio::select! {
                                c_msg = c_read.next() => {
                                    let Some(Ok(msg)) = c_msg else { break; };
                                    if let Message::Text(ref txt) = msg {
                                        if let Ok(val) = serde_json::from_str::<Value>(txt) {
                                            let method = val.get("method").and_then(|v| v.as_str()).unwrap_or("");
                                            let params = val.get("params").cloned().unwrap_or(Value::Null);
                                            if let Err(err) = filter_outbound_cdp_command(method, &params, &pol) {
                                                let action = match &err {
                                                    BrowserBridgeError::CdpSetFileInputFilesBlocked => BrowserAuditAction::CdpSetFileInputFilesBlocked,
                                                    BrowserBridgeError::FileChooserBlocked => BrowserAuditAction::FileChooserBlocked,
                                                    BrowserBridgeError::FileSchemeBlocked => BrowserAuditAction::FileSchemeBlocked,
                                                    BrowserBridgeError::WebSocketBlocked => BrowserAuditAction::WebSocketBlocked,
                                                    BrowserBridgeError::WebRtcBlocked => BrowserAuditAction::WebRtcBlocked,
                                                    BrowserBridgeError::ClipboardReadBlocked => BrowserAuditAction::ClipboardReadBlocked,
                                                    _ => BrowserAuditAction::EgressBlocked,
                                                };
                                                sink(BrowserAuditEvent::new(
                                                    &rid,
                                                    &pid,
                                                    action,
                                                    method,
                                                    Some("CDP_PROXY".to_string()),
                                                    None,
                                                    false,
                                                    err.to_string(),
                                                ));
                                                if let Some(id_val) = val.get("id") {
                                                    let err_resp = json!({
                                                        "id": id_val,
                                                        "error": {
                                                            "code": -32003,
                                                            "message": err.to_string()
                                                        }
                                                    });
                                                    let _ = c_write.send(Message::Text(err_resp.to_string())).await;
                                                }
                                                continue;
                                            }
                                        }
                                    }
                                    if u_write.send(msg).await.is_err() {
                                        break;
                                    }
                                }
                                u_msg = u_read.next() => {
                                    let Some(Ok(msg)) = u_msg else { break; };
                                    if c_write.send(msg).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }
    });

    Ok(FilteredCdpProxyHandle { ws_url, cancel })
}

/// Starts a filtered CDP WebSocket proxy backed directly by `CdpClientSession` (e.g. over
/// `--remote-debugging-pipe`), so no raw unauthenticated Chromium CDP TCP port is ever opened.
pub async fn start_filtered_cdp_session_proxy(
    session: Arc<CdpClientSession>,
) -> Result<FilteredCdpProxyHandle, BrowserBridgeError> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| BrowserBridgeError::Runtime(format!("bind CDP filter proxy failed: {e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| BrowserBridgeError::Runtime(format!("CDP proxy local_addr failed: {e}")))?
        .port();
    let ws_url = format!("ws://127.0.0.1:{port}");
    let cancel = CancellationToken::new();
    let cancel_c = cancel.clone();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_c.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let sess = Arc::clone(&session);
                    tokio::spawn(async move {
                        let Ok(client_ws) = tokio_tungstenite::accept_async(stream).await else { return; };
                        let (mut c_write, mut c_read) = client_ws.split();
                        while let Some(Ok(msg)) = c_read.next().await {
                            let Message::Text(txt) = msg else { continue; };
                            let Ok(val) = serde_json::from_str::<Value>(&txt) else { continue; };
                            let method = val.get("method").and_then(|v| v.as_str()).unwrap_or("");
                            let params = val.get("params").cloned().unwrap_or(Value::Null);
                            let id_val = val.get("id").cloned().unwrap_or(Value::Null);
                            let resp = match sess.send_filtered_cdp(method, params).await {
                                Ok(res) => json!({ "id": id_val, "result": res }),
                                Err(err) => json!({
                                    "id": id_val,
                                    "error": {
                                        "code": -32003,
                                        "message": err.to_string()
                                    }
                                }),
                            };
                            if c_write.send(Message::Text(resp.to_string())).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        }
    });

    Ok(FilteredCdpProxyHandle { ws_url, cancel })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::mpsc as std_mpsc;
    use tokio::sync::Notify;

    struct TestSessionHarness {
        session: Arc<CdpClientSession>,
        rx: mpsc::UnboundedReceiver<String>,
        audits: Arc<Mutex<Vec<BrowserAuditEvent>>>,
        notify: Arc<Notify>,
        submit_authorizer: CdpSubmitAuthorizer,
    }

    fn make_test_session() -> TestSessionHarness {
        let egress = Arc::new(EgressProxyService::new());
        let policy = BrowserBridgePolicy::default();
        let audits: Arc<Mutex<Vec<BrowserAuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let audits_c = Arc::clone(&audits);
        let notify = Arc::new(Notify::new());
        let notify_c = Arc::clone(&notify);
        let audit_sink: CdpAuditSink = Arc::new(move |ev| {
            if let Ok(mut g) = audits_c.lock() {
                g.push(ev);
            }
            notify_c.notify_waiters();
        });
        let submit_authorizer: CdpSubmitAuthorizer = Arc::new(|_run_id, _method, _url, _body| {
            Err(BrowserBridgeError::Runtime("unexpected submit".into()))
        });
        let (session, rx) = CdpClientSession::new_pipe_session(
            "run-cdp-test".to_string(),
            "prj-cdp-test".to_string(),
            policy,
            egress,
            audit_sink,
        );
        TestSessionHarness {
            session,
            rx,
            audits,
            notify,
            submit_authorizer,
        }
    }

    #[tokio::test]
    async fn p1_50_blocking_pipe_reader_in_std_thread_dispatches_event_and_delivers_response_without_panic(
    ) {
        let TestSessionHarness {
            session,
            mut rx,
            audits,
            notify,
            submit_authorizer,
        } = make_test_session();
        let rt_handle = tokio::runtime::Handle::current();

        let sess_cmd = Arc::clone(&session);
        let cmd_task = tokio::spawn(async move {
            sess_cmd
                .send_raw_internal_with_timeout(
                    "Target.attachToTarget",
                    json!({ "targetId": "page-1", "flatten": true }),
                    Duration::from_secs(10),
                )
                .await
        });

        // Wait until the command is registered in `pending` and queued to `tx`.
        let outbound_raw = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("outbound command timed out")
            .expect("outbound channel closed");
        let outbound: Value = serde_json::from_str(&outbound_raw).unwrap();
        let cmd_id = outbound["id"].as_u64().unwrap();

        let frames = format!(
            "{}\0{}\0",
            json!({
                "method": "Network.webSocketCreated",
                "params": { "url": "wss://blocked.example/ws" }
            }),
            json!({
                "id": cmd_id,
                "result": { "sessionId": "sid-42" }
            })
        );

        let sess_r = Arc::clone(&session);
        let cancel_r = session.cancel.clone();
        let rt_handle_r = rt_handle.clone();
        let reader_thread = std::thread::Builder::new()
            .name("test-blocking-pipe-reader".to_string())
            .spawn(move || {
                // Verify this OS thread has no implicit Tokio runtime context (like Windows pipe reader).
                assert!(
                    tokio::runtime::Handle::try_current().is_err(),
                    "blocking pipe reader test must run outside Tokio runtime context"
                );
                let cursor = Cursor::new(frames.into_bytes());
                sess_r.run_blocking_pipe_reader(cursor, &rt_handle_r, &cancel_r, &submit_authorizer)
            })
            .unwrap();

        let exit_reason = reader_thread.join().expect("reader thread must not panic");
        assert_eq!(exit_reason, PipeReaderExitReason::Eof);

        let cmd_res = tokio::time::timeout(Duration::from_secs(2), cmd_task)
            .await
            .expect("command task timed out")
            .expect("command task panicked")
            .expect("command must succeed with response frame");
        assert_eq!(cmd_res, json!({ "sessionId": "sid-42" }));

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let dispatched = audits
                .lock()
                .unwrap()
                .iter()
                .any(|ev| ev.action == BrowserAuditAction::WebSocketBlocked);
            if dispatched {
                break;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for dispatched CDP event audit"
            );
            let _ = tokio::time::timeout(remaining, notify.notified()).await;
        }
    }

    struct BlockingErrorOrPanicReader {
        start_rx: std_mpsc::Receiver<()>,
        panic_instead_of_error: bool,
    }

    impl std::io::Read for BlockingErrorOrPanicReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            let _ = self.start_rx.recv();
            if self.panic_instead_of_error {
                panic!("simulated reader panic");
            }
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "simulated broken pipe",
            ))
        }
    }

    struct GateEofReader {
        start_rx: std_mpsc::Receiver<()>,
    }

    impl std::io::Read for GateEofReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            let _ = self.start_rx.recv();
            Ok(0)
        }
    }

    #[tokio::test]
    async fn p2_162_reader_exit_immediately_fails_pending_commands_on_eof_error_and_panic() {
        // Case 1: EOF
        {
            let TestSessionHarness {
                session,
                mut rx,
                audits,
                notify: _notify,
                submit_authorizer,
            } = make_test_session();
            let rt_handle = tokio::runtime::Handle::current();
            let (gate_tx, gate_rx) = std_mpsc::channel::<()>();

            let sess_r = Arc::clone(&session);
            let cancel_r = session.cancel.clone();
            let rt_handle_r = rt_handle.clone();
            let reader_thread = std::thread::spawn(move || {
                sess_r.run_blocking_pipe_reader(
                    GateEofReader { start_rx: gate_rx },
                    &rt_handle_r,
                    &cancel_r,
                    &submit_authorizer,
                )
            });

            let sess_cmd = Arc::clone(&session);
            let cmd_task = tokio::spawn(async move {
                sess_cmd
                    .send_raw_internal_with_timeout(
                        "Target.attachToTarget",
                        json!({}),
                        Duration::from_secs(30),
                    )
                    .await
            });
            let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap();

            gate_tx.send(()).unwrap();
            assert_eq!(reader_thread.join().unwrap(), PipeReaderExitReason::Eof);

            let err = tokio::time::timeout(Duration::from_secs(1), cmd_task)
                .await
                .expect("pending command must fail immediately on EOF instead of waiting 30s")
                .unwrap()
                .unwrap_err();
            assert_eq!(err, BrowserBridgeError::ConnectionClosed);
            let msg = err.to_string();
            assert_eq!(msg, "浏览器连接已断开，请重新打开浏览器面板");
            assert!(!msg.contains("EOF"), "user error leaked EOF: {msg}");

            // Commands sent after reader exit also fail immediately with the sanitized user message.
            let post_err = session
                .send_raw_internal_with_timeout("Page.enable", json!({}), Duration::from_secs(30))
                .await
                .unwrap_err();
            assert_eq!(post_err, BrowserBridgeError::ConnectionClosed);
            assert_eq!(
                post_err.to_string(),
                "浏览器连接已断开，请重新打开浏览器面板"
            );
            assert!(audits.lock().unwrap().iter().any(|ev| {
                ev.action == BrowserAuditAction::ConnectionClosed
                    && !ev.allowed
                    && ev.detail.contains("EOF")
            }));
        }

        // Case 2: ReadError
        {
            let TestSessionHarness {
                session,
                mut rx,
                audits,
                notify: _notify,
                submit_authorizer,
            } = make_test_session();
            let rt_handle = tokio::runtime::Handle::current();
            let (gate_tx, gate_rx) = std_mpsc::channel::<()>();

            let sess_r = Arc::clone(&session);
            let cancel_r = session.cancel.clone();
            let rt_handle_r = rt_handle.clone();
            let reader_thread = std::thread::spawn(move || {
                sess_r.run_blocking_pipe_reader(
                    BlockingErrorOrPanicReader {
                        start_rx: gate_rx,
                        panic_instead_of_error: false,
                    },
                    &rt_handle_r,
                    &cancel_r,
                    &submit_authorizer,
                )
            });

            let sess_cmd = Arc::clone(&session);
            let cmd_task = tokio::spawn(async move {
                sess_cmd
                    .send_raw_internal_with_timeout(
                        "Page.enable",
                        json!({}),
                        Duration::from_secs(30),
                    )
                    .await
            });
            let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap();

            gate_tx.send(()).unwrap();
            assert!(matches!(
                reader_thread.join().unwrap(),
                PipeReaderExitReason::ReadError(_)
            ));

            let err = tokio::time::timeout(Duration::from_secs(1), cmd_task)
                .await
                .expect("pending command must fail immediately on read error")
                .unwrap()
                .unwrap_err();
            assert_eq!(err, BrowserBridgeError::ConnectionClosed);
            let msg = err.to_string();
            assert_eq!(msg, "浏览器连接已断开，请重新打开浏览器面板");
            assert!(
                !msg.contains("simulated broken pipe"),
                "user error leaked internal detail: {msg}"
            );
            assert!(audits.lock().unwrap().iter().any(|ev| {
                ev.action == BrowserAuditAction::ConnectionClosed
                    && ev.detail.contains("simulated broken pipe")
            }));
        }

        // Case 3: Panic caught by catch_unwind
        {
            let TestSessionHarness {
                session,
                mut rx,
                audits,
                notify: _notify,
                submit_authorizer,
            } = make_test_session();
            let rt_handle = tokio::runtime::Handle::current();
            let (gate_tx, gate_rx) = std_mpsc::channel::<()>();

            let sess_r = Arc::clone(&session);
            let cancel_r = session.cancel.clone();
            let rt_handle_r = rt_handle.clone();
            let reader_thread = std::thread::spawn(move || {
                sess_r.run_blocking_pipe_reader(
                    BlockingErrorOrPanicReader {
                        start_rx: gate_rx,
                        panic_instead_of_error: true,
                    },
                    &rt_handle_r,
                    &cancel_r,
                    &submit_authorizer,
                )
            });

            let sess_cmd = Arc::clone(&session);
            let cmd_task = tokio::spawn(async move {
                sess_cmd
                    .send_raw_internal_with_timeout(
                        "DOM.enable",
                        json!({}),
                        Duration::from_secs(30),
                    )
                    .await
            });
            let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap();

            gate_tx.send(()).unwrap();
            let exit = reader_thread
                .join()
                .expect("catch_unwind must prevent thread unwind crash");
            assert_eq!(
                exit,
                PipeReaderExitReason::Panicked("simulated reader panic".to_string())
            );

            let err = tokio::time::timeout(Duration::from_secs(1), cmd_task)
                .await
                .expect("pending command must fail immediately on caught panic")
                .unwrap()
                .unwrap_err();
            assert_eq!(err, BrowserBridgeError::ConnectionClosed);
            let msg = err.to_string();
            assert_eq!(msg, "浏览器连接已断开，请重新打开浏览器面板");
            assert!(
                !msg.contains("panic") && !msg.contains("simulated reader panic"),
                "user error leaked panic text: {msg}"
            );
            assert!(audits.lock().unwrap().iter().any(|ev| {
                ev.action == BrowserAuditAction::ConnectionClosed
                    && ev.detail.contains("simulated reader panic")
            }));
        }
    }
}
