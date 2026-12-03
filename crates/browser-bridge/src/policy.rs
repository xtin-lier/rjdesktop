use rj_egress_proxy::{redact_for_audit, EgressPolicy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum BrowserApprovalMode {
    Manual,
    #[default]
    Auto,
    FullPermission,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrowserBridgePolicy {
    pub egress_policy: EgressPolicy,
    /// Default false: file chooser dialogs are intercepted and cancelled (01 §8).
    pub allow_file_chooser: bool,
    /// Default false: CDP `DOM.setFileInputFiles` is intercepted and blocked (01 §8, A02).
    pub allow_cdp_set_file_input_files: bool,
    /// Default false: WebSocket connections (`ws://`, `wss://`, Upgrade) are blocked (01 §8, A02).
    pub allow_websocket: bool,
    /// Default false: WebRTC peer connections are disabled (01 §8, A02).
    pub allow_webrtc: bool,
    /// Default false: `file://` navigation is blocked (01 §8, A02).
    pub allow_file_scheme: bool,
    /// Default false: reading clipboard into webpage is blocked (01 §8).
    pub allow_clipboard_read: bool,
    pub max_payload_preview_bytes: usize,
}

impl Default for BrowserBridgePolicy {
    fn default() -> Self {
        Self {
            egress_policy: EgressPolicy::default(),
            allow_file_chooser: false,
            allow_cdp_set_file_input_files: false,
            allow_websocket: false,
            allow_webrtc: false,
            allow_file_scheme: false,
            allow_clipboard_read: false,
            max_payload_preview_bytes: 4096,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubmitApprovalPreview {
    pub approval_id: String,
    pub run_id: String,
    pub domain: String,
    pub method: String,
    pub redacted_url: String,
    pub redacted_payload_preview: String,
    pub payload_sha256: String,
    pub content_type: Option<String>,
    pub sensitive_blocked_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HumanSubmitApproval {
    pub approval_id: String,
    pub run_id: String,
    pub method: String,
    pub url: String,
    pub payload_sha256: String,
    pub approved_by: String,
    pub approved: bool,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn build_redacted_payload_preview(
    payload: &[u8],
    egress_policy: &EgressPolicy,
    max_bytes: usize,
) -> String {
    let slice = if payload.len() > max_bytes {
        &payload[..max_bytes]
    } else {
        payload
    };
    let lossy = String::from_utf8_lossy(slice);
    let redacted = redact_for_audit(&lossy, egress_policy);
    if payload.len() > max_bytes {
        format!(
            "{redacted}... [truncated {} bytes]",
            payload.len() - max_bytes
        )
    } else {
        redacted
    }
}
