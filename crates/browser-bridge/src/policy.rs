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

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum BrowserControlMode {
    #[default]
    RoleBrowsing,
    UserTakeover,
    Ended,
    UserStopped,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SubmitInitiator {
    #[default]
    Role,
    UserTakeover,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SubmitApprovalStatus {
    #[default]
    Pending,
    AllowedOnce,
    Denied,
}

fn default_true() -> bool {
    true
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
    /// Default true: role submissions cannot fill user personal information (step 37g).
    #[serde(default = "default_true")]
    pub block_role_personal_info: bool,
    /// Known user personal identifiers (email, phone, IDs) blocked in role form submissions.
    #[serde(default)]
    pub user_personal_identifiers: Vec<String>,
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
            block_role_personal_info: true,
            user_personal_identifiers: Vec::new(),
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

/// Checks whether a role-initiated submission attempts to fill user personal information.
pub fn check_role_personal_info(
    payload: &[u8],
    policy: &BrowserBridgePolicy,
) -> Result<(), String> {
    if !policy.block_role_personal_info {
        return Ok(());
    }
    let lossy = String::from_utf8_lossy(payload);
    let lower = lossy.to_ascii_lowercase();
    for ident in &policy.user_personal_identifiers {
        let trimmed = ident.trim();
        if trimmed.len() >= 3 && lower.contains(&trimmed.to_ascii_lowercase()) {
            return Err("角色不得填写用户个人信息（命中用户个人标识）".into());
        }
    }
    // Check explicit personal field keys in JSON or URL-encoded forms when paired with real values
    const PERSONAL_KEYS: &[&str] = &[
        "personal_email",
        "user_email",
        "user_phone",
        "personal_phone",
        "id_card",
        "id_number",
        "passport",
        "ssn",
    ];
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(payload) {
        if let Some(obj) = val.as_object() {
            for (k, v) in obj {
                let kl = k.to_ascii_lowercase();
                if PERSONAL_KEYS.iter().any(|pk| kl == *pk) {
                    let s = v.as_str().unwrap_or("");
                    if !s.trim().is_empty() && !s.contains("未填写") {
                        return Err(format!("角色不得填写用户个人信息字段（{k}）"));
                    }
                }
            }
        }
    } else {
        for (k, v) in url::form_urlencoded::parse(payload) {
            let kl = k.to_ascii_lowercase();
            if PERSONAL_KEYS.iter().any(|pk| kl == *pk)
                && !v.trim().is_empty()
                && !v.contains("未填写")
            {
                return Err(format!("角色不得填写用户个人信息字段（{k}）"));
            }
        }
    }
    Ok(())
}

/// Parses request payload into redacted key/value pairs for human approval cards,
/// explicitly noting that role submissions do not fill user personal info.
pub fn parse_submit_fields_for_display(
    payload: &[u8],
    content_type: Option<&str>,
    policy: &BrowserBridgePolicy,
    initiated_by: SubmitInitiator,
) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_slice::<serde_json::Value>(payload)
    {
        for (k, v) in map.into_iter().take(8) {
            let raw = match v {
                serde_json::Value::String(s) => s,
                other => other.to_string(),
            };
            fields.push((k, redact_for_audit(&raw, &policy.egress_policy)));
        }
    } else if ct.contains("application/x-www-form-urlencoded")
        || (!payload.is_empty() && payload.contains(&b'='))
    {
        for (k, v) in url::form_urlencoded::parse(payload).take(8) {
            fields.push((k.into_owned(), redact_for_audit(&v, &policy.egress_policy)));
        }
    } else if !payload.is_empty() {
        fields.push((
            "请求内容".into(),
            build_redacted_payload_preview(
                payload,
                &policy.egress_policy,
                policy.max_payload_preview_bytes.min(512),
            ),
        ));
    }

    if initiated_by == SubmitInitiator::Role && policy.block_role_personal_info {
        let has_personal_row = fields.iter().any(|(k, _)| {
            let kl = k.to_ascii_lowercase();
            kl.contains("邮箱")
                || kl.contains("email")
                || kl.contains("手机")
                || kl.contains("phone")
        });
        if !has_personal_row {
            fields.push(("个人信息".into(), "未填写：角色不会填写你的个人信息".into()));
        }
    }
    fields
}
