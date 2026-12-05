use rj_egress_proxy::{redact_for_audit, EgressPolicy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ComputerUseApprovalMode {
    Manual,
    #[default]
    Auto,
    FullPermission,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemPermissionStatus {
    pub platform: String,
    pub accessibility_granted: bool,
    pub screen_recording_granted: bool,
    pub guidance: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComputerUseCapabilityView {
    /// Whether DOM / Accessibility-tree read/control tools are available (separate from visual).
    pub dom_accessibility_available: bool,
    pub dom_accessibility_reason: Option<String>,
    /// Whether visual computer-use (screen capture + visual actions) is available.
    /// Strictly `false` when `model_supports_vision == false` (01 §8).
    pub visual_computer_use_available: bool,
    pub visual_computer_use_reason: Option<String>,
    pub system_permissions: SystemPermissionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComputerUsePolicy {
    pub project_id: String,
    pub computer_use_enabled: bool,
    pub model_supports_vision: bool,
    pub approval_mode: ComputerUseApprovalMode,
    /// Screen minimization: unrestricted full-screen capture is blocked by default (01 §8).
    pub allow_unrestricted_fullscreen_capture: bool,
    /// Window titles/apps excluded from listing and capture (password managers, credential prompts).
    pub excluded_window_patterns: Vec<String>,
    /// Optional explicit EgressPolicy used for sensitive-content & secret redaction checks.
    pub sensitive_terms: Vec<String>,
    pub project_identifiers: Vec<String>,
}

impl Default for ComputerUsePolicy {
    fn default() -> Self {
        Self {
            project_id: "default".to_string(),
            computer_use_enabled: false,
            model_supports_vision: false,
            approval_mode: ComputerUseApprovalMode::Auto,
            allow_unrestricted_fullscreen_capture: false,
            excluded_window_patterns: vec![
                "keychain".to_string(),
                "1password".to_string(),
                "bitwarden".to_string(),
                "keepass".to_string(),
                "lastpass".to_string(),
                "credential".to_string(),
                "password".to_string(),
                "rjdesktop login".to_string(),
            ],
            sensitive_terms: Vec::new(),
            project_identifiers: Vec::new(),
        }
    }
}

impl ComputerUsePolicy {
    pub fn to_redaction_egress_policy(&self) -> EgressPolicy {
        EgressPolicy {
            project_id: self.project_id.clone(),
            sensitive_terms: self.sensitive_terms.clone(),
            project_identifiers: self.project_identifiers.clone(),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowInfo {
    pub window_id: u64,
    pub title: String,
    pub owner_app: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CaptureTarget {
    ActiveTaskWindow {
        window_id: u64,
        title: String,
        owner_app: String,
    },
    ExplicitWindow {
        window_id: u64,
        title_hint: Option<String>,
        owner_app: Option<String>,
    },
    BoundedRegion {
        x: i32,
        y: i32,
        width: u32,
        height: u32,
        window_id: Option<u64>,
    },
    UnrestrictedFullScreen,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

/// All keyboard/mouse write operations requiring per-action human confirmation even under
/// `FullPermission` mode (06 §13.2, A17).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ComputerUseWriteAction {
    MouseClick {
        x: i32,
        y: i32,
        button: MouseButton,
        target_window_id: Option<u64>,
    },
    MouseDoubleClick {
        x: i32,
        y: i32,
        button: MouseButton,
        target_window_id: Option<u64>,
    },
    MouseMove {
        x: i32,
        y: i32,
        target_window_id: Option<u64>,
    },
    MouseDrag {
        from_x: i32,
        from_y: i32,
        to_x: i32,
        to_y: i32,
        button: MouseButton,
        target_window_id: Option<u64>,
    },
    MouseScroll {
        delta_x: i32,
        delta_y: i32,
        target_window_id: Option<u64>,
    },
    KeyPress {
        key: String,
        modifiers: Vec<String>,
        target_window_id: Option<u64>,
    },
    TypeText {
        text: String,
        target_window_id: Option<u64>,
    },
    ClipboardPaste {
        target_window_id: Option<u64>,
    },
}

impl ComputerUseWriteAction {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::MouseClick { .. } => "mouse_click",
            Self::MouseDoubleClick { .. } => "mouse_double_click",
            Self::MouseMove { .. } => "mouse_move",
            Self::MouseDrag { .. } => "mouse_drag",
            Self::MouseScroll { .. } => "mouse_scroll",
            Self::KeyPress { .. } => "key_press",
            Self::TypeText { .. } => "type_text",
            Self::ClipboardPaste { .. } => "clipboard_paste",
        }
    }

    pub fn fingerprint(&self) -> String {
        let canonical = serde_json::to_vec(self).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(canonical);
        let digest = hasher.finalize();
        let mut out = String::with_capacity(digest.len() * 2);
        for b in digest {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    pub fn redacted_summary(&self, policy: &ComputerUsePolicy) -> String {
        let ep = policy.to_redaction_egress_policy();
        match self {
            Self::TypeText {
                text,
                target_window_id,
            } => {
                let redacted = redact_for_audit(text, &ep);
                format!("type_text(win={target_window_id:?}, text={redacted:?})")
            }
            other => format!("{other:?}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WriteActionPreview {
    pub confirmation_id: String,
    pub run_id: String,
    pub action_kind: String,
    pub action_fingerprint: String,
    pub redacted_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HumanWriteConfirmation {
    pub confirmation_id: String,
    pub run_id: String,
    pub action_fingerprint: String,
    pub confirmed_by: String,
    pub approved: bool,
}

pub fn is_window_excluded(title: &str, owner_app: &str, patterns: &[String]) -> bool {
    let t_low = title.to_ascii_lowercase();
    let o_low = owner_app.to_ascii_lowercase();
    patterns.iter().any(|p| {
        let pat = p.trim().to_ascii_lowercase();
        !pat.is_empty() && (t_low.contains(&pat) || o_low.contains(&pat))
    })
}
