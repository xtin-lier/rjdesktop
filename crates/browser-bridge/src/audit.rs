use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BrowserAuditAction {
    Navigate,
    ReadPage,
    NonGetSubmit,
    FileChooserBlocked,
    CdpSetFileInputFilesBlocked,
    FileSchemeBlocked,
    WebSocketBlocked,
    WebRtcBlocked,
    ClipboardReadBlocked,
    EgressBlocked,
    ProfileCreated,
    ProfileCleaned,
    ProfileCleanupDeferred,
    ProfileCleanupFailed,
    UserTakeover,
    UserHandback,
    UserStopped,
    PersonalInfoBlocked,
    ConnectionClosed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrowserAuditEvent {
    pub event_id: String,
    pub run_id: String,
    pub project_id: String,
    pub action: BrowserAuditAction,
    /// Redacted target URL, domain, or CDP method name.
    pub target: String,
    pub method: Option<String>,
    /// Redacted payload summary or SHA-256 fingerprint (never raw secrets).
    pub payload_summary: Option<String>,
    pub allowed: bool,
    pub detail: String,
    pub recorded_at: DateTime<Utc>,
}

impl BrowserAuditEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        run_id: impl Into<String>,
        project_id: impl Into<String>,
        action: BrowserAuditAction,
        target: impl Into<String>,
        method: Option<String>,
        payload_summary: Option<String>,
        allowed: bool,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            event_id: Uuid::new_v4().to_string(),
            run_id: run_id.into(),
            project_id: project_id.into(),
            action,
            target: target.into(),
            method,
            payload_summary,
            allowed,
            detail: detail.into(),
            recorded_at: Utc::now(),
        }
    }
}
