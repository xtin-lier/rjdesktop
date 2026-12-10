use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ComputerUseAuditKind {
    CapabilityCheck,
    ListWindows,
    InspectAccessibility,
    CaptureScreen,
    WriteConfirmationRequested,
    WriteActionExecuted,
    WriteActionBlocked,
    SystemPermissionDenied,
    ScreenMinimizationBlocked,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComputerUseAuditEvent {
    pub event_id: String,
    pub run_id: String,
    pub project_id: String,
    pub kind: ComputerUseAuditKind,
    pub action_summary: String,
    pub allowed: bool,
    pub detail: String,
    pub recorded_at: DateTime<Utc>,
}

impl ComputerUseAuditEvent {
    pub fn new(
        run_id: impl Into<String>,
        project_id: impl Into<String>,
        kind: ComputerUseAuditKind,
        action_summary: impl Into<String>,
        allowed: bool,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            event_id: Uuid::new_v4().to_string(),
            run_id: run_id.into(),
            project_id: project_id.into(),
            kind,
            action_summary: action_summary.into(),
            allowed,
            detail: detail.into(),
            recorded_at: Utc::now(),
        }
    }
}
