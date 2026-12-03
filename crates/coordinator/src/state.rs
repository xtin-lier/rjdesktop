use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Canonical task states defined in 01 §4.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Draft,
    Ready,
    Running,
    WaitingUser,
    WaitingDependency,
    Reviewing,
    Succeeded,
    Failed,
    Cancelled,
    OutcomeUnknown,
}

impl TaskState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Ready => "ready",
            Self::Running => "running",
            Self::WaitingUser => "waiting_user",
            Self::WaitingDependency => "waiting_dependency",
            Self::Reviewing => "reviewing",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::OutcomeUnknown => "outcome_unknown",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }

    /// Standard state machine transition rules (01 §4).
    /// Note: `OutcomeUnknown` cannot transition via normal state changes; it requires
    /// explicit external reconciliation (`resolve_outcome_unknown`).
    pub fn can_transition(&self, to: TaskState) -> bool {
        use TaskState::*;
        matches!(
            (*self, to),
            (Draft, Ready | Cancelled)
                | (Ready, Running | WaitingDependency | Cancelled)
                | (
                    Running,
                    WaitingUser
                        | WaitingDependency
                        | Reviewing
                        | Succeeded
                        | Failed
                        | Cancelled
                        | OutcomeUnknown
                )
                | (
                    WaitingUser,
                    Running | Ready | Cancelled | Failed | OutcomeUnknown
                )
                | (
                    WaitingDependency,
                    Ready | Running | Failed | Cancelled | OutcomeUnknown
                )
                | (
                    Reviewing,
                    Running | WaitingUser | Succeeded | Failed | Cancelled | OutcomeUnknown
                )
        )
    }
}

impl fmt::Display for TaskState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TaskState {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "draft" => Ok(Self::Draft),
            "ready" => Ok(Self::Ready),
            "running" => Ok(Self::Running),
            "waiting_user" => Ok(Self::WaitingUser),
            "waiting_dependency" => Ok(Self::WaitingDependency),
            "reviewing" => Ok(Self::Reviewing),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            "outcome_unknown" => Ok(Self::OutcomeUnknown),
            other => Err(format!("unknown task state: {other}")),
        }
    }
}
