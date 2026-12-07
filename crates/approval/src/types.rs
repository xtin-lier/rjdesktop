use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ApprovalError;

/// Exact UI warning required by 06 §13.1 and A17 whenever an unsandboxed Shell can execute
/// without per-command confirmation (`FullAccess` + `allow_unsandboxed_shell_auto_approve`).
pub const UNSANDBOXED_SHELL_WARNING: &str = "Shell 以你的系统账号运行，无文件系统与网络隔离";

/// Task-level approval mode (06 §13, D19; matches `contracts/desktop-api.yaml` `ApprovalMode`).
#[derive(
    Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    Manual,
    #[default]
    Auto,
    FullAccess,
}

impl ApprovalMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Auto => "auto",
            Self::FullAccess => "full_access",
        }
    }

    pub fn from_api_str(s: &str) -> Option<Self> {
        match s.trim() {
            "manual" => Some(Self::Manual),
            "auto" => Some(Self::Auto),
            "full_access" | "full_permission" => Some(Self::FullAccess),
            _ => None,
        }
    }

    /// Strictness rank: smaller = stricter (`Manual` = 0, `Auto` = 1, `FullAccess` = 2).
    pub fn strictness_rank(self) -> u8 {
        match self {
            Self::Manual => 0,
            Self::Auto => 1,
            Self::FullAccess => 2,
        }
    }

    pub fn is_stricter_than(self, other: Self) -> bool {
        self.strictness_rank() < other.strictness_rank()
    }

    pub fn is_looser_than(self, other: Self) -> bool {
        self.strictness_rank() > other.strictness_rank()
    }

    /// Engineering default per 06 §13.2: ops defaults to `Manual`, all other modes to `Auto`.
    pub fn default_for_task_mode(task_mode: &str) -> Self {
        match task_mode.trim().to_ascii_lowercase().as_str() {
            "ops" | "operations" => Self::Manual,
            _ => Self::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalCliEngine {
    Codex,
    OpenCode,
    Hermes,
}

/// UI option visibility for a project-constrained mode selector (06 §13.2, A17).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalModeOption {
    pub mode: ApprovalMode,
    pub selectable: bool,
    pub disabled_reason: Option<String>,
}

/// Admin-configured project approval policy (06 §13.1, §13.2, A17).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectApprovalPolicy {
    pub project_id: String,
    /// Maximum mode permitted on this project (e.g., `Auto` for production projects).
    pub ceiling: ApprovalMode,
    /// Project-wide fallback default mode.
    pub default_mode: ApprovalMode,
    /// Optional per-task-mode default overrides (`ops` -> `Manual`, etc.).
    pub mode_defaults: BTreeMap<String, ApprovalMode>,
    /// Project toggle: "允许非沙箱 Shell 免确认" (default `false`, 06 §13.1/§13.2).
    pub allow_unsandboxed_shell_auto_approve: bool,
}

impl Default for ProjectApprovalPolicy {
    fn default() -> Self {
        let mut mode_defaults = BTreeMap::new();
        mode_defaults.insert("ops".to_string(), ApprovalMode::Manual);
        mode_defaults.insert("operations".to_string(), ApprovalMode::Manual);
        Self {
            project_id: "default".to_string(),
            ceiling: ApprovalMode::Auto,
            default_mode: ApprovalMode::Auto,
            mode_defaults,
            allow_unsandboxed_shell_auto_approve: false,
        }
    }
}

impl ProjectApprovalPolicy {
    pub fn validate_mode(&self, mode: ApprovalMode) -> Result<(), ApprovalError> {
        if mode > self.ceiling {
            return Err(ApprovalError::ExceedsProjectCeiling {
                requested: mode,
                ceiling: self.ceiling,
            });
        }
        Ok(())
    }

    pub fn effective_default_for_task_mode(&self, task_mode: &str) -> ApprovalMode {
        let key = task_mode.trim().to_ascii_lowercase();
        let candidate = self.mode_defaults.get(&key).copied().unwrap_or_else(|| {
            if key == "ops" || key == "operations" {
                ApprovalMode::Manual
            } else {
                self.default_mode
            }
        });
        if candidate > self.ceiling {
            self.ceiling
        } else {
            candidate
        }
    }

    pub fn available_mode_options(&self) -> Vec<ApprovalModeOption> {
        [
            ApprovalMode::Manual,
            ApprovalMode::Auto,
            ApprovalMode::FullAccess,
        ]
        .into_iter()
        .map(|mode| {
            if mode <= self.ceiling {
                ApprovalModeOption {
                    mode,
                    selectable: true,
                    disabled_reason: None,
                }
            } else {
                ApprovalModeOption {
                    mode,
                    selectable: false,
                    disabled_reason: Some(format!(
                        "mode '{}' exceeds project approval ceiling '{}'",
                        mode.as_str(),
                        self.ceiling.as_str()
                    )),
                }
            }
        })
        .collect()
    }
}

/// Effective runtime capability profile computed per 06 §6.3 (never expanded by approval mode).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EffectiveCapabilityProfile {
    pub role_id: String,
    pub cli: ApprovalCliEngine,
    pub granted_capabilities: BTreeSet<String>,
    pub allow_shell: bool,
    /// True only when the CLI × platform OS sandbox is verified and active (`Codex` ReadOnly/WorkspaceWrite).
    pub has_verified_os_sandbox: bool,
    pub sandbox_allows_write: bool,
    pub writable_roots: Vec<PathBuf>,
    pub allow_network: bool,
    /// Role Layer 3 self-declared human-approval actions (can add on top of §13.2, never weaken).
    pub role_declared_always_confirm_actions: BTreeSet<String>,
}

/// Additional per-run role-layer and Skill-directory guards (06 §8, C1 §3 Hermes Skill write rule).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunRoleGuards {
    /// True when the role carries the "调研类" tag (06 §8: never granted deploy or repo write).
    pub is_research_class: bool,
    /// Protected roots (e.g. `$HERMES_HOME/skills`, `.hermes/skills`, `.agents/skills`, CLI config)
    /// where ordinary file/terminal writes must be denied even if the role retains `file`/`terminal`.
    pub forbidden_write_roots: Vec<PathBuf>,
}

impl Default for EffectiveCapabilityProfile {
    fn default() -> Self {
        Self {
            role_id: "managed".to_string(),
            cli: ApprovalCliEngine::Codex,
            granted_capabilities: BTreeSet::new(),
            allow_shell: false,
            has_verified_os_sandbox: false,
            sandbox_allows_write: false,
            writable_roots: Vec::new(),
            allow_network: false,
            role_declared_always_confirm_actions: BTreeSet::new(),
        }
    }
}

/// Reasons an action MUST receive per-action human confirmation in ALL modes (06 §13.2, A17).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AlwaysConfirmReason {
    RepositoryWrite,
    EnvironmentDeploy,
    ExternalSend,
    ManagedOutOfBoundsWrite,
    ComputerUseWrite,
    RoleDeclaredAlwaysConfirm { action: String },
}

/// Action submitted for approval arbitration through ToolBroker or AgentAdapter hosted callbacks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalAction {
    ManagedRead {
        detail: String,
    },
    ManagedFileWrite {
        target_path: PathBuf,
    },
    ManagedToolCall {
        slot_name: String,
        tool_name: String,
        required_capability: Option<String>,
        is_write: bool,
        is_network: bool,
        target_path: Option<PathBuf>,
        is_external_send: bool,
        is_deploy: bool,
        is_repo_write: bool,
        is_computer_use_write: bool,
    },
    SandboxedShellCommand {
        command: String,
        needs_sandbox_escalation: bool,
        target_paths: Vec<PathBuf>,
    },
    UnsandboxedShellCommand {
        command: String,
    },
    BrowserNonGetSubmit {
        url: String,
        method: String,
    },
    ComputerUseWrite {
        action_kind: String,
    },
    RepositoryPush {
        remote: String,
        target_ref: String,
        commit_sha: String,
    },
    EnvironmentDeploy {
        target: String,
    },
}

impl ApprovalAction {
    pub fn action_label(&self) -> String {
        match self {
            Self::ManagedRead { detail } => format!("managed_read:{detail}"),
            Self::ManagedFileWrite { target_path } => {
                format!("managed_file_write:{}", target_path.display())
            }
            Self::ManagedToolCall {
                slot_name,
                tool_name,
                ..
            } => format!("managed_tool:{slot_name}:{tool_name}"),
            Self::SandboxedShellCommand { command, .. } => format!("sandboxed_shell:{command}"),
            Self::UnsandboxedShellCommand { command } => format!("unsandboxed_shell:{command}"),
            Self::BrowserNonGetSubmit { url, method } => {
                format!("browser_non_get:{method}:{url}")
            }
            Self::ComputerUseWrite { action_kind } => {
                format!("computer_use_write:{action_kind}")
            }
            Self::RepositoryPush {
                remote,
                target_ref,
                commit_sha,
            } => {
                format!("repository_push:{remote}:{target_ref}@{commit_sha}")
            }
            Self::EnvironmentDeploy { target } => format!("environment_deploy:{target}"),
        }
    }

    pub fn fingerprint(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let digest = hasher.finalize();
        let mut out = String::with_capacity(digest.len() * 2);
        for b in digest {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecisionKind {
    AutoApprove,
    RequireHumanConfirmation,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalEvaluation {
    pub decision: ApprovalDecisionKind,
    pub mode: ApprovalMode,
    pub reason: String,
    pub always_confirm_reason: Option<AlwaysConfirmReason>,
    pub unsandboxed_shell_warning: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SwitchDirection {
    Tighten,
    Relax,
    Unchanged,
}

impl SwitchDirection {
    pub fn between(from: ApprovalMode, to: ApprovalMode) -> Self {
        if to.is_stricter_than(from) {
            Self::Tighten
        } else if to.is_looser_than(from) {
            Self::Relax
        } else {
            Self::Unchanged
        }
    }
}

/// Plan describing how a runtime mode switch takes effect for an attached CLI run (06 §13.3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "strategy", rename_all = "snake_case")]
pub enum RuntimeSwitchPlan {
    /// Hosted callback arbitration (ToolBroker / AgentAdapter) applies the new mode before the next action.
    HostedImmediate {
        run_id: String,
        effective_mode: ApprovalMode,
    },
    /// Non-hosted CLI tightening (06 §13.3 item 2): interrupt before next action, restart with stricter
    /// policy and recover/resume; refuse continuation if safe recovery fails.
    RestartAndResumeRequired {
        run_id: String,
        target_mode: ApprovalMode,
        reason: String,
    },
    /// Non-hosted CLI relaxing (06 §13.3 item 2): current Run keeps stricter mode; new mode applies next Run.
    DeferToNextRun {
        run_id: String,
        current_run_mode: ApprovalMode,
        next_run_mode: ApprovalMode,
        reason: String,
    },
}

/// Result of switching a task's approval mode (broadcast to all roles/runs in the task).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModeSwitchOutcome {
    pub audit_id: String,
    pub task_id: String,
    pub from_mode: ApprovalMode,
    pub to_mode: ApprovalMode,
    pub direction: SwitchDirection,
    pub active_warning: Option<String>,
    pub run_plans: Vec<RuntimeSwitchPlan>,
}

/// Pending single-use human confirmation issued for an action requiring user sign-off.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingHumanConfirmation {
    pub confirmation_id: String,
    pub task_id: String,
    pub run_id: String,
    pub action_label: String,
    pub action_fingerprint: String,
    pub reason: String,
    pub always_confirm_reason: Option<AlwaysConfirmReason>,
    pub unsandboxed_shell_warning: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Single-use human confirmation grant bound to `(run_id, confirmation_id, action_fingerprint)`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HumanActionConfirmation {
    pub confirmation_id: String,
    pub run_id: String,
    pub action_fingerprint: String,
    pub approved_by: String,
    pub approved: bool,
}

/// Minimal audit record emitted for mode switches and approval arbitration (06 §13.2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalAuditEvent {
    TaskRegistered {
        audit_id: String,
        task_id: String,
        project_id: String,
        mode: ApprovalMode,
        ceiling: ApprovalMode,
        recorded_at: DateTime<Utc>,
    },
    ModeSwitched {
        audit_id: String,
        task_id: String,
        run_ids: Vec<String>,
        from_mode: ApprovalMode,
        to_mode: ApprovalMode,
        direction: SwitchDirection,
        switched_by: String,
        reason: String,
        active_warning: Option<String>,
        recorded_at: DateTime<Utc>,
    },
    ModeSwitchRejected {
        audit_id: String,
        task_id: String,
        requested_mode: ApprovalMode,
        ceiling: ApprovalMode,
        switched_by: String,
        reason: String,
        recorded_at: DateTime<Utc>,
    },
    ActionEvaluated {
        audit_id: String,
        task_id: String,
        run_id: String,
        mode: ApprovalMode,
        action_label: String,
        decision: ApprovalDecisionKind,
        always_confirm_reason: Option<AlwaysConfirmReason>,
        unsandboxed_shell_warning: Option<String>,
        reason: String,
        recorded_at: DateTime<Utc>,
    },
    HumanConfirmationGranted {
        audit_id: String,
        task_id: String,
        run_id: String,
        confirmation_id: String,
        approved_by: String,
        approved: bool,
        recorded_at: DateTime<Utc>,
    },
    HumanConfirmationConsumed {
        audit_id: String,
        task_id: String,
        run_id: String,
        confirmation_id: String,
        action_label: String,
        recorded_at: DateTime<Utc>,
    },
    RuntimeRestartApplied {
        audit_id: String,
        task_id: String,
        run_id: String,
        target_mode: ApprovalMode,
        recovered: bool,
        detail: String,
        recorded_at: DateTime<Utc>,
    },
}

impl ApprovalAuditEvent {
    pub fn task_id(&self) -> &str {
        match self {
            Self::TaskRegistered { task_id, .. }
            | Self::ModeSwitched { task_id, .. }
            | Self::ModeSwitchRejected { task_id, .. }
            | Self::ActionEvaluated { task_id, .. }
            | Self::HumanConfirmationGranted { task_id, .. }
            | Self::HumanConfirmationConsumed { task_id, .. }
            | Self::RuntimeRestartApplied { task_id, .. } => task_id,
        }
    }

    pub fn run_id(&self) -> Option<&str> {
        match self {
            Self::ActionEvaluated { run_id, .. }
            | Self::HumanConfirmationGranted { run_id, .. }
            | Self::HumanConfirmationConsumed { run_id, .. }
            | Self::RuntimeRestartApplied { run_id, .. } => Some(run_id.as_str()),
            _ => None,
        }
    }
}
