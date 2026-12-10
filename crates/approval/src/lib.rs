//! D19 Task Approval Modes & Hosted Arbitration Module (06 §13, C1 §4, A17).

pub mod cli_mapping;
pub mod error;
pub mod manager;
pub mod policy;
pub mod types;

pub use cli_mapping::{map_mode_to_cli, plan_runtime_switch, CliApprovalMapping};
pub use error::ApprovalError;
pub use manager::{
    ApprovalAuditSink, ApprovalService, ApprovalSwitchBroadcast, RunApprovalRegistration,
};
pub use policy::{
    active_unsandboxed_shell_warning, evaluate_action, evaluate_action_with_guards,
    is_path_within_roots, normalize_path_for_containment,
};
pub use types::{
    AlwaysConfirmReason, ApprovalAction, ApprovalAuditEvent, ApprovalCliEngine,
    ApprovalDecisionKind, ApprovalEvaluation, ApprovalMode, ApprovalModeOption,
    EffectiveCapabilityProfile, HumanActionConfirmation, ModeSwitchOutcome,
    PendingHumanConfirmation, ProjectApprovalPolicy, RunRoleGuards, RuntimeSwitchPlan,
    SwitchDirection, UNSANDBOXED_SHELL_WARNING,
};
