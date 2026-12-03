use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::types::{
    ApprovalCliEngine, ApprovalMode, EffectiveCapabilityProfile, RuntimeSwitchPlan, SwitchDirection,
};

/// Native CLI approval configuration generated per C1 Assessment §4 and 06 §13.3.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CliApprovalMapping {
    pub cli: ApprovalCliEngine,
    /// Native approval policy identifier written to CLI config (e.g. `on-request`, `ask`, `manual`).
    pub native_policy: String,
    /// Per-tool native permissions (primarily OpenCode `permission` map).
    pub native_tool_permissions: BTreeMap<String, String>,
    /// Whether this CLI run uses hosted Rust callback arbitration (06 §13.3 item 1).
    pub hosted_callback_active: bool,
    /// Whether tightening/relaxing takes effect before the next action without process restart.
    pub supports_hosted_runtime_switch: bool,
}

/// Computes the C1 §4 / 06 §13.3 CLI approval mapping.
/// When `prefer_hosted_callbacks` is true (default), CLIs are configured so native prompts route
/// through `AgentAdapter`/`ToolBroker` callbacks for real-time arbitration under the task's
/// `ApprovalMode`.
pub fn map_mode_to_cli(
    cli: ApprovalCliEngine,
    mode: ApprovalMode,
    cap: &EffectiveCapabilityProfile,
    prefer_hosted_callbacks: bool,
) -> CliApprovalMapping {
    match cli {
        ApprovalCliEngine::OpenCode => {
            // C1 §4: OpenCode PATCH /config is ignored during a run; CLI side is fixed to `ask`
            // for permitted tools and `deny` for disabled tools, while adapter arbitrates live.
            let mut perms = BTreeMap::new();
            perms.insert(
                "bash".to_string(),
                if cap.allow_shell { "ask" } else { "deny" }.to_string(),
            );
            perms.insert(
                "edit".to_string(),
                if cap.sandbox_allows_write {
                    "ask"
                } else {
                    "deny"
                }
                .to_string(),
            );
            perms.insert("read".to_string(), "allow".to_string());
            perms.insert("external_directory".to_string(), "ask".to_string());
            perms.insert("webfetch".to_string(), "deny".to_string());
            perms.insert("websearch".to_string(), "deny".to_string());
            perms.insert("task".to_string(), "deny".to_string());

            CliApprovalMapping {
                cli,
                native_policy: "ask".to_string(),
                native_tool_permissions: perms,
                hosted_callback_active: true,
                supports_hosted_runtime_switch: true,
            }
        }
        ApprovalCliEngine::Hermes => {
            // C1 §4: Hermes Gateway keeps `approvals.mode = "manual"` so `approval.request`
            // callbacks route to the adapter in real time (with optional `config.set` sync).
            let native_policy = if prefer_hosted_callbacks || mode != ApprovalMode::FullAccess {
                "manual"
            } else {
                "off"
            };
            CliApprovalMapping {
                cli,
                native_policy: native_policy.to_string(),
                native_tool_permissions: BTreeMap::new(),
                hosted_callback_active: prefer_hosted_callbacks || native_policy == "manual",
                supports_hosted_runtime_switch: prefer_hosted_callbacks
                    || native_policy == "manual",
            }
        }
        ApprovalCliEngine::Codex => {
            // Codex 0.172.0 rejects `untrusted`; valid interactive values are `on-request`,
            // `granular`, and `never`. Hosted mode uses `on-request` (or `granular` for strict
            // manual callback surface); non-hosted `FullAccess` would use `never`.
            let (native_policy, hosted_active) = if prefer_hosted_callbacks {
                ("on-request", true)
            } else {
                match mode {
                    ApprovalMode::Manual | ApprovalMode::Auto => ("on-request", true),
                    ApprovalMode::FullAccess => ("never", false),
                }
            };
            CliApprovalMapping {
                cli,
                native_policy: native_policy.to_string(),
                native_tool_permissions: BTreeMap::new(),
                hosted_callback_active: hosted_active,
                supports_hosted_runtime_switch: hosted_active,
            }
        }
    }
}

/// Computes how a runtime mode switch from `from_mode` to `to_mode` must be applied to an
/// attached CLI run per 06 §13.3 items 1 & 2 and C1 §4.
pub fn plan_runtime_switch(
    run_id: &str,
    cli: ApprovalCliEngine,
    from_mode: ApprovalMode,
    to_mode: ApprovalMode,
    hosted_callback_active: bool,
    native_policy: &str,
) -> RuntimeSwitchPlan {
    let direction = SwitchDirection::between(from_mode, to_mode);

    // If the CLI run is running in hosted-callback mode (e.g., OpenCode `ask`, Hermes `manual`,
    // Codex `on-request` with `hosted_callback_active`), hosted arbitration handles the switch
    // immediately before the next action—UNLESS Codex was running with native `never` (which does
    // not emit `requestApproval` callbacks for native actions).
    let native_suppresses_callbacks =
        cli == ApprovalCliEngine::Codex && native_policy.eq_ignore_ascii_case("never");

    if hosted_callback_active && !native_suppresses_callbacks {
        return RuntimeSwitchPlan::HostedImmediate {
            run_id: run_id.to_string(),
            effective_mode: to_mode,
        };
    }

    // 06 §13.3 item 2: CLI without hosted runtime arbitration / dynamic native policy change.
    match direction {
        SwitchDirection::Tighten => RuntimeSwitchPlan::RestartAndResumeRequired {
            run_id: run_id.to_string(),
            target_mode: to_mode,
            reason: format!(
                "CLI {:?} (native_policy='{}') cannot tighten in-flight without restart; must interrupt before next action, restart with stricter policy, and recover/resume",
                cli, native_policy
            ),
        },
        SwitchDirection::Relax => RuntimeSwitchPlan::DeferToNextRun {
            run_id: run_id.to_string(),
            current_run_mode: from_mode,
            next_run_mode: to_mode,
            reason: format!(
                "CLI {:?} (native_policy='{}') cannot safely relax in-flight; keeping stricter mode '{}' for current run and applying '{}' on next run",
                cli,
                native_policy,
                from_mode.as_str(),
                to_mode.as_str()
            ),
        },
        SwitchDirection::Unchanged => RuntimeSwitchPlan::HostedImmediate {
            run_id: run_id.to_string(),
            effective_mode: to_mode,
        },
    }
}
