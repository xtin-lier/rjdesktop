use std::path::{Component, Path, PathBuf};

use crate::types::{
    AlwaysConfirmReason, ApprovalAction, ApprovalCliEngine, ApprovalDecisionKind,
    ApprovalEvaluation, ApprovalMode, EffectiveCapabilityProfile, ProjectApprovalPolicy,
    RunRoleGuards, UNSANDBOXED_SHELL_WARNING,
};

/// Normalizes a path lexically while canonicalizing the longest existing ancestor prefix
/// (so macOS `/var` -> `/private/var` symlinks match and `..` traversal cannot escape roots).
pub fn normalize_path_for_containment(path: &Path) -> PathBuf {
    let mut stack: Vec<PathBuf> = Vec::new();
    let mut current = PathBuf::new();

    for comp in path.components() {
        match comp {
            Component::Prefix(p) => {
                current.push(p.as_os_str());
            }
            Component::RootDir => {
                current.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !stack.is_empty() {
                    stack.pop();
                    current = rebuild_path(&current, &stack);
                } else {
                    current.push("..");
                }
            }
            Component::Normal(seg) => {
                stack.push(PathBuf::from(seg));
                current.push(seg);
            }
        }
    }

    // Canonicalize the longest existing prefix so symlinks on existing directories resolve cleanly.
    let mut probe = current.clone();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !probe.exists() {
        let Some(name) = probe.file_name().map(|s| s.to_os_string()) else {
            break;
        };
        tail.push(name);
        if !probe.pop() {
            break;
        }
    }
    if probe.exists() {
        if let Ok(mut canon) = std::fs::canonicalize(&probe) {
            for seg in tail.into_iter().rev() {
                canon.push(seg);
            }
            return canon;
        }
    }
    current
}

fn rebuild_path(base_with_prefix_root: &Path, segments: &[PathBuf]) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in base_with_prefix_root.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            _ => break,
        }
    }
    for s in segments {
        out.push(s);
    }
    out
}

pub fn is_path_within_roots(target: &Path, roots: &[PathBuf]) -> bool {
    if roots.is_empty() {
        return false;
    }
    let norm_target = normalize_path_for_containment(target);
    if !norm_target.is_absolute() {
        return false;
    }
    roots.iter().any(|root| {
        let norm_root = normalize_path_for_containment(root);
        norm_root.is_absolute() && norm_target.starts_with(&norm_root)
    })
}

/// Evaluates whether an action should auto-approve, require human confirmation, or be denied
/// strictly according to 06 §13.1, §13.2, and A17:
/// 1. Approval mode NEVER grants new capabilities or bypasses sandbox boundaries.
/// 2. Always-confirm actions (06 §13.2) ALWAYS require human confirmation even in `FullAccess`.
/// 3. Three-mode × channel rules determine confirmation vs auto-approve within capability.
pub fn evaluate_action(
    mode: ApprovalMode,
    project: &ProjectApprovalPolicy,
    cap: &EffectiveCapabilityProfile,
    action: &ApprovalAction,
) -> ApprovalEvaluation {
    evaluate_action_with_guards(mode, project, cap, &RunRoleGuards::default(), action)
}

/// Evaluates an action with explicit §8 role-layer and protected-root guards.
pub fn evaluate_action_with_guards(
    mode: ApprovalMode,
    project: &ProjectApprovalPolicy,
    cap: &EffectiveCapabilityProfile,
    guards: &RunRoleGuards,
    action: &ApprovalAction,
) -> ApprovalEvaluation {
    // Step 1: Effective capability, §8 dual-layer rules, & protected directory boundaries
    // (never overridden by ApprovalMode).
    if let Some(deny_reason) = check_capability_denial(cap, guards, action) {
        return ApprovalEvaluation {
            decision: ApprovalDecisionKind::Deny,
            mode,
            reason: deny_reason,
            always_confirm_reason: None,
            unsandboxed_shell_warning: None,
        };
    }

    // Step 2: Role Layer 3 self-declared always-confirm actions + 06 §13.2 invariant always-confirm list.
    if let Some((always_reason, desc)) = check_always_confirm(cap, action) {
        return ApprovalEvaluation {
            decision: ApprovalDecisionKind::RequireHumanConfirmation,
            mode,
            reason: desc,
            always_confirm_reason: Some(always_reason),
            unsandboxed_shell_warning: None,
        };
    }

    // Step 3: Mode × channel matrix (06 §13.1).
    match action {
        ApprovalAction::ManagedRead { detail } => ApprovalEvaluation {
            decision: ApprovalDecisionKind::AutoApprove,
            mode,
            reason: format!("read-only managed access allowed ({detail})"),
            always_confirm_reason: None,
            unsandboxed_shell_warning: None,
        },
        ApprovalAction::ManagedFileWrite { target_path } => {
            // Out-of-bounds was already caught in Step 2 (`ManagedOutOfBoundsWrite`).
            match mode {
                ApprovalMode::Manual => ApprovalEvaluation {
                    decision: ApprovalDecisionKind::RequireHumanConfirmation,
                    mode,
                    reason: format!(
                        "manual mode requires confirmation before managed write to {}",
                        target_path.display()
                    ),
                    always_confirm_reason: None,
                    unsandboxed_shell_warning: None,
                },
                ApprovalMode::Auto | ApprovalMode::FullAccess => ApprovalEvaluation {
                    decision: ApprovalDecisionKind::AutoApprove,
                    mode,
                    reason: format!(
                        "{} mode auto-approves in-bounds managed write to {}",
                        mode.as_str(),
                        target_path.display()
                    ),
                    always_confirm_reason: None,
                    unsandboxed_shell_warning: None,
                },
            }
        }
        ApprovalAction::ManagedToolCall {
            slot_name,
            tool_name,
            is_network,
            ..
        } => evaluate_managed_tool_call(mode, slot_name, tool_name, *is_network),
        ApprovalAction::SandboxedShellCommand {
            command,
            needs_sandbox_escalation,
            ..
        } => {
            if !cap.has_verified_os_sandbox {
                // Defensive fallback: never claim sandboxed auto-approve without a verified OS sandbox.
                return evaluate_unsandboxed_shell(mode, project, command);
            }
            if *needs_sandbox_escalation {
                return ApprovalEvaluation {
                    decision: ApprovalDecisionKind::RequireHumanConfirmation,
                    mode,
                    reason: format!(
                        "shell command requires sandbox escalation and must be confirmed: {command}"
                    ),
                    always_confirm_reason: None,
                    unsandboxed_shell_warning: None,
                };
            }
            match mode {
                ApprovalMode::Manual => ApprovalEvaluation {
                    decision: ApprovalDecisionKind::RequireHumanConfirmation,
                    mode,
                    reason: format!(
                        "manual mode requires confirmation for sandboxed shell command: {command}"
                    ),
                    always_confirm_reason: None,
                    unsandboxed_shell_warning: None,
                },
                ApprovalMode::Auto | ApprovalMode::FullAccess => ApprovalEvaluation {
                    decision: ApprovalDecisionKind::AutoApprove,
                    mode,
                    reason: format!(
                        "{} mode auto-approves command inside verified OS sandbox",
                        mode.as_str()
                    ),
                    always_confirm_reason: None,
                    unsandboxed_shell_warning: None,
                },
            }
        }
        ApprovalAction::UnsandboxedShellCommand { command } => {
            evaluate_unsandboxed_shell(mode, project, command)
        }
        ApprovalAction::BrowserNonGetSubmit { .. }
        | ApprovalAction::ComputerUseWrite { .. }
        | ApprovalAction::RepositoryPush { .. }
        | ApprovalAction::EnvironmentDeploy { .. } => {
            unreachable!("always-confirm categories handled in check_always_confirm")
        }
    }
}

fn evaluate_managed_tool_call(
    mode: ApprovalMode,
    slot_name: &str,
    tool_name: &str,
    is_network: bool,
) -> ApprovalEvaluation {
    match mode {
        ApprovalMode::Manual => ApprovalEvaluation {
            decision: ApprovalDecisionKind::RequireHumanConfirmation,
            mode,
            reason: format!(
                "manual mode requires confirmation for managed tool {slot_name}.{tool_name}"
            ),
            always_confirm_reason: None,
            unsandboxed_shell_warning: None,
        },
        ApprovalMode::Auto => {
            if is_network {
                ApprovalEvaluation {
                    decision: ApprovalDecisionKind::RequireHumanConfirmation,
                    mode,
                    reason: format!(
                        "auto mode requires confirmation for outbound network tool {slot_name}.{tool_name}"
                    ),
                    always_confirm_reason: None,
                    unsandboxed_shell_warning: None,
                }
            } else {
                ApprovalEvaluation {
                    decision: ApprovalDecisionKind::AutoApprove,
                    mode,
                    reason: format!(
                        "auto mode approves in-scope managed tool {slot_name}.{tool_name}"
                    ),
                    always_confirm_reason: None,
                    unsandboxed_shell_warning: None,
                }
            }
        }
        ApprovalMode::FullAccess => ApprovalEvaluation {
            decision: ApprovalDecisionKind::AutoApprove,
            mode,
            reason: format!(
                "full_access mode approves in-capability managed tool {slot_name}.{tool_name}"
            ),
            always_confirm_reason: None,
            unsandboxed_shell_warning: None,
        },
    }
}

fn evaluate_unsandboxed_shell(
    mode: ApprovalMode,
    project: &ProjectApprovalPolicy,
    command: &str,
) -> ApprovalEvaluation {
    match mode {
        ApprovalMode::Manual => ApprovalEvaluation {
            decision: ApprovalDecisionKind::RequireHumanConfirmation,
            mode,
            reason: format!(
                "manual mode requires confirmation for unsandboxed shell command: {command}"
            ),
            always_confirm_reason: None,
            unsandboxed_shell_warning: None,
        },
        ApprovalMode::Auto => ApprovalEvaluation {
            decision: ApprovalDecisionKind::RequireHumanConfirmation,
            mode,
            reason: format!(
                "auto mode still asks per command when no verified OS sandbox exists: {command}"
            ),
            always_confirm_reason: None,
            unsandboxed_shell_warning: None,
        },
        ApprovalMode::FullAccess => {
            if project.allow_unsandboxed_shell_auto_approve {
                ApprovalEvaluation {
                    decision: ApprovalDecisionKind::AutoApprove,
                    mode,
                    reason:
                        "full_access with project unsandboxed-shell toggle auto-approved command"
                            .to_string(),
                    always_confirm_reason: None,
                    unsandboxed_shell_warning: Some(UNSANDBOXED_SHELL_WARNING.to_string()),
                }
            } else {
                ApprovalEvaluation {
                    decision: ApprovalDecisionKind::RequireHumanConfirmation,
                    mode,
                    reason: "full_access without project unsandboxed-shell exemption still asks per command"
                        .to_string(),
                    always_confirm_reason: None,
                    unsandboxed_shell_warning: None,
                }
            }
        }
    }
}

fn is_hermes_protected_skill_path(target: &Path, cli: ApprovalCliEngine) -> bool {
    if cli != ApprovalCliEngine::Hermes {
        return false;
    }
    let norm = normalize_path_for_containment(target);
    let components: Vec<String> = norm
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    for win in components.windows(2) {
        if (win[0] == ".hermes" || win[0] == ".agents" || win[0] == "hermes") && win[1] == "skills"
        {
            return true;
        }
    }
    false
}

fn is_forbidden_write_target(
    target: &Path,
    cap: &EffectiveCapabilityProfile,
    guards: &RunRoleGuards,
) -> bool {
    (!guards.forbidden_write_roots.is_empty()
        && is_path_within_roots(target, &guards.forbidden_write_roots))
        || is_hermes_protected_skill_path(target, cap.cli)
}

fn shell_command_targets_forbidden_dir(
    command: &str,
    cap: &EffectiveCapabilityProfile,
    guards: &RunRoleGuards,
) -> bool {
    let lower = command.to_ascii_lowercase();
    for root in &guards.forbidden_write_roots {
        let raw = root.to_string_lossy().to_ascii_lowercase();
        if !raw.is_empty() && lower.contains(&raw) {
            return true;
        }
        let norm = normalize_path_for_containment(root)
            .to_string_lossy()
            .to_ascii_lowercase();
        if !norm.is_empty() && lower.contains(&norm) {
            return true;
        }
    }
    if cap.cli == ApprovalCliEngine::Hermes {
        for marker in [
            "hermes_home/skills",
            "hermes_home\\skills",
            ".hermes/skills",
            ".hermes\\skills",
            ".agents/skills",
            ".agents\\skills",
        ] {
            if lower.contains(marker) {
                return true;
            }
        }
    }
    false
}

fn check_capability_denial(
    cap: &EffectiveCapabilityProfile,
    guards: &RunRoleGuards,
    action: &ApprovalAction,
) -> Option<String> {
    let hermes_or_research = cap.cli == ApprovalCliEngine::Hermes || guards.is_research_class;
    match action {
        ApprovalAction::ManagedRead { .. } => None,
        ApprovalAction::ManagedFileWrite { target_path } => {
            if is_forbidden_write_target(target_path, cap, guards) {
                return Some(format!(
                    "ordinary write to protected Skill / CLI config directory is forbidden: {}",
                    target_path.display()
                ));
            }
            if !cap.sandbox_allows_write && !has_cap(cap, "filesystem.write") {
                Some("role/sandbox does not permit file writes".to_string())
            } else {
                None
            }
        }
        ApprovalAction::ManagedToolCall {
            required_capability,
            is_write,
            is_network,
            target_path,
            is_external_send,
            is_deploy,
            is_repo_write,
            is_computer_use_write,
            ..
        } => {
            if *is_deploy && hermes_or_research {
                return Some(
                    "06 §8 rule forbids environment.deploy for Hermes or research-class roles"
                        .to_string(),
                );
            }
            if *is_repo_write && hermes_or_research {
                return Some(
                    "06 §8 rule forbids repository.write for Hermes or research-class roles"
                        .to_string(),
                );
            }
            if *is_write {
                if let Some(path) = target_path {
                    if is_forbidden_write_target(path, cap, guards) {
                        return Some(format!(
                            "ordinary write to protected Skill / CLI config directory is forbidden: {}",
                            path.display()
                        ));
                    }
                }
            }
            if *is_deploy && !has_cap(cap, "environment.deploy") {
                return Some("missing required capability: environment.deploy".to_string());
            }
            if *is_repo_write && !has_cap(cap, "repository.write") {
                return Some("missing required capability: repository.write".to_string());
            }
            if *is_external_send && !has_cap(cap, "external.send") {
                return Some("missing required capability: external.send".to_string());
            }
            if *is_computer_use_write && !has_cap(cap, "computer_use") {
                return Some("missing required capability: computer_use".to_string());
            }
            if *is_network && !cap.allow_network {
                return Some("outbound network is disabled for this run/project".to_string());
            }
            if *is_write && !cap.sandbox_allows_write && !has_cap(cap, "filesystem.write") {
                return Some("role/sandbox does not permit writes".to_string());
            }
            if let Some(req_cap) = required_capability {
                if !has_cap(cap, req_cap) {
                    return Some(format!("missing required capability: {req_cap}"));
                }
            }
            None
        }
        ApprovalAction::SandboxedShellCommand {
            command,
            needs_sandbox_escalation,
            target_paths,
        } => {
            if !cap.allow_shell {
                return Some("shell execution is disabled for this role".to_string());
            }
            if target_paths
                .iter()
                .any(|p| is_forbidden_write_target(p, cap, guards))
                || shell_command_targets_forbidden_dir(command, cap, guards)
            {
                return Some(
                    "shell command targeting protected Skill / CLI config directory is forbidden"
                        .to_string(),
                );
            }
            if *needs_sandbox_escalation && !cap.sandbox_allows_write {
                return Some("read-only sandbox forbids write escalation".to_string());
            }
            None
        }
        ApprovalAction::UnsandboxedShellCommand { command } => {
            if !cap.allow_shell {
                return Some("shell execution is disabled for this role".to_string());
            }
            if shell_command_targets_forbidden_dir(command, cap, guards) {
                return Some(
                    "shell command targeting protected Skill / CLI config directory is forbidden"
                        .to_string(),
                );
            }
            None
        }
        ApprovalAction::BrowserNonGetSubmit { .. } => {
            if !cap.allow_network || !has_cap(cap, "external.send") {
                Some("missing external.send or network permission for browser submit".to_string())
            } else {
                None
            }
        }
        ApprovalAction::ComputerUseWrite { .. } => {
            if !has_cap(cap, "computer_use") {
                Some("missing required capability: computer_use".to_string())
            } else {
                None
            }
        }
        ApprovalAction::RepositoryPush { .. } => {
            if hermes_or_research {
                return Some(
                    "06 §8 rule forbids repository.write for Hermes or research-class roles"
                        .to_string(),
                );
            }
            if !has_cap(cap, "repository.write") {
                Some("missing required capability: repository.write".to_string())
            } else {
                None
            }
        }
        ApprovalAction::EnvironmentDeploy { .. } => {
            if hermes_or_research {
                return Some(
                    "06 §8 rule forbids environment.deploy for Hermes or research-class roles"
                        .to_string(),
                );
            }
            if !has_cap(cap, "environment.deploy") {
                Some("missing required capability: environment.deploy".to_string())
            } else {
                None
            }
        }
    }
}

fn check_always_confirm(
    cap: &EffectiveCapabilityProfile,
    action: &ApprovalAction,
) -> Option<(AlwaysConfirmReason, String)> {
    // Check role Layer 3 self-declared human-approval actions first (or alongside §13.2).
    match action {
        ApprovalAction::RepositoryPush {
            remote,
            target_ref,
            commit_sha,
        } => {
            return Some((
                AlwaysConfirmReason::RepositoryWrite,
                format!(
                    "repository.write push ({remote} {target_ref} @ {commit_sha}) always requires human confirmation"
                ),
            ));
        }
        ApprovalAction::EnvironmentDeploy { target } => {
            return Some((
                AlwaysConfirmReason::EnvironmentDeploy,
                format!("environment.deploy ({target}) always requires human confirmation"),
            ));
        }
        ApprovalAction::BrowserNonGetSubmit { method, url } => {
            return Some((
                AlwaysConfirmReason::ExternalSend,
                format!(
                    "external.send browser {method} ({url}) always requires human confirmation"
                ),
            ));
        }
        ApprovalAction::ComputerUseWrite { action_kind } => {
            return Some((
                AlwaysConfirmReason::ComputerUseWrite,
                format!("computer_use write ({action_kind}) always requires human confirmation"),
            ));
        }
        ApprovalAction::ManagedFileWrite { target_path } => {
            if !is_path_within_roots(target_path, &cap.writable_roots) {
                return Some((
                    AlwaysConfirmReason::ManagedOutOfBoundsWrite,
                    format!(
                        "managed write outside role writable_roots ({}) always requires human confirmation",
                        target_path.display()
                    ),
                ));
            }
        }
        ApprovalAction::ManagedToolCall {
            slot_name,
            tool_name,
            is_write,
            target_path,
            is_external_send,
            is_deploy,
            is_repo_write,
            is_computer_use_write,
            ..
        } => {
            if *is_repo_write {
                return Some((
                    AlwaysConfirmReason::RepositoryWrite,
                    format!("managed tool {slot_name}.{tool_name} (repository.write) always requires human confirmation"),
                ));
            }
            if *is_deploy {
                return Some((
                    AlwaysConfirmReason::EnvironmentDeploy,
                    format!("managed tool {slot_name}.{tool_name} (environment.deploy) always requires human confirmation"),
                ));
            }
            if *is_external_send {
                return Some((
                    AlwaysConfirmReason::ExternalSend,
                    format!("managed tool {slot_name}.{tool_name} (external.send) always requires human confirmation"),
                ));
            }
            if *is_computer_use_write {
                return Some((
                    AlwaysConfirmReason::ComputerUseWrite,
                    format!("managed tool {slot_name}.{tool_name} (computer_use write) always requires human confirmation"),
                ));
            }
            if *is_write {
                if let Some(path) = target_path {
                    if !is_path_within_roots(path, &cap.writable_roots) {
                        return Some((
                            AlwaysConfirmReason::ManagedOutOfBoundsWrite,
                            format!(
                                "managed tool {slot_name}.{tool_name} write outside writable_roots ({}) always requires human confirmation",
                                path.display()
                            ),
                        ));
                    }
                }
            }
            if cap.role_declared_always_confirm_actions.contains(tool_name)
                || cap
                    .role_declared_always_confirm_actions
                    .contains(&format!("{slot_name}.{tool_name}"))
            {
                return Some((
                    AlwaysConfirmReason::RoleDeclaredAlwaysConfirm {
                        action: tool_name.clone(),
                    },
                    format!("role Layer 3 declared always-confirm action: {tool_name}"),
                ));
            }
        }
        ApprovalAction::SandboxedShellCommand { target_paths, .. } => {
            if target_paths
                .iter()
                .any(|p| !is_path_within_roots(p, &cap.writable_roots))
            {
                return Some((
                    AlwaysConfirmReason::ManagedOutOfBoundsWrite,
                    "sandboxed shell command targets path outside role writable_roots".to_string(),
                ));
            }
        }
        ApprovalAction::ManagedRead { detail } => {
            if cap.role_declared_always_confirm_actions.contains(detail) {
                return Some((
                    AlwaysConfirmReason::RoleDeclaredAlwaysConfirm {
                        action: detail.clone(),
                    },
                    format!("role Layer 3 declared always-confirm action: {detail}"),
                ));
            }
        }
        ApprovalAction::UnsandboxedShellCommand { command } => {
            if cap
                .role_declared_always_confirm_actions
                .iter()
                .any(|decl| command.contains(decl))
            {
                return Some((
                    AlwaysConfirmReason::RoleDeclaredAlwaysConfirm {
                        action: command.clone(),
                    },
                    "command matches role Layer 3 declared always-confirm rule".to_string(),
                ));
            }
        }
    }

    None
}

fn has_cap(cap: &EffectiveCapabilityProfile, name: &str) -> bool {
    cap.granted_capabilities.contains(name)
}

/// Returns the continuous UI warning string when the current task/run configuration allows
/// unsandboxed Shell execution without per-command confirmation (06 §13.1, A17).
pub fn active_unsandboxed_shell_warning(
    mode: ApprovalMode,
    project: &ProjectApprovalPolicy,
    cap: &EffectiveCapabilityProfile,
) -> Option<String> {
    if mode == ApprovalMode::FullAccess
        && project.allow_unsandboxed_shell_auto_approve
        && cap.allow_shell
        && !cap.has_verified_os_sandbox
    {
        Some(UNSANDBOXED_SHELL_WARNING.to_string())
    } else {
        None
    }
}
