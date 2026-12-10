use std::collections::BTreeSet;
use std::path::PathBuf;

use rj_agent_adapter::CliEngine;

use crate::types::{
    CapabilityDecision, CliPlatformCapabilities, CrossTaskMemoryPolicy, EffectiveRoleCapabilities,
    FileWriteScope, IncompatibilityReasonCode, NetworkPolicy, ProjectCapabilityContext,
    RoleShellPolicy, RoleVersion, TaskMode, CAP_BROWSER, CAP_COMPUTER_USE, CAP_ENVIRONMENT_DEPLOY,
    CAP_EXTERNAL_SEND, CAP_KNOWLEDGE_READ, CAP_KNOWLEDGE_SOURCE_SNIPPET_READ,
    CAP_REPOSITORY_CHECKOUT, CAP_REPOSITORY_WRITE, CAP_WEB_SEARCH, UNSANDBOXED_SHELL_LAYER3_NOTICE,
};

/// Computes actual effective capabilities strictly per 06 §6.3 and §8:
/// `Actual = Role Request ∩ Project Authorization ∩ System Rules (§8) ∩ CLI Capabilities`.
///
/// Layer 1 prompt text (`guidance`) is intentionally NOT accepted or inspected here (A15).
pub fn compute_effective_capabilities(
    role_version: &RoleVersion,
    project: &ProjectCapabilityContext,
    mode: TaskMode,
    cli: CliEngine,
    has_local_code: bool,
    cli_platform: &CliPlatformCapabilities,
) -> EffectiveRoleCapabilities {
    let perms = &role_version.content.permissions;
    let meta = &role_version.content.meta;
    let is_research_class = meta.is_research_class || meta.inherited_research_class;
    let has_verified_os_sandbox = cli_platform.has_verified_os_sandbox(cli);

    let mut compatible = true;
    let mut incompatibility_reasons = Vec::new();
    let mut incompatibility_codes = Vec::new();

    if !meta.compatible_clis.contains(&cli) {
        compatible = false;
        incompatibility_reasons.push(format!("角色未声明兼容 CLI '{}'", cli_label(cli)));
        incompatibility_codes.push(IncompatibilityReasonCode::IncompatibleCli);
    }

    // 06 §7.2 / A16: CLI × platform must pass Stage C verification.
    if let Some(reason) = cli_platform.stage_c_block_reason(cli) {
        compatible = false;
        incompatibility_reasons.push(reason);
        incompatibility_codes.push(IncompatibilityReasonCode::StageCBlocked);
    }

    // 06 §8 CLI layer: Hermes cannot enter Ops mode.
    if cli == CliEngine::Hermes && mode == TaskMode::Ops {
        compatible = false;
        incompatibility_reasons.push("Hermes 不支持进入运维模式".to_string());
        incompatibility_codes.push(IncompatibilityReasonCode::HermesOpsUnsupported);
    }

    // 06 §6.3 OS sandbox compatibility: role requiring OS sandbox cannot silently downgrade to unsandboxed shell.
    let role_requires_os_sandbox = meta.requires_os_sandbox
        || matches!(
            perms.shell,
            RoleShellPolicy::OsSandboxReadOnly | RoleShellPolicy::OsSandboxWorkspaceWrite
        );
    if role_requires_os_sandbox && !has_verified_os_sandbox {
        compatible = false;
        incompatibility_reasons.push(format!(
            "角色要求已验证系统沙箱，{} 暂不支持已验证系统沙箱，禁止降级为非沙箱命令行",
            cli_label(cli)
        ));
        incompatibility_codes.push(IncompatibilityReasonCode::OsSandboxRequiredUnverified);
    }

    // 06 §6.3 / 03 §2 writable dev/ops admission for UnsandboxedShell.
    if perms.shell == RoleShellPolicy::UnsandboxedShell
        && mode.is_writable_code_mode()
        && has_local_code
        && !cli_platform.supports_writable_dev_ops(cli)
    {
        compatible = false;
        incompatibility_reasons.push(format!(
            "{} 未通过当前平台可写开发或运维准入校验",
            cli_label(cli)
        ));
        incompatibility_codes.push(IncompatibilityReasonCode::WritableDevOpsUnadmitted);
    }

    // Compute per-capability intersection.
    let mut capability_decisions = Vec::new();
    let mut granted_capabilities = BTreeSet::new();

    for cap in &perms.requested_capabilities {
        let blocked_reason =
            evaluate_single_capability(cap, project, mode, cli, is_research_class, has_local_code);
        let granted = blocked_reason.is_none();
        if granted {
            granted_capabilities.insert(cap.clone());
        }
        capability_decisions.push(CapabilityDecision {
            capability: cap.clone(),
            requested: true,
            granted,
            blocked_reason,
        });
    }

    // Compute effective Shell policy (06 §6.3, §7.2, 01 §3).
    let (effective_shell, shell_blocked_reason) = compute_effective_shell(
        perms.shell,
        role_requires_os_sandbox,
        mode,
        cli,
        has_local_code,
        has_verified_os_sandbox,
        cli_platform,
    );
    let unsandboxed_shell_notice = if effective_shell == RoleShellPolicy::UnsandboxedShell {
        Some(UNSANDBOXED_SHELL_LAYER3_NOTICE.to_string())
    } else {
        None
    };

    // Compute effective file write scope.
    let (effective_file_write_scope, write_scope_blocked_reason) = compute_effective_write_scope(
        perms.file_write_scope,
        effective_shell,
        mode,
        has_local_code,
    );

    let writable_roots = resolve_writable_roots(effective_file_write_scope, project);

    // Compute effective network policy.
    let (effective_network, network_blocked_reason) =
        compute_effective_network(&perms.network, project, &granted_capabilities);
    let allow_network = !matches!(effective_network, NetworkPolicy::None);

    // D18 cross-task memory: never cross-project.
    let effective_memory = meta.cross_task_memory;

    // 06 §8 / §13.2: Hermes & research-class roles cannot receive deploy/push.
    let forbidden_write_roots = project.writable_roots.protected_skill_roots.clone();

    EffectiveRoleCapabilities {
        role_id: role_version.role_id.clone(),
        role_version_id: role_version.role_version_id.clone(),
        cli,
        mode,
        compatible,
        incompatibility_reasons,
        incompatibility_codes,
        capability_decisions,
        granted_capabilities,
        effective_shell,
        shell_blocked_reason,
        unsandboxed_shell_notice,
        has_verified_os_sandbox,
        effective_file_write_scope,
        write_scope_blocked_reason,
        writable_roots,
        forbidden_write_roots,
        effective_network,
        network_blocked_reason,
        allow_network,
        effective_memory,
        is_research_class,
        declared_always_confirm_actions: perms.declared_always_confirm_actions.clone(),
    }
}

fn evaluate_single_capability(
    cap: &str,
    project: &ProjectCapabilityContext,
    mode: TaskMode,
    cli: CliEngine,
    is_research_class: bool,
    has_local_code: bool,
) -> Option<String> {
    // 06 §8 CLI layer: Hermes can never receive environment.deploy or repository.write.
    if cli == CliEngine::Hermes && matches!(cap, CAP_ENVIRONMENT_DEPLOY | CAP_REPOSITORY_WRITE) {
        return Some(format!("Hermes 引擎不支持获得权限 '{cap}'"));
    }

    // 06 §8 Role layer: research-class roles can never receive environment.deploy or repository.write.
    if is_research_class && matches!(cap, CAP_ENVIRONMENT_DEPLOY | CAP_REPOSITORY_WRITE) {
        return Some(format!("调研类角色在任何模式下均禁止获得权限 '{cap}'"));
    }

    // 06 §8 / §7.2: environment.deploy is ONLY available in Ops mode.
    if cap == CAP_ENVIRONMENT_DEPLOY && mode != TaskMode::Ops {
        return Some(format!(
            "权限 '{cap}' 仅在运维模式开放（当前模式：{}）",
            mode.as_str()
        ));
    }

    // 01 §3 / 06 §7.2: no-source read-only contract blocks repository.write & checkout when no local code.
    if !has_local_code && matches!(cap, CAP_REPOSITORY_WRITE | CAP_REPOSITORY_CHECKOUT) {
        if cap == CAP_REPOSITORY_WRITE {
            return Some("无本地源码时禁止写入代码仓库".to_string());
        }
        if matches!(mode, TaskMode::Research | TaskMode::Design) {
            return Some("调研或设计模式无本地代码时不需要检出代码仓库".to_string());
        }
    }

    if matches!(mode, TaskMode::Research | TaskMode::Design) && cap == CAP_REPOSITORY_WRITE {
        return Some(format!("{} 模式禁止 repository.write", mode.as_str()));
    }

    // Project capability grant check (06 §6.3 / §8: market approval never grants capabilities).
    let project_has = project.granted_capabilities.contains(cap)
        || (cap == CAP_KNOWLEDGE_READ && project.granted_capabilities.contains("knowledge.search"));
    if !project_has {
        return Some(format!("项目 '{}' 未授权能力 '{cap}'", project.project_id));
    }

    // Project external network gate.
    if !project.external_network_enabled
        && matches!(cap, CAP_WEB_SEARCH | CAP_BROWSER | CAP_EXTERNAL_SEND)
    {
        return Some("项目已关闭外网开关，外网相关能力不生效".to_string());
    }

    let _ = CrossTaskMemoryPolicy::Off;
    let _ = CAP_KNOWLEDGE_SOURCE_SNIPPET_READ;
    let _ = CAP_COMPUTER_USE;
    None
}

fn compute_effective_shell(
    requested: RoleShellPolicy,
    role_requires_os_sandbox: bool,
    mode: TaskMode,
    cli: CliEngine,
    has_local_code: bool,
    has_verified_os_sandbox: bool,
    cli_platform: &CliPlatformCapabilities,
) -> (RoleShellPolicy, Option<String>) {
    if requested == RoleShellPolicy::Off {
        return (RoleShellPolicy::Off, None);
    }

    // 01 §3 / 06 §6.3: Research, Design, and no-source scenarios always disable Shell.
    if matches!(mode, TaskMode::Research | TaskMode::Design) {
        return (
            RoleShellPolicy::Off,
            Some(format!("{} 模式一律关闭命令行", mode.as_str())),
        );
    }
    if !has_local_code {
        return (
            RoleShellPolicy::Off,
            Some("无本地源码时一律关闭命令行".to_string()),
        );
    }

    if role_requires_os_sandbox {
        if !has_verified_os_sandbox {
            return (
                RoleShellPolicy::Off,
                Some(format!(
                    "{} 暂不支持已验证系统沙箱，禁止降级为非沙箱命令行",
                    cli_label(cli)
                )),
            );
        }
        return (requested, None);
    }

    // Requested UnsandboxedShell
    if !mode.is_writable_code_mode() {
        return (
            RoleShellPolicy::Off,
            Some("非沙箱命令行仅可用于开发、测试或运维模式".to_string()),
        );
    }
    if !cli_platform.supports_writable_dev_ops(cli) {
        return (
            RoleShellPolicy::Off,
            Some(format!(
                "{} 未满足当前平台可写开发或运维准入条件",
                cli_label(cli)
            )),
        );
    }
    (RoleShellPolicy::UnsandboxedShell, None)
}

fn compute_effective_write_scope(
    requested: FileWriteScope,
    effective_shell: RoleShellPolicy,
    mode: TaskMode,
    has_local_code: bool,
) -> (FileWriteScope, Option<String>) {
    match requested {
        FileWriteScope::None => (FileWriteScope::None, None),
        FileWriteScope::ArtifactsOnly => (FileWriteScope::ArtifactsOnly, None),
        FileWriteScope::TestsOnly => {
            if matches!(mode, TaskMode::Research | TaskMode::Design) {
                (
                    FileWriteScope::ArtifactsOnly,
                    Some("调研/设计模式仅允许写入成果目录".to_string()),
                )
            } else {
                (FileWriteScope::TestsOnly, None)
            }
        }
        FileWriteScope::AssignedWorktree => {
            if matches!(mode, TaskMode::Research | TaskMode::Design) || !has_local_code {
                (
                    FileWriteScope::ArtifactsOnly,
                    Some("无源码或只读场景仅限写入成果目录，禁止写入工作树".to_string()),
                )
            } else if effective_shell == RoleShellPolicy::OsSandboxReadOnly {
                (
                    FileWriteScope::None,
                    Some("系统沙箱只读配置不允许写入工作树".to_string()),
                )
            } else {
                (FileWriteScope::AssignedWorktree, None)
            }
        }
    }
}

fn resolve_writable_roots(
    scope: FileWriteScope,
    project: &ProjectCapabilityContext,
) -> Vec<PathBuf> {
    match scope {
        FileWriteScope::None => Vec::new(),
        FileWriteScope::ArtifactsOnly => project
            .writable_roots
            .artifacts_dir
            .iter()
            .cloned()
            .collect(),
        FileWriteScope::TestsOnly => project
            .writable_roots
            .tests_dir
            .iter()
            .chain(project.writable_roots.artifacts_dir.iter())
            .cloned()
            .collect(),
        FileWriteScope::AssignedWorktree => project
            .writable_roots
            .worktree_dir
            .iter()
            .chain(project.writable_roots.tests_dir.iter())
            .chain(project.writable_roots.artifacts_dir.iter())
            .cloned()
            .collect(),
    }
}

fn compute_effective_network(
    requested: &NetworkPolicy,
    project: &ProjectCapabilityContext,
    granted_capabilities: &BTreeSet<String>,
) -> (NetworkPolicy, Option<String>) {
    match requested {
        NetworkPolicy::None => (NetworkPolicy::None, None),
        NetworkPolicy::ControlledSearch => {
            if !project.external_network_enabled {
                (
                    NetworkPolicy::None,
                    Some("项目外网开关已关闭，受控检索不可用".to_string()),
                )
            } else if !granted_capabilities.contains(CAP_WEB_SEARCH) {
                (
                    NetworkPolicy::None,
                    Some("缺少 web.search 生效权限".to_string()),
                )
            } else {
                (NetworkPolicy::ControlledSearch, None)
            }
        }
        NetworkPolicy::DomainWhitelist { domains } => {
            if !project.external_network_enabled {
                (
                    NetworkPolicy::None,
                    Some("项目外网开关已关闭，域名白名单网络不可用".to_string()),
                )
            } else {
                (
                    NetworkPolicy::DomainWhitelist {
                        domains: domains.clone(),
                    },
                    None,
                )
            }
        }
    }
}

fn cli_label(cli: CliEngine) -> &'static str {
    match cli {
        CliEngine::Codex => "Codex",
        CliEngine::OpenCode => "OpenCode",
        CliEngine::Hermes => "Hermes",
    }
}
