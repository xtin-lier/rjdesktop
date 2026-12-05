use std::collections::BTreeMap;
use std::path::PathBuf;

use rj_agent_adapter::{
    AdapterPrepareRequest, ApprovedHermesSkill, CliEngine, CodexAdapter, HermesAdapter,
    McpServerSpec, OpenCodeAdapter,
};
use rj_approval::ApprovalMode;
use rj_tool_broker::RunSlotPolicyOverride;
use serde::{Deserialize, Serialize};

use crate::builtins::LockedSkillRegistry;
use crate::capability::compute_effective_capabilities;
use crate::error::RoleError;
use crate::types::{
    skill_content_sha256, CliPlatformCapabilities, EffectiveRoleCapabilities, FileWriteScope,
    NetworkPolicy, ProjectCapabilityContext, RoleBundle, RoleShellPolicy, TaskMode,
};

#[derive(Debug, Clone)]
pub struct RoleConvertContext {
    pub task_id: String,
    pub run_id: String,
    pub agent_id: String,
    pub cwd: PathBuf,
    pub project_root: Option<PathBuf>,
    pub workspace_root: Option<PathBuf>,
    pub worktree_path: Option<PathBuf>,
    pub model_catalog_id: String,
    pub broker_base_url: String,
    pub broker_run_secret: String,
    pub approval_mode: ApprovalMode,
    pub shim_command_path: PathBuf,
    pub project: ProjectCapabilityContext,
    pub task_mode: TaskMode,
    pub has_local_code: bool,
    pub cli_platform: CliPlatformCapabilities,
    pub prompt_variables: BTreeMap<String, String>,
    pub cli_binary: Option<PathBuf>,
}

/// Human-readable CLI conversion preview for the Role Editor UI ("CLI 预览", 06 §6.2 & §6.4).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CliConversionPreview {
    pub cli: CliEngine,
    pub compatible: bool,
    pub incompatibility_reasons: Vec<String>,
    pub config_format: String,
    pub config_preview: String,
    pub instructions_preview: String,
    pub hermes_skill_write_constraints: Vec<String>,
}

/// Full runtime output of converting a `RoleBundle` into CLI execution artifacts (06 §6.4).
#[derive(Debug, Clone)]
pub struct CliConversionResult {
    pub effective: EffectiveRoleCapabilities,
    pub adapter_request: AdapterPrepareRequest,
    pub tool_broker_override: RunSlotPolicyOverride,
    pub hermes_approved_skills: Vec<ApprovedHermesSkill>,
    pub preview: CliConversionPreview,
}

/// Renders Layer 1 system prompt with template variables (`{{项目名}}`, `{{输入成果}}`, `{{知识快照}}`, etc.)
/// plus work principles, steps, checklist, and approved Skill summaries.
pub fn render_role_instructions(role: &RoleBundle, variables: &BTreeMap<String, String>) -> String {
    let g = &role.version.content.guidance;
    let mut prompt = g.identity_and_system_prompt.clone();
    for (k, v) in variables {
        let placeholder = format!("{{{{{k}}}}}");
        prompt = prompt.replace(&placeholder, v);
    }

    let mut sections = vec![prompt];
    if !g.work_principles.is_empty() {
        sections.push(format!("工作原则：\n- {}", g.work_principles.join("\n- ")));
    }
    if !g.must_do.is_empty() {
        sections.push(format!("必须做到：\n- {}", g.must_do.join("\n- ")));
    }
    if !g.must_not_do.is_empty() {
        sections.push(format!("不得做：\n- {}", g.must_not_do.join("\n- ")));
    }
    if !g.work_steps.is_empty() {
        let steps_txt: Vec<String> = g
            .work_steps
            .iter()
            .enumerate()
            .map(|(i, s)| format!("{}. {}：{}", i + 1, s.title, s.instruction))
            .collect();
        sections.push(format!("工作步骤：\n{}", steps_txt.join("\n")));
    }
    if !g.review_checklist.is_empty() {
        let items: Vec<String> = g
            .review_checklist
            .iter()
            .map(|c| format!("- [{}] {}", c.severity, c.item))
            .collect();
        sections.push(format!("审查清单：\n{}", items.join("\n")));
    }
    if !g.skills.is_empty() {
        let skills_txt: Vec<String> = g
            .skills
            .iter()
            .map(|s| format!("- {}@{} ({})", s.name, s.version, s.skill_id))
            .collect();
        sections.push(format!(
            "已批准技能（只读加载）：\n{}",
            skills_txt.join("\n")
        ));
    }
    sections.join("\n\n")
}

/// Converts a `RoleBundle` into CLI-specific isolated configuration, ToolBroker slot policy,
/// Approval profile/guards, and UI preview strictly per 06 §6.4 & C1 §3 baseline.
pub fn convert_role_to_cli(
    role: &RoleBundle,
    cli: CliEngine,
    ctx: &RoleConvertContext,
) -> Result<CliConversionResult, RoleError> {
    let locked = LockedSkillRegistry::with_builtins();
    convert_role_to_cli_with_locked_skills(role, cli, ctx, &locked)
}

/// Converts a `RoleBundle` using an explicit `LockedSkillRegistry` (P2-75: approved Hermes Skills
/// are loaded exclusively from locked sources and verified against `content_sha256`, ignoring
/// any mutable `SkillRef.instruction_body`).
pub fn convert_role_to_cli_with_locked_skills(
    role: &RoleBundle,
    cli: CliEngine,
    ctx: &RoleConvertContext,
    locked_skills: &LockedSkillRegistry,
) -> Result<CliConversionResult, RoleError> {
    let mut effective = compute_effective_capabilities(
        &role.version,
        &ctx.project,
        ctx.task_mode,
        cli,
        ctx.has_local_code,
        &ctx.cli_platform,
    );

    if !effective.compatible {
        return Err(RoleError::IncompatibleCli {
            role_id: role.definition.role_id.clone(),
            cli: format!("{cli:?}"),
            reason: effective.incompatibility_reasons.join("; "),
        });
    }

    // Ensure Hermes Skill directories in cwd/project/workspace are always protected from
    // ordinary file/terminal writes even when the role retains `file`/`terminal`.
    if cli == CliEngine::Hermes {
        for base in [
            Some(ctx.cwd.as_path()),
            ctx.project_root.as_deref(),
            ctx.workspace_root.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            for sub in [".hermes/skills", ".agents/skills"] {
                let candidate = base.join(sub);
                if !effective.forbidden_write_roots.contains(&candidate) {
                    effective.forbidden_write_roots.push(candidate);
                }
            }
        }
    }

    let instructions = render_role_instructions(role, &ctx.prompt_variables);
    let allow_shell = effective.effective_shell != RoleShellPolicy::Off;
    let sandbox_mode = effective.codex_sandbox_mode();
    let approval_policy = effective.initial_approval_policy(ctx.approval_mode);

    let mut mcp_servers = Vec::new();
    let mut slot_override = RunSlotPolicyOverride::default();

    for entry in &role.version.content.permissions.mcp_whitelist {
        mcp_servers.push(McpServerSpec {
            name: entry.service_name.clone(),
            command: ctx.shim_command_path.to_string_lossy().into_owned(),
            args: vec![],
            // C1 §3 item 6: required=true on managed Codex MCP slots (and safe on OpenCode/Hermes).
            required: true,
        });
        slot_override.approved_tool_list_hashes.insert(
            entry.service_name.clone(),
            entry.approved_tool_list_hash.clone(),
        );
    }

    let adapter_request = AdapterPrepareRequest {
        task_id: ctx.task_id.clone(),
        run_id: ctx.run_id.clone(),
        agent_id: ctx.agent_id.clone(),
        cwd: ctx.cwd.clone(),
        project_root: ctx.project_root.clone(),
        workspace_root: ctx.workspace_root.clone(),
        worktree_path: ctx.worktree_path.clone(),
        resource_key: None,
        model_catalog_id: ctx.model_catalog_id.clone(),
        broker_base_url: ctx.broker_base_url.clone(),
        broker_run_secret: ctx.broker_run_secret.clone(),
        approval_policy,
        sandbox_mode,
        allow_shell,
        // C1 §3 item 7: non-plugin roles always set features.plugins=false.
        allow_plugins: false,
        managed_instructions: instructions.clone(),
        mcp_servers,
        cli_binary: ctx.cli_binary.clone(),
    };

    let hermes_approved_skills = if cli == CliEngine::Hermes {
        let mut resolved = Vec::with_capacity(role.version.content.guidance.skills.len());
        for s in &role.version.content.guidance.skills {
            let locked = locked_skills.get(&s.skill_id, &s.version).ok_or_else(|| {
                RoleError::UnverifiedSkillSource {
                    skill_id: s.skill_id.clone(),
                    version: s.version.clone(),
                }
            })?;
            if locked.name != s.name {
                return Err(RoleError::SkillHashMismatch {
                    skill_id: s.skill_id.clone(),
                    version: s.version.clone(),
                    expected: format!("name={}", locked.name),
                    actual: format!("name={}", s.name),
                });
            }
            if locked.content_sha256 != s.content_sha256 {
                return Err(RoleError::SkillHashMismatch {
                    skill_id: s.skill_id.clone(),
                    version: s.version.clone(),
                    expected: s.content_sha256.clone(),
                    actual: locked.content_sha256.clone(),
                });
            }
            let actual_sha = skill_content_sha256(&locked.skill_md);
            if actual_sha != s.content_sha256 || actual_sha != locked.content_sha256 {
                return Err(RoleError::SkillHashMismatch {
                    skill_id: s.skill_id.clone(),
                    version: s.version.clone(),
                    expected: s.content_sha256.clone(),
                    actual: actual_sha,
                });
            }
            // P2-75: strictly take content from locked source; never read mutable `s.instruction_body`.
            resolved.push(ApprovedHermesSkill {
                name: locked.name.clone(),
                skill_md: locked.skill_md.clone(),
            });
        }
        resolved
    } else {
        Vec::new()
    };

    let preview = build_cli_preview(cli, &effective, &adapter_request, &hermes_approved_skills);

    Ok(CliConversionResult {
        effective,
        adapter_request,
        tool_broker_override: slot_override,
        hermes_approved_skills,
        preview,
    })
}

/// Generates a side-by-side preview without failing on incompatible CLIs (for the Role Editor
/// "CLI 预览" tab).
pub fn preview_role_for_cli(
    role: &RoleBundle,
    cli: CliEngine,
    ctx: &RoleConvertContext,
) -> CliConversionPreview {
    match convert_role_to_cli(role, cli, ctx) {
        Ok(res) => res.preview,
        Err(err) => CliConversionPreview {
            cli,
            compatible: false,
            incompatibility_reasons: vec![err.to_string()],
            config_format: match cli {
                CliEngine::Codex => "toml".into(),
                CliEngine::OpenCode => "json".into(),
                CliEngine::Hermes => "yaml".into(),
            },
            config_preview: String::new(),
            instructions_preview: render_role_instructions(role, &ctx.prompt_variables),
            hermes_skill_write_constraints: vec![],
        },
    }
}

fn build_cli_preview(
    cli: CliEngine,
    effective: &EffectiveRoleCapabilities,
    req: &AdapterPrepareRequest,
    hermes_skills: &[ApprovedHermesSkill],
) -> CliConversionPreview {
    let (config_format, config_preview, hermes_constraints) = match cli {
        CliEngine::Codex => (
            "toml".to_string(),
            CodexAdapter::render_managed_config_toml(req),
            vec![],
        ),
        CliEngine::OpenCode => {
            let val = OpenCodeAdapter::render_managed_config_json_with_hosted(req, true);
            (
                "json".to_string(),
                serde_json::to_string_pretty(&val).unwrap_or_default(),
                vec![],
            )
        }
        CliEngine::Hermes => {
            let mut val = HermesAdapter::render_managed_config_yaml_with_hosted(req, true);
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "rj_approved_skills".into(),
                    serde_json::json!(hermes_skills.iter().map(|s| &s.name).collect::<Vec<_>>()),
                );
                obj.insert(
                    "rj_write_scope".into(),
                    serde_json::json!(match effective.effective_file_write_scope {
                        FileWriteScope::None => "none",
                        FileWriteScope::ArtifactsOnly => "artifacts_only",
                        FileWriteScope::TestsOnly => "tests_only",
                        FileWriteScope::AssignedWorktree => "assigned_worktree",
                    }),
                );
                obj.insert(
                    "rj_network".into(),
                    serde_json::json!(match &effective.effective_network {
                        NetworkPolicy::None => "none",
                        NetworkPolicy::ControlledSearch => "controlled_search",
                        NetworkPolicy::DomainWhitelist { .. } => "domain_whitelist",
                    }),
                );
            }
            let constraints = vec![
                "去掉 skills toolset，设 curator.enabled=false 与 skills.project_discovery=false".into(),
                "已批准 Skill 只读预置到隔离 HERMES_HOME/skills/<name>/SKILL.md（基线捕获前）".into(),
                "保留 file / terminal 工具时，ApprovalService 强制拒绝写入 HERMES_HOME/skills、.hermes/skills、.agents/skills（包括 file 工具与 terminal 命令）".into(),
                "ControlledPointMonitor 在 PreInference/PreResumeOrRestart/PreIntegrate 监控 HERMES_HOME/skills 与仓库 .hermes/.agents，发现新增/修改立即中止 Run".into(),
            ];
            (
                "yaml".to_string(),
                serde_json::to_string_pretty(&val).unwrap_or_default(),
                constraints,
            )
        }
    };

    CliConversionPreview {
        cli,
        compatible: effective.compatible,
        incompatibility_reasons: effective.incompatibility_reasons.clone(),
        config_format,
        config_preview,
        instructions_preview: req.managed_instructions.clone(),
        hermes_skill_write_constraints: hermes_constraints,
    }
}
