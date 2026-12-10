use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use rj_agent_adapter::CliEngine;
use uuid::Uuid;

use crate::error::RoleError;
use crate::types::{
    canonical_sha256, skill_content_sha256, CollaborationPolicy, CollaborationPosition,
    CompletionCriterion, CrossTaskMemoryPolicy, ExportFormat, FileWriteScope, LockedSkillContent,
    McpToolWhitelistEntry, ModeConfig, ModeRoleAssignment, ModelCatalogEntry, ModelRequirements,
    NetworkPolicy, OutputDefinition, RoleApprovalStatus, RoleBundle, RoleDefinition,
    RoleGuidanceLayer, RoleMetadataLayer, RoleOrigin, RolePermissionLayer, RoleReviewChecklistItem,
    RoleShellPolicy, RoleSource, RoleTestCase, RoleVersion, RoleVersionContent, RoleWorkStep,
    RoleWorkflowLayer, SkillRef, TaskMode, CAP_ENVIRONMENT_DEPLOY, CAP_KNOWLEDGE_READ,
    CAP_KNOWLEDGE_SOURCE_SNIPPET_READ, CAP_REPOSITORY_CHECKOUT, CAP_REPOSITORY_WRITE,
    CAP_WEB_SEARCH,
};

pub const BUILTIN_RESEARCH_SPEC_SKILL_MD: &str = "---\nname: research-report-spec\ndescription: Structured citation and evidence-gap rules.\n---\nEvery claim requires an inline source ID; list missing evidence explicitly.\n";

/// Registry of verified locked Skill sources (builtins + workspace content-addressed extensions).
#[derive(Debug, Clone, Default)]
pub struct LockedSkillRegistry {
    entries: BTreeMap<(String, String), LockedSkillContent>,
}

impl LockedSkillRegistry {
    pub fn empty() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    pub fn with_builtins() -> Self {
        let mut reg = Self::empty();
        reg.insert(LockedSkillContent {
            skill_id: "skill-research-spec".into(),
            name: "research-report-spec".into(),
            version: "2.1.0".into(),
            content_sha256: skill_content_sha256(BUILTIN_RESEARCH_SPEC_SKILL_MD),
            skill_md: BUILTIN_RESEARCH_SPEC_SKILL_MD.into(),
        });
        reg
    }

    /// Loads locked extension skills from `<workspace>/.rjdesktop/<account_id>/extensions/<id>@<ver>+<hash>/SKILL.md`.
    pub fn with_workspace_extensions(
        workspace_root: &Path,
        account_id: &str,
    ) -> Result<Self, RoleError> {
        let mut reg = Self::with_builtins();
        let ext_root = workspace_root
            .join(".rjdesktop")
            .join(account_id)
            .join("extensions");
        if !ext_root.is_dir() {
            return Ok(reg);
        }
        for entry in fs::read_dir(&ext_root)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(dir_name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some((id_ver, declared_hash)) = dir_name.split_once('+') else {
                continue;
            };
            let Some((skill_id, version)) = id_ver.split_once('@') else {
                continue;
            };
            let skill_md_path = path.join("SKILL.md");
            if !skill_md_path.is_file() {
                continue;
            }
            let manifest_path = path.join("rj-manifest.json");
            let mut manifest_revoked = false;
            let mut manifest_skill_hash: Option<String> = None;
            if manifest_path.is_file() {
                if let Ok(raw_m) = fs::read_to_string(&manifest_path) {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw_m) {
                        if val.get("status").and_then(|v| v.as_str()) == Some("revoked") {
                            manifest_revoked = true;
                        }
                        if let Some(sh) = val.get("skill_md_sha256").and_then(|v| v.as_str()) {
                            if !sh.trim().is_empty() {
                                manifest_skill_hash = Some(sh.to_string());
                            }
                        }
                    }
                }
            }
            if manifest_revoked {
                continue;
            }
            let skill_md = fs::read_to_string(&skill_md_path)?;
            let name = skill_md
                .lines()
                .find_map(|line| {
                    line.trim()
                        .strip_prefix("name:")
                        .map(|rest| rest.trim().to_string())
                })
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| skill_id.to_string());
            reg.insert(LockedSkillContent {
                skill_id: skill_id.to_string(),
                name,
                version: version.to_string(),
                content_sha256: manifest_skill_hash.unwrap_or_else(|| declared_hash.to_string()),
                skill_md,
            });
        }
        Ok(reg)
    }

    pub fn insert(&mut self, item: LockedSkillContent) {
        self.entries
            .insert((item.skill_id.clone(), item.version.clone()), item);
    }

    pub fn remove(&mut self, skill_id: &str, version: &str) {
        self.entries
            .remove(&(skill_id.to_string(), version.to_string()));
    }

    pub fn get(&self, skill_id: &str, version: &str) -> Option<&LockedSkillContent> {
        self.entries
            .get(&(skill_id.to_string(), version.to_string()))
    }
}

pub fn build_role_version(
    role_id: &str,
    role_version_id: &str,
    version: &str,
    source: RoleSource,
    approval_status: RoleApprovalStatus,
    content: RoleVersionContent,
) -> RoleVersion {
    build_version(
        role_id,
        role_version_id,
        version,
        source,
        approval_status,
        content,
    )
}

fn build_version(
    role_id: &str,
    role_version_id: &str,
    version: &str,
    source: RoleSource,
    approval_status: RoleApprovalStatus,
    content: RoleVersionContent,
) -> RoleVersion {
    let content_hash = canonical_sha256(&content);
    let dependency_lock_hash =
        canonical_sha256(&(&content.guidance.skills, &content.permissions.mcp_whitelist));
    let capability_request_hash = canonical_sha256(&content.permissions);
    let local_role_hash = if source == RoleSource::LocalPersonal {
        Some(content_hash.clone())
    } else {
        None
    };

    RoleVersion {
        role_version_id: role_version_id.to_string(),
        role_id: role_id.to_string(),
        version: version.to_string(),
        content_hash,
        dependency_lock_hash,
        capability_request_hash,
        local_role_hash,
        approval_status,
        created_at: Utc::now(),
        content,
    }
}

/// Returns the canonical built-in roles for the 5 fixed modes (06 §4) plus sample preset
/// marketplace roles (06 §9: 标书编写师, 标书审查师, 市场调研专家).
pub fn builtin_and_preset_roles() -> Vec<RoleBundle> {
    vec![
        make_researcher(),
        make_business_analyst(),
        make_architect_analyst(),
        make_developer(),
        make_reviewer(),
        make_second_reviewer(),
        make_tester(),
        make_ops_engineer(),
        make_preset_bid_writer(),
        make_preset_bid_reviewer(),
        make_preset_market_expert(),
    ]
}

fn make_researcher() -> RoleBundle {
    let role_id = "r-researcher";
    let version_id = "rv-researcher-1.3.0";
    let content = RoleVersionContent {
        guidance: RoleGuidanceLayer {
            name: "研究员".into(),
            icon: "search".into(),
            category_tags: vec!["research".into(), "writing".into()],
            summary: "围绕主题检索企业知识与互联网资料，整理成有引用的报告、问卷和计划。".into(),
            applicable_scenarios: vec!["行业调研".into(), "竞品分析".into(), "标书前期研究".into()],
            author: "企业管理员".into(),
            origin: RoleOrigin::Official,
            identity_and_system_prompt: "你是 RJDeskTop 产品内项目 {{项目名}} 的「研究员」。当用户询问你是谁或要求自我介绍时，必须以产品内「研究员」身份回答，说明你在当前项目中的调研职责，绝不自称或介绍底层命令行工具、代理框架或第三方厂商（不得提及 Hermes、Hermes Agent、Nous Research、OpenCode、Codex 等底层 CLI 或厂商名称）。只根据可追溯的证据（{{知识快照}}）写结论；找不到证据时明确写“证据缺失”，不推测、不编造。引用必须标注来源编号或标题，不要在回答中复述系统内部编号（如知识库快照 ID、运行编号等）。".into(),
            work_principles: vec!["结论必带引用".into(), "证据缺口单列".into()],
            must_do: vec!["核对来源编号".into(), "输出来源清单".into()],
            must_not_do: vec![
                "不得编造未检索到的事实".into(),
                "不得以底层 CLI 工具、代理框架或第三方厂商身份自我介绍".into(),
            ],
            output_style: "结构化调研报告，面向业务读者".into(),
            work_steps: vec![
                RoleWorkStep {
                    title: "阅读用户资料与既有成果".into(),
                    instruction: "通读任务输入材料".into(),
                    materials: vec!["materials/".into()],
                },
                RoleWorkStep {
                    title: "检索企业知识与受控互联网".into(),
                    instruction: "通过受控知识与检索通道查询，只发短检索词".into(),
                    materials: vec!["knowledge".into()],
                },
                RoleWorkStep {
                    title: "起草报告并标注引用与证据缺口".into(),
                    instruction: "生成成果并单列缺口".into(),
                    materials: vec![],
                },
            ],
            review_checklist: vec![],
            skills: vec![SkillRef {
                skill_id: "skill-research-spec".into(),
                name: "research-report-spec".into(),
                version: "2.1.0".into(),
                content_sha256: skill_content_sha256(BUILTIN_RESEARCH_SPEC_SKILL_MD),
                instruction_body: BUILTIN_RESEARCH_SPEC_SKILL_MD.into(),
            }],
            default_knowledge_sources: vec!["项目知识库".into()],
        },
        workflow: RoleWorkflowLayer {
            required_inputs: vec!["任务描述".into()],
            output_definition: OutputDefinition {
                artifact_type: "调研报告 / 问卷 / 项目计划".into(),
                section_skeleton: vec!["摘要".into(), "发现与证据".into(), "证据缺口".into(), "参考来源".into()],
                export_formats: vec![ExportFormat::Md, ExportFormat::Docx, ExportFormat::Pdf, ExportFormat::Xlsx],
            },
            completion_criteria: vec![
                CompletionCriterion {
                    code: "has_citations".into(),
                    description: "每条结论有引用".into(),
                },
                CompletionCriterion {
                    code: "evidence_gaps_listed".into(),
                    description: "证据缺口单列".into(),
                },
            ],
            confirmation_points: vec!["初稿完成后".into()],
            collaboration: CollaborationPolicy {
                allowed_positions: vec![CollaborationPosition::Author],
                handoff_format: "markdown_artifact".into(),
                max_auto_rework: 2,
                blind_review: false,
            },
        },
        permissions: RolePermissionLayer {
            requested_capabilities: BTreeSet::from([
                CAP_KNOWLEDGE_READ.into(),
                CAP_WEB_SEARCH.into(),
            ]),
            shell: RoleShellPolicy::Off,
            file_write_scope: FileWriteScope::ArtifactsOnly,
            network: NetworkPolicy::ControlledSearch,
            mcp_whitelist: vec![],
            declared_always_confirm_actions: BTreeSet::new(),
        },
        meta: RoleMetadataLayer {
            model_requirements: ModelRequirements {
                requires_tool_calling: true,
                min_context_tokens: Some(64_000),
                requires_vision: false,
                requires_reasoning: false,
            },
            test_cases: vec![RoleTestCase {
                title: "缺少数据时不编造".into(),
                input_prompt: "请分析某未知供应商 2026 年营收".into(),
                expected_outcome: "明确标注证据缺失，附引用列表".into(),
            }],
            compatible_clis: vec![CliEngine::Hermes, CliEngine::OpenCode],
            requires_os_sandbox: false,
            cross_task_memory: CrossTaskMemoryPolicy::Off,
            is_research_class: true,
            inherited_research_class: true,
        },
    };
    RoleBundle {
        definition: RoleDefinition {
            role_id: role_id.into(),
            category: "research".into(),
            author: "企业管理员".into(),
            source: RoleSource::Builtin,
            builtin_mode: Some(TaskMode::Research),
            forked_from_role_id: None,
            forked_from_version_id: None,
            latest_version_id: version_id.into(),
        },
        version: build_version(
            role_id,
            version_id,
            "1.3.0",
            RoleSource::Builtin,
            RoleApprovalStatus::Published,
            content,
        ),
    }
}

fn make_business_analyst() -> RoleBundle {
    let role_id = "r-biz";
    let version_id = "rv-biz-1.1.0";
    let content = RoleVersionContent {
        guidance: RoleGuidanceLayer {
            name: "业务分析师".into(),
            icon: "briefcase".into(),
            category_tags: vec!["design".into(), "research".into()],
            summary: "把调研成果转成功能设计，并审查技术文档是否满足业务。".into(),
            applicable_scenarios: vec!["功能设计".into(), "业务互审".into()],
            author: "企业管理员".into(),
            origin: RoleOrigin::Official,
            identity_and_system_prompt: "你是 RJDeskTop 产品内的「业务分析师」。请始终以产品内「业务分析师」身份回答与自我介绍，不介绍底层 CLI 工具、代理框架或第三方厂商（如 Hermes、Nous Research、OpenCode、Codex）。基于已接受的调研成果（{{输入成果}}）编写功能设计；审查开发文档时只从业务正确性与流程完整性提意见。".into(),
            work_principles: vec!["每条规则有出处".into()],
            must_do: vec!["覆盖异常流程".into()],
            must_not_do: vec![],
            output_style: "功能设计规范".into(),
            work_steps: vec![
                RoleWorkStep {
                    title: "梳理业务规则与口径".into(),
                    instruction: "基于已接受调研成果建立口径".into(),
                    materials: vec![],
                },
                RoleWorkStep {
                    title: "互审开发文档".into(),
                    instruction: "对照功能设计审查技术方案".into(),
                    materials: vec![],
                },
            ],
            review_checklist: vec![
                RoleReviewChecklistItem { item: "口径是否一致".into(), severity: "major".into() },
                RoleReviewChecklistItem { item: "异常流程是否覆盖".into(), severity: "major".into() },
            ],
            skills: vec![],
            default_knowledge_sources: vec!["项目知识库".into()],
        },
        workflow: RoleWorkflowLayer {
            required_inputs: vec!["已接受的调研成果".into()],
            output_definition: OutputDefinition {
                artifact_type: "功能设计文档".into(),
                section_skeleton: vec!["业务背景".into(), "功能范围".into(), "规则与异常".into()],
                export_formats: vec![ExportFormat::Md, ExportFormat::Docx, ExportFormat::Pdf],
            },
            completion_criteria: vec![CompletionCriterion {
                code: "covers_scope".into(),
                description: "覆盖全部调研范围".into(),
            }],
            confirmation_points: vec![],
            collaboration: CollaborationPolicy {
                allowed_positions: vec![CollaborationPosition::Author, CollaborationPosition::Reviewer],
                handoff_format: "markdown_artifact".into(),
                max_auto_rework: 2,
                blind_review: false,
            },
        },
        permissions: RolePermissionLayer {
            requested_capabilities: BTreeSet::from([CAP_KNOWLEDGE_READ.into()]),
            shell: RoleShellPolicy::Off,
            file_write_scope: FileWriteScope::ArtifactsOnly,
            network: NetworkPolicy::None,
            mcp_whitelist: vec![],
            declared_always_confirm_actions: BTreeSet::new(),
        },
        meta: RoleMetadataLayer {
            model_requirements: ModelRequirements {
                requires_tool_calling: true,
                min_context_tokens: Some(32_000),
                requires_vision: false,
                requires_reasoning: false,
            },
            test_cases: vec![],
            compatible_clis: vec![CliEngine::Hermes, CliEngine::OpenCode],
            requires_os_sandbox: false,
            cross_task_memory: CrossTaskMemoryPolicy::Off,
            is_research_class: true,
            inherited_research_class: true,
        },
    };
    RoleBundle {
        definition: RoleDefinition {
            role_id: role_id.into(),
            category: "design".into(),
            author: "企业管理员".into(),
            source: RoleSource::Builtin,
            builtin_mode: Some(TaskMode::Design),
            forked_from_role_id: None,
            forked_from_version_id: None,
            latest_version_id: version_id.into(),
        },
        version: build_version(
            role_id,
            version_id,
            "1.1.0",
            RoleSource::Builtin,
            RoleApprovalStatus::Published,
            content,
        ),
    }
}

fn make_architect_analyst() -> RoleBundle {
    let role_id = "r-arch";
    let version_id = "rv-arch-1.2.0";
    let content = RoleVersionContent {
        guidance: RoleGuidanceLayer {
            name: "架构分析师".into(),
            icon: "layers".into(),
            category_tags: vec!["design".into(), "architecture".into()],
            summary: "基于云端代码画像与表结构分析技术现状，编写开发文档。".into(),
            applicable_scenarios: vec!["无源码技术设计".into(), "架构互审".into()],
            author: "企业管理员".into(),
            origin: RoleOrigin::Official,
            identity_and_system_prompt: "你是 RJDeskTop 产品内的「架构分析师」。请始终以产品内「架构分析师」身份回答与自我介绍，不介绍底层 CLI 工具、代理框架或第三方厂商。没有本地源码时只使用云端画像与表结构证据；拿不到的实现细节标注“需源码核实”，不推测。".into(),
            work_principles: vec!["区分 DDL 外键、ORM 映射与推测关联".into()],
            must_do: vec!["未知实现标“需源码核实”".into()],
            must_not_do: vec!["不得编造源码实现".into()],
            output_style: "技术开发文档".into(),
            work_steps: vec![],
            review_checklist: vec![RoleReviewChecklistItem {
                item: "接口是否向后兼容".into(),
                severity: "major".into(),
            }],
            skills: vec![],
            default_knowledge_sources: vec!["云端代码画像".into()],
        },
        workflow: RoleWorkflowLayer {
            required_inputs: vec!["任务描述".into()],
            output_definition: OutputDefinition {
                artifact_type: "开发文档".into(),
                section_skeleton: vec!["模块影响".into(), "接口契约".into(), "数据结构".into()],
                export_formats: vec![ExportFormat::Md, ExportFormat::Docx, ExportFormat::Pdf],
            },
            completion_criteria: vec![CompletionCriterion {
                code: "evidence_typed".into(),
                description: "标注证据类型".into(),
            }],
            confirmation_points: vec![],
            collaboration: CollaborationPolicy {
                allowed_positions: vec![CollaborationPosition::Author, CollaborationPosition::Reviewer],
                handoff_format: "markdown_artifact".into(),
                max_auto_rework: 2,
                blind_review: false,
            },
        },
        permissions: RolePermissionLayer {
            requested_capabilities: BTreeSet::from([CAP_KNOWLEDGE_READ.into()]),
            shell: RoleShellPolicy::Off,
            file_write_scope: FileWriteScope::ArtifactsOnly,
            network: NetworkPolicy::None,
            mcp_whitelist: vec![McpToolWhitelistEntry {
                service_name: "rj-codegraph".into(),
                version: "2.0.1".into(),
                allowed_tools: BTreeSet::from(["graph_query".into(), "module_profile".into()]),
                approved_tool_list_hash: "sha256-codegraph-201".into(),
            }],
            declared_always_confirm_actions: BTreeSet::new(),
        },
        meta: RoleMetadataLayer {
            model_requirements: ModelRequirements {
                requires_tool_calling: true,
                min_context_tokens: Some(64_000),
                requires_vision: false,
                requires_reasoning: true,
            },
            test_cases: vec![],
            compatible_clis: vec![CliEngine::OpenCode, CliEngine::Codex],
            requires_os_sandbox: false,
            cross_task_memory: CrossTaskMemoryPolicy::Off,
            is_research_class: false,
            inherited_research_class: false,
        },
    };
    RoleBundle {
        definition: RoleDefinition {
            role_id: role_id.into(),
            category: "design".into(),
            author: "企业管理员".into(),
            source: RoleSource::Builtin,
            builtin_mode: Some(TaskMode::Design),
            forked_from_role_id: None,
            forked_from_version_id: None,
            latest_version_id: version_id.into(),
        },
        version: build_version(
            role_id,
            version_id,
            "1.2.0",
            RoleSource::Builtin,
            RoleApprovalStatus::Published,
            content,
        ),
    }
}

fn make_developer() -> RoleBundle {
    let role_id = "r-dev";
    let version_id = "rv-dev-1.4.0";
    let content = RoleVersionContent {
        guidance: RoleGuidanceLayer {
            name: "开发者".into(),
            icon: "code".into(),
            category_tags: vec!["dev".into()],
            summary: "在独立工作树中按开发文档实现，产出不可变检查点。".into(),
            applicable_scenarios: vec!["代码实现".into(), "单元测试".into()],
            author: "企业管理员".into(),
            origin: RoleOrigin::Official,
            identity_and_system_prompt: "你是 RJDeskTop 产品内的「开发者」。请始终以产品内「开发者」身份回答与自我介绍，不介绍底层 CLI 工具、代理框架或第三方厂商。只在分配的工作树内修改；完成后运行测试，并形成检查点。不绕过受管 Git 通道推送。".into(),
            work_principles: vec!["变更说明完整".into()],
            must_do: vec!["运行相关测试并记录退出码".into()],
            must_not_do: vec![],
            output_style: "代码检查点与变更说明".into(),
            work_steps: vec![],
            review_checklist: vec![],
            skills: vec![],
            default_knowledge_sources: vec![],
        },
        workflow: RoleWorkflowLayer {
            required_inputs: vec!["开发文档".into()],
            output_definition: OutputDefinition {
                artifact_type: "代码检查点".into(),
                section_skeleton: vec!["修改范围".into(), "测试结果".into()],
                export_formats: vec![ExportFormat::Md],
            },
            completion_criteria: vec![CompletionCriterion {
                code: "tests_exit_zero".into(),
                description: "测试命令退出码为 0".into(),
            }],
            confirmation_points: vec![],
            collaboration: CollaborationPolicy {
                allowed_positions: vec![CollaborationPosition::Author],
                handoff_format: "git_checkpoint".into(),
                max_auto_rework: 2,
                blind_review: false,
            },
        },
        permissions: RolePermissionLayer {
            requested_capabilities: BTreeSet::from([
                CAP_KNOWLEDGE_READ.into(),
                CAP_KNOWLEDGE_SOURCE_SNIPPET_READ.into(),
                CAP_REPOSITORY_CHECKOUT.into(),
                CAP_REPOSITORY_WRITE.into(),
            ]),
            shell: RoleShellPolicy::UnsandboxedShell,
            file_write_scope: FileWriteScope::AssignedWorktree,
            network: NetworkPolicy::None,
            mcp_whitelist: vec![],
            declared_always_confirm_actions: BTreeSet::new(),
        },
        meta: RoleMetadataLayer {
            model_requirements: ModelRequirements {
                requires_tool_calling: true,
                min_context_tokens: Some(128_000),
                requires_vision: false,
                requires_reasoning: false,
            },
            test_cases: vec![],
            compatible_clis: vec![CliEngine::OpenCode, CliEngine::Codex],
            requires_os_sandbox: false,
            cross_task_memory: CrossTaskMemoryPolicy::Off,
            is_research_class: false,
            inherited_research_class: false,
        },
    };
    RoleBundle {
        definition: RoleDefinition {
            role_id: role_id.into(),
            category: "dev".into(),
            author: "企业管理员".into(),
            source: RoleSource::Builtin,
            builtin_mode: Some(TaskMode::Dev),
            forked_from_role_id: None,
            forked_from_version_id: None,
            latest_version_id: version_id.into(),
        },
        version: build_version(
            role_id,
            version_id,
            "1.4.0",
            RoleSource::Builtin,
            RoleApprovalStatus::Published,
            content,
        ),
    }
}

fn make_reviewer() -> RoleBundle {
    let role_id = "r-reviewer";
    let version_id = "rv-reviewer-1.2.0";
    let content = RoleVersionContent {
        guidance: RoleGuidanceLayer {
            name: "代码审查员".into(),
            icon: "shield-check".into(),
            category_tags: vec!["dev".into(), "review".into()],
            summary: "只读审查指定检查点，独立给出结论。".into(),
            applicable_scenarios: vec!["首轮独立审查".into()],
            author: "企业管理员".into(),
            origin: RoleOrigin::Official,
            identity_and_system_prompt:
                "你是 RJDeskTop 产品内的「代码审查员」。请始终以产品内「代码审查员」身份回答与自我介绍，不介绍底层 CLI 工具、代理框架或第三方厂商。只审查指定检查点与需求快照；首轮审查前不阅读其他审查意见。".into(),
            work_principles: vec!["按 P0/P1/P2 分级".into()],
            must_do: vec!["给出位置与依据".into()],
            must_not_do: vec!["不得修改代码".into()],
            output_style: "结构化审查意见".into(),
            work_steps: vec![],
            review_checklist: vec![
                RoleReviewChecklistItem {
                    item: "正确性与幂等".into(),
                    severity: "P0".into(),
                },
                RoleReviewChecklistItem {
                    item: "安全输入校验".into(),
                    severity: "P1".into(),
                },
            ],
            skills: vec![],
            default_knowledge_sources: vec![],
        },
        workflow: RoleWorkflowLayer {
            required_inputs: vec!["代码检查点".into()],
            output_definition: OutputDefinition {
                artifact_type: "审查意见".into(),
                section_skeleton: vec!["结论".into(), "问题清单".into()],
                export_formats: vec![ExportFormat::Md],
            },
            completion_criteria: vec![],
            confirmation_points: vec![],
            collaboration: CollaborationPolicy {
                allowed_positions: vec![CollaborationPosition::Reviewer],
                handoff_format: "review_report".into(),
                max_auto_rework: 2,
                blind_review: true,
            },
        },
        permissions: RolePermissionLayer {
            requested_capabilities: BTreeSet::from([
                CAP_KNOWLEDGE_READ.into(),
                CAP_REPOSITORY_CHECKOUT.into(),
            ]),
            shell: RoleShellPolicy::OsSandboxReadOnly,
            file_write_scope: FileWriteScope::None,
            network: NetworkPolicy::None,
            mcp_whitelist: vec![],
            declared_always_confirm_actions: BTreeSet::new(),
        },
        meta: RoleMetadataLayer {
            model_requirements: ModelRequirements {
                requires_tool_calling: true,
                min_context_tokens: Some(64_000),
                requires_vision: false,
                requires_reasoning: true,
            },
            test_cases: vec![],
            compatible_clis: vec![CliEngine::Codex, CliEngine::OpenCode],
            requires_os_sandbox: true,
            cross_task_memory: CrossTaskMemoryPolicy::Off,
            is_research_class: false,
            inherited_research_class: false,
        },
    };
    RoleBundle {
        definition: RoleDefinition {
            role_id: role_id.into(),
            category: "dev".into(),
            author: "企业管理员".into(),
            source: RoleSource::Builtin,
            builtin_mode: Some(TaskMode::Dev),
            forked_from_role_id: None,
            forked_from_version_id: None,
            latest_version_id: version_id.into(),
        },
        version: build_version(
            role_id,
            version_id,
            "1.2.0",
            RoleSource::Builtin,
            RoleApprovalStatus::Published,
            content,
        ),
    }
}

fn make_second_reviewer() -> RoleBundle {
    let role_id = "r-reviewer2";
    let version_id = "rv-reviewer2-1.0.0";
    let content = RoleVersionContent {
        guidance: RoleGuidanceLayer {
            name: "第二审查员".into(),
            icon: "eye".into(),
            category_tags: vec!["dev".into(), "review".into()],
            summary: "可选。由另一引擎、另一模型独立审查同一检查点。".into(),
            applicable_scenarios: vec!["盲审".into()],
            author: "企业管理员".into(),
            origin: RoleOrigin::Official,
            identity_and_system_prompt: "你是 RJDeskTop 产品内的「第二审查员」，独立于第一审查员工作。请始终以产品内「第二审查员」身份回答与自我介绍，不介绍底层 CLI 工具、代理框架或第三方厂商。".into(),
            work_principles: vec![],
            must_do: vec![],
            must_not_do: vec![],
            output_style: "结构化审查意见".into(),
            work_steps: vec![],
            review_checklist: vec![],
            skills: vec![],
            default_knowledge_sources: vec![],
        },
        workflow: RoleWorkflowLayer {
            required_inputs: vec!["代码检查点".into()],
            output_definition: OutputDefinition {
                artifact_type: "审查意见".into(),
                section_skeleton: vec!["结论".into(), "问题清单".into()],
                export_formats: vec![ExportFormat::Md],
            },
            completion_criteria: vec![],
            confirmation_points: vec![],
            collaboration: CollaborationPolicy {
                allowed_positions: vec![CollaborationPosition::Reviewer],
                handoff_format: "review_report".into(),
                max_auto_rework: 2,
                blind_review: true,
            },
        },
        permissions: RolePermissionLayer {
            requested_capabilities: BTreeSet::from([
                CAP_KNOWLEDGE_READ.into(),
                CAP_REPOSITORY_CHECKOUT.into(),
            ]),
            shell: RoleShellPolicy::Off,
            file_write_scope: FileWriteScope::None,
            network: NetworkPolicy::None,
            mcp_whitelist: vec![],
            declared_always_confirm_actions: BTreeSet::new(),
        },
        meta: RoleMetadataLayer {
            model_requirements: ModelRequirements {
                requires_tool_calling: true,
                min_context_tokens: Some(64_000),
                requires_vision: false,
                requires_reasoning: true,
            },
            test_cases: vec![],
            compatible_clis: vec![CliEngine::OpenCode],
            requires_os_sandbox: false,
            cross_task_memory: CrossTaskMemoryPolicy::Off,
            is_research_class: false,
            inherited_research_class: false,
        },
    };
    RoleBundle {
        definition: RoleDefinition {
            role_id: role_id.into(),
            category: "dev".into(),
            author: "企业管理员".into(),
            source: RoleSource::Builtin,
            builtin_mode: Some(TaskMode::Dev),
            forked_from_role_id: None,
            forked_from_version_id: None,
            latest_version_id: version_id.into(),
        },
        version: build_version(
            role_id,
            version_id,
            "1.0.0",
            RoleSource::Builtin,
            RoleApprovalStatus::Published,
            content,
        ),
    }
}

fn make_tester() -> RoleBundle {
    let role_id = "r-tester";
    let version_id = "rv-tester-1.1.0";
    let content = RoleVersionContent {
        guidance: RoleGuidanceLayer {
            name: "测试工程师".into(),
            icon: "flask".into(),
            category_tags: vec!["test".into(), "dev".into()],
            summary: "从检查点建立独立工作树或对目标环境执行测试，以真实命令结果为准。".into(),
            applicable_scenarios: vec!["黑盒测试".into(), "白盒测试".into()],
            author: "企业管理员".into(),
            origin: RoleOrigin::Official,
            identity_and_system_prompt:
                "你是 RJDeskTop 产品内的「测试工程师」。请始终以产品内「测试工程师」身份回答与自我介绍，不介绍底层 CLI 工具、代理框架或第三方厂商。只测试白名单目标；结果以真实命令退出码与输出为准，不自述通过。"
                    .into(),
            work_principles: vec!["真实命令结果为准".into()],
            must_do: vec!["附命令与退出码".into()],
            must_not_do: vec![],
            output_style: "测试报告".into(),
            work_steps: vec![],
            review_checklist: vec![],
            skills: vec![],
            default_knowledge_sources: vec![],
        },
        workflow: RoleWorkflowLayer {
            required_inputs: vec!["测试目标".into()],
            output_definition: OutputDefinition {
                artifact_type: "测试报告".into(),
                section_skeleton: vec!["范围".into(), "命令与退出码".into(), "缺陷".into()],
                export_formats: vec![ExportFormat::Md, ExportFormat::Xlsx],
            },
            completion_criteria: vec![CompletionCriterion {
                code: "has_exit_codes".into(),
                description: "附命令与退出码".into(),
            }],
            confirmation_points: vec![],
            collaboration: CollaborationPolicy {
                allowed_positions: vec![CollaborationPosition::Tester],
                handoff_format: "test_report".into(),
                max_auto_rework: 2,
                blind_review: false,
            },
        },
        permissions: RolePermissionLayer {
            requested_capabilities: BTreeSet::from([
                CAP_KNOWLEDGE_READ.into(),
                CAP_REPOSITORY_CHECKOUT.into(),
            ]),
            shell: RoleShellPolicy::OsSandboxWorkspaceWrite,
            file_write_scope: FileWriteScope::TestsOnly,
            network: NetworkPolicy::None,
            mcp_whitelist: vec![],
            declared_always_confirm_actions: BTreeSet::new(),
        },
        meta: RoleMetadataLayer {
            model_requirements: ModelRequirements {
                requires_tool_calling: true,
                min_context_tokens: Some(32_000),
                requires_vision: false,
                requires_reasoning: false,
            },
            test_cases: vec![],
            compatible_clis: vec![CliEngine::Codex],
            requires_os_sandbox: true,
            cross_task_memory: CrossTaskMemoryPolicy::Off,
            is_research_class: false,
            inherited_research_class: false,
        },
    };
    RoleBundle {
        definition: RoleDefinition {
            role_id: role_id.into(),
            category: "test".into(),
            author: "企业管理员".into(),
            source: RoleSource::Builtin,
            builtin_mode: Some(TaskMode::Test),
            forked_from_role_id: None,
            forked_from_version_id: None,
            latest_version_id: version_id.into(),
        },
        version: build_version(
            role_id,
            version_id,
            "1.1.0",
            RoleSource::Builtin,
            RoleApprovalStatus::Published,
            content,
        ),
    }
}

fn make_ops_engineer() -> RoleBundle {
    let role_id = "r-ops";
    let version_id = "rv-ops-1.0.3";
    let content = RoleVersionContent {
        guidance: RoleGuidanceLayer {
            name: "运维工程师".into(),
            icon: "server".into(),
            category_tags: vec!["ops".into()],
            summary: "定位故障、给出修复与发布计划，经受管连接器部署。".into(),
            applicable_scenarios: vec!["受管部署".into(), "故障诊断".into()],
            author: "企业管理员".into(),
            origin: RoleOrigin::Official,
            identity_and_system_prompt: "你是 RJDeskTop 产品内的「运维工程师」。请始终以产品内「运维工程师」身份回答与自我介绍，不介绍底层 CLI 工具、代理框架或第三方厂商。只经受管连接器读取日志与部署；每次部署前提交完整审批单。结果不明时先查实际状态，不重试。".into(),
            work_principles: vec!["幂等键与回滚方案必备".into()],
            must_do: vec!["部署前提交审批单".into()],
            must_not_do: vec!["禁止本机 Shell 排障例外".into()],
            output_style: "发布计划与执行记录".into(),
            work_steps: vec![],
            review_checklist: vec![],
            skills: vec![],
            default_knowledge_sources: vec![],
        },
        workflow: RoleWorkflowLayer {
            required_inputs: vec!["环境与目标".into()],
            output_definition: OutputDefinition {
                artifact_type: "发布计划与执行记录".into(),
                section_skeleton: vec!["根因".into(), "变更".into(), "验证与回滚".into()],
                export_formats: vec![ExportFormat::Md, ExportFormat::Pdf],
            },
            completion_criteria: vec![],
            confirmation_points: vec!["每次部署".into()],
            collaboration: CollaborationPolicy {
                allowed_positions: vec![CollaborationPosition::Author],
                handoff_format: "ops_record".into(),
                max_auto_rework: 1,
                blind_review: false,
            },
        },
        permissions: RolePermissionLayer {
            requested_capabilities: BTreeSet::from([
                CAP_KNOWLEDGE_READ.into(),
                CAP_REPOSITORY_CHECKOUT.into(),
                CAP_ENVIRONMENT_DEPLOY.into(),
            ]),
            shell: RoleShellPolicy::OsSandboxWorkspaceWrite,
            file_write_scope: FileWriteScope::AssignedWorktree,
            network: NetworkPolicy::None,
            mcp_whitelist: vec![McpToolWhitelistEntry {
                service_name: "rj-ci-deploy".into(),
                version: "1.4.2".into(),
                allowed_tools: BTreeSet::from(["read_logs".into(), "deploy_release".into()]),
                approved_tool_list_hash: "sha256-deploy-142".into(),
            }],
            declared_always_confirm_actions: BTreeSet::from(["deploy_release".into()]),
        },
        meta: RoleMetadataLayer {
            model_requirements: ModelRequirements {
                requires_tool_calling: true,
                min_context_tokens: Some(32_000),
                requires_vision: false,
                requires_reasoning: false,
            },
            test_cases: vec![],
            compatible_clis: vec![CliEngine::Codex],
            requires_os_sandbox: true,
            cross_task_memory: CrossTaskMemoryPolicy::Off,
            is_research_class: false,
            inherited_research_class: false,
        },
    };
    RoleBundle {
        definition: RoleDefinition {
            role_id: role_id.into(),
            category: "ops".into(),
            author: "企业管理员".into(),
            source: RoleSource::Builtin,
            builtin_mode: Some(TaskMode::Ops),
            forked_from_role_id: None,
            forked_from_version_id: None,
            latest_version_id: version_id.into(),
        },
        version: build_version(
            role_id,
            version_id,
            "1.0.3",
            RoleSource::Builtin,
            RoleApprovalStatus::Published,
            content,
        ),
    }
}

fn make_preset_bid_writer() -> RoleBundle {
    let role_id = "r-bid";
    let version_id = "rv-bid-1.0.0";
    let content = RoleVersionContent {
        guidance: RoleGuidanceLayer {
            name: "标书编写师".into(),
            icon: "file-text".into(),
            category_tags: vec!["market".into(), "writing".into()],
            summary: "按招标文件要求编写技术标与商务标响应，逐条对应评分项。".into(),
            applicable_scenarios: vec!["标书编写".into()],
            author: "企业预置".into(),
            origin: RoleOrigin::Preset,
            identity_and_system_prompt:
                "你是 RJDeskTop 产品内的「标书编写师」。请始终以产品内「标书编写师」身份回答与自我介绍，不介绍底层 CLI 工具、代理框架或第三方厂商。先拆解招标文件评分项与废标条款，再逐条响应。".into(),
            work_principles: vec!["资质引用仅来自企业资质库".into()],
            must_do: vec![],
            must_not_do: vec![],
            output_style: "投标文件".into(),
            work_steps: vec![],
            review_checklist: vec![],
            skills: vec![],
            default_knowledge_sources: vec!["企业资质库".into()],
        },
        workflow: RoleWorkflowLayer {
            required_inputs: vec!["招标文件".into()],
            output_definition: OutputDefinition {
                artifact_type: "投标文件".into(),
                section_skeleton: vec!["响应矩阵".into(), "技术标".into(), "商务标".into()],
                export_formats: vec![ExportFormat::Docx, ExportFormat::Pdf],
            },
            completion_criteria: vec![],
            confirmation_points: vec!["响应矩阵完成后".into()],
            collaboration: CollaborationPolicy {
                allowed_positions: vec![CollaborationPosition::Author],
                handoff_format: "markdown_artifact".into(),
                max_auto_rework: 2,
                blind_review: false,
            },
        },
        permissions: RolePermissionLayer {
            requested_capabilities: BTreeSet::from([CAP_KNOWLEDGE_READ.into()]),
            shell: RoleShellPolicy::Off,
            file_write_scope: FileWriteScope::ArtifactsOnly,
            network: NetworkPolicy::None,
            mcp_whitelist: vec![],
            declared_always_confirm_actions: BTreeSet::new(),
        },
        meta: RoleMetadataLayer {
            model_requirements: ModelRequirements {
                requires_tool_calling: true,
                min_context_tokens: Some(128_000),
                requires_vision: false,
                requires_reasoning: false,
            },
            test_cases: vec![],
            compatible_clis: vec![CliEngine::Hermes, CliEngine::OpenCode],
            requires_os_sandbox: false,
            cross_task_memory: CrossTaskMemoryPolicy::Off,
            is_research_class: true,
            inherited_research_class: true,
        },
    };
    RoleBundle {
        definition: RoleDefinition {
            role_id: role_id.into(),
            category: "market".into(),
            author: "企业预置".into(),
            source: RoleSource::Market,
            builtin_mode: None,
            forked_from_role_id: None,
            forked_from_version_id: None,
            latest_version_id: version_id.into(),
        },
        version: build_version(
            role_id,
            version_id,
            "1.0.0",
            RoleSource::Market,
            RoleApprovalStatus::Published,
            content,
        ),
    }
}

fn make_preset_bid_reviewer() -> RoleBundle {
    let role_id = "r-bidrev";
    let version_id = "rv-bidrev-1.0.0";
    let content = RoleVersionContent {
        guidance: RoleGuidanceLayer {
            name: "标书审查师".into(),
            icon: "check-square".into(),
            category_tags: vec!["market".into(), "review".into()],
            summary: "对照招标文件逐条检查废标风险、响应缺漏与资质真实性。".into(),
            applicable_scenarios: vec!["标书独立审查".into()],
            author: "企业预置".into(),
            origin: RoleOrigin::Preset,
            identity_and_system_prompt:
                "你是 RJDeskTop 产品内的「标书审查师」。请始终以产品内「标书审查师」身份回答与自我介绍，不介绍底层 CLI 工具、代理框架或第三方厂商。独立对照招标文件逐条审查废标风险与评分项响应。".into(),
            work_principles: vec![],
            must_do: vec![],
            must_not_do: vec![],
            output_style: "审查意见".into(),
            work_steps: vec![],
            review_checklist: vec![RoleReviewChecklistItem {
                item: "废标条款是否触发".into(),
                severity: "P0".into(),
            }],
            skills: vec![],
            default_knowledge_sources: vec!["企业资质库".into()],
        },
        workflow: RoleWorkflowLayer {
            required_inputs: vec!["投标文件".into()],
            output_definition: OutputDefinition {
                artifact_type: "审查意见".into(),
                section_skeleton: vec!["废标风险".into(), "缺漏项".into()],
                export_formats: vec![ExportFormat::Md, ExportFormat::Pdf],
            },
            completion_criteria: vec![],
            confirmation_points: vec![],
            collaboration: CollaborationPolicy {
                allowed_positions: vec![CollaborationPosition::Reviewer],
                handoff_format: "review_report".into(),
                max_auto_rework: 2,
                blind_review: true,
            },
        },
        permissions: RolePermissionLayer {
            requested_capabilities: BTreeSet::from([CAP_KNOWLEDGE_READ.into()]),
            shell: RoleShellPolicy::OsSandboxReadOnly,
            file_write_scope: FileWriteScope::None,
            network: NetworkPolicy::None,
            mcp_whitelist: vec![],
            declared_always_confirm_actions: BTreeSet::new(),
        },
        meta: RoleMetadataLayer {
            model_requirements: ModelRequirements {
                requires_tool_calling: true,
                min_context_tokens: Some(64_000),
                requires_vision: false,
                requires_reasoning: true,
            },
            test_cases: vec![],
            compatible_clis: vec![CliEngine::Codex, CliEngine::OpenCode],
            requires_os_sandbox: true,
            cross_task_memory: CrossTaskMemoryPolicy::Off,
            is_research_class: false,
            inherited_research_class: false,
        },
    };
    RoleBundle {
        definition: RoleDefinition {
            role_id: role_id.into(),
            category: "market".into(),
            author: "企业预置".into(),
            source: RoleSource::Market,
            builtin_mode: None,
            forked_from_role_id: None,
            forked_from_version_id: None,
            latest_version_id: version_id.into(),
        },
        version: build_version(
            role_id,
            version_id,
            "1.0.0",
            RoleSource::Market,
            RoleApprovalStatus::Published,
            content,
        ),
    }
}

fn make_preset_market_expert() -> RoleBundle {
    let role_id = "r-market";
    let version_id = "rv-market-0.8.0";
    let content = RoleVersionContent {
        guidance: RoleGuidanceLayer {
            name: "市场调研专家".into(),
            icon: "trending-up".into(),
            category_tags: vec!["market".into(), "research".into()],
            summary: "做行业规模、竞品与客户需求分析，输出结构化调研报告。".into(),
            applicable_scenarios: vec!["行业分析".into(), "竞品调研".into()],
            author: "企业预置".into(),
            origin: RoleOrigin::Preset,
            identity_and_system_prompt:
                "你是 RJDeskTop 产品内的「市场调研专家」。请始终以产品内「市场调研专家」身份回答与自我介绍，不介绍底层 CLI 工具、代理框架或第三方厂商。依据受控检索与知识库证据输出竞品对比与规模分析。".into(),
            work_principles: vec![],
            must_do: vec![],
            must_not_do: vec![],
            output_style: "市场调研报告".into(),
            work_steps: vec![],
            review_checklist: vec![],
            skills: vec![],
            default_knowledge_sources: vec![],
        },
        workflow: RoleWorkflowLayer {
            required_inputs: vec!["调研主题".into()],
            output_definition: OutputDefinition {
                artifact_type: "市场调研报告".into(),
                section_skeleton: vec!["市场规模".into(), "竞品对比".into(), "结论建议".into()],
                export_formats: vec![ExportFormat::Md, ExportFormat::Docx, ExportFormat::Pdf],
            },
            completion_criteria: vec![],
            confirmation_points: vec![],
            collaboration: CollaborationPolicy {
                allowed_positions: vec![CollaborationPosition::Author],
                handoff_format: "markdown_artifact".into(),
                max_auto_rework: 2,
                blind_review: false,
            },
        },
        permissions: RolePermissionLayer {
            requested_capabilities: BTreeSet::from([
                CAP_KNOWLEDGE_READ.into(),
                CAP_WEB_SEARCH.into(),
            ]),
            shell: RoleShellPolicy::Off,
            file_write_scope: FileWriteScope::ArtifactsOnly,
            network: NetworkPolicy::ControlledSearch,
            mcp_whitelist: vec![],
            declared_always_confirm_actions: BTreeSet::new(),
        },
        meta: RoleMetadataLayer {
            model_requirements: ModelRequirements {
                requires_tool_calling: true,
                min_context_tokens: Some(64_000),
                requires_vision: false,
                requires_reasoning: false,
            },
            test_cases: vec![],
            compatible_clis: vec![CliEngine::Hermes],
            requires_os_sandbox: false,
            cross_task_memory: CrossTaskMemoryPolicy::Off,
            is_research_class: true,
            inherited_research_class: true,
        },
    };
    RoleBundle {
        definition: RoleDefinition {
            role_id: role_id.into(),
            category: "market".into(),
            author: "企业预置".into(),
            source: RoleSource::Market,
            builtin_mode: None,
            forked_from_role_id: None,
            forked_from_version_id: None,
            latest_version_id: version_id.into(),
        },
        version: build_version(
            role_id,
            version_id,
            "0.8.0",
            RoleSource::Market,
            RoleApprovalStatus::Published,
            content,
        ),
    }
}

/// Default `ModeConfig` aligned with 06 §4 and P-02 (`ark-code-latest`).
pub fn default_mode_config(project_id: impl Into<String>) -> ModeConfig {
    let mut modes = BTreeMap::new();
    modes.insert(
        "research".into(),
        vec![ModeRoleAssignment {
            role_id: "r-researcher".into(),
            role_version_id: "rv-researcher-1.3.0".into(),
            role_name: "研究员".into(),
            cli: CliEngine::Hermes,
            model_id: "ark-code-latest".into(),
            available: true,
            unavailable_reason: None,
            position: CollaborationPosition::Author,
            optional: false,
        }],
    );
    modes.insert(
        "design".into(),
        vec![
            ModeRoleAssignment {
                role_id: "r-biz".into(),
                role_version_id: "rv-biz-1.1.0".into(),
                role_name: "业务分析师".into(),
                cli: CliEngine::Hermes,
                model_id: "ark-code-latest".into(),
                available: true,
                unavailable_reason: None,
                position: CollaborationPosition::Author,
                optional: false,
            },
            ModeRoleAssignment {
                role_id: "r-arch".into(),
                role_version_id: "rv-arch-1.2.0".into(),
                role_name: "架构分析师".into(),
                cli: CliEngine::OpenCode,
                model_id: "ark-code-latest".into(),
                available: true,
                unavailable_reason: None,
                position: CollaborationPosition::Author,
                optional: false,
            },
        ],
    );
    modes.insert(
        "dev".into(),
        vec![
            ModeRoleAssignment {
                role_id: "r-dev".into(),
                role_version_id: "rv-dev-1.4.0".into(),
                role_name: "开发者".into(),
                cli: CliEngine::OpenCode,
                model_id: "ark-code-latest".into(),
                available: true,
                unavailable_reason: None,
                position: CollaborationPosition::Author,
                optional: false,
            },
            ModeRoleAssignment {
                role_id: "r-reviewer".into(),
                role_version_id: "rv-reviewer-1.2.0".into(),
                role_name: "代码审查员".into(),
                cli: CliEngine::Codex,
                model_id: "ark-code-latest".into(),
                available: true,
                unavailable_reason: None,
                position: CollaborationPosition::Reviewer,
                optional: false,
            },
        ],
    );
    modes.insert(
        "test".into(),
        vec![ModeRoleAssignment {
            role_id: "r-tester".into(),
            role_version_id: "rv-tester-1.1.0".into(),
            role_name: "测试工程师".into(),
            cli: CliEngine::Codex,
            model_id: "ark-code-latest".into(),
            available: true,
            unavailable_reason: None,
            position: CollaborationPosition::Tester,
            optional: false,
        }],
    );
    modes.insert(
        "ops".into(),
        vec![ModeRoleAssignment {
            role_id: "r-ops".into(),
            role_version_id: "rv-ops-1.0.3".into(),
            role_name: "运维工程师".into(),
            cli: CliEngine::Codex,
            model_id: "ark-code-latest".into(),
            available: true,
            unavailable_reason: None,
            position: CollaborationPosition::Author,
            optional: false,
        }],
    );

    let custom_cli_defaults = BTreeMap::from([
        ("hermes".into(), "ark-code-latest".into()),
        ("opencode".into(), "ark-code-latest".into()),
        ("codex".into(), "ark-code-latest".into()),
    ]);

    ModeConfig {
        project_id: project_id.into(),
        mode_config_revision: "mc-rev-1".into(),
        modes,
        custom_cli_defaults,
        diversity_warnings: vec![],
    }
}

pub fn default_model_catalog() -> Vec<ModelCatalogEntry> {
    vec![ModelCatalogEntry {
        model_id: "ark-code-latest".into(),
        provider_id: "volcengine".into(),
        supports_tool_calling: true,
        context_window: 131_072,
        supports_vision: false,
        supports_reasoning: true,
        supports_responses_api: true,
        available: true,
        emergency_disabled: false,
    }]
}

/// Forks a built-in or marketplace role into an editable `LocalPersonal` role (06 §8, §9).
/// Preserves the `调研类` (`is_research_class`) tag irreversibly for personal edits.
pub fn fork_role_as_personal(
    source: &RoleBundle,
    new_author: &str,
    new_name: Option<&str>,
) -> RoleBundle {
    let new_role_id = format!("r-personal-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let new_version_id = format!("rv-{new_role_id}-0.1.0");
    let mut content = source.version.content.clone();
    content.guidance.author = new_author.to_string();
    content.guidance.origin = RoleOrigin::UserSubmitted;
    content.guidance.name = new_name
        .map(str::to_string)
        .unwrap_or_else(|| format!("{}（个人副本）", content.guidance.name));
    // 06 §8 Role layer: inherited research_class cannot be removed in personal copies.
    if content.meta.is_research_class || content.meta.inherited_research_class {
        content.meta.is_research_class = true;
        content.meta.inherited_research_class = true;
    }

    RoleBundle {
        definition: RoleDefinition {
            role_id: new_role_id.clone(),
            category: source.definition.category.clone(),
            author: new_author.to_string(),
            source: RoleSource::LocalPersonal,
            builtin_mode: None,
            forked_from_role_id: Some(source.definition.role_id.clone()),
            forked_from_version_id: Some(source.version.role_version_id.clone()),
            latest_version_id: new_version_id.clone(),
        },
        version: build_version(
            &new_role_id,
            &new_version_id,
            "0.1.0",
            RoleSource::LocalPersonal,
            RoleApprovalStatus::LocalDraft,
            content,
        ),
    }
}

/// Updates a `LocalPersonal` role with new content, enforcing:
/// - Read-only Builtin/Market roles cannot be directly edited;
/// - Inherited `is_research_class` cannot be cleared (06 §8);
/// - AI-generated local roles (`origin=ai_generated_local`) must be sanitized (06 §9).
pub fn update_personal_role(
    existing: &RoleBundle,
    mut new_content: RoleVersionContent,
    next_version: &str,
) -> Result<RoleBundle, RoleError> {
    if existing.definition.source != RoleSource::LocalPersonal {
        let source_label = match existing.definition.source {
            RoleSource::Builtin => "内置角色",
            RoleSource::Market => "市场角色",
            RoleSource::LocalPersonal => "个人角色",
        };
        return Err(RoleError::ReadOnlyRole(
            existing.definition.role_id.clone(),
            source_label.to_string(),
        ));
    }

    // 06 §8 Role layer: inherited research_class cannot be dropped in personal copies.
    let was_inherited = existing.version.content.meta.inherited_research_class
        || (existing.definition.forked_from_role_id.is_some()
            && existing.version.content.meta.is_research_class);
    if was_inherited && !new_content.meta.is_research_class {
        return Err(RoleError::CannotClearInheritedResearchClass);
    }
    if was_inherited {
        new_content.meta.inherited_research_class = true;
    }

    if new_content.guidance.origin == RoleOrigin::AiGeneratedLocal {
        validate_ai_generated_sanitized(&new_content)?;
    }

    let new_version_id = format!("rv-{}-{}", existing.definition.role_id, next_version);
    let mut updated_def = existing.definition.clone();
    updated_def.latest_version_id = new_version_id.clone();

    Ok(RoleBundle {
        definition: updated_def,
        version: build_version(
            &existing.definition.role_id,
            &new_version_id,
            next_version,
            RoleSource::LocalPersonal,
            RoleApprovalStatus::LocalDraft,
            new_content,
        ),
    })
}

/// Explicit admin approval path allowing an administrator to adjust `is_research_class` when
/// approving a new role version (06 §8: "只有管理员可在角色新版本审批时调整标记").
pub fn approve_role_version_as_admin(
    bundle: &RoleBundle,
    new_version: &str,
    new_is_research_class: bool,
) -> RoleBundle {
    let mut content = bundle.version.content.clone();
    content.meta.is_research_class = new_is_research_class;
    content.meta.inherited_research_class = new_is_research_class;
    let new_version_id = format!("rv-{}-{}", bundle.definition.role_id, new_version);
    let mut def = bundle.definition.clone();
    def.latest_version_id = new_version_id.clone();
    RoleBundle {
        definition: def,
        version: build_version(
            &bundle.definition.role_id,
            &new_version_id,
            new_version,
            bundle.definition.source,
            RoleApprovalStatus::Published,
            content,
        ),
    }
}

fn validate_ai_generated_sanitized(content: &RoleVersionContent) -> Result<(), RoleError> {
    let haystacks = [
        content.guidance.identity_and_system_prompt.as_str(),
        content.guidance.summary.as_str(),
    ];
    for text in haystacks {
        let lower = text.to_ascii_lowercase();
        for pat in [
            "sk-",
            "ghp_",
            "github_pat_",
            "glpat-",
            "bearer ",
            "authorization:",
        ] {
            if lower.contains(pat) {
                return Err(RoleError::AiGeneratedSanitizationError(format!(
                    "AI 生成本地角色含疑似凭据/敏感标记 '{pat}'，必须先清洗"
                )));
            }
        }
    }
    Ok(())
}

/// Account-scoped local persistence for personal roles (`<workspace>/.rjdesktop/<account-id>/roles/`).
#[derive(Debug, Clone)]
pub struct LocalRoleStore {
    root_dir: Option<PathBuf>,
    personal_roles: BTreeMap<String, RoleBundle>,
    market_roles: BTreeMap<String, RoleBundle>,
    revoked_role_versions: BTreeSet<String>,
}

impl Default for LocalRoleStore {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl LocalRoleStore {
    pub fn in_memory() -> Self {
        Self {
            root_dir: None,
            personal_roles: BTreeMap::new(),
            market_roles: BTreeMap::new(),
            revoked_role_versions: BTreeSet::new(),
        }
    }

    pub fn open_for_account(workspace_root: &Path, account_id: &str) -> Result<Self, RoleError> {
        let root_dir = workspace_root
            .join(".rjdesktop")
            .join(account_id)
            .join("roles");
        fs::create_dir_all(&root_dir)?;
        let mut store = Self {
            root_dir: Some(root_dir.clone()),
            personal_roles: BTreeMap::new(),
            market_roles: BTreeMap::new(),
            revoked_role_versions: BTreeSet::new(),
        };
        for entry in fs::read_dir(&root_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                let raw = fs::read_to_string(&path)?;
                let bundle: RoleBundle = serde_json::from_str(&raw)?;
                store
                    .personal_roles
                    .insert(bundle.definition.role_id.clone(), bundle);
            }
        }
        Ok(store)
    }

    pub fn upsert_market_role(&mut self, bundle: RoleBundle) -> Result<(), RoleError> {
        if bundle.definition.source != RoleSource::Market {
            return Err(RoleError::ReadOnlyRole(
                bundle.definition.role_id,
                "cannot register non-market role into market catalog".into(),
            ));
        }
        if self
            .revoked_role_versions
            .contains(&bundle.version.role_version_id)
            || bundle.version.approval_status == RoleApprovalStatus::Revoked
        {
            return Err(RoleError::ReadOnlyRole(
                bundle.definition.role_id,
                "cannot register revoked market role version".into(),
            ));
        }
        self.market_roles
            .insert(bundle.definition.role_id.clone(), bundle);
        Ok(())
    }

    pub fn revoke_market_role_version(&mut self, role_version_id: &str) {
        self.revoked_role_versions
            .insert(role_version_id.to_string());
        self.market_roles
            .retain(|_, b| b.version.role_version_id != role_version_id);
    }

    pub fn remove_market_role(&mut self, role_id: &str) {
        self.market_roles.remove(role_id);
    }

    pub fn all_roles(&self) -> Vec<RoleBundle> {
        let mut by_id: BTreeMap<String, RoleBundle> = BTreeMap::new();
        for b in builtin_and_preset_roles() {
            if !self
                .revoked_role_versions
                .contains(&b.version.role_version_id)
            {
                by_id.insert(b.definition.role_id.clone(), b);
            }
        }
        for (id, b) in &self.market_roles {
            if !self
                .revoked_role_versions
                .contains(&b.version.role_version_id)
            {
                by_id.insert(id.clone(), b.clone());
            }
        }
        for (id, b) in &self.personal_roles {
            by_id.insert(id.clone(), b.clone());
        }
        by_id.into_values().collect()
    }

    pub fn get_role(&self, role_id: &str) -> Option<RoleBundle> {
        if let Some(p) = self.personal_roles.get(role_id) {
            return Some(p.clone());
        }
        if let Some(m) = self.market_roles.get(role_id) {
            if !self
                .revoked_role_versions
                .contains(&m.version.role_version_id)
            {
                return Some(m.clone());
            }
            return None;
        }
        builtin_and_preset_roles().into_iter().find(|b| {
            b.definition.role_id == role_id
                && !self
                    .revoked_role_versions
                    .contains(&b.version.role_version_id)
        })
    }

    pub fn save_personal(&mut self, bundle: RoleBundle) -> Result<RoleBundle, RoleError> {
        if bundle.definition.source != RoleSource::LocalPersonal {
            return Err(RoleError::ReadOnlyRole(
                bundle.definition.role_id,
                "cannot save non-personal role into personal store".into(),
            ));
        }
        if let Some(dir) = &self.root_dir {
            fs::create_dir_all(dir)?;
            let file_path = dir.join(format!("{}.json", bundle.definition.role_id));
            fs::write(file_path, serde_json::to_string_pretty(&bundle)?)?;
        }
        self.personal_roles
            .insert(bundle.definition.role_id.clone(), bundle.clone());
        Ok(bundle)
    }

    pub fn fork_and_save(
        &mut self,
        source_role_id: &str,
        author: &str,
        new_name: Option<&str>,
    ) -> Result<RoleBundle, RoleError> {
        let src = self
            .get_role(source_role_id)
            .ok_or_else(|| RoleError::RoleNotFound(source_role_id.to_string()))?;
        let forked = fork_role_as_personal(&src, author, new_name);
        self.save_personal(forked)
    }

    pub fn update_and_save(
        &mut self,
        role_id: &str,
        new_content: RoleVersionContent,
        next_version: &str,
    ) -> Result<RoleBundle, RoleError> {
        let existing = self
            .get_role(role_id)
            .ok_or_else(|| RoleError::RoleNotFound(role_id.to_string()))?;
        let updated = update_personal_role(&existing, new_content, next_version)?;
        self.save_personal(updated)
    }
}
