use std::collections::{BTreeMap, BTreeSet};

use rj_agent_adapter::CliEngine;
use serde::{Deserialize, Serialize};

use crate::capability::compute_effective_capabilities;
use crate::error::RoleError;
use crate::mode_config::validate_model_for_role_and_cli;
use crate::types::{
    canonical_sha256, CliPlatformCapabilities, CollaborationPosition, EffectiveRoleCapabilities,
    FileWriteScope, ModeConfig, ModelCatalogEntry, ProjectCapabilityContext, RoleApprovalStatus,
    RoleBundle, RoleShellPolicy, RoleSource, TaskMode, CAP_ENVIRONMENT_DEPLOY,
    CAP_REPOSITORY_WRITE,
};

/// System hard upper bound for automatic rework per cycle in custom orchestration (06 §7.2, 01 §4).
pub const SYSTEM_HARD_MAX_REWORK: u32 = 2;

/// Participant entry in a custom orchestration plan (D15, D17, 06 §7.1).
/// Only Market, LocalPersonal, or forked personal copies of Builtin roles are allowed.
/// `model_id` is always derived from `ModeConfig.custom_cli_defaults[cli]` (D17).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomParticipantSpec {
    pub participant_id: String,
    pub role_id: String,
    pub role_version_id: String,
    #[serde(default)]
    pub role_name: String,
    pub role_source: RoleSource,
    pub cli: CliEngine,
    pub model_id: String,
    #[serde(default = "default_author_position")]
    pub position: CollaborationPosition,
    #[serde(default)]
    pub is_research_class: bool,
}

fn default_author_position() -> CollaborationPosition {
    CollaborationPosition::Author
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomParallelBranch {
    pub branch_id: String,
    pub participant_id: String,
    pub instruction: String,
}

/// First-edition form-based orchestration node types (06 §7.1):
/// RoleStep, ParallelGroup, Review (A reviews B, optional blind review), UserConfirm.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CustomWorkflowNode {
    RoleStep {
        node_id: String,
        title: String,
        participant_id: String,
        #[serde(default)]
        instruction: String,
    },
    ParallelGroup {
        node_id: String,
        title: String,
        branches: Vec<CustomParallelBranch>,
    },
    Review {
        node_id: String,
        title: String,
        author_node_id: String,
        reviewer_participant_id: String,
        #[serde(default = "default_true")]
        blind_review: bool,
        #[serde(default)]
        checklist: Vec<String>,
    },
    UserConfirm {
        node_id: String,
        title: String,
        #[serde(default)]
        prompt: String,
        #[serde(default = "default_true")]
        required_decision: bool,
    },
}

fn default_true() -> bool {
    true
}

impl CustomWorkflowNode {
    pub fn node_id(&self) -> &str {
        match self {
            Self::RoleStep { node_id, .. }
            | Self::ParallelGroup { node_id, .. }
            | Self::Review { node_id, .. }
            | Self::UserConfirm { node_id, .. } => node_id,
        }
    }

    pub fn title(&self) -> &str {
        match self {
            Self::RoleStep { title, .. }
            | Self::ParallelGroup { title, .. }
            | Self::Review { title, .. }
            | Self::UserConfirm { title, .. } => title,
        }
    }
}

/// Role reference stored inside a WorkflowTemplateVersion (06 §7.3: ID + version only, NO embedded role body).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkflowTemplateRoleRef {
    pub participant_id: String,
    pub role_id: String,
    pub role_version_id: String,
    pub preferred_cli: CliEngine,
    pub position: CollaborationPosition,
}

/// Immutable workflow template version (06 §7.3, §9).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkflowTemplateVersion {
    pub template_id: String,
    pub template_version_id: String,
    pub version: String,
    pub name: String,
    pub description: String,
    pub approval_status: RoleApprovalStatus,
    pub role_refs: Vec<WorkflowTemplateRoleRef>,
    pub nodes: Vec<CustomWorkflowNode>,
    pub default_max_auto_rework: u32,
    pub template_hash: String,
}

/// Complete form-based orchestration plan stored on a custom task session (06 §7).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomOrchestrationPlan {
    #[serde(default)]
    pub workflow_template_id: Option<String>,
    #[serde(default)]
    pub workflow_template_version_id: Option<String>,
    #[serde(default)]
    pub participants: Vec<CustomParticipantSpec>,
    #[serde(default)]
    pub nodes: Vec<CustomWorkflowNode>,
    #[serde(default = "default_hard_rework")]
    pub orchestration_max_auto_rework: u32,
    #[serde(default = "default_hard_rework")]
    pub role_min_auto_rework: u32,
    #[serde(default = "default_hard_rework")]
    pub effective_max_auto_rework: u32,
    #[serde(default = "default_hard_rework")]
    pub system_hard_max_rework: u32,
}

fn default_hard_rework() -> u32 {
    SYSTEM_HARD_MAX_REWORK
}

impl Default for CustomOrchestrationPlan {
    fn default() -> Self {
        Self {
            workflow_template_id: None,
            workflow_template_version_id: None,
            participants: Vec::new(),
            nodes: Vec::new(),
            orchestration_max_auto_rework: SYSTEM_HARD_MAX_REWORK,
            role_min_auto_rework: SYSTEM_HARD_MAX_REWORK,
            effective_max_auto_rework: SYSTEM_HARD_MAX_REWORK,
            system_hard_max_rework: SYSTEM_HARD_MAX_REWORK,
        }
    }
}

/// Result of validating a custom orchestration plan against 06 §7, §8, and A16.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomPlanValidationResult {
    pub valid: bool,
    pub blocking_errors: Vec<String>,
    pub warnings: Vec<String>,
    pub same_model_notices: Vec<String>,
    pub role_min_auto_rework: u32,
    pub orchestration_max_auto_rework: u32,
    pub system_hard_max_rework: u32,
    pub effective_max_auto_rework: u32,
    pub participant_capabilities: Vec<EffectiveRoleCapabilities>,
    pub no_source_enforced: bool,
}

pub fn cli_key(cli: CliEngine) -> &'static str {
    match cli {
        CliEngine::Codex => "codex",
        CliEngine::OpenCode => "opencode",
        CliEngine::Hermes => "hermes",
    }
}

/// Resolves the administrator-configured model for a CLI in Custom mode (`custom_cli_defaults[cli]`, D17).
pub fn resolve_custom_cli_default_model(mode_config: &ModeConfig, cli: CliEngine) -> String {
    mode_config
        .custom_cli_defaults
        .get(cli_key(cli))
        .cloned()
        .unwrap_or_else(|| "ark-code-latest".to_string())
}

/// Computes `effective_max_auto_rework = min(role_min, orchestration_max, SYSTEM_HARD_MAX_REWORK)` (06 §7.2).
pub fn compute_effective_rework_cap(
    participants: &[CustomParticipantSpec],
    roles_by_id: &BTreeMap<String, RoleBundle>,
    orchestration_max_auto_rework: u32,
) -> (u32, u32, u32) {
    let role_min = participants
        .iter()
        .filter_map(|p| roles_by_id.get(&p.role_id))
        .map(|r| r.version.content.workflow.collaboration.max_auto_rework)
        .min()
        .unwrap_or(SYSTEM_HARD_MAX_REWORK);
    let effective = role_min
        .min(orchestration_max_auto_rework)
        .min(SYSTEM_HARD_MAX_REWORK);
    (role_min, SYSTEM_HARD_MAX_REWORK, effective)
}

/// Builtin / preset immutable workflow templates referencing market roles by ID + version only (06 §7.3).
pub fn builtin_workflow_templates() -> Vec<WorkflowTemplateVersion> {
    let t1_refs = vec![
        WorkflowTemplateRoleRef {
            participant_id: "p-bid-writer".into(),
            role_id: "r-bid".into(),
            role_version_id: "rv-bid-1.0.0".into(),
            preferred_cli: CliEngine::Hermes,
            position: CollaborationPosition::Author,
        },
        WorkflowTemplateRoleRef {
            participant_id: "p-bid-reviewer".into(),
            role_id: "r-bidrev".into(),
            role_version_id: "rv-bidrev-1.0.0".into(),
            preferred_cli: CliEngine::Codex,
            position: CollaborationPosition::Reviewer,
        },
    ];
    let t1_nodes = vec![
        CustomWorkflowNode::RoleStep {
            node_id: "node-write".into(),
            title: "标书编写师起草投标响应".into(),
            participant_id: "p-bid-writer".into(),
            instruction: "拆解招标评分项与废标条款，输出带引用矩阵的技术与商务响应草稿。".into(),
        },
        CustomWorkflowNode::Review {
            node_id: "node-review".into(),
            title: "标书审查师独立盲审".into(),
            author_node_id: "node-write".into(),
            reviewer_participant_id: "p-bid-reviewer".into(),
            blind_review: true,
            checklist: vec![
                "逐条核对废标条款是否触发".into(),
                "核对资质与项目业绩引用真实性".into(),
            ],
        },
        CustomWorkflowNode::UserConfirm {
            node_id: "node-confirm".into(),
            title: "用户最终裁决与确认交付".into(),
            prompt: "审阅标书响应草稿与独立审查意见，确认接受交付或退回修订。".into(),
            required_decision: true,
        },
    ];
    let t1_hash = canonical_sha256(&(&t1_refs, &t1_nodes, 2u32));

    let t2_refs = vec![
        WorkflowTemplateRoleRef {
            participant_id: "p-market-expert".into(),
            role_id: "r-market".into(),
            role_version_id: "rv-market-0.8.0".into(),
            preferred_cli: CliEngine::Hermes,
            position: CollaborationPosition::Author,
        },
        WorkflowTemplateRoleRef {
            participant_id: "p-tech-responder".into(),
            role_id: "r-bid".into(),
            role_version_id: "rv-bid-1.0.0".into(),
            preferred_cli: CliEngine::OpenCode,
            position: CollaborationPosition::Author,
        },
    ];
    let t2_nodes = vec![
        CustomWorkflowNode::ParallelGroup {
            node_id: "node-parallel".into(),
            title: "市场分析与技术方案并行撰写".into(),
            branches: vec![
                CustomParallelBranch {
                    branch_id: "b-market".into(),
                    participant_id: "p-market-expert".into(),
                    instruction: "输出行业规模、竞品矩阵与客户需求分析。".into(),
                },
                CustomParallelBranch {
                    branch_id: "b-tech".into(),
                    participant_id: "p-tech-responder".into(),
                    instruction: "输出技术规格响应与实施交付框架。".into(),
                },
            ],
        },
        CustomWorkflowNode::UserConfirm {
            node_id: "node-confirm-parallel".into(),
            title: "并行成果汇总与用户确认".into(),
            prompt: "核对两条并行分支的证据与交付物，确认采纳或指定调整方向。".into(),
            required_decision: true,
        },
    ];
    let t2_hash = canonical_sha256(&(&t2_refs, &t2_nodes, 1u32));

    vec![
        WorkflowTemplateVersion {
            template_id: "wt-bid-mutual-review".into(),
            template_version_id: "wtv-bid-mutual-review-1.0.0".into(),
            version: "1.0.0".into(),
            name: "标书编写 + 独立审查互审交付".into(),
            description: "标书编写师（Hermes）起草响应，标书审查师（Codex 只读沙箱）独立盲审，最后由用户裁决。".into(),
            approval_status: RoleApprovalStatus::Published,
            role_refs: t1_refs,
            nodes: t1_nodes,
            default_max_auto_rework: 2,
            template_hash: t1_hash,
        },
        WorkflowTemplateVersion {
            template_id: "wt-market-parallel-synth".into(),
            template_version_id: "wtv-market-parallel-synth-1.0.0".into(),
            version: "1.0.0".into(),
            name: "市场调研 + 响应并行分析模板".into(),
            description: "市场调研专家（Hermes）与技术响应（OpenCode）并行输出，汇总交用户确认。".into(),
            approval_status: RoleApprovalStatus::Published,
            role_refs: t2_refs,
            nodes: t2_nodes,
            default_max_auto_rework: 1,
            template_hash: t2_hash,
        },
    ]
}

/// Instantiates a `WorkflowTemplateVersion` into a concrete `CustomOrchestrationPlan` by resolving
/// role references against `roles_by_id` and binding models from `mode_config.custom_cli_defaults`.
pub fn instantiate_template_to_plan(
    template: &WorkflowTemplateVersion,
    mode_config: &ModeConfig,
    roles_by_id: &BTreeMap<String, RoleBundle>,
) -> Result<CustomOrchestrationPlan, RoleError> {
    if matches!(template.approval_status, RoleApprovalStatus::Revoked) {
        return Err(RoleError::ModeConfigInvalid(format!(
            "工作流模板 '{}' 已被安全撤销，禁止使用",
            template.template_version_id
        )));
    }

    let mut participants = Vec::with_capacity(template.role_refs.len());
    for rref in &template.role_refs {
        let bundle = roles_by_id
            .get(&rref.role_id)
            .ok_or_else(|| RoleError::RoleNotFound(rref.role_id.clone()))?;
        if bundle.version.role_version_id != rref.role_version_id {
            return Err(RoleError::VersionNotFound(format!(
                "模板引用的角色版本 '{}' 与当前已安装版本 '{}' 不匹配",
                rref.role_version_id, bundle.version.role_version_id
            )));
        }
        let model_id = resolve_custom_cli_default_model(mode_config, rref.preferred_cli);
        participants.push(CustomParticipantSpec {
            participant_id: rref.participant_id.clone(),
            role_id: bundle.definition.role_id.clone(),
            role_version_id: bundle.version.role_version_id.clone(),
            role_name: bundle.version.content.guidance.name.clone(),
            role_source: bundle.definition.source,
            cli: rref.preferred_cli,
            model_id,
            position: rref.position,
            is_research_class: bundle.version.content.meta.is_research_class
                || bundle.version.content.meta.inherited_research_class,
        });
    }

    let (role_min, hard_max, effective) =
        compute_effective_rework_cap(&participants, roles_by_id, template.default_max_auto_rework);

    Ok(CustomOrchestrationPlan {
        workflow_template_id: Some(template.template_id.clone()),
        workflow_template_version_id: Some(template.template_version_id.clone()),
        participants,
        nodes: template.nodes.clone(),
        orchestration_max_auto_rework: template.default_max_auto_rework,
        role_min_auto_rework: role_min,
        effective_max_auto_rework: effective,
        system_hard_max_rework: hard_max,
    })
}

/// Validates a custom orchestration plan against all rules in 06 §7, §8, and A16.
pub fn validate_custom_orchestration(
    plan: &CustomOrchestrationPlan,
    roles_by_id: &BTreeMap<String, RoleBundle>,
    mode_config: &ModeConfig,
    catalog: &[ModelCatalogEntry],
    project: &ProjectCapabilityContext,
    has_local_code: bool,
    cli_platform: &CliPlatformCapabilities,
) -> CustomPlanValidationResult {
    let mut blocking_errors = Vec::new();
    let mut warnings = Vec::new();
    let mut same_model_notices = Vec::new();
    let mut participant_capabilities = Vec::new();

    if plan.participants.is_empty() {
        blocking_errors
            .push("自定义编排至少需要 1 位参与者（请从市场/个人角色选择或应用工作流模板）".into());
    }
    if plan.nodes.is_empty() {
        blocking_errors.push("自定义编排至少需要 1 个流程节点".into());
    }

    let catalog_map: BTreeMap<&str, &ModelCatalogEntry> =
        catalog.iter().map(|m| (m.model_id.as_str(), m)).collect();
    let mut participant_map: BTreeMap<&str, (&CustomParticipantSpec, Option<&RoleBundle>)> =
        BTreeMap::new();

    for p in &plan.participants {
        if p.participant_id.trim().is_empty() {
            blocking_errors.push("参与者 participant_id 不能为空".into());
            continue;
        }
        if participant_map.contains_key(p.participant_id.as_str()) {
            blocking_errors.push(format!("参与者 ID '{}' 重复", p.participant_id));
            continue;
        }

        let Some(bundle) = roles_by_id.get(&p.role_id) else {
            blocking_errors.push(format!("未找到角色定义 '{}'", p.role_id));
            participant_map.insert(p.participant_id.as_str(), (p, None));
            continue;
        };
        participant_map.insert(p.participant_id.as_str(), (p, Some(bundle)));

        // 06 §7.1 / §9: Builtin fixed-mode roles must be forked as personal copies before custom orchestration.
        if bundle.definition.source == RoleSource::Builtin {
            blocking_errors.push(format!(
                "06 §7.1 / §9：内置固定模式角色「{}」不能直接加入自定义编排，请先复制为个人副本",
                bundle.version.content.guidance.name
            ));
        }

        // 06 §7.2 / A16: Stage C CLI × platform gate.
        if let Some(reason) = cli_platform.stage_c_block_reason(p.cli) {
            blocking_errors.push(format!(
                "06 §7.2 / A16：参与者「{}」所选引擎未通过当前平台实测（{reason}）",
                bundle.version.content.guidance.name
            ));
        }

        // D17: Model must match administrator custom_cli_defaults[cli].
        let expected_model = resolve_custom_cli_default_model(mode_config, p.cli);
        if p.model_id != expected_model {
            blocking_errors.push(format!(
                "D17：参与者「{}」的模型必须采用管理员配置的 '{}'（当前为 '{}'）",
                bundle.version.content.guidance.name, expected_model, p.model_id
            ));
        }

        match catalog_map.get(expected_model.as_str()) {
            Some(model_entry) => {
                if let Err(err) = validate_model_for_role_and_cli(bundle, p.cli, model_entry) {
                    blocking_errors.push(format!(
                        "参与者「{}」模型/协议不满足要求：{err}",
                        bundle.version.content.guidance.name
                    ));
                }
            }
            None => {
                blocking_errors.push(format!(
                    "参与者「{}」对应的管理员模型 '{}' 不在模型目录中",
                    bundle.version.content.guidance.name, expected_model
                ));
            }
        }

        let eff = compute_effective_capabilities(
            &bundle.version,
            project,
            TaskMode::Custom,
            p.cli,
            has_local_code,
            cli_platform,
        );
        if !eff.compatible {
            blocking_errors.push(format!(
                "参与者「{}」与 CLI '{}' 不兼容：{}",
                bundle.version.content.guidance.name,
                cli_key(p.cli),
                eff.incompatibility_reasons.join("；")
            ));
        }

        // 06 §7.2: Custom mode NEVER opens environment.deploy.
        if eff.granted_capabilities.contains(CAP_ENVIRONMENT_DEPLOY) {
            blocking_errors.push(format!(
                "06 §7.2 Violation：自定义模式严禁开放 environment.deploy（参与者「{}」）",
                bundle.version.content.guidance.name
            ));
        }
        if bundle
            .version
            .content
            .permissions
            .requested_capabilities
            .contains(CAP_ENVIRONMENT_DEPLOY)
        {
            warnings.push(format!(
                "06 §7.2：角色「{}」申请了 environment.deploy，自定义模式首版不开放部署，已自动剥离",
                bundle.version.content.guidance.name
            ));
        }

        // 06 §8: Hermes (CLI layer) and research-class roles (role layer) cannot obtain repository.write or deploy.
        if (p.cli == CliEngine::Hermes || eff.is_research_class)
            && eff.granted_capabilities.contains(CAP_REPOSITORY_WRITE)
        {
            blocking_errors.push(format!(
                "06 §8Violation：Hermes 与调研类角色严禁获得 repository.write（参与者「{}」）",
                bundle.version.content.guidance.name
            ));
        }
        if (p.cli == CliEngine::Hermes || eff.is_research_class)
            && bundle
                .version
                .content
                .permissions
                .requested_capabilities
                .contains(CAP_REPOSITORY_WRITE)
        {
            warnings.push(format!(
                "06 §8：参与者「{}」受双层规则限制，已阻断 repository.write",
                bundle.version.content.guidance.name
            ));
        }

        // 06 §7.2 / 01 §3: No-source read-only contract.
        if !has_local_code
            && (eff.effective_shell != RoleShellPolicy::Off
                || !matches!(
                    eff.effective_file_write_scope,
                    FileWriteScope::None | FileWriteScope::ArtifactsOnly
                ))
        {
            blocking_errors.push(format!(
                "01 §3 / 06 §7.2：无源码状态下参与者「{}」未满足只读与关闭 Shell 契约",
                bundle.version.content.guidance.name
            ));
        }

        if let Some(notice) = &eff.unsandboxed_shell_notice {
            warnings.push(format!(
                "参与者「{}」使用非沙箱 Shell（{notice}）",
                bundle.version.content.guidance.name
            ));
        }

        participant_capabilities.push(eff);
    }

    // Validate workflow nodes.
    let mut seen_nodes = BTreeSet::new();
    let mut node_authors: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for node in &plan.nodes {
        let nid = node.node_id().trim();
        if nid.is_empty() {
            blocking_errors.push("节点 node_id 不能为空".into());
            continue;
        }
        if !seen_nodes.insert(nid.to_string()) {
            blocking_errors.push(format!("节点 ID '{nid}' 重复"));
            continue;
        }

        match node {
            CustomWorkflowNode::RoleStep {
                title,
                participant_id,
                ..
            } => {
                if title.trim().is_empty() {
                    blocking_errors.push(format!("步骤节点 '{nid}' 标题不能为空"));
                }
                if !participant_map.contains_key(participant_id.as_str()) {
                    blocking_errors.push(format!(
                        "步骤节点 '{nid}' 引用了不存在的参与者 '{participant_id}'"
                    ));
                } else {
                    node_authors.insert(nid.to_string(), vec![participant_id.clone()]);
                }
            }
            CustomWorkflowNode::ParallelGroup {
                title, branches, ..
            } => {
                if title.trim().is_empty() {
                    blocking_errors.push(format!("并行组节点 '{nid}' 标题不能为空"));
                }
                if branches.len() < 2 {
                    blocking_errors.push(format!("并行组节点 '{nid}' 至少需要 2 条并行分支"));
                }
                let mut branch_ids = BTreeSet::new();
                let mut branch_authors = Vec::new();
                for br in branches {
                    if !branch_ids.insert(br.branch_id.clone()) {
                        blocking_errors
                            .push(format!("并行组 '{nid}' 分支 ID '{}' 重复", br.branch_id));
                    }
                    if !participant_map.contains_key(br.participant_id.as_str()) {
                        blocking_errors.push(format!(
                            "并行组 '{nid}' 分支 '{}' 引用了不存在的参与者 '{}'",
                            br.branch_id, br.participant_id
                        ));
                    } else {
                        branch_authors.push(br.participant_id.clone());
                    }
                }
                node_authors.insert(nid.to_string(), branch_authors);
            }
            CustomWorkflowNode::Review {
                title,
                author_node_id,
                reviewer_participant_id,
                ..
            } => {
                if title.trim().is_empty() {
                    blocking_errors.push(format!("审查节点 '{nid}' 标题不能为空"));
                }
                let Some((reviewer_spec, _)) =
                    participant_map.get(reviewer_participant_id.as_str())
                else {
                    blocking_errors.push(format!(
                        "审查节点 '{nid}' 引用了不存在的审查者 '{reviewer_participant_id}'"
                    ));
                    continue;
                };
                let Some(author_pids) = node_authors.get(author_node_id.as_str()) else {
                    blocking_errors.push(format!(
                        "审查节点 '{nid}' 引用的被审节点 '{author_node_id}' 必须位于审查节点之前且为角色步骤或并行组"
                    ));
                    continue;
                };
                if author_pids
                    .iter()
                    .any(|apid| apid == reviewer_participant_id)
                {
                    blocking_errors.push(format!(
                        "审查节点 '{nid}' 不能由同一参与者 '{}' 自审（A06 独立审查要求）",
                        reviewer_participant_id
                    ));
                }
                for apid in author_pids {
                    if let Some((author_spec, _)) = participant_map.get(apid.as_str()) {
                        if author_spec.model_id == reviewer_spec.model_id {
                            same_model_notices.push(format!(
                                "审查节点「{}」作者（{}，{}）与审查者（{}，{}）使用相同模型 {}（同模型互审提示，06 §7.2）",
                                title,
                                author_spec.role_name,
                                cli_key(author_spec.cli),
                                reviewer_spec.role_name,
                                cli_key(reviewer_spec.cli),
                                reviewer_spec.model_id
                            ));
                        }
                    }
                }
            }
            CustomWorkflowNode::UserConfirm { title, .. } => {
                if title.trim().is_empty() {
                    blocking_errors.push(format!("用户确认节点 '{nid}' 标题不能为空"));
                }
            }
        }
    }

    let (role_min_auto_rework, system_hard_max_rework, effective_max_auto_rework) =
        compute_effective_rework_cap(
            &plan.participants,
            roles_by_id,
            plan.orchestration_max_auto_rework,
        );

    CustomPlanValidationResult {
        valid: blocking_errors.is_empty(),
        blocking_errors,
        warnings,
        same_model_notices,
        role_min_auto_rework,
        orchestration_max_auto_rework: plan.orchestration_max_auto_rework,
        system_hard_max_rework,
        effective_max_auto_rework,
        participant_capabilities,
        no_source_enforced: !has_local_code,
    }
}
