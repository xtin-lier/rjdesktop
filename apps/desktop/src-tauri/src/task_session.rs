//! Task session management (06 §14, §14.1, D19, D20, A18):
//! - New task creates an empty `Draft` session without spawning CLI processes or consuming model quota;
//! - Auto-naming on first message (local first-sentence extraction, zero model calls);
//! - Document staging into `materials/`, image vision capability routing, and controlled link fetch;
//! - Approval mode switching via shared `ApprovalService` + `PersistentCoordinator` journal audit;
//! - `@角色`, `@资料`, and built-in `/` command metadata (excluding marketplace skills).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use rj_agent_adapter::CliEngine;
use rj_approval::{
    ApprovalError, ApprovalMode, ApprovalModeOption, ApprovalService, ProjectApprovalPolicy,
};
use rj_artifact_store::{ArtifactBundleView, LocalArtifactStore};
use rj_coordinator::{PersistentCoordinator, TaskState};
use rj_egress_proxy::{ControlledFetchRequest, EgressPolicy, RunModeKind};
use rj_journal::{atomic_write_verified, sha256_hex, NewJournalEntry, SqliteFileJournalStore};
use rj_knowledge::{
    CachedControlledLink, EvidenceType, KnowledgeAuthContext, KnowledgeSearchHit,
    LocalKnowledgeStore, SnippetAccessChannel,
};
use rj_roles::{
    compute_effective_capabilities, default_mode_config, default_model_catalog,
    fetch_mode_config_from_cloud, CliPlatformCapabilities, CollaborationPosition, DraftSendCheck,
    EffectiveRoleCapabilities, ModeConfig, ModeConfigChangeNotice, ModeRoleAssignment,
    ModelCatalogEntry, ProjectCapabilityContext, RoleBundle, TaskMode, TaskModeConfigSession,
    CAP_ENVIRONMENT_DEPLOY, CAP_REPOSITORY_CHECKOUT,
};
use rj_workspace::LocalProjectDir;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

const MAX_DOC_BYTES: usize = 20 * 1024 * 1024;
const MAX_IMG_BYTES: usize = 10 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentKind {
    Doc,
    Img,
    Link,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StagedAttachment {
    pub attachment_id: String,
    pub kind: AttachmentKind,
    pub name: String,
    pub stored_path: Option<String>,
    pub url: Option<String>,
    pub size_bytes: u64,
    pub mime_type: Option<String>,
    pub sha256: Option<String>,
    pub fetch_status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskReferenceChip {
    pub kind: String,
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VisionRoleDelivery {
    pub role_id: String,
    pub role_name: String,
    pub model_id: String,
    pub supports_vision: bool,
    pub delivered_as: String,
    pub placeholder_text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimelineEvent {
    pub event_id: String,
    pub kind: String,
    pub timestamp: String,
    pub actor_role_id: Option<String>,
    pub actor_role_name: Option<String>,
    pub actor_cli: Option<CliEngine>,
    pub text: String,
    #[serde(default)]
    pub attachments: Vec<StagedAttachment>,
    #[serde(default)]
    pub references: Vec<TaskReferenceChip>,
    #[serde(default)]
    pub vision_deliveries: Vec<VisionRoleDelivery>,
    pub approval_mode: Option<ApprovalMode>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskParticipantView {
    pub role_id: String,
    pub role_version_id: String,
    pub role_name: String,
    pub cli: CliEngine,
    pub model_id: String,
    pub position: CollaborationPosition,
    pub optional: bool,
    pub available: bool,
    pub unavailable_reason: Option<String>,
    pub model_supports_vision: bool,
    pub role_requires_vision: bool,
    pub effective_capabilities: EffectiveRoleCapabilities,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PermissionPromptItem {
    pub code: String,
    pub severity: String,
    pub message: String,
    pub action_hint: Option<String>,
    pub read_only_allowed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MentionOptionView {
    pub group: String,
    pub id: String,
    pub label: String,
    pub subtitle: String,
    pub insert_text: String,
    pub cli: Option<CliEngine>,
    pub role_id: Option<String>,
    #[serde(default)]
    pub artifact_id: Option<String>,
    #[serde(default)]
    pub artifact_version: Option<u32>,
    #[serde(default)]
    pub evidence_id: Option<String>,
    #[serde(default)]
    pub knowledge_snapshot_id: Option<String>,
    #[serde(default)]
    pub referenced_task_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlashCommandOptionView {
    pub group: String,
    pub id: String,
    pub label: String,
    pub subtitle: String,
    pub action: String,
    pub insert_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredTaskSession {
    pub task_id: String,
    pub project_id: String,
    pub account_id: String,
    pub mode: TaskMode,
    pub title: String,
    pub title_auto: bool,
    pub title_edited: bool,
    pub state: String,
    pub created_at: String,
    pub updated_at: String,
    pub active_run_id: Option<String>,
    pub mode_config_session: TaskModeConfigSession,
    pub approval_mode: ApprovalMode,
    #[serde(default)]
    pub staged_attachments: Vec<StagedAttachment>,
    #[serde(default)]
    pub timeline: Vec<TimelineEvent>,
    pub process_spawned: bool,
    pub model_quota_consumed: bool,
    pub has_local_code: bool,
    #[serde(default)]
    pub pinned_knowledge_snapshot_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskSessionView {
    pub task_id: String,
    pub project_id: String,
    pub mode: TaskMode,
    pub title: String,
    pub title_auto: bool,
    pub title_edited: bool,
    pub state: String,
    pub created_at: String,
    pub updated_at: String,
    pub active_run_id: Option<String>,
    pub mode_config_session: TaskModeConfigSession,
    pub participants: Vec<TaskParticipantView>,
    pub diversity_warnings: Vec<String>,
    pub approval_mode: ApprovalMode,
    pub approval_options: Vec<ApprovalModeOption>,
    pub approval_warning: Option<String>,
    pub always_confirm_actions: Vec<String>,
    pub permission_prompts: Vec<PermissionPromptItem>,
    pub staged_attachments: Vec<StagedAttachment>,
    pub timeline: Vec<TimelineEvent>,
    pub project_materials: Vec<String>,
    pub project_artifacts: Vec<ArtifactBundleView>,
    #[serde(default)]
    pub project_knowledge_hits: Vec<KnowledgeSearchHit>,
    #[serde(default)]
    pub cached_links: Vec<CachedControlledLink>,
    #[serde(default)]
    pub pinned_knowledge_snapshot_id: Option<String>,
    pub mention_items: Vec<MentionOptionView>,
    pub slash_commands: Vec<SlashCommandOptionView>,
    pub process_spawned: bool,
    pub model_quota_consumed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DraftModeCheckView {
    pub changed: bool,
    pub notice: Option<ModeConfigChangeNotice>,
    pub session: TaskSessionView,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SendTaskMessageRequest {
    pub task_id: String,
    pub text: String,
    pub target_role_id: Option<String>,
    #[serde(default)]
    pub references: Vec<TaskReferenceChip>,
    pub slash_command: Option<String>,
    #[serde(default)]
    pub confirm_mode_config_update: bool,
    #[serde(default)]
    pub acknowledge_no_vision: bool,
    #[serde(default)]
    pub read_only_diagnosis: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SendTaskMessageOutcome {
    pub status: String,
    pub mode_config_notice: Option<ModeConfigChangeNotice>,
    pub warning_message: Option<String>,
    pub blocking_reasons: Vec<String>,
    pub session: TaskSessionView,
    pub registered_run_id: Option<String>,
}

pub fn always_confirm_action_labels() -> Vec<String> {
    vec![
        "代码推送 (repository.write)".into(),
        "环境部署 (environment.deploy)".into(),
        "对外发送与浏览器非 GET 提交 (external.send)".into(),
        "受管通道写入角色范围外位置".into(),
        "Computer Use 键鼠写操作".into(),
        "角色第 3 层自声明真人审批动作".into(),
    ]
}

pub fn builtin_slash_commands() -> Vec<SlashCommandOptionView> {
    vec![
        SlashCommandOptionView {
            group: "命令".into(),
            id: "cmd-approval".into(),
            label: "审批模式".into(),
            subtitle: "切换手动 / 自动 / 完全权限".into(),
            action: "perm".into(),
            insert_text: String::new(),
        },
        SlashCommandOptionView {
            group: "命令".into(),
            id: "cmd-regenerate".into(),
            label: "重新生成".into(),
            subtitle: "让角色按最新反馈生成新版本".into(),
            action: "send".into(),
            insert_text: "/重新生成".into(),
        },
        SlashCommandOptionView {
            group: "命令".into(),
            id: "cmd-summary".into(),
            label: "总结".into(),
            subtitle: "总结目前进展与待你决定的事项".into(),
            action: "send".into(),
            insert_text: "/总结".into(),
        },
        SlashCommandOptionView {
            group: "命令".into(),
            id: "cmd-compare".into(),
            label: "对比版本".into(),
            subtitle: "对比当前成果的两个版本".into(),
            action: "compare".into(),
            insert_text: String::new(),
        },
        SlashCommandOptionView {
            group: "命令".into(),
            id: "cmd-export".into(),
            label: "导出".into(),
            subtitle: "导出当前成果为 MD / DOCX / PDF / XLSX".into(),
            action: "export".into(),
            insert_text: String::new(),
        },
        SlashCommandOptionView {
            group: "命令".into(),
            id: "cmd-pause".into(),
            label: "暂停".into(),
            subtitle: "当前步骤结束后暂停".into(),
            action: "pause".into(),
            insert_text: String::new(),
        },
        SlashCommandOptionView {
            group: "命令".into(),
            id: "cmd-stop".into(),
            label: "停止".into(),
            subtitle: "停止全部角色；确认退出前保持停止待核实与写锁".into(),
            action: "stop".into(),
            insert_text: String::new(),
        },
    ]
}

/// Locally extracts a concise task title from the first message sentence (06 §14 item 4).
/// Never calls any LLM or consumes model quota.
pub fn generate_auto_title(text: &str, attachments: &[StagedAttachment]) -> String {
    let trimmed = text.trim();
    let base = if !trimmed.is_empty() {
        let first_sentence = trimmed
            .split(['。', '！', '？', '\n', '.', '!', '?'])
            .next()
            .unwrap_or(trimmed);
        first_sentence
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    } else if let Some(first_att) = attachments.first() {
        first_att.name.clone()
    } else {
        return "新任务".to_string();
    };

    let clean = base.trim();
    if clean.is_empty() {
        return "新任务".to_string();
    }
    let count = clean.chars().count();
    if count > 24 {
        let prefix: String = clean.chars().take(24).collect();
        format!("{prefix}…")
    } else {
        clean.to_string()
    }
}

pub fn sanitize_attachment_filename(
    raw: &str,
    allowed_exts: Option<&[&str]>,
) -> Result<String, String> {
    if raw.contains('/') || raw.contains('\\') || raw.contains(':') || raw.contains("..") {
        return Err(format!("文件名不允许包含路径分隔符、冒号或 ..：{raw}"));
    }
    let raw_name = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if raw_name.ends_with('.') || raw_name.ends_with(' ') {
        return Err(format!("非法附件文件名（不允许以点或空格结尾）：{raw}"));
    }
    let base = raw_name.trim();
    if base.is_empty() || base == "." || base == ".." || base.starts_with('.') {
        return Err(format!("非法附件文件名：{raw}"));
    }
    if base.chars().any(|c| c.is_control()) || base.chars().count() > 120 {
        return Err("文件名包含非法控制字符或超过 120 字符".to_string());
    }
    let stem_upper = base.split('.').next().unwrap_or(base).to_ascii_uppercase();
    if matches!(
        stem_upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err(format!("文件名不允许使用系统保留设备名：{raw}"));
    }
    if let Some(exts) = allowed_exts {
        let ext = Path::new(base)
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if !exts.iter().any(|allowed| *allowed == ext) {
            return Err(format!(
                "不支持的附件扩展名 '.{ext}'，允许：{}",
                exts.join(", ")
            ));
        }
    }
    Ok(base.to_string())
}

fn unique_target_path(dir: &Path, filename: &str) -> PathBuf {
    let candidate = dir.join(filename);
    if !candidate.exists() {
        return candidate;
    }
    let path = Path::new(filename);
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("attachment");
    let suffix = &Uuid::new_v4().simple().to_string()[..6];
    let new_name = match path.extension().and_then(|s| s.to_str()) {
        Some(ext) if !ext.is_empty() => format!("{stem}-{suffix}.{ext}"),
        _ => format!("{stem}-{suffix}"),
    };
    dir.join(new_name)
}

pub fn stage_attachment_bytes(
    project_dir: &LocalProjectDir,
    task_id: &str,
    kind: AttachmentKind,
    filename: &str,
    bytes: &[u8],
    mime_type: Option<String>,
) -> Result<StagedAttachment, String> {
    if bytes.is_empty() {
        return Err("附件内容为空".to_string());
    }
    let (target_dir, safe_name) = match kind {
        AttachmentKind::Doc => {
            if bytes.len() > MAX_DOC_BYTES {
                return Err(format!(
                    "文档体积超过限制（最大 {} MiB）",
                    MAX_DOC_BYTES / 1024 / 1024
                ));
            }
            let safe = sanitize_attachment_filename(filename, None)?;
            (project_dir.materials_dir.clone(), safe)
        }
        AttachmentKind::Img => {
            if bytes.len() > MAX_IMG_BYTES {
                return Err(format!(
                    "图片体积超过限制（最大 {} MiB）",
                    MAX_IMG_BYTES / 1024 / 1024
                ));
            }
            let safe = sanitize_attachment_filename(
                filename,
                Some(&["png", "jpg", "jpeg", "webp", "gif"]),
            )?;
            (
                project_dir.tasks_dir.join(task_id).join("attachments"),
                safe,
            )
        }
        AttachmentKind::Link => {
            return Err("链接附件请使用 attach_task_link 接口".to_string());
        }
    };

    fs::create_dir_all(&target_dir).map_err(|e| e.to_string())?;
    let dest = unique_target_path(&target_dir, &safe_name);
    let final_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&safe_name)
        .to_string();
    let digest = atomic_write_verified(&dest, bytes).map_err(|e| e.to_string())?;

    Ok(StagedAttachment {
        attachment_id: format!("att-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind,
        name: final_name,
        stored_path: Some(dest.to_string_lossy().into_owned()),
        url: None,
        size_bytes: bytes.len() as u64,
        mime_type,
        sha256: Some(digest),
        fetch_status: None,
    })
}

pub fn list_project_materials(project_dir: &LocalProjectDir) -> Vec<String> {
    let Ok(rd) = fs::read_dir(&project_dir.materials_dir) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        if path.is_file() {
            if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                if !name.starts_with('.') {
                    files.push(name.to_string());
                }
            }
        }
    }
    files.sort();
    files
}

pub fn session_file_path(project_dir: &LocalProjectDir, task_id: &str) -> PathBuf {
    project_dir.tasks_dir.join(task_id).join("session.json")
}

pub fn save_task_session_file(
    project_dir: &LocalProjectDir,
    session: &StoredTaskSession,
) -> Result<(), String> {
    let path = session_file_path(project_dir, &session.task_id);
    let bytes = serde_json::to_vec_pretty(session).map_err(|e| e.to_string())?;
    atomic_write_verified(&path, &bytes).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn load_project_task_sessions(
    project_dir: &LocalProjectDir,
    account_id: &str,
) -> Vec<StoredTaskSession> {
    let Ok(rd) = fs::read_dir(&project_dir.tasks_dir) else {
        return Vec::new();
    };
    let mut sessions = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path().join("session.json");
        if path.is_file() {
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(parsed) = serde_json::from_str::<StoredTaskSession>(&raw) {
                    if parsed.account_id == account_id
                        && parsed.project_id == project_dir.project_id
                    {
                        sessions.push(parsed);
                    }
                }
            }
        }
    }
    sessions.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
    sessions
}

pub fn build_participants(
    assignments: &[ModeRoleAssignment],
    roles_by_id: &BTreeMap<String, RoleBundle>,
    catalog: &[ModelCatalogEntry],
    project_ctx: &ProjectCapabilityContext,
    mode: TaskMode,
    has_local_code: bool,
) -> Vec<TaskParticipantView> {
    let platform = CliPlatformCapabilities::default();
    assignments
        .iter()
        .map(|a| {
            let role = roles_by_id.get(&a.role_id);
            let catalog_entry = catalog.iter().find(|m| m.model_id == a.model_id);
            let model_available = a.available
                && catalog_entry
                    .map(|m| m.available && !m.emergency_disabled)
                    .unwrap_or(false);
            let unavailable_reason = match catalog_entry {
                Some(entry) if entry.emergency_disabled || !entry.available => {
                    Some(format!("模型 {} 已被管理员紧急停用或下架", a.model_id))
                }
                Some(_) => a.unavailable_reason.clone(),
                None => Some(format!("模型 {} 不在当前模型目录中", a.model_id)),
            };
            let model_supports_vision = catalog_entry.map(|m| m.supports_vision).unwrap_or(false);
            let role_requires_vision = role
                .map(|r| r.version.content.meta.model_requirements.requires_vision)
                .unwrap_or(false);
            let role_name = if !a.role_name.trim().is_empty() {
                a.role_name.clone()
            } else {
                role.map(|r| r.version.content.guidance.name.clone())
                    .unwrap_or_else(|| a.role_id.clone())
            };

            let effective_capabilities = match role {
                Some(bundle) => compute_effective_capabilities(
                    &bundle.version,
                    project_ctx,
                    mode,
                    a.cli,
                    has_local_code,
                    &platform,
                ),
                None => EffectiveRoleCapabilities {
                    role_id: a.role_id.clone(),
                    role_version_id: a.role_version_id.clone(),
                    cli: a.cli,
                    mode,
                    compatible: false,
                    incompatibility_reasons: vec![format!("未找到角色定义 {}", a.role_id)],
                    capability_decisions: Vec::new(),
                    granted_capabilities: BTreeSet::new(),
                    effective_shell: rj_roles::RoleShellPolicy::Off,
                    shell_blocked_reason: None,
                    unsandboxed_shell_notice: None,
                    has_verified_os_sandbox: platform.has_verified_os_sandbox(a.cli),
                    effective_file_write_scope: rj_roles::FileWriteScope::None,
                    write_scope_blocked_reason: None,
                    writable_roots: Vec::new(),
                    forbidden_write_roots: Vec::new(),
                    effective_network: rj_roles::NetworkPolicy::None,
                    network_blocked_reason: None,
                    allow_network: false,
                    effective_memory: rj_roles::CrossTaskMemoryPolicy::Off,
                    is_research_class: false,
                    declared_always_confirm_actions: BTreeSet::new(),
                },
            };

            TaskParticipantView {
                role_id: a.role_id.clone(),
                role_version_id: a.role_version_id.clone(),
                role_name,
                cli: a.cli,
                model_id: a.model_id.clone(),
                position: a.position,
                optional: a.optional,
                available: model_available,
                unavailable_reason,
                model_supports_vision,
                role_requires_vision,
                effective_capabilities,
            }
        })
        .collect()
}

/// Evaluates per-role image delivery per 06 §14 item 3 and A18:
/// Only roles where BOTH `role_requires_vision` AND `model_supports_vision` are true receive the
/// actual image; all other roles receive `[图片：<文件名>，当前角色无法查看]`.
pub fn compute_vision_deliveries(
    attachments: &[StagedAttachment],
    participants: &[TaskParticipantView],
) -> (Vec<VisionRoleDelivery>, bool) {
    let images: Vec<&StagedAttachment> = attachments
        .iter()
        .filter(|a| a.kind == AttachmentKind::Img)
        .collect();
    if images.is_empty() {
        return (Vec::new(), true);
    }

    let img_names = images
        .iter()
        .map(|a| a.name.as_str())
        .collect::<Vec<_>>()
        .join("、");

    let mut any_can_see = false;
    let mut deliveries = Vec::with_capacity(participants.len());
    for p in participants {
        let can_see = p.role_requires_vision && p.model_supports_vision;
        if can_see {
            any_can_see = true;
            deliveries.push(VisionRoleDelivery {
                role_id: p.role_id.clone(),
                role_name: p.role_name.clone(),
                model_id: p.model_id.clone(),
                supports_vision: true,
                delivered_as: "image".into(),
                placeholder_text: None,
            });
        } else {
            deliveries.push(VisionRoleDelivery {
                role_id: p.role_id.clone(),
                role_name: p.role_name.clone(),
                model_id: p.model_id.clone(),
                supports_vision: false,
                delivered_as: "placeholder".into(),
                placeholder_text: Some(format!("[图片：{img_names}，当前角色无法查看]")),
            });
        }
    }
    (deliveries, any_can_see)
}

#[allow(clippy::too_many_arguments)]
pub fn compute_permission_prompts(
    session: &StoredTaskSession,
    participants: &[TaskParticipantView],
    project_ctx: &ProjectCapabilityContext,
    has_gitlab_pat: bool,
    requires_gitlab_pat: bool,
    approval_warning: Option<&str>,
) -> Vec<PermissionPromptItem> {
    let mut prompts = Vec::new();

    if session.mode == TaskMode::Dev {
        if !project_ctx
            .granted_capabilities
            .contains(CAP_REPOSITORY_CHECKOUT)
        {
            prompts.push(PermissionPromptItem {
                code: "missing_repo_checkout".into(),
                severity: "blocking".into(),
                message: "你在本项目缺少 repository.checkout 权限，开发模式无法获取源码仓库。"
                    .into(),
                action_hint: Some("不需要源码的只读问题仍可勾选「仅只读诊断」发送。".into()),
                read_only_allowed: true,
            });
        } else if requires_gitlab_pat && !has_gitlab_pat {
            prompts.push(PermissionPromptItem {
                code: "missing_gitlab_pat".into(),
                severity: "blocking".into(),
                message: "开发模式按需取码需要个人 GitLab PAT，请先前往「设置」添加。".into(),
                action_hint: Some("不需要取码的只读诊断仍可勾选「仅只读诊断」发送。".into()),
                read_only_allowed: true,
            });
        }
    }

    if session.mode == TaskMode::Ops
        && !project_ctx
            .granted_capabilities
            .contains(CAP_ENVIRONMENT_DEPLOY)
    {
        prompts.push(PermissionPromptItem {
            code: "missing_env_deploy".into(),
            severity: "blocking".into(),
            message: "你在本项目缺少 environment.deploy 部署权限，部署类动作将被拦截。".into(),
            action_hint: Some("只读日志与状态诊断不受影响，可勾选「仅只读诊断」发送。".into()),
            read_only_allowed: true,
        });
    }

    if session.mode == TaskMode::Custom && participants.is_empty() {
        prompts.push(PermissionPromptItem {
            code: "empty_custom_crew".into(),
            severity: "blocking".into(),
            message: "自定义模式尚未配置参与角色或工作流模板（完整编排将于第 25 步接入）。".into(),
            action_hint: None,
            read_only_allowed: false,
        });
    }

    for p in participants {
        if !p.effective_capabilities.compatible {
            let reason = if p.effective_capabilities.incompatibility_reasons.is_empty() {
                "不满足沙箱、CLI 或规则要求".to_string()
            } else {
                p.effective_capabilities.incompatibility_reasons.join("；")
            };
            prompts.push(PermissionPromptItem {
                code: "role_incompatible".into(),
                severity: "blocking".into(),
                message: format!(
                    "角色「{}」与当前 CLI（{:?}）/模式不兼容：{}",
                    p.role_name, p.cli, reason
                ),
                action_hint: Some("请在角色/模式配置中修复兼容性后再发送。".into()),
                read_only_allowed: false,
            });
        }
        if !p.available {
            prompts.push(PermissionPromptItem {
                code: "model_disabled".into(),
                severity: "blocking".into(),
                message: p.unavailable_reason.clone().unwrap_or_else(|| {
                    format!(
                        "角色「{}」配置的模型 {} 当前不可用",
                        p.role_name, p.model_id
                    )
                }),
                action_hint: Some(
                    "管理员停用模型后不会静默替换，请联系管理员恢复或切换模型。".into(),
                ),
                read_only_allowed: false,
            });
        }
        if let Some(notice) = &p.effective_capabilities.unsandboxed_shell_notice {
            prompts.push(PermissionPromptItem {
                code: "unsandboxed_shell_notice".into(),
                severity: "warning".into(),
                message: format!("角色「{}」使用非沙箱 Shell（{}）", p.role_name, notice),
                action_hint: None,
                read_only_allowed: true,
            });
        }
    }

    if let Some(warn) = approval_warning {
        prompts.push(PermissionPromptItem {
            code: "unsandboxed_shell_warning".into(),
            severity: "warning".into(),
            message: warn.to_string(),
            action_hint: None,
            read_only_allowed: true,
        });
    }

    let (_, any_vision) = compute_vision_deliveries(&session.staged_attachments, participants);
    if session
        .staged_attachments
        .iter()
        .any(|a| a.kind == AttachmentKind::Img)
        && !any_vision
    {
        prompts.push(PermissionPromptItem {
            code: "no_vision_model".into(),
            severity: "warning".into(),
            message: "当前任务没有任何支持视觉输入的角色/模型，图片将仅以占位文字传递。".into(),
            action_hint: Some("发送前将要求你确认是否继续发送。".into()),
            read_only_allowed: true,
        });
    }

    if session
        .staged_attachments
        .iter()
        .any(|a| a.kind == AttachmentKind::Link)
        && !project_ctx.external_network_enabled
    {
        prompts.push(PermissionPromptItem {
            code: "external_network_disabled".into(),
            severity: "info".into(),
            message: "本项目已关闭外网，链接不会被抓取。".into(),
            action_hint: None,
            read_only_allowed: true,
        });
    }

    prompts
}

#[allow(clippy::too_many_arguments)]
pub fn build_mention_options(
    current_task_id: &str,
    participants: &[TaskParticipantView],
    materials: &[String],
    artifacts: &[ArtifactBundleView],
    knowledge_hits: &[KnowledgeSearchHit],
    other_tasks: &[StoredTaskSession],
    can_read_knowledge: bool,
) -> Vec<MentionOptionView> {
    let mut out = Vec::new();
    for p in participants {
        out.push(MentionOptionView {
            group: "角色".into(),
            id: p.role_id.clone(),
            label: p.role_name.clone(),
            subtitle: format!("{:?} · 这条消息交给该角色先处理（不改变权限）", p.cli),
            insert_text: format!("@{}", p.role_name),
            cli: Some(p.cli),
            role_id: Some(p.role_id.clone()),
            artifact_id: None,
            artifact_version: None,
            evidence_id: None,
            knowledge_snapshot_id: None,
            referenced_task_id: None,
        });
    }
    for file in materials {
        out.push(MentionOptionView {
            group: "资料".into(),
            id: file.clone(),
            label: file.clone(),
            subtitle: "materials/ · 当前已授权项目资料".into(),
            insert_text: format!("@{file}"),
            cli: None,
            role_id: None,
            artifact_id: None,
            artifact_version: None,
            evidence_id: None,
            knowledge_snapshot_id: None,
            referenced_task_id: None,
        });
    }
    for bundle in artifacts {
        for ver in &bundle.versions {
            let accepted = bundle.acceptances.iter().any(|a| {
                a.artifact_version == ver.version
                    && a.decision == rj_artifact_store::AcceptanceDecision::Accepted
            });
            let badge = if accepted { "已接受" } else { "未接受" };
            out.push(MentionOptionView {
                group: "成果".into(),
                id: format!("{}:v{}", bundle.artifact_id, ver.version),
                label: format!("{} v{}", bundle.title, ver.version),
                subtitle: format!(
                    "artifacts/{} · {badge} · sha256:{}",
                    bundle.artifact_id,
                    ver.content_sha256.chars().take(8).collect::<String>()
                ),
                insert_text: format!("@{}#v{}", bundle.title, ver.version),
                cli: None,
                role_id: None,
                artifact_id: Some(bundle.artifact_id.clone()),
                artifact_version: Some(ver.version),
                evidence_id: None,
                knowledge_snapshot_id: None,
                referenced_task_id: None,
            });
        }
    }
    if can_read_knowledge {
        for hit in knowledge_hits {
            let kind_label = match hit.evidence_type {
                EvidenceType::Document => "文档",
                EvidenceType::CodeProfile => "代码画像",
                EvidenceType::TableSchema => "表结构",
                EvidenceType::GraphRelation => "图谱关系",
                EvidenceType::InferredJoin => "推测关联",
                EvidenceType::ControlledLink => "受控链接",
            };
            out.push(MentionOptionView {
                group: "知识".into(),
                id: hit.evidence_id.clone(),
                label: hit.title.clone(),
                subtitle: format!(
                    "{kind_label} · {} · 快照 {}",
                    hit.source, hit.knowledge_snapshot_id
                ),
                insert_text: format!("@知识:{}", hit.title),
                cli: None,
                role_id: None,
                artifact_id: None,
                artifact_version: None,
                evidence_id: Some(hit.evidence_id.clone()),
                knowledge_snapshot_id: Some(hit.knowledge_snapshot_id.clone()),
                referenced_task_id: None,
            });
        }
    }
    for t in other_tasks {
        if t.task_id == current_task_id {
            continue;
        }
        out.push(MentionOptionView {
            group: "任务".into(),
            id: t.task_id.clone(),
            label: t.title.clone(),
            subtitle: format!(
                "{} · {} · 发送时按当前 ACL 复核内含知识引用",
                t.mode.as_str(),
                t.state
            ),
            insert_text: format!("@任务:{}", t.title),
            cli: None,
            role_id: None,
            artifact_id: None,
            artifact_version: None,
            evidence_id: None,
            knowledge_snapshot_id: t.pinned_knowledge_snapshot_id.clone(),
            referenced_task_id: Some(t.task_id.clone()),
        });
    }
    out
}

pub fn project_approval_policy_from_ctx(
    project_ctx: &ProjectCapabilityContext,
) -> ProjectApprovalPolicy {
    let mut policy = ProjectApprovalPolicy {
        project_id: project_ctx.project_id.clone(),
        ceiling: project_ctx.approval_ceiling,
        default_mode: ApprovalMode::Auto.min(project_ctx.approval_ceiling),
        ..Default::default()
    };
    policy
        .mode_defaults
        .insert("ops".into(), ApprovalMode::Manual);
    policy
        .mode_defaults
        .insert("operations".into(), ApprovalMode::Manual);
    policy
}

pub fn ensure_task_registered_in_approval(
    approval: &ApprovalService,
    session: &StoredTaskSession,
    project_ctx: &ProjectCapabilityContext,
) -> Result<(), ApprovalError> {
    if project_ctx.project_id != session.project_id {
        return Err(ApprovalError::CapabilityDenied(format!(
            "project capability context '{}' does not match task project '{}'",
            project_ctx.project_id, session.project_id
        )));
    }
    if approval.task_mode(&session.task_id).is_ok() {
        return Ok(());
    }
    let policy = project_approval_policy_from_ctx(project_ctx);
    approval.register_task(
        &session.task_id,
        policy,
        Some(session.approval_mode),
        session.mode.as_str(),
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn build_session_view(
    session: &StoredTaskSession,
    roles_by_id: &BTreeMap<String, RoleBundle>,
    catalog: &[ModelCatalogEntry],
    project_ctx: &ProjectCapabilityContext,
    project_dir: &LocalProjectDir,
    approval: &ApprovalService,
    has_gitlab_pat: bool,
    requires_gitlab_pat: bool,
    other_tasks: &[StoredTaskSession],
    can_read_knowledge: bool,
) -> TaskSessionView {
    let assignments = session
        .mode_config_session
        .frozen_assignments
        .as_deref()
        .unwrap_or(&session.mode_config_session.current_assignments);
    let participants = build_participants(
        assignments,
        roles_by_id,
        catalog,
        project_ctx,
        session.mode,
        session.has_local_code,
    );
    let policy = project_approval_policy_from_ctx(project_ctx);
    let approval_options = approval
        .available_mode_options(&session.task_id)
        .unwrap_or_else(|_| policy.available_mode_options());
    let approval_warning = approval
        .active_warning_for_task(&session.task_id)
        .ok()
        .flatten();
    let permission_prompts = compute_permission_prompts(
        session,
        &participants,
        project_ctx,
        has_gitlab_pat,
        requires_gitlab_pat,
        approval_warning.as_deref(),
    );
    let project_materials = list_project_materials(project_dir);
    let project_artifacts = LocalArtifactStore::new()
        .list_project_bundles(&project_dir.artifacts_dir, &project_dir.project_id)
        .unwrap_or_default();
    let knowledge_store = LocalKnowledgeStore::open(&project_dir.knowledge_cache_dir).ok();
    let project_knowledge_hits = if can_read_knowledge {
        knowledge_store
            .as_ref()
            .and_then(|s| s.cached_hits().ok())
            .unwrap_or_default()
            .into_iter()
            .filter(|h| h.project_id == project_dir.project_id)
            .collect()
    } else {
        Vec::new()
    };
    let cached_links = if can_read_knowledge {
        knowledge_store
            .as_ref()
            .and_then(|s| s.cached_links().ok())
            .unwrap_or_default()
            .into_iter()
            .filter(|l| l.project_id == project_dir.project_id)
            .collect()
    } else {
        Vec::new()
    };
    let pinned_knowledge_snapshot_id = session.pinned_knowledge_snapshot_id.clone().or_else(|| {
        knowledge_store
            .as_ref()
            .and_then(|s| s.pinned_task_snapshot(&session.task_id).ok().flatten())
    });
    let mention_items = build_mention_options(
        &session.task_id,
        &participants,
        &project_materials,
        &project_artifacts,
        &project_knowledge_hits,
        other_tasks,
        can_read_knowledge,
    );

    TaskSessionView {
        task_id: session.task_id.clone(),
        project_id: session.project_id.clone(),
        mode: session.mode,
        title: session.title.clone(),
        title_auto: session.title_auto,
        title_edited: session.title_edited,
        state: session.state.clone(),
        created_at: session.created_at.clone(),
        updated_at: session.updated_at.clone(),
        active_run_id: session.active_run_id.clone(),
        mode_config_session: session.mode_config_session.clone(),
        participants,
        diversity_warnings: session.mode_config_session.diversity_warnings.clone(),
        approval_mode: session.approval_mode,
        approval_options,
        approval_warning,
        always_confirm_actions: always_confirm_action_labels(),
        permission_prompts,
        staged_attachments: session.staged_attachments.clone(),
        timeline: session.timeline.clone(),
        project_materials,
        project_artifacts,
        project_knowledge_hits,
        cached_links,
        pinned_knowledge_snapshot_id,
        mention_items,
        slash_commands: builtin_slash_commands(),
        process_spawned: session.process_spawned,
        model_quota_consumed: session.model_quota_consumed,
    }
}

pub async fn resolve_latest_mode_config(
    cloud_base_url: &str,
    cached: Option<&ModeConfig>,
    project_id: &str,
) -> ModeConfig {
    if let Ok(cfg) = fetch_mode_config_from_cloud(cloud_base_url, None, project_id).await {
        return cfg;
    }
    if let Some(c) = cached {
        if c.project_id == project_id {
            return c.clone();
        }
    }
    default_mode_config(project_id)
}

pub fn new_draft_task_session(
    project_id: &str,
    account_id: &str,
    mode: TaskMode,
    initial_config: &ModeConfig,
    has_local_code: bool,
    approval_ceiling: ApprovalMode,
) -> Result<StoredTaskSession, String> {
    let task_id = format!("task-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = Utc::now().to_rfc3339();
    let mode_config_session = TaskModeConfigSession::new_empty(&task_id, mode, initial_config)
        .map_err(|e| e.to_string())?;
    let mut default_approval = ApprovalMode::default_for_task_mode(mode.as_str());
    if default_approval > approval_ceiling {
        default_approval = approval_ceiling;
    }

    Ok(StoredTaskSession {
        task_id,
        project_id: project_id.to_string(),
        account_id: account_id.to_string(),
        mode,
        title: "新任务".to_string(),
        title_auto: false,
        title_edited: false,
        state: TaskState::Draft.as_str().to_string(),
        created_at: now.clone(),
        updated_at: now,
        active_run_id: None,
        mode_config_session,
        approval_mode: default_approval,
        staged_attachments: Vec::new(),
        timeline: Vec::new(),
        process_spawned: false,
        model_quota_consumed: false,
        has_local_code,
        pinned_knowledge_snapshot_id: None,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn validate_references_for_project(
    current_task: &StoredTaskSession,
    references: &[TaskReferenceChip],
    participants: &[TaskParticipantView],
    materials: &[String],
    project_dir: &LocalProjectDir,
    target_participant: Option<&TaskParticipantView>,
    knowledge_auth: &KnowledgeAuthContext,
    project_tasks: &[StoredTaskSession],
) -> Result<Vec<String>, String> {
    let role_ids: BTreeSet<&str> = participants.iter().map(|p| p.role_id.as_str()).collect();
    let material_set: BTreeSet<&str> = materials.iter().map(String::as_str).collect();
    let artifact_store = LocalArtifactStore::new();
    let knowledge_store =
        LocalKnowledgeStore::open(&project_dir.knowledge_cache_dir).map_err(|e| e.to_string())?;
    let cached_hits = knowledge_store.cached_hits().map_err(|e| e.to_string())?;
    let mut delivery_notes = Vec::new();

    let user_allows_snippets = knowledge_auth.can_read_snippets();
    let target_allows_snippets = target_participant
        .map(|p| {
            p.effective_capabilities
                .granted_capabilities
                .contains("knowledge.source_snippet.read")
        })
        .unwrap_or(false);

    for r in references {
        match r.kind.as_str() {
            "role" => {
                if !role_ids.contains(r.id.as_str()) {
                    return Err(format!("引用的角色 '{}' 不属于当前任务参与者", r.label));
                }
            }
            "file" => {
                if r.id.contains('/') || r.id.contains('\\') || r.id.contains("..") {
                    return Err(format!("非法资料引用路径：{}", r.id));
                }
                if !material_set.contains(r.id.as_str()) {
                    return Err(format!(
                        "资料 '{}' 不在当前已授权项目的 materials/ 中（拒绝跨项目或未授权引用）",
                        r.label
                    ));
                }
            }
            "artifact" => {
                let (art_id, ver_opt) = match r.id.split_once(":v") {
                    Some((id, v_str)) => {
                        let ver = v_str
                            .parse::<u32>()
                            .map_err(|_| format!("非法成果版本号引用：{}", r.id))?;
                        (id, Some(ver))
                    }
                    None => (r.id.as_str(), None),
                };
                if art_id.contains('/') || art_id.contains('\\') || art_id.contains("..") {
                    return Err(format!("非法成果引用标识：{}", r.id));
                }
                let bundle = artifact_store
                    .get_bundle(&project_dir.artifacts_dir, &project_dir.project_id, art_id)
                    .map_err(|e| {
                        format!(
                            "成果 '{}' 无法在当前已授权项目中访问（拒绝跨项目或缺失引用）：{e}",
                            r.label
                        )
                    })?;
                let target_ver = ver_opt.unwrap_or(bundle.latest_version);
                let version_obj = bundle
                    .versions
                    .iter()
                    .find(|v| v.version == target_ver)
                    .ok_or_else(|| format!("成果 '{}' 的版本 v{target_ver} 不存在", r.label))?;
                version_obj
                    .verify_integrity()
                    .map_err(|e| format!("成果完整性校验失败：{e}"))?;

                let has_snippet_excerpt = version_obj.citations.iter().any(|c| {
                    c.excerpt.as_deref().map(|s| !s.is_empty()).unwrap_or(false)
                        || c.knowledge_snapshot_id.is_some()
                });
                if has_snippet_excerpt && !(user_allows_snippets && target_allows_snippets) {
                    delivery_notes.push(format!(
                        "引用成果「{} v{}」含源码/知识片段，但（当前账号权限 ∩ 目标角色实际能力）缺乏 knowledge.source_snippet.read，已按治理摘要传递",
                        version_obj.title, version_obj.version
                    ));
                }
            }
            "knowledge" => {
                if r.id.contains('/') || r.id.contains('\\') || r.id.contains("..") {
                    return Err(format!("非法知识引用标识：{}", r.id));
                }
                if !knowledge_auth.can_read_knowledge() {
                    return Err(format!(
                        "当前账号或项目缺乏 knowledge.read 权限（或已撤权），拒绝引用知识 '{}'",
                        r.label
                    ));
                }
                let hit = cached_hits
                    .iter()
                    .find(|h| h.evidence_id == r.id && h.project_id == project_dir.project_id)
                    .ok_or_else(|| {
                        format!(
                            "知识 '{}' 不在当前已授权项目的知识缓存中（拒绝跨项目或未检索引用）",
                            r.label
                        )
                    })?;

                if hit.evidence_type != EvidenceType::ControlledLink {
                    if let Some(pinned) = current_task.pinned_knowledge_snapshot_id.as_deref() {
                        if hit.knowledge_snapshot_id != pinned {
                            return Err(format!(
                                "知识引用 '{}' 所属快照 {} 与当前任务固定快照 {} 不一致（禁止混合 commit）",
                                hit.title, hit.knowledge_snapshot_id, pinned
                            ));
                        }
                    }
                }

                if hit.requires_snippet_capability {
                    if !(user_allows_snippets && target_allows_snippets) {
                        delivery_notes.push(format!(
                            "引用知识「{}」受（当前账号权限 ∩ 目标角色实际能力）约束，已仅传递治理摘要",
                            hit.title
                        ));
                    } else if let (Some(ls), Some(le)) = (hit.line_start, hit.line_end) {
                        let run_key = current_task
                            .active_run_id
                            .as_deref()
                            .unwrap_or(&current_task.task_id);
                        let path = hit
                            .canonical_file_path
                            .as_deref()
                            .or(hit.file_path.as_deref())
                            .unwrap_or(&hit.evidence_id);
                        let fp = hit
                            .content_fingerprint
                            .as_deref()
                            .unwrap_or(&hit.evidence_id);
                        let repo = hit.repo.as_deref().unwrap_or("default");
                        let est_bytes = (le.saturating_sub(ls) + 1) as u64 * 48;
                        knowledge_store
                            .check_and_record_snippet(
                                &knowledge_auth.account_id,
                                &project_dir.project_id,
                                run_key,
                                repo,
                                path,
                                fp,
                                &hit.evidence_id,
                                ls,
                                le,
                                est_bytes,
                                hit.total_lines.unwrap_or(0),
                                SnippetAccessChannel::MentionReference,
                                Utc::now(),
                            )
                            .map_err(|e| {
                                format!(
                                    "@知识「{}」片段引用触发配额或 30 天账本限制：{e}",
                                    hit.title
                                )
                            })?;
                        delivery_notes.push(format!(
                            "引用知识「{}」片段已计入 Run/日配额与 30 天覆盖账本",
                            hit.title
                        ));
                    }
                }
            }
            "task" => {
                if r.id.contains('/') || r.id.contains('\\') || r.id.contains("..") {
                    return Err(format!("非法任务引用标识：{}", r.id));
                }
                if r.id == current_task.task_id {
                    return Err("不能引用当前正在编辑的任务自身".to_string());
                }
                let ref_task = project_tasks
                    .iter()
                    .find(|t| {
                        t.task_id == r.id
                            && t.project_id == project_dir.project_id
                            && t.account_id == current_task.account_id
                    })
                    .ok_or_else(|| {
                        format!(
                            "任务 '{}' 不在当前账号与已授权项目内（拒绝跨项目或跨账号任务引用）",
                            r.label
                        )
                    })?;

                // Re-validate all knowledge & snippet references contained inside `@任务` against current ACL (06 §14.1, A18).
                for ev in &ref_task.timeline {
                    for inner_ref in &ev.references {
                        if inner_ref.kind == "knowledge" {
                            if !knowledge_auth.can_read_knowledge() {
                                return Err(format!(
                                    "被引用任务「{}」包含知识引用 '{}'，当前账号/项目已撤权 knowledge.read，拒绝传递已撤权内容",
                                    ref_task.title, inner_ref.label
                                ));
                            }
                            if let Some(hit) = cached_hits.iter().find(|h| {
                                h.evidence_id == inner_ref.id
                                    && h.project_id == project_dir.project_id
                            }) {
                                if hit.requires_snippet_capability
                                    && !(user_allows_snippets && target_allows_snippets)
                                {
                                    delivery_notes.push(format!(
                                        "@任务「{}」内含知识「{}」因当前 ACL 缺少片段权限，已剥离片段仅传递治理摘要",
                                        ref_task.title, hit.title
                                    ));
                                }
                            } else {
                                return Err(format!(
                                    "被引用任务「{}」内含知识 '{}' 已失效或不可访问，拒绝传递",
                                    ref_task.title, inner_ref.label
                                ));
                            }
                        } else if inner_ref.kind == "artifact" {
                            let art_id = inner_ref
                                .id
                                .split_once(":v")
                                .map(|(id, _)| id)
                                .unwrap_or(&inner_ref.id);
                            if artifact_store
                                .get_bundle(
                                    &project_dir.artifacts_dir,
                                    &project_dir.project_id,
                                    art_id,
                                )
                                .is_err()
                            {
                                return Err(format!(
                                    "被引用任务「{}」内含成果 '{}' 在当前项目无权访问，拒绝传递",
                                    ref_task.title, inner_ref.label
                                ));
                            }
                        }
                    }
                }
            }
            other => {
                return Err(format!("当前阶段不支持的引用类型：{other}"));
            }
        }
    }
    Ok(delivery_notes)
}

pub fn build_controlled_link_policy(
    project_ctx: &ProjectCapabilityContext,
    mode: TaskMode,
) -> EgressPolicy {
    EgressPolicy {
        project_id: project_ctx.project_id.clone(),
        external_network_enabled: project_ctx.external_network_enabled,
        mode: match mode {
            TaskMode::Research => RunModeKind::Research,
            TaskMode::Design => RunModeKind::Design,
            TaskMode::Dev => RunModeKind::Development,
            TaskMode::Test => RunModeKind::Testing,
            TaskMode::Ops => RunModeKind::Ops,
            TaskMode::Custom => RunModeKind::Custom,
        },
        ..Default::default()
    }
}

pub fn link_fetch_request(url: &str) -> ControlledFetchRequest {
    ControlledFetchRequest {
        url: url.to_string(),
        purpose: "task_composer_link_attachment".to_string(),
        method: "GET".to_string(),
        headers: BTreeMap::new(),
    }
}

pub fn record_session_journal_event(
    store: &SqliteFileJournalStore,
    task_id: &str,
    run_id: Option<&str>,
    kind: &str,
    payload: serde_json::Value,
) -> Result<(), String> {
    store
        .append_entry(NewJournalEntry {
            task_id: task_id.to_string(),
            run_id: run_id.map(str::to_string),
            kind: kind.to_string(),
            payload,
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn register_task_run_in_approval(
    approval: &ApprovalService,
    session: &StoredTaskSession,
    project_ctx: &ProjectCapabilityContext,
    participant: &TaskParticipantView,
    run_id: &str,
) -> Result<(), String> {
    if project_ctx.project_id != session.project_id {
        return Err(format!(
            "项目能力上下文 '{}' 与任务所属项目 '{}' 不一致",
            project_ctx.project_id, session.project_id
        ));
    }
    if !participant.effective_capabilities.compatible {
        return Err(format!(
            "角色「{}」与当前 CLI/模式不兼容，拒绝注册 Run",
            participant.role_name
        ));
    }
    if !participant.available {
        return Err(format!(
            "角色「{}」所配模型 {} 不可用或不在目录中，拒绝注册 Run",
            participant.role_name, participant.model_id
        ));
    }
    ensure_task_registered_in_approval(approval, session, project_ctx)
        .map_err(|e| e.to_string())?;
    approval
        .attach_run_with_guards(
            &session.task_id,
            run_id,
            EffectiveRoleCapabilities::to_approval_cli(participant.cli),
            participant.effective_capabilities.to_approval_profile(),
            participant.effective_capabilities.to_run_role_guards(),
            true,
            "on-request",
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn check_draft_send_mode_config(
    session: &mut StoredTaskSession,
    latest_config: &ModeConfig,
) -> DraftSendCheck {
    session
        .mode_config_session
        .check_before_first_send(latest_config)
}

pub fn freeze_and_launch_coordinator_run(
    coord: &PersistentCoordinator,
    session: &mut StoredTaskSession,
    catalog: &[ModelCatalogEntry],
) -> Result<String, String> {
    let (frozen_rev, _assignments) = session
        .mode_config_session
        .freeze_on_first_run(catalog)
        .map_err(|e| e.to_string())?;

    if session.state == TaskState::Draft.as_str() {
        coord
            .transition_task(
                &session.task_id,
                TaskState::Ready,
                Some("first_message_sent"),
            )
            .map_err(|e| e.to_string())?;
    } else if session.state == TaskState::Running.as_str() {
        coord
            .transition_task(
                &session.task_id,
                TaskState::WaitingUser,
                Some("follow_up_message_next_run"),
            )
            .map_err(|e| e.to_string())?;
    }

    let resource_key = format!("task:{}:{}", session.project_id, session.task_id);
    let has_external_side_effects = matches!(session.mode, TaskMode::Ops);
    let (_task_rec, run_rec) = coord
        .start_run(
            &session.task_id,
            &resource_key,
            None,
            has_external_side_effects,
        )
        .map_err(|e| e.to_string())?;

    session.state = TaskState::Running.as_str().to_string();
    session.active_run_id = Some(run_rec.run_id.clone());
    session.process_spawned = true;
    session.model_quota_consumed = true;
    session.updated_at = Utc::now().to_rfc3339();

    let _ = coord.store().append_entry(NewJournalEntry {
        task_id: session.task_id.clone(),
        run_id: Some(run_rec.run_id.clone()),
        kind: "mode_config_frozen".into(),
        payload: json!({
            "mode_config_revision": frozen_rev,
            "mode": session.mode.as_str(),
        }),
    });

    Ok(run_rec.run_id)
}

pub fn default_catalog_or_cached(cached: &[ModelCatalogEntry]) -> Vec<ModelCatalogEntry> {
    if cached.is_empty() {
        default_model_catalog()
    } else {
        cached.to_vec()
    }
}

pub fn sha256_link_url(url: &str) -> String {
    sha256_hex(url.as_bytes())
}
