use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use rj_agent_adapter::{ApprovalPolicy, CliEngine, SandboxMode};
use rj_approval::{ApprovalCliEngine, ApprovalMode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Canonical capability identifiers from 06 §6.2 Layer 3.
pub const CAP_KNOWLEDGE_READ: &str = "knowledge.read";
pub const CAP_KNOWLEDGE_SOURCE_SNIPPET_READ: &str = "knowledge.source_snippet.read";
pub const CAP_WEB_SEARCH: &str = "web.search";
pub const CAP_BROWSER: &str = "browser";
pub const CAP_COMPUTER_USE: &str = "computer_use";
pub const CAP_REPOSITORY_CHECKOUT: &str = "repository.checkout";
pub const CAP_REPOSITORY_WRITE: &str = "repository.write";
pub const CAP_ENVIRONMENT_DEPLOY: &str = "environment.deploy";
pub const CAP_EXTERNAL_SEND: &str = "external.send";

pub const ALL_ROLE_CAPABILITIES: &[&str] = &[
    CAP_KNOWLEDGE_READ,
    CAP_KNOWLEDGE_SOURCE_SNIPPET_READ,
    CAP_WEB_SEARCH,
    CAP_BROWSER,
    CAP_COMPUTER_USE,
    CAP_REPOSITORY_CHECKOUT,
    CAP_REPOSITORY_WRITE,
    CAP_ENVIRONMENT_DEPLOY,
    CAP_EXTERNAL_SEND,
];

/// Exact UI notice required by 06 §6.2 Layer 3 for unsandboxed Shell.
pub const UNSANDBOXED_SHELL_LAYER3_NOTICE: &str = "无文件系统与网络隔离";

/// Task mode enum aligned with 06 §4, §5, §7, and `contracts/desktop-api.yaml`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum TaskMode {
    Research,
    Design,
    Dev,
    Test,
    Ops,
    Custom,
}

impl TaskMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Research => "research",
            Self::Design => "design",
            Self::Dev => "dev",
            Self::Test => "test",
            Self::Ops => "ops",
            Self::Custom => "custom",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "research" => Some(Self::Research),
            "design" => Some(Self::Design),
            "dev" | "development" => Some(Self::Dev),
            "test" | "testing" => Some(Self::Test),
            "ops" | "operations" => Some(Self::Ops),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }

    pub fn is_writable_code_mode(self) -> bool {
        matches!(self, Self::Dev | Self::Test | Self::Ops | Self::Custom)
    }
}

/// Role origin / source per 06 §6.6 (`role_source`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RoleSource {
    Builtin,
    Market,
    LocalPersonal,
}

/// Origin tag within Layer 1 / 06 §6.2 & §9 (supports `ai_generated_local`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum RoleOrigin {
    #[default]
    Preset,
    Official,
    UserSubmitted,
    AiGeneratedLocal,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RoleApprovalStatus {
    Published,
    PendingReview,
    LocalDraft,
    Withdrawn,
    Revoked,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum CrossTaskMemoryPolicy {
    #[default]
    Off,
    SameProjectOnly,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    Md,
    Docx,
    Pdf,
    Xlsx,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CollaborationPosition {
    Author,
    Reviewer,
    Tester,
}

/// Ordered work step in Layer 1 (guidance) paired with optional Layer 2 confirmation flag.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleWorkStep {
    pub title: String,
    pub instruction: String,
    #[serde(default)]
    pub materials: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleReviewChecklistItem {
    pub item: String,
    pub severity: String,
}

/// Locked marketplace Skill reference in Layer 1 (06 §6.2 & §9).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkillRef {
    pub skill_id: String,
    pub name: String,
    pub version: String,
    pub content_sha256: String,
    #[serde(default)]
    pub instruction_body: String,
}

/// **Layer 1 · 指导（交给模型，软约束）** — 06 §6.2.
/// Prompt text in this layer NEVER participates in capability calculation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleGuidanceLayer {
    pub name: String,
    pub icon: String,
    pub category_tags: Vec<String>,
    pub summary: String,
    pub applicable_scenarios: Vec<String>,
    pub author: String,
    pub origin: RoleOrigin,
    pub identity_and_system_prompt: String,
    #[serde(default)]
    pub work_principles: Vec<String>,
    #[serde(default)]
    pub must_do: Vec<String>,
    #[serde(default)]
    pub must_not_do: Vec<String>,
    #[serde(default)]
    pub output_style: String,
    #[serde(default)]
    pub work_steps: Vec<RoleWorkStep>,
    #[serde(default)]
    pub review_checklist: Vec<RoleReviewChecklistItem>,
    #[serde(default)]
    pub skills: Vec<SkillRef>,
    #[serde(default)]
    pub default_knowledge_sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutputDefinition {
    pub artifact_type: String,
    #[serde(default)]
    pub section_skeleton: Vec<String>,
    #[serde(default)]
    pub export_formats: Vec<ExportFormat>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompletionCriterion {
    pub code: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CollaborationPolicy {
    pub allowed_positions: Vec<CollaborationPosition>,
    pub handoff_format: String,
    pub max_auto_rework: u32,
    pub blind_review: bool,
}

/// **Layer 2 · 流程（协调器执行，硬约束）** — 06 §6.2.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleWorkflowLayer {
    #[serde(default)]
    pub required_inputs: Vec<String>,
    pub output_definition: OutputDefinition,
    #[serde(default)]
    pub completion_criteria: Vec<CompletionCriterion>,
    #[serde(default)]
    pub confirmation_points: Vec<String>,
    pub collaboration: CollaborationPolicy,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RoleShellPolicy {
    Off,
    OsSandboxReadOnly,
    OsSandboxWorkspaceWrite,
    UnsandboxedShell,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileWriteScope {
    None,
    ArtifactsOnly,
    TestsOnly,
    AssignedWorktree,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NetworkPolicy {
    None,
    ControlledSearch,
    DomainWhitelist { domains: Vec<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpToolWhitelistEntry {
    pub service_name: String,
    pub version: String,
    pub allowed_tools: BTreeSet<String>,
    pub approved_tool_list_hash: String,
}

/// **Layer 3 · 权限（ToolBroker 与沙箱执行，硬约束）** — 06 §6.2.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RolePermissionLayer {
    #[serde(default)]
    pub requested_capabilities: BTreeSet<String>,
    pub shell: RoleShellPolicy,
    pub file_write_scope: FileWriteScope,
    pub network: NetworkPolicy,
    #[serde(default)]
    pub mcp_whitelist: Vec<McpToolWhitelistEntry>,
    #[serde(default)]
    pub declared_always_confirm_actions: BTreeSet<String>,
}

/// Additional three items + role-class metadata (06 §6.2, §6.6, §8, D18).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelRequirements {
    #[serde(default)]
    pub requires_tool_calling: bool,
    #[serde(default)]
    pub min_context_tokens: Option<u32>,
    #[serde(default)]
    pub requires_vision: bool,
    #[serde(default)]
    pub requires_reasoning: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleTestCase {
    pub title: String,
    pub input_prompt: String,
    pub expected_outcome: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleMetadataLayer {
    pub model_requirements: ModelRequirements,
    #[serde(default)]
    pub test_cases: Vec<RoleTestCase>,
    pub compatible_clis: Vec<CliEngine>,
    #[serde(default)]
    pub requires_os_sandbox: bool,
    #[serde(default)]
    pub cross_task_memory: CrossTaskMemoryPolicy,
    #[serde(default)]
    pub is_research_class: bool,
    /// True once forked from a research-class role so personal edits cannot drop the tag (06 §8).
    #[serde(default)]
    pub inherited_research_class: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleVersionContent {
    pub guidance: RoleGuidanceLayer,
    pub workflow: RoleWorkflowLayer,
    pub permissions: RolePermissionLayer,
    pub meta: RoleMetadataLayer,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleDefinition {
    pub role_id: String,
    pub category: String,
    pub author: String,
    pub source: RoleSource,
    pub builtin_mode: Option<TaskMode>,
    pub forked_from_role_id: Option<String>,
    pub forked_from_version_id: Option<String>,
    pub latest_version_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleVersion {
    pub role_version_id: String,
    pub role_id: String,
    pub version: String,
    pub content_hash: String,
    pub dependency_lock_hash: String,
    pub capability_request_hash: String,
    pub local_role_hash: Option<String>,
    pub approval_status: RoleApprovalStatus,
    pub created_at: DateTime<Utc>,
    pub content: RoleVersionContent,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleBundle {
    pub definition: RoleDefinition,
    pub version: RoleVersion,
}

/// Platform / CLI verification status matrix used during capability & compatibility checks (06 §6.3, §7.2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CliPlatformCapabilities {
    /// True only when OS sandbox (macOS Seatbelt / Windows Sandbox) is verified for this CLI.
    pub codex_os_sandbox_verified: bool,
    /// True when CLI passes 03 §2 writable dev/ops hard admission.
    pub codex_writable_dev_ops_admitted: bool,
    pub opencode_writable_dev_ops_admitted: bool,
    pub hermes_writable_dev_ops_admitted: bool,
    /// Stage C platform × CLI verification status (06 §7.2 / A16).
    #[serde(default = "default_true")]
    pub codex_stage_c_passed: bool,
    #[serde(default = "default_true")]
    pub opencode_stage_c_passed: bool,
    #[serde(default = "default_true")]
    pub hermes_stage_c_passed: bool,
    #[serde(default)]
    pub stage_c_block_reasons: BTreeMap<String, String>,
}

const EMBEDDED_PLATFORM_CAPABILITIES_JSON: &str =
    include_str!("../../../contracts/platform-capabilities.json");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlatformTargetCapabilities {
    pub codex_os_sandbox_verified: bool,
    pub codex_writable_dev_ops_admitted: bool,
    pub opencode_writable_dev_ops_admitted: bool,
    pub hermes_writable_dev_ops_admitted: bool,
    #[serde(default = "default_true")]
    pub codex_stage_c_passed: bool,
    #[serde(default = "default_true")]
    pub opencode_stage_c_passed: bool,
    #[serde(default = "default_true")]
    pub hermes_stage_c_passed: bool,
    #[serde(default)]
    pub stage_c_block_reasons: BTreeMap<String, String>,
    #[serde(default)]
    pub sandbox_mechanism: Option<String>,
    #[serde(default)]
    pub verification_status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlatformCapabilitiesMatrix {
    pub schema_version: u32,
    pub matrix_version: String,
    #[serde(default)]
    pub notes: Option<String>,
    pub targets: BTreeMap<String, PlatformTargetCapabilities>,
}

impl PlatformCapabilitiesMatrix {
    pub fn embedded() -> Result<Self, String> {
        serde_json::from_str(EMBEDDED_PLATFORM_CAPABILITIES_JSON)
            .map_err(|e| format!("failed to parse embedded platform-capabilities.json: {e}"))
    }

    pub fn from_file(path: &std::path::Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            format!(
                "failed to read platform-capabilities override '{}': {e}",
                path.display()
            )
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            format!(
                "failed to parse platform-capabilities override '{}': {e}",
                path.display()
            )
        })
    }
}

impl Default for CliPlatformCapabilities {
    fn default() -> Self {
        Self::resolve_for_host(None)
    }
}

impl CliPlatformCapabilities {
    pub fn host_target_id() -> &'static str {
        match (std::env::consts::OS, std::env::consts::ARCH) {
            ("macos", "aarch64") => "macos-arm64",
            ("macos", "x86_64") => "macos-x86_64",
            ("windows", "x86_64") => "windows-x64",
            ("linux", "x86_64") => "linux-x86_64",
            ("linux", "aarch64") => "linux-arm64",
            _ => "unknown",
        }
    }

    pub fn from_matrix_for_target(
        matrix: &PlatformCapabilitiesMatrix,
        target: &str,
    ) -> Result<Self, String> {
        let entry = matrix
            .targets
            .get(target)
            .ok_or_else(|| format!("platform-capabilities matrix missing target '{target}'"))?;
        Ok(Self {
            codex_os_sandbox_verified: entry.codex_os_sandbox_verified,
            codex_writable_dev_ops_admitted: entry.codex_writable_dev_ops_admitted,
            opencode_writable_dev_ops_admitted: entry.opencode_writable_dev_ops_admitted,
            hermes_writable_dev_ops_admitted: entry.hermes_writable_dev_ops_admitted,
            codex_stage_c_passed: entry.codex_stage_c_passed,
            opencode_stage_c_passed: entry.opencode_stage_c_passed,
            hermes_stage_c_passed: entry.hermes_stage_c_passed,
            stage_c_block_reasons: entry.stage_c_block_reasons.clone(),
        })
    }

    /// Lightweight host OS sandbox availability check (P2-72).
    pub fn probe_host_os_sandbox(target: &str) -> Result<(), String> {
        if target.starts_with("macos-") {
            if std::path::Path::new("/usr/bin/sandbox-exec").is_file() {
                return Ok(());
            }
            return Err("未检测到 macOS Seatbelt (/usr/bin/sandbox-exec)".to_string());
        }
        if target == "windows-x64" {
            let sys_root = std::env::var("SystemRoot")
                .or_else(|_| std::env::var("WINDIR"))
                .unwrap_or_else(|_| r"C:\Windows".to_string());
            let kernel32 = std::path::Path::new(&sys_root)
                .join("System32")
                .join("kernel32.dll");
            if kernel32.is_file() {
                return Ok(());
            }
            return Err("未检测到 Windows 系统运行库 (kernel32.dll)".to_string());
        }
        Ok(())
    }

    /// Monotonically tightens `self` with `other`: booleans use logical AND (can only disable,
    /// never enable), and `stage_c_block_reasons` takes the union of both maps (P1-33).
    pub fn tighten_with(&mut self, other: &Self) {
        self.codex_os_sandbox_verified &= other.codex_os_sandbox_verified;
        self.codex_writable_dev_ops_admitted &= other.codex_writable_dev_ops_admitted;
        self.opencode_writable_dev_ops_admitted &= other.opencode_writable_dev_ops_admitted;
        self.hermes_writable_dev_ops_admitted &= other.hermes_writable_dev_ops_admitted;
        self.codex_stage_c_passed &= other.codex_stage_c_passed;
        self.opencode_stage_c_passed &= other.opencode_stage_c_passed;
        self.hermes_stage_c_passed &= other.hermes_stage_c_passed;
        for (k, v) in &other.stage_c_block_reasons {
            self.stage_c_block_reasons
                .entry(k.clone())
                .and_modify(|existing| {
                    if existing != v && !existing.contains(v) {
                        *existing = format!("{existing}；{v}");
                    }
                })
                .or_insert_with(|| v.clone());
        }
    }

    fn all_disabled_with_reason(reason: String) -> Self {
        let mut reasons = BTreeMap::new();
        for k in ["codex", "opencode", "hermes"] {
            reasons.insert(k.to_string(), reason.clone());
        }
        Self {
            codex_os_sandbox_verified: false,
            codex_writable_dev_ops_admitted: false,
            opencode_writable_dev_ops_admitted: false,
            hermes_writable_dev_ops_admitted: false,
            codex_stage_c_passed: false,
            opencode_stage_c_passed: false,
            hermes_stage_c_passed: false,
            stage_c_block_reasons: reasons,
        }
    }

    /// Resolves platform capabilities from the embedded `contracts/platform-capabilities.json`
    /// baseline, monotonically tightened by any `override_path` and `RJ_PLATFORM_CAPABILITIES_PATH`
    /// (overrides can only disable capabilities, never enable them), plus runtime host probes (P1-33).
    pub fn resolve_for_host(override_path: Option<&std::path::Path>) -> Self {
        let target = Self::host_target_id();
        let mut caps = match PlatformCapabilitiesMatrix::embedded()
            .and_then(|m| Self::from_matrix_for_target(&m, target))
        {
            Ok(c) => c,
            Err(err) => Self::all_disabled_with_reason(format!("未适配目标平台 '{target}'：{err}")),
        };

        let env_override = std::env::var("RJ_PLATFORM_CAPABILITIES_PATH")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        for candidate in [override_path.map(PathBuf::from), env_override]
            .into_iter()
            .flatten()
        {
            if candidate.is_file() {
                match PlatformCapabilitiesMatrix::from_file(&candidate)
                    .and_then(|m| Self::from_matrix_for_target(&m, target))
                {
                    Ok(ov) => caps.tighten_with(&ov),
                    Err(err) => {
                        let fail_closed = Self::all_disabled_with_reason(format!(
                            "平台能力配置加载失败（fail-closed）：{err}"
                        ));
                        caps.tighten_with(&fail_closed);
                    }
                }
            }
        }

        if caps.codex_os_sandbox_verified {
            if let Err(reason) = Self::probe_host_os_sandbox(target) {
                caps.codex_os_sandbox_verified = false;
                caps.stage_c_block_reasons
                    .entry("codex_sandbox".to_string())
                    .or_insert(reason);
            }
        }
        caps
    }

    pub fn disable_cli_stage_c(&mut self, cli: CliEngine, reason: impl Into<String>) {
        let key = match cli {
            CliEngine::Codex => {
                self.codex_stage_c_passed = false;
                "codex"
            }
            CliEngine::OpenCode => {
                self.opencode_stage_c_passed = false;
                "opencode"
            }
            CliEngine::Hermes => {
                self.hermes_stage_c_passed = false;
                "hermes"
            }
        };
        self.stage_c_block_reasons
            .insert(key.to_string(), reason.into());
    }

    pub fn has_verified_os_sandbox(&self, cli: CliEngine) -> bool {
        match cli {
            CliEngine::Codex => self.codex_os_sandbox_verified,
            // 06 §3: OpenCode and Hermes have NO OS command sandbox.
            CliEngine::OpenCode | CliEngine::Hermes => false,
        }
    }

    pub fn supports_writable_dev_ops(&self, cli: CliEngine) -> bool {
        match cli {
            CliEngine::Codex => self.codex_writable_dev_ops_admitted,
            CliEngine::OpenCode => self.opencode_writable_dev_ops_admitted,
            CliEngine::Hermes => self.hermes_writable_dev_ops_admitted,
        }
    }

    pub fn is_stage_c_passed(&self, cli: CliEngine) -> bool {
        match cli {
            CliEngine::Codex => self.codex_stage_c_passed,
            CliEngine::OpenCode => self.opencode_stage_c_passed,
            CliEngine::Hermes => self.hermes_stage_c_passed,
        }
    }

    pub fn stage_c_block_reason(&self, cli: CliEngine) -> Option<String> {
        if self.is_stage_c_passed(cli) {
            return None;
        }
        let key = match cli {
            CliEngine::Codex => "codex",
            CliEngine::OpenCode => "opencode",
            CliEngine::Hermes => "hermes",
        };
        Some(
            self.stage_c_block_reasons
                .get(key)
                .cloned()
                .unwrap_or_else(|| format!("CLI '{key}' 在当前平台尚未通过阶段 C 实测")),
        )
    }
}

/// Writable directories resolved for the active project/run.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WritableRootsContext {
    pub artifacts_dir: Option<PathBuf>,
    pub tests_dir: Option<PathBuf>,
    pub worktree_dir: Option<PathBuf>,
    /// Protected directories (e.g., `$HERMES_HOME/skills`, repo `.hermes/skills`) blocked from ordinary writes.
    pub protected_skill_roots: Vec<PathBuf>,
}

/// Project authorization context used to compute `EffectiveRoleCapabilities` (06 §6.3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectCapabilityContext {
    pub project_id: String,
    pub granted_capabilities: BTreeSet<String>,
    pub external_network_enabled: bool,
    pub has_local_source_repo: bool,
    pub approval_ceiling: ApprovalMode,
    #[serde(default)]
    pub writable_roots: WritableRootsContext,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityDecision {
    pub capability: String,
    pub requested: bool,
    pub granted: bool,
    pub blocked_reason: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum IncompatibilityReasonCode {
    IncompatibleCli,
    StageCBlocked,
    HermesOpsUnsupported,
    OsSandboxRequiredUnverified,
    WritableDevOpsUnadmitted,
    RoleNotFound,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EffectiveRoleCapabilities {
    pub role_id: String,
    pub role_version_id: String,
    pub cli: CliEngine,
    pub mode: TaskMode,
    pub compatible: bool,
    pub incompatibility_reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incompatibility_codes: Vec<IncompatibilityReasonCode>,
    pub capability_decisions: Vec<CapabilityDecision>,
    pub granted_capabilities: BTreeSet<String>,
    pub effective_shell: RoleShellPolicy,
    pub shell_blocked_reason: Option<String>,
    pub unsandboxed_shell_notice: Option<String>,
    pub has_verified_os_sandbox: bool,
    pub effective_file_write_scope: FileWriteScope,
    pub write_scope_blocked_reason: Option<String>,
    pub writable_roots: Vec<PathBuf>,
    pub forbidden_write_roots: Vec<PathBuf>,
    pub effective_network: NetworkPolicy,
    pub network_blocked_reason: Option<String>,
    pub allow_network: bool,
    pub effective_memory: CrossTaskMemoryPolicy,
    pub is_research_class: bool,
    pub declared_always_confirm_actions: BTreeSet<String>,
}

impl EffectiveRoleCapabilities {
    pub fn to_approval_cli(cli: CliEngine) -> ApprovalCliEngine {
        match cli {
            CliEngine::Codex => ApprovalCliEngine::Codex,
            CliEngine::OpenCode => ApprovalCliEngine::OpenCode,
            CliEngine::Hermes => ApprovalCliEngine::Hermes,
        }
    }

    pub fn to_approval_profile(&self) -> rj_approval::EffectiveCapabilityProfile {
        let mut caps = self.granted_capabilities.clone();
        caps.insert("filesystem.read".to_string());
        if self.effective_file_write_scope != FileWriteScope::None {
            caps.insert("filesystem.write".to_string());
        }
        rj_approval::EffectiveCapabilityProfile {
            role_id: self.role_id.clone(),
            cli: Self::to_approval_cli(self.cli),
            granted_capabilities: caps,
            allow_shell: self.effective_shell != RoleShellPolicy::Off,
            has_verified_os_sandbox: self.has_verified_os_sandbox,
            sandbox_allows_write: self.effective_file_write_scope != FileWriteScope::None,
            writable_roots: self.writable_roots.clone(),
            allow_network: self.allow_network,
            role_declared_always_confirm_actions: self.declared_always_confirm_actions.clone(),
        }
    }

    pub fn to_run_role_guards(&self) -> rj_approval::RunRoleGuards {
        rj_approval::RunRoleGuards {
            is_research_class: self.is_research_class,
            forbidden_write_roots: self.forbidden_write_roots.clone(),
        }
    }

    pub fn codex_sandbox_mode(&self) -> SandboxMode {
        match self.effective_shell {
            RoleShellPolicy::OsSandboxWorkspaceWrite | RoleShellPolicy::UnsandboxedShell => {
                if self.effective_file_write_scope != FileWriteScope::None {
                    SandboxMode::WorkspaceWrite
                } else {
                    SandboxMode::ReadOnly
                }
            }
            RoleShellPolicy::OsSandboxReadOnly => SandboxMode::ReadOnly,
            RoleShellPolicy::Off => {
                if self.effective_file_write_scope != FileWriteScope::None {
                    SandboxMode::WorkspaceWrite
                } else {
                    SandboxMode::ReadOnly
                }
            }
        }
    }

    pub fn initial_approval_policy(&self, mode: ApprovalMode) -> ApprovalPolicy {
        let _ = mode;
        // C1 §4 hosted callback arbitration routes CLI approval prompts via `OnRequest`.
        ApprovalPolicy::OnRequest
    }
}

/// Model catalog entry used for 06 §5.1 compatibility validation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelCatalogEntry {
    pub model_id: String,
    pub provider_id: String,
    #[serde(default = "default_true")]
    pub supports_tool_calling: bool,
    #[serde(default)]
    pub context_window: u32,
    #[serde(default)]
    pub supports_vision: bool,
    #[serde(default)]
    pub supports_reasoning: bool,
    #[serde(default)]
    pub supports_responses_api: bool,
    #[serde(default = "default_true")]
    pub available: bool,
    #[serde(default)]
    pub emergency_disabled: bool,
}

fn default_true() -> bool {
    true
}

/// Role assignment entry inside `ModeConfig` (matches `contracts/desktop-api.yaml`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModeRoleAssignment {
    pub role_id: String,
    pub role_version_id: String,
    #[serde(default)]
    pub role_name: String,
    pub cli: CliEngine,
    pub model_id: String,
    #[serde(default = "default_true")]
    pub available: bool,
    #[serde(default)]
    pub unavailable_reason: Option<String>,
    #[serde(default = "default_author_position")]
    pub position: CollaborationPosition,
    #[serde(default)]
    pub optional: bool,
}

fn default_author_position() -> CollaborationPosition {
    CollaborationPosition::Author
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModeConfig {
    pub project_id: String,
    pub mode_config_revision: String,
    pub modes: BTreeMap<String, Vec<ModeRoleAssignment>>,
    /// Custom mode CLI default model mapping (`custom_cli_defaults[cli] = model_id`, 06 §5.1).
    #[serde(default)]
    pub custom_cli_defaults: BTreeMap<String, String>,
    /// Diversity warnings when author & reviewer in the same mode share a model (06 §5.1).
    #[serde(default)]
    pub diversity_warnings: Vec<String>,
}

/// 06 §6.6 Run traceability fields recorded on every Run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunTraceabilityFields {
    pub role_source: RoleSource,
    pub role_version_id: Option<String>,
    pub local_role_hash: Option<String>,
    pub workflow_template_version_id: Option<String>,
    pub mode_config_revision: String,
    pub cli: CliEngine,
    pub cli_version: Option<String>,
    pub model_id: String,
    pub upstream_resolved_model: Option<String>,
    pub approval_mode: ApprovalMode,
    pub approval_switch_history: Vec<String>,
}

/// Canonical SHA-256 hex digest helper for deterministic content/capability/role hashes.
pub fn canonical_sha256<T: Serialize>(value: &T) -> String {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Exact SHA-256 hex digest of raw skill markdown content (P2-75).
pub fn skill_content_sha256(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Verified locked skill content from a trusted builtin or content-addressed extension store (P2-75).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockedSkillContent {
    pub skill_id: String,
    pub name: String,
    pub version: String,
    pub content_sha256: String,
    pub skill_md: String,
}
