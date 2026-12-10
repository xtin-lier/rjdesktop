//! Role definitions, 3-layer schema, dual-layer capability computation (06 §6.3 / §8),
//! CLI conversion per C1 §3 baseline (06 §6.4), and ModeConfig distribution/freeze (06 §5).

pub mod builtins;
pub mod capability;
pub mod convert;
pub mod custom;
pub mod error;
pub mod mode_config;
pub mod types;

pub use builtins::{
    approve_role_version_as_admin, build_role_version, builtin_and_preset_roles,
    default_mode_config, default_model_catalog, fork_role_as_personal, update_personal_role,
    LocalRoleStore, LockedSkillRegistry, BUILTIN_RESEARCH_SPEC_SKILL_MD,
};
pub use capability::compute_effective_capabilities;
pub use convert::{
    convert_role_to_cli, convert_role_to_cli_with_locked_skills, preview_role_for_cli,
    render_role_instructions, CliConversionPreview, CliConversionResult, RoleConvertContext,
};
pub use custom::{
    builtin_workflow_templates, compute_effective_rework_cap, instantiate_template_to_plan,
    resolve_custom_cli_default_model, validate_custom_orchestration, CustomOrchestrationPlan,
    CustomParallelBranch, CustomParticipantSpec, CustomPlanValidationResult, CustomWorkflowNode,
    WorkflowTemplateRoleRef, WorkflowTemplateVersion, SYSTEM_HARD_MAX_REWORK,
};
pub use error::RoleError;
pub use mode_config::{
    fetch_mode_config_from_cloud, fetch_mode_config_from_cloud_with_ca,
    fetch_model_catalog_from_cloud, validate_mode_config, validate_model_for_role_and_cli,
    DraftSendCheck, ModeConfigChangeNotice, TaskModeConfigSession,
};
pub use types::{
    canonical_sha256, skill_content_sha256, CapabilityDecision, CliPlatformCapabilities,
    CollaborationPolicy, CollaborationPosition, CompletionCriterion, CrossTaskMemoryPolicy,
    EffectiveRoleCapabilities, ExportFormat, FileWriteScope, IncompatibilityReasonCode,
    LockedSkillContent, McpToolWhitelistEntry, ModeConfig, ModeRoleAssignment, ModelCatalogEntry,
    ModelRequirements, NetworkPolicy, OutputDefinition, PlatformCapabilitiesMatrix,
    PlatformTargetCapabilities, ProjectCapabilityContext, RoleApprovalStatus, RoleBundle,
    RoleDefinition, RoleGuidanceLayer, RoleMetadataLayer, RoleOrigin, RolePermissionLayer,
    RoleReviewChecklistItem, RoleShellPolicy, RoleSource, RoleTestCase, RoleVersion,
    RoleVersionContent, RoleWorkStep, RoleWorkflowLayer, RunTraceabilityFields, SkillRef, TaskMode,
    WritableRootsContext, ALL_ROLE_CAPABILITIES, CAP_BROWSER, CAP_COMPUTER_USE,
    CAP_ENVIRONMENT_DEPLOY, CAP_EXTERNAL_SEND, CAP_KNOWLEDGE_READ,
    CAP_KNOWLEDGE_SOURCE_SNIPPET_READ, CAP_REPOSITORY_CHECKOUT, CAP_REPOSITORY_WRITE,
    CAP_WEB_SEARCH, UNSANDBOXED_SHELL_LAYER3_NOTICE,
};
