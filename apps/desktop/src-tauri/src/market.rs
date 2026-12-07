//! Desktop Extension Marketplace: local selection/sanitization/upload, content-addressed
//! install (`<workspace>/.rjdesktop/<account_id>/extensions/<id>@<ver>+<hash>/`), project enable
//! & permission authorization, update/re-auth/rollback, safe uninstall, OS credential storage for
//! personal MCP slots, revocation polling, tool-lease sync, and `/` market skill resolution
//! (`05 §2, §4`, `06 §9, §14.1`, `M01, M05, M06, M08, A09, A18`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use chrono::Utc;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use rj_agent_adapter::CliEngine;
use rj_managed_git::{CredentialStore, SecretString};
use rj_roles::{
    build_role_version, canonical_sha256, skill_content_sha256, CollaborationPolicy,
    CollaborationPosition, CrossTaskMemoryPolicy, CustomWorkflowNode, FileWriteScope,
    McpToolWhitelistEntry, ModelCatalogEntry, ModelRequirements, NetworkPolicy, OutputDefinition,
    ProjectCapabilityContext, RoleApprovalStatus, RoleBundle, RoleDefinition, RoleGuidanceLayer,
    RoleMetadataLayer, RoleOrigin, RolePermissionLayer, RoleShellPolicy, RoleSource,
    RoleWorkflowLayer, SkillRef, WorkflowTemplateRoleRef, WorkflowTemplateVersion,
};
use rj_tool_broker::{hash_tools_list_array, hash_tools_list_result, ToolApprovalMetadata};
use rj_workspace::{WorkspaceBinding, WorkspaceOwner};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::task_session::{SlashCommandOptionView, TaskParticipantView};

pub const MAX_ARCHIVE_ENTRIES: usize = 500;
pub const MAX_ARCHIVE_UNCOMPRESSED_BYTES: usize = 20 * 1024 * 1024;
const MAX_COMPRESSION_RATIO: usize = 50;
pub const MAX_TOOL_LEASE_TTL_SECS: u64 = 300;
pub const MARKET_REVOCATION_EVENT_TYPES: [&str; 4] = [
    "version_revoked",
    "dependency_revoked_cascade",
    "visibility_shrunk",
    "version_withdrawn",
];
pub const EXTENSION_SANDBOX_BOUNDARY_NOTE: &str =
    "注意：扩展清单声明与权限授权不构成操作系统安全沙箱；本机/脚本扩展仍以当前系统账户边界运行。";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketCredentialSlotSpec {
    pub name: String,
    #[serde(default)]
    pub purpose: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MarketPermissionSummary {
    pub network: String,
    pub file_write: String,
    pub shell: String,
    pub browser: bool,
    pub computer_use: bool,
    pub requires_os_sandbox: bool,
    pub requested_capabilities: Vec<String>,
    pub tools: Vec<String>,
    pub credential_slots: Vec<MarketCredentialSlotSpec>,
    pub permissions_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompatibilityReport {
    pub compatible: bool,
    pub platform_ok: bool,
    pub cli_ok: bool,
    pub model_ok: bool,
    pub current_platform: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledExtensionVersion {
    pub extension_id: String,
    pub extension_version_id: String,
    pub category: String,
    pub name: String,
    pub description: String,
    pub version: String,
    pub origin: String,
    pub package_hash: String,
    pub permissions_hash: String,
    #[serde(default)]
    pub tool_list_hash: Option<String>,
    #[serde(default)]
    pub approved_mcp_tools_result_hash: Option<String>,
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub compatibility: Value,
    #[serde(default)]
    pub dependencies: Vec<MarketDependencyRef>,
    #[serde(default)]
    pub permissions: MarketPermissionSummary,
    #[serde(default)]
    pub manifest: Value,
    pub install_dir: String,
    #[serde(default)]
    pub unpacked_files: Vec<String>,
    #[serde(default)]
    pub skill_md_sha256: Option<String>,
    /// `"published" | "withdrawn" | "revoked" | "scope_revoked"`
    pub status: String,
    #[serde(default)]
    pub visibility_revision: i64,
    pub installed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketDependencyRef {
    pub extension_id: String,
    #[serde(default)]
    pub extension_version_id: String,
    pub version: String,
    #[serde(default)]
    pub content_sha256: String,
    #[serde(default)]
    pub category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviousAuthorizedVersion {
    pub version: String,
    pub extension_version_id: String,
    pub package_hash: String,
    pub permissions_hash: String,
    #[serde(default)]
    pub tool_list_hash: Option<String>,
    #[serde(default)]
    pub granted_permissions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectExtensionBinding {
    pub extension_id: String,
    pub category: String,
    pub active_version: String,
    pub active_version_id: String,
    pub package_hash: String,
    pub permissions_hash: String,
    #[serde(default)]
    pub tool_list_hash: Option<String>,
    #[serde(default)]
    pub granted_permissions: Vec<String>,
    pub authorized_by_account_id: String,
    pub authorized_at: String,
    pub enabled: bool,
    #[serde(default)]
    pub previous_version: Option<PreviousAuthorizedVersion>,
    #[serde(default)]
    pub last_verified_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MarketLocalRegistry {
    #[serde(default)]
    pub installations: BTreeMap<String, InstalledExtensionVersion>,
    #[serde(default = "default_cursor")]
    pub revocation_cursor: String,
    #[serde(default)]
    pub revoked_version_ids: BTreeSet<String>,
    #[serde(default)]
    pub scope_revoked_version_ids: BTreeSet<String>,
}

fn default_cursor() -> String {
    "0".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProjectMarketBindings {
    pub project_id: String,
    #[serde(default)]
    pub bindings: BTreeMap<String, ProjectExtensionBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedExtensionRef {
    pub extension_id: String,
    pub extension_version_id: String,
    pub version: String,
    pub category: String,
    pub package_hash: String,
    #[serde(default)]
    pub tool_list_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ActiveRunMarketPins {
    #[serde(default)]
    pub runs: BTreeMap<String, Vec<PinnedExtensionRef>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketCatalogVersionView {
    pub extension_version_id: String,
    pub version: String,
    pub package_hash: String,
    pub permissions_hash: String,
    pub tool_list_hash: Option<String>,
    pub visibility_revision: i64,
    pub compatibility: Value,
    pub dependencies: Vec<MarketDependencyRef>,
    pub compatibility_check: CompatibilityReport,
    pub installed: bool,
    pub local_status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketCatalogItemView {
    pub extension_id: String,
    pub category: String,
    pub name: String,
    pub description: String,
    pub latest_version: String,
    pub latest_version_id: String,
    pub origin: String,
    pub tags: Vec<String>,
    pub versions: Vec<MarketCatalogVersionView>,
    pub project_binding: Option<ProjectExtensionBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectLocalExtensionRequest {
    pub source_path: String,
    pub category: String,
    #[serde(default)]
    pub extension_id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub version: String,
    #[serde(default = "default_origin")]
    pub origin: String,
    #[serde(default = "default_license")]
    pub license_spdx: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub target_scope: Option<Value>,
    #[serde(default)]
    pub dependencies: Vec<MarketDependencyRef>,
    #[serde(default = "default_true")]
    pub sanitize_secrets_and_memory: bool,
}

fn default_origin() -> String {
    "user_submitted".to_string()
}

fn default_license() -> String {
    "Apache-2.0".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalExtensionPreview {
    pub extension_id: String,
    pub category: String,
    pub name: String,
    pub description: String,
    pub version: String,
    pub origin: String,
    pub license_spdx: String,
    pub tags: Vec<String>,
    pub files: Vec<String>,
    pub total_bytes: usize,
    pub content_sha256: String,
    pub permissions_hash: String,
    pub tool_list_hash: Option<String>,
    pub permissions: MarketPermissionSummary,
    pub target_scope: Value,
    pub dependencies: Vec<MarketDependencyRef>,
    pub manifest: Value,
    pub package_base64: String,
    pub sanitized_warnings: Vec<String>,
    pub blocking_issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitMarketExtensionRequest {
    pub preview: LocalExtensionPreview,
    #[serde(default)]
    pub existing_extension_id: Option<String>,
    #[serde(default = "default_true")]
    pub finalize_immediately: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitMarketExtensionResult {
    pub submission_id: String,
    pub extension_id: String,
    pub status: String,
    pub passed: Option<bool>,
    pub findings: Vec<Value>,
    pub alerts: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallMarketExtensionRequest {
    pub extension_id: String,
    pub version: String,
    #[serde(default)]
    pub install_dependencies: bool,
    #[serde(default)]
    pub platform_override_for_test: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct AuthorizedDependencyGrant {
    pub extension_id: String,
    pub version: String,
    #[serde(default)]
    pub grant_permissions: bool,
    #[serde(default)]
    pub ack_permission_increase: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingDependencyAuth {
    pub extension_id: String,
    pub extension_version_id: String,
    pub version: String,
    pub name: String,
    pub requires_reauthorization: bool,
    pub permissions: MarketPermissionSummary,
    pub added_permissions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EnableMarketExtensionRequest {
    pub extension_id: String,
    pub version: String,
    #[serde(default)]
    pub grant_permissions: bool,
    #[serde(default)]
    pub ack_permission_increase: bool,
    #[serde(default)]
    pub enable_dependencies: bool,
    #[serde(default)]
    pub authorized_dependencies: Vec<AuthorizedDependencyGrant>,
    #[serde(default)]
    pub simulate_activation_failure: bool,
    #[serde(default)]
    pub platform_override_for_test: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnableMarketExtensionOutcome {
    /// `"enabled" | "requires_authorization" | "requires_reauthorization" | "rolled_back" | "blocked"`
    pub status: String,
    pub message: String,
    pub boundary_note: String,
    pub permissions: MarketPermissionSummary,
    pub added_permissions: Vec<String>,
    #[serde(default)]
    pub pending_dependencies: Vec<PendingDependencyAuth>,
    pub binding: Option<ProjectExtensionBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketMcpCredentialStatus {
    pub extension_id: String,
    pub slot_name: String,
    pub purpose: String,
    pub configured: bool,
    pub storage_backend: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketRevocationSyncOutcome {
    pub cursor: String,
    pub full_resync_required: bool,
    pub events_processed: usize,
    pub revoked_version_ids: Vec<String>,
    pub scope_revoked_version_ids: Vec<String>,
    pub stop_run_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolLeaseSyncResult {
    pub run_id: String,
    pub ttl_seconds: u64,
    pub expires_at: String,
    pub granted_count: usize,
    pub revoked: Vec<Value>,
    pub stop_run_recommended: bool,
}

#[derive(Debug, Clone)]
pub struct AuthorizedMarketSkill {
    pub extension_id: String,
    pub extension_version_id: String,
    pub name: String,
    pub version: String,
    pub skill_md: String,
    pub skill_md_sha256: String,
    pub permissions: MarketPermissionSummary,
}

pub fn current_platform_tag() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "darwin-aarch64"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "darwin-x86_64"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "windows-x86_64"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "linux-x86_64"
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64")
    )))]
    {
        "unknown"
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("{digest:x}")
}

pub fn canonical_json_sha256(val: &Value) -> String {
    rj_tool_broker::hash_canonical_json(val)
}

pub fn compute_permissions_hash_from_manifest(manifest: &Value) -> String {
    let mut map = serde_json::Map::new();
    for key in [
        "permissions",
        "capabilities",
        "max_capabilities",
        "requested_capabilities",
        "shell",
        "file_write_scope",
        "network",
        "mcp_whitelist",
        "human_approval_actions",
        "tools",
        "credential_slots",
    ] {
        if let Some(v) = manifest.get(key) {
            map.insert(key.to_string(), v.clone());
        }
    }
    canonical_json_sha256(&Value::Object(map))
}

pub fn extract_requested_permissions(manifest: &Value) -> MarketPermissionSummary {
    let perms = manifest.get("permissions");
    let network = perms
        .and_then(|p| p.get("network"))
        .or_else(|| manifest.get("network"))
        .and_then(|v| v.as_str())
        .unwrap_or("none")
        .to_string();
    let file_write = perms
        .and_then(|p| p.get("file_write"))
        .or_else(|| manifest.get("file_write_scope"))
        .and_then(|v| v.as_str())
        .unwrap_or("none")
        .to_string();
    let shell = perms
        .and_then(|p| p.get("shell"))
        .or_else(|| manifest.get("shell"))
        .and_then(|v| v.as_str())
        .unwrap_or("disabled")
        .to_string();
    let browser = perms
        .and_then(|p| p.get("browser"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let computer_use = perms
        .and_then(|p| p.get("computer_use"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let requires_os_sandbox = manifest
        .get("requires_os_sandbox")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut req_caps: BTreeSet<String> = BTreeSet::new();
    for key in ["requested_capabilities", "max_capabilities", "capabilities"] {
        if let Some(arr) = manifest.get(key).and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    req_caps.insert(s.to_string());
                }
            }
        }
    }
    if network != "none" && !network.is_empty() {
        req_caps.insert("network".to_string());
    }
    if shell != "disabled" && shell != "off" && !shell.is_empty() {
        req_caps.insert("shell".to_string());
    }
    if file_write != "none" && !file_write.is_empty() {
        req_caps.insert(format!("file_write:{file_write}"));
    }
    if browser {
        req_caps.insert("browser".to_string());
    }
    if computer_use {
        req_caps.insert("computer_use".to_string());
    }

    let tools: Vec<String> = manifest
        .get("tools")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|t| t.get("name").and_then(|n| n.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let credential_slots: Vec<MarketCredentialSlotSpec> = manifest
        .get("credential_slots")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|c| {
                    let name = c.get("name").and_then(|n| n.as_str())?.trim().to_string();
                    if name.is_empty() {
                        return None;
                    }
                    let purpose = c
                        .get("purpose")
                        .and_then(|p| p.as_str())
                        .unwrap_or("")
                        .to_string();
                    Some(MarketCredentialSlotSpec { name, purpose })
                })
                .collect()
        })
        .unwrap_or_default();

    for slot in &credential_slots {
        req_caps.insert(format!("credential:{}", slot.name));
    }
    if let Some(arr) = perms
        .and_then(|p| p.get("display_capabilities"))
        .and_then(|v| v.as_array())
    {
        for item in arr {
            if let Some(s) = item.as_str() {
                req_caps.insert(format!("display:{s}"));
            }
        }
    }
    if let Some(arr) = perms
        .and_then(|p| p.get("readonly_data_views"))
        .and_then(|v| v.as_array())
    {
        for item in arr {
            if let Some(s) = item.as_str() {
                req_caps.insert(format!("readonly_view:{s}"));
            }
        }
    }
    if let Some(arr) = perms
        .and_then(|p| p.get("include_body_views"))
        .and_then(|v| v.as_array())
    {
        for item in arr {
            if let Some(s) = item.as_str() {
                req_caps.insert(format!("readonly_view_body:{s}"));
            }
        }
    }

    MarketPermissionSummary {
        network,
        file_write,
        shell,
        browser,
        computer_use,
        requires_os_sandbox,
        requested_capabilities: req_caps.into_iter().collect(),
        tools,
        credential_slots,
        permissions_hash: compute_permissions_hash_from_manifest(manifest),
    }
}

pub fn evaluate_compatibility(
    compat: &Value,
    manifest: &Value,
    available_clis: &[CliEngine],
    catalog: &[ModelCatalogEntry],
    platform_override: Option<&str>,
) -> CompatibilityReport {
    if manifest.get("category").and_then(|v| v.as_str()) == Some("plugin")
        || manifest.get("declaration_format_version").is_some()
    {
        let deps: Vec<MarketDependencyRef> = manifest
            .get("dependencies")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        return crate::plugin_loader::evaluate_plugin_compatibility(
            compat,
            manifest,
            &deps,
            available_clis,
            catalog,
            platform_override,
        )
        .0;
    }
    let current_plat = platform_override
        .map(str::to_string)
        .unwrap_or_else(|| current_platform_tag().to_string());
    let mut reasons = Vec::new();

    // 1. Platform check
    let mut platform_ok = true;
    if let Some(plats) = compat.get("platforms").and_then(|v| v.as_array()) {
        let allowed: Vec<String> = plats
            .iter()
            .filter_map(|p| p.as_str().map(str::to_string))
            .collect();
        if !allowed.is_empty() && !allowed.iter().any(|p| p == &current_plat) {
            platform_ok = false;
            reasons.push(format!(
                "平台不兼容：当前平台 {current_plat}，扩展仅支持 {}",
                allowed.join(", ")
            ));
        }
    }

    // 2. CLI engine check
    let mut cli_ok = true;
    let allowed_clis_val = compat
        .get("clis")
        .or_else(|| manifest.get("allowed_clis"))
        .and_then(|v| v.as_array());
    if let Some(clis) = allowed_clis_val {
        let allowed: Vec<String> = clis
            .iter()
            .filter_map(|c| c.as_str().map(|s| s.to_ascii_lowercase()))
            .collect();
        if !allowed.is_empty() {
            let avail_names: Vec<&'static str> = available_clis
                .iter()
                .map(|c| match c {
                    CliEngine::Hermes => "hermes",
                    CliEngine::OpenCode => "opencode",
                    CliEngine::Codex => "codex",
                })
                .collect();
            if !avail_names.iter().any(|a| allowed.iter().any(|x| x == a)) {
                cli_ok = false;
                reasons.push(format!(
                    "CLI 引擎不兼容：当前可用 {}，扩展仅支持 {}",
                    avail_names.join(", "),
                    allowed.join(", ")
                ));
            }
        }
    }

    // 3. Model capability check
    let mut model_ok = true;
    if let Some(mreq) = compat
        .get("model_requirements")
        .or_else(|| manifest.get("model_requirements"))
        .and_then(|v| v.as_object())
    {
        let req_vision = mreq
            .get("requires_vision")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let req_reasoning = mreq
            .get("requires_reasoning")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let min_ctx = mreq
            .get("min_context_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let matching_model = catalog.iter().any(|m| {
            m.available
                && !m.emergency_disabled
                && (!req_vision || m.supports_vision)
                && (!req_reasoning || m.supports_reasoning)
                && m.context_window >= min_ctx
        });
        if !matching_model {
            model_ok = false;
            reasons.push("模型能力不兼容：当前可用模型目录不满足视觉/推理/上下文要求".to_string());
        }
    }

    CompatibilityReport {
        compatible: platform_ok && cli_ok && model_ok,
        platform_ok,
        cli_ok,
        model_ok,
        current_platform: current_plat,
        reasons,
    }
}

/// Verifies `.rjdesktop/owner.json` directly on disk matches `expected_account_id` (`05 §4`).
pub fn verify_workspace_owner_matches(
    workspace_root: &Path,
    expected_account_id: &str,
) -> Result<(), String> {
    let owner_path = workspace_root.join(".rjdesktop").join("owner.json");
    let raw = fs::read_to_string(&owner_path).map_err(|e| {
        format!(
            "读取 workspace owner.json 失败（{}）：{e}",
            owner_path.display()
        )
    })?;
    let owner: WorkspaceOwner =
        serde_json::from_str(&raw).map_err(|e| format!("解析 workspace owner.json 失败：{e}"))?;
    if owner.account_id != expected_account_id {
        return Err(format!(
            "workspace owner.json 归属不匹配：期望 {expected_account_id}，实际 {}",
            owner.account_id
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Safe Pure-Rust ZIP Builder & Extractor (05 §3 / M03 limits)
// ---------------------------------------------------------------------------

fn write_u16_le(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_u32_le(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    bytes
        .get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    bytes
        .get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn build_deterministic_zip(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
    let mut sorted: Vec<(String, Vec<u8>)> = entries.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = Vec::new();
    let mut cd = Vec::new();

    for (name, data) in sorted {
        validate_safe_archive_relpath(&name)?;
        let name_bytes = name.as_bytes();
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&data);
        let crc = hasher.finalize();

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&data).map_err(|e| e.to_string())?;
        let compressed = encoder.finish().map_err(|e| e.to_string())?;
        let (method, payload) = if compressed.len() < data.len() {
            (8u16, compressed)
        } else {
            (0u16, data.clone())
        };

        let local_offset = out.len() as u32;
        // Local file header
        write_u32_le(&mut out, 0x04034b50);
        write_u16_le(&mut out, 20);
        write_u16_le(&mut out, 0x0800); // UTF-8
        write_u16_le(&mut out, method);
        write_u16_le(&mut out, 0);
        write_u16_le(&mut out, 0x5421);
        write_u32_le(&mut out, crc);
        write_u32_le(&mut out, payload.len() as u32);
        write_u32_le(&mut out, data.len() as u32);
        write_u16_le(&mut out, name_bytes.len() as u16);
        write_u16_le(&mut out, 0);
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&payload);

        // Central directory header
        write_u32_le(&mut cd, 0x02014b50);
        write_u16_le(&mut cd, 0x031e);
        write_u16_le(&mut cd, 20);
        write_u16_le(&mut cd, 0x0800);
        write_u16_le(&mut cd, method);
        write_u16_le(&mut cd, 0);
        write_u16_le(&mut cd, 0x5421);
        write_u32_le(&mut cd, crc);
        write_u32_le(&mut cd, payload.len() as u32);
        write_u32_le(&mut cd, data.len() as u32);
        write_u16_le(&mut cd, name_bytes.len() as u16);
        write_u16_le(&mut cd, 0);
        write_u16_le(&mut cd, 0);
        write_u16_le(&mut cd, 0);
        write_u16_le(&mut cd, 0);
        write_u32_le(&mut cd, (0o100644u32) << 16);
        write_u32_le(&mut cd, local_offset);
        cd.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&cd);

    // End of central directory
    write_u32_le(&mut out, 0x06054b50);
    write_u16_le(&mut out, 0);
    write_u16_le(&mut out, 0);
    write_u16_le(&mut out, count);
    write_u16_le(&mut out, count);
    write_u32_le(&mut out, cd_size);
    write_u32_le(&mut out, cd_offset);
    write_u16_le(&mut out, 0);
    Ok(out)
}

pub fn validate_safe_archive_relpath(raw: &str) -> Result<PathBuf, String> {
    if raw.contains('\0') {
        return Err("归档条目路径含空字节".to_string());
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(format!("归档含非法绝对路径：{raw}"));
    }
    if normalized.len() >= 2 && normalized.as_bytes()[1] == b':' {
        return Err(format!("归档含非法盘符路径：{raw}"));
    }
    let mut out = PathBuf::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!("归档含非法路径穿越：{raw}"));
        }
        out.push(seg);
    }
    if out.as_os_str().is_empty() {
        return Err(format!("归档含空路径：{raw}"));
    }
    Ok(out)
}

pub fn extract_zip_safely(bytes: &[u8], dest_dir: &Path) -> Result<Vec<String>, String> {
    // Locate EOCD scanning backwards up to 65KB + 22 bytes.
    let min_start = bytes.len().saturating_sub(65557);
    let mut eocd_off = None;
    if bytes.len() >= 22 {
        let mut i = bytes.len() - 22;
        loop {
            if read_u32_le(bytes, i) == Some(0x06054b50) {
                eocd_off = Some(i);
                break;
            }
            if i == min_start {
                break;
            }
            i -= 1;
        }
    }
    let eocd = eocd_off.ok_or_else(|| "无效 ZIP 归档：未找到 EOCD".to_string())?;
    let total_entries = read_u16_le(bytes, eocd + 10).unwrap_or(0) as usize;
    let cd_size = read_u32_le(bytes, eocd + 12).unwrap_or(0) as usize;
    let cd_offset = read_u32_le(bytes, eocd + 16).unwrap_or(0) as usize;
    if total_entries > MAX_ARCHIVE_ENTRIES {
        return Err(format!(
            "归档条目数超限（{total_entries} > {MAX_ARCHIVE_ENTRIES}）"
        ));
    }
    if cd_offset.saturating_add(cd_size) > bytes.len() {
        return Err("无效 ZIP 归档：中央目录越界".to_string());
    }

    fs::create_dir_all(dest_dir).map_err(|e| format!("创建扩展目录失败：{e}"))?;
    let mut extracted = Vec::new();
    let mut total_uncompressed: usize = 0;
    let mut pos = cd_offset;

    for _ in 0..total_entries {
        if read_u32_le(bytes, pos) != Some(0x02014b50) {
            return Err("无效 ZIP 中央目录头".to_string());
        }
        let method = read_u16_le(bytes, pos + 10).unwrap_or(0);
        let crc_expected = read_u32_le(bytes, pos + 16).unwrap_or(0);
        let comp_size = read_u32_le(bytes, pos + 20).unwrap_or(0) as usize;
        let uncomp_size = read_u32_le(bytes, pos + 24).unwrap_or(0) as usize;
        let fname_len = read_u16_le(bytes, pos + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(bytes, pos + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(bytes, pos + 32).unwrap_or(0) as usize;
        let external_attr = read_u32_le(bytes, pos + 38).unwrap_or(0);
        let local_off = read_u32_le(bytes, pos + 42).unwrap_or(0) as usize;

        let name_start = pos + 46;
        let name_end = name_start + fname_len;
        let name_bytes = bytes
            .get(name_start..name_end)
            .ok_or_else(|| "ZIP 文件名越界".to_string())?;
        let raw_name = String::from_utf8_lossy(name_bytes).to_string();
        pos = name_end + extra_len + comment_len;

        // Reject Unix symlinks (`S_IFLNK = 0o120000`).
        let unix_mode = (external_attr >> 16) & 0o170000;
        if unix_mode == 0o120000 {
            return Err(format!("归档禁止包含符号链接：{raw_name}"));
        }

        if raw_name.ends_with('/') {
            let rel = validate_safe_archive_relpath(raw_name.trim_end_matches('/'))?;
            fs::create_dir_all(dest_dir.join(rel)).map_err(|e| e.to_string())?;
            continue;
        }

        let rel = validate_safe_archive_relpath(&raw_name)?;
        if uncomp_size > MAX_ARCHIVE_UNCOMPRESSED_BYTES
            || total_uncompressed.saturating_add(uncomp_size) > MAX_ARCHIVE_UNCOMPRESSED_BYTES
        {
            return Err("归档解压体积超限（> 20 MB）".to_string());
        }
        if comp_size > 0 && uncomp_size / comp_size > MAX_COMPRESSION_RATIO {
            return Err(format!(
                "归档压缩比异常（> {MAX_COMPRESSION_RATIO}x）：{raw_name}"
            ));
        }

        if read_u32_le(bytes, local_off) != Some(0x04034b50) {
            return Err(format!("无效 ZIP 本地文件头：{raw_name}"));
        }
        let l_fname_len = read_u16_le(bytes, local_off + 26).unwrap_or(0) as usize;
        let l_extra_len = read_u16_le(bytes, local_off + 28).unwrap_or(0) as usize;
        let data_start = local_off + 30 + l_fname_len + l_extra_len;
        let data_end = data_start + comp_size;
        let comp_slice = bytes
            .get(data_start..data_end)
            .ok_or_else(|| format!("ZIP 载荷越界：{raw_name}"))?;

        let decompressed = match method {
            0 => comp_slice.to_vec(),
            8 => {
                let mut decoder = DeflateDecoder::new(comp_slice)
                    .take((MAX_ARCHIVE_UNCOMPRESSED_BYTES + 1) as u64);
                let mut buf = Vec::new();
                decoder
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("ZIP 解压失败（{raw_name}）：{e}"))?;
                if buf.len() > MAX_ARCHIVE_UNCOMPRESSED_BYTES {
                    return Err("归档流实际解压体积超限".to_string());
                }
                buf
            }
            other => return Err(format!("不支持的 ZIP 压缩方法 {other}：{raw_name}")),
        };

        total_uncompressed = total_uncompressed.saturating_add(decompressed.len());
        if total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED_BYTES {
            return Err("归档总解压体积超限（> 20 MB）".to_string());
        }
        let mut crc = crc32fast::Hasher::new();
        crc.update(&decompressed);
        if crc.finalize() != crc_expected {
            return Err(format!("ZIP CRC-32 校验失败：{raw_name}"));
        }

        let target_path = dest_dir.join(&rel);
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&target_path, &decompressed).map_err(|e| e.to_string())?;
        extracted.push(rel.to_string_lossy().replace('\\', "/"));
    }

    Ok(extracted)
}

// ---------------------------------------------------------------------------
// Local Selection, Secret/Memory Sanitization & Preview (M01, M03, D11)
// ---------------------------------------------------------------------------

fn sanitize_text_for_upload(
    raw: &str,
    rel_path: &str,
    origin: &str,
    sanitize: bool,
    warnings: &mut Vec<String>,
    blocking: &mut Vec<String>,
) -> String {
    let mut text = raw.to_string();
    let secret_prefixes = [
        ("ghp_", "[REDACTED_GH_TOKEN]"),
        ("github_pat_", "[REDACTED_GH_PAT]"),
        ("glpat-", "[REDACTED_GITLAB_PAT]"),
        ("sk-", "[REDACTED_API_KEY]"),
        ("AKIA", "[REDACTED_AWS_KEY]"),
        ("xoxb-", "[REDACTED_SLACK_TOKEN]"),
        ("xoxp-", "[REDACTED_SLACK_TOKEN]"),
    ];
    for (prefix, replacement) in secret_prefixes {
        if text.contains(prefix) {
            if sanitize {
                let mut cleaned = String::with_capacity(text.len());
                let mut rest = text.as_str();
                while let Some(idx) = rest.find(prefix) {
                    cleaned.push_str(&rest[..idx]);
                    cleaned.push_str(replacement);
                    let after = &rest[idx + prefix.len()..];
                    let token_len = after
                        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                        .unwrap_or(after.len());
                    rest = &after[token_len..];
                }
                cleaned.push_str(rest);
                text = cleaned;
                warnings.push(format!("{rel_path}: 已自动清洗凭据模式 {prefix}***"));
            } else {
                blocking.push(format!("{rel_path}: 检测到凭据模式 {prefix}***"));
            }
        }
    }

    if text.contains("PRIVATE KEY-----") {
        if sanitize {
            text = "[REDACTED_PRIVATE_KEY]".to_string();
            warnings.push(format!("{rel_path}: 已清除私钥内容"));
        } else {
            blocking.push(format!("{rel_path}: 检测到私钥"));
        }
    }

    for local_marker in ["/Users/", "/home/", "C:\\Users\\"] {
        if text.contains(local_marker) {
            if sanitize {
                text = text.replace(local_marker, "<WORKSPACE>/");
                warnings.push(format!("{rel_path}: 已清洗本机绝对路径 {local_marker}"));
            } else {
                blocking.push(format!("{rel_path}: 检测到本机绝对路径 {local_marker}"));
            }
        }
    }

    if origin == "ai_generated_local" {
        for mem_marker in [
            "session_memory",
            "conversation_history",
            "task_materials",
            ".rjdesktop",
            "HERMES_HOME",
        ] {
            if text.contains(mem_marker) {
                if sanitize {
                    let filtered_lines: Vec<&str> = text
                        .lines()
                        .filter(|line| !line.contains(mem_marker))
                        .collect();
                    text = filtered_lines.join("\n");
                    warnings.push(format!(
                        "{rel_path}: AI 本地生成扩展已清洗会话记忆/私有目录标记 '{mem_marker}'"
                    ));
                } else {
                    blocking.push(format!(
                        "{rel_path}: AI 本地生成扩展包含未清洗记忆标记 '{mem_marker}'"
                    ));
                }
            }
        }
    }

    text
}

pub fn inspect_local_extension_for_upload(
    req: &InspectLocalExtensionRequest,
) -> Result<LocalExtensionPreview, String> {
    let source = PathBuf::from(req.source_path.trim());
    if !source.exists() {
        return Err(format!("所选本地扩展路径不存在：{}", source.display()));
    }
    let cat = req.category.trim().to_ascii_lowercase();
    if !matches!(
        cat.as_str(),
        "skill" | "mcp" | "plugin" | "role" | "workflow_template"
    ) {
        return Err(format!("不支持的扩展类别：{cat}"));
    }

    let ext_id = req
        .extension_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            let slug: String = req
                .name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    }
                })
                .collect();
            let trimmed = slug.trim_matches('-');
            if trimmed.is_empty() {
                format!("ext-{cat}-custom")
            } else {
                format!("{cat}-{trimmed}")
            }
        });

    let mut warnings = Vec::new();
    let mut blocking = Vec::new();
    let mut staged_files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut manifest_opt: Option<Value> = None;
    let mut skill_md_opt: Option<String> = None;

    if source.is_file() {
        let fname = source
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("extension.json")
            .to_string();
        let raw = fs::read_to_string(&source)
            .map_err(|e| format!("读取扩展文件失败（{}）：{e}", source.display()))?;
        let cleaned = sanitize_text_for_upload(
            &raw,
            &fname,
            &req.origin,
            req.sanitize_secrets_and_memory,
            &mut warnings,
            &mut blocking,
        );
        if fname.ends_with(".json") {
            let parsed: Value = serde_json::from_str(&cleaned)
                .map_err(|e| format!("解析 {fname} JSON 失败：{e}"))?;
            manifest_opt = Some(parsed);
        } else {
            if fname.eq_ignore_ascii_case("SKILL.md") {
                skill_md_opt = Some(cleaned.clone());
            }
            staged_files.push((fname, cleaned.into_bytes()));
        }
    } else if source.is_dir() {
        let mut stack = vec![source.clone()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).map_err(|e| e.to_string())? {
                let entry = entry.map_err(|e| e.to_string())?;
                let path = entry.path();
                let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
                if meta.file_type().is_symlink() {
                    warnings.push(format!("已跳过符号链接：{}", path.display()));
                    continue;
                }
                let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if matches!(
                    fname,
                    ".git"
                        | "node_modules"
                        | ".rjdesktop"
                        | "session_memory"
                        | "conversation_history"
                ) {
                    warnings.push(format!("已跳过私有/运行期目录：{fname}"));
                    continue;
                }
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let rel = path
                    .strip_prefix(&source)
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel.contains("secret") || rel.ends_with(".env") || rel.starts_with(".env") {
                    warnings.push(format!("已自动排除敏感文件：{rel}"));
                    continue;
                }
                let raw_bytes = fs::read(&path).map_err(|e| e.to_string())?;
                if let Ok(raw_txt) = std::str::from_utf8(&raw_bytes) {
                    let cleaned = sanitize_text_for_upload(
                        raw_txt,
                        &rel,
                        &req.origin,
                        req.sanitize_secrets_and_memory,
                        &mut warnings,
                        &mut blocking,
                    );
                    if rel == "manifest.json" || rel == "rj-manifest.json" {
                        if let Ok(parsed) = serde_json::from_str::<Value>(&cleaned) {
                            manifest_opt = Some(parsed);
                        }
                    }
                    if rel == "SKILL.md" {
                        skill_md_opt = Some(cleaned.clone());
                    }
                    staged_files.push((rel, cleaned.into_bytes()));
                } else {
                    staged_files.push((rel, raw_bytes));
                }
            }
        }
    }

    let mut manifest = manifest_opt.unwrap_or_else(|| json!({}));
    if let Some(obj) = manifest.as_object_mut() {
        obj.entry("extension_id").or_insert(json!(ext_id));
        obj.entry("category").or_insert(json!(cat));
        obj.entry("version").or_insert(json!(req.version));
        obj.entry("license_spdx").or_insert(json!(req.license_spdx));
        if let Some(skill_md) = &skill_md_opt {
            obj.entry("skill_md").or_insert(json!(skill_md));
        }
        // Strip any concrete secret values inside `credential_slots`, retaining only {name, purpose}.
        if let Some(slots) = obj
            .get_mut("credential_slots")
            .and_then(|v| v.as_array_mut())
        {
            for slot in slots.iter_mut() {
                if let Some(s_obj) = slot.as_object_mut() {
                    for secret_k in ["value", "token", "secret", "api_key", "password"] {
                        if s_obj.remove(secret_k).is_some() {
                            warnings.push(format!(
                                "credential_slots 已剥离敏感字段 '{secret_k}'（仅上传名称与用途）"
                            ));
                        }
                    }
                }
            }
        }
        // Reject `latest` external dependencies per 05 §2.
        if let Some(deps) = obj.get("external_dependencies").and_then(|v| v.as_array()) {
            for d in deps {
                if d.as_str()
                    .is_some_and(|s| s.ends_with(":latest") || s == "latest")
                {
                    blocking.push("外部依赖禁止使用 latest 标签（05 §2）".to_string());
                }
            }
        }
    }

    let tool_list_hash = if cat == "mcp" {
        let tools = manifest
            .get("tools")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        if tools.is_empty() {
            blocking.push("MCP 扩展清单必须包含 tools 列表以生成 tool_list_hash".to_string());
            None
        } else {
            let h = hash_tools_list_array(&tools);
            if let Some(obj) = manifest.as_object_mut() {
                obj.insert("tool_list_hash".to_string(), json!(h));
            }
            Some(h)
        }
    } else {
        None
    };

    if !staged_files
        .iter()
        .any(|(n, _)| n == "manifest.json" || n == "rj-manifest.json")
    {
        let m_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
        staged_files.push(("manifest.json".to_string(), m_bytes));
    }

    let zip_bytes = build_deterministic_zip(&staged_files)?;
    if cat == "plugin" {
        for finding in
            crate::plugin_loader::validate_declarative_plugin_bytes(&manifest, Some(&zip_bytes))
        {
            blocking.push(format!("[{}] {}", finding.code, finding.message));
        }
    }
    let content_sha256 = sha256_hex(&zip_bytes);
    let package_base64 = base64::engine::general_purpose::STANDARD.encode(&zip_bytes);
    let permissions = extract_requested_permissions(&manifest);
    let target_scope = req
        .target_scope
        .clone()
        .unwrap_or_else(|| json!({"scope_type": "org", "project_ids": [], "account_ids": []}));
    let file_names: Vec<String> = staged_files.into_iter().map(|(n, _)| n).collect();

    Ok(LocalExtensionPreview {
        extension_id: ext_id,
        category: cat,
        name: req.name.clone(),
        description: req.description.clone(),
        version: req.version.clone(),
        origin: req.origin.clone(),
        license_spdx: req.license_spdx.clone(),
        tags: req.tags.clone(),
        files: file_names,
        total_bytes: zip_bytes.len(),
        content_sha256,
        permissions_hash: permissions.permissions_hash.clone(),
        tool_list_hash,
        permissions,
        target_scope,
        dependencies: req.dependencies.clone(),
        manifest,
        package_base64,
        sanitized_warnings: warnings,
        blocking_issues: blocking,
    })
}

// ---------------------------------------------------------------------------
// DesktopMarketService (Workspace Storage + Cloud Client + OS Credentials)
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct DesktopMarketService {
    cred_store: Arc<dyn CredentialStore>,
    http_clients: Arc<std::sync::Mutex<BTreeMap<Option<String>, reqwest::Client>>>,
    io_lock: Arc<std::sync::Mutex<()>>,
}

impl DesktopMarketService {
    pub fn new(cred_store: Arc<dyn CredentialStore>) -> Self {
        Self {
            cred_store,
            http_clients: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            io_lock: Arc::new(std::sync::Mutex::new(())),
        }
    }

    fn http_client(&self, ca_cert_path: Option<&str>) -> Result<reqwest::Client, String> {
        let key = ca_cert_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(existing) = self
            .http_clients
            .lock()
            .map_err(|_| "市场 HTTP 客户端锁不可用".to_string())?
            .get(&key)
            .cloned()
        {
            return Ok(existing);
        }
        let client =
            rj_auth::build_cloud_http_client(key.as_deref(), Duration::from_secs(30), true)
                .map_err(|e| format!("构造市场 HTTP 客户端失败：{e}"))?;
        let mut guard = self
            .http_clients
            .lock()
            .map_err(|_| "市场 HTTP 客户端锁不可用".to_string())?;
        guard.insert(key, client.clone());
        Ok(client)
    }

    fn market_dir(workspace_root: &Path, account_id: &str) -> PathBuf {
        workspace_root
            .join(".rjdesktop")
            .join(account_id)
            .join("market")
    }

    fn extensions_dir(workspace_root: &Path, account_id: &str) -> PathBuf {
        workspace_root
            .join(".rjdesktop")
            .join(account_id)
            .join("extensions")
    }

    fn registry_path(workspace_root: &Path, account_id: &str) -> PathBuf {
        Self::market_dir(workspace_root, account_id).join("registry.json")
    }

    fn binding_path(workspace_root: &Path, account_id: &str, project_id: &str) -> PathBuf {
        Self::market_dir(workspace_root, account_id)
            .join("bindings")
            .join(format!("{project_id}.json"))
    }

    fn active_pins_path(workspace_root: &Path, account_id: &str) -> PathBuf {
        Self::market_dir(workspace_root, account_id).join("active_run_pins.json")
    }

    pub fn load_registry(
        &self,
        workspace_root: &Path,
        account_id: &str,
    ) -> Result<MarketLocalRegistry, String> {
        let p = Self::registry_path(workspace_root, account_id);
        if !p.is_file() {
            return Ok(MarketLocalRegistry::default());
        }
        let raw = fs::read_to_string(&p).map_err(|e| e.to_string())?;
        serde_json::from_str(&raw).map_err(|e| format!("解析市场本地注册表失败：{e}"))
    }

    pub fn save_registry(
        &self,
        workspace_root: &Path,
        account_id: &str,
        reg: &MarketLocalRegistry,
    ) -> Result<(), String> {
        let p = Self::registry_path(workspace_root, account_id);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let body = serde_json::to_string_pretty(reg).map_err(|e| e.to_string())?;
        fs::write(&p, body).map_err(|e| e.to_string())
    }

    pub fn load_project_bindings(
        &self,
        workspace_root: &Path,
        account_id: &str,
        project_id: &str,
    ) -> Result<ProjectMarketBindings, String> {
        let p = Self::binding_path(workspace_root, account_id, project_id);
        if !p.is_file() {
            return Ok(ProjectMarketBindings {
                project_id: project_id.to_string(),
                bindings: BTreeMap::new(),
            });
        }
        let raw = fs::read_to_string(&p).map_err(|e| e.to_string())?;
        serde_json::from_str(&raw).map_err(|e| format!("解析项目扩展绑定失败：{e}"))
    }

    pub fn save_project_bindings(
        &self,
        workspace_root: &Path,
        account_id: &str,
        bindings: &ProjectMarketBindings,
    ) -> Result<(), String> {
        let p = Self::binding_path(workspace_root, account_id, &bindings.project_id);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let body = serde_json::to_string_pretty(bindings).map_err(|e| e.to_string())?;
        fs::write(&p, body).map_err(|e| e.to_string())
    }

    pub fn load_active_run_pins(
        &self,
        workspace_root: &Path,
        account_id: &str,
    ) -> Result<ActiveRunMarketPins, String> {
        let p = Self::active_pins_path(workspace_root, account_id);
        if !p.is_file() {
            return Ok(ActiveRunMarketPins::default());
        }
        let raw = fs::read_to_string(&p).map_err(|e| e.to_string())?;
        serde_json::from_str(&raw).map_err(|e| e.to_string())
    }

    pub fn save_active_run_pins(
        &self,
        workspace_root: &Path,
        account_id: &str,
        pins: &ActiveRunMarketPins,
    ) -> Result<(), String> {
        let p = Self::active_pins_path(workspace_root, account_id);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let body = serde_json::to_string_pretty(pins).map_err(|e| e.to_string())?;
        fs::write(&p, body).map_err(|e| e.to_string())
    }

    pub fn pin_active_run_extensions(
        &self,
        workspace_root: &Path,
        account_id: &str,
        run_id: &str,
        refs: Vec<PinnedExtensionRef>,
    ) -> Result<(), String> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| "market io lock poisoned".to_string())?;
        let mut pins = self.load_active_run_pins(workspace_root, account_id)?;
        if refs.is_empty() {
            pins.runs.remove(run_id);
        } else {
            pins.runs.insert(run_id.to_string(), refs);
        }
        self.save_active_run_pins(workspace_root, account_id, &pins)
    }

    pub fn release_active_run_pins(
        &self,
        workspace_root: &Path,
        account_id: &str,
        run_id: &str,
    ) -> Result<(), String> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| "market io lock poisoned".to_string())?;
        let mut pins = self.load_active_run_pins(workspace_root, account_id)?;
        pins.runs.remove(run_id);
        self.save_active_run_pins(workspace_root, account_id, &pins)
    }

    // -----------------------------------------------------------------------
    // OS Credential Storage for Personal Remote MCP Slots (M08, 05 §4)
    // -----------------------------------------------------------------------

    fn mcp_cred_key(account_id: &str, extension_id: &str, slot_name: &str) -> String {
        format!("rjdesktop.market_mcp.{account_id}.{extension_id}.{slot_name}")
    }

    pub fn set_mcp_credential(
        &self,
        account_id: &str,
        extension_id: &str,
        slot_name: &str,
        secret: &str,
    ) -> Result<MarketMcpCredentialStatus, String> {
        let wrapped = SecretString::new(secret).map_err(|e| e.to_string())?;
        let key = Self::mcp_cred_key(account_id, extension_id, slot_name);
        self.cred_store
            .store_secret(&key, &wrapped)
            .map_err(|e| e.to_string())?;
        Ok(MarketMcpCredentialStatus {
            extension_id: extension_id.to_string(),
            slot_name: slot_name.to_string(),
            purpose: String::new(),
            configured: true,
            storage_backend: self.cred_store.backend_name().to_string(),
        })
    }

    pub fn delete_mcp_credential(
        &self,
        account_id: &str,
        extension_id: &str,
        slot_name: &str,
    ) -> Result<bool, String> {
        let key = Self::mcp_cred_key(account_id, extension_id, slot_name);
        self.cred_store
            .delete_secret(&key)
            .map_err(|e| e.to_string())
    }

    pub fn list_mcp_credential_statuses(
        &self,
        workspace_root: &Path,
        account_id: &str,
        extension_id: &str,
    ) -> Result<Vec<MarketMcpCredentialStatus>, String> {
        let reg = self.load_registry(workspace_root, account_id)?;
        let inst = reg
            .installations
            .values()
            .find(|v| v.extension_id == extension_id)
            .ok_or_else(|| format!("未安装扩展 {extension_id}"))?;
        let mut out = Vec::new();
        for slot in &inst.permissions.credential_slots {
            let key = Self::mcp_cred_key(account_id, extension_id, &slot.name);
            let configured = self
                .cred_store
                .load_secret(&key)
                .map_err(|e| e.to_string())?
                .is_some();
            out.push(MarketMcpCredentialStatus {
                extension_id: extension_id.to_string(),
                slot_name: slot.name.clone(),
                purpose: slot.purpose.clone(),
                configured,
                storage_backend: self.cred_store.backend_name().to_string(),
            });
        }
        Ok(out)
    }

    pub fn load_mcp_credential_env(
        &self,
        account_id: &str,
        inst: &InstalledExtensionVersion,
    ) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        for slot in &inst.permissions.credential_slots {
            let key = Self::mcp_cred_key(account_id, &inst.extension_id, &slot.name);
            if let Ok(Some(sec)) = self.cred_store.load_secret(&key) {
                env.insert(slot.name.clone(), sec.expose().to_string());
            }
        }
        env
    }

    // -----------------------------------------------------------------------
    // Cloud Catalog, Submit, Check Reports, Withdraw (M01)
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn list_catalog(
        &self,
        cloud_base_url: &str,
        bearer_token: &str,
        ca_cert_path: Option<&str>,
        workspace_root: &Path,
        account_id: &str,
        project_id: &str,
        category: Option<&str>,
        query: Option<&str>,
        available_clis: &[CliEngine],
        catalog: &[ModelCatalogEntry],
    ) -> Result<Vec<MarketCatalogItemView>, String> {
        let client = self.http_client(ca_cert_path)?;
        let mut url = format!(
            "{}/desktop/v1/market/extensions?project_id={}",
            cloud_base_url.trim_end_matches('/'),
            url_encode(project_id)
        );
        if let Some(c) = category.filter(|s| !s.trim().is_empty()) {
            url.push_str("&category=");
            url.push_str(&url_encode(c));
        }
        if let Some(q) = query.filter(|s| !s.trim().is_empty()) {
            url.push_str("&q=");
            url.push_str(&url_encode(q));
        }
        let resp = client
            .get(&url)
            .bearer_auth(bearer_token)
            .send()
            .await
            .map_err(|e| format!("拉取扩展市场目录失败：{e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!("扩展市场目录返回 HTTP {}：{text}", status.as_u16()));
        }
        let val: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let reg = self.load_registry(workspace_root, account_id)?;
        let proj_bindings = self.load_project_bindings(workspace_root, account_id, project_id)?;

        let mut out = Vec::new();
        for ext in val
            .get("extensions")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
        {
            let ext_id = ext
                .get("extension_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let category = ext
                .get("category")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let name = ext
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or(&ext_id)
                .to_string();
            let description = ext
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let latest_version = ext
                .get("latest_version")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let latest_version_id = ext
                .get("latest_version_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let origin = ext
                .get("origin")
                .and_then(|v| v.as_str())
                .unwrap_or("preset")
                .to_string();
            let tags: Vec<String> = ext
                .get("tags")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|t| t.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();

            let mut versions_out = Vec::new();
            for v in ext
                .get("versions")
                .and_then(|x| x.as_array())
                .cloned()
                .unwrap_or_default()
            {
                let ver_id = v
                    .get("extension_version_id")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let ver = v
                    .get("version")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let pkg_hash = v
                    .get("package_hash")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let perm_hash = v
                    .get("permissions_hash")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let tl_hash = v
                    .get("tool_list_hash")
                    .and_then(|x| x.as_str())
                    .map(str::to_string);
                let vis_rev = v
                    .get("visibility_revision")
                    .and_then(|x| x.as_i64())
                    .unwrap_or(1);
                let compat = v.get("compatibility").cloned().unwrap_or_else(|| json!({}));
                let deps: Vec<MarketDependencyRef> = v
                    .get("dependencies")
                    .and_then(|d| serde_json::from_value(d.clone()).ok())
                    .unwrap_or_default();
                let compat_check =
                    evaluate_compatibility(&compat, &json!({}), available_clis, catalog, None);
                let inst_opt = reg.installations.get(&ver_id);
                versions_out.push(MarketCatalogVersionView {
                    extension_version_id: ver_id,
                    version: ver,
                    package_hash: pkg_hash,
                    permissions_hash: perm_hash,
                    tool_list_hash: tl_hash,
                    visibility_revision: vis_rev,
                    compatibility: compat,
                    dependencies: deps,
                    compatibility_check: compat_check,
                    installed: inst_opt.is_some(),
                    local_status: inst_opt.map(|i| i.status.clone()),
                });
            }

            out.push(MarketCatalogItemView {
                extension_id: ext_id.clone(),
                category,
                name,
                description,
                latest_version,
                latest_version_id,
                origin,
                tags,
                versions: versions_out,
                project_binding: proj_bindings.bindings.get(&ext_id).cloned(),
            });
        }
        Ok(out)
    }

    pub async fn submit_extension(
        &self,
        cloud_base_url: &str,
        bearer_token: &str,
        ca_cert_path: Option<&str>,
        req: &SubmitMarketExtensionRequest,
    ) -> Result<SubmitMarketExtensionResult, String> {
        if !req.preview.blocking_issues.is_empty() {
            return Err(format!(
                "扩展静态预检存在阻断项，拒绝上传：{}",
                req.preview.blocking_issues.join("；")
            ));
        }
        let client = self.http_client(ca_cert_path)?;
        let base = cloud_base_url.trim_end_matches('/');
        let url = if let Some(existing_id) = &req.existing_extension_id {
            format!("{base}/desktop/v1/market/extensions/{existing_id}/versions")
        } else {
            format!("{base}/desktop/v1/market/submissions")
        };

        let payload = json!({
            "extension_id": req.preview.extension_id,
            "category": req.preview.category,
            "name": req.preview.name,
            "description": req.preview.description,
            "version": req.preview.version,
            "origin": req.preview.origin,
            "license_spdx": req.preview.license_spdx,
            "tags": req.preview.tags,
            "content_sha256": req.preview.content_sha256,
            "package_base64": req.preview.package_base64,
            "target_scope": req.preview.target_scope,
            "dependencies": req.preview.dependencies,
            "tool_list_hash": req.preview.tool_list_hash,
            "manifest": req.preview.manifest,
        });

        let resp = client
            .post(&url)
            .bearer_auth(bearer_token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| format!("提交扩展草稿失败：{e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!("提交扩展失败（HTTP {}）：{text}", status.as_u16()));
        }
        let created: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let sub_id = created
            .get("submission_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "响应缺少 submission_id".to_string())?
            .to_string();
        let ext_id = created
            .get("extension_id")
            .and_then(|v| v.as_str())
            .unwrap_or(&req.preview.extension_id)
            .to_string();
        let mut final_status = created
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("draft")
            .to_string();
        let mut passed = None;
        let mut findings = Vec::new();
        let mut alerts = Vec::new();

        if req.finalize_immediately {
            let f_url = format!("{base}/desktop/v1/market/submissions/{sub_id}/finalize");
            let f_resp = client
                .post(&f_url)
                .bearer_auth(bearer_token)
                .send()
                .await
                .map_err(|e| format!("触发静态检查 finalize 失败：{e}"))?;
            let f_status = f_resp.status();
            let f_text = f_resp.text().await.map_err(|e| e.to_string())?;
            if !f_status.is_success() {
                return Err(format!(
                    "静态检查 finalize 失败（HTTP {}）：{f_text}",
                    f_status.as_u16()
                ));
            }
            let fv: Value = serde_json::from_str(&f_text).map_err(|e| e.to_string())?;
            final_status = fv
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or(&final_status)
                .to_string();
            passed = fv.get("passed").and_then(|v| v.as_bool());
            findings = fv
                .get("findings")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            alerts = fv
                .get("alerts")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
        }

        Ok(SubmitMarketExtensionResult {
            submission_id: sub_id,
            extension_id: ext_id,
            status: final_status,
            passed,
            findings,
            alerts,
        })
    }

    pub async fn list_my_submissions(
        &self,
        cloud_base_url: &str,
        bearer_token: &str,
        ca_cert_path: Option<&str>,
    ) -> Result<Vec<Value>, String> {
        let client = self.http_client(ca_cert_path)?;
        let url = format!(
            "{}/desktop/v1/market/submissions/mine",
            cloud_base_url.trim_end_matches('/')
        );
        let resp = client
            .get(&url)
            .bearer_auth(bearer_token)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!(
                "获取我的提交失败（HTTP {}）：{text}",
                status.as_u16()
            ));
        }
        let val: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        Ok(val
            .get("submissions")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default())
    }

    pub async fn get_submission_check_report(
        &self,
        cloud_base_url: &str,
        bearer_token: &str,
        ca_cert_path: Option<&str>,
        submission_id: &str,
    ) -> Result<Value, String> {
        let client = self.http_client(ca_cert_path)?;
        let url = format!(
            "{}/desktop/v1/market/submissions/{submission_id}/check-reports",
            cloud_base_url.trim_end_matches('/')
        );
        let resp = client
            .get(&url)
            .bearer_auth(bearer_token)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!(
                "获取静态检查报告失败（HTTP {}）：{text}",
                status.as_u16()
            ));
        }
        serde_json::from_str(&text).map_err(|e| e.to_string())
    }

    pub async fn withdraw_submission(
        &self,
        cloud_base_url: &str,
        bearer_token: &str,
        ca_cert_path: Option<&str>,
        submission_id: &str,
        concurrency_version: Option<i64>,
    ) -> Result<Value, String> {
        let client = self.http_client(ca_cert_path)?;
        let url = format!(
            "{}/desktop/v1/market/submissions/{submission_id}/withdraw",
            cloud_base_url.trim_end_matches('/')
        );
        let body = concurrency_version.map(|cv| json!({"concurrency_version": cv}));
        let mut builder = client.post(&url).bearer_auth(bearer_token);
        if let Some(b) = body {
            builder = builder.json(&b);
        }
        let resp = builder.send().await.map_err(|e| e.to_string())?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!("撤回提交失败（HTTP {}）：{text}", status.as_u16()));
        }
        serde_json::from_str(&text).map_err(|e| e.to_string())
    }

    pub async fn request_version_withdrawal(
        &self,
        cloud_base_url: &str,
        bearer_token: &str,
        ca_cert_path: Option<&str>,
        version_id: &str,
        reason: &str,
    ) -> Result<Value, String> {
        let client = self.http_client(ca_cert_path)?;
        let url = format!(
            "{}/desktop/v1/market/versions/{version_id}/withdrawal-requests",
            cloud_base_url.trim_end_matches('/')
        );
        let resp = client
            .post(&url)
            .bearer_auth(bearer_token)
            .json(&json!({"reason": reason}))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!("申请下架失败（HTTP {}）：{text}", status.as_u16()));
        }
        serde_json::from_str(&text).map_err(|e| e.to_string())
    }

    // -----------------------------------------------------------------------
    // Install, Enable/Authorize, Update/Rollback, Uninstall (M05, M06, M08)
    // -----------------------------------------------------------------------

    async fn fetch_download_descriptor(
        &self,
        cloud_base_url: &str,
        bearer_token: &str,
        ca_cert_path: Option<&str>,
        extension_id: &str,
        version: &str,
        project_id: &str,
    ) -> Result<Value, String> {
        let client = self.http_client(ca_cert_path)?;
        let url = format!(
            "{}/desktop/v1/market/extensions/{}/versions/{}/download?project_id={}",
            cloud_base_url.trim_end_matches('/'),
            url_encode(extension_id),
            url_encode(version),
            url_encode(project_id)
        );
        let resp = client
            .get(&url)
            .bearer_auth(bearer_token)
            .send()
            .await
            .map_err(|e| format!("请求云端扩展下载描述失败：{e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!(
                "云端拒绝获取扩展 {}@{}（HTTP {}）：{text}",
                extension_id,
                version,
                status.as_u16()
            ));
        }
        serde_json::from_str(&text).map_err(|e| e.to_string())
    }

    pub async fn verify_existing_binding_online(
        &self,
        cloud_base_url: &str,
        bearer_token: &str,
        ca_cert_path: Option<&str>,
        extension_id: &str,
        version: &str,
        project_id: &str,
    ) -> Result<Value, String> {
        let client = self.http_client(ca_cert_path)?;
        let url = format!(
            "{}/desktop/v1/market/extensions/{}/versions/{}/download?project_id={}&verify_existing_binding=true",
            cloud_base_url.trim_end_matches('/'),
            url_encode(extension_id),
            url_encode(version),
            url_encode(project_id)
        );
        let resp = client
            .get(&url)
            .bearer_auth(bearer_token)
            .send()
            .await
            .map_err(|e| format!("插件在线复核失败：{e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!(
                "云端拒绝插件继续使用授权 {}@{}（HTTP {}）：{text}",
                extension_id,
                version,
                status.as_u16()
            ));
        }
        let val: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let st = val.get("status").and_then(|v| v.as_str()).unwrap_or("");
        if st == "revoked" || (st != "published" && st != "withdrawn") {
            return Err(format!("插件云端状态 {st} 不允许继续展示（P6）"));
        }
        Ok(val)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn install_extension(
        &self,
        cloud_base_url: &str,
        bearer_token: &str,
        ca_cert_path: Option<&str>,
        workspace: &WorkspaceBinding,
        account_id: &str,
        project_id: &str,
        available_clis: &[CliEngine],
        catalog: &[ModelCatalogEntry],
        req: &InstallMarketExtensionRequest,
    ) -> Result<InstalledExtensionVersion, String> {
        verify_workspace_owner_matches(&workspace.root_path, account_id)?;
        let mut visited = BTreeSet::new();
        self.install_extension_recursive(
            cloud_base_url,
            bearer_token,
            ca_cert_path,
            workspace,
            account_id,
            project_id,
            available_clis,
            catalog,
            req,
            &mut visited,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    fn install_extension_recursive<'a>(
        &'a self,
        cloud_base_url: &'a str,
        bearer_token: &'a str,
        ca_cert_path: Option<&'a str>,
        workspace: &'a WorkspaceBinding,
        account_id: &'a str,
        project_id: &'a str,
        available_clis: &'a [CliEngine],
        catalog: &'a [ModelCatalogEntry],
        req: &'a InstallMarketExtensionRequest,
        visited: &'a mut BTreeSet<String>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<InstalledExtensionVersion, String>> + Send + 'a,
        >,
    > {
        Box::pin(async move {
            let visit_key = format!("{}@{}", req.extension_id, req.version);
            if !visited.insert(visit_key.clone()) {
                return Err(format!("检测到循环扩展依赖：{visit_key}"));
            }

            let reg = self.load_registry(&workspace.root_path, account_id)?;
            if let Some(existing) = reg
                .installations
                .values()
                .find(|v| v.extension_id == req.extension_id && v.version == req.version)
            {
                if reg
                    .revoked_version_ids
                    .contains(&existing.extension_version_id)
                    || existing.status == "revoked"
                {
                    return Err(format!(
                        "扩展版本 {} 已安全撤销，禁止安装",
                        existing.extension_version_id
                    ));
                }
            }

            let desc = self
                .fetch_download_descriptor(
                    cloud_base_url,
                    bearer_token,
                    ca_cert_path,
                    &req.extension_id,
                    &req.version,
                    project_id,
                )
                .await?;

            let ext_ver_id = desc
                .get("extension_version_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "下载响应缺少 extension_version_id".to_string())?
                .to_string();
            if reg.revoked_version_ids.contains(&ext_ver_id) {
                return Err(format!(
                    "扩展版本 {ext_ver_id} 在本地安全撤销名单中，禁止安装"
                ));
            }
            let status_str = desc
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("published")
                .to_string();
            if status_str != "published" {
                return Err(format!("仅允许安装 published 版本，当前状态：{status_str}"));
            }

            let category = desc
                .get("category")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let pkg_hash = desc
                .get("package_hash")
                .or_else(|| desc.get("sha256"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "下载响应缺少 package_hash".to_string())?
                .to_string();
            let perm_hash = desc
                .get("permissions_hash")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let tl_hash = desc
                .get("tool_list_hash")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let signature = desc
                .get("signature")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let vis_rev = desc
                .get("visibility_revision")
                .and_then(|v| v.as_i64())
                .unwrap_or(1);
            let mut manifest = desc.get("manifest").cloned().unwrap_or_else(|| json!({}));
            if let Some(mobj) = manifest.as_object_mut() {
                for key in [
                    "name",
                    "description",
                    "category",
                    "permissions",
                    "tools",
                    "credential_slots",
                    "role",
                    "workflow_template",
                    "skill_md",
                ] {
                    if !mobj.contains_key(key) {
                        if let Some(v) = desc.get(key) {
                            mobj.insert(key.to_string(), v.clone());
                        }
                    }
                }
            }
            let compat = desc
                .get("compatibility")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let deps: Vec<MarketDependencyRef> = desc
                .get("dependencies")
                .and_then(|d| serde_json::from_value(d.clone()).ok())
                .unwrap_or_default();

            let compat_report = evaluate_compatibility(
                &compat,
                &manifest,
                available_clis,
                catalog,
                req.platform_override_for_test.as_deref(),
            );
            if !compat_report.compatible {
                return Err(format!(
                    "扩展 {}@{} 不兼容当前环境：{}",
                    req.extension_id,
                    req.version,
                    compat_report.reasons.join("；")
                ));
            }

            // Install dependencies first if requested; otherwise refuse if any dependency is missing.
            for dep in &deps {
                let latest_reg = self.load_registry(&workspace.root_path, account_id)?;
                let already = latest_reg.installations.values().any(|i| {
                    i.extension_id == dep.extension_id
                        && i.version == dep.version
                        && i.status == "published"
                });
                if !already {
                    if !req.install_dependencies {
                        return Err(format!(
                            "缺少前置依赖 {}@{}，请先安装或勾选自动安装依赖",
                            dep.extension_id, dep.version
                        ));
                    }
                    let dep_req = InstallMarketExtensionRequest {
                        extension_id: dep.extension_id.clone(),
                        version: dep.version.clone(),
                        install_dependencies: true,
                        platform_override_for_test: req.platform_override_for_test.clone(),
                    };
                    self.install_extension_recursive(
                        cloud_base_url,
                        bearer_token,
                        ca_cert_path,
                        workspace,
                        account_id,
                        project_id,
                        available_clis,
                        catalog,
                        &dep_req,
                        visited,
                    )
                    .await?;
                }
            }

            // Fetch package bytes either from signed `/package` URL or inline `package_base64`.
            let raw_bytes_opt: Option<Vec<u8>> = if let Some(dl_url) =
                desc.get("download_url").and_then(|v| v.as_str())
            {
                let full_url = if dl_url.starts_with("http://") || dl_url.starts_with("https://") {
                    dl_url.to_string()
                } else {
                    format!("{}{}", cloud_base_url.trim_end_matches('/'), dl_url)
                };
                let client = self.http_client(ca_cert_path)?;
                let p_resp = client
                    .get(&full_url)
                    .bearer_auth(bearer_token)
                    .send()
                    .await
                    .map_err(|e| format!("下载签名扩展包失败：{e}"))?;
                if !p_resp.status().is_success() {
                    let st = p_resp.status().as_u16();
                    let err_txt = p_resp.text().await.unwrap_or_default();
                    return Err(format!("签名包下载被拒（HTTP {st}）：{err_txt}"));
                }
                Some(p_resp.bytes().await.map_err(|e| e.to_string())?.to_vec())
            } else if let Some(b64) = desc.get("package_base64").and_then(|v| v.as_str()) {
                Some(
                    base64::engine::general_purpose::STANDARD
                        .decode(b64)
                        .map_err(|e| format!("解码扩展包 base64 失败：{e}"))?,
                )
            } else {
                None
            };

            // P2-102: Verify SHA-256 strictly by mode (uploaded package vs manifest-only).
            // Never permit `canonical_json_sha256 == pkg_hash` when an uploaded package exists,
            // as that would mask tampered archive contents.
            let has_package_flag = desc.get("has_package").and_then(|v| v.as_bool());
            let has_zip_bytes = raw_bytes_opt
                .as_ref()
                .is_some_and(|b| b.starts_with(b"PK\x03\x04") || b.starts_with(b"PK\x05\x06"));
            let has_package = has_package_flag.unwrap_or(has_zip_bytes);
            if has_package {
                let bytes = raw_bytes_opt.as_ref().ok_or_else(|| {
                    format!(
                        "扩展 {}@{} 声明包含扩展包，但未获取到包字节",
                        req.extension_id, req.version
                    )
                })?;
                let bytes_sha = sha256_hex(bytes);
                if bytes_sha != pkg_hash {
                    return Err(format!(
                        "扩展包字节 SHA-256 校验失败：期望 {pkg_hash}，实际 {bytes_sha}"
                    ));
                }
            } else {
                let canon_sha = canonical_json_sha256(&manifest);
                if canon_sha != pkg_hash {
                    return Err(format!(
                        "无包扩展规范 manifest SHA-256 校验失败：期望 {pkg_hash}，实际 {canon_sha}"
                    ));
                }
                if let Some(ref bytes) = raw_bytes_opt {
                    let bytes_sha = sha256_hex(bytes);
                    if bytes_sha != pkg_hash {
                        return Err(format!(
                            "无包扩展响应体 SHA-256 校验失败：期望 {pkg_hash}，实际 {bytes_sha}"
                        ));
                    }
                }
            }

            // P1-29 (fail-closed): MCP extensions MUST carry both a non-empty approved `tool_list_hash`
            // and a non-empty `tools` array in the approved manifest whose canonical hash matches.
            let mut approved_mcp_tools_result_hash = None;
            if category == "mcp" {
                let expected_tl = tl_hash
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        format!(
                            "MCP 扩展 {}@{} 缺少经审批的 tool_list_hash，拒绝安装（fail-closed）",
                            req.extension_id, req.version
                        )
                    })?;
                let tools = manifest
                    .get("tools")
                    .and_then(|v| v.as_array())
                    .filter(|a| !a.is_empty())
                    .ok_or_else(|| {
                        format!(
                            "MCP 扩展 {}@{} 的已审批 manifest 缺少非空 tools，拒绝安装（fail-closed）",
                            req.extension_id, req.version
                        )
                    })?;
                let computed_array_hash = hash_tools_list_array(tools);
                if computed_array_hash != expected_tl {
                    return Err(format!(
                        "MCP 工具清单哈希校验失败：期望 {expected_tl}，实际 {computed_array_hash}"
                    ));
                }
                approved_mcp_tools_result_hash =
                    Some(hash_tools_list_result(&json!({ "tools": tools })));
            }

            if category == "plugin" {
                let plugin_findings = crate::plugin_loader::validate_declarative_plugin_bytes(
                    &manifest,
                    raw_bytes_opt.as_deref(),
                );
                if !plugin_findings.is_empty() {
                    let details: Vec<String> = plugin_findings
                        .into_iter()
                        .map(|f| format!("[{}] {}", f.code, f.message))
                        .collect();
                    return Err(format!(
                        "声明式插件 {}@{} 契约校验失败（P5/P7，fail-closed）：{}",
                        req.extension_id,
                        req.version,
                        details.join("；")
                    ));
                }
            }

            // Unpack into content-addressed storage:
            // `<workspace>/.rjdesktop/<account_id>/extensions/<id>@<ver>+<hash>/`
            let dir_name = format!("{}@{}+{}", req.extension_id, req.version, pkg_hash);
            let install_dir =
                Self::extensions_dir(&workspace.root_path, account_id).join(&dir_name);
            fs::create_dir_all(&install_dir).map_err(|e| e.to_string())?;

            let mut unpacked_files = Vec::new();
            if let Some(ref bytes) = raw_bytes_opt {
                if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
                    unpacked_files = extract_zip_safely(bytes, &install_dir)?;
                }
            }
            // P1-29: Effective manifest comes STRICTLY from cloud-approved `manifest`.
            // NEVER merge any security/execution keys from unpacked `manifest.json`;
            // reject installation if archive `manifest.json` tries to inject unapproved or mismatched
            // security/execution fields.
            let unpacked_manifest_path = install_dir.join("manifest.json");
            if unpacked_manifest_path.is_file() {
                let raw_m = fs::read_to_string(&unpacked_manifest_path)
                    .map_err(|e| format!("读取包内 manifest.json 失败：{e}"))?;
                let zip_val: Value = serde_json::from_str(&raw_m)
                    .map_err(|e| format!("解析包内 manifest.json 失败：{e}"))?;
                let zip_m = zip_val
                    .as_object()
                    .ok_or_else(|| "包内 manifest.json 必须是 JSON 对象".to_string())?;
                let approved_obj = manifest.as_object();
                const SECURITY_OR_EXEC_KEYS: &[&str] = &[
                    "tools",
                    "tool_list_hash",
                    "permissions",
                    "capabilities",
                    "max_capabilities",
                    "requested_capabilities",
                    "shell",
                    "file_write_scope",
                    "network",
                    "mcp_whitelist",
                    "human_approval_actions",
                    "credential_slots",
                    "stdio_command",
                    "stdio_args",
                    "remote_url",
                    "transport",
                    "role_id",
                    "role_version_id",
                    "template_id",
                    "template_version_id",
                    "is_research_class",
                    "requires_os_sandbox",
                    "allowed_clis",
                    "skills",
                    "dependencies",
                    "role",
                    "workflow_template",
                    "role_refs",
                    "nodes",
                    "skill_md",
                ];
                for k in SECURITY_OR_EXEC_KEYS {
                    if let Some(zv) = zip_m.get(*k) {
                        match approved_obj.and_then(|m| m.get(*k)) {
                            None => {
                                let _ = fs::remove_dir_all(&install_dir);
                                return Err(format!(
                                    "包内 manifest.json 包含未在已审批 manifest 中声明的安全/执行字段 `{k}`（fail-closed）"
                                ));
                            }
                            Some(av) if av != zv => {
                                let _ = fs::remove_dir_all(&install_dir);
                                return Err(format!(
                                    "包内 manifest.json 字段 `{k}` 与云端已审批 manifest 不一致（fail-closed）"
                                ));
                            }
                            Some(_) => {}
                        }
                    }
                }
                if category == "plugin" {
                    for (k, zv) in zip_m {
                        let approved_val = approved_obj.and_then(|m| m.get(k));
                        if approved_val != Some(zv) {
                            let _ = fs::remove_dir_all(&install_dir);
                            return Err(format!(
                                "声明式插件包内 manifest.json 字段 `{k}` 与云端已审批 manifest 不一致或为未声明字段（P7，fail-closed）"
                            ));
                        }
                    }
                }
            }
            if category == "plugin" {
                if let Some(assets) = manifest.get("static_assets").and_then(|v| v.as_array()) {
                    for asset in assets {
                        let rel_s = asset.get("path").and_then(|v| v.as_str()).unwrap_or("");
                        let expected_sha =
                            asset.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
                        let safe_rel = validate_safe_archive_relpath(rel_s)?;
                        let fp = install_dir.join(safe_rel);
                        if !fp.is_file() {
                            let _ = fs::remove_dir_all(&install_dir);
                            return Err(format!(
                                "声明式插件缺少声明的静态资源文件：{rel_s}（P2/P7）"
                            ));
                        }
                        let actual_sha = sha256_hex(&fs::read(&fp).map_err(|e| e.to_string())?);
                        if actual_sha != expected_sha {
                            let _ = fs::remove_dir_all(&install_dir);
                            return Err(format!("声明式插件静态资源 {rel_s} SHA-256 校验失败"));
                        }
                    }
                }
            }

            // Ensure SKILL.md exists for `skill` category so `LockedSkillRegistry::with_workspace_extensions` loads it.
            let mut skill_md_sha = None;
            if category == "skill" {
                let skill_md_path = install_dir.join("SKILL.md");
                let skill_text = if skill_md_path.is_file() {
                    fs::read_to_string(&skill_md_path).map_err(|e| e.to_string())?
                } else {
                    let from_manifest = manifest
                        .get("skill_md")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if !from_manifest.is_empty() {
                        fs::write(&skill_md_path, &from_manifest).map_err(|e| e.to_string())?;
                        unpacked_files.push("SKILL.md".to_string());
                    }
                    from_manifest
                };
                if !skill_text.is_empty() {
                    skill_md_sha = Some(skill_content_sha256(&skill_text));
                }
            }

            let permissions = extract_requested_permissions(&manifest);
            let final_perm_hash = if !perm_hash.is_empty() {
                perm_hash
            } else {
                permissions.permissions_hash.clone()
            };

            let name = manifest
                .get("role_name")
                .or_else(|| manifest.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or(&req.extension_id)
                .to_string();
            let description = manifest
                .get("description")
                .or_else(|| manifest.get("summary"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let origin = manifest
                .get("origin")
                .and_then(|v| v.as_str())
                .unwrap_or("preset")
                .to_string();

            let inst = InstalledExtensionVersion {
                extension_id: req.extension_id.clone(),
                extension_version_id: ext_ver_id.clone(),
                category,
                name,
                description,
                version: req.version.clone(),
                origin,
                package_hash: pkg_hash,
                permissions_hash: final_perm_hash,
                tool_list_hash: tl_hash,
                approved_mcp_tools_result_hash,
                signature,
                compatibility: compat,
                dependencies: deps,
                permissions,
                manifest,
                install_dir: install_dir.to_string_lossy().into_owned(),
                unpacked_files,
                skill_md_sha256: skill_md_sha,
                status: "published".to_string(),
                visibility_revision: vis_rev,
                installed_at: Utc::now().to_rfc3339(),
            };

            // Write `rj-manifest.json` inside the content-addressed directory.
            let manifest_disk = serde_json::to_string_pretty(&inst).map_err(|e| e.to_string())?;
            fs::write(install_dir.join("rj-manifest.json"), manifest_disk)
                .map_err(|e| e.to_string())?;

            {
                let _guard = self
                    .io_lock
                    .lock()
                    .map_err(|_| "market io lock poisoned".to_string())?;
                let mut reg_mut = self.load_registry(&workspace.root_path, account_id)?;
                reg_mut.installations.insert(ext_ver_id, inst.clone());
                self.save_registry(&workspace.root_path, account_id, &reg_mut)?;
            }

            Ok(inst)
        })
    }

    fn collect_pending_dependency_auths(
        reg: &MarketLocalRegistry,
        proj_bindings: &ProjectMarketBindings,
        root: &InstalledExtensionVersion,
        authorized_dependencies: &[AuthorizedDependencyGrant],
    ) -> Result<Vec<PendingDependencyAuth>, String> {
        let mut pending = Vec::new();
        let mut visited: BTreeSet<(String, String)> = BTreeSet::new();
        let mut stack: Vec<MarketDependencyRef> = root.dependencies.iter().rev().cloned().collect();
        while let Some(dep) = stack.pop() {
            let key = (dep.extension_id.clone(), dep.version.clone());
            if !visited.insert(key) {
                continue;
            }
            let dep_inst = reg
                .installations
                .values()
                .find(|v| v.extension_id == dep.extension_id && v.version == dep.version)
                .ok_or_else(|| {
                    format!(
                        "依赖扩展 {}@{} 尚未在本地安装，请先安装后再启用",
                        dep.extension_id, dep.version
                    )
                })?;

            // Queue transitive dependencies regardless of whether this node is enabled.
            for sub_dep in dep_inst.dependencies.iter().rev() {
                stack.push(sub_dep.clone());
            }

            let existing_dep = proj_bindings.bindings.get(&dep.extension_id);
            let already_enabled_exact =
                existing_dep.is_some_and(|b| b.enabled && b.active_version == dep.version);
            if already_enabled_exact {
                continue;
            }

            let grant = authorized_dependencies
                .iter()
                .find(|g| g.extension_id == dep.extension_id && g.version == dep.version);

            if let Some(ex) = existing_dep {
                let old_set: BTreeSet<String> = ex.granted_permissions.iter().cloned().collect();
                let added: Vec<String> = dep_inst
                    .permissions
                    .requested_capabilities
                    .iter()
                    .filter(|c| !old_set.contains(*c))
                    .cloned()
                    .collect();
                let perm_changed =
                    ex.permissions_hash != dep_inst.permissions_hash || !added.is_empty();
                let needs_ack = perm_changed && !grant.is_some_and(|g| g.ack_permission_increase);
                let needs_reenable_grant =
                    !ex.enabled && !perm_changed && !grant.is_some_and(|g| g.grant_permissions);
                if needs_ack || needs_reenable_grant {
                    pending.push(PendingDependencyAuth {
                        extension_id: dep_inst.extension_id.clone(),
                        extension_version_id: dep_inst.extension_version_id.clone(),
                        version: dep_inst.version.clone(),
                        name: dep_inst.name.clone(),
                        requires_reauthorization: perm_changed,
                        permissions: dep_inst.permissions.clone(),
                        added_permissions: if perm_changed {
                            added
                        } else {
                            dep_inst.permissions.requested_capabilities.clone()
                        },
                    });
                }
            } else if !grant.is_some_and(|g| g.grant_permissions) {
                pending.push(PendingDependencyAuth {
                    extension_id: dep_inst.extension_id.clone(),
                    extension_version_id: dep_inst.extension_version_id.clone(),
                    version: dep_inst.version.clone(),
                    name: dep_inst.name.clone(),
                    requires_reauthorization: false,
                    permissions: dep_inst.permissions.clone(),
                    added_permissions: dep_inst.permissions.requested_capabilities.clone(),
                });
            }
        }
        Ok(pending)
    }

    async fn record_cloud_binding(
        &self,
        cloud_base_url: &str,
        bearer_token: &str,
        ca_cert_path: Option<&str>,
        project_id: &str,
        extension_id: &str,
        version: &str,
    ) -> Result<(), String> {
        if cloud_base_url.trim().is_empty() || bearer_token.trim().is_empty() {
            return Ok(());
        }
        let client = self.http_client(ca_cert_path)?;
        let url = format!(
            "{}/desktop/v1/market/bindings",
            cloud_base_url.trim_end_matches('/')
        );
        let resp = client
            .post(&url)
            .bearer_auth(bearer_token)
            .json(&json!({
                "project_id": project_id,
                "extension_id": extension_id,
                "version": version,
            }))
            .send()
            .await
            .map_err(|e| format!("记录云端扩展绑定失败：{e}"))?;
        if !resp.status().is_success() {
            let st = resp.status().as_u16();
            let err_txt = resp.text().await.unwrap_or_default();
            return Err(format!("云端拒绝记录扩展绑定（HTTP {st}）：{err_txt}"));
        }
        Ok(())
    }

    pub async fn remove_cloud_binding(
        &self,
        cloud_base_url: &str,
        bearer_token: &str,
        ca_cert_path: Option<&str>,
        project_id: &str,
        extension_id: &str,
    ) -> Result<(), String> {
        if cloud_base_url.trim().is_empty() || bearer_token.trim().is_empty() {
            return Ok(());
        }
        let client = self.http_client(ca_cert_path)?;
        let url = format!(
            "{}/desktop/v1/market/bindings/{}?project_id={}",
            cloud_base_url.trim_end_matches('/'),
            url_encode(extension_id),
            url_encode(project_id),
        );
        let resp = client
            .delete(&url)
            .bearer_auth(bearer_token)
            .send()
            .await
            .map_err(|e| format!("删除云端扩展绑定失败：{e}"))?;
        if !resp.status().is_success() {
            let st = resp.status().as_u16();
            let err_txt = resp.text().await.unwrap_or_default();
            return Err(format!("云端删除扩展绑定失败（HTTP {st}）：{err_txt}"));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn enable_extension(
        &self,
        cloud_base_url: &str,
        bearer_token: &str,
        ca_cert_path: Option<&str>,
        workspace: &WorkspaceBinding,
        account_id: &str,
        project_ctx: &ProjectCapabilityContext,
        available_clis: &[CliEngine],
        catalog: &[ModelCatalogEntry],
        req: &EnableMarketExtensionRequest,
    ) -> Result<EnableMarketExtensionOutcome, String> {
        verify_workspace_owner_matches(&workspace.root_path, account_id)?;
        let reg = self.load_registry(&workspace.root_path, account_id)?;
        let inst = reg
            .installations
            .values()
            .find(|v| v.extension_id == req.extension_id && v.version == req.version)
            .cloned()
            .ok_or_else(|| {
                format!(
                    "扩展 {}@{} 尚未在本地安装，请先安装后再启用",
                    req.extension_id, req.version
                )
            })?;

        if reg.revoked_version_ids.contains(&inst.extension_version_id) || inst.status == "revoked"
        {
            return Ok(EnableMarketExtensionOutcome {
                status: "blocked".to_string(),
                message: format!(
                    "扩展版本 {} 已被安全撤销，禁止启用",
                    inst.extension_version_id
                ),
                boundary_note: EXTENSION_SANDBOX_BOUNDARY_NOTE.to_string(),
                permissions: inst.permissions.clone(),
                added_permissions: Vec::new(),
                pending_dependencies: Vec::new(),
                binding: None,
            });
        }

        // P1-29: MCP extension MUST have approved `tool_list_hash`, `approved_mcp_tools_result_hash`,
        // and non-empty `tools` before it may be enabled.
        if inst.category == "mcp" {
            let has_tl = inst
                .tool_list_hash
                .as_deref()
                .is_some_and(|h| !h.trim().is_empty());
            let has_approved = inst
                .approved_mcp_tools_result_hash
                .as_deref()
                .is_some_and(|h| !h.trim().is_empty());
            let has_tools = inst
                .manifest
                .get("tools")
                .and_then(|v| v.as_array())
                .is_some_and(|a| !a.is_empty());
            if !has_tl || !has_approved || !has_tools {
                return Ok(EnableMarketExtensionOutcome {
                    status: "blocked".to_string(),
                    message: format!(
                        "MCP 扩展 {}@{} 缺少经审批的 tools 清单或 tool_list_hash，拒绝启用（fail-closed）",
                        inst.extension_id, inst.version
                    ),
                    boundary_note: EXTENSION_SANDBOX_BOUNDARY_NOTE.to_string(),
                    permissions: inst.permissions.clone(),
                    added_permissions: Vec::new(),
                    pending_dependencies: Vec::new(),
                    binding: None,
                });
            }
        }

        if inst.category == "plugin" {
            let plugin_findings =
                crate::plugin_loader::validate_declarative_plugin_bytes(&inst.manifest, None);
            if !plugin_findings.is_empty()
                || inst.permissions.network != "none"
                || inst.permissions.file_write != "none"
                || (inst.permissions.shell != "disabled" && inst.permissions.shell != "off")
                || inst.permissions.browser
                || inst.permissions.computer_use
                || !inst.permissions.tools.is_empty()
            {
                return Ok(EnableMarketExtensionOutcome {
                    status: "blocked".to_string(),
                    message: format!(
                        "声明式插件 {}@{} 含禁止的权限、入口或 schema 违例（P5/P7，fail-closed）",
                        inst.extension_id, inst.version
                    ),
                    boundary_note: EXTENSION_SANDBOX_BOUNDARY_NOTE.to_string(),
                    permissions: inst.permissions.clone(),
                    added_permissions: Vec::new(),
                    pending_dependencies: Vec::new(),
                    binding: None,
                });
            }
        }

        // Verify live cloud status & ACL before enabling (05 §4: offline cannot start new managed tasks).
        let live_desc = self
            .fetch_download_descriptor(
                cloud_base_url,
                bearer_token,
                ca_cert_path,
                &req.extension_id,
                &req.version,
                &project_ctx.project_id,
            )
            .await?;
        let live_status = live_desc
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        if live_status != "published" {
            return Ok(EnableMarketExtensionOutcome {
                status: "blocked".to_string(),
                message: format!("云端当前状态为 {live_status}，无法在新项目启用"),
                boundary_note: EXTENSION_SANDBOX_BOUNDARY_NOTE.to_string(),
                permissions: inst.permissions.clone(),
                added_permissions: Vec::new(),
                pending_dependencies: Vec::new(),
                binding: None,
            });
        }

        let compat_report = evaluate_compatibility(
            &inst.compatibility,
            &inst.manifest,
            available_clis,
            catalog,
            req.platform_override_for_test.as_deref(),
        );
        if !compat_report.compatible {
            return Ok(EnableMarketExtensionOutcome {
                status: "blocked".to_string(),
                message: format!("兼容检查未通过：{}", compat_report.reasons.join("；")),
                boundary_note: EXTENSION_SANDBOX_BOUNDARY_NOTE.to_string(),
                permissions: inst.permissions.clone(),
                added_permissions: Vec::new(),
                pending_dependencies: Vec::new(),
                binding: None,
            });
        }

        // Enforce project policy limits (market approval != project capability grant, M05).
        if inst.permissions.network != "none"
            && !inst.permissions.network.is_empty()
            && !project_ctx.external_network_enabled
        {
            return Ok(EnableMarketExtensionOutcome {
                status: "blocked".to_string(),
                message: "当前项目已关闭外网，拒绝启用要求网络权限的扩展（M05）".to_string(),
                boundary_note: EXTENSION_SANDBOX_BOUNDARY_NOTE.to_string(),
                permissions: inst.permissions.clone(),
                added_permissions: Vec::new(),
                pending_dependencies: Vec::new(),
                binding: None,
            });
        }

        let mut proj_bindings =
            self.load_project_bindings(&workspace.root_path, account_id, &project_ctx.project_id)?;
        let existing_opt = proj_bindings.bindings.get(&req.extension_id).cloned();

        // P1-30: Evaluate both parent authorization and all dependency authorizations separately.
        // Never silently grant or acknowledge permission increases for dependencies.
        let pending_deps = Self::collect_pending_dependency_auths(
            &reg,
            &proj_bindings,
            &inst,
            &req.authorized_dependencies,
        )?;

        let (parent_needs_reauth, parent_needs_first_auth, parent_added) =
            if let Some(ref existing) = existing_opt {
                let old_set: BTreeSet<String> =
                    existing.granted_permissions.iter().cloned().collect();
                let added: Vec<String> = inst
                    .permissions
                    .requested_capabilities
                    .iter()
                    .filter(|c| !old_set.contains(*c))
                    .cloned()
                    .collect();
                let perm_changed =
                    existing.permissions_hash != inst.permissions_hash || !added.is_empty();
                let reauth = perm_changed && !req.ack_permission_increase;
                let first_when_disabled =
                    !existing.enabled && !perm_changed && !req.grant_permissions;
                (
                    reauth,
                    first_when_disabled,
                    if reauth {
                        added
                    } else if first_when_disabled {
                        inst.permissions.requested_capabilities.clone()
                    } else {
                        Vec::new()
                    },
                )
            } else {
                (
                    false,
                    !req.grant_permissions,
                    inst.permissions.requested_capabilities.clone(),
                )
            };

        if !pending_deps.is_empty() && !req.enable_dependencies {
            let dep_desc: Vec<String> = pending_deps
                .iter()
                .map(|d| format!("{}@{}", d.extension_id, d.version))
                .collect();
            return Ok(EnableMarketExtensionOutcome {
                status: "blocked".to_string(),
                message: format!(
                    "依赖扩展 {} 尚未在本项目启用或未授权，请先逐项确认依赖及权限",
                    dep_desc.join("、")
                ),
                boundary_note: EXTENSION_SANDBOX_BOUNDARY_NOTE.to_string(),
                permissions: inst.permissions.clone(),
                added_permissions: parent_added,
                pending_dependencies: pending_deps,
                binding: existing_opt,
            });
        }

        if parent_needs_reauth || parent_needs_first_auth || !pending_deps.is_empty() {
            let any_reauth =
                parent_needs_reauth || pending_deps.iter().any(|d| d.requires_reauthorization);
            let status = if any_reauth {
                "requires_reauthorization"
            } else {
                "requires_authorization"
            };
            let mut parts = Vec::new();
            if parent_needs_reauth {
                parts.push(format!(
                    "{}@{} 权限相对旧版本发生变化：{}",
                    inst.extension_id,
                    inst.version,
                    if parent_added.is_empty() {
                        "权限哈希变更".to_string()
                    } else {
                        parent_added.join(", ")
                    }
                ));
            } else if parent_needs_first_auth {
                parts.push(format!(
                    "主扩展 {}@{} 请求权限：{}",
                    inst.extension_id,
                    inst.version,
                    if inst.permissions.requested_capabilities.is_empty() {
                        "仅只读/无特权".to_string()
                    } else {
                        inst.permissions.requested_capabilities.join(", ")
                    }
                ));
            }
            for pd in &pending_deps {
                let kind = if pd.requires_reauthorization {
                    "升级新增权限"
                } else {
                    "首次启用依赖权限"
                };
                parts.push(format!(
                    "依赖 {}@{}（{}）：{}",
                    pd.extension_id,
                    pd.version,
                    kind,
                    if pd.added_permissions.is_empty() {
                        "仅只读/无特权".to_string()
                    } else {
                        pd.added_permissions.join(", ")
                    }
                ));
            }
            return Ok(EnableMarketExtensionOutcome {
                status: status.to_string(),
                message: format!("须用户逐项确认授权后方可启用：{}", parts.join("；")),
                boundary_note: EXTENSION_SANDBOX_BOUNDARY_NOTE.to_string(),
                permissions: inst.permissions.clone(),
                added_permissions: parent_added,
                pending_dependencies: pending_deps,
                binding: existing_opt,
            });
        }

        // Enable dependencies using ONLY explicit user grants from `req.authorized_dependencies`.
        for dep in &inst.dependencies {
            let dep_enabled = proj_bindings
                .bindings
                .get(&dep.extension_id)
                .is_some_and(|b| b.enabled && b.active_version == dep.version);
            if !dep_enabled {
                if !req.enable_dependencies {
                    return Ok(EnableMarketExtensionOutcome {
                        status: "blocked".to_string(),
                        message: format!(
                            "依赖扩展 {}@{} 尚未在本项目启用，请先启用依赖",
                            dep.extension_id, dep.version
                        ),
                        boundary_note: EXTENSION_SANDBOX_BOUNDARY_NOTE.to_string(),
                        permissions: inst.permissions.clone(),
                        added_permissions: Vec::new(),
                        pending_dependencies: Vec::new(),
                        binding: existing_opt,
                    });
                }
                let grant = req
                    .authorized_dependencies
                    .iter()
                    .find(|g| g.extension_id == dep.extension_id && g.version == dep.version);
                let dep_req = EnableMarketExtensionRequest {
                    extension_id: dep.extension_id.clone(),
                    version: dep.version.clone(),
                    grant_permissions: grant.is_some_and(|g| g.grant_permissions),
                    ack_permission_increase: grant.is_some_and(|g| g.ack_permission_increase),
                    enable_dependencies: true,
                    authorized_dependencies: req.authorized_dependencies.clone(),
                    simulate_activation_failure: false,
                    platform_override_for_test: req.platform_override_for_test.clone(),
                };
                let dep_res = Box::pin(self.enable_extension(
                    cloud_base_url,
                    bearer_token,
                    ca_cert_path,
                    workspace,
                    account_id,
                    project_ctx,
                    available_clis,
                    catalog,
                    &dep_req,
                ))
                .await?;
                if dep_res.status != "enabled" {
                    return Ok(dep_res);
                }
                proj_bindings = self.load_project_bindings(
                    &workspace.root_path,
                    account_id,
                    &project_ctx.project_id,
                )?;
            }
        }

        // Simulated or runtime activation failure triggers automatic rollback to previous still-approved version (M06).
        if req.simulate_activation_failure {
            if let Some(ref prev) = existing_opt {
                if !reg.revoked_version_ids.contains(&prev.active_version_id) {
                    return Ok(EnableMarketExtensionOutcome {
                        status: "rolled_back".to_string(),
                        message: format!(
                            "新版 {} 激活失败，已保留并恢复先前仍获准版本 {}",
                            inst.version, prev.active_version
                        ),
                        boundary_note: EXTENSION_SANDBOX_BOUNDARY_NOTE.to_string(),
                        permissions: inst.permissions.clone(),
                        added_permissions: Vec::new(),
                        pending_dependencies: Vec::new(),
                        binding: Some(prev.clone()),
                    });
                }
            }
            return Ok(EnableMarketExtensionOutcome {
                status: "blocked".to_string(),
                message: format!("版本 {} 激活失败且无可用的未撤销回退版本", inst.version),
                boundary_note: EXTENSION_SANDBOX_BOUNDARY_NOTE.to_string(),
                permissions: inst.permissions.clone(),
                added_permissions: Vec::new(),
                pending_dependencies: Vec::new(),
                binding: None,
            });
        }

        self.record_cloud_binding(
            cloud_base_url,
            bearer_token,
            ca_cert_path,
            &project_ctx.project_id,
            &inst.extension_id,
            &inst.version,
        )
        .await?;

        let previous_version = existing_opt.as_ref().and_then(|ex| {
            if ex.active_version_id != inst.extension_version_id {
                Some(PreviousAuthorizedVersion {
                    version: ex.active_version.clone(),
                    extension_version_id: ex.active_version_id.clone(),
                    package_hash: ex.package_hash.clone(),
                    permissions_hash: ex.permissions_hash.clone(),
                    tool_list_hash: ex.tool_list_hash.clone(),
                    granted_permissions: ex.granted_permissions.clone(),
                })
            } else {
                ex.previous_version.clone()
            }
        });

        let now_iso = Utc::now().to_rfc3339();
        let new_binding = ProjectExtensionBinding {
            extension_id: inst.extension_id.clone(),
            category: inst.category.clone(),
            active_version: inst.version.clone(),
            active_version_id: inst.extension_version_id.clone(),
            package_hash: inst.package_hash.clone(),
            permissions_hash: inst.permissions_hash.clone(),
            tool_list_hash: inst.tool_list_hash.clone(),
            granted_permissions: inst.permissions.requested_capabilities.clone(),
            authorized_by_account_id: account_id.to_string(),
            authorized_at: now_iso.clone(),
            enabled: true,
            previous_version,
            last_verified_at: Some(now_iso),
        };

        proj_bindings
            .bindings
            .insert(inst.extension_id.clone(), new_binding.clone());
        self.save_project_bindings(&workspace.root_path, account_id, &proj_bindings)?;

        Ok(EnableMarketExtensionOutcome {
            status: "enabled".to_string(),
            message: format!(
                "已在项目 {} 启用 {}@{}（不影响在途 Run 的版本锁定）",
                project_ctx.project_id, inst.extension_id, inst.version
            ),
            boundary_note: EXTENSION_SANDBOX_BOUNDARY_NOTE.to_string(),
            permissions: inst.permissions,
            added_permissions: Vec::new(),
            pending_dependencies: Vec::new(),
            binding: Some(new_binding),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn rollback_extension(
        &self,
        cloud_base_url: &str,
        bearer_token: &str,
        ca_cert_path: Option<&str>,
        workspace: &WorkspaceBinding,
        account_id: &str,
        project_id: &str,
        extension_id: &str,
    ) -> Result<ProjectExtensionBinding, String> {
        verify_workspace_owner_matches(&workspace.root_path, account_id)?;
        let reg = self.load_registry(&workspace.root_path, account_id)?;
        let mut proj_bindings =
            self.load_project_bindings(&workspace.root_path, account_id, project_id)?;
        let current = proj_bindings
            .bindings
            .get(extension_id)
            .cloned()
            .ok_or_else(|| format!("扩展 {extension_id} 未在项目 {project_id} 绑定"))?;
        let prev = current
            .previous_version
            .clone()
            .ok_or_else(|| format!("扩展 {extension_id} 没有可回退的先前版本"))?;

        // M06: revoked version MUST NEVER be used as a rollback target.
        if reg.revoked_version_ids.contains(&prev.extension_version_id) {
            return Err(format!(
                "安全撤销版本 {}（{}）禁止作为回退目标（M06）",
                prev.version, prev.extension_version_id
            ));
        }
        if let Some(inst) = reg.installations.get(&prev.extension_version_id) {
            if inst.status == "revoked" {
                return Err(format!(
                    "安全撤销版本 {}（{}）禁止作为回退目标（M06）",
                    prev.version, prev.extension_version_id
                ));
            }
        }
        // Check live cloud status for rollback target as well.
        let desc = self
            .fetch_download_descriptor(
                cloud_base_url,
                bearer_token,
                ca_cert_path,
                extension_id,
                &prev.version,
                project_id,
            )
            .await
            .map_err(|e| {
                format!(
                    "回退目标 {}@{} 云端核验失败（安全撤销或无权）：{e}",
                    extension_id, prev.version
                )
            })?;
        let live_status = desc.get("status").and_then(|v| v.as_str()).unwrap_or("");
        if live_status == "revoked" || live_status != "published" {
            return Err(format!(
                "回退目标 {}@{} 当前云端状态为 {live_status}，禁止回退（M06）",
                extension_id, prev.version
            ));
        }

        self.record_cloud_binding(
            cloud_base_url,
            bearer_token,
            ca_cert_path,
            project_id,
            extension_id,
            &prev.version,
        )
        .await?;

        let now_iso = Utc::now().to_rfc3339();
        let restored = ProjectExtensionBinding {
            extension_id: extension_id.to_string(),
            category: current.category,
            active_version: prev.version,
            active_version_id: prev.extension_version_id,
            package_hash: prev.package_hash,
            permissions_hash: prev.permissions_hash,
            tool_list_hash: prev.tool_list_hash,
            granted_permissions: prev.granted_permissions,
            authorized_by_account_id: account_id.to_string(),
            authorized_at: now_iso.clone(),
            enabled: true,
            previous_version: None,
            last_verified_at: Some(now_iso),
        };
        proj_bindings
            .bindings
            .insert(extension_id.to_string(), restored.clone());
        self.save_project_bindings(&workspace.root_path, account_id, &proj_bindings)?;
        Ok(restored)
    }

    /// P2-103: Disables a single extension binding on this project (and notifies cloud) so a
    /// withdrawn/rejected extension can be cleared without permanently locking the project.
    #[allow(clippy::too_many_arguments)]
    pub async fn disable_extension(
        &self,
        cloud_base_url: &str,
        bearer_token: &str,
        ca_cert_path: Option<&str>,
        workspace: &WorkspaceBinding,
        account_id: &str,
        project_id: &str,
        extension_id: &str,
    ) -> Result<ProjectExtensionBinding, String> {
        verify_workspace_owner_matches(&workspace.root_path, account_id)?;
        let mut proj_bindings =
            self.load_project_bindings(&workspace.root_path, account_id, project_id)?;
        let binding = proj_bindings
            .bindings
            .get_mut(extension_id)
            .ok_or_else(|| format!("扩展 {extension_id} 未在项目 {project_id} 绑定"))?;
        binding.enabled = false;
        let updated = binding.clone();
        self.save_project_bindings(&workspace.root_path, account_id, &proj_bindings)?;
        let _ = self
            .remove_cloud_binding(
                cloud_base_url,
                bearer_token,
                ca_cert_path,
                project_id,
                extension_id,
            )
            .await;
        Ok(updated)
    }

    /// Removes project binding and reclaims unpacked package if no active Runs or other projects reference it (05 §4, M08).
    /// Never removes user artifacts, materials, or knowledge-cache.
    pub fn uninstall_extension(
        &self,
        workspace: &WorkspaceBinding,
        account_id: &str,
        project_id: &str,
        extension_id: &str,
    ) -> Result<String, String> {
        verify_workspace_owner_matches(&workspace.root_path, account_id)?;
        let pins = self.load_active_run_pins(&workspace.root_path, account_id)?;
        let active_using: Vec<String> = pins
            .runs
            .iter()
            .filter_map(|(rid, list)| {
                if list.iter().any(|p| p.extension_id == extension_id) {
                    Some(rid.clone())
                } else {
                    None
                }
            })
            .collect();
        if !active_using.is_empty() {
            return Err(format!(
                "存在活动 Run（{}）正在使用扩展 {extension_id}，请先停止任务再卸载",
                active_using.join(", ")
            ));
        }

        let mut proj_bindings =
            self.load_project_bindings(&workspace.root_path, account_id, project_id)?;
        let removed_binding = proj_bindings.bindings.remove(extension_id);
        self.save_project_bindings(&workspace.root_path, account_id, &proj_bindings)?;

        // Check if any OTHER project in this account still binds this extension version.
        let bindings_dir = Self::market_dir(&workspace.root_path, account_id).join("bindings");
        let mut other_refs: BTreeSet<String> = BTreeSet::new();
        if bindings_dir.is_dir() {
            for entry in fs::read_dir(&bindings_dir).map_err(|e| e.to_string())? {
                let entry = entry.map_err(|e| e.to_string())?;
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("json") {
                    if let Ok(raw) = fs::read_to_string(&p) {
                        if let Ok(pb) = serde_json::from_str::<ProjectMarketBindings>(&raw) {
                            for b in pb.bindings.values() {
                                if b.extension_id == extension_id {
                                    other_refs.insert(b.active_version_id.clone());
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut reg = self.load_registry(&workspace.root_path, account_id)?;
        let mut reclaimed_dirs = 0usize;
        let to_remove_keys: Vec<String> = reg
            .installations
            .iter()
            .filter_map(|(vid, inst)| {
                if inst.extension_id == extension_id
                    && !other_refs.contains(vid)
                    && removed_binding
                        .as_ref()
                        .is_none_or(|rb| rb.active_version_id == *vid)
                {
                    Some(vid.clone())
                } else {
                    None
                }
            })
            .collect();
        for vid in to_remove_keys {
            if let Some(inst) = reg.installations.remove(&vid) {
                let dir = PathBuf::from(&inst.install_dir);
                if dir.is_dir() {
                    let _ = fs::remove_dir_all(&dir);
                    reclaimed_dirs += 1;
                }
            }
        }
        self.save_registry(&workspace.root_path, account_id, &reg)?;

        if !other_refs.is_empty() {
            Ok(format!(
                "已从项目 {project_id} 移除扩展 {extension_id} 绑定；另有其他项目引用该版本，保留共享包与用户成果数据"
            ))
        } else {
            Ok(format!(
                "已从项目 {project_id} 卸载扩展 {extension_id} 并回收 {reclaimed_dirs} 个内容寻址目录（未删除任何项目成果或资料）"
            ))
        }
    }

    // -----------------------------------------------------------------------
    // Revocation Polling & Tool Lease Sync (M07, M08, A09)
    // -----------------------------------------------------------------------

    pub async fn poll_revocations(
        &self,
        cloud_base_url: &str,
        bearer_token: &str,
        ca_cert_path: Option<&str>,
        workspace: &WorkspaceBinding,
        account_id: &str,
    ) -> Result<MarketRevocationSyncOutcome, String> {
        let initial_cursor = {
            let _guard = self
                .io_lock
                .lock()
                .map_err(|_| "market io lock poisoned".to_string())?;
            self.load_registry(&workspace.root_path, account_id)?
                .revocation_cursor
        };
        let client = self.http_client(ca_cert_path)?;
        let url = format!(
            "{}/desktop/v1/market/revocations?cursor={}",
            cloud_base_url.trim_end_matches('/'),
            url_encode(&initial_cursor)
        );
        let resp = client
            .get(&url)
            .bearer_auth(bearer_token)
            .send()
            .await
            .map_err(|e| format!("轮询市场撤销事件流失败：{e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!("撤销事件流返回 HTTP {}：{text}", status.as_u16()));
        }
        let val: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let full_resync = val
            .get("full_resync_required")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let next_cursor = val
            .get("next_cursor")
            .and_then(|v| v.as_str())
            .unwrap_or(&initial_cursor)
            .to_string();

        let mut revoked_vids: BTreeSet<String> = BTreeSet::new();
        let mut scope_shrunk_vids: BTreeSet<String> = BTreeSet::new();
        let mut stop_runs: BTreeSet<String> = val
            .get("stop_run_ids")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();

        if full_resync {
            for snap in val
                .get("revoked_versions_snapshot")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default()
            {
                let vid = snap
                    .get("extension_version_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let st = snap.get("status").and_then(|v| v.as_str()).unwrap_or("");
                if !vid.is_empty() && st == "revoked" {
                    revoked_vids.insert(vid);
                }
            }
        }

        let events = val
            .get("events")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for ev in &events {
            let ev_type = ev.get("event_type").and_then(|v| v.as_str()).unwrap_or("");
            let vid = ev
                .get("extension_version_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let mut affected_vids: Vec<String> = ev
                .get("affected_version_ids")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            if !vid.is_empty() && !affected_vids.contains(&vid) {
                affected_vids.push(vid);
            }
            if matches!(ev_type, "version_revoked" | "dependency_revoked_cascade") {
                for v in affected_vids {
                    revoked_vids.insert(v);
                }
            } else if ev_type == "visibility_shrunk" {
                for v in affected_vids {
                    scope_shrunk_vids.insert(v);
                }
            } else if ev_type == "version_withdrawn" {
                // Informational lifecycle event: existing bound projects may continue using
                // withdrawn versions (05 §4 / P2-103), so do NOT add to revoked/scope_shrunk.
            }
            if let Some(runs) = ev.get("affected_run_ids").and_then(|v| v.as_array()) {
                for r in runs {
                    if let Some(rs) = r.as_str() {
                        stop_runs.insert(rs.to_string());
                    }
                }
            }
        }

        // Snapshot installations cleanly right before live descriptor re-verification.
        let inst_snapshot: BTreeMap<String, (String, String)> = if !scope_shrunk_vids.is_empty() {
            let _guard = self
                .io_lock
                .lock()
                .map_err(|_| "market io lock poisoned".to_string())?;
            self.load_registry(&workspace.root_path, account_id)?
                .installations
                .into_iter()
                .map(|(k, inst)| (k, (inst.extension_id, inst.version)))
                .collect()
        } else {
            BTreeMap::new()
        };

        // For visibility_shrunk, re-verify live access per locally installed version to see if THIS account/project lost access.
        let mut confirmed_scope_lost: BTreeSet<String> = BTreeSet::new();
        for svid in &scope_shrunk_vids {
            if let Some((ext_id, ver)) = inst_snapshot.get(svid) {
                let check = self
                    .fetch_download_descriptor(
                        cloud_base_url,
                        bearer_token,
                        ca_cert_path,
                        ext_id,
                        ver,
                        "",
                    )
                    .await;
                if check.is_err() {
                    confirmed_scope_lost.insert(svid.clone());
                }
            }
        }

        // Atomically re-load registry & bindings AFTER all network awaits so concurrent
        // `install_extension` / `enable_extension` writes are NEVER clobbered.
        let all_blocked_vids: BTreeSet<String> =
            revoked_vids.union(&confirmed_scope_lost).cloned().collect();
        let final_cursor = {
            let _guard = self
                .io_lock
                .lock()
                .map_err(|_| "market io lock poisoned".to_string())?;
            let mut reg = self.load_registry(&workspace.root_path, account_id)?;
            for rvid in &revoked_vids {
                reg.revoked_version_ids.insert(rvid.clone());
                if let Some(inst) = reg.installations.get_mut(rvid) {
                    inst.status = "revoked".to_string();
                    let manifest_path = PathBuf::from(&inst.install_dir).join("rj-manifest.json");
                    if let Ok(raw) = serde_json::to_string_pretty(inst) {
                        let _ = fs::write(manifest_path, raw);
                    }
                }
            }
            for svid in &confirmed_scope_lost {
                reg.scope_revoked_version_ids.insert(svid.clone());
                if let Some(inst) = reg.installations.get_mut(svid) {
                    inst.status = "scope_revoked".to_string();
                    let manifest_path = PathBuf::from(&inst.install_dir).join("rj-manifest.json");
                    if let Ok(raw) = serde_json::to_string_pretty(inst) {
                        let _ = fs::write(manifest_path, raw);
                    }
                }
            }
            let cur_num = reg.revocation_cursor.parse::<i64>().unwrap_or(0);
            let next_num = next_cursor.parse::<i64>().unwrap_or(0);
            if next_num >= cur_num || full_resync {
                reg.revocation_cursor = next_cursor.clone();
            }
            self.save_registry(&workspace.root_path, account_id, &reg)?;

            // Disable affected project bindings and collect affected local active runs.
            if !all_blocked_vids.is_empty() {
                let bindings_dir =
                    Self::market_dir(&workspace.root_path, account_id).join("bindings");
                if bindings_dir.is_dir() {
                    for entry in fs::read_dir(&bindings_dir).map_err(|e| e.to_string())? {
                        let entry = entry.map_err(|e| e.to_string())?;
                        let p = entry.path();
                        if p.extension().and_then(|s| s.to_str()) == Some("json") {
                            if let Ok(raw) = fs::read_to_string(&p) {
                                if let Ok(mut pb) =
                                    serde_json::from_str::<ProjectMarketBindings>(&raw)
                                {
                                    let mut changed = false;
                                    for b in pb.bindings.values_mut() {
                                        if all_blocked_vids.contains(&b.active_version_id)
                                            && b.enabled
                                        {
                                            b.enabled = false;
                                            changed = true;
                                        }
                                    }
                                    if changed {
                                        let _ = self.save_project_bindings(
                                            &workspace.root_path,
                                            account_id,
                                            &pb,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }

                let pins = self.load_active_run_pins(&workspace.root_path, account_id)?;
                for (rid, list) in pins.runs {
                    if list
                        .iter()
                        .any(|p| all_blocked_vids.contains(&p.extension_version_id))
                    {
                        stop_runs.insert(rid);
                    }
                }
            }
            reg.revocation_cursor
        };

        Ok(MarketRevocationSyncOutcome {
            cursor: final_cursor,
            full_resync_required: full_resync,
            events_processed: events.len(),
            revoked_version_ids: revoked_vids.into_iter().collect(),
            scope_revoked_version_ids: confirmed_scope_lost.into_iter().collect(),
            stop_run_ids: stop_runs.into_iter().collect(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn sync_run_tool_leases(
        &self,
        cloud_base_url: &str,
        bearer_token: &str,
        ca_cert_path: Option<&str>,
        project_id: &str,
        run_id: &str,
        bindings: &[PinnedExtensionRef],
        ttl_seconds: u64,
    ) -> Result<ToolLeaseSyncResult, String> {
        let clamped_ttl = ttl_seconds.clamp(1, MAX_TOOL_LEASE_TTL_SECS);
        let client = self.http_client(ca_cert_path)?;
        let url = format!(
            "{}/desktop/v1/tool-leases/sync",
            cloud_base_url.trim_end_matches('/')
        );
        let payload_bindings: Vec<Value> = bindings
            .iter()
            .map(|b| {
                json!({
                    "extension_id": b.extension_id,
                    "version": b.version,
                    "tool_list_hash": b.tool_list_hash.clone().unwrap_or_default(),
                })
            })
            .collect();
        let resp = client
            .post(&url)
            .bearer_auth(bearer_token)
            .json(&json!({
                "project_id": project_id,
                "run_id": run_id,
                "ttl_seconds": clamped_ttl,
                "bindings": payload_bindings,
            }))
            .send()
            .await
            .map_err(|e| format!("工具租约同步失败（失联拒绝续用）：{e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!(
                "工具租约被云端拒绝（HTTP {}）：{text}",
                status.as_u16()
            ));
        }
        let val: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let granted_count = val
            .get("granted")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        let revoked = val
            .get("revoked")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let stop_run_recommended = val
            .get("stop_run_recommended")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let actual_ttl = val
            .get("ttl_seconds")
            .and_then(|v| v.as_u64())
            .unwrap_or(clamped_ttl)
            .min(MAX_TOOL_LEASE_TTL_SECS);
        let expires_at = val
            .get("expires_at")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        Ok(ToolLeaseSyncResult {
            run_id: run_id.to_string(),
            ttl_seconds: actual_ttl,
            expires_at,
            granted_count,
            revoked,
            stop_run_recommended,
        })
    }

    // -----------------------------------------------------------------------
    // Roles, Templates, MCP Slots & `/` Market Skills (05 §4, 06 §14.1, A18)
    // -----------------------------------------------------------------------

    pub fn enabled_installations_for_project(
        &self,
        workspace_root: &Path,
        account_id: &str,
        project_id: &str,
    ) -> Result<Vec<(ProjectExtensionBinding, InstalledExtensionVersion)>, String> {
        let reg = self.load_registry(workspace_root, account_id)?;
        let proj = self.load_project_bindings(workspace_root, account_id, project_id)?;
        let mut out = Vec::new();
        for b in proj.bindings.values() {
            if !b.enabled {
                continue;
            }
            if reg.revoked_version_ids.contains(&b.active_version_id)
                || reg.scope_revoked_version_ids.contains(&b.active_version_id)
            {
                continue;
            }
            if let Some(inst) = reg.installations.get(&b.active_version_id) {
                if inst.status == "published" {
                    out.push((b.clone(), inst.clone()));
                }
            }
        }
        Ok(out)
    }

    pub fn enabled_market_roles_for_project(
        &self,
        workspace_root: &Path,
        account_id: &str,
        project_id: &str,
    ) -> Vec<RoleBundle> {
        let Ok(list) =
            self.enabled_installations_for_project(workspace_root, account_id, project_id)
        else {
            return Vec::new();
        };
        list.into_iter()
            .filter(|(_, inst)| inst.category == "role")
            .filter_map(|(_, inst)| installed_role_to_bundle(&inst))
            .collect()
    }

    pub fn enabled_market_workflow_templates_for_project(
        &self,
        workspace_root: &Path,
        account_id: &str,
        project_id: &str,
    ) -> Vec<WorkflowTemplateVersion> {
        let Ok(list) =
            self.enabled_installations_for_project(workspace_root, account_id, project_id)
        else {
            return Vec::new();
        };
        list.into_iter()
            .filter(|(_, inst)| inst.category == "workflow_template")
            .filter_map(|(_, inst)| installed_template_to_version(&inst))
            .collect()
    }

    /// Lists ONLY installed, non-revoked, and project-authorized Skills for `/` command (06 §14.1, A18).
    /// Includes participating roles' locked Skills ONLY if installed, not revoked, and authorized in project.
    pub fn authorized_slash_skills_for_project(
        &self,
        workspace_root: &Path,
        account_id: &str,
        project_id: &str,
        participants: &[TaskParticipantView],
        roles_by_id: &BTreeMap<String, RoleBundle>,
    ) -> Vec<AuthorizedMarketSkill> {
        let Ok(reg) = self.load_registry(workspace_root, account_id) else {
            return Vec::new();
        };
        let Ok(proj) = self.load_project_bindings(workspace_root, account_id, project_id) else {
            return Vec::new();
        };

        let mut allowed_skill_vids: BTreeSet<String> = BTreeSet::new();
        for b in proj.bindings.values() {
            if b.enabled && b.category == "skill" {
                allowed_skill_vids.insert(b.active_version_id.clone());
            }
        }
        // Also allow Skills referenced by participating roles' dependency locks IF installed,
        // non-revoked, and not blocked for this project.
        for p in participants {
            if let Some(role) = roles_by_id.get(&p.role_id) {
                for s in &role.version.content.guidance.skills {
                    if let Some(inst) = reg
                        .installations
                        .values()
                        .find(|i| i.extension_id == s.skill_id && i.version == s.version)
                    {
                        let explicitly_disabled =
                            proj.bindings.get(&s.skill_id).is_some_and(|b| !b.enabled);
                        if !explicitly_disabled {
                            allowed_skill_vids.insert(inst.extension_version_id.clone());
                        }
                    }
                }
            }
        }

        let mut out = Vec::new();
        for vid in allowed_skill_vids {
            if reg.revoked_version_ids.contains(&vid)
                || reg.scope_revoked_version_ids.contains(&vid)
            {
                continue;
            }
            let Some(inst) = reg.installations.get(&vid) else {
                continue;
            };
            if inst.category != "skill" || inst.status != "published" {
                continue;
            }
            let skill_md_path = PathBuf::from(&inst.install_dir).join("SKILL.md");
            let skill_md = fs::read_to_string(&skill_md_path).unwrap_or_else(|_| {
                inst.manifest
                    .get("skill_md")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            });
            if skill_md.trim().is_empty() {
                continue;
            }
            let actual_sha = skill_content_sha256(&skill_md);
            if let Some(ref pinned) = inst.skill_md_sha256 {
                if pinned != &actual_sha {
                    continue;
                }
            }
            out.push(AuthorizedMarketSkill {
                extension_id: inst.extension_id.clone(),
                extension_version_id: inst.extension_version_id.clone(),
                name: inst.name.clone(),
                version: inst.version.clone(),
                skill_md,
                skill_md_sha256: actual_sha,
                permissions: inst.permissions.clone(),
            });
        }
        out
    }

    pub fn slash_skill_options(
        &self,
        workspace_root: &Path,
        account_id: &str,
        project_id: &str,
        participants: &[TaskParticipantView],
        roles_by_id: &BTreeMap<String, RoleBundle>,
    ) -> Vec<SlashCommandOptionView> {
        self.authorized_slash_skills_for_project(
            workspace_root,
            account_id,
            project_id,
            participants,
            roles_by_id,
        )
        .into_iter()
        .map(|s| SlashCommandOptionView {
            group: "技能".into(),
            id: format!("skill:{}", s.extension_id),
            label: s.name.clone(),
            subtitle: format!(
                "{}@{} · 受角色第 3 层权限与关 Shell 约束",
                s.extension_id, s.version
            ),
            action: "send".into(),
            insert_text: format!("/{}", s.extension_id),
        })
        .collect()
    }

    /// Validates an invoked `/` market skill against installed/revoked/project-authorized rules
    /// AND role Layer-3 / Shell-off constraints (06 §14.1, A18).
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_invoked_slash_skill(
        &self,
        workspace_root: &Path,
        account_id: &str,
        project_id: &str,
        participants: &[TaskParticipantView],
        roles_by_id: &BTreeMap<String, RoleBundle>,
        target_participant: &TaskParticipantView,
        slash_command: Option<&str>,
        message_text: &str,
    ) -> Result<Option<(AuthorizedMarketSkill, String)>, String> {
        let trimmed = message_text.trim();
        let explicit_skill_token = slash_command
            .and_then(|c| c.strip_prefix("skill:"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let text_slash_token = if trimmed.starts_with('/') {
            let first = trimmed
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_start_matches('/');
            // Ignore builtin commands and filesystem paths like `/Users/...`.
            if first.is_empty()
                || first.contains('/')
                || matches!(
                    first,
                    "重新生成" | "总结" | "审批模式" | "对比版本" | "导出" | "暂停" | "停止"
                )
            {
                None
            } else {
                Some(first.to_string())
            }
        } else {
            None
        };

        let Some(token) = explicit_skill_token.or(text_slash_token) else {
            return Ok(None);
        };

        let authorized = self.authorized_slash_skills_for_project(
            workspace_root,
            account_id,
            project_id,
            participants,
            roles_by_id,
        );
        let Some(skill) = authorized
            .into_iter()
            .find(|s| s.extension_id == token || s.name == token)
        else {
            return Err(format!(
                "技能 '/{token}' 未安装、已被安全撤销或未获当前项目授权（A18）"
            ));
        };

        // Enforce Layer-3 constraints on target role (06 §14.1 / A18):
        // Calling a `/` skill NEVER grants Shell when target role disables Shell, and NEVER elevates capabilities.
        let eff = &target_participant.effective_capabilities;
        let shell_note = if eff.effective_shell == RoleShellPolicy::Off {
            if skill.permissions.shell != "disabled" && skill.permissions.shell != "off" {
                "；目标角色 Shell 已关闭，技能内脚本命令已被禁止执行"
            } else {
                "；受角色第 3 层权限约束（Shell 已关闭）"
            }
        } else {
            "；受角色第 3 层权限约束"
        };
        let note = format!(
            "已加载已授权市场技能「{}@{}」（SHA-256 {}）{}",
            skill.name,
            skill.version,
            &skill.skill_md_sha256[..12.min(skill.skill_md_sha256.len())],
            shell_note
        );
        Ok(Some((skill, note)))
    }

    pub fn collect_tool_approval_metadata_for_mcp(
        &self,
        inst: &InstalledExtensionVersion,
        slot_name: &str,
    ) -> BTreeMap<String, ToolApprovalMetadata> {
        let mut out = BTreeMap::new();
        if let Some(tools) = inst.manifest.get("tools").and_then(|v| v.as_array()) {
            for t in tools {
                let Some(tname) = t.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                let read_only = t
                    .pointer("/annotations/readOnlyHint")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let destructive = t
                    .pointer("/annotations/destructiveHint")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(!read_only);
                let open_world = t
                    .pointer("/annotations/openWorldHint")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(inst.permissions.network != "none");
                out.insert(
                    format!("{slot_name}.{tname}"),
                    ToolApprovalMetadata {
                        required_capability: None,
                        is_write: !read_only || destructive,
                        is_network: open_world,
                        is_external_send: false,
                        is_deploy: false,
                        is_repo_write: false,
                        is_computer_use_write: false,
                        path_arg_key: None,
                    },
                );
            }
        }
        out
    }

    /// Reads an optional `stdio_command` + `stdio_args` for a locally-runnable market MCP server
    /// from its verified `manifest` (strictly kept inside ToolBroker, never written to CLI config).
    pub fn mcp_stdio_command_from_manifest(
        inst: &InstalledExtensionVersion,
    ) -> Option<(PathBuf, Vec<String>)> {
        let cmd = inst
            .manifest
            .get("stdio_command")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let args: Vec<String> = inst
            .manifest
            .get("stdio_args")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|a| {
                        a.as_str()
                            .map(|s| s.replace("{{INSTALL_DIR}}", &inst.install_dir))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Some((PathBuf::from(cmd), args))
    }

    pub fn project_bindings_to_run_pins(
        &self,
        workspace_root: &Path,
        account_id: &str,
        project_id: &str,
    ) -> Vec<PinnedExtensionRef> {
        let Ok(list) =
            self.enabled_installations_for_project(workspace_root, account_id, project_id)
        else {
            return Vec::new();
        };
        list.into_iter()
            .map(|(b, _)| PinnedExtensionRef {
                extension_id: b.extension_id,
                extension_version_id: b.active_version_id,
                version: b.active_version,
                category: b.category,
                package_hash: b.package_hash,
                tool_list_hash: b.tool_list_hash,
            })
            .collect()
    }
}

fn installed_role_to_bundle(inst: &InstalledExtensionVersion) -> Option<RoleBundle> {
    let m = &inst.manifest;
    let role_id = m
        .get("role_id")
        .and_then(|v| v.as_str())
        .unwrap_or(&inst.extension_id)
        .to_string();
    let role_version_id = m
        .get("role_version_id")
        .and_then(|v| v.as_str())
        .unwrap_or(&inst.extension_version_id)
        .to_string();
    let role_name = m
        .get("role_name")
        .and_then(|v| v.as_str())
        .unwrap_or(&inst.name)
        .to_string();
    let is_research = m
        .get("is_research_class")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let requires_os_sandbox = m
        .get("requires_os_sandbox")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let compatible_clis: Vec<CliEngine> = m
        .get("allowed_clis")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|c| match c.as_str()?.to_ascii_lowercase().as_str() {
                    "hermes" => Some(CliEngine::Hermes),
                    "opencode" => Some(CliEngine::OpenCode),
                    "codex" => Some(CliEngine::Codex),
                    _ => None,
                })
                .collect()
        })
        .filter(|v: &Vec<CliEngine>| !v.is_empty())
        .unwrap_or_else(|| vec![CliEngine::OpenCode, CliEngine::Codex]);

    let max_caps: BTreeSet<String> = m
        .get("max_capabilities")
        .or_else(|| m.get("requested_capabilities"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|c| c.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let skills: Vec<SkillRef> = m
        .get("skills")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|s| {
                    let skill_id = s
                        .get("extension_id")
                        .or_else(|| s.get("skill_id"))?
                        .as_str()?;
                    let ver = s.get("version")?.as_str()?;
                    let sha = s
                        .get("skill_md_sha256")
                        .or_else(|| s.get("content_sha256"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let name = s.get("name").and_then(|v| v.as_str()).unwrap_or(skill_id);
                    Some(SkillRef {
                        skill_id: skill_id.to_string(),
                        name: name.to_string(),
                        version: ver.to_string(),
                        content_sha256: sha.to_string(),
                        instruction_body: String::new(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let mcp_whitelist: Vec<McpToolWhitelistEntry> = m
        .get("mcp_whitelist")
        .and_then(|v| v.as_array())
        .map(|arr| serde_json::from_value(Value::Array(arr.clone())).unwrap_or_default())
        .unwrap_or_default();

    let shell_policy = match m
        .get("shell")
        .and_then(|v| v.as_str())
        .unwrap_or("disabled")
    {
        "os_sandbox_read_only" => RoleShellPolicy::OsSandboxReadOnly,
        "os_sandbox_workspace_write" => RoleShellPolicy::OsSandboxWorkspaceWrite,
        _ => RoleShellPolicy::Off,
    };

    let content = rj_roles::RoleVersionContent {
        guidance: RoleGuidanceLayer {
            name: role_name,
            icon: "package".into(),
            category_tags: vec!["market".into()],
            summary: inst.description.clone(),
            applicable_scenarios: vec!["市场扩展角色".into()],
            author: m
                .get("author")
                .and_then(|v| v.as_str())
                .unwrap_or("市场发布")
                .to_string(),
            origin: if inst.origin == "ai_generated_local" {
                RoleOrigin::AiGeneratedLocal
            } else if inst.origin == "user_submitted" {
                RoleOrigin::UserSubmitted
            } else {
                RoleOrigin::Preset
            },
            identity_and_system_prompt: m
                .get("system_prompt")
                .and_then(|v| v.as_str())
                .unwrap_or("你是市场授权的专业角色，严格遵守项目与角色权限边界。")
                .to_string(),
            work_principles: vec![],
            must_do: vec![],
            must_not_do: vec![],
            output_style: "结构化成果".into(),
            work_steps: vec![],
            review_checklist: vec![],
            skills,
            default_knowledge_sources: vec![],
        },
        workflow: RoleWorkflowLayer {
            required_inputs: vec![],
            output_definition: OutputDefinition {
                artifact_type: "Markdown".into(),
                section_skeleton: vec![],
                export_formats: vec![rj_roles::ExportFormat::Md],
            },
            completion_criteria: vec![],
            confirmation_points: vec![],
            collaboration: CollaborationPolicy {
                allowed_positions: vec![
                    CollaborationPosition::Author,
                    CollaborationPosition::Reviewer,
                ],
                handoff_format: "markdown_artifact".into(),
                max_auto_rework: 2,
                blind_review: false,
            },
        },
        permissions: RolePermissionLayer {
            requested_capabilities: max_caps,
            shell: shell_policy,
            file_write_scope: FileWriteScope::ArtifactsOnly,
            network: if inst.permissions.network == "none" {
                NetworkPolicy::None
            } else {
                NetworkPolicy::ControlledSearch
            },
            mcp_whitelist,
            declared_always_confirm_actions: BTreeSet::new(),
        },
        meta: RoleMetadataLayer {
            model_requirements: ModelRequirements {
                requires_tool_calling: true,
                min_context_tokens: None,
                requires_vision: false,
                requires_reasoning: false,
            },
            test_cases: vec![],
            compatible_clis,
            requires_os_sandbox,
            cross_task_memory: CrossTaskMemoryPolicy::Off,
            is_research_class: is_research,
            inherited_research_class: is_research,
        },
    };

    let version = build_role_version(
        &role_id,
        &role_version_id,
        &inst.version,
        RoleSource::Market,
        RoleApprovalStatus::Published,
        content,
    );
    Some(RoleBundle {
        definition: RoleDefinition {
            role_id,
            category: "market".into(),
            author: "市场发布".into(),
            source: RoleSource::Market,
            builtin_mode: None,
            forked_from_role_id: None,
            forked_from_version_id: None,
            latest_version_id: role_version_id,
        },
        version,
    })
}

fn installed_template_to_version(
    inst: &InstalledExtensionVersion,
) -> Option<WorkflowTemplateVersion> {
    let m = &inst.manifest;
    let template_id = m
        .get("template_id")
        .and_then(|v| v.as_str())
        .unwrap_or(&inst.extension_id)
        .to_string();
    let template_version_id = m
        .get("template_version_id")
        .and_then(|v| v.as_str())
        .unwrap_or(&inst.extension_version_id)
        .to_string();
    let role_refs: Vec<WorkflowTemplateRoleRef> = m
        .get("roles")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .enumerate()
                .filter_map(|(idx, r)| {
                    let role_id = r.get("role_id")?.as_str()?.to_string();
                    let role_version_id = r
                        .get("role_version_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or(&role_id)
                        .to_string();
                    let cli = match r
                        .get("cli")
                        .and_then(|v| v.as_str())
                        .unwrap_or("opencode")
                        .to_ascii_lowercase()
                        .as_str()
                    {
                        "hermes" => CliEngine::Hermes,
                        "codex" => CliEngine::Codex,
                        _ => CliEngine::OpenCode,
                    };
                    Some(WorkflowTemplateRoleRef {
                        participant_id: format!("p-mkt-{}", idx + 1),
                        role_id,
                        role_version_id,
                        preferred_cli: cli,
                        position: CollaborationPosition::Author,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    if role_refs.is_empty() {
        return None;
    }
    let nodes: Vec<CustomWorkflowNode> = role_refs
        .iter()
        .map(|r| CustomWorkflowNode::RoleStep {
            node_id: format!("node-{}", r.participant_id),
            title: format!("执行 {}", r.role_id),
            participant_id: r.participant_id.clone(),
            instruction: String::new(),
        })
        .collect();
    let template_hash = canonical_sha256(&(&role_refs, &nodes, 2u32));
    Some(WorkflowTemplateVersion {
        template_id,
        template_version_id,
        name: inst.name.clone(),
        version: inst.version.clone(),
        description: inst.description.clone(),
        approval_status: RoleApprovalStatus::Published,
        template_hash,
        role_refs,
        nodes,
        default_max_auto_rework: 2,
    })
}

fn url_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn merge_locked_skills_with_market(
    base: &mut rj_roles::LockedSkillRegistry,
    market: &DesktopMarketService,
    workspace_root: &Path,
    account_id: &str,
    project_id: &str,
    participants: &[TaskParticipantView],
    roles_by_id: &BTreeMap<String, RoleBundle>,
) {
    if let Ok(reg) = market.load_registry(workspace_root, account_id) {
        // Remove any revoked skills that might have been picked up from disk.
        for vid in reg
            .revoked_version_ids
            .iter()
            .chain(reg.scope_revoked_version_ids.iter())
        {
            if let Some(inst) = reg.installations.get(vid) {
                base.remove(&inst.extension_id, &inst.version);
            }
        }
    }
    for skill in market.authorized_slash_skills_for_project(
        workspace_root,
        account_id,
        project_id,
        participants,
        roles_by_id,
    ) {
        base.insert(rj_roles::LockedSkillContent {
            skill_id: skill.extension_id,
            name: skill.name,
            version: skill.version,
            content_sha256: skill.skill_md_sha256,
            skill_md: skill.skill_md,
        });
    }
}
