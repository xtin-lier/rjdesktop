//! Step 22 workflows:
//! - Desktop `/desktop/v1/runs/authorize` client integration (P2-74);
//! - Managed runtime preparation (ModelBroker, ToolBroker ControlledKnowledge/Egress/Browser,
//!   HermesAdapter with P2-69 `RunRoleGuards` & P2-75 locked skills, OpenCodeAdapter no-source
//!   read-only contract);
//! - Research mode closed loop (Hermes Researcher -> citations + evidence gaps -> ArtifactVersion);
//! - Design mode closed loop (Business Analyst + Architect Analyst mutual review, 2-round rework cap,
//!   no-source `"需源码核实"` contract, same-model notice, and human divergence adjudication).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use rj_agent_adapter::{
    hermes_protected_write_roots, AdapterError, AgentAdapter, CliEngine, CodexAdapter,
    HermesAdapter, OpenCodeAdapter, PreparedRun,
};
use rj_approval::{ApprovalMode, ApprovalService};
use rj_artifact_store::{
    ArtifactBundleView, ArtifactProducer, ArtifactTable, CreateArtifactVersionInput, EvidenceGap,
    InputArtifactRef, LocalArtifactStore, ReviewFinding, ReviewStatus, SourceCitation,
    SubmitReviewInput,
};
use rj_browser_bridge::{BrowserApprovalMode, BrowserBridgePolicy, BrowserBridgeService};
use rj_coordinator::{PersistentCoordinator, TaskState};
use rj_egress_proxy::{ControlledSearchRequest, EgressProxyService};
use rj_env_runtime::{AccountRuntimePaths, LocalEnvRuntime};
use rj_knowledge::{
    GraphQueryRequest, KnowledgeAuthContext, KnowledgeClient, KnowledgeSearchRequest,
    LocalKnowledgeStore,
};
use rj_managed_git::ManagedGitService;
use rj_model_broker::{
    ModelBroker, ModelBrokerService, RunRegistration, UpstreamAuth, WireProtocol,
};
use rj_roles::{
    convert_role_to_cli_with_locked_skills, LocalRoleStore, LockedSkillRegistry,
    ProjectCapabilityContext, RoleBundle, RoleConvertContext, TaskMode,
};
use rj_run_supervisor::{ControlledPointMonitor, LocalRunSupervisor};
use rj_tool_broker::{
    AuthorizedProjectRoot, DeployMcpConfig, KnowledgeMcpConfig, McpBackendConfig, McpSlotConfig,
    RunSlotPolicyOverride, ToolApprovalMetadata, ToolBrokerService,
};
use rj_update_manager::{
    default_embedded_runtime_manifest, discover_bundled_runtime_root, host_target_id,
    resolve_bundled_component, verify_bundled_runtime, verify_component_entrypoint_only,
    RuntimeManifest, RuntimeSelfCheckReport, VerifiedComponentSnapshot,
};
use rj_workspace::{LocalProjectDir, WorkspaceBinding};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::task_session::{
    build_controlled_link_policy, freeze_and_launch_coordinator_run_with_id,
    record_session_journal_event, register_task_run_in_approval_with_cloud_grants,
    DesignDivergenceItem, DesignNoSourceContract, DesignWorkflowState, ResearchWorkflowState,
    StoredTaskSession, TaskParticipantView, TaskReferenceChip, TaskWorkflowState, TimelineEvent,
    WorkflowRunTrace,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunAuthorizationGrant {
    pub run_id: String,
    pub run_inference_token: String,
    pub expires_at: String,
    pub catalog_revision: String,
    pub policy_revision: String,
    pub granted_capabilities: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct CliBinaryRegistry {
    pub hermes: PathBuf,
    pub opencode: PathBuf,
    pub codex: PathBuf,
    pub runtime_root: Option<PathBuf>,
    pub runtime_manifest: Option<RuntimeManifest>,
    pub platform_capabilities_path: Option<PathBuf>,
    pub cached_self_check: Arc<std::sync::RwLock<RuntimeSelfCheckReport>>,
    pub cached_verified_entrypoints:
        Arc<std::sync::RwLock<BTreeMap<String, VerifiedComponentSnapshot>>>,
    #[cfg(test)]
    pub test_bundled_bin_dir: Option<PathBuf>,
    #[cfg(test)]
    pub skip_codex_prewarm: bool,
    #[cfg(test)]
    pub test_platform_capabilities_override: Option<rj_roles::CliPlatformCapabilities>,
    #[cfg(test)]
    pub test_target_id_override: Option<String>,
}

impl Default for CliBinaryRegistry {
    fn default() -> Self {
        Self::from_bundled_runtime(discover_bundled_runtime_root())
    }
}

pub fn cli_engine_display_name(cli: CliEngine) -> &'static str {
    match cli {
        CliEngine::Hermes => "Hermes",
        CliEngine::OpenCode => "OpenCode",
        CliEngine::Codex => "Codex",
    }
}

pub fn cli_engine_manifest_component_id(cli: CliEngine) -> &'static str {
    match cli {
        CliEngine::Hermes => "hermes_closure",
        CliEngine::OpenCode => "opencode",
        CliEngine::Codex => "codex",
    }
}

impl CliBinaryRegistry {
    fn from_bundled_runtime_inner(
        runtime_root: Option<PathBuf>,
        #[cfg(test)] target_override: Option<String>,
    ) -> Self {
        let runtime_manifest = default_embedded_runtime_manifest().ok();
        #[cfg(test)]
        let target = target_override.clone().unwrap_or_else(host_target_id);
        #[cfg(not(test))]
        let target = host_target_id();
        let rel_or_default = |cid: &str, fallback: &str| -> PathBuf {
            let rel = runtime_manifest
                .as_ref()
                .and_then(|m| m.spec_for(cid, &target))
                .map(|s| PathBuf::from(&s.entrypoint))
                .unwrap_or_else(|| PathBuf::from(fallback));
            match runtime_root {
                Some(ref root) => root.join(rel),
                None => rel,
            }
        };
        let platform_capabilities_path = runtime_root.as_ref().and_then(|root| {
            let parent_cfg = root
                .parent()
                .map(|p| p.join("platform-capabilities.json"))
                .filter(|p| p.is_file());
            parent_cfg.or_else(|| {
                std::env::current_exe()
                    .ok()
                    .and_then(|exe| exe.parent().map(|d| d.join("platform-capabilities.json")))
                    .filter(|p| p.is_file())
            })
        });
        let manifest_version = runtime_manifest
            .as_ref()
            .map(|m| m.manifest_version.clone())
            .unwrap_or_else(|| "invalid".to_string());
        let initial_report = RuntimeSelfCheckReport::checking(
            target.clone(),
            runtime_root.as_ref().map(|p| p.display().to_string()),
            manifest_version,
        );
        Self {
            hermes: rel_or_default("hermes_closure", "hermes/bin/hermes"),
            opencode: rel_or_default("opencode", "opencode/node_modules/.bin/opencode"),
            codex: rel_or_default("codex", "codex/node_modules/.bin/codex"),
            runtime_root,
            runtime_manifest,
            platform_capabilities_path,
            cached_self_check: Arc::new(std::sync::RwLock::new(initial_report)),
            cached_verified_entrypoints: Arc::new(std::sync::RwLock::new(BTreeMap::new())),
            #[cfg(test)]
            test_bundled_bin_dir: None,
            #[cfg(test)]
            skip_codex_prewarm: false,
            #[cfg(test)]
            test_platform_capabilities_override: None,
            #[cfg(test)]
            test_target_id_override: target_override,
        }
    }

    pub fn from_bundled_runtime(runtime_root: Option<PathBuf>) -> Self {
        Self::from_bundled_runtime_inner(
            runtime_root,
            #[cfg(test)]
            None,
        )
    }

    fn effective_target_id(&self) -> String {
        #[cfg(test)]
        if let Some(ref target) = self.test_target_id_override {
            return target.clone();
        }
        host_target_id()
    }

    /// Resolves host CLI platform capabilities from the embedded baseline monotonically
    /// tightened by install-dir `platform-capabilities.json` / `RJ_PLATFORM_CAPABILITIES_PATH`
    /// + runtime host probes & bundled runtime integrity checks (P1-33, P2-72).
    ///
    /// Workspace-level `.rjdesktop/platform-capabilities.json` overrides are intentionally ignored (A09).
    pub fn resolve_platform_capabilities_with_workspace(
        &self,
        _workspace_root: Option<&Path>,
    ) -> rj_roles::CliPlatformCapabilities {
        #[cfg(test)]
        if let Some(ref forced) = self.test_platform_capabilities_override {
            return forced.clone();
        }
        let mut caps = rj_roles::CliPlatformCapabilities::resolve_for_host(
            self.platform_capabilities_path.as_deref(),
        );

        if self.runtime_root.is_some() {
            let report = self.cached_self_check_report();
            if report.check_state == "completed" {
                let check_components = |cids: &[&str]| -> Option<String> {
                    let failing: Vec<_> = cids
                        .iter()
                        .filter_map(|cid| {
                            report.components.iter().find(|c| {
                                c.component_id == *cid && (!c.exists || !c.sha256_verified)
                            })
                        })
                        .collect();
                    if failing.is_empty() {
                        return None;
                    }
                    let raw_details: Vec<String> = failing
                        .iter()
                        .map(|c| format!("{}({}): {}", c.component_id, c.status, c.detail))
                        .collect();
                    eprintln!(
                        "[runtime-self-check] bundled runtime check failed: {}",
                        raw_details.join("; ")
                    );
                    let tampered = failing.iter().any(|c| {
                        matches!(
                            c.status.as_str(),
                            "unexpected_extra_file"
                                | "sha256_mismatch"
                                | "integrity_corrupted"
                                | "integrity_manifest_missing"
                        )
                    });
                    if tampered {
                        Some("随包运行时自检未通过：随包运行时文件被改动，请重新安装".to_string())
                    } else {
                        Some("随包运行时自检未通过：随包运行时文件缺失，请重新安装".to_string())
                    }
                };
                if let Some(reason) = check_components(&["codex", "node"]) {
                    caps.disable_cli_stage_c(CliEngine::Codex, reason);
                }
                if let Some(reason) =
                    check_components(&["opencode", "node", "opencode_plugin_deps"])
                {
                    caps.disable_cli_stage_c(CliEngine::OpenCode, reason);
                }
                if let Some(reason) = check_components(&["hermes", "python", "hermes_closure"]) {
                    caps.disable_cli_stage_c(CliEngine::Hermes, reason);
                }
            }
        }
        caps
    }

    pub fn resolve_platform_capabilities(&self) -> rj_roles::CliPlatformCapabilities {
        self.resolve_platform_capabilities_with_workspace(None)
    }

    pub fn set_runtime_root(&mut self, runtime_root: Option<PathBuf>) {
        #[cfg(test)]
        let target_override = self.test_target_id_override.clone();
        let rebuilt = Self::from_bundled_runtime_inner(
            runtime_root,
            #[cfg(test)]
            target_override,
        );
        self.hermes = rebuilt.hermes;
        self.opencode = rebuilt.opencode;
        self.codex = rebuilt.codex;
        self.runtime_root = rebuilt.runtime_root;
        self.runtime_manifest = rebuilt.runtime_manifest;
        self.platform_capabilities_path = rebuilt.platform_capabilities_path;
        let new_rep_opt = rebuilt.cached_self_check.read().ok().map(|g| g.clone());
        if let Some(new_rep) = new_rep_opt {
            self.set_cached_self_check(new_rep);
        }
    }

    pub fn cached_self_check_report(&self) -> RuntimeSelfCheckReport {
        self.cached_self_check
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| RuntimeSelfCheckReport {
                target: self.effective_target_id(),
                runtime_root: self.runtime_root.as_ref().map(|p| p.display().to_string()),
                manifest_version: "invalid".to_string(),
                check_state: "completed".to_string(),
                overall_ok: false,
                missing_count: 0,
                failed_count: 1,
                summary: "随包运行时自检缓存锁损坏".to_string(),
                components: Vec::new(),
            })
    }

    pub fn set_cached_self_check(&self, report: RuntimeSelfCheckReport) {
        let mut verified_map = BTreeMap::new();
        if report.check_state == "completed" {
            for comp in &report.components {
                if comp.exists && comp.sha256_verified {
                    if let Some(ref ep_sha) = comp.verified_entrypoint_sha256 {
                        verified_map.insert(
                            comp.component_id.clone(),
                            VerifiedComponentSnapshot {
                                component_id: comp.component_id.clone(),
                                entrypoint_sha256: ep_sha.clone(),
                                integrity_record_sha256: comp
                                    .verified_integrity_record_sha256
                                    .clone(),
                            },
                        );
                    }
                }
            }
        }
        if let Ok(mut ep_guard) = self.cached_verified_entrypoints.write() {
            *ep_guard = verified_map;
        }
        if let Ok(mut guard) = self.cached_self_check.write() {
            *guard = report;
        }
    }

    pub fn mark_component_failed_in_cache(&self, component_id: &str, status: &str, detail: &str) {
        if let Ok(mut ep_guard) = self.cached_verified_entrypoints.write() {
            ep_guard.remove(component_id);
        }
        if let Ok(mut guard) = self.cached_self_check.write() {
            if guard.check_state != "completed" {
                return;
            }
            let mut newly_failed = false;
            if let Some(comp) = guard
                .components
                .iter_mut()
                .find(|c| c.component_id == component_id)
            {
                if comp.sha256_verified {
                    newly_failed = true;
                }
                comp.sha256_verified = false;
                comp.status = status.to_string();
                comp.detail = detail.to_string();
            }
            if newly_failed {
                guard.failed_count += 1;
                guard.overall_ok = false;
            } else {
                guard.overall_ok = false;
            }
        }
    }

    pub fn run_self_check(&self) -> RuntimeSelfCheckReport {
        let target = self.effective_target_id();
        let report = match &self.runtime_manifest {
            Some(manifest) => {
                verify_bundled_runtime(manifest, self.runtime_root.as_deref(), &target)
            }
            None => RuntimeSelfCheckReport {
                target,
                runtime_root: self.runtime_root.as_ref().map(|p| p.display().to_string()),
                manifest_version: "invalid".to_string(),
                check_state: "completed".to_string(),
                overall_ok: false,
                missing_count: 0,
                failed_count: 1,
                summary: "随包运行时清单解析失败，无法执行自检（禁止回退系统 PATH）".to_string(),
                components: Vec::new(),
            },
        };
        self.set_cached_self_check(report.clone());
        report
    }

    pub fn configured_binary(&self, cli: CliEngine) -> &Path {
        match cli {
            CliEngine::Hermes => &self.hermes,
            CliEngine::OpenCode => &self.opencode,
            CliEngine::Codex => &self.codex,
        }
    }

    pub fn resolve_bundled_component_by_id(&self, component_id: &str) -> Result<PathBuf, String> {
        let Some(ref manifest) = self.runtime_manifest else {
            return Err("随包运行时清单不可用，禁止回退系统 PATH".to_string());
        };
        resolve_bundled_component(
            manifest,
            self.runtime_root.as_deref(),
            &self.effective_target_id(),
            component_id,
        )
    }

    pub fn resolve_bundled_chromium(&self) -> Result<PathBuf, String> {
        self.resolve_bundled_component_by_id("chromium")
    }

    pub fn resolve_bundled_pdf_font(&self) -> Result<PathBuf, String> {
        self.resolve_bundled_component_by_id("pdf_font")
    }

    pub fn resolve_bundled_python(&self) -> Result<PathBuf, String> {
        self.resolve_bundled_component_by_id("python")
    }

    pub fn resolve_bundled_node(&self) -> Result<PathBuf, String> {
        self.resolve_bundled_component_by_id("node")
    }

    pub fn resolve_bundled_git(&self) -> Result<PathBuf, String> {
        self.resolve_bundled_component_by_id("git")
    }

    /// Resolves a CLI strictly from the bundled runtime directory (never user global `PATH`).
    pub fn resolve(&self, cli: CliEngine) -> Result<PathBuf, String> {
        #[cfg(test)]
        if let Some(ref test_dir) = self.test_bundled_bin_dir {
            let bin_name = match cli {
                CliEngine::Hermes => "hermes",
                CliEngine::OpenCode => "opencode",
                CliEngine::Codex => "codex",
            };
            let direct = test_dir.join(bin_name);
            if direct.is_file() {
                return Ok(direct);
            }
            #[cfg(windows)]
            {
                for ext in ["exe", "cmd", "bat"] {
                    let with_ext = test_dir.join(format!("{bin_name}.{ext}"));
                    if with_ext.is_file() {
                        return Ok(with_ext);
                    }
                }
            }
            let report = self.run_self_check();
            return Err(format!(
                "{} 未就绪：测试随包目录 '{}' 中缺少 '{}'（禁止回退系统 PATH）。自检结果：{}",
                cli_engine_display_name(cli),
                test_dir.display(),
                bin_name,
                report.summary
            ));
        }

        let main_id = cli_engine_manifest_component_id(cli);
        let required_ids: &[&str] = match cli {
            CliEngine::Hermes => &["hermes_closure", "python", "hermes"],
            CliEngine::OpenCode => &["opencode", "node", "opencode_plugin_deps"],
            CliEngine::Codex => &["codex", "node"],
        };

        let cached = self.cached_self_check_report();
        if cached.check_state == "completed" {
            let Some(ref manifest) = self.runtime_manifest else {
                return Err("随包运行时清单不可用，禁止回退系统 PATH".to_string());
            };
            let target = self.effective_target_id();
            for &cid in required_ids {
                if let Some(comp) = cached.components.iter().find(|c| c.component_id == cid) {
                    if !comp.exists || !comp.sha256_verified {
                        return Err(format!(
                            "随包组件 '{}' ({}) 未就绪 [{}]: {}。自检未通过，禁止回退系统 PATH",
                            comp.display_name, cid, comp.status, comp.detail
                        ));
                    }
                }
            }
            let cached_snapshots = self
                .cached_verified_entrypoints
                .read()
                .ok()
                .map(|g| g.clone())
                .unwrap_or_default();
            if required_ids
                .iter()
                .all(|cid| cached_snapshots.contains_key(*cid))
            {
                let mut main_bin: Option<PathBuf> = None;
                for &cid in required_ids {
                    let expected = cached_snapshots
                        .get(cid)
                        .expect("checked contains_key for all required_ids");
                    match verify_component_entrypoint_only(
                        manifest,
                        self.runtime_root.as_deref(),
                        &target,
                        cid,
                        expected,
                    ) {
                        Ok(p) => {
                            if cid == main_id {
                                main_bin = Some(p);
                            }
                        }
                        Err(err) => {
                            self.mark_component_failed_in_cache(cid, "sha256_mismatch", &err);
                            return Err(err);
                        }
                    }
                }
                if let Some(bin) = main_bin {
                    return Ok(bin);
                }
            }
        }

        let main_bin = self.resolve_bundled_component_by_id(main_id)?;
        // Also enforce that the required bundled runtime interpreter/dependencies pass integrity check.
        match cli {
            CliEngine::Hermes => {
                self.resolve_bundled_component_by_id("python")?;
                self.resolve_bundled_component_by_id("hermes")?;
            }
            CliEngine::OpenCode => {
                self.resolve_bundled_component_by_id("node")?;
                self.resolve_bundled_component_by_id("opencode_plugin_deps")?;
            }
            CliEngine::Codex => {
                self.resolve_bundled_component_by_id("node")?;
            }
        }
        Ok(main_bin)
    }

    pub fn resolve_all(
        &self,
        clis: &[CliEngine],
    ) -> Result<BTreeMap<&'static str, PathBuf>, String> {
        let mut out = BTreeMap::new();
        for &cli in clis {
            let resolved = self.resolve(cli)?;
            out.insert(cli_engine_display_name(cli), resolved);
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RunResearchWorkflowRequest {
    pub task_id: String,
    pub prompt: Option<String>,
    #[serde(default)]
    pub search_query: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RunDesignWorkflowRequest {
    pub task_id: String,
    pub prompt: Option<String>,
    #[serde(default)]
    pub rework_rounds: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdjudicateDesignDivergenceRequest {
    pub task_id: String,
    pub divergence_id: String,
    /// `"adopt_business" | "adopt_architect" | "custom_decision" | "accepted_exception"`
    pub resolution: String,
    pub note: String,
}

#[derive(Clone)]
pub struct PreparedCliRuntime {
    pub run_id: String,
    pub hermes_home: Option<PathBuf>,
    pub opencode_cwd: Option<PathBuf>,
    pub codex_home: Option<PathBuf>,
    pub worktree_path: Option<PathBuf>,
    pub protected_roots_count: usize,
    pub execution_mode: String,
    pub prepared_run: Option<PreparedRun>,
    pub hermes_adapter: Option<Arc<HermesAdapter>>,
    pub opencode_adapter: Option<Arc<OpenCodeAdapter>>,
    pub codex_adapter: Option<Arc<CodexAdapter>>,
}

/// Calls `POST /desktop/v1/runs/authorize` with Bearer auth (P2-74, 06 §5.3, 01 §10).
/// Strictly fail-closed on network error or non-2xx rejection.
#[allow(clippy::too_many_arguments)]
pub async fn authorize_run_with_cloud(
    cloud_base_url: &str,
    bearer_token: &str,
    ca_cert_path: Option<&str>,
    session: &StoredTaskSession,
    participant: &TaskParticipantView,
    role_bundle: &RoleBundle,
    approval_mode: ApprovalMode,
) -> Result<RunAuthorizationGrant, String> {
    if bearer_token.trim().is_empty() {
        return Err("未获取到有效登录凭证，无法申请运行授权".to_string());
    }
    let frozen_rev = session
        .mode_config_session
        .frozen_revision
        .clone()
        .unwrap_or_else(|| session.mode_config_session.latest_revision.clone());

    let requested_caps: Vec<String> = if session.mode == TaskMode::Custom {
        participant
            .effective_capabilities
            .granted_capabilities
            .iter()
            .cloned()
            .collect()
    } else {
        role_bundle
            .version
            .content
            .permissions
            .requested_capabilities
            .iter()
            .cloned()
            .collect()
    };

    let workflow_template_version_id = session
        .workflow
        .as_ref()
        .and_then(|w| w.custom.as_ref())
        .and_then(|c| c.plan.workflow_template_version_id.as_deref());

    let role_source = match role_bundle.definition.source {
        rj_roles::RoleSource::Builtin => "builtin",
        rj_roles::RoleSource::Market => "market",
        rj_roles::RoleSource::LocalPersonal => "local_personal",
    };
    let requires_os_sandbox = role_bundle.version.content.meta.requires_os_sandbox
        || matches!(
            role_bundle.version.content.permissions.shell,
            rj_roles::RoleShellPolicy::OsSandboxReadOnly
                | rj_roles::RoleShellPolicy::OsSandboxWorkspaceWrite
        );

    let payload = json!({
        "project_id": session.project_id,
        "task_id": session.task_id,
        "mode": session.mode.as_str(),
        "mode_config_revision": frozen_rev,
        "role_source": role_source,
        "role_version_id": if role_bundle.definition.source == rj_roles::RoleSource::LocalPersonal {
            serde_json::Value::Null
        } else {
            json!(participant.role_version_id)
        },
        "local_role_hash": role_bundle.version.local_role_hash,
        "requires_os_sandbox": requires_os_sandbox,
        "cli": participant.cli,
        "model_id": participant.model_id,
        "workflow_template_version_id": workflow_template_version_id,
        "approval_mode": approval_mode,
        "is_research_class": participant.effective_capabilities.is_research_class,
        "requested_capabilities": requested_caps,
    });

    let url = format!(
        "{}/desktop/v1/runs/authorize",
        cloud_base_url.trim_end_matches('/')
    );
    let client =
        rj_auth::build_cloud_http_client_strict(ca_cert_path, Duration::from_secs(15), true)
            .map_err(|e| e.to_string())?;

    let resp = client
        .post(&url)
        .bearer_auth(bearer_token)
        .json(&payload)
        .send()
        .await
        .map_err(|e| rj_auth::format_cloud_request_error("运行授权", &e))?;

    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("读取云端运行授权响应失败：{e}"))?;

    if !status.is_success() {
        let detail = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| {
                v.get("detail")
                    .or_else(|| v.get("message"))
                    .and_then(|d| d.as_str())
                    .map(str::to_string)
            })
            .unwrap_or(text);
        return Err(format!(
            "云端运行授权被拒绝（HTTP {}）：{detail}",
            status.as_u16()
        ));
    }

    let val: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("云端运行授权返回无效 JSON：{e}"))?;
    let run_id = val
        .get("run_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "云端运行授权响应缺少运行编号".to_string())?
        .to_string();
    let run_inference_token = val
        .get("run_inference_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "云端运行授权响应缺少推理令牌".to_string())?
        .to_string();
    let expires_at = val
        .get("expires_at")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let catalog_revision = val
        .get("catalog_revision")
        .and_then(|v| v.as_str())
        .unwrap_or("cat-rev-1")
        .to_string();
    let policy_revision = val
        .get("policy_revision")
        .and_then(|v| v.as_str())
        .unwrap_or("pol-rev-1")
        .to_string();
    let granted_capabilities: BTreeSet<String> = val
        .get("granted_capabilities")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    Ok(RunAuthorizationGrant {
        run_id,
        run_inference_token,
        expires_at,
        catalog_revision,
        policy_revision,
        granted_capabilities,
    })
}

pub fn load_locked_skills_for_workspace(
    workspace: Option<&WorkspaceBinding>,
    account_id: &str,
) -> LockedSkillRegistry {
    if let Some(wb) = workspace {
        if let Ok(reg) = LockedSkillRegistry::with_workspace_extensions(&wb.root_path, account_id) {
            return reg;
        }
    }
    LockedSkillRegistry::with_builtins()
}

pub fn resolve_mcp_shim_binary() -> PathBuf {
    if let Ok(explicit) = std::env::var("RJ_MCP_SHIM_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return p;
        }
    }
    let bin_name = if cfg!(windows) {
        "rj-mcp-shim.exe"
    } else {
        "rj-mcp-shim"
    };
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().skip(1).take(6) {
            let direct = anc.join(bin_name);
            if direct.is_file() {
                return direct;
            }
            let dbg = anc.join("target/debug").join(bin_name);
            if dbg.is_file() {
                return dbg;
            }
        }
    }
    PathBuf::from(bin_name)
}

pub fn design_opencode_cwd(dir: &LocalProjectDir, task_id: &str) -> PathBuf {
    dir.tasks_dir.join(task_id).join("design").join("opencode")
}

/// Resolves bundled Python and Node companions from the runtime root containing `cli_binary`
/// (never consulting user global `PATH`).
fn infer_bundled_runtime_companions(cli_binary: &Path) -> (Option<PathBuf>, Option<PathBuf>) {
    let manifest = default_embedded_runtime_manifest().ok();
    let target = host_target_id();
    let mut candidate_roots: Vec<PathBuf> = cli_binary
        .ancestors()
        .skip(1)
        .take(5)
        .map(|p| p.to_path_buf())
        .collect();
    if let Some(discovered) = discover_bundled_runtime_root() {
        if !candidate_roots.contains(&discovered) {
            candidate_roots.push(discovered);
        }
    }
    let mut bundled_py = None;
    let mut bundled_node = None;
    if let Some(ref m) = manifest {
        for root in candidate_roots {
            if bundled_py.is_none() {
                if let Ok(p) = resolve_bundled_component(m, Some(&root), &target, "python") {
                    bundled_py = Some(p);
                }
            }
            if bundled_node.is_none() {
                if let Ok(n) = resolve_bundled_component(m, Some(&root), &target, "node") {
                    bundled_node = Some(n);
                }
            }
            if bundled_py.is_some() && bundled_node.is_some() {
                break;
            }
        }
    }
    (bundled_py, bundled_node)
}

pub fn hermes_turn_timeouts_for_mode(mode: TaskMode) -> (Duration, Option<Duration>) {
    let idle = Duration::from_secs(60);
    let max_cap = match mode {
        TaskMode::Research => Duration::from_secs(600),
        TaskMode::Design | TaskMode::Dev | TaskMode::Custom => Duration::from_secs(900),
        TaskMode::Test | TaskMode::Ops => Duration::from_secs(600),
    };
    (idle, Some(max_cap))
}

pub fn format_cli_resolve_error_for_user(cli: CliEngine, raw_err: &str) -> String {
    let name = cli_engine_display_name(cli);
    eprintln!("[runtime-resolve] {name} resolve failed: {raw_err}");
    if raw_err.contains("unexpected_extra_file")
        || raw_err.contains("sha256_mismatch")
        || raw_err.contains("integrity_corrupted")
        || raw_err.contains("integrity_manifest_missing")
    {
        return "随包运行时文件被改动，请重新安装".to_string();
    }
    if raw_err.contains("[missing]") || raw_err.contains("未配置或未发现随包运行时根目录")
    {
        return "随包运行时文件缺失，请重新安装".to_string();
    }
    format!("{name} 随包运行环境未就绪，请检查设置中的运行环境诊断或重新安装")
}

pub fn format_adapter_error_for_user(cli: CliEngine, phase: &str, err: &AdapterError) -> String {
    let name = cli_engine_display_name(cli);
    eprintln!("[agent-adapter] {name} {phase} failed: {err}");
    let prefix = if phase == "未就绪" {
        format!("{name} 未就绪：")
    } else {
        String::new()
    };
    match err {
        AdapterError::Timeout(_) => {
            format!("{prefix}角色长时间没有响应，已停止本次运行。可以重试或查看运行详情")
        }
        AdapterError::ControlledPointViolation(_) => {
            format!("{prefix}{name} 未通过运行前安全复检，已停止本次运行。请查看运行详情")
        }
        AdapterError::ConfigVerificationFailed(_) => {
            format!("{prefix}{name} 运行环境或配置核验未通过，已停止本次运行。请查看运行详情")
        }
        AdapterError::ProbeFailed(_) => {
            format!("{prefix}{name} 运行时探测失败，请检查随包运行环境后重试")
        }
        AdapterError::Unsupported(_) => {
            format!("{prefix}{name} 不支持当前所需能力，请检查角色与项目配置")
        }
        AdapterError::ProtocolError(_) => {
            format!("{prefix}{name} 通信异常，已停止本次运行。可以重试或查看运行详情")
        }
        AdapterError::ModelBroker(_) => {
            format!("{prefix}模型调用受限或上游服务异常，已停止本次运行。请查看运行详情")
        }
        AdapterError::ToolBroker(_) => {
            format!("{prefix}受控工具通道异常或被拒绝，已停止本次运行。请查看运行详情")
        }
        AdapterError::Egress(_) => {
            format!("{prefix}网络访问受项目策略限制或连接异常，请查看运行详情")
        }
        AdapterError::Approval(_) => {
            format!("{prefix}操作审批校验未通过，已停止本次运行。请查看运行详情")
        }
        AdapterError::ManagedGit(_) => {
            format!("{prefix}受管代码仓库操作异常，请查看运行详情")
        }
        AdapterError::Supervisor(_) => {
            format!("{prefix}进程监管异常，已停止本次运行。请查看运行详情")
        }
        AdapterError::EnvRuntime(_) => {
            format!("{prefix}隔离运行环境准备失败，请查看运行详情")
        }
        AdapterError::Io(_) => {
            format!("{prefix}本地运行文件读写失败，请查看运行详情")
        }
        AdapterError::RunNotFound(_) | AdapterError::ApprovalNotFound(_) => {
            format!("{prefix}当前运行上下文已失效，请重新发送消息")
        }
    }
}

/// Prepares `ModelBroker`, `ToolBroker` slots (`ControlledKnowledge`/`ControlledEgress`/`ControlledBrowser`),
/// `ApprovalService` (`RunRoleGuards` including `hermes_protected_write_roots` per P2-69 and `repos/`
/// read-only guard in Design mode), and `HermesAdapter` / `OpenCodeAdapter` / `CodexAdapter`
/// with locked Skills (P2-75).
#[allow(clippy::too_many_arguments)]
pub async fn prepare_managed_cli_runtime(
    workspace: Option<&WorkspaceBinding>,
    account_id: &str,
    dir: &LocalProjectDir,
    project_ctx: &ProjectCapabilityContext,
    knowledge_auth: &KnowledgeAuthContext,
    session: &StoredTaskSession,
    participant: &TaskParticipantView,
    role_bundle: &RoleBundle,
    grant: &RunAuthorizationGrant,
    approval: &Arc<ApprovalService>,
    supervisor: &Arc<LocalRunSupervisor>,
    recheck_monitor: &Arc<ControlledPointMonitor>,
    model_broker: &Arc<ModelBrokerService>,
    broker_base_url: &str,
    upstream_model_url: &str,
    tool_broker: &Arc<ToolBrokerService>,
    egress_proxy: &Arc<EgressProxyService>,
    _browser_bridge: &Arc<BrowserBridgeService>,
    managed_git: Option<&Arc<ManagedGitService>>,
    worktree_override: Option<&Path>,
    cli_binary: PathBuf,
    #[cfg(test)] skip_codex_prewarm: bool,
) -> Result<PreparedCliRuntime, String> {
    prepare_managed_cli_runtime_with_market(
        workspace,
        account_id,
        dir,
        project_ctx,
        knowledge_auth,
        session,
        participant,
        role_bundle,
        grant,
        approval,
        supervisor,
        recheck_monitor,
        model_broker,
        broker_base_url,
        upstream_model_url,
        tool_broker,
        egress_proxy,
        _browser_bridge,
        managed_git,
        worktree_override,
        cli_binary,
        None,
        None,
        #[cfg(test)]
        skip_codex_prewarm,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn prepare_managed_cli_runtime_with_market(
    workspace: Option<&WorkspaceBinding>,
    account_id: &str,
    dir: &LocalProjectDir,
    project_ctx: &ProjectCapabilityContext,
    knowledge_auth: &KnowledgeAuthContext,
    session: &StoredTaskSession,
    participant: &TaskParticipantView,
    role_bundle: &RoleBundle,
    grant: &RunAuthorizationGrant,
    approval: &Arc<ApprovalService>,
    supervisor: &Arc<LocalRunSupervisor>,
    recheck_monitor: &Arc<ControlledPointMonitor>,
    model_broker: &Arc<ModelBrokerService>,
    broker_base_url: &str,
    upstream_model_url: &str,
    tool_broker: &Arc<ToolBrokerService>,
    egress_proxy: &Arc<EgressProxyService>,
    _browser_bridge: &Arc<BrowserBridgeService>,
    managed_git: Option<&Arc<ManagedGitService>>,
    worktree_override: Option<&Path>,
    cli_binary: PathBuf,
    market: Option<&crate::market::DesktopMarketService>,
    invoked_skill: Option<&crate::market::AuthorizedMarketSkill>,
    #[cfg(test)] skip_codex_prewarm: bool,
) -> Result<PreparedCliRuntime, String> {
    let mut locked_skills = load_locked_skills_for_workspace(workspace, account_id);
    if let (Some(mkt), Some(wb)) = (market, workspace) {
        let mut roles_map = BTreeMap::new();
        roles_map.insert(role_bundle.definition.role_id.clone(), role_bundle.clone());
        crate::market::merge_locked_skills_with_market(
            &mut locked_skills,
            mkt,
            &wb.root_path,
            account_id,
            &dir.project_id,
            std::slice::from_ref(participant),
            &roles_map,
        );
    }

    // Determine isolated cwd per mode, worktree, & no-source contract (01 §3, §4, §6).
    let (cwd, worktree_path) = if let Some(wt) = worktree_override {
        fs::create_dir_all(wt).map_err(|e| e.to_string())?;
        (wt.to_path_buf(), Some(wt.to_path_buf()))
    } else if participant.cli == CliEngine::OpenCode && session.mode == TaskMode::Design {
        let d_cwd = design_opencode_cwd(dir, &session.task_id);
        fs::create_dir_all(&d_cwd).map_err(|e| e.to_string())?;
        (d_cwd, None)
    } else {
        let t_cwd = dir.tasks_dir.join(&session.task_id);
        fs::create_dir_all(&t_cwd).map_err(|e| e.to_string())?;
        (t_cwd, None)
    };

    let convert_ctx = RoleConvertContext {
        task_id: session.task_id.clone(),
        run_id: grant.run_id.clone(),
        agent_id: participant.role_id.clone(),
        cwd: cwd.clone(),
        project_root: Some(dir.project_dir.clone()),
        workspace_root: workspace.map(|w| w.root_path.clone()),
        worktree_path: worktree_path.clone(),
        model_catalog_id: participant.model_id.clone(),
        broker_base_url: broker_base_url.to_string(),
        broker_run_secret: format!("brs-{}", &Uuid::new_v4().simple().to_string()[..16]),
        approval_mode: session.approval_mode,
        shim_command_path: resolve_mcp_shim_binary(),
        project: project_ctx.clone(),
        task_mode: session.mode,
        has_local_code: session.has_local_code,
        cli_platform: Default::default(),
        prompt_variables: BTreeMap::from([
            ("项目名".to_string(), dir.name.clone()),
            ("知识快照".to_string(), format!("{} 项目知识库", dir.name)),
            ("输入成果".to_string(), session.title.clone()),
        ]),
        cli_binary: Some(cli_binary.clone()),
    };

    let mut conv = convert_role_to_cli_with_locked_skills(
        role_bundle,
        participant.cli,
        &convert_ctx,
        &locked_skills,
    )
    .map_err(|e| e.to_string())?;

    // Configure ToolBroker slots (`ControlledKnowledge`, `ControlledDeploy`, `ControlledEgress`, `ControlledBrowser`).
    let mut slot_override: RunSlotPolicyOverride = conv.tool_broker_override.clone();
    // M08 / 05 §2: `roots/list` only exposes the authorized project directory, never host home or other projects.
    slot_override.authorized_project_roots = vec![AuthorizedProjectRoot {
        uri: format!("file://{}", dir.project_dir.to_string_lossy()),
        name: dir.name.clone(),
    }];

    // M08: Inject enabled market MCP servers into ToolBroker with OS credentials + canonical tools/list hash.
    // Backend commands & OS credentials stay strictly inside ToolBroker and never enter CLI config/model.
    // P1-29 (fail-closed): Any enabled market MCP without an approved tool_list_hash / tools result hash
    // MUST abort run preparation rather than falling back to runtime discovery.
    if let (Some(mkt), Some(wb)) = (market, workspace) {
        let enabled = mkt
            .enabled_installations_for_project(&wb.root_path, account_id, &dir.project_id)
            .map_err(|e| format!("读取项目扩展绑定失败：{e}"))?;
        for (_binding, inst) in enabled {
            if inst.category != "mcp" {
                continue;
            }
            if inst
                .tool_list_hash
                .as_deref()
                .is_none_or(|h| h.trim().is_empty())
            {
                return Err(format!(
                    "市场 MCP 扩展 {}@{} 缺少经审批的 tool_list_hash，拒绝启动（fail-closed）",
                    inst.extension_id, inst.version
                ));
            }
            let approved_hash = inst
                .approved_mcp_tools_result_hash
                .clone()
                .filter(|h| !h.trim().is_empty())
                .ok_or_else(|| {
                    format!(
                        "市场 MCP 扩展 {}@{} 缺少经审批的 approved_tool_list_hash，拒绝启动（fail-closed）",
                        inst.extension_id, inst.version
                    )
                })?;
            if let Some((cmd, args)) =
                crate::market::DesktopMarketService::mcp_stdio_command_from_manifest(&inst)
            {
                let slot_name = format!("mkt-{}", inst.extension_id);
                let env = mkt.load_mcp_credential_env(account_id, &inst);
                let meta_map = mkt.collect_tool_approval_metadata_for_mcp(&inst, &slot_name);
                for (k, v) in meta_map {
                    slot_override.tool_approval_metadata.insert(k, v);
                }
                slot_override.extra_stdio_slots.push(McpSlotConfig {
                    name: slot_name,
                    required: true,
                    backend: McpBackendConfig::Stdio {
                        command: cmd,
                        args,
                        env,
                        cwd: Some(cwd.clone()),
                    },
                    approved_tool_list_hash: Some(approved_hash),
                    remote_side_effect_tools: BTreeSet::new(),
                });
            }
        }
    }

    // Replace placeholder `rj-codegraph` & `rj-ci-deploy` stdio entries with built-in controlled slots.
    let had_deploy_slot = conv
        .adapter_request
        .mcp_servers
        .iter()
        .any(|m| m.name == "rj-ci-deploy");
    conv.adapter_request
        .mcp_servers
        .retain(|m| m.name != "rj-codegraph" && m.name != "rj-ci-deploy");
    slot_override
        .approved_tool_list_hashes
        .remove("rj-codegraph");
    slot_override
        .approved_tool_list_hashes
        .remove("rj-ci-deploy");

    if had_deploy_slot || session.mode == TaskMode::Ops {
        // P2-81: Agent-visible `rj-ci-deploy` MCP slot exposes read-only tools only
        // (`read_logs` and `query_deploy_status`); mutations go exclusively through
        // the desktop approval ticket workflow (`confirm_and_execute_ops_deploy`).
        let _ = (
            conv.effective
                .granted_capabilities
                .contains("environment.deploy"),
            participant.cli != CliEngine::Hermes,
            !conv.effective.is_research_class,
        );
        slot_override.controlled_deploy_slots.push((
            "rj-ci-deploy".into(),
            true,
            DeployMcpConfig {
                project_id: dir.project_id.clone(),
                task_id: session.task_id.clone(),
                allowed_environments: vec!["staging".into(), "production".into()],
                allow_deploy: false,
            },
        ));
        for (tool, meta) in [
            (
                "rj-ci-deploy.read_logs",
                ToolApprovalMetadata {
                    required_capability: Some("knowledge.read".into()),
                    is_write: false,
                    is_network: false,
                    ..Default::default()
                },
            ),
            (
                "rj-ci-deploy.query_deploy_status",
                ToolApprovalMetadata {
                    required_capability: Some("knowledge.read".into()),
                    is_write: false,
                    is_network: false,
                    ..Default::default()
                },
            ),
        ] {
            slot_override
                .tool_approval_metadata
                .insert(tool.into(), meta);
        }
    }

    if knowledge_auth.can_read_knowledge() {
        slot_override.controlled_knowledge_slots.push((
            "rj-knowledge".into(),
            true,
            KnowledgeMcpConfig {
                auth: knowledge_auth.clone(),
                knowledge_cache_dir: dir.knowledge_cache_dir.clone(),
                task_id: Some(session.task_id.clone()),
                pinned_snapshot_id: session.pinned_knowledge_snapshot_id.clone(),
            },
        ));
    }
    if conv.effective.allow_network {
        let egress_pol = build_controlled_link_policy(project_ctx, session.mode);
        slot_override
            .controlled_egress_slots
            .push(("rj-egress".into(), true, egress_pol.clone()));
        if conv.effective.granted_capabilities.contains("browser") {
            let browser_mode = match session.approval_mode {
                ApprovalMode::Manual => BrowserApprovalMode::Manual,
                ApprovalMode::Auto => BrowserApprovalMode::Auto,
                ApprovalMode::FullAccess => BrowserApprovalMode::FullPermission,
            };
            slot_override.controlled_browser_slots.push((
                "rj-browser".into(),
                true,
                BrowserBridgePolicy {
                    egress_policy: egress_pol,
                    block_role_personal_info: true,
                    user_personal_identifiers: vec![account_id.to_string()],
                    ..Default::default()
                },
                browser_mode,
            ));
        }
    }

    let has_mcp_slots = !conv.adapter_request.mcp_servers.is_empty()
        || !slot_override.extra_stdio_slots.is_empty()
        || !slot_override.controlled_knowledge_slots.is_empty()
        || !slot_override.controlled_deploy_slots.is_empty()
        || !slot_override.controlled_egress_slots.is_empty()
        || !slot_override.controlled_browser_slots.is_empty();

    if let Some(sk) = invoked_skill {
        let constraint_note = if conv.effective.effective_shell == rj_roles::RoleShellPolicy::Off {
            "\n[安全约束] 当前角色已关闭 Shell，严禁执行该技能中的任何 Shell 脚本或提权动作。"
        } else {
            "\n[安全约束] 该技能严格受当前角色第 3 层实际能力与审批模式限制。"
        };
        conv.adapter_request.managed_instructions.push_str(&format!(
            "\n\n已调用已授权市场技能 {}@{}：\n{}{}",
            sk.name, sk.version, sk.skill_md, constraint_note
        ));
        if participant.cli == CliEngine::Hermes
            && !conv
                .hermes_approved_skills
                .iter()
                .any(|s| s.name == sk.name)
        {
            conv.hermes_approved_skills
                .push(rj_agent_adapter::ApprovedHermesSkill {
                    name: sk.name.clone(),
                    skill_md: sk.skill_md.clone(),
                });
        }
    }

    tool_broker.set_run_policy_override(&grant.run_id, slot_override);
    tool_broker.set_run_egress_policy(
        &grant.run_id,
        build_controlled_link_policy(project_ctx, session.mode),
    );

    // Extra forbidden write roots: in Design mode, Test mode without worktree override, or
    // Custom mode without local code, `repos/` is read-only.
    let mut extra_forbidden = Vec::new();
    if session.mode == TaskMode::Design
        || (session.mode == TaskMode::Test && worktree_override.is_none())
        || (session.mode == TaskMode::Custom && !session.has_local_code)
    {
        extra_forbidden.push(dir.project_dir.join("repos"));
    }

    register_task_run_in_approval_with_cloud_grants(
        approval,
        session,
        project_ctx,
        participant,
        &grant.run_id,
        Some(&grant.granted_capabilities),
        &extra_forbidden,
    )?;

    // Register Run in ModelBrokerService with cloud `run_inference_token` (two-hop token contract).
    let protocol = match participant.cli {
        CliEngine::Codex => WireProtocol::OpenAiResponses,
        CliEngine::OpenCode | CliEngine::Hermes => WireProtocol::OpenAiChatCompletions,
    };
    model_broker
        .register_run(RunRegistration {
            run_id: grant.run_id.clone(),
            user_id: account_id.to_string(),
            project_id: dir.project_id.clone(),
            mode: session.mode.as_str().to_string(),
            protocol,
            catalog_model_id: participant.model_id.clone(),
            allowed_aliases: BTreeSet::from([participant.model_id.clone()]),
            upstream_model: participant.model_id.clone(),
            upstream_base_url: upstream_model_url.to_string(),
            broker_run_secret: convert_ctx.broker_run_secret.clone(),
            upstream_auth: UpstreamAuth::Bearer(grant.run_inference_token.clone()),
            require_first_turn_gate: has_mcp_slots,
            budget_token_limit: None,
        })
        .map_err(|e| e.to_string())?;

    let cli_code = match participant.cli {
        CliEngine::Codex => "codex",
        CliEngine::OpenCode => "opencode",
        CliEngine::Hermes => "hermes",
    };
    let _ = _browser_bridge.bind_run_context(
        &grant.run_id,
        &session.task_id,
        &participant.role_id,
        &participant.role_name,
        cli_code,
    );

    let ws_root = workspace
        .map(|w| w.root_path.clone())
        .unwrap_or_else(|| dir.project_dir.clone());
    let paths = AccountRuntimePaths::new(&ws_root, account_id).map_err(|e| e.to_string())?;
    let short_tmp = std::env::temp_dir().join("rj-run-tmp");
    fs::create_dir_all(&short_tmp).map_err(|e| e.to_string())?;
    let env_runtime = Arc::new(LocalEnvRuntime::new(paths, &short_tmp).map_err(|e| e.to_string())?);
    let broker_dyn: Arc<dyn ModelBroker> = model_broker.clone();
    let (bundled_python_binary, bundled_node_binary) =
        infer_bundled_runtime_companions(&cli_binary);

    match participant.cli {
        CliEngine::Hermes => {
            let (idle_timeout, max_timeout) = hermes_turn_timeouts_for_mode(session.mode);
            let adapter = HermesAdapter::new(
                env_runtime,
                supervisor.clone(),
                recheck_monitor.clone(),
                Some(broker_dyn),
            )
            .with_tool_broker(tool_broker.clone())
            .with_egress_proxy(egress_proxy.clone())
            .with_approval_service(approval.clone())
            .with_binary(&cli_binary)
            .with_bundled_python_binary(bundled_python_binary)
            .with_turn_timeouts(idle_timeout, max_timeout);
            adapter.set_run_approved_skills(&grant.run_id, conv.hermes_approved_skills.clone());
            let prepared = adapter
                .prepare(conv.adapter_request.clone())
                .await
                .map_err(|e| format_adapter_error_for_user(CliEngine::Hermes, "未就绪", &e))?;

            let protected = hermes_protected_write_roots(&prepared.layout.hermes_home);
            approval
                .extend_run_forbidden_write_roots(&grant.run_id, protected)
                .map_err(|e| e.to_string())?;
            let count = approval
                .run_role_guards(&grant.run_id)
                .map(|g| g.forbidden_write_roots.len())
                .unwrap_or(0);

            Ok(PreparedCliRuntime {
                run_id: grant.run_id.clone(),
                hermes_home: Some(prepared.layout.hermes_home.clone()),
                opencode_cwd: None,
                codex_home: None,
                worktree_path,
                protected_roots_count: count,
                execution_mode: "live_cli".to_string(),
                prepared_run: Some(prepared),
                hermes_adapter: Some(Arc::new(adapter)),
                opencode_adapter: None,
                codex_adapter: None,
            })
        }
        CliEngine::OpenCode => {
            let mut adapter = OpenCodeAdapter::new(
                env_runtime,
                supervisor.clone(),
                recheck_monitor.clone(),
                Some(broker_dyn),
            )
            .with_tool_broker(tool_broker.clone())
            .with_egress_proxy(egress_proxy.clone())
            .with_approval_service(approval.clone())
            .with_binary(&cli_binary)
            .with_bundled_node_binary(bundled_node_binary.clone());
            if let Some(mg) = managed_git {
                adapter = adapter.with_managed_git(mg.clone());
            }
            let prepared = adapter
                .prepare(conv.adapter_request.clone())
                .await
                .map_err(|e| format_adapter_error_for_user(CliEngine::OpenCode, "未就绪", &e))?;

            let count = approval
                .run_role_guards(&grant.run_id)
                .map(|g| g.forbidden_write_roots.len())
                .unwrap_or(0);
            Ok(PreparedCliRuntime {
                run_id: grant.run_id.clone(),
                hermes_home: None,
                opencode_cwd: Some(cwd),
                codex_home: None,
                worktree_path,
                protected_roots_count: count,
                execution_mode: "live_cli".to_string(),
                prepared_run: Some(prepared),
                hermes_adapter: None,
                opencode_adapter: Some(Arc::new(adapter)),
                codex_adapter: None,
            })
        }
        CliEngine::Codex => {
            let mut adapter = CodexAdapter::new(
                env_runtime,
                supervisor.clone(),
                recheck_monitor.clone(),
                Some(broker_dyn),
            )
            .with_tool_broker(tool_broker.clone())
            .with_egress_proxy(egress_proxy.clone())
            .with_approval_service(approval.clone())
            .with_binary(&cli_binary)
            .with_bundled_node_binary(bundled_node_binary);
            if let Some(mg) = managed_git {
                adapter = adapter.with_managed_git(mg.clone());
            }
            #[cfg(test)]
            let prepared = if skip_codex_prewarm {
                adapter
                    .prepare_prepared_run_without_prewarm_for_test(conv.adapter_request.clone())
                    .await
            } else {
                adapter.prepare(conv.adapter_request.clone()).await
            }
            .map_err(|e| format_adapter_error_for_user(CliEngine::Codex, "未就绪", &e))?;
            #[cfg(not(test))]
            let prepared = adapter
                .prepare(conv.adapter_request.clone())
                .await
                .map_err(|e| format_adapter_error_for_user(CliEngine::Codex, "未就绪", &e))?;
            let codex_home = prepared.layout.codex_home.clone();

            let count = approval
                .run_role_guards(&grant.run_id)
                .map(|g| g.forbidden_write_roots.len())
                .unwrap_or(0);
            Ok(PreparedCliRuntime {
                run_id: grant.run_id.clone(),
                hermes_home: None,
                opencode_cwd: None,
                codex_home: Some(codex_home),
                worktree_path,
                protected_roots_count: count,
                execution_mode: "live_cli".to_string(),
                prepared_run: Some(prepared),
                hermes_adapter: None,
                opencode_adapter: None,
                codex_adapter: Some(Arc::new(adapter)),
            })
        }
    }
}

pub async fn start_prepared_cli(
    cli: CliEngine,
    runtime: &PreparedCliRuntime,
) -> Result<(), String> {
    start_prepared_cli_with_detail(cli, runtime)
        .await
        .map_err(|(user_msg, _)| user_msg)
}

async fn start_prepared_cli_with_detail(
    cli: CliEngine,
    runtime: &PreparedCliRuntime,
) -> Result<(), (String, Option<String>)> {
    let prepared = runtime.prepared_run.clone().ok_or_else(|| {
        (
            format!("{} 缺少已准备的运行环境", cli_engine_display_name(cli)),
            None,
        )
    })?;
    match cli {
        CliEngine::Hermes => {
            let adapter = runtime
                .hermes_adapter
                .as_ref()
                .ok_or_else(|| ("缺少 HermesAdapter 实例".to_string(), None))?;
            adapter.start(prepared).await.map(|_| ()).map_err(|e| {
                (
                    format_adapter_error_for_user(CliEngine::Hermes, "启动", &e),
                    Some(e.to_string()),
                )
            })
        }
        CliEngine::OpenCode => {
            let adapter = runtime
                .opencode_adapter
                .as_ref()
                .ok_or_else(|| ("缺少 OpenCodeAdapter 实例".to_string(), None))?;
            adapter.start(prepared).await.map(|_| ()).map_err(|e| {
                (
                    format_adapter_error_for_user(CliEngine::OpenCode, "启动", &e),
                    Some(e.to_string()),
                )
            })
        }
        CliEngine::Codex => {
            let adapter = runtime
                .codex_adapter
                .as_ref()
                .ok_or_else(|| ("缺少 CodexAdapter 实例".to_string(), None))?;
            adapter.start(prepared).await.map(|_| ()).map_err(|e| {
                (
                    format_adapter_error_for_user(CliEngine::Codex, "启动", &e),
                    Some(e.to_string()),
                )
            })
        }
    }
}

pub async fn prompt_started_cli(
    cli: CliEngine,
    runtime: &PreparedCliRuntime,
    run_id: &str,
    prompt: &str,
) -> Result<String, String> {
    prompt_started_cli_with_detail(cli, runtime, run_id, prompt)
        .await
        .map_err(|(user_msg, _)| user_msg)
}

async fn prompt_started_cli_with_detail(
    cli: CliEngine,
    runtime: &PreparedCliRuntime,
    run_id: &str,
    prompt: &str,
) -> Result<String, (String, Option<String>)> {
    let text = match cli {
        CliEngine::Hermes => {
            let adapter = runtime
                .hermes_adapter
                .as_ref()
                .ok_or_else(|| ("缺少 HermesAdapter 实例".to_string(), None))?;
            adapter.send_prompt(run_id, prompt).await.map_err(|e| {
                (
                    format_adapter_error_for_user(CliEngine::Hermes, "执行", &e),
                    Some(e.to_string()),
                )
            })?
        }
        CliEngine::OpenCode => {
            let adapter = runtime
                .opencode_adapter
                .as_ref()
                .ok_or_else(|| ("缺少 OpenCodeAdapter 实例".to_string(), None))?;
            adapter.send_prompt(run_id, prompt).await.map_err(|e| {
                (
                    format_adapter_error_for_user(CliEngine::OpenCode, "执行", &e),
                    Some(e.to_string()),
                )
            })?
        }
        CliEngine::Codex => {
            let adapter = runtime
                .codex_adapter
                .as_ref()
                .ok_or_else(|| ("缺少 CodexAdapter 实例".to_string(), None))?;
            let (_turn_id, rx) = adapter.start_turn(run_id, prompt).await.map_err(|e| {
                (
                    format_adapter_error_for_user(CliEngine::Codex, "提交回合", &e),
                    Some(e.to_string()),
                )
            })?;
            let status = rx.await.map_err(|e| {
                eprintln!("[agent-adapter] Codex wait response failed: {e}");
                (
                    "Codex 响应通道已关闭，请查看运行详情".to_string(),
                    Some(e.to_string()),
                )
            })?;
            if status != "completed" {
                return Err((
                    format!("Codex 回合未正常完成（状态：{status}）"),
                    Some(format!("codex turn status: {status}")),
                ));
            }
            adapter
                .collect_artifacts(run_id)
                .await
                .map_err(|e| {
                    (
                        format_adapter_error_for_user(CliEngine::Codex, "读取输出", &e),
                        Some(e.to_string()),
                    )
                })?
                .final_text
        }
    };
    if text.trim().is_empty() {
        return Err((
            format!("{} 未返回有效文本输出", cli_engine_display_name(cli)),
            None,
        ));
    }
    Ok(text)
}

pub async fn stop_started_cli(cli: CliEngine, runtime: &PreparedCliRuntime, run_id: &str) {
    match cli {
        CliEngine::Hermes => {
            if let Some(adapter) = &runtime.hermes_adapter {
                let _ = adapter.cancel(run_id).await;
            }
        }
        CliEngine::OpenCode => {
            if let Some(adapter) = &runtime.opencode_adapter {
                let _ = adapter.cancel(run_id).await;
            }
        }
        CliEngine::Codex => {
            if let Some(adapter) = &runtime.codex_adapter {
                let _ = adapter.cancel(run_id).await;
            }
        }
    }
}

pub async fn run_prepared_cli_turn(
    cli: CliEngine,
    runtime: &PreparedCliRuntime,
    run_id: &str,
    prompt: &str,
    model_broker: &Arc<ModelBrokerService>,
) -> Result<(String, Option<String>), String> {
    run_prepared_cli_turn_with_detail(cli, runtime, run_id, prompt, model_broker)
        .await
        .map_err(|(user_msg, _)| user_msg)
}

pub async fn run_prepared_cli_turn_with_detail_cancellable(
    cli: CliEngine,
    runtime: &PreparedCliRuntime,
    run_id: &str,
    prompt: &str,
    model_broker: &Arc<ModelBrokerService>,
    cancel_flag: &Arc<std::sync::atomic::AtomicBool>,
    abort_notify: &Arc<tokio::sync::Notify>,
) -> Result<(String, Option<String>), (String, Option<String>)> {
    run_prepared_cli_turn_with_detail_cancellable_locked(
        cli,
        runtime,
        run_id,
        prompt,
        model_broker,
        cancel_flag,
        abort_notify,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_prepared_cli_turn_with_detail_cancellable_locked(
    cli: CliEngine,
    runtime: &PreparedCliRuntime,
    run_id: &str,
    prompt: &str,
    model_broker: &Arc<ModelBrokerService>,
    cancel_flag: &Arc<std::sync::atomic::AtomicBool>,
    abort_notify: &Arc<tokio::sync::Notify>,
    stop_mutex: Option<&Arc<tokio::sync::Mutex<()>>>,
) -> Result<(String, Option<String>), (String, Option<String>)> {
    use std::sync::atomic::Ordering;
    async fn stop_with_optional_lock(
        cli: CliEngine,
        runtime: &PreparedCliRuntime,
        run_id: &str,
        stop_mutex: Option<&Arc<tokio::sync::Mutex<()>>>,
    ) {
        if let Some(m) = stop_mutex {
            let _g = m.lock().await;
            stop_started_cli(cli, runtime, run_id).await;
        } else {
            stop_started_cli(cli, runtime, run_id).await;
        }
    }

    if cancel_flag.load(Ordering::SeqCst) {
        return Err(("__CANCELLED__".to_string(), None));
    }

    tokio::select! {
        biased;
        _ = abort_notify.notified() => {
            stop_with_optional_lock(cli, runtime, run_id, stop_mutex).await;
            return Err(("__CANCELLED__".to_string(), None));
        }
        start_res = start_prepared_cli_with_detail(cli, runtime) => {
            start_res?;
        }
    }

    if cancel_flag.load(Ordering::SeqCst) {
        stop_with_optional_lock(cli, runtime, run_id, stop_mutex).await;
        return Err(("__CANCELLED__".to_string(), None));
    }

    let res = tokio::select! {
        biased;
        _ = abort_notify.notified() => {
            stop_with_optional_lock(cli, runtime, run_id, stop_mutex).await;
            return Err(("__CANCELLED__".to_string(), None));
        }
        prompt_res = prompt_started_cli_with_detail(cli, runtime, run_id, prompt) => prompt_res,
    };

    stop_with_optional_lock(cli, runtime, run_id, stop_mutex).await;
    if cancel_flag.load(Ordering::SeqCst) {
        return Err(("__CANCELLED__".to_string(), None));
    }

    let text = match res {
        Ok(t) => t,
        Err((err, raw_detail)) => {
            let raw_hit = raw_detail.as_deref().is_some_and(|d| {
                d.contains("model_binding_changed") || d.contains("model_revoked")
            });
            if model_broker.has_model_revoked(run_id)
                || err.contains("model_binding_changed")
                || err.contains("model_revoked")
                || raw_hit
            {
                return Err((
                    "MODEL_PAUSED: 模型绑定已变更或被管理员紧急停用，任务已暂停（不切换模型或供应商）".to_string(),
                    raw_detail,
                ));
            }
            return Err((err, raw_detail));
        }
    };
    let upstream_model = model_broker
        .records_for_run(run_id)
        .into_iter()
        .filter_map(|r| r.upstream_model)
        .next_back();
    Ok((text, upstream_model))
}

pub async fn run_prepared_cli_turn_with_detail(
    cli: CliEngine,
    runtime: &PreparedCliRuntime,
    run_id: &str,
    prompt: &str,
    model_broker: &Arc<ModelBrokerService>,
) -> Result<(String, Option<String>), (String, Option<String>)> {
    let cancel_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let abort_notify = Arc::new(tokio::sync::Notify::new());
    run_prepared_cli_turn_with_detail_cancellable(
        cli,
        runtime,
        run_id,
        prompt,
        model_broker,
        &cancel_flag,
        &abort_notify,
    )
    .await
}

#[derive(Debug, Clone)]
pub struct ParsedCliReview {
    pub status: ReviewStatus,
    pub summary: String,
    pub findings: Vec<ReviewFinding>,
}

/// Parses structured review verdict from real CLI output. Fail-closed: NEVER defaults to `Approved`.
pub fn parse_cli_review_output(
    raw: &str,
    reviewer_name: &str,
    artifact_version: u32,
) -> ParsedCliReview {
    let trimmed = raw.trim();
    if let Some(parsed_json) = extract_json_review_value(trimmed) {
        let status_str = parsed_json
            .get("status")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let status = if status_str == "approved" {
            ReviewStatus::Approved
        } else {
            ReviewStatus::ChangesRequested
        };
        let summary = parsed_json
            .get("summary")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(trimmed)
            .to_string();
        let mut findings = Vec::new();
        if let Some(arr) = parsed_json.get("findings").and_then(|v| v.as_array()) {
            for (idx, item) in arr.iter().enumerate() {
                let desc = item
                    .get("description")
                    .and_then(|v| v.as_str())
                    .or_else(|| item.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&summary);
                findings.push(ReviewFinding {
                    finding_id: item
                        .get("finding_id")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("f-div-v{artifact_version}-{}", idx + 1)),
                    severity: item
                        .get("severity")
                        .and_then(|v| v.as_str())
                        .unwrap_or("major")
                        .to_string(),
                    section: item
                        .get("section")
                        .and_then(|v| v.as_str())
                        .unwrap_or("审查意见")
                        .to_string(),
                    description: desc.to_string(),
                    resolved: false,
                });
            }
        }
        if status == ReviewStatus::ChangesRequested && findings.is_empty() {
            findings.push(ReviewFinding {
                finding_id: format!("f-div-v{artifact_version}"),
                severity: "major".into(),
                section: "审查意见".into(),
                description: summary.clone(),
                resolved: false,
            });
        }
        return ParsedCliReview {
            status,
            summary,
            findings,
        };
    }

    let verdicts: Vec<String> = trimmed
        .lines()
        .filter_map(|line| {
            let up = line.trim().to_ascii_uppercase();
            let rest = up
                .strip_prefix("VERDICT:")
                .or_else(|| up.strip_prefix("STATUS:"))
                .or_else(|| up.strip_prefix("结论:"))
                .or_else(|| up.strip_prefix("结论："))?;
            Some(rest.trim().to_string())
        })
        .collect();
    let explicit_approved = verdicts.first().is_some_and(|first| first == "APPROVED")
        && verdicts.iter().all(|v| v == "APPROVED");
    if explicit_approved {
        ParsedCliReview {
            status: ReviewStatus::Approved,
            summary: trimmed.to_string(),
            findings: Vec::new(),
        }
    } else {
        ParsedCliReview {
            status: ReviewStatus::ChangesRequested,
            summary: trimmed.to_string(),
            findings: vec![ReviewFinding {
                finding_id: format!("f-div-v{artifact_version}"),
                severity: "major".into(),
                section: "审查结论".into(),
                description: if trimmed.is_empty() {
                    format!("{reviewer_name} 未返回明确通过结论")
                } else {
                    trimmed.to_string()
                },
                resolved: false,
            }],
        }
    }
}

fn extract_json_review_value(raw: &str) -> Option<serde_json::Value> {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if v.is_object() {
            return Some(v);
        }
    }
    if let Some(start) = raw.find('{') {
        if let Some(end) = raw.rfind('}') {
            if end > start {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw[start..=end]) {
                    if v.is_object() {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}

/// Runs a Researcher (Hermes) closed-loop iteration:
/// 1) Resolves backend-managed Hermes CLI binary (fails closed before any artifact/run if unavailable);
/// 2) Authorizes Run via cloud `/desktop/v1/runs/authorize`;
/// 3) Prepares isolated `HermesAdapter` (`HERMES_HOME`, locked skills P2-75, `RunRoleGuards` P2-69);
/// 4) Queries enterprise knowledge (`KnowledgeClient`) + optional controlled internet search (`EgressProxyService`);
/// 5) Runs live `HermesAdapter::start` + `send_prompt` + `cancel`;
/// 6) Produces immutable `ArtifactVersion` (`actor_type = "agent"`) from live CLI output.
#[allow(clippy::too_many_arguments)]
pub async fn execute_research_workflow(
    cloud_base_url: &str,
    bearer_token: &str,
    ca_cert_path: Option<&str>,
    workspace: Option<&WorkspaceBinding>,
    account_id: &str,
    dir: &LocalProjectDir,
    project_ctx: &ProjectCapabilityContext,
    knowledge: &KnowledgeClient,
    knowledge_auth: &KnowledgeAuthContext,
    knowledge_store: &LocalKnowledgeStore,
    artifacts: &LocalArtifactStore,
    coord: &PersistentCoordinator,
    roles_store: &LocalRoleStore,
    catalog: &[rj_roles::ModelCatalogEntry],
    approval: &Arc<ApprovalService>,
    supervisor: &Arc<LocalRunSupervisor>,
    recheck_monitor: &Arc<ControlledPointMonitor>,
    model_broker: &Arc<ModelBrokerService>,
    broker_base_url: &str,
    upstream_model_url: &str,
    tool_broker: &Arc<ToolBrokerService>,
    egress_proxy: &Arc<EgressProxyService>,
    browser_bridge: &Arc<BrowserBridgeService>,
    cli_registry: &CliBinaryRegistry,
    session: &mut StoredTaskSession,
    participants: &[TaskParticipantView],
    req: RunResearchWorkflowRequest,
) -> Result<(ArtifactBundleView, WorkflowRunTrace), String> {
    if session.mode != TaskMode::Research {
        return Err("当前任务不是调研模式（research）".to_string());
    }
    let researcher = participants
        .iter()
        .find(|p| p.role_id == "r-researcher")
        .or_else(|| participants.first())
        .ok_or_else(|| "调研模式未配置研究员参与者".to_string())?
        .clone();
    if !researcher.effective_capabilities.compatible || !researcher.available {
        return Err(format!(
            "研究员「{}」当前不可用或不兼容",
            researcher.role_name
        ));
    }
    let role_bundle = roles_store
        .get_role(&researcher.role_id)
        .ok_or_else(|| format!("未找到角色定义 {}", researcher.role_id))?;

    let cli_bin = cli_registry.resolve(researcher.cli)?;

    let grant = authorize_run_with_cloud(
        cloud_base_url,
        bearer_token,
        ca_cert_path,
        session,
        &researcher,
        &role_bundle,
        session.approval_mode,
    )
    .await?;

    let run_id =
        freeze_and_launch_coordinator_run_with_id(coord, session, catalog, Some(&grant.run_id))?;

    let runtime = prepare_managed_cli_runtime(
        workspace,
        account_id,
        dir,
        project_ctx,
        knowledge_auth,
        session,
        &researcher,
        &role_bundle,
        &grant,
        approval,
        supervisor,
        recheck_monitor,
        model_broker,
        broker_base_url,
        upstream_model_url,
        tool_broker,
        egress_proxy,
        browser_bridge,
        None,
        None,
        cli_bin,
        #[cfg(test)]
        cli_registry.skip_codex_prewarm,
    )
    .await?;

    // Gather citations from enterprise knowledge (WeKnora / code profile / controlled link cache).
    let query_text = req
        .search_query
        .as_deref()
        .or(req.prompt.as_deref())
        .unwrap_or("结算")
        .trim()
        .to_string();
    let mut citations = Vec::new();
    let mut evidence_gaps = Vec::new();

    if knowledge_auth.can_read_knowledge() {
        if let Ok(sr) = knowledge
            .search(
                knowledge_auth,
                Some(knowledge_store),
                KnowledgeSearchRequest {
                    project_id: dir.project_id.clone(),
                    knowledge_snapshot_id: session.pinned_knowledge_snapshot_id.clone(),
                    evidence_types: Vec::new(),
                    query: query_text.clone(),
                    limit: 5,
                    cursor: None,
                    run_id: Some(run_id.clone()),
                },
                Some(&session.task_id),
            )
            .await
        {
            if session.pinned_knowledge_snapshot_id.is_none() {
                session.pinned_knowledge_snapshot_id =
                    Some(sr.snapshot.knowledge_snapshot_id.clone());
            }
            for hit in sr.hits.into_iter().take(4) {
                citations.push(SourceCitation {
                    citation_id: format!("cite-{}", hit.evidence_id),
                    source_type: format!("{:?}", hit.evidence_type).to_ascii_lowercase(),
                    source_id: hit.evidence_id.clone(),
                    title: hit.title.clone(),
                    location: hit.file_path.clone(),
                    excerpt: Some(hit.governance_summary.clone()),
                    url: None,
                    knowledge_snapshot_id: Some(hit.knowledge_snapshot_id.clone()),
                    retrieved_at: Some(Utc::now().to_rfc3339()),
                });
            }
        }
    }

    // Include controlled link cache items and materials/.
    if let Ok(links) = knowledge_store.cached_links() {
        for link in links.into_iter().take(2) {
            citations.push(SourceCitation {
                citation_id: format!("cite-link-{}", link.attachment_id),
                source_type: "controlled_link".into(),
                source_id: link.attachment_id.clone(),
                title: link.final_url.clone(),
                location: None,
                excerpt: Some(link.governance_summary.clone()),
                url: Some(link.final_url),
                knowledge_snapshot_id: session.pinned_knowledge_snapshot_id.clone(),
                retrieved_at: Some(link.fetched_at),
            });
        }
    }

    // Controlled internet search (via EgressProxyService when enabled & approved).
    let mut egress_summary = String::new();
    if researcher.effective_capabilities.allow_network {
        let short_q: String = query_text.chars().take(120).collect();
        let search_res = tool_broker
            .controlled_web_search(
                &run_id,
                ControlledSearchRequest {
                    query: short_q,
                    purpose: "research_mode_evidence_gathering".into(),
                    max_results: 3,
                    attachments: Vec::new(),
                },
            )
            .await;
        match search_res {
            Ok(sr) => {
                egress_summary = format!("受控互联网检索命中 {} 条。", sr.results.len());
                for item in sr.results.into_iter().take(2) {
                    citations.push(SourceCitation {
                        citation_id: format!(
                            "cite-web-{}",
                            &Uuid::new_v4().simple().to_string()[..6]
                        ),
                        source_type: "controlled_web_search".into(),
                        source_id: item.url.clone(),
                        title: item.title,
                        location: None,
                        excerpt: Some(item.snippet),
                        url: Some(item.url),
                        knowledge_snapshot_id: None,
                        retrieved_at: Some(Utc::now().to_rfc3339()),
                    });
                }
            }
            Err(err) => {
                evidence_gaps.push(EvidenceGap {
                    gap_id: format!("gap-{}", &Uuid::new_v4().simple().to_string()[..6]),
                    claim_or_section: "外部互联网核证".into(),
                    reason: format!("受控互联网检索未执行或被拦截：{err}"),
                    severity: "info".into(),
                    resolved: false,
                    resolution_note: None,
                });
            }
        }
    } else {
        evidence_gaps.push(EvidenceGap {
            gap_id: format!("gap-{}", &Uuid::new_v4().simple().to_string()[..6]),
            claim_or_section: "外部行业对比".into(),
            reason: "当前项目未开启外网或受控检索不可用，仅依据内部知识库与项目资料完成调研。"
                .into(),
            severity: "info".into(),
            resolved: false,
            resolution_note: None,
        });
    }

    if citations.is_empty() {
        evidence_gaps.push(EvidenceGap {
            gap_id: format!("gap-{}", &Uuid::new_v4().simple().to_string()[..6]),
            claim_or_section: "基础证据来源".into(),
            reason: "证据缺失：尚未检索到企业知识或外部受控资料，需补充材料后核实。".into(),
            severity: "major".into(),
            resolved: false,
            resolution_note: None,
        });
    }

    // Execute live Hermes CLI turn unconditionally (no synthesized fallback).
    let cite_context: Vec<String> = citations
        .iter()
        .map(|c| {
            format!(
                "- [{}] {}：{}",
                c.citation_id,
                c.title,
                c.excerpt.as_deref().unwrap_or("（无摘要）")
            )
        })
        .collect();
    let gap_context: Vec<String> = evidence_gaps
        .iter()
        .map(|g| format!("- [{}] {}：{}", g.gap_id, g.claim_or_section, g.reason))
        .collect();
    let base_prompt = req
        .prompt
        .clone()
        .unwrap_or_else(|| format!("围绕「{query_text}」输出带引用与证据缺口的调研报告"));
    let full_prompt = format!(
        "{base_prompt}\n\n【上下文证据与边界】\n- 知识来源：{} 项目知识库\n- {}\n- 已检索引用：\n{}\n- 已知缺口：\n{}",
        dir.name,
        if egress_summary.is_empty() {
            "外网检索：按项目策略执行"
        } else {
            &egress_summary
        },
        if cite_context.is_empty() {
            "（无）".to_string()
        } else {
            cite_context.join("\n")
        },
        if gap_context.is_empty() {
            "（无）".to_string()
        } else {
            gap_context.join("\n")
        }
    );
    let (live_output, upstream_model) = run_prepared_cli_turn(
        researcher.cli,
        &runtime,
        &run_id,
        &full_prompt,
        model_broker,
    )
    .await?;
    let _ = browser_bridge.bind_run_context(
        &run_id,
        &session.task_id,
        &researcher.role_id,
        &researcher.role_name,
        "hermes",
    );
    if let Some(br_view) = browser_bridge.finish_run_session(&run_id) {
        if !br_view.pages.is_empty() || !br_view.blocked_events.is_empty() {
            session.timeline.push(TimelineEvent {
                event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
                kind: "browse".into(),
                timestamp: Utc::now().to_rfc3339(),
                actor_role_id: Some(researcher.role_id.clone()),
                actor_role_name: Some(researcher.role_name.clone()),
                actor_cli: Some(researcher.cli),
                text: format!(
                    "浏览网页 {} 个 · 拦截 {} 次",
                    br_view.pages.len(),
                    br_view.blocked_events.len()
                ),
                attachments: Vec::new(),
                references: vec![TaskReferenceChip {
                    kind: "browser_run".into(),
                    id: br_view.run_id.clone(),
                    label: br_view.role_name.clone(),
                }],
                vision_deliveries: Vec::new(),
                approval_mode: Some(session.approval_mode),
            });
        }
        session
            .browser_sessions
            .retain(|b| b.run_id != br_view.run_id);
        session.browser_sessions.push(br_view);
    }
    let resolved_upstream = upstream_model.unwrap_or_else(|| "upstream_undisclosed".into());

    let prev_artifact_id = session
        .workflow
        .as_ref()
        .and_then(|w| w.research.as_ref())
        .and_then(|r| r.artifact_id.clone());
    let prev_ver = session
        .workflow
        .as_ref()
        .and_then(|w| w.research.as_ref())
        .map(|r| r.latest_version)
        .unwrap_or(0);

    let input_versions = if let Some(ref art_id) = prev_artifact_id {
        if let Ok(prev) = artifacts.load_version(&dir.artifacts_dir, art_id, prev_ver) {
            vec![InputArtifactRef {
                artifact_id: prev.artifact_id,
                version: prev.version,
                content_sha256: prev.content_sha256,
            }]
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let body_markdown = live_output;

    let ver = artifacts
        .create_version(
            &dir.artifacts_dir,
            CreateArtifactVersionInput {
                artifact_id: prev_artifact_id,
                project_id: dir.project_id.clone(),
                task_id: session.task_id.clone(),
                account_id: account_id.to_string(),
                kind: "research_report".into(),
                format: "markdown".into(),
                title: format!("{} · 调研报告", session.title),
                summary: format!(
                    "由研究员（Hermes）产出，含 {} 条来源引用、{} 项证据缺口",
                    citations.len(),
                    evidence_gaps.len()
                ),
                body_markdown,
                tables: vec![ArtifactTable {
                    title: "调研证据核查表".into(),
                    headers: vec!["引用 ID".into(), "来源类型".into(), "标题".into()],
                    rows: citations
                        .iter()
                        .map(|c| {
                            vec![
                                c.citation_id.clone(),
                                c.source_type.clone(),
                                c.title.clone(),
                            ]
                        })
                        .collect(),
                }],
                citations: citations.clone(),
                evidence_gaps: evidence_gaps.clone(),
                input_versions,
                producer: ArtifactProducer {
                    actor_type: "agent".into(),
                    role_id: researcher.role_id.clone(),
                    role_name: researcher.role_name.clone(),
                    cli: Some("hermes".into()),
                    model_id: Some(researcher.model_id.clone()),
                    upstream_resolved_model: Some(resolved_upstream.clone()),
                    run_id: Some(run_id.clone()),
                },
            },
        )
        .map_err(|e| e.to_string())?;

    let trace = WorkflowRunTrace {
        run_id: run_id.clone(),
        role_id: researcher.role_id.clone(),
        role_name: researcher.role_name.clone(),
        cli: CliEngine::Hermes,
        model_id: researcher.model_id.clone(),
        upstream_resolved_model: Some(resolved_upstream),
        catalog_revision: grant.catalog_revision.clone(),
        policy_revision: grant.policy_revision.clone(),
        execution_mode: runtime.execution_mode.clone(),
        hermes_home: runtime
            .hermes_home
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        opencode_cwd: None,
        codex_home: None,
        worktree_path: None,
        protected_roots_enforced: runtime.protected_roots_count,
        error_detail: None,
    };

    let mut runs = session
        .workflow
        .as_ref()
        .and_then(|w| w.research.as_ref())
        .map(|r| r.runs.clone())
        .unwrap_or_default();
    runs.push(trace.clone());

    session.workflow = Some(TaskWorkflowState {
        research: Some(ResearchWorkflowState {
            stage: "awaiting_acceptance".into(),
            artifact_id: Some(ver.artifact_id.clone()),
            latest_version: ver.version,
            citations_count: ver.citations.len(),
            evidence_gaps_count: ver.evidence_gaps.len(),
            controlled_egress_enabled: researcher.effective_capabilities.allow_network,
            controlled_browser_enabled: researcher.effective_capabilities.allow_network
                && researcher
                    .effective_capabilities
                    .granted_capabilities
                    .contains("browser"),
            runs,
        }),
        ..Default::default()
    });

    let _ = coord.transition_task(
        &session.task_id,
        TaskState::WaitingUser,
        Some("research_report_ready_for_acceptance"),
    );
    session.state = TaskState::WaitingUser.as_str().to_string();
    session.updated_at = Utc::now().to_rfc3339();
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "artifact".into(),
        timestamp: session.updated_at.clone(),
        actor_role_id: Some(researcher.role_id.clone()),
        actor_role_name: Some(researcher.role_name.clone()),
        actor_cli: Some(CliEngine::Hermes),
        text: format!(
            "研究员（Hermes）已完成调研闭环并生成「{} v{}」（引用 {} 条、证据缺口 {} 项，HERMES_HOME 受保护目录 {} 项已锁定）。请审查并决定是否接受版本。",
            ver.title,
            ver.version,
            ver.citations.len(),
            ver.evidence_gaps.len(),
            runtime.protected_roots_count
        ),
        attachments: Vec::new(),
        references: Vec::new(),
        vision_deliveries: Vec::new(),
        approval_mode: Some(session.approval_mode),
    });

    let _ = record_session_journal_event(
        coord.store(),
        &session.task_id,
        Some(&run_id),
        "research_workflow_completed",
        json!({
            "artifact_id": ver.artifact_id,
            "version": ver.version,
            "citations": ver.citations.len(),
            "evidence_gaps": ver.evidence_gaps.len(),
            "protected_roots": runtime.protected_roots_count,
        }),
    );

    let bundle = artifacts
        .get_bundle(&dir.artifacts_dir, &dir.project_id, &ver.artifact_id)
        .map_err(|e| e.to_string())?;
    Ok((bundle, trace))
}

/// Runs the Design mode workflow (01 §3, §4; 06 §4, §7.2; A03):
/// 1) Enforces no-source read-only contract (`tasks/<id>/design/opencode/`, Shell=Off, `repos/` read-only,
///    pinned `knowledge_snapshot_id`, explicit `"需源码核实"` when `!can_read_snippets`);
/// 2) Authoring: Business Analyst (`r-biz`, Hermes) + Architect Analyst (`r-arch`, OpenCode);
/// 3) Mutual review (`ArtifactReview`) + bounded auto-rework (`min(role1, role2, 2)` <= 2 rounds);
/// 4) Remaining disagreements enter `divergence_adjudication` (`WaitingUser`) with structured options.
#[allow(clippy::too_many_arguments)]
pub async fn execute_design_workflow(
    cloud_base_url: &str,
    bearer_token: &str,
    ca_cert_path: Option<&str>,
    workspace: Option<&WorkspaceBinding>,
    account_id: &str,
    dir: &LocalProjectDir,
    project_ctx: &ProjectCapabilityContext,
    knowledge: &KnowledgeClient,
    knowledge_auth: &KnowledgeAuthContext,
    knowledge_store: &LocalKnowledgeStore,
    artifacts: &LocalArtifactStore,
    coord: &PersistentCoordinator,
    roles_store: &LocalRoleStore,
    catalog: &[rj_roles::ModelCatalogEntry],
    approval: &Arc<ApprovalService>,
    supervisor: &Arc<LocalRunSupervisor>,
    recheck_monitor: &Arc<ControlledPointMonitor>,
    model_broker: &Arc<ModelBrokerService>,
    broker_base_url: &str,
    upstream_model_url: &str,
    tool_broker: &Arc<ToolBrokerService>,
    egress_proxy: &Arc<EgressProxyService>,
    browser_bridge: &Arc<BrowserBridgeService>,
    cli_registry: &CliBinaryRegistry,
    session: &mut StoredTaskSession,
    participants: &[TaskParticipantView],
    req: RunDesignWorkflowRequest,
) -> Result<(Vec<ArtifactBundleView>, DesignWorkflowState), String> {
    if session.mode != TaskMode::Design {
        return Err("当前任务不是设计模式（design）".to_string());
    }
    let biz = participants
        .iter()
        .find(|p| p.role_id == "r-biz")
        .ok_or_else(|| "设计模式缺少业务分析师（r-biz）".to_string())?
        .clone();
    let arch = participants
        .iter()
        .find(|p| p.role_id == "r-arch")
        .ok_or_else(|| "设计模式缺少架构分析师（r-arch）".to_string())?
        .clone();

    if !biz.effective_capabilities.compatible || !biz.available {
        return Err(format!("业务分析师「{}」不可用或不兼容", biz.role_name));
    }
    if !arch.effective_capabilities.compatible || !arch.available {
        return Err(format!("架构分析师「{}」不可用或不兼容", arch.role_name));
    }

    let biz_role = roles_store
        .get_role(&biz.role_id)
        .ok_or_else(|| format!("未找到角色定义 {}", biz.role_id))?;
    let arch_role = roles_store
        .get_role(&arch.role_id)
        .ok_or_else(|| format!("未找到角色定义 {}", arch.role_id))?;

    // Resolve both required CLI binaries upfront (fail closed with zero artifacts/runs if missing).
    let biz_cli_bin = cli_registry.resolve(biz.cli)?;
    let arch_cli_bin = cli_registry.resolve(arch.cli)?;

    // 06 §7.2 / 01 §4: Auto rework cap = min(role1, role2, HARD_MAX=2).
    let max_auto_rework = biz_role
        .version
        .content
        .workflow
        .collaboration
        .max_auto_rework
        .min(
            arch_role
                .version
                .content
                .workflow
                .collaboration
                .max_auto_rework,
        )
        .min(2);

    // 01 §4 / 06 §4: Disclose same-model perspectives explicitly.
    let same_model_notice = if biz.model_id == arch.model_id {
        Some(format!(
            "同模型多引擎视角（业务分析师与架构分析师均使用 {}，不构成不同模型独立审查）",
            biz.model_id
        ))
    } else {
        None
    };

    // Authorize & prepare Business Analyst (Hermes) Run.
    let biz_grant = authorize_run_with_cloud(
        cloud_base_url,
        bearer_token,
        ca_cert_path,
        session,
        &biz,
        &biz_role,
        session.approval_mode,
    )
    .await?;
    let biz_run_id = freeze_and_launch_coordinator_run_with_id(
        coord,
        session,
        catalog,
        Some(&biz_grant.run_id),
    )?;
    let biz_runtime = prepare_managed_cli_runtime(
        workspace,
        account_id,
        dir,
        project_ctx,
        knowledge_auth,
        session,
        &biz,
        &biz_role,
        &biz_grant,
        approval,
        supervisor,
        recheck_monitor,
        model_broker,
        broker_base_url,
        upstream_model_url,
        tool_broker,
        egress_proxy,
        browser_bridge,
        None,
        None,
        biz_cli_bin,
        #[cfg(test)]
        cli_registry.skip_codex_prewarm,
    )
    .await?;

    // Authorize & prepare Architect Analyst (OpenCode, no-source read-only contract) Run.
    let arch_grant = match authorize_run_with_cloud(
        cloud_base_url,
        bearer_token,
        ca_cert_path,
        session,
        &arch,
        &arch_role,
        session.approval_mode,
    )
    .await
    {
        Ok(g) => g,
        Err(e) => {
            tool_broker.stop_run(&biz_run_id);
            let _ = model_broker.cancel_run(&biz_run_id);
            return Err(e);
        }
    };
    let arch_run_id = freeze_and_launch_coordinator_run_with_id(
        coord,
        session,
        catalog,
        Some(&arch_grant.run_id),
    )?;
    let arch_runtime = match prepare_managed_cli_runtime(
        workspace,
        account_id,
        dir,
        project_ctx,
        knowledge_auth,
        session,
        &arch,
        &arch_role,
        &arch_grant,
        approval,
        supervisor,
        recheck_monitor,
        model_broker,
        broker_base_url,
        upstream_model_url,
        tool_broker,
        egress_proxy,
        browser_bridge,
        None,
        None,
        arch_cli_bin,
        #[cfg(test)]
        cli_registry.skip_codex_prewarm,
    )
    .await
    {
        Ok(rt) => rt,
        Err(e) => {
            tool_broker.stop_run(&biz_run_id);
            let _ = model_broker.cancel_run(&biz_run_id);
            return Err(e);
        }
    };

    let opencode_cwd = arch_runtime
        .opencode_cwd
        .clone()
        .unwrap_or_else(|| design_opencode_cwd(dir, &session.task_id));

    // Query knowledge + graph with pinned snapshot for Architect Analyst (A03).
    let mut biz_citations = Vec::new();
    let mut arch_citations = Vec::new();
    let mut arch_gaps = Vec::new();
    let mut needs_source_markers = Vec::new();
    let read_only_summary_only = !knowledge_auth.can_read_snippets();

    if knowledge_auth.can_read_knowledge() {
        if let Ok(sr) = knowledge
            .search(
                knowledge_auth,
                Some(knowledge_store),
                KnowledgeSearchRequest {
                    project_id: dir.project_id.clone(),
                    knowledge_snapshot_id: session.pinned_knowledge_snapshot_id.clone(),
                    evidence_types: Vec::new(),
                    query: String::new(),
                    limit: 6,
                    cursor: None,
                    run_id: Some(arch_run_id.clone()),
                },
                Some(&session.task_id),
            )
            .await
        {
            if session.pinned_knowledge_snapshot_id.is_none() {
                session.pinned_knowledge_snapshot_id =
                    Some(sr.snapshot.knowledge_snapshot_id.clone());
            }
            for hit in sr.hits {
                let cite = SourceCitation {
                    citation_id: format!("cite-{}", hit.evidence_id),
                    source_type: format!("{:?}", hit.evidence_type).to_ascii_lowercase(),
                    source_id: hit.evidence_id.clone(),
                    title: hit.title.clone(),
                    location: hit.file_path.clone(),
                    excerpt: Some(hit.governance_summary.clone()),
                    url: None,
                    knowledge_snapshot_id: Some(hit.knowledge_snapshot_id.clone()),
                    retrieved_at: Some(Utc::now().to_rfc3339()),
                };
                if matches!(hit.evidence_type, rj_knowledge::EvidenceType::Document) {
                    biz_citations.push(cite.clone());
                }
                arch_citations.push(cite);
            }
        }
        if let Ok(gr) = knowledge
            .graph_query(
                knowledge_auth,
                Some(knowledge_store),
                GraphQueryRequest {
                    project_id: dir.project_id.clone(),
                    template_id: "table_relations".into(),
                    knowledge_snapshot_id: session.pinned_knowledge_snapshot_id.clone(),
                    params: BTreeMap::new(),
                    max_depth: 2,
                    max_rows: 20,
                },
                Some(&session.task_id),
            )
            .await
        {
            for edge in gr.edges {
                if !edge.is_verified_constraint {
                    let marker = format!("需源码核实：关系 {} ({})", edge.label, edge.edge_id);
                    needs_source_markers.push(marker.clone());
                    arch_gaps.push(EvidenceGap {
                        gap_id: format!("gap-{}", edge.edge_id),
                        claim_or_section: "数据表关系约束".into(),
                        reason: marker,
                        severity: "major".into(),
                        resolved: false,
                        resolution_note: None,
                    });
                }
            }
        }
    }

    if read_only_summary_only {
        let marker = "需源码核实：当前账号/项目仅持有 knowledge.read（无片段读取权限），方法实现细节不可编造。".to_string();
        needs_source_markers.push(marker.clone());
        arch_gaps.push(EvidenceGap {
            gap_id: format!("gap-src-{}", &Uuid::new_v4().simple().to_string()[..6]),
            claim_or_section: "模块实现细节".into(),
            reason: marker,
            severity: "major".into(),
            resolved: false,
            resolution_note: None,
        });
    }

    let topic_hint = req
        .prompt
        .as_deref()
        .unwrap_or("订单对账与差异原因码")
        .trim();

    if let Err(err) = start_prepared_cli(biz.cli, &biz_runtime).await {
        stop_started_cli(biz.cli, &biz_runtime, &biz_run_id).await;
        tool_broker.stop_run(&arch_run_id);
        let _ = model_broker.cancel_run(&arch_run_id);
        return Err(err);
    }
    if let Err(err) = start_prepared_cli(arch.cli, &arch_runtime).await {
        stop_started_cli(biz.cli, &biz_runtime, &biz_run_id).await;
        stop_started_cli(arch.cli, &arch_runtime, &arch_run_id).await;
        return Err(err);
    }

    let markers_text = if needs_source_markers.is_empty() {
        "无".to_string()
    } else {
        needs_source_markers.join("\n- ")
    };
    let biz_prompt = format!(
        "基于已确认调研结论整理「{topic_hint}」功能设计文档（业务规则、异常边界与验收口径）。"
    );
    let arch_prompt = format!(
        "基于「{}」项目知识库设计「{topic_hint}」开发文档（无源码只读契约：Shell 已关闭，禁止编造未读取实现细节；需源码核实事项：\n- {markers_text}）。",
        dir.name
    );

    let biz_live_body =
        match prompt_started_cli(biz.cli, &biz_runtime, &biz_run_id, &biz_prompt).await {
            Ok(t) => t,
            Err(e) => {
                stop_started_cli(biz.cli, &biz_runtime, &biz_run_id).await;
                stop_started_cli(arch.cli, &arch_runtime, &arch_run_id).await;
                return Err(e);
            }
        };
    let arch_live_body =
        match prompt_started_cli(arch.cli, &arch_runtime, &arch_run_id, &arch_prompt).await {
            Ok(t) => t,
            Err(e) => {
                stop_started_cli(biz.cli, &biz_runtime, &biz_run_id).await;
                stop_started_cli(arch.cli, &arch_runtime, &arch_run_id).await;
                return Err(e);
            }
        };

    let biz_upstream_model = model_broker
        .records_for_run(&biz_run_id)
        .into_iter()
        .filter_map(|r| r.upstream_model)
        .next_back()
        .unwrap_or_else(|| "upstream_undisclosed".into());
    let arch_upstream_model = model_broker
        .records_for_run(&arch_run_id)
        .into_iter()
        .filter_map(|r| r.upstream_model)
        .next_back()
        .unwrap_or_else(|| "upstream_undisclosed".into());

    // 1. Author initial v1 documents from live CLI outputs (no synthesized fallback).
    let mut biz_ver = artifacts
        .create_version(
            &dir.artifacts_dir,
            CreateArtifactVersionInput {
                artifact_id: None,
                project_id: dir.project_id.clone(),
                task_id: session.task_id.clone(),
                account_id: account_id.to_string(),
                kind: "functional_design".into(),
                format: "markdown".into(),
                title: format!("{} · 功能设计文档", session.title),
                summary: "业务分析师（Hermes）功能设计 v1".into(),
                body_markdown: biz_live_body,
                tables: Vec::new(),
                citations: biz_citations.clone(),
                evidence_gaps: Vec::new(),
                input_versions: Vec::new(),
                producer: ArtifactProducer {
                    actor_type: "agent".into(),
                    role_id: biz.role_id.clone(),
                    role_name: biz.role_name.clone(),
                    cli: Some("hermes".into()),
                    model_id: Some(biz.model_id.clone()),
                    upstream_resolved_model: Some(biz_upstream_model.clone()),
                    run_id: Some(biz_run_id.clone()),
                },
            },
        )
        .map_err(|e| e.to_string())?;

    let mut arch_ver = artifacts
        .create_version(
            &dir.artifacts_dir,
            CreateArtifactVersionInput {
                artifact_id: None,
                project_id: dir.project_id.clone(),
                task_id: session.task_id.clone(),
                account_id: account_id.to_string(),
                kind: "technical_design".into(),
                format: "markdown".into(),
                title: format!("{} · 开发文档", session.title),
                summary: "架构分析师（OpenCode 无源码只读契约）开发文档 v1".into(),
                body_markdown: arch_live_body,
                tables: Vec::new(),
                citations: arch_citations.clone(),
                evidence_gaps: arch_gaps.clone(),
                input_versions: Vec::new(),
                producer: ArtifactProducer {
                    actor_type: "agent".into(),
                    role_id: arch.role_id.clone(),
                    role_name: arch.role_name.clone(),
                    cli: Some("opencode".into()),
                    model_id: Some(arch.model_id.clone()),
                    upstream_resolved_model: Some(arch_upstream_model.clone()),
                    run_id: Some(arch_run_id.clone()),
                },
            },
        )
        .map_err(|e| e.to_string())?;

    // 2. Mutual review + bounded auto-rework (01 §4, 06 §7.2: max_auto_rework <= 2).
    let target_rework_rounds = req
        .rework_rounds
        .unwrap_or(max_auto_rework)
        .min(max_auto_rework);

    let review_biz_prompt_fn = |ver: &rj_artifact_store::ArtifactVersion| {
        format!(
            "【互审任务 · 架构分析师审查功能设计文档 v{}】\n请独立审查以下功能设计文档，输出 JSON（{{\"status\":\"approved\"|\"changes_requested\",\"summary\":\"...\",\"findings\":[...]}}）或以 `VERDICT: APPROVED` / `VERDICT: CHANGES_REQUESTED` 开头给出明确结论：\n\n{}",
            ver.version, ver.body_markdown
        )
    };
    let review_arch_prompt_fn = |ver: &rj_artifact_store::ArtifactVersion| {
        format!(
            "【互审任务 · 业务分析师审查开发文档 v{}】\n请独立审查以下开发文档，输出 JSON（{{\"status\":\"approved\"|\"changes_requested\",\"summary\":\"...\",\"findings\":[...]}}）或以 `VERDICT: APPROVED` / `VERDICT: CHANGES_REQUESTED` 开头给出明确结论：\n\n{}",
            ver.version, ver.body_markdown
        )
    };

    let arch_rev_raw = match prompt_started_cli(
        arch.cli,
        &arch_runtime,
        &arch_run_id,
        &review_biz_prompt_fn(&biz_ver),
    )
    .await
    {
        Ok(t) => t,
        Err(e) => {
            stop_started_cli(biz.cli, &biz_runtime, &biz_run_id).await;
            stop_started_cli(arch.cli, &arch_runtime, &arch_run_id).await;
            return Err(e);
        }
    };
    let mut latest_arch_review =
        parse_cli_review_output(&arch_rev_raw, &arch.role_name, biz_ver.version);
    artifacts
        .add_review(
            &dir.artifacts_dir,
            SubmitReviewInput {
                artifact_id: biz_ver.artifact_id.clone(),
                artifact_version: biz_ver.version,
                reviewer_type: "agent".into(),
                reviewer_id: arch.role_id.clone(),
                reviewer_name: arch.role_name.clone(),
                cli: Some("opencode".into()),
                model_id: Some(arch.model_id.clone()),
                status: latest_arch_review.status,
                findings: latest_arch_review.findings.clone(),
                summary: latest_arch_review.summary.clone(),
            },
        )
        .map_err(|e| e.to_string())?;

    let biz_rev_raw = match prompt_started_cli(
        biz.cli,
        &biz_runtime,
        &biz_run_id,
        &review_arch_prompt_fn(&arch_ver),
    )
    .await
    {
        Ok(t) => t,
        Err(e) => {
            stop_started_cli(biz.cli, &biz_runtime, &biz_run_id).await;
            stop_started_cli(arch.cli, &arch_runtime, &arch_run_id).await;
            return Err(e);
        }
    };
    let mut latest_biz_review =
        parse_cli_review_output(&biz_rev_raw, &biz.role_name, arch_ver.version);
    artifacts
        .add_review(
            &dir.artifacts_dir,
            SubmitReviewInput {
                artifact_id: arch_ver.artifact_id.clone(),
                artifact_version: arch_ver.version,
                reviewer_type: "agent".into(),
                reviewer_id: biz.role_id.clone(),
                reviewer_name: biz.role_name.clone(),
                cli: Some("hermes".into()),
                model_id: Some(biz.model_id.clone()),
                status: latest_biz_review.status,
                findings: latest_biz_review.findings.clone(),
                summary: latest_biz_review.summary.clone(),
            },
        )
        .map_err(|e| e.to_string())?;

    let mut executed_rework_round = 0u32;
    while (latest_arch_review.status == ReviewStatus::ChangesRequested
        || latest_biz_review.status == ReviewStatus::ChangesRequested)
        && executed_rework_round < target_rework_rounds
    {
        executed_rework_round += 1;
        let round = executed_rework_round;

        let biz_rework_prompt = format!(
            "【第 {round} 轮互审修订】请针对架构分析师审查意见修订功能设计文档 v{}：\n{}\n\n原文档：\n{}",
            biz_ver.version, latest_arch_review.summary, biz_ver.body_markdown
        );
        let biz_rework_body = match prompt_started_cli(
            biz.cli,
            &biz_runtime,
            &biz_run_id,
            &biz_rework_prompt,
        )
        .await
        {
            Ok(t) => t,
            Err(e) => {
                stop_started_cli(biz.cli, &biz_runtime, &biz_run_id).await;
                stop_started_cli(arch.cli, &arch_runtime, &arch_run_id).await;
                return Err(e);
            }
        };

        let arch_rework_prompt = format!(
            "【第 {round} 轮互审修订】请针对业务分析师审查意见修订开发文档 v{}：\n{}\n\n原文档：\n{}",
            arch_ver.version, latest_biz_review.summary, arch_ver.body_markdown
        );
        let arch_rework_body =
            match prompt_started_cli(arch.cli, &arch_runtime, &arch_run_id, &arch_rework_prompt)
                .await
            {
                Ok(t) => t,
                Err(e) => {
                    stop_started_cli(biz.cli, &biz_runtime, &biz_run_id).await;
                    stop_started_cli(arch.cli, &arch_runtime, &arch_run_id).await;
                    return Err(e);
                }
            };

        // Creating v(N+1) preserves vN reviews and automatically marks them `Stale` (01 §4).
        biz_ver = artifacts
            .create_version(
                &dir.artifacts_dir,
                CreateArtifactVersionInput {
                    artifact_id: Some(biz_ver.artifact_id.clone()),
                    project_id: dir.project_id.clone(),
                    task_id: session.task_id.clone(),
                    account_id: account_id.to_string(),
                    kind: "functional_design".into(),
                    format: "markdown".into(),
                    title: biz_ver.title.clone(),
                    summary: format!("业务分析师（Hermes）互审返工 v{}", biz_ver.version + 1),
                    body_markdown: biz_rework_body,
                    tables: Vec::new(),
                    citations: biz_citations.clone(),
                    evidence_gaps: Vec::new(),
                    input_versions: vec![InputArtifactRef {
                        artifact_id: biz_ver.artifact_id.clone(),
                        version: biz_ver.version,
                        content_sha256: biz_ver.content_sha256.clone(),
                    }],
                    producer: ArtifactProducer {
                        actor_type: "agent".into(),
                        role_id: biz.role_id.clone(),
                        role_name: biz.role_name.clone(),
                        cli: Some("hermes".into()),
                        model_id: Some(biz.model_id.clone()),
                        upstream_resolved_model: Some(biz_upstream_model.clone()),
                        run_id: Some(biz_run_id.clone()),
                    },
                },
            )
            .map_err(|e| e.to_string())?;

        arch_ver = artifacts
            .create_version(
                &dir.artifacts_dir,
                CreateArtifactVersionInput {
                    artifact_id: Some(arch_ver.artifact_id.clone()),
                    project_id: dir.project_id.clone(),
                    task_id: session.task_id.clone(),
                    account_id: account_id.to_string(),
                    kind: "technical_design".into(),
                    format: "markdown".into(),
                    title: arch_ver.title.clone(),
                    summary: format!("架构分析师（OpenCode）互审返工 v{}", arch_ver.version + 1),
                    body_markdown: arch_rework_body,
                    tables: Vec::new(),
                    citations: arch_citations.clone(),
                    evidence_gaps: arch_gaps.clone(),
                    input_versions: vec![InputArtifactRef {
                        artifact_id: arch_ver.artifact_id.clone(),
                        version: arch_ver.version,
                        content_sha256: arch_ver.content_sha256.clone(),
                    }],
                    producer: ArtifactProducer {
                        actor_type: "agent".into(),
                        role_id: arch.role_id.clone(),
                        role_name: arch.role_name.clone(),
                        cli: Some("opencode".into()),
                        model_id: Some(arch.model_id.clone()),
                        upstream_resolved_model: Some(arch_upstream_model.clone()),
                        run_id: Some(arch_run_id.clone()),
                    },
                },
            )
            .map_err(|e| e.to_string())?;

        let arch_rev_raw_n = match prompt_started_cli(
            arch.cli,
            &arch_runtime,
            &arch_run_id,
            &review_biz_prompt_fn(&biz_ver),
        )
        .await
        {
            Ok(t) => t,
            Err(e) => {
                stop_started_cli(biz.cli, &biz_runtime, &biz_run_id).await;
                stop_started_cli(arch.cli, &arch_runtime, &arch_run_id).await;
                return Err(e);
            }
        };
        latest_arch_review =
            parse_cli_review_output(&arch_rev_raw_n, &arch.role_name, biz_ver.version);
        artifacts
            .add_review(
                &dir.artifacts_dir,
                SubmitReviewInput {
                    artifact_id: biz_ver.artifact_id.clone(),
                    artifact_version: biz_ver.version,
                    reviewer_type: "agent".into(),
                    reviewer_id: arch.role_id.clone(),
                    reviewer_name: arch.role_name.clone(),
                    cli: Some("opencode".into()),
                    model_id: Some(arch.model_id.clone()),
                    status: latest_arch_review.status,
                    findings: latest_arch_review.findings.clone(),
                    summary: latest_arch_review.summary.clone(),
                },
            )
            .map_err(|e| e.to_string())?;

        let biz_rev_raw_n = match prompt_started_cli(
            biz.cli,
            &biz_runtime,
            &biz_run_id,
            &review_arch_prompt_fn(&arch_ver),
        )
        .await
        {
            Ok(t) => t,
            Err(e) => {
                stop_started_cli(biz.cli, &biz_runtime, &biz_run_id).await;
                stop_started_cli(arch.cli, &arch_runtime, &arch_run_id).await;
                return Err(e);
            }
        };
        latest_biz_review =
            parse_cli_review_output(&biz_rev_raw_n, &biz.role_name, arch_ver.version);
        artifacts
            .add_review(
                &dir.artifacts_dir,
                SubmitReviewInput {
                    artifact_id: arch_ver.artifact_id.clone(),
                    artifact_version: arch_ver.version,
                    reviewer_type: "agent".into(),
                    reviewer_id: biz.role_id.clone(),
                    reviewer_name: biz.role_name.clone(),
                    cli: Some("hermes".into()),
                    model_id: Some(biz.model_id.clone()),
                    status: latest_biz_review.status,
                    findings: latest_biz_review.findings.clone(),
                    summary: latest_biz_review.summary.clone(),
                },
            )
            .map_err(|e| e.to_string())?;
    }

    stop_started_cli(biz.cli, &biz_runtime, &biz_run_id).await;
    stop_started_cli(arch.cli, &arch_runtime, &arch_run_id).await;

    let has_unresolved_review = latest_arch_review.status == ReviewStatus::ChangesRequested
        || latest_biz_review.status == ReviewStatus::ChangesRequested;

    let divergences = if has_unresolved_review {
        vec![DesignDivergenceItem {
            divergence_id: format!("div-design-v{}", biz_ver.version),
            topic: format!("设计互审未决分歧（{}）", topic_hint),
            section: latest_arch_review
                .findings
                .first()
                .map(|f| f.section.clone())
                .unwrap_or_else(|| "互审未决事项".into()),
            business_role_name: biz.role_name.clone(),
            business_position: latest_biz_review.summary.clone(),
            business_evidence: format!(
                "功能设计 {} v{} / 对开发文档审查结论：{}",
                biz_ver.artifact_id,
                biz_ver.version,
                match latest_biz_review.status {
                    ReviewStatus::Approved => "通过",
                    ReviewStatus::ChangesRequested => "需修改",
                    ReviewStatus::Commented => "有意见",
                    ReviewStatus::Stale => "已过期",
                }
            ),
            architect_role_name: arch.role_name.clone(),
            architect_position: latest_arch_review.summary.clone(),
            architect_evidence: format!(
                "开发文档 {} v{} / 对功能设计审查结论：{}",
                arch_ver.artifact_id,
                arch_ver.version,
                match latest_arch_review.status {
                    ReviewStatus::Approved => "通过",
                    ReviewStatus::ChangesRequested => "需修改",
                    ReviewStatus::Commented => "有意见",
                    ReviewStatus::Stale => "已过期",
                }
            ),
            resolution: None,
            resolution_note: None,
            resolved_by_account_id: None,
            resolved_at: None,
        }]
    } else {
        Vec::new()
    };

    let stage = if divergences.is_empty() {
        "ready_for_acceptance".to_string()
    } else {
        "divergence_adjudication".to_string()
    };

    let runs = vec![
        WorkflowRunTrace {
            run_id: biz_run_id.clone(),
            role_id: biz.role_id.clone(),
            role_name: biz.role_name.clone(),
            cli: CliEngine::Hermes,
            model_id: biz.model_id.clone(),
            upstream_resolved_model: Some(biz_upstream_model),
            catalog_revision: biz_grant.catalog_revision.clone(),
            policy_revision: biz_grant.policy_revision.clone(),
            execution_mode: biz_runtime.execution_mode.clone(),
            hermes_home: biz_runtime
                .hermes_home
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            opencode_cwd: None,
            codex_home: None,
            worktree_path: None,
            protected_roots_enforced: biz_runtime.protected_roots_count,
            error_detail: None,
        },
        WorkflowRunTrace {
            run_id: arch_run_id.clone(),
            role_id: arch.role_id.clone(),
            role_name: arch.role_name.clone(),
            cli: CliEngine::OpenCode,
            model_id: arch.model_id.clone(),
            upstream_resolved_model: Some(arch_upstream_model),
            catalog_revision: arch_grant.catalog_revision.clone(),
            policy_revision: arch_grant.policy_revision.clone(),
            execution_mode: arch_runtime.execution_mode.clone(),
            hermes_home: None,
            opencode_cwd: Some(opencode_cwd.to_string_lossy().into_owned()),
            codex_home: None,
            worktree_path: None,
            protected_roots_enforced: arch_runtime.protected_roots_count,
            error_detail: None,
        },
    ];

    let design_state = DesignWorkflowState {
        stage: stage.clone(),
        rework_round: executed_rework_round,
        max_auto_rework,
        business_artifact_id: Some(biz_ver.artifact_id.clone()),
        business_latest_version: biz_ver.version,
        architect_artifact_id: Some(arch_ver.artifact_id.clone()),
        architect_latest_version: arch_ver.version,
        no_source_contract: DesignNoSourceContract {
            has_local_code: session.has_local_code,
            opencode_cwd: opencode_cwd.to_string_lossy().into_owned(),
            shell_disabled: true,
            repos_read_only: true,
            pinned_knowledge_snapshot_id: session.pinned_knowledge_snapshot_id.clone(),
            read_only_summary_only,
            needs_source_markers,
        },
        same_model_notice: same_model_notice.clone(),
        divergences,
        runs,
    };

    session.workflow = Some(TaskWorkflowState {
        design: Some(design_state.clone()),
        ..Default::default()
    });

    let _ = coord.transition_task(
        &session.task_id,
        TaskState::WaitingUser,
        Some(if stage == "divergence_adjudication" {
            "design_divergence_awaiting_human"
        } else {
            "design_ready_for_acceptance"
        }),
    );
    session.state = TaskState::WaitingUser.as_str().to_string();
    session.updated_at = Utc::now().to_rfc3339();
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "artifact".into(),
        timestamp: session.updated_at.clone(),
        actor_role_id: Some(arch.role_id.clone()),
        actor_role_name: Some(format!("{} + {}", biz.role_name, arch.role_name)),
        actor_cli: Some(CliEngine::OpenCode),
        text: if stage == "divergence_adjudication" {
            format!(
                "设计模式已完成双文档起草与 {executed_rework_round}/{max_auto_rework} 轮互审；存在未决分歧，已暂停并呈现双方立场与依据交你裁决。"
            )
        } else {
            format!("设计模式已完成双文档起草与 {executed_rework_round} 轮互审，待你审阅接受。")
        },
        attachments: Vec::new(),
        references: Vec::new(),
        vision_deliveries: Vec::new(),
        approval_mode: Some(session.approval_mode),
    });

    let _ = record_session_journal_event(
        coord.store(),
        &session.task_id,
        Some(&arch_run_id),
        "design_workflow_completed",
        json!({
            "stage": stage,
            "rework_round": executed_rework_round,
            "max_auto_rework": max_auto_rework,
            "business_artifact_id": biz_ver.artifact_id,
            "architect_artifact_id": arch_ver.artifact_id,
            "opencode_cwd": opencode_cwd,
        }),
    );

    let b1 = artifacts
        .get_bundle(&dir.artifacts_dir, &dir.project_id, &biz_ver.artifact_id)
        .map_err(|e| e.to_string())?;
    let b2 = artifacts
        .get_bundle(&dir.artifacts_dir, &dir.project_id, &arch_ver.artifact_id)
        .map_err(|e| e.to_string())?;
    Ok((vec![b1, b2], design_state))
}

pub fn adjudicate_design_divergence(
    account_id: &str,
    dir: &LocalProjectDir,
    artifacts: &LocalArtifactStore,
    coord: &PersistentCoordinator,
    session: &mut StoredTaskSession,
    req: AdjudicateDesignDivergenceRequest,
) -> Result<DesignWorkflowState, String> {
    if !matches!(
        req.resolution.as_str(),
        "adopt_business" | "adopt_architect" | "custom_decision" | "accepted_exception"
    ) {
        return Err(format!("非法裁决类型：{}", req.resolution));
    }
    let clean_note = req.note.trim();
    if clean_note.is_empty() {
        return Err("分歧裁决必须填写裁决理由或结论说明".to_string());
    }

    let wf = session
        .workflow
        .as_mut()
        .and_then(|w| w.design.as_mut())
        .ok_or_else(|| "当前任务尚未生成设计互审工作流状态".to_string())?;

    let div = wf
        .divergences
        .iter_mut()
        .find(|d| d.divergence_id == req.divergence_id)
        .ok_or_else(|| format!("未找到分歧项：{}", req.divergence_id))?;

    let now = Utc::now().to_rfc3339();
    div.resolution = Some(req.resolution.clone());
    div.resolution_note = Some(clean_note.to_string());
    div.resolved_by_account_id = Some(account_id.to_string());
    div.resolved_at = Some(now.clone());

    // Resolve unresolved review findings on both design artifacts if present.
    for art_id in [&wf.business_artifact_id, &wf.architect_artifact_id]
        .into_iter()
        .flatten()
    {
        if let Ok(bundle) = artifacts.get_bundle(&dir.artifacts_dir, &dir.project_id, art_id) {
            for rev in &bundle.reviews {
                for f in &rev.findings {
                    if !f.resolved
                        && (f.finding_id.starts_with("f-div-") || f.severity == "blocking")
                    {
                        let _ = artifacts.resolve_review_finding(
                            &dir.artifacts_dir,
                            art_id,
                            &rev.review_id,
                            &f.finding_id,
                        );
                    }
                }
            }
        }
    }

    let all_resolved = wf.divergences.iter().all(|d| d.resolution.is_some());
    if all_resolved {
        wf.stage = "ready_for_acceptance".into();
    }
    let updated_state = wf.clone();

    session.updated_at = now.clone();
    session.timeline.push(TimelineEvent {
        event_id: format!("ev-{}", &Uuid::new_v4().simple().to_string()[..10]),
        kind: "perm".into(),
        timestamp: now,
        actor_role_id: None,
        actor_role_name: Some(account_id.to_string()),
        actor_cli: None,
        text: format!(
            "真人分歧裁决已完成（{} -> {}）：{}",
            req.divergence_id, req.resolution, clean_note
        ),
        attachments: Vec::new(),
        references: Vec::new(),
        vision_deliveries: Vec::new(),
        approval_mode: None,
    });

    let _ = record_session_journal_event(
        coord.store(),
        &session.task_id,
        session.active_run_id.as_deref(),
        "design_divergence_adjudicated",
        json!({
            "divergence_id": req.divergence_id,
            "resolution": req.resolution,
            "note": clean_note,
            "all_resolved": all_resolved,
        }),
    );

    Ok(updated_state)
}

#[allow(dead_code)]
fn _ensure_unused_path(_p: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2_87_parse_cli_review_output_text_verdicts_are_fail_closed() {
        for rejected in [
            "VERDICT: DISAPPROVED",
            "STATUS: UNAPPROVED",
            "结论: NOT APPROVED",
            "VERDICT: CHANGES_REQUESTED\nSTATUS: APPROVED",
            "VERDICT: APPROVED\nSTATUS: CHANGES_REQUESTED",
            "VERDICT: APPROVED WITH MINOR NITS",
            "APPROVED",
            "",
            "   \n  ",
        ] {
            let parsed = parse_cli_review_output(rejected, "审查员", 1);
            assert_eq!(
                parsed.status,
                ReviewStatus::ChangesRequested,
                "expected ChangesRequested for input: {rejected:?}"
            );
            assert!(
                !parsed.findings.is_empty(),
                "expected non-empty findings for input: {rejected:?}"
            );
        }

        for approved in [
            "VERDICT: APPROVED",
            "  status:   approved  ",
            "结论: APPROVED\n说明：全部检查通过。",
            "结论：APPROVED",
            "VERDICT: APPROVED\nSTATUS: APPROVED",
        ] {
            let parsed = parse_cli_review_output(approved, "审查员", 2);
            assert_eq!(
                parsed.status,
                ReviewStatus::Approved,
                "expected Approved for input: {approved:?}"
            );
            assert!(parsed.findings.is_empty());
        }
    }
}
