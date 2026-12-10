use std::collections::{BTreeMap, BTreeSet};

use rj_agent_adapter::CliEngine;
use serde::{Deserialize, Serialize};

use crate::capability::compute_effective_capabilities;
use crate::error::RoleError;
use crate::types::{
    CliPlatformCapabilities, CollaborationPosition, ModeConfig, ModeRoleAssignment,
    ModelCatalogEntry, ProjectCapabilityContext, RoleBundle, TaskMode,
};

/// Change notice generated when cloud `mode_config` updates while a task session is still empty
/// (06 §5.1 / §14).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModeConfigChangeNotice {
    pub old_revision: String,
    pub new_revision: String,
    pub summary: String,
    pub updated_config: ModeConfig,
}

/// Outcome of checking `mode-config` right before sending the first message in a draft session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DraftSendCheck {
    Ready {
        revision: String,
        assignments: Vec<ModeRoleAssignment>,
    },
    RequiresUserConfirmation(ModeConfigChangeNotice),
}

/// Task-level `mode_config_revision` lifecycle manager (06 §5.1, §14, A04, A18):
/// - Draft (empty) session refreshes before send and prompts user if `mode_config_revision` changed;
/// - Freezes `mode_config_revision` when the first message launches the first Run;
/// - Subsequent Runs in the same task strictly reuse the frozen revision & assignments;
/// - If a frozen model is emergency-disabled, pauses the task without silently substituting.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskModeConfigSession {
    pub task_id: String,
    pub project_id: String,
    pub mode: TaskMode,
    pub latest_revision: String,
    pub current_assignments: Vec<ModeRoleAssignment>,
    pub frozen_revision: Option<String>,
    pub frozen_assignments: Option<Vec<ModeRoleAssignment>>,
    pub diversity_warnings: Vec<String>,
}

impl TaskModeConfigSession {
    pub fn new_empty(
        task_id: impl Into<String>,
        mode: TaskMode,
        initial_config: &ModeConfig,
    ) -> Result<Self, RoleError> {
        let assignments = initial_config
            .modes
            .get(mode.as_str())
            .cloned()
            .unwrap_or_default();
        Ok(Self {
            task_id: task_id.into(),
            project_id: initial_config.project_id.clone(),
            mode,
            latest_revision: initial_config.mode_config_revision.clone(),
            current_assignments: assignments,
            frozen_revision: None,
            frozen_assignments: None,
            diversity_warnings: initial_config.diversity_warnings.clone(),
        })
    }

    /// Checks whether cloud `latest_config` changed while the session is still empty.
    /// If already frozen, ignores cloud drift and keeps the frozen configuration.
    pub fn check_before_first_send(&mut self, latest_config: &ModeConfig) -> DraftSendCheck {
        if let (Some(rev), Some(frozen)) = (&self.frozen_revision, &self.frozen_assignments) {
            return DraftSendCheck::Ready {
                revision: rev.clone(),
                assignments: frozen.clone(),
            };
        }

        if latest_config.mode_config_revision != self.latest_revision {
            let notice = ModeConfigChangeNotice {
                old_revision: self.latest_revision.clone(),
                new_revision: latest_config.mode_config_revision.clone(),
                summary: format!(
                    "管理员配置已从 {} 更新为 {}，请确认新的角色/CLI/模型配置后再发送",
                    self.latest_revision, latest_config.mode_config_revision
                ),
                updated_config: latest_config.clone(),
            };
            self.latest_revision = latest_config.mode_config_revision.clone();
            self.current_assignments = latest_config
                .modes
                .get(self.mode.as_str())
                .cloned()
                .unwrap_or_default();
            self.diversity_warnings = latest_config.diversity_warnings.clone();
            DraftSendCheck::RequiresUserConfirmation(notice)
        } else {
            DraftSendCheck::Ready {
                revision: self.latest_revision.clone(),
                assignments: self.current_assignments.clone(),
            }
        }
    }

    /// Freezes `mode_config_revision` on first Run launch (06 §5.1).
    /// Also validates no frozen model is emergency-disabled (01 §5 / 06 §5.1).
    pub fn freeze_on_first_run(
        &mut self,
        catalog: &[ModelCatalogEntry],
    ) -> Result<(String, Vec<ModeRoleAssignment>), RoleError> {
        if let (Some(rev), Some(frozen)) = (&self.frozen_revision, &self.frozen_assignments) {
            ensure_models_not_emergency_disabled(frozen, catalog)?;
            return Ok((rev.clone(), frozen.clone()));
        }

        ensure_models_not_emergency_disabled(&self.current_assignments, catalog)?;
        self.frozen_revision = Some(self.latest_revision.clone());
        self.frozen_assignments = Some(self.current_assignments.clone());
        Ok((
            self.latest_revision.clone(),
            self.current_assignments.clone(),
        ))
    }

    /// Resolves configuration for subsequent Runs in this task: strictly uses frozen revision
    /// (refusing silent switch if cloud config changed, and pausing if the model was emergency-disabled).
    pub fn resolve_for_subsequent_run(
        &self,
        expected_revision: Option<&str>,
        catalog: &[ModelCatalogEntry],
    ) -> Result<(String, Vec<ModeRoleAssignment>), RoleError> {
        let Some(rev) = &self.frozen_revision else {
            return Err(RoleError::ModeConfigInvalid(
                "task has not frozen mode_config_revision yet".into(),
            ));
        };
        if let Some(exp) = expected_revision {
            if exp != rev {
                return Err(RoleError::ModeConfigAlreadyFrozen(rev.clone()));
            }
        }
        let frozen = self
            .frozen_assignments
            .as_ref()
            .ok_or_else(|| RoleError::ModeConfigInvalid("missing frozen assignments".into()))?;
        ensure_models_not_emergency_disabled(frozen, catalog)?;
        Ok((rev.clone(), frozen.clone()))
    }
}

fn ensure_models_not_emergency_disabled(
    assignments: &[ModeRoleAssignment],
    catalog: &[ModelCatalogEntry],
) -> Result<(), RoleError> {
    for a in assignments {
        if let Some(entry) = catalog.iter().find(|m| m.model_id == a.model_id) {
            if entry.emergency_disabled || !entry.available {
                return Err(RoleError::ModelEmergencyDisabledPaused(a.model_id.clone()));
            }
        }
    }
    Ok(())
}

/// Validates a `ModeConfig` per 06 §5.1 & §8 before saving or applying:
/// - Rejects Hermes in `ops` mode;
/// - Rejects incompatible CLI / OS-sandbox mismatches;
/// - Rejects models missing from catalog or failing role `model_requirements` / CLI protocol;
/// - Emits diversity warnings when author & reviewer in the same mode share a `model_id`.
pub fn validate_mode_config(
    config: &ModeConfig,
    roles_by_id: &BTreeMap<String, RoleBundle>,
    catalog: &[ModelCatalogEntry],
    project: &ProjectCapabilityContext,
    cli_platform: &CliPlatformCapabilities,
) -> Result<Vec<String>, RoleError> {
    let mut warnings = Vec::new();
    let catalog_map: BTreeMap<&str, &ModelCatalogEntry> =
        catalog.iter().map(|m| (m.model_id.as_str(), m)).collect();

    for (mode_key, assignments) in &config.modes {
        let mode = TaskMode::parse(mode_key)
            .ok_or_else(|| RoleError::ModeConfigInvalid(format!("unknown mode '{mode_key}'")))?;

        let mut author_models = BTreeSet::new();
        let mut reviewer_models = BTreeSet::new();

        for item in assignments {
            if item.cli == CliEngine::Hermes && mode == TaskMode::Ops {
                return Err(RoleError::DualLayerRuleViolation(format!(
                    "运维模式禁止配置 Hermes（角色 {}）",
                    item.role_id
                )));
            }

            let role = roles_by_id
                .get(&item.role_id)
                .ok_or_else(|| RoleError::RoleNotFound(item.role_id.clone()))?;

            let eff = compute_effective_capabilities(
                &role.version,
                project,
                mode,
                item.cli,
                project.has_local_source_repo,
                cli_platform,
            );
            if !eff.compatible {
                let cli_label = match item.cli {
                    CliEngine::Codex => "Codex",
                    CliEngine::OpenCode => "OpenCode",
                    CliEngine::Hermes => "Hermes",
                };
                return Err(RoleError::IncompatibleCli {
                    role_id: item.role_id.clone(),
                    cli: cli_label.to_string(),
                    reason: eff.incompatibility_reasons.join("; "),
                });
            }

            let model = catalog_map.get(item.model_id.as_str()).ok_or_else(|| {
                RoleError::ModelRequirementMismatch {
                    role_id: item.role_id.clone(),
                    model_id: item.model_id.clone(),
                    reason: "模型不在管理员维护的模型目录中".into(),
                }
            })?;

            validate_model_for_role_and_cli(role, item.cli, model)?;

            match item.position {
                CollaborationPosition::Author => {
                    author_models.insert(item.model_id.clone());
                }
                CollaborationPosition::Reviewer => {
                    reviewer_models.insert(item.model_id.clone());
                }
                CollaborationPosition::Tester => {}
            }
        }

        let overlap: Vec<String> = author_models
            .intersection(&reviewer_models)
            .cloned()
            .collect();
        if !overlap.is_empty() {
            warnings.push(format!(
                "模式 '{}' 内作者与审查者配置了相同模型：{}（同模型互审提示）",
                mode.as_str(),
                overlap.join(", ")
            ));
        }
    }

    Ok(warnings)
}

pub fn validate_model_for_role_and_cli(
    role: &RoleBundle,
    cli: CliEngine,
    model: &ModelCatalogEntry,
) -> Result<(), RoleError> {
    if !model.available || model.emergency_disabled {
        return Err(RoleError::ModelEmergencyDisabledPaused(
            model.model_id.clone(),
        ));
    }
    if cli == CliEngine::Codex && !model.supports_responses_api {
        return Err(RoleError::ModelRequirementMismatch {
            role_id: role.definition.role_id.clone(),
            model_id: model.model_id.clone(),
            reason: "Codex 需要 OpenAI Responses 协议支持 (F-04)".into(),
        });
    }
    let req = &role.version.content.meta.model_requirements;
    if req.requires_tool_calling && !model.supports_tool_calling {
        return Err(RoleError::ModelRequirementMismatch {
            role_id: role.definition.role_id.clone(),
            model_id: model.model_id.clone(),
            reason: "角色要求模型支持工具调用".into(),
        });
    }
    if req.requires_vision && !model.supports_vision {
        return Err(RoleError::ModelRequirementMismatch {
            role_id: role.definition.role_id.clone(),
            model_id: model.model_id.clone(),
            reason: "角色要求模型支持视觉输入".into(),
        });
    }
    if req.requires_reasoning && !model.supports_reasoning {
        return Err(RoleError::ModelRequirementMismatch {
            role_id: role.definition.role_id.clone(),
            model_id: model.model_id.clone(),
            reason: "角色要求推理增强能力".into(),
        });
    }
    if let Some(min_ctx) = req.min_context_tokens {
        if model.context_window < min_ctx {
            return Err(RoleError::ModelRequirementMismatch {
                role_id: role.definition.role_id.clone(),
                model_id: model.model_id.clone(),
                reason: format!(
                    "角色要求上下文 ≥ {min_ctx}，模型 '{}' 仅为 {}",
                    model.model_id, model.context_window
                ),
            });
        }
    }
    Ok(())
}

fn build_cloud_client(ca_cert_path: Option<&str>) -> Result<reqwest::Client, RoleError> {
    let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(10));
    let resolved = ca_cert_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("RJ_CLOUD_CA_CERT")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    if let Some(path) = resolved {
        let pem = std::fs::read(&path)
            .map_err(|e| RoleError::Cloud(format!("failed to read CA cert '{path}': {e}")))?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem)
            .map_err(|e| RoleError::Cloud(format!("invalid PEM CA cert '{path}': {e}")))?;
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder.build().map_err(|e| RoleError::Cloud(e.to_string()))
}

/// Fetches project `mode-config` from cloud-mock or real cloud (`/desktop/v1/mode-config?project_id=`).
pub async fn fetch_mode_config_from_cloud(
    cloud_base_url: &str,
    access_token: Option<&str>,
    project_id: &str,
) -> Result<ModeConfig, RoleError> {
    fetch_mode_config_from_cloud_with_ca(cloud_base_url, access_token, project_id, None).await
}

pub async fn fetch_mode_config_from_cloud_with_ca(
    cloud_base_url: &str,
    access_token: Option<&str>,
    project_id: &str,
    ca_cert_path: Option<&str>,
) -> Result<ModeConfig, RoleError> {
    let client = build_cloud_client(ca_cert_path)?;
    let url = format!(
        "{}/desktop/v1/mode-config",
        cloud_base_url.trim_end_matches('/')
    );
    let mut req = client.get(&url).query(&[("project_id", project_id)]);
    if let Some(tok) = access_token {
        req = req.bearer_auth(tok);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| RoleError::Cloud(format!("GET {url} failed: {e}")))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(RoleError::Cloud(format!(
            "GET /desktop/v1/mode-config returned {status}: {body}"
        )));
    }
    resp.json::<ModeConfig>()
        .await
        .map_err(|e| RoleError::Cloud(format!("invalid mode-config JSON: {e}")))
}

#[derive(Debug, Deserialize)]
struct CloudModelsResponse {
    #[allow(dead_code)]
    catalog_revision: Option<String>,
    models: Vec<ModelCatalogEntry>,
}

/// Fetches live model catalog from cloud (`/desktop/v1/models?project_id=`) so desktop
/// observes admin emergency-disables and provider switches without redeploying (06 §5, P-02).
pub async fn fetch_model_catalog_from_cloud(
    cloud_base_url: &str,
    access_token: Option<&str>,
    project_id: Option<&str>,
    ca_cert_path: Option<&str>,
) -> Result<Vec<ModelCatalogEntry>, RoleError> {
    let client = build_cloud_client(ca_cert_path)?;
    let url = format!("{}/desktop/v1/models", cloud_base_url.trim_end_matches('/'));
    let mut req = client.get(&url);
    if let Some(pid) = project_id {
        req = req.query(&[("project_id", pid)]);
    }
    if let Some(tok) = access_token {
        req = req.bearer_auth(tok);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| RoleError::Cloud(format!("GET {url} failed: {e}")))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(RoleError::Cloud(format!(
            "GET /desktop/v1/models returned {status}: {body}"
        )));
    }
    let body = resp
        .json::<CloudModelsResponse>()
        .await
        .map_err(|e| RoleError::Cloud(format!("invalid models JSON: {e}")))?;
    Ok(body.models)
}
