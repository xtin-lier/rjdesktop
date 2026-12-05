#[cfg(any(test, feature = "test-utils"))]
use std::collections::BTreeMap;
#[cfg(any(test, feature = "test-utils"))]
use std::sync::{Arc, RwLock};

#[cfg(any(test, feature = "test-utils"))]
use chrono::Utc;
use serde::{Deserialize, Serialize};
#[cfg(any(test, feature = "test-utils"))]
use uuid::Uuid;

/// Per-run backend configuration for the built-in managed CI/Deploy MCP connector (`rj-ci-deploy`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeployMcpConfig {
    pub project_id: String,
    pub task_id: String,
    pub allowed_environments: Vec<String>,
    pub allow_deploy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeployLogResult {
    pub environment: String,
    pub service: String,
    pub lines: Vec<String>,
    pub retrieved_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeployReleaseRequest {
    pub project_id: String,
    pub task_id: String,
    pub run_id: String,
    pub environment: String,
    pub release_version: String,
    pub idempotency_key: String,
    pub rollback_plan: String,
    pub approval_ticket_id: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RemoteDeployState {
    NotDeployed,
    DeployedActive,
    RolledBack,
    StillInProgress,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeployExecutionStatus {
    Deployed,
    TimedOutUnknown,
    RolledBack,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeployStatusResponse {
    pub environment: String,
    pub release_version: String,
    pub idempotency_key: String,
    pub remote_state: RemoteDeployState,
    pub detail: String,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeployExecutionResponse {
    pub deployment_id: String,
    pub environment: String,
    pub release_version: String,
    pub idempotency_key: String,
    pub status: DeployExecutionStatus,
    pub detail: String,
    pub executed_at: String,
}

/// Managed CI / Deployment connector trait invoked strictly through `ToolBrokerService`
/// and `ApprovalService` (01 §3, D10).
pub trait ManagedDeployConnector: Send + Sync {
    fn read_logs(
        &self,
        project_id: &str,
        environment: &str,
        service: Option<&str>,
        limit: usize,
    ) -> Result<DeployLogResult, String>;

    fn query_deploy_status(
        &self,
        project_id: &str,
        environment: &str,
        release_version: &str,
        idempotency_key: &str,
    ) -> Result<DeployStatusResponse, String>;

    fn deploy_release(&self, req: &DeployReleaseRequest)
        -> Result<DeployExecutionResponse, String>;

    fn rollback_release(
        &self,
        req: &DeployReleaseRequest,
    ) -> Result<DeployExecutionResponse, String>;
}

#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Clone)]
struct StoredDeployment {
    deployment_id: String,
    environment: String,
    release_version: String,
    idempotency_key: String,
    remote_state: RemoteDeployState,
    outcome_unknown: bool,
    detail: String,
}

#[cfg(any(test, feature = "test-utils"))]
#[derive(Default)]
struct InMemoryDeployInner {
    deployments_by_idem: BTreeMap<String, StoredDeployment>,
    env_active_version: BTreeMap<String, String>,
    simulated_timeouts: BTreeMap<String, RemoteDeployState>,
    simulated_errors: BTreeMap<String, String>,
    extra_logs: BTreeMap<String, Vec<String>>,
}

/// Thread-safe in-memory CI/Deploy connector for tests (idempotency tracking, rollback support,
/// and deterministic timeout simulation for `outcome_unknown` verification).
#[cfg(any(test, feature = "test-utils"))]
#[derive(Clone, Default)]
pub struct InMemoryDeployConnector {
    inner: Arc<RwLock<InMemoryDeployInner>>,
}

#[cfg(any(test, feature = "test-utils"))]
impl InMemoryDeployConnector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures the next `deploy_release` matching `idempotency_key` (or `environment`) to return
    /// `TimedOutUnknown` while placing `actual_remote_state` in remote status for post-timeout checks.
    pub fn simulate_next_timeout(&self, key_or_env: &str, actual_remote_state: RemoteDeployState) {
        if let Ok(mut g) = self.inner.write() {
            g.simulated_timeouts
                .insert(key_or_env.to_string(), actual_remote_state);
        }
    }

    /// Configures the next `deploy_release` matching `idempotency_key` (or `environment`) to fail
    /// with `Err(error_message)` (used to test P2-82 failure persistence).
    pub fn simulate_next_error(&self, key_or_env: &str, error_message: impl Into<String>) {
        if let Ok(mut g) = self.inner.write() {
            g.simulated_errors
                .insert(key_or_env.to_string(), error_message.into());
        }
    }

    pub fn push_diagnostic_log(&self, environment: &str, line: impl Into<String>) {
        if let Ok(mut g) = self.inner.write() {
            g.extra_logs
                .entry(environment.to_string())
                .or_default()
                .push(line.into());
        }
    }

    pub fn active_version(&self, environment: &str) -> Option<String> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.env_active_version.get(environment).cloned())
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl ManagedDeployConnector for InMemoryDeployConnector {
    fn read_logs(
        &self,
        project_id: &str,
        environment: &str,
        service: Option<&str>,
        limit: usize,
    ) -> Result<DeployLogResult, String> {
        let env_clean = environment.trim();
        if env_clean.is_empty() {
            return Err("受管部署连接器拒绝：environment 不能为空".to_string());
        }
        let svc = service
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("gateway-api")
            .to_string();
        let g = self
            .inner
            .read()
            .map_err(|_| "deploy connector lock poisoned".to_string())?;
        let active = g
            .env_active_version
            .get(env_clean)
            .cloned()
            .unwrap_or_else(|| "v1.0.0-baseline".to_string());
        let mut lines = vec![
            format!(
                "[{env_clean}/{svc}] project={project_id} active_release={active} status=healthy"
            ),
            format!("[{env_clean}/{svc}] http_5xx_rate=0.02% p95_latency=42ms"),
        ];
        if let Some(extra) = g.extra_logs.get(env_clean) {
            lines.extend(extra.iter().cloned());
        }
        if limit > 0 && lines.len() > limit {
            lines = lines.into_iter().rev().take(limit).rev().collect();
        }
        Ok(DeployLogResult {
            environment: env_clean.to_string(),
            service: svc,
            lines,
            retrieved_at: Utc::now().to_rfc3339(),
        })
    }

    fn query_deploy_status(
        &self,
        _project_id: &str,
        environment: &str,
        release_version: &str,
        idempotency_key: &str,
    ) -> Result<DeployStatusResponse, String> {
        let g = self
            .inner
            .read()
            .map_err(|_| "deploy connector lock poisoned".to_string())?;
        if let Some(rec) = g.deployments_by_idem.get(idempotency_key) {
            return Ok(DeployStatusResponse {
                environment: rec.environment.clone(),
                release_version: rec.release_version.clone(),
                idempotency_key: rec.idempotency_key.clone(),
                remote_state: rec.remote_state,
                detail: rec.detail.clone(),
                checked_at: Utc::now().to_rfc3339(),
            });
        }
        let active = g.env_active_version.get(environment);
        let remote_state = if active.is_some_and(|v| v == release_version) {
            RemoteDeployState::DeployedActive
        } else {
            RemoteDeployState::NotDeployed
        };
        Ok(DeployStatusResponse {
            environment: environment.to_string(),
            release_version: release_version.to_string(),
            idempotency_key: idempotency_key.to_string(),
            remote_state,
            detail: format!("queried connector state for {environment}@{release_version}"),
            checked_at: Utc::now().to_rfc3339(),
        })
    }

    fn deploy_release(
        &self,
        req: &DeployReleaseRequest,
    ) -> Result<DeployExecutionResponse, String> {
        if req.environment.trim().is_empty()
            || req.release_version.trim().is_empty()
            || req.idempotency_key.trim().is_empty()
            || req.rollback_plan.trim().is_empty()
            || req.approval_ticket_id.trim().is_empty()
        {
            return Err(
                "受管部署连接器拒绝：environment / release_version / idempotency_key / rollback_plan / approval_ticket_id 均不能为空"
                    .to_string(),
            );
        }

        let mut g = self
            .inner
            .write()
            .map_err(|_| "deploy connector lock poisoned".to_string())?;

        if let Some(existing) = g.deployments_by_idem.get(&req.idempotency_key).cloned() {
            if existing.outcome_unknown {
                return Err(format!(
                    "幂等键 '{}' 处于结果未知（outcome_unknown）状态，禁止直接重试，请先调用 query_deploy_status 核查实际状态",
                    req.idempotency_key
                ));
            }
            if existing.environment != req.environment
                || existing.release_version != req.release_version
            {
                return Err(format!(
                    "幂等键 '{}' 已绑定至 {}@{}，拒绝复用于不同目标",
                    req.idempotency_key, existing.environment, existing.release_version
                ));
            }
            return Ok(DeployExecutionResponse {
                deployment_id: existing.deployment_id,
                environment: existing.environment,
                release_version: existing.release_version,
                idempotency_key: existing.idempotency_key,
                status: DeployExecutionStatus::Deployed,
                detail: format!("idempotent replay confirmed: {}", existing.detail),
                executed_at: Utc::now().to_rfc3339(),
            });
        }

        let deployment_id = format!("dep-{}", &Uuid::new_v4().simple().to_string()[..10]);
        let sim_err = g
            .simulated_errors
            .remove(&req.idempotency_key)
            .or_else(|| g.simulated_errors.remove(&req.environment));
        if let Some(err_msg) = sim_err {
            return Err(err_msg);
        }

        let sim_remote = g
            .simulated_timeouts
            .remove(&req.idempotency_key)
            .or_else(|| g.simulated_timeouts.remove(&req.environment));

        if let Some(actual_remote) = sim_remote {
            if actual_remote == RemoteDeployState::DeployedActive {
                g.env_active_version
                    .insert(req.environment.clone(), req.release_version.clone());
            }
            let detail = format!(
                "connector request timed out before confirmation (remote actual={actual_remote:?})"
            );
            g.deployments_by_idem.insert(
                req.idempotency_key.clone(),
                StoredDeployment {
                    deployment_id: deployment_id.clone(),
                    environment: req.environment.clone(),
                    release_version: req.release_version.clone(),
                    idempotency_key: req.idempotency_key.clone(),
                    remote_state: actual_remote,
                    outcome_unknown: true,
                    detail: detail.clone(),
                },
            );
            return Ok(DeployExecutionResponse {
                deployment_id,
                environment: req.environment.clone(),
                release_version: req.release_version.clone(),
                idempotency_key: req.idempotency_key.clone(),
                status: DeployExecutionStatus::TimedOutUnknown,
                detail,
                executed_at: Utc::now().to_rfc3339(),
            });
        }

        g.env_active_version
            .insert(req.environment.clone(), req.release_version.clone());
        let detail = format!(
            "deployed {} to {} via managed connector rj-ci-deploy (ticket={})",
            req.release_version, req.environment, req.approval_ticket_id
        );
        g.deployments_by_idem.insert(
            req.idempotency_key.clone(),
            StoredDeployment {
                deployment_id: deployment_id.clone(),
                environment: req.environment.clone(),
                release_version: req.release_version.clone(),
                idempotency_key: req.idempotency_key.clone(),
                remote_state: RemoteDeployState::DeployedActive,
                outcome_unknown: false,
                detail: detail.clone(),
            },
        );
        Ok(DeployExecutionResponse {
            deployment_id,
            environment: req.environment.clone(),
            release_version: req.release_version.clone(),
            idempotency_key: req.idempotency_key.clone(),
            status: DeployExecutionStatus::Deployed,
            detail,
            executed_at: Utc::now().to_rfc3339(),
        })
    }

    fn rollback_release(
        &self,
        req: &DeployReleaseRequest,
    ) -> Result<DeployExecutionResponse, String> {
        if req.environment.trim().is_empty()
            || req.release_version.trim().is_empty()
            || req.idempotency_key.trim().is_empty()
            || req.approval_ticket_id.trim().is_empty()
        {
            return Err("受管回滚连接器拒绝：缺少必填参数".to_string());
        }
        let mut g = self
            .inner
            .write()
            .map_err(|_| "deploy connector lock poisoned".to_string())?;
        g.env_active_version
            .insert(req.environment.clone(), req.release_version.clone());
        let deployment_id = format!("rbk-{}", &Uuid::new_v4().simple().to_string()[..10]);
        let detail = format!(
            "rolled back {} to {} via managed connector rj-ci-deploy (ticket={})",
            req.environment, req.release_version, req.approval_ticket_id
        );
        g.deployments_by_idem.insert(
            req.idempotency_key.clone(),
            StoredDeployment {
                deployment_id: deployment_id.clone(),
                environment: req.environment.clone(),
                release_version: req.release_version.clone(),
                idempotency_key: req.idempotency_key.clone(),
                remote_state: RemoteDeployState::RolledBack,
                outcome_unknown: false,
                detail: detail.clone(),
            },
        );
        Ok(DeployExecutionResponse {
            deployment_id,
            environment: req.environment.clone(),
            release_version: req.release_version.clone(),
            idempotency_key: req.idempotency_key.clone(),
            status: DeployExecutionStatus::RolledBack,
            detail,
            executed_at: Utc::now().to_rfc3339(),
        })
    }
}
