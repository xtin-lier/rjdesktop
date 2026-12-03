use thiserror::Error;

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("capability not supported by this CLI engine: {0}")]
    Unsupported(&'static str),

    #[error("managed configuration verification failed: {0}")]
    ConfigVerificationFailed(String),

    #[error("controlled-point recheck failed: {0}")]
    ControlledPointViolation(String),

    #[error("CLI probe failed: {0}")]
    ProbeFailed(String),

    #[error("run not found: {0}")]
    RunNotFound(String),

    #[error("approval request not found: {0}")]
    ApprovalNotFound(String),

    #[error("protocol error: {0}")]
    ProtocolError(String),

    #[error("timeout waiting for CLI response: {0}")]
    Timeout(String),

    #[error("supervisor error: {0}")]
    Supervisor(#[from] rj_run_supervisor::SupervisorError),

    #[error("env-runtime error: {0}")]
    EnvRuntime(#[from] rj_env_runtime::EnvRuntimeError),

    #[error("model-broker error: {0}")]
    ModelBroker(#[from] rj_model_broker::ModelBrokerError),

    #[error("tool-broker error: {0}")]
    ToolBroker(#[from] rj_tool_broker::ToolBrokerError),

    #[error("egress-proxy error: {0}")]
    Egress(#[from] rj_egress_proxy::EgressError),

    #[error("approval error: {0}")]
    Approval(#[from] rj_approval::ApprovalError),

    #[error("managed-git error: {0}")]
    ManagedGit(#[from] rj_managed_git::ManagedGitError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
