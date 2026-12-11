use rj_egress_proxy::EgressError;
use rj_run_supervisor::SupervisorError;
use thiserror::Error;

pub const BROWSER_DISCONNECTED_USER_MESSAGE: &str = "浏览器连接已断开，请重新打开浏览器面板";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BrowserBridgeError {
    #[error("browser outbound blocked by egress policy: {0}")]
    Egress(#[from] EgressError),

    #[error("file:// navigation is strictly blocked")]
    FileSchemeBlocked,

    #[error("file chooser upload dialog intercepted and cancelled")]
    FileChooserBlocked,

    #[error("CDP DOM.setFileInputFiles upload bypass intercepted and blocked")]
    CdpSetFileInputFilesBlocked,

    #[error("WebSocket outbound connection is disabled by browser bridge policy")]
    WebSocketBlocked,

    #[error("WebRTC peer connection / media channel is disabled by browser bridge policy")]
    WebRtcBlocked,

    #[error("webpage clipboard read is blocked by browser bridge policy")]
    ClipboardReadBlocked,

    #[error(
        "non-GET browser submission ({method} {url}) requires explicit per-action human approval"
    )]
    HumanApprovalRequired { method: String, url: String },

    #[error("human approval token is invalid, expired, already consumed, or mismatched: {0}")]
    InvalidApproval(String),

    #[error("browser script/CDP action blocked by security policy: {0}")]
    CdpCommandBlocked(String),

    #[error("browser run '{0}' is not prepared")]
    RunNotPrepared(String),

    #[error("browser is paused because user took over control")]
    PausedByUserTakeover,

    #[error("browser session was stopped by user and temporary profile was cleaned")]
    StoppedByUser,

    #[error("browser action requires user takeover mode")]
    UserTakeoverRequired,

    #[error("role is prohibited from filling user personal information: {0}")]
    PersonalInfoBlocked(String),

    #[error("{BROWSER_DISCONNECTED_USER_MESSAGE}")]
    ConnectionClosed,

    #[error("browser runtime error: {0}")]
    Runtime(String),

    #[error("supervisor error: {0}")]
    Supervisor(String),
}

impl From<SupervisorError> for BrowserBridgeError {
    fn from(err: SupervisorError) -> Self {
        Self::Supervisor(err.to_string())
    }
}
