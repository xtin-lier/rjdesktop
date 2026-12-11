//! BrowserBridge boundary: isolated per-Run browser profile, read-only default navigation,
//! non-GET human approval gate, file chooser and CDP `DOM.setFileInputFiles` interception,
//! WebSocket/WebRTC/clipboard/`file://` blocking, and EgressProxyService SSRF/DNS-rebinding enforcement.

pub mod audit;
pub mod cdp;
pub mod error;
pub mod policy;
pub mod service;

pub use audit::{BrowserAuditAction, BrowserAuditEvent};
pub use cdp::{
    build_chromium_launch_args, filter_outbound_cdp_command, hardening_init_script,
    start_filtered_cdp_proxy, start_filtered_cdp_session_proxy, CdpAuditSink, CdpClientSession,
    CdpInteractiveSubmitHook, CdpSubmitAuthorizer, FilteredCdpProxyHandle,
};
pub use error::{BrowserBridgeError, BROWSER_DISCONNECTED_USER_MESSAGE};
pub use policy::{
    build_redacted_payload_preview, check_role_personal_info, parse_submit_fields_for_display,
    sha256_hex, BrowserApprovalMode, BrowserBridgePolicy, BrowserControlMode, HumanSubmitApproval,
    SubmitApprovalPreview, SubmitApprovalStatus, SubmitInitiator,
};
pub use service::{
    format_windows_io_pipes_arg, make_cdp_set_file_input_files_payload,
    resolve_managed_chromium_binary, resolve_managed_chromium_binary_with_policy,
    BrowserBlockedRecord, BrowserBridgeService, BrowserNavigateResult, BrowserPageRecord,
    BrowserReadingFocus, BrowserSessionView, BrowserSubmitApprovalRecord, BrowserSubmitRequest,
    BrowserSubmitResult, BUNDLED_CHROMIUM_REL_PATH,
};
