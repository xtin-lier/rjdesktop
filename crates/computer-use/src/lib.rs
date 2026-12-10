//! ComputerUse boundary: OS system permission verification (macOS Accessibility/Screen Recording,
//! Windows input desktop/UIA), separate visual vs DOM/accessibility capability gating, screen
//! content minimization, and per-action human confirmation for keyboard/mouse write operations.

pub mod audit;
pub mod error;
pub mod platform;
pub mod policy;
pub mod service;

pub use audit::{ComputerUseAuditEvent, ComputerUseAuditKind};
pub use error::ComputerUseError;
pub use platform::{
    AccessibilityInspector, AccessibilitySummary, InputExecutor, OsAccessibilityInspector,
    OsInputExecutor, OsScreenCapturer, OsSystemPermissionProbe, OsWindowEnumerator,
    ScreenCaptureArtifact, ScreenCapturer, SystemPermissionProbe, WindowEnumerator,
};
pub use policy::{
    is_window_excluded, CaptureTarget, ComputerUseApprovalMode, ComputerUseCapabilityView,
    ComputerUsePolicy, ComputerUseWriteAction, HumanWriteConfirmation, MouseButton,
    SystemPermissionStatus, WindowInfo, WriteActionPreview,
};
pub use service::ComputerUseService;
