use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};

use rj_egress_proxy::check_sensitive_content;
use uuid::Uuid;

use crate::audit::{ComputerUseAuditEvent, ComputerUseAuditKind};
use crate::error::ComputerUseError;
use crate::platform::{
    AccessibilityInspector, AccessibilitySummary, InputExecutor, OsAccessibilityInspector,
    OsInputExecutor, OsScreenCapturer, OsSystemPermissionProbe, OsWindowEnumerator,
    ScreenCaptureArtifact, ScreenCapturer, SystemPermissionProbe, WindowEnumerator,
};
use crate::policy::{
    is_window_excluded, CaptureTarget, ComputerUseApprovalMode, ComputerUseCapabilityView,
    ComputerUsePolicy, ComputerUseWriteAction, HumanWriteConfirmation, WindowInfo,
    WriteActionPreview,
};

struct StoredConfirmation {
    confirmation: HumanWriteConfirmation,
    consumed: bool,
}

struct ComputerUseRunState {
    policy: ComputerUsePolicy,
    confirmations: BTreeMap<String, StoredConfirmation>,
}

/// Controlled Computer Use service (01 §8, 06 §13.2, A17):
/// - Verifies OS system authorization (Accessibility / Screen Recording) without bypassing
/// - Separates DOM/Accessibility capability from Visual Computer Use (disabled when model lacks vision)
/// - Enforces screen content minimization and excludes sensitive/unrelated windows
/// - Requires single-use per-action human confirmation for ALL keyboard/mouse write operations,
///   even in `FullPermission` mode.
#[derive(Clone)]
pub struct ComputerUseService {
    permission_probe: Arc<dyn SystemPermissionProbe>,
    window_enum: Arc<dyn WindowEnumerator>,
    screen_capturer: Arc<dyn ScreenCapturer>,
    input_executor: Arc<dyn InputExecutor>,
    ax_inspector: Arc<dyn AccessibilityInspector>,
    runs: Arc<RwLock<BTreeMap<String, Arc<Mutex<ComputerUseRunState>>>>>,
    audit_log: Arc<Mutex<Vec<ComputerUseAuditEvent>>>,
}

impl Default for ComputerUseService {
    fn default() -> Self {
        Self::new()
    }
}

impl ComputerUseService {
    pub fn new() -> Self {
        Self {
            permission_probe: Arc::new(OsSystemPermissionProbe),
            window_enum: Arc::new(OsWindowEnumerator),
            screen_capturer: Arc::new(OsScreenCapturer),
            input_executor: Arc::new(OsInputExecutor),
            ax_inspector: Arc::new(OsAccessibilityInspector),
            runs: Arc::new(RwLock::new(BTreeMap::new())),
            audit_log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn with_permission_probe(mut self, probe: Arc<dyn SystemPermissionProbe>) -> Self {
        self.permission_probe = probe;
        self
    }

    pub fn with_window_enumerator(mut self, enumerator: Arc<dyn WindowEnumerator>) -> Self {
        self.window_enum = enumerator;
        self
    }

    pub fn with_screen_capturer(mut self, capturer: Arc<dyn ScreenCapturer>) -> Self {
        self.screen_capturer = capturer;
        self
    }

    pub fn with_input_executor(mut self, executor: Arc<dyn InputExecutor>) -> Self {
        self.input_executor = executor;
        self
    }

    pub fn with_accessibility_inspector(
        mut self,
        inspector: Arc<dyn AccessibilityInspector>,
    ) -> Self {
        self.ax_inspector = inspector;
        self
    }

    fn record_audit(&self, ev: ComputerUseAuditEvent) {
        if let Ok(mut g) = self.audit_log.lock() {
            g.push(ev);
        }
    }

    pub fn audit_events(&self) -> Vec<ComputerUseAuditEvent> {
        self.audit_log.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn audit_events_for_run(&self, run_id: &str) -> Vec<ComputerUseAuditEvent> {
        self.audit_events()
            .into_iter()
            .filter(|e| e.run_id == run_id)
            .collect()
    }

    pub fn configure_run(&self, run_id: &str, policy: ComputerUsePolicy) {
        let state = ComputerUseRunState {
            policy,
            confirmations: BTreeMap::new(),
        };
        if let Ok(mut g) = self.runs.write() {
            g.insert(run_id.to_string(), Arc::new(Mutex::new(state)));
        }
    }

    pub fn cleanup_run(&self, run_id: &str) {
        if let Ok(mut g) = self.runs.write() {
            g.remove(run_id);
        }
    }

    pub fn set_approval_mode(
        &self,
        run_id: &str,
        mode: ComputerUseApprovalMode,
    ) -> Result<(), ComputerUseError> {
        let arc = self.get_run_arc(run_id)?;
        let mut st = arc
            .lock()
            .map_err(|_| ComputerUseError::ExecutionFailed("run state poisoned".into()))?;
        st.policy.approval_mode = mode;
        Ok(())
    }

    fn get_run_arc(
        &self,
        run_id: &str,
    ) -> Result<Arc<Mutex<ComputerUseRunState>>, ComputerUseError> {
        self.runs
            .read()
            .ok()
            .and_then(|g| g.get(run_id).cloned())
            .ok_or_else(|| ComputerUseError::RunNotConfigured(run_id.to_string()))
    }

    fn get_policy(&self, run_id: &str) -> Result<ComputerUsePolicy, ComputerUseError> {
        let arc = self.get_run_arc(run_id)?;
        let st = arc
            .lock()
            .map_err(|_| ComputerUseError::ExecutionFailed("run state poisoned".into()))?;
        Ok(st.policy.clone())
    }

    /// Computes separate DOM/Accessibility vs Visual Computer Use capabilities (01 §8).
    /// When `!policy.model_supports_vision`, `visual_computer_use_available` is ALWAYS `false`.
    pub fn capabilities_for_run(
        &self,
        run_id: &str,
    ) -> Result<ComputerUseCapabilityView, ComputerUseError> {
        let policy = self.get_policy(run_id)?;
        let perms = self.permission_probe.check_permissions();

        let (dom_ok, dom_reason) = if !policy.computer_use_enabled {
            (
                false,
                Some("computer use capability is not enabled for this role/project".into()),
            )
        } else if !perms.accessibility_granted {
            (
                false,
                Some(format!(
                    "OS accessibility authorization missing ({})",
                    perms.guidance
                )),
            )
        } else {
            (true, None)
        };

        let (vis_ok, vis_reason) = if !policy.computer_use_enabled {
            (
                false,
                Some("computer use capability is not enabled for this role/project".into()),
            )
        } else if !policy.model_supports_vision {
            (
                false,
                Some("model does not support vision; visual computer-use hidden".into()),
            )
        } else if !perms.screen_recording_granted {
            (
                false,
                Some(format!(
                    "OS screen recording authorization missing ({})",
                    perms.guidance
                )),
            )
        } else {
            (true, None)
        };

        self.record_audit(ComputerUseAuditEvent::new(
            run_id,
            &policy.project_id,
            ComputerUseAuditKind::CapabilityCheck,
            format!(
                "dom_ax={}, visual={}, model_vision={}",
                dom_ok, vis_ok, policy.model_supports_vision
            ),
            dom_ok || vis_ok,
            "evaluated computer-use capabilities",
        ));

        Ok(ComputerUseCapabilityView {
            dom_accessibility_available: dom_ok,
            dom_accessibility_reason: dom_reason,
            visual_computer_use_available: vis_ok,
            visual_computer_use_reason: vis_reason,
            system_permissions: perms,
        })
    }

    /// Lists visible windows while filtering out excluded sensitive windows (screen minimization).
    pub fn list_allowed_windows(&self, run_id: &str) -> Result<Vec<WindowInfo>, ComputerUseError> {
        let policy = self.get_policy(run_id)?;
        if !policy.computer_use_enabled {
            return Err(ComputerUseError::CapabilityDisabled);
        }
        let perms = self.permission_probe.check_permissions();
        if !perms.accessibility_granted {
            self.record_audit(ComputerUseAuditEvent::new(
                run_id,
                &policy.project_id,
                ComputerUseAuditKind::SystemPermissionDenied,
                "list_windows",
                false,
                "accessibility authorization missing",
            ));
            return Err(ComputerUseError::SystemAuthorizationMissing {
                permission: "accessibility".into(),
                guidance: perms.guidance,
            });
        }
        let all = self.window_enum.list_visible_windows()?;
        let filtered: Vec<WindowInfo> = all
            .into_iter()
            .filter(|w| {
                !is_window_excluded(&w.title, &w.owner_app, &policy.excluded_window_patterns)
            })
            .collect();
        self.record_audit(ComputerUseAuditEvent::new(
            run_id,
            &policy.project_id,
            ComputerUseAuditKind::ListWindows,
            format!("listed {} allowed windows", filtered.len()),
            true,
            "screen minimization filter applied",
        ));
        Ok(filtered)
    }

    /// Read-only Accessibility/DOM inspection (does not require vision model, still requires
    /// `computer_use_enabled` + OS Accessibility permission and window exclusion checks).
    pub fn inspect_accessibility(
        &self,
        run_id: &str,
        window_id: Option<u64>,
    ) -> Result<AccessibilitySummary, ComputerUseError> {
        let policy = self.get_policy(run_id)?;
        if !policy.computer_use_enabled {
            return Err(ComputerUseError::CapabilityDisabled);
        }
        let perms = self.permission_probe.check_permissions();
        if !perms.accessibility_granted {
            self.record_audit(ComputerUseAuditEvent::new(
                run_id,
                &policy.project_id,
                ComputerUseAuditKind::SystemPermissionDenied,
                "inspect_accessibility",
                false,
                "accessibility authorization missing",
            ));
            return Err(ComputerUseError::SystemAuthorizationMissing {
                permission: "accessibility".into(),
                guidance: perms.guidance,
            });
        }

        let summary = self.ax_inspector.inspect_window(window_id)?;
        if is_window_excluded(
            &summary.target_title,
            &summary.owner_app,
            &policy.excluded_window_patterns,
        ) {
            return Err(ComputerUseError::ExcludedWindowBlocked(format!(
                "{} ({})",
                summary.target_title, summary.owner_app
            )));
        }

        self.record_audit(ComputerUseAuditEvent::new(
            run_id,
            &policy.project_id,
            ComputerUseAuditKind::InspectAccessibility,
            format!(
                "ax_inspect({}, {})",
                summary.owner_app, summary.target_title
            ),
            true,
            "inspected accessibility tree",
        ));
        Ok(summary)
    }

    /// Visual screen capture scoped to a specific target window or bounded region (01 §8).
    /// Requires `model_supports_vision == true`, OS Screen Recording permission, and screen minimization.
    pub fn capture_screen(
        &self,
        run_id: &str,
        target: CaptureTarget,
    ) -> Result<ScreenCaptureArtifact, ComputerUseError> {
        let policy = self.get_policy(run_id)?;
        if !policy.computer_use_enabled {
            return Err(ComputerUseError::CapabilityDisabled);
        }
        if !policy.model_supports_vision {
            return Err(ComputerUseError::VisionNotSupportedByModel);
        }
        let perms = self.permission_probe.check_permissions();
        if !perms.screen_recording_granted {
            self.record_audit(ComputerUseAuditEvent::new(
                run_id,
                &policy.project_id,
                ComputerUseAuditKind::SystemPermissionDenied,
                "capture_screen",
                false,
                "screen recording authorization missing",
            ));
            return Err(ComputerUseError::SystemAuthorizationMissing {
                permission: "screen_recording".into(),
                guidance: perms.guidance,
            });
        }

        match &target {
            CaptureTarget::UnrestrictedFullScreen => {
                if !policy.allow_unrestricted_fullscreen_capture {
                    self.record_audit(ComputerUseAuditEvent::new(
                        run_id,
                        &policy.project_id,
                        ComputerUseAuditKind::ScreenMinimizationBlocked,
                        "capture_unrestricted_fullscreen",
                        false,
                        "screen minimization forbids unrestricted full-screen capture",
                    ));
                    return Err(ComputerUseError::ScreenMinimizationBlocked(
                        "unrestricted full-screen capture is blocked; specify ActiveTaskWindow, ExplicitWindow, or BoundedRegion".into(),
                    ));
                }
            }
            CaptureTarget::ActiveTaskWindow {
                title, owner_app, ..
            } => {
                if is_window_excluded(title, owner_app, &policy.excluded_window_patterns) {
                    return Err(ComputerUseError::ExcludedWindowBlocked(format!(
                        "{title} ({owner_app})"
                    )));
                }
            }
            CaptureTarget::ExplicitWindow {
                title_hint,
                owner_app,
                ..
            } => {
                let t = title_hint.as_deref().unwrap_or("");
                let o = owner_app.as_deref().unwrap_or("");
                if is_window_excluded(t, o, &policy.excluded_window_patterns) {
                    return Err(ComputerUseError::ExcludedWindowBlocked(format!(
                        "{t} ({o})"
                    )));
                }
            }
            CaptureTarget::BoundedRegion { width, height, .. } => {
                if *width == 0 || *height == 0 {
                    return Err(ComputerUseError::ScreenMinimizationBlocked(
                        "bounded capture region must have non-zero width and height".into(),
                    ));
                }
            }
        }

        let artifact = self.screen_capturer.capture_target(&target)?;
        self.record_audit(ComputerUseAuditEvent::new(
            run_id,
            &policy.project_id,
            ComputerUseAuditKind::CaptureScreen,
            format!("captured {:?}", target),
            true,
            format!("{} bytes", artifact.png_bytes.len()),
        ));
        Ok(artifact)
    }

    /// Creates a preview and confirmation ID for a keyboard/mouse write operation (06 §13.2, A17).
    pub fn request_write_confirmation(
        &self,
        run_id: &str,
        action: &ComputerUseWriteAction,
    ) -> Result<WriteActionPreview, ComputerUseError> {
        let policy = self.get_policy(run_id)?;
        if !policy.computer_use_enabled {
            return Err(ComputerUseError::CapabilityDisabled);
        }
        let summary = action.redacted_summary(&policy);
        let fp = action.fingerprint();
        self.record_audit(ComputerUseAuditEvent::new(
            run_id,
            &policy.project_id,
            ComputerUseAuditKind::WriteConfirmationRequested,
            summary.clone(),
            true,
            format!("fingerprint={fp}"),
        ));
        Ok(WriteActionPreview {
            confirmation_id: Uuid::new_v4().to_string(),
            run_id: run_id.to_string(),
            action_kind: action.kind_name().to_string(),
            action_fingerprint: fp,
            redacted_summary: summary,
        })
    }

    /// Registers a single-use human confirmation for an exact `(run_id, action_fingerprint)`.
    pub fn grant_write_confirmation(
        &self,
        confirmation: HumanWriteConfirmation,
    ) -> Result<(), ComputerUseError> {
        let arc = self.get_run_arc(&confirmation.run_id)?;
        let mut st = arc
            .lock()
            .map_err(|_| ComputerUseError::ExecutionFailed("run state poisoned".into()))?;
        let cid = confirmation.confirmation_id.clone();
        st.confirmations.insert(
            cid,
            StoredConfirmation {
                confirmation,
                consumed: false,
            },
        );
        Ok(())
    }

    /// Executes a keyboard/mouse write operation.
    /// Enforces:
    /// 1. `computer_use_enabled == true`
    /// 2. OS Accessibility permission granted (never bypassed)
    /// 3. Sensitive-content filter on `TypeText`
    /// 4. Explicit per-action single-use `HumanWriteConfirmation` bound to `(run_id, action_fingerprint)`
    ///    — NEVER skipped even when `approval_mode == ComputerUseApprovalMode::FullPermission` (06 §13.2, A17)!
    pub fn execute_write_action(
        &self,
        run_id: &str,
        action: ComputerUseWriteAction,
        confirmation_id: Option<&str>,
    ) -> Result<String, ComputerUseError> {
        let arc = self.get_run_arc(run_id)?;
        let policy = {
            let st = arc
                .lock()
                .map_err(|_| ComputerUseError::ExecutionFailed("run state poisoned".into()))?;
            st.policy.clone()
        };
        let summary = action.redacted_summary(&policy);

        if !policy.computer_use_enabled {
            self.record_audit(ComputerUseAuditEvent::new(
                run_id,
                &policy.project_id,
                ComputerUseAuditKind::WriteActionBlocked,
                summary,
                false,
                "capability disabled",
            ));
            return Err(ComputerUseError::CapabilityDisabled);
        }

        let perms = self.permission_probe.check_permissions();
        if !perms.accessibility_granted {
            self.record_audit(ComputerUseAuditEvent::new(
                run_id,
                &policy.project_id,
                ComputerUseAuditKind::SystemPermissionDenied,
                summary,
                false,
                "OS accessibility authorization missing",
            ));
            return Err(ComputerUseError::SystemAuthorizationMissing {
                permission: "accessibility".into(),
                guidance: perms.guidance,
            });
        }

        if let ComputerUseWriteAction::TypeText { ref text, .. } = action {
            let ep = policy.to_redaction_egress_policy();
            if let Err(err) = check_sensitive_content(text, &ep) {
                self.record_audit(ComputerUseAuditEvent::new(
                    run_id,
                    &policy.project_id,
                    ComputerUseAuditKind::WriteActionBlocked,
                    summary,
                    false,
                    format!("sensitive text blocked: {err}"),
                ));
                return Err(ComputerUseError::SensitiveInputBlocked(err.to_string()));
            }
        }

        // Per-action human confirmation is ALWAYS required (even under FullPermission, 06 §13.2 / A17).
        let Some(cid) = confirmation_id else {
            self.record_audit(ComputerUseAuditEvent::new(
                run_id,
                &policy.project_id,
                ComputerUseAuditKind::WriteActionBlocked,
                summary,
                false,
                format!(
                    "missing per-action human confirmation (mode={:?})",
                    policy.approval_mode
                ),
            ));
            return Err(ComputerUseError::HumanConfirmationRequired {
                action: action.kind_name().to_string(),
            });
        };

        let expected_fp = action.fingerprint();
        let confirmed_by = {
            let mut st = arc
                .lock()
                .map_err(|_| ComputerUseError::ExecutionFailed("run state poisoned".into()))?;
            let Some(stored) = st.confirmations.get_mut(cid) else {
                drop(st);
                self.record_audit(ComputerUseAuditEvent::new(
                    run_id,
                    &policy.project_id,
                    ComputerUseAuditKind::WriteActionBlocked,
                    summary,
                    false,
                    format!("confirmation '{cid}' not found"),
                ));
                return Err(ComputerUseError::InvalidConfirmation(format!(
                    "confirmation '{cid}' not found"
                )));
            };
            if stored.consumed {
                drop(st);
                self.record_audit(ComputerUseAuditEvent::new(
                    run_id,
                    &policy.project_id,
                    ComputerUseAuditKind::WriteActionBlocked,
                    summary,
                    false,
                    "confirmation already consumed",
                ));
                return Err(ComputerUseError::InvalidConfirmation(
                    "confirmation already consumed".into(),
                ));
            }
            if !stored.confirmation.approved {
                drop(st);
                self.record_audit(ComputerUseAuditEvent::new(
                    run_id,
                    &policy.project_id,
                    ComputerUseAuditKind::WriteActionBlocked,
                    summary,
                    false,
                    "human denied write operation",
                ));
                return Err(ComputerUseError::InvalidConfirmation(
                    "human denied write operation".into(),
                ));
            }
            if stored.confirmation.run_id != run_id
                || stored.confirmation.action_fingerprint != expected_fp
            {
                drop(st);
                self.record_audit(ComputerUseAuditEvent::new(
                    run_id,
                    &policy.project_id,
                    ComputerUseAuditKind::WriteActionBlocked,
                    summary,
                    false,
                    "confirmation run_id or action fingerprint mismatch",
                ));
                return Err(ComputerUseError::InvalidConfirmation(
                    "confirmation run_id or action fingerprint mismatch".into(),
                ));
            }
            stored.consumed = true;
            stored.confirmation.confirmed_by.clone()
        };

        let result = self.input_executor.execute_write(&action)?;
        self.record_audit(ComputerUseAuditEvent::new(
            run_id,
            &policy.project_id,
            ComputerUseAuditKind::WriteActionExecuted,
            summary,
            true,
            format!("confirmed_by={confirmed_by}: {result}"),
        ));
        Ok(result)
    }
}
