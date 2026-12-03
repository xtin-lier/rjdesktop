use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use rj_computer_use::{
    AccessibilityInspector, AccessibilitySummary, CaptureTarget, ComputerUseApprovalMode,
    ComputerUseAuditKind, ComputerUseError, ComputerUsePolicy, ComputerUseService,
    ComputerUseWriteAction, HumanWriteConfirmation, InputExecutor, MouseButton,
    ScreenCaptureArtifact, ScreenCapturer, SystemPermissionProbe, SystemPermissionStatus,
    WindowEnumerator, WindowInfo,
};

struct StubPermissionProbe {
    accessibility: bool,
    screen_recording: bool,
}

impl SystemPermissionProbe for StubPermissionProbe {
    fn check_permissions(&self) -> SystemPermissionStatus {
        SystemPermissionStatus {
            platform: "test-os".to_string(),
            accessibility_granted: self.accessibility,
            screen_recording_granted: self.screen_recording,
            guidance: "Grant test permissions in OS settings".to_string(),
        }
    }
}

struct StubWindowEnum;
impl WindowEnumerator for StubWindowEnum {
    fn list_visible_windows(&self) -> Result<Vec<WindowInfo>, ComputerUseError> {
        Ok(vec![
            WindowInfo {
                window_id: 1,
                title: "Workspace Editor - RJDeskTop".to_string(),
                owner_app: "Code".to_string(),
                x: 0,
                y: 0,
                width: 1200,
                height: 800,
            },
            WindowInfo {
                window_id: 2,
                title: "Keychain Access".to_string(),
                owner_app: "Keychain Access".to_string(),
                x: 10,
                y: 10,
                width: 600,
                height: 400,
            },
            WindowInfo {
                window_id: 3,
                title: "1Password Vault".to_string(),
                owner_app: "1Password".to_string(),
                x: 20,
                y: 20,
                width: 600,
                height: 400,
            },
            WindowInfo {
                window_id: 4,
                title: "RJDeskTop Login".to_string(),
                owner_app: "RJDeskTop".to_string(),
                x: 30,
                y: 30,
                width: 500,
                height: 500,
            },
        ])
    }
}

struct StubCapturer;
impl ScreenCapturer for StubCapturer {
    fn capture_target(
        &self,
        _target: &CaptureTarget,
    ) -> Result<ScreenCaptureArtifact, ComputerUseError> {
        Ok(ScreenCaptureArtifact {
            width: 800,
            height: 600,
            mime_type: "image/png".to_string(),
            png_bytes: vec![137, 80, 78, 71, 13, 10, 26, 10],
        })
    }
}

struct StubAxInspector;
impl AccessibilityInspector for StubAxInspector {
    fn inspect_window(
        &self,
        window_id: Option<u64>,
    ) -> Result<AccessibilitySummary, ComputerUseError> {
        if window_id == Some(2) {
            return Ok(AccessibilitySummary {
                target_title: "Keychain Access".to_string(),
                owner_app: "Keychain Access".to_string(),
                element_summary: "secret list".to_string(),
            });
        }
        Ok(AccessibilitySummary {
            target_title: "Workspace Editor".to_string(),
            owner_app: "Code".to_string(),
            element_summary: "button[Save], textbox[Notes]".to_string(),
        })
    }
}

struct CountingInputExecutor {
    calls: Arc<AtomicUsize>,
}

impl InputExecutor for CountingInputExecutor {
    fn execute_write(&self, action: &ComputerUseWriteAction) -> Result<String, ComputerUseError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(format!("executed:{}", action.kind_name()))
    }
}

fn base_enabled_policy(vision: bool) -> ComputerUsePolicy {
    ComputerUsePolicy {
        project_id: "proj-cu".to_string(),
        computer_use_enabled: true,
        model_supports_vision: vision,
        approval_mode: ComputerUseApprovalMode::FullPermission,
        sensitive_terms: vec!["CLIENT_SECRET_XYZ".to_string()],
        project_identifiers: vec!["CONFIDENTIAL_DEAL".to_string()],
        ..Default::default()
    }
}

#[test]
fn system_authorization_cannot_be_bypassed() {
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let svc = ComputerUseService::new()
        .with_permission_probe(Arc::new(StubPermissionProbe {
            accessibility: false,
            screen_recording: false,
        }))
        .with_window_enumerator(Arc::new(StubWindowEnum))
        .with_screen_capturer(Arc::new(StubCapturer))
        .with_accessibility_inspector(Arc::new(StubAxInspector))
        .with_input_executor(Arc::new(CountingInputExecutor {
            calls: Arc::clone(&exec_calls),
        }));

    svc.configure_run("run-no-perm", base_enabled_policy(true));

    let caps = svc.capabilities_for_run("run-no-perm").unwrap();
    assert!(!caps.dom_accessibility_available);
    assert!(!caps.visual_computer_use_available);

    assert!(matches!(
        svc.list_allowed_windows("run-no-perm").unwrap_err(),
        ComputerUseError::SystemAuthorizationMissing { .. }
    ));
    assert!(matches!(
        svc.inspect_accessibility("run-no-perm", Some(1))
            .unwrap_err(),
        ComputerUseError::SystemAuthorizationMissing { .. }
    ));
    assert!(matches!(
        svc.capture_screen(
            "run-no-perm",
            CaptureTarget::BoundedRegion {
                x: 0,
                y: 0,
                width: 100,
                height: 100,
                window_id: None
            }
        )
        .unwrap_err(),
        ComputerUseError::SystemAuthorizationMissing { .. }
    ));

    // Even if a human confirmation token were supplied, missing OS accessibility blocks write!
    let action = ComputerUseWriteAction::MouseClick {
        x: 10,
        y: 20,
        button: MouseButton::Left,
        target_window_id: Some(1),
    };
    let preview = svc
        .request_write_confirmation("run-no-perm", &action)
        .unwrap();
    svc.grant_write_confirmation(HumanWriteConfirmation {
        confirmation_id: preview.confirmation_id.clone(),
        run_id: "run-no-perm".to_string(),
        action_fingerprint: preview.action_fingerprint,
        confirmed_by: "user-alice".to_string(),
        approved: true,
    })
    .unwrap();
    assert!(matches!(
        svc.execute_write_action("run-no-perm", action, Some(&preview.confirmation_id))
            .unwrap_err(),
        ComputerUseError::SystemAuthorizationMissing { .. }
    ));
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);

    let audits = svc.audit_events_for_run("run-no-perm");
    assert!(audits
        .iter()
        .any(|e| e.kind == ComputerUseAuditKind::SystemPermissionDenied && !e.allowed));
}

#[test]
fn non_vision_model_hides_visual_computer_use_separately_from_dom_ax() {
    let svc = ComputerUseService::new()
        .with_permission_probe(Arc::new(StubPermissionProbe {
            accessibility: true,
            screen_recording: true,
        }))
        .with_accessibility_inspector(Arc::new(StubAxInspector))
        .with_screen_capturer(Arc::new(StubCapturer));

    svc.configure_run("run-no-vision", base_enabled_policy(false));

    let caps = svc.capabilities_for_run("run-no-vision").unwrap();
    assert!(caps.dom_accessibility_available);
    assert!(!caps.visual_computer_use_available);
    assert!(caps
        .visual_computer_use_reason
        .unwrap_or_default()
        .contains("vision"));

    // DOM/AX inspection works, while visual screen capture is blocked.
    let ax = svc.inspect_accessibility("run-no-vision", Some(1)).unwrap();
    assert_eq!(ax.target_title, "Workspace Editor");

    assert_eq!(
        svc.capture_screen(
            "run-no-vision",
            CaptureTarget::ActiveTaskWindow {
                window_id: 1,
                title: "Workspace Editor".into(),
                owner_app: "Code".into(),
            }
        )
        .unwrap_err(),
        ComputerUseError::VisionNotSupportedByModel
    );
}

#[test]
fn screen_minimization_blocks_fullscreen_and_excludes_sensitive_windows() {
    let svc = ComputerUseService::new()
        .with_permission_probe(Arc::new(StubPermissionProbe {
            accessibility: true,
            screen_recording: true,
        }))
        .with_window_enumerator(Arc::new(StubWindowEnum))
        .with_accessibility_inspector(Arc::new(StubAxInspector))
        .with_screen_capturer(Arc::new(StubCapturer));

    svc.configure_run("run-min", base_enabled_policy(true));

    // Only non-sensitive window remains in list.
    let windows = svc.list_allowed_windows("run-min").unwrap();
    assert_eq!(windows.len(), 1);
    assert_eq!(windows[0].title, "Workspace Editor - RJDeskTop");

    // Excluded window blocked on AX inspection & capture.
    assert!(matches!(
        svc.inspect_accessibility("run-min", Some(2)).unwrap_err(),
        ComputerUseError::ExcludedWindowBlocked(_)
    ));
    assert!(matches!(
        svc.capture_screen(
            "run-min",
            CaptureTarget::ActiveTaskWindow {
                window_id: 3,
                title: "1Password Vault".into(),
                owner_app: "1Password".into(),
            }
        )
        .unwrap_err(),
        ComputerUseError::ExcludedWindowBlocked(_)
    ));

    // Unrestricted full-screen capture blocked by screen minimization.
    assert!(matches!(
        svc.capture_screen("run-min", CaptureTarget::UnrestrictedFullScreen)
            .unwrap_err(),
        ComputerUseError::ScreenMinimizationBlocked(_)
    ));

    // Scoped capture of allowed task window succeeds.
    let cap = svc
        .capture_screen(
            "run-min",
            CaptureTarget::ActiveTaskWindow {
                window_id: 1,
                title: "Workspace Editor - RJDeskTop".into(),
                owner_app: "Code".into(),
            },
        )
        .unwrap();
    assert_eq!(cap.mime_type, "image/png");
    assert!(!cap.png_bytes.is_empty());
}

#[test]
fn write_operations_always_require_per_action_human_confirmation_even_in_full_permission() {
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let svc = ComputerUseService::new()
        .with_permission_probe(Arc::new(StubPermissionProbe {
            accessibility: true,
            screen_recording: true,
        }))
        .with_input_executor(Arc::new(CountingInputExecutor {
            calls: Arc::clone(&exec_calls),
        }));

    svc.configure_run("run-write", base_enabled_policy(true));

    let write_actions = vec![
        ComputerUseWriteAction::MouseClick {
            x: 100,
            y: 200,
            button: MouseButton::Left,
            target_window_id: Some(1),
        },
        ComputerUseWriteAction::MouseDoubleClick {
            x: 100,
            y: 200,
            button: MouseButton::Left,
            target_window_id: Some(1),
        },
        ComputerUseWriteAction::MouseMove {
            x: 120,
            y: 220,
            target_window_id: Some(1),
        },
        ComputerUseWriteAction::MouseDrag {
            from_x: 10,
            from_y: 10,
            to_x: 50,
            to_y: 50,
            button: MouseButton::Left,
            target_window_id: Some(1),
        },
        ComputerUseWriteAction::MouseScroll {
            delta_x: 0,
            delta_y: -120,
            target_window_id: Some(1),
        },
        ComputerUseWriteAction::KeyPress {
            key: "Return".into(),
            modifiers: vec!["Control".into()],
            target_window_id: Some(1),
        },
        ComputerUseWriteAction::TypeText {
            text: "hello world".into(),
            target_window_id: Some(1),
        },
        ComputerUseWriteAction::ClipboardPaste {
            target_window_id: Some(1),
        },
    ];

    // 1. Every single write action MUST fail without confirmation, even in FullPermission mode!
    for act in &write_actions {
        let err = svc
            .execute_write_action("run-write", act.clone(), None)
            .unwrap_err();
        assert!(
            matches!(err, ComputerUseError::HumanConfirmationRequired { .. }),
            "expected HumanConfirmationRequired for {act:?}, got {err:?}"
        );
    }
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);

    // 2. Sensitive text in TypeText is blocked & redacted in audit.
    let secret_type = ComputerUseWriteAction::TypeText {
        text: "paste CLIENT_SECRET_XYZ".into(),
        target_window_id: Some(1),
    };
    assert!(matches!(
        svc.execute_write_action("run-write", secret_type, None)
            .unwrap_err(),
        ComputerUseError::SensitiveInputBlocked(_)
    ));

    // 3. Per-action confirmation binds exact action fingerprint, rejects mismatch/replay, executes once.
    let click = write_actions[0].clone();
    let preview = svc.request_write_confirmation("run-write", &click).unwrap();
    svc.grant_write_confirmation(HumanWriteConfirmation {
        confirmation_id: preview.confirmation_id.clone(),
        run_id: "run-write".to_string(),
        action_fingerprint: preview.action_fingerprint.clone(),
        confirmed_by: "user-bob".to_string(),
        approved: true,
    })
    .unwrap();

    // Tampered coordinates rejected.
    let tampered = ComputerUseWriteAction::MouseClick {
        x: 999,
        y: 999,
        button: MouseButton::Left,
        target_window_id: Some(1),
    };
    assert!(matches!(
        svc.execute_write_action("run-write", tampered, Some(&preview.confirmation_id))
            .unwrap_err(),
        ComputerUseError::InvalidConfirmation(_)
    ));
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);

    // Exact action executes once.
    let res = svc
        .execute_write_action("run-write", click.clone(), Some(&preview.confirmation_id))
        .unwrap();
    assert_eq!(res, "executed:mouse_click");
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

    // Replay rejected.
    assert!(matches!(
        svc.execute_write_action("run-write", click, Some(&preview.confirmation_id))
            .unwrap_err(),
        ComputerUseError::InvalidConfirmation(_)
    ));
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

    let audits = svc.audit_events_for_run("run-write");
    assert!(audits
        .iter()
        .any(|e| e.kind == ComputerUseAuditKind::WriteActionExecuted && e.allowed));
    assert!(!audits
        .iter()
        .any(|e| e.action_summary.contains("CLIENT_SECRET_XYZ")));
}

#[test]
fn real_os_permission_probe_returns_structured_status() {
    let svc = ComputerUseService::new();
    svc.configure_run("run-os-probe", base_enabled_policy(true));
    let caps = svc.capabilities_for_run("run-os-probe").unwrap();
    assert!(!caps.system_permissions.platform.is_empty());
    assert!(!caps.system_permissions.guidance.is_empty());
}
