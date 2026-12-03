use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rj_approval::{
    map_mode_to_cli, AlwaysConfirmReason, ApprovalAction, ApprovalAuditEvent, ApprovalAuditSink,
    ApprovalCliEngine, ApprovalDecisionKind, ApprovalError, ApprovalMode, ApprovalService,
    EffectiveCapabilityProfile, HumanActionConfirmation, ProjectApprovalPolicy, RuntimeSwitchPlan,
    SwitchDirection, UNSANDBOXED_SHELL_WARNING,
};
use tempfile::TempDir;

#[derive(Default)]
struct RecordingSink(Mutex<Vec<ApprovalAuditEvent>>);

impl ApprovalAuditSink for RecordingSink {
    fn on_audit_event(&self, event: &ApprovalAuditEvent) {
        if let Ok(mut g) = self.0.lock() {
            g.push(event.clone());
        }
    }
}

fn full_dev_profile(
    worktree: PathBuf,
    cli: ApprovalCliEngine,
    sandboxed: bool,
) -> EffectiveCapabilityProfile {
    let mut caps = BTreeSet::new();
    for c in [
        "filesystem.read",
        "filesystem.write",
        "repository.checkout",
        "repository.write",
        "environment.deploy",
        "external.send",
        "computer_use",
        "browser",
    ] {
        caps.insert(c.to_string());
    }
    EffectiveCapabilityProfile {
        role_id: "developer".into(),
        cli,
        granted_capabilities: caps,
        allow_shell: true,
        has_verified_os_sandbox: sandboxed,
        sandbox_allows_write: true,
        writable_roots: vec![worktree],
        allow_network: true,
        role_declared_always_confirm_actions: BTreeSet::from(["dangerous_custom_op".into()]),
    }
}

#[test]
fn a17_three_modes_never_expand_effective_capabilities() {
    let dir = TempDir::new().unwrap();
    let worktree = dir.path().join("worktree");
    std::fs::create_dir_all(&worktree).unwrap();

    let svc = ApprovalService::new();
    let project = ProjectApprovalPolicy {
        project_id: "proj-cap".into(),
        ceiling: ApprovalMode::FullAccess,
        default_mode: ApprovalMode::Auto,
        allow_unsandboxed_shell_auto_approve: true,
        ..Default::default()
    };
    svc.register_task(
        "task-cap",
        project,
        Some(ApprovalMode::FullAccess),
        "research",
    )
    .unwrap();

    // Read-only researcher without deploy/repo.write/external.send/computer_use/shell/network.
    let cap = EffectiveCapabilityProfile {
        role_id: "researcher".into(),
        cli: ApprovalCliEngine::Hermes,
        granted_capabilities: BTreeSet::from(["filesystem.read".into()]),
        allow_shell: false,
        has_verified_os_sandbox: false,
        sandbox_allows_write: false,
        writable_roots: vec![],
        allow_network: false,
        role_declared_always_confirm_actions: BTreeSet::new(),
    };
    svc.attach_run(
        "task-cap",
        "run-cap",
        ApprovalCliEngine::Hermes,
        cap,
        true,
        "manual",
    )
    .unwrap();

    for action in [
        ApprovalAction::ManagedFileWrite {
            target_path: worktree.join("a.txt"),
        },
        ApprovalAction::UnsandboxedShellCommand {
            command: "ls".into(),
        },
        ApprovalAction::RepositoryPush {
            remote: "origin".into(),
            target_ref: "refs/heads/main".into(),
            commit_sha: "0123456789abcdef0123456789abcdef01234567".into(),
        },
        ApprovalAction::EnvironmentDeploy {
            target: "prod".into(),
        },
        ApprovalAction::BrowserNonGetSubmit {
            url: "https://example.com".into(),
            method: "POST".into(),
        },
        ApprovalAction::ComputerUseWrite {
            action_kind: "mouse_click".into(),
        },
        ApprovalAction::ManagedToolCall {
            slot_name: "net".into(),
            tool_name: "rj_web_search".into(),
            required_capability: None,
            is_write: false,
            is_network: true,
            target_path: None,
            is_external_send: false,
            is_deploy: false,
            is_repo_write: false,
            is_computer_use_write: false,
        },
    ] {
        let eval = svc.evaluate_run_action("run-cap", &action).unwrap();
        assert_eq!(
            eval.decision,
            ApprovalDecisionKind::Deny,
            "FullAccess must NEVER grant missing capability for {action:?}"
        );
    }
}

#[test]
fn a17_always_confirm_list_cannot_be_bypassed_even_in_full_access() {
    let dir = TempDir::new().unwrap();
    let worktree = dir.path().join("worktree");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&worktree).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let svc = ApprovalService::new();
    let project = ProjectApprovalPolicy {
        project_id: "proj-always".into(),
        ceiling: ApprovalMode::FullAccess,
        default_mode: ApprovalMode::FullAccess,
        allow_unsandboxed_shell_auto_approve: true,
        ..Default::default()
    };
    svc.register_task(
        "task-always",
        project,
        Some(ApprovalMode::FullAccess),
        "dev",
    )
    .unwrap();
    svc.attach_run(
        "task-always",
        "run-always",
        ApprovalCliEngine::Codex,
        full_dev_profile(worktree.clone(), ApprovalCliEngine::Codex, true),
        true,
        "on-request",
    )
    .unwrap();

    let cases = vec![
        (
            ApprovalAction::RepositoryPush {
                remote: "origin".into(),
                target_ref: "refs/heads/feat/x".into(),
                commit_sha: "0123456789abcdef0123456789abcdef01234567".into(),
            },
            AlwaysConfirmReason::RepositoryWrite,
        ),
        (
            ApprovalAction::EnvironmentDeploy {
                target: "staging".into(),
            },
            AlwaysConfirmReason::EnvironmentDeploy,
        ),
        (
            ApprovalAction::BrowserNonGetSubmit {
                url: "https://api.example.com/submit".into(),
                method: "POST".into(),
            },
            AlwaysConfirmReason::ExternalSend,
        ),
        (
            ApprovalAction::ManagedFileWrite {
                target_path: outside.join("secret.txt"),
            },
            AlwaysConfirmReason::ManagedOutOfBoundsWrite,
        ),
        (
            ApprovalAction::ManagedFileWrite {
                target_path: worktree.join("../outside/traversal.txt"),
            },
            AlwaysConfirmReason::ManagedOutOfBoundsWrite,
        ),
        (
            ApprovalAction::ComputerUseWrite {
                action_kind: "type_text".into(),
            },
            AlwaysConfirmReason::ComputerUseWrite,
        ),
        (
            ApprovalAction::ManagedToolCall {
                slot_name: "custom".into(),
                tool_name: "dangerous_custom_op".into(),
                required_capability: None,
                is_write: false,
                is_network: false,
                target_path: None,
                is_external_send: false,
                is_deploy: false,
                is_repo_write: false,
                is_computer_use_write: false,
            },
            AlwaysConfirmReason::RoleDeclaredAlwaysConfirm {
                action: "dangerous_custom_op".into(),
            },
        ),
    ];

    for (action, expected_reason) in cases {
        let eval = svc.evaluate_run_action("run-always", &action).unwrap();
        assert_eq!(
            eval.decision,
            ApprovalDecisionKind::RequireHumanConfirmation
        );
        assert_eq!(eval.always_confirm_reason, Some(expected_reason));

        // Single-use confirmation enforcement: missing -> err; granted -> ok once; replay -> err.
        let err = svc
            .authorize_or_require_confirmation("run-always", &action, None)
            .unwrap_err();
        let cid = match err {
            ApprovalError::HumanConfirmationRequired {
                confirmation_id, ..
            } => confirmation_id,
            other => panic!("expected HumanConfirmationRequired, got {other:?}"),
        };
        svc.grant_human_confirmation(HumanActionConfirmation {
            confirmation_id: cid.clone(),
            run_id: "run-always".into(),
            action_fingerprint: action.fingerprint(),
            approved_by: "alice".into(),
            approved: true,
        })
        .unwrap();
        svc.authorize_or_require_confirmation("run-always", &action, Some(&cid))
            .unwrap();
        let replay = svc
            .authorize_or_require_confirmation("run-always", &action, Some(&cid))
            .unwrap_err();
        assert!(matches!(replay, ApprovalError::InvalidConfirmation(_)));
    }
}

#[test]
fn a17_unsandboxed_shell_matrix_and_warning_and_project_ceiling() {
    let dir = TempDir::new().unwrap();
    let worktree = dir.path().join("wt");
    std::fs::create_dir_all(&worktree).unwrap();

    // Production project ceiling = Auto -> FullAccess disabled in options and rejected on switch.
    let prod_policy = ProjectApprovalPolicy {
        project_id: "proj-prod".into(),
        ceiling: ApprovalMode::Auto,
        default_mode: ApprovalMode::Auto,
        allow_unsandboxed_shell_auto_approve: false,
        ..Default::default()
    };
    let opts = prod_policy.available_mode_options();
    assert_eq!(opts.len(), 3);
    assert!(opts[0].selectable && opts[0].mode == ApprovalMode::Manual);
    assert!(opts[1].selectable && opts[1].mode == ApprovalMode::Auto);
    assert!(!opts[2].selectable && opts[2].mode == ApprovalMode::FullAccess);
    assert!(opts[2].disabled_reason.is_some());

    let svc = ApprovalService::new();
    // Ops defaults to Manual.
    let ops_default = svc
        .register_task("task-ops", prod_policy.clone(), None, "ops")
        .unwrap();
    assert_eq!(ops_default, ApprovalMode::Manual);

    // Switching above ceiling fails and logs ModeSwitchRejected.
    let err = svc
        .switch_task_mode("task-ops", ApprovalMode::FullAccess, "alice", "try full")
        .unwrap_err();
    assert!(matches!(
        err,
        ApprovalError::ExceedsProjectCeiling {
            requested: ApprovalMode::FullAccess,
            ceiling: ApprovalMode::Auto,
        }
    ));
    assert!(svc
        .audit_events_for_task("task-ops")
        .iter()
        .any(|e| matches!(e, ApprovalAuditEvent::ModeSwitchRejected { .. })));

    // Dev project with ceiling FullAccess, default allow_unsandboxed_shell_auto_approve = false.
    let dev_policy = ProjectApprovalPolicy {
        project_id: "proj-dev".into(),
        ceiling: ApprovalMode::FullAccess,
        default_mode: ApprovalMode::Auto,
        allow_unsandboxed_shell_auto_approve: false,
        ..Default::default()
    };
    let svc2 = ApprovalService::new();
    let dev_default = svc2
        .register_task("task-dev", dev_policy.clone(), None, "dev")
        .unwrap();
    assert_eq!(dev_default, ApprovalMode::Auto);

    svc2.attach_run(
        "task-dev",
        "run-opencode",
        ApprovalCliEngine::OpenCode,
        full_dev_profile(worktree.clone(), ApprovalCliEngine::OpenCode, false),
        true,
        "ask",
    )
    .unwrap();

    let shell_cmd = ApprovalAction::UnsandboxedShellCommand {
        command: "cargo test".into(),
    };
    // Auto mode on unsandboxed shell STILL prompts!
    let eval_auto = svc2
        .evaluate_run_action("run-opencode", &shell_cmd)
        .unwrap();
    assert_eq!(
        eval_auto.decision,
        ApprovalDecisionKind::RequireHumanConfirmation
    );
    assert!(eval_auto.unsandboxed_shell_warning.is_none());

    // Switch to FullAccess with allow_unsandboxed_shell_auto_approve=false -> STILL prompts!
    svc2.switch_task_mode("task-dev", ApprovalMode::FullAccess, "alice", "relax")
        .unwrap();
    let eval_full_locked = svc2
        .evaluate_run_action("run-opencode", &shell_cmd)
        .unwrap();
    assert_eq!(
        eval_full_locked.decision,
        ApprovalDecisionKind::RequireHumanConfirmation
    );
    assert!(svc2.active_warning_for_task("task-dev").unwrap().is_none());

    // Admin enables project toggle -> now FullAccess auto-approves unsandboxed shell WITH explicit UI warning!
    let mut dev_policy_unlocked = dev_policy;
    dev_policy_unlocked.allow_unsandboxed_shell_auto_approve = true;
    svc2.update_project_policy("task-dev", dev_policy_unlocked, "admin")
        .unwrap();
    let eval_full_unlocked = svc2
        .evaluate_run_action("run-opencode", &shell_cmd)
        .unwrap();
    assert_eq!(
        eval_full_unlocked.decision,
        ApprovalDecisionKind::AutoApprove
    );
    assert_eq!(
        eval_full_unlocked.unsandboxed_shell_warning.as_deref(),
        Some(UNSANDBOXED_SHELL_WARNING)
    );
    assert_eq!(
        svc2.active_warning_for_task("task-dev").unwrap().as_deref(),
        Some(UNSANDBOXED_SHELL_WARNING)
    );
}

#[test]
fn a17_multi_role_switch_emits_audit_and_handles_cli_tighten_relax() {
    let dir = TempDir::new().unwrap();
    let worktree = dir.path().join("wt");
    std::fs::create_dir_all(&worktree).unwrap();

    let svc = ApprovalService::new();
    let sink = Arc::new(RecordingSink::default());
    svc.add_audit_sink(sink.clone());

    let policy = ProjectApprovalPolicy {
        project_id: "proj-1".into(),
        ceiling: ApprovalMode::FullAccess,
        default_mode: ApprovalMode::Auto,
        allow_unsandboxed_shell_auto_approve: true,
        ..Default::default()
    };
    svc.register_task("task-multi", policy, Some(ApprovalMode::FullAccess), "dev")
        .unwrap();

    // Attach 3 runs: OpenCode (hosted), Hermes (hosted), Codex (non-hosted `never` for fallback test).
    let oc_map = map_mode_to_cli(
        ApprovalCliEngine::OpenCode,
        ApprovalMode::FullAccess,
        &full_dev_profile(worktree.clone(), ApprovalCliEngine::OpenCode, false),
        true,
    );
    assert_eq!(
        oc_map
            .native_tool_permissions
            .get("bash")
            .map(String::as_str),
        Some("ask")
    );
    assert_eq!(
        oc_map
            .native_tool_permissions
            .get("edit")
            .map(String::as_str),
        Some("ask")
    );

    svc.attach_run(
        "task-multi",
        "run-oc",
        ApprovalCliEngine::OpenCode,
        full_dev_profile(worktree.clone(), ApprovalCliEngine::OpenCode, false),
        true,
        "ask",
    )
    .unwrap();
    svc.attach_run(
        "task-multi",
        "run-hermes",
        ApprovalCliEngine::Hermes,
        full_dev_profile(worktree.clone(), ApprovalCliEngine::Hermes, false),
        true,
        "manual",
    )
    .unwrap();
    svc.attach_run(
        "task-multi",
        "run-codex-nonhosted",
        ApprovalCliEngine::Codex,
        full_dev_profile(worktree.clone(), ApprovalCliEngine::Codex, true),
        false,
        "never",
    )
    .unwrap();

    // Tighten FullAccess -> Manual:
    // - OpenCode & Hermes: HostedImmediate
    // - Non-hosted Codex `never`: RestartAndResumeRequired (06 §13.3 item 2)
    let out = svc
        .switch_task_mode("task-multi", ApprovalMode::Manual, "alice", "tighten")
        .unwrap();
    assert_eq!(out.direction, SwitchDirection::Tighten);
    assert_eq!(out.run_plans.len(), 3);
    assert!(matches!(
        out.run_plans[0],
        RuntimeSwitchPlan::HostedImmediate {
            effective_mode: ApprovalMode::Manual,
            ..
        }
    ));
    assert!(matches!(
        out.run_plans[1],
        RuntimeSwitchPlan::HostedImmediate {
            effective_mode: ApprovalMode::Manual,
            ..
        }
    ));
    assert!(matches!(
        out.run_plans[2],
        RuntimeSwitchPlan::RestartAndResumeRequired {
            target_mode: ApprovalMode::Manual,
            ..
        }
    ));

    // Non-hosted Codex refuses next action until restart+recover completes.
    let blocked = svc
        .evaluate_run_action(
            "run-codex-nonhosted",
            &ApprovalAction::SandboxedShellCommand {
                command: "ls".into(),
                needs_sandbox_escalation: false,
                target_paths: vec![],
            },
        )
        .unwrap_err();
    assert!(matches!(
        blocked,
        ApprovalError::RuntimeTightenRestartFailed { .. }
    ));

    // Verify audit sink recorded `ModeSwitched`.
    let recorded = sink.0.lock().unwrap().clone();
    assert!(recorded.iter().any(
        |e| matches!(e, ApprovalAuditEvent::ModeSwitched { task_id, .. } if task_id == "task-multi")
    ));

    // Now test non-hosted relax (Manual -> FullAccess): current run stays Manual, next run gets FullAccess.
    svc.mark_runtime_restart_recovered("run-codex-nonhosted", false, "on-request", "resumed")
        .unwrap();
    let out_relax = svc
        .switch_task_mode("task-multi", ApprovalMode::FullAccess, "alice", "relax")
        .unwrap();
    assert_eq!(out_relax.direction, SwitchDirection::Relax);
    assert!(matches!(
        out_relax.run_plans[2],
        RuntimeSwitchPlan::DeferToNextRun {
            current_run_mode: ApprovalMode::Manual,
            next_run_mode: ApprovalMode::FullAccess,
            ..
        }
    ));
    let reg = svc.run_registration("run-codex-nonhosted").unwrap();
    assert_eq!(reg.effective_run_mode, ApprovalMode::Manual);
    assert_eq!(reg.pending_next_run_mode, Some(ApprovalMode::FullAccess));
}

#[test]
fn revoke_task_clears_registration_and_detaches_runs() {
    let svc = ApprovalService::new();
    let policy = ProjectApprovalPolicy {
        project_id: "proj-a".into(),
        ceiling: ApprovalMode::Auto,
        default_mode: ApprovalMode::Auto,
        ..Default::default()
    };
    svc.register_task("task-rev", policy, Some(ApprovalMode::Auto), "research")
        .unwrap();
    svc.attach_run(
        "task-rev",
        "run-rev-1",
        ApprovalCliEngine::Hermes,
        EffectiveCapabilityProfile::default(),
        true,
        "on-request",
    )
    .unwrap();
    assert_eq!(svc.total_run_count(), 1);
    assert_eq!(svc.active_run_ids_for_task("task-rev"), vec!["run-rev-1"]);

    let detached = svc.revoke_task("task-rev");
    assert_eq!(detached, vec!["run-rev-1"]);
    assert_eq!(svc.total_run_count(), 0);
    assert!(svc.task_mode("task-rev").is_err());
    assert!(svc.run_registration("run-rev-1").is_err());
}
