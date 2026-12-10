use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};

use chrono::Utc;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::cli_mapping::plan_runtime_switch;
use crate::error::ApprovalError;
use crate::policy::{active_unsandboxed_shell_warning, evaluate_action_with_guards};
use crate::types::{
    ApprovalAction, ApprovalAuditEvent, ApprovalCliEngine, ApprovalDecisionKind,
    ApprovalEvaluation, ApprovalMode, ApprovalModeOption, EffectiveCapabilityProfile,
    HumanActionConfirmation, ModeSwitchOutcome, PendingHumanConfirmation, ProjectApprovalPolicy,
    RunRoleGuards, RuntimeSwitchPlan, SwitchDirection,
};

/// Optional sink to persist approval mode switches & audit summaries into the task journal (06 §13.2).
pub trait ApprovalAuditSink: Send + Sync {
    fn on_audit_event(&self, event: &ApprovalAuditEvent);
}

#[derive(Debug, Clone)]
pub struct RunApprovalRegistration {
    pub run_id: String,
    pub task_id: String,
    pub cli: ApprovalCliEngine,
    pub capability: EffectiveCapabilityProfile,
    pub hosted_callback_active: bool,
    pub native_policy: String,
    /// Effective mode for this specific Run (may stay stricter on non-hosted relax per 06 §13.3).
    pub effective_run_mode: ApprovalMode,
    /// Pending relaxed mode queued for the next Run when non-hosted CLI defers relaxation.
    pub pending_next_run_mode: Option<ApprovalMode>,
    /// True when a non-hosted tighten requires restart & recover before the next action.
    pub restart_required_before_next_action: bool,
}

#[derive(Debug, Clone)]
struct TaskApprovalEntry {
    project: ProjectApprovalPolicy,
    active_mode: ApprovalMode,
    run_ids: Vec<String>,
}

#[derive(Debug, Clone)]
struct StoredHumanConfirmation {
    pending: PendingHumanConfirmation,
    granted: Option<HumanActionConfirmation>,
    consumed: bool,
}

#[derive(Default)]
struct ApprovalInner {
    tasks: BTreeMap<String, TaskApprovalEntry>,
    runs: BTreeMap<String, RunApprovalRegistration>,
    run_guards: BTreeMap<String, RunRoleGuards>,
    confirmations: BTreeMap<String, StoredHumanConfirmation>,
    audit_events: Vec<ApprovalAuditEvent>,
}

/// Broadcast notification emitted whenever a task's approval mode switches (06 §13.2).
#[derive(Debug, Clone)]
pub struct ApprovalSwitchBroadcast {
    pub task_id: String,
    pub from_mode: ApprovalMode,
    pub to_mode: ApprovalMode,
    pub direction: SwitchDirection,
    pub run_plans: Vec<RuntimeSwitchPlan>,
}

/// Centralized D19 Approval Service coordinating project ceilings, mode defaults,
/// multi-role task mode state, hosted callback arbitration, single-use human confirmations,
/// runtime tighten/relax plans, and audit logging.
#[derive(Clone)]
pub struct ApprovalService {
    inner: Arc<RwLock<ApprovalInner>>,
    sinks: Arc<Mutex<Vec<Arc<dyn ApprovalAuditSink>>>>,
    switch_tx: broadcast::Sender<ApprovalSwitchBroadcast>,
}

impl Default for ApprovalService {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalService {
    pub fn new() -> Self {
        let (switch_tx, _) = broadcast::channel(128);
        Self {
            inner: Arc::new(RwLock::new(ApprovalInner::default())),
            sinks: Arc::new(Mutex::new(Vec::new())),
            switch_tx,
        }
    }

    pub fn add_audit_sink(&self, sink: Arc<dyn ApprovalAuditSink>) {
        if let Ok(mut g) = self.sinks.lock() {
            g.push(sink);
        }
    }

    pub fn subscribe_switches(&self) -> broadcast::Receiver<ApprovalSwitchBroadcast> {
        self.switch_tx.subscribe()
    }

    fn emit_audit(&self, event: ApprovalAuditEvent) {
        if let Ok(mut g) = self.inner.write() {
            g.audit_events.push(event.clone());
        }
        if let Ok(sinks) = self.sinks.lock() {
            for sink in sinks.iter() {
                sink.on_audit_event(&event);
            }
        }
    }

    /// Registers a task with its project policy and initial approval mode (validated against ceiling).
    pub fn register_task(
        &self,
        task_id: impl Into<String>,
        project: ProjectApprovalPolicy,
        requested_mode: Option<ApprovalMode>,
        task_mode: &str,
    ) -> Result<ApprovalMode, ApprovalError> {
        let task_id = task_id.into();
        let initial_mode =
            requested_mode.unwrap_or_else(|| project.effective_default_for_task_mode(task_mode));
        project.validate_mode(initial_mode)?;

        {
            let mut g = self
                .inner
                .write()
                .map_err(|_| ApprovalError::StatePoisoned)?;
            g.tasks.insert(
                task_id.clone(),
                TaskApprovalEntry {
                    project: project.clone(),
                    active_mode: initial_mode,
                    run_ids: Vec::new(),
                },
            );
        }

        self.emit_audit(ApprovalAuditEvent::TaskRegistered {
            audit_id: format!("aud-{}", Uuid::new_v4().simple()),
            task_id,
            project_id: project.project_id,
            mode: initial_mode,
            ceiling: project.ceiling,
            recorded_at: Utc::now(),
        });
        Ok(initial_mode)
    }

    /// Updates a task's project policy (e.g. toggling `allow_unsandboxed_shell_auto_approve` or ceiling).
    /// If the current active mode exceeds the new ceiling, clamps down to the ceiling and audits.
    pub fn update_project_policy(
        &self,
        task_id: &str,
        project: ProjectApprovalPolicy,
        updated_by: &str,
    ) -> Result<ApprovalMode, ApprovalError> {
        let clamp_switch: Option<(ApprovalMode, ApprovalMode)> = {
            let mut g = self
                .inner
                .write()
                .map_err(|_| ApprovalError::StatePoisoned)?;
            let task = g
                .tasks
                .get_mut(task_id)
                .ok_or_else(|| ApprovalError::TaskNotFound(task_id.to_string()))?;
            let old = task.active_mode;
            task.project = project.clone();
            if old > project.ceiling {
                task.active_mode = project.ceiling;
                Some((old, project.ceiling))
            } else {
                None
            }
        };

        if let Some((from_mode, to_mode)) = clamp_switch {
            self.switch_task_mode(
                task_id,
                to_mode,
                updated_by,
                &format!(
                    "clamped from '{}' to new project ceiling '{}'",
                    from_mode.as_str(),
                    to_mode.as_str()
                ),
            )?;
            Ok(to_mode)
        } else {
            self.task_mode(task_id)
        }
    }

    /// Attaches a Run (role execution) to a task's shared approval scope (06 §13.2).
    pub fn attach_run(
        &self,
        task_id: &str,
        run_id: impl Into<String>,
        cli: ApprovalCliEngine,
        capability: EffectiveCapabilityProfile,
        hosted_callback_active: bool,
        native_policy: impl Into<String>,
    ) -> Result<RunApprovalRegistration, ApprovalError> {
        let run_id = run_id.into();
        let mut g = self
            .inner
            .write()
            .map_err(|_| ApprovalError::StatePoisoned)?;
        let active_mode = g
            .tasks
            .get(task_id)
            .ok_or_else(|| ApprovalError::TaskNotFound(task_id.to_string()))?
            .active_mode;
        if let Some(task) = g.tasks.get_mut(task_id) {
            if !task.run_ids.contains(&run_id) {
                task.run_ids.push(run_id.clone());
            }
        }
        let reg = RunApprovalRegistration {
            run_id: run_id.clone(),
            task_id: task_id.to_string(),
            cli,
            capability,
            hosted_callback_active,
            native_policy: native_policy.into(),
            effective_run_mode: active_mode,
            pending_next_run_mode: None,
            restart_required_before_next_action: false,
        };
        g.runs.insert(run_id, reg.clone());
        Ok(reg)
    }

    /// Attaches a Run (role execution) with explicit §8 role guards & forbidden write roots.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_run_with_guards(
        &self,
        task_id: &str,
        run_id: impl Into<String>,
        cli: ApprovalCliEngine,
        capability: EffectiveCapabilityProfile,
        guards: RunRoleGuards,
        hosted_callback_active: bool,
        native_policy: impl Into<String>,
    ) -> Result<RunApprovalRegistration, ApprovalError> {
        let run_id = run_id.into();
        let reg = self.attach_run(
            task_id,
            run_id.clone(),
            cli,
            capability,
            hosted_callback_active,
            native_policy,
        )?;
        let mut g = self
            .inner
            .write()
            .map_err(|_| ApprovalError::StatePoisoned)?;
        g.run_guards.insert(run_id, guards);
        Ok(reg)
    }

    /// Updates or installs `RunRoleGuards` for an already attached Run.
    pub fn set_run_role_guards(&self, run_id: &str, guards: RunRoleGuards) {
        if let Ok(mut g) = self.inner.write() {
            g.run_guards.insert(run_id.to_string(), guards);
        }
    }

    /// Returns a copy of `RunRoleGuards` for `run_id`, if registered.
    pub fn run_role_guards(&self, run_id: &str) -> Option<RunRoleGuards> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.run_guards.get(run_id).cloned())
    }

    /// Appends additional forbidden write roots (such as `$HERMES_HOME` protected paths)
    /// to an attached Run's `RunRoleGuards` without overwriting `is_research_class`.
    pub fn extend_run_forbidden_write_roots(
        &self,
        run_id: &str,
        extra_roots: Vec<std::path::PathBuf>,
    ) -> Result<(), ApprovalError> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| ApprovalError::StatePoisoned)?;
        if !g.runs.contains_key(run_id) {
            return Err(ApprovalError::RunNotFound(run_id.to_string()));
        }
        let guards = g.run_guards.entry(run_id.to_string()).or_default();
        for root in extra_roots {
            if !guards.forbidden_write_roots.contains(&root) {
                guards.forbidden_write_roots.push(root);
            }
        }
        Ok(())
    }

    pub fn detach_run(&self, run_id: &str) {
        if let Ok(mut g) = self.inner.write() {
            g.run_guards.remove(run_id);
            if let Some(reg) = g.runs.remove(run_id) {
                if let Some(task) = g.tasks.get_mut(&reg.task_id) {
                    task.run_ids.retain(|id| id != run_id);
                }
            }
        }
    }

    /// Revokes a task's approval registration and detaches all of its attached Runs (e.g. on project revocation).
    /// Returns the detached `run_id`s so callers can also stop them in `ToolBroker`.
    pub fn revoke_task(&self, task_id: &str) -> Vec<String> {
        let mut detached = Vec::new();
        if let Ok(mut g) = self.inner.write() {
            if let Some(task) = g.tasks.remove(task_id) {
                for rid in task.run_ids {
                    g.runs.remove(&rid);
                    g.run_guards.remove(&rid);
                    detached.push(rid);
                }
            }
            let orphan_runs: Vec<String> = g
                .runs
                .iter()
                .filter(|(_, reg)| reg.task_id == task_id)
                .map(|(rid, _)| rid.clone())
                .collect();
            for rid in orphan_runs {
                g.runs.remove(&rid);
                g.run_guards.remove(&rid);
                if !detached.contains(&rid) {
                    detached.push(rid);
                }
            }
        }
        detached
    }

    pub fn active_run_ids_for_task(&self, task_id: &str) -> Vec<String> {
        self.inner
            .read()
            .map(|g| {
                g.tasks
                    .get(task_id)
                    .map(|t| t.run_ids.clone())
                    .unwrap_or_default()
            })
            .unwrap_or_default()
    }

    pub fn total_run_count(&self) -> usize {
        self.inner.read().map(|g| g.runs.len()).unwrap_or(0)
    }

    pub fn task_mode(&self, task_id: &str) -> Result<ApprovalMode, ApprovalError> {
        let g = self
            .inner
            .read()
            .map_err(|_| ApprovalError::StatePoisoned)?;
        g.tasks
            .get(task_id)
            .map(|t| t.active_mode)
            .ok_or_else(|| ApprovalError::TaskNotFound(task_id.to_string()))
    }

    pub fn run_registration(&self, run_id: &str) -> Result<RunApprovalRegistration, ApprovalError> {
        let g = self
            .inner
            .read()
            .map_err(|_| ApprovalError::StatePoisoned)?;
        g.runs
            .get(run_id)
            .cloned()
            .ok_or_else(|| ApprovalError::RunNotFound(run_id.to_string()))
    }

    pub fn available_mode_options(
        &self,
        task_id: &str,
    ) -> Result<Vec<ApprovalModeOption>, ApprovalError> {
        let g = self
            .inner
            .read()
            .map_err(|_| ApprovalError::StatePoisoned)?;
        let task = g
            .tasks
            .get(task_id)
            .ok_or_else(|| ApprovalError::TaskNotFound(task_id.to_string()))?;
        Ok(task.project.available_mode_options())
    }

    /// Returns the active unsandboxed-shell warning for any run attached to `task_id` (06 §13.1, A17).
    pub fn active_warning_for_task(&self, task_id: &str) -> Result<Option<String>, ApprovalError> {
        let g = self
            .inner
            .read()
            .map_err(|_| ApprovalError::StatePoisoned)?;
        let task = g
            .tasks
            .get(task_id)
            .ok_or_else(|| ApprovalError::TaskNotFound(task_id.to_string()))?;
        for rid in &task.run_ids {
            if let Some(run) = g.runs.get(rid) {
                if let Some(w) = active_unsandboxed_shell_warning(
                    run.effective_run_mode,
                    &task.project,
                    &run.capability,
                ) {
                    return Ok(Some(w));
                }
            }
        }
        Ok(None)
    }

    /// Switches the approval mode for a task (and all attached role runs), validating the project
    /// ceiling, computing tighten/relax plans for each attached CLI run, and writing an audit log.
    pub fn switch_task_mode(
        &self,
        task_id: &str,
        to_mode: ApprovalMode,
        switched_by: &str,
        reason: &str,
    ) -> Result<ModeSwitchOutcome, ApprovalError> {
        let audit_id = format!("aud-{}", Uuid::new_v4().simple());

        let (from_mode, ceiling, run_ids, run_plans, active_warning) = {
            let mut g = self
                .inner
                .write()
                .map_err(|_| ApprovalError::StatePoisoned)?;
            let task = g
                .tasks
                .get(task_id)
                .ok_or_else(|| ApprovalError::TaskNotFound(task_id.to_string()))?
                .clone();

            if let Err(err) = task.project.validate_mode(to_mode) {
                drop(g);
                self.emit_audit(ApprovalAuditEvent::ModeSwitchRejected {
                    audit_id,
                    task_id: task_id.to_string(),
                    requested_mode: to_mode,
                    ceiling: task.project.ceiling,
                    switched_by: switched_by.to_string(),
                    reason: format!("rejected: {err} ({reason})"),
                    recorded_at: Utc::now(),
                });
                return Err(err);
            }

            let from_mode = task.active_mode;
            let mut plans = Vec::with_capacity(task.run_ids.len());
            let mut warning: Option<String> = None;

            for rid in &task.run_ids {
                if let Some(run) = g.runs.get_mut(rid) {
                    let plan = plan_runtime_switch(
                        rid,
                        run.cli,
                        run.effective_run_mode,
                        to_mode,
                        run.hosted_callback_active,
                        &run.native_policy,
                    );
                    match &plan {
                        RuntimeSwitchPlan::HostedImmediate { effective_mode, .. } => {
                            run.effective_run_mode = *effective_mode;
                            run.pending_next_run_mode = None;
                            run.restart_required_before_next_action = false;
                        }
                        RuntimeSwitchPlan::RestartAndResumeRequired { target_mode, .. } => {
                            run.effective_run_mode = *target_mode;
                            run.pending_next_run_mode = None;
                            run.restart_required_before_next_action = true;
                        }
                        RuntimeSwitchPlan::DeferToNextRun { next_run_mode, .. } => {
                            // Keep current_run_mode stricter for this run; queue for next run.
                            run.pending_next_run_mode = Some(*next_run_mode);
                        }
                    }
                    if warning.is_none() {
                        warning = active_unsandboxed_shell_warning(
                            run.effective_run_mode,
                            &task.project,
                            &run.capability,
                        );
                    }
                    plans.push(plan);
                }
            }

            if let Some(t) = g.tasks.get_mut(task_id) {
                t.active_mode = to_mode;
            }
            (
                from_mode,
                task.project.ceiling,
                task.run_ids,
                plans,
                warning,
            )
        };

        let _ = ceiling;
        let direction = SwitchDirection::between(from_mode, to_mode);

        self.emit_audit(ApprovalAuditEvent::ModeSwitched {
            audit_id: audit_id.clone(),
            task_id: task_id.to_string(),
            run_ids,
            from_mode,
            to_mode,
            direction,
            switched_by: switched_by.to_string(),
            reason: reason.to_string(),
            active_warning: active_warning.clone(),
            recorded_at: Utc::now(),
        });

        let _ = self.switch_tx.send(ApprovalSwitchBroadcast {
            task_id: task_id.to_string(),
            from_mode,
            to_mode,
            direction,
            run_plans: run_plans.clone(),
        });

        Ok(ModeSwitchOutcome {
            audit_id,
            task_id: task_id.to_string(),
            from_mode,
            to_mode,
            direction,
            active_warning,
            run_plans,
        })
    }

    /// Marks that a non-hosted CLI run completed its interrupt+restart+recover cycle for tightening
    /// (06 §13.3 item 2), updating its native policy and recording an audit event.
    pub fn mark_runtime_restart_recovered(
        &self,
        run_id: &str,
        new_hosted_callback_active: bool,
        new_native_policy: impl Into<String>,
        detail: impl Into<String>,
    ) -> Result<(), ApprovalError> {
        let (task_id, target_mode) = {
            let mut g = self
                .inner
                .write()
                .map_err(|_| ApprovalError::StatePoisoned)?;
            let run = g
                .runs
                .get_mut(run_id)
                .ok_or_else(|| ApprovalError::RunNotFound(run_id.to_string()))?;
            run.hosted_callback_active = new_hosted_callback_active;
            run.native_policy = new_native_policy.into();
            run.restart_required_before_next_action = false;
            (run.task_id.clone(), run.effective_run_mode)
        };

        self.emit_audit(ApprovalAuditEvent::RuntimeRestartApplied {
            audit_id: format!("aud-{}", Uuid::new_v4().simple()),
            task_id,
            run_id: run_id.to_string(),
            target_mode,
            recovered: true,
            detail: detail.into(),
            recorded_at: Utc::now(),
        });
        Ok(())
    }

    /// Evaluates an action for `run_id` against the task's current approval mode, project policy,
    /// effective capabilities, and 06 §13.2 invariant always-confirm list.
    pub fn evaluate_run_action(
        &self,
        run_id: &str,
        action: &ApprovalAction,
    ) -> Result<ApprovalEvaluation, ApprovalError> {
        let (task_id, eval) = {
            let g = self
                .inner
                .read()
                .map_err(|_| ApprovalError::StatePoisoned)?;
            let run = g
                .runs
                .get(run_id)
                .ok_or_else(|| ApprovalError::RunNotFound(run_id.to_string()))?;
            let task = g
                .tasks
                .get(&run.task_id)
                .ok_or_else(|| ApprovalError::TaskNotFound(run.task_id.clone()))?;
            if run.restart_required_before_next_action {
                return Err(ApprovalError::RuntimeTightenRestartFailed {
                    run_id: run_id.to_string(),
                    reason:
                        "stricter mode switch requires CLI restart and recovery before next action"
                            .to_string(),
                });
            }
            let guards = g.run_guards.get(run_id).cloned().unwrap_or_default();
            let eval = evaluate_action_with_guards(
                run.effective_run_mode,
                &task.project,
                &run.capability,
                &guards,
                action,
            );
            (run.task_id.clone(), eval)
        };

        self.emit_audit(ApprovalAuditEvent::ActionEvaluated {
            audit_id: format!("aud-{}", Uuid::new_v4().simple()),
            task_id,
            run_id: run_id.to_string(),
            mode: eval.mode,
            action_label: action.action_label(),
            decision: eval.decision,
            always_confirm_reason: eval.always_confirm_reason.clone(),
            unsandboxed_shell_warning: eval.unsandboxed_shell_warning.clone(),
            reason: eval.reason.clone(),
            recorded_at: Utc::now(),
        });

        Ok(eval)
    }

    /// Creates a pending single-use human confirmation request bound to `(run_id, action)`.
    pub fn request_human_confirmation(
        &self,
        run_id: &str,
        action: &ApprovalAction,
        eval: &ApprovalEvaluation,
    ) -> Result<PendingHumanConfirmation, ApprovalError> {
        let confirmation_id = format!("conf-{}", Uuid::new_v4().simple());
        let mut g = self
            .inner
            .write()
            .map_err(|_| ApprovalError::StatePoisoned)?;
        let run = g
            .runs
            .get(run_id)
            .ok_or_else(|| ApprovalError::RunNotFound(run_id.to_string()))?;
        let pending = PendingHumanConfirmation {
            confirmation_id: confirmation_id.clone(),
            task_id: run.task_id.clone(),
            run_id: run_id.to_string(),
            action_label: action.action_label(),
            action_fingerprint: action.fingerprint(),
            reason: eval.reason.clone(),
            always_confirm_reason: eval.always_confirm_reason.clone(),
            unsandboxed_shell_warning: eval.unsandboxed_shell_warning.clone(),
            created_at: Utc::now(),
        };
        g.confirmations.insert(
            confirmation_id,
            StoredHumanConfirmation {
                pending: pending.clone(),
                granted: None,
                consumed: false,
            },
        );
        Ok(pending)
    }

    /// Records the human user's single-use approval or denial for a pending confirmation.
    pub fn grant_human_confirmation(
        &self,
        confirmation: HumanActionConfirmation,
    ) -> Result<(), ApprovalError> {
        let task_id = {
            let mut g = self
                .inner
                .write()
                .map_err(|_| ApprovalError::StatePoisoned)?;
            let stored = g
                .confirmations
                .get_mut(&confirmation.confirmation_id)
                .ok_or_else(|| {
                    ApprovalError::InvalidConfirmation(format!(
                        "unknown confirmation_id '{}'",
                        confirmation.confirmation_id
                    ))
                })?;
            if stored.consumed {
                return Err(ApprovalError::InvalidConfirmation(format!(
                    "confirmation '{}' already consumed",
                    confirmation.confirmation_id
                )));
            }
            if stored.pending.run_id != confirmation.run_id {
                return Err(ApprovalError::InvalidConfirmation(
                    "confirmation run_id mismatch".to_string(),
                ));
            }
            if stored.pending.action_fingerprint != confirmation.action_fingerprint {
                return Err(ApprovalError::InvalidConfirmation(
                    "confirmation action_fingerprint mismatch (parameter tampering blocked)"
                        .to_string(),
                ));
            }
            let tid = stored.pending.task_id.clone();
            stored.granted = Some(confirmation.clone());
            tid
        };

        self.emit_audit(ApprovalAuditEvent::HumanConfirmationGranted {
            audit_id: format!("aud-{}", Uuid::new_v4().simple()),
            task_id,
            run_id: confirmation.run_id,
            confirmation_id: confirmation.confirmation_id,
            approved_by: confirmation.approved_by,
            approved: confirmation.approved,
            recorded_at: Utc::now(),
        });
        Ok(())
    }

    /// Atomically verifies and consumes a single-use human confirmation for `(run_id, action)`.
    pub fn consume_human_confirmation(
        &self,
        run_id: &str,
        confirmation_id: &str,
        action: &ApprovalAction,
    ) -> Result<String, ApprovalError> {
        let fp = action.fingerprint();
        let (task_id, action_label, approved_by) = {
            let mut g = self
                .inner
                .write()
                .map_err(|_| ApprovalError::StatePoisoned)?;
            let stored = g.confirmations.get_mut(confirmation_id).ok_or_else(|| {
                ApprovalError::InvalidConfirmation(format!(
                    "unknown confirmation_id '{confirmation_id}'"
                ))
            })?;
            if stored.consumed {
                return Err(ApprovalError::InvalidConfirmation(format!(
                    "confirmation '{confirmation_id}' already consumed (replay rejected)"
                )));
            }
            if stored.pending.run_id != run_id {
                return Err(ApprovalError::InvalidConfirmation(
                    "cross-run confirmation rejected".to_string(),
                ));
            }
            if stored.pending.action_fingerprint != fp {
                return Err(ApprovalError::InvalidConfirmation(
                    "action parameters do not match confirmed action".to_string(),
                ));
            }
            let grant = stored.granted.as_ref().ok_or_else(|| {
                ApprovalError::InvalidConfirmation(format!(
                    "confirmation '{confirmation_id}' has not been granted by human"
                ))
            })?;
            if !grant.approved {
                return Err(ApprovalError::CapabilityDenied(format!(
                    "human denied confirmation '{confirmation_id}'"
                )));
            }
            stored.consumed = true;
            (
                stored.pending.task_id.clone(),
                stored.pending.action_label.clone(),
                grant.approved_by.clone(),
            )
        };

        self.emit_audit(ApprovalAuditEvent::HumanConfirmationConsumed {
            audit_id: format!("aud-{}", Uuid::new_v4().simple()),
            task_id,
            run_id: run_id.to_string(),
            confirmation_id: confirmation_id.to_string(),
            action_label,
            recorded_at: Utc::now(),
        });
        Ok(approved_by)
    }

    /// Evaluates an action AND enforces human confirmation if required (single-use consumption).
    /// Returns `Ok(ApprovalEvaluation)` if auto-approved or confirmed, or an error if denied or
    /// confirmation is missing/invalid.
    pub fn authorize_or_require_confirmation(
        &self,
        run_id: &str,
        action: &ApprovalAction,
        confirmation_id: Option<&str>,
    ) -> Result<ApprovalEvaluation, ApprovalError> {
        let eval = self.evaluate_run_action(run_id, action)?;
        match eval.decision {
            ApprovalDecisionKind::AutoApprove => Ok(eval),
            ApprovalDecisionKind::Deny => Err(ApprovalError::CapabilityDenied(eval.reason)),
            ApprovalDecisionKind::RequireHumanConfirmation => {
                if let Some(cid) = confirmation_id {
                    self.consume_human_confirmation(run_id, cid, action)?;
                    Ok(eval)
                } else {
                    let pending = self.request_human_confirmation(run_id, action, &eval)?;
                    Err(ApprovalError::HumanConfirmationRequired {
                        confirmation_id: pending.confirmation_id,
                        reason: eval.reason,
                    })
                }
            }
        }
    }

    pub fn audit_events(&self) -> Vec<ApprovalAuditEvent> {
        self.inner
            .read()
            .map(|g| g.audit_events.clone())
            .unwrap_or_default()
    }

    pub fn audit_events_for_task(&self, task_id: &str) -> Vec<ApprovalAuditEvent> {
        self.audit_events()
            .into_iter()
            .filter(|ev| ev.task_id() == task_id)
            .collect()
    }

    pub fn audit_events_for_run(&self, run_id: &str) -> Vec<ApprovalAuditEvent> {
        self.audit_events()
            .into_iter()
            .filter(|ev| ev.run_id() == Some(run_id))
            .collect()
    }
}
