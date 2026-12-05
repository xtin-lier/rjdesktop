//! TaskCoordinator state machine, persistent task/run lifecycle, and crash recovery.

pub mod recovery;
pub mod state;

pub use recovery::{
    recover_on_startup, ConservativeProbe, ProbeOutcome, ProcessAndExternalProbe, RecoveryReport,
};
pub use state::TaskState;

use chrono::Utc;
use rj_approval::{ApprovalAuditEvent, ApprovalAuditSink, ApprovalService};
use rj_journal::{
    Journal, JournalError, NewJournalEntry, RunRecord, SqliteFileJournalStore, TaskRecord,
    WriteLockRecord,
};
use serde_json::json;
use std::str::FromStr;
use std::sync::Arc;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum CoordinatorError {
    #[error("invalid state transition from {from:?} to {to:?}")]
    InvalidTransition { from: TaskState, to: TaskState },
    #[error("task {0} is in outcome_unknown state and requires explicit resolution")]
    OutcomeUnknownRequiresResolution(String),
    #[error(
        "invalid resolution target state {0:?}; must be terminal (succeeded/failed/cancelled)"
    )]
    InvalidResolutionState(TaskState),
    #[error("task not found: {0}")]
    TaskNotFound(String),
    #[error("corrupted persisted state: {reason}")]
    CorruptedState { reason: String },
    #[error("journal error: {0}")]
    Journal(#[from] JournalError),
}

pub trait TaskCoordinator: Send + Sync {
    fn current_state(&self, task_id: &str) -> Result<Option<TaskState>, CoordinatorError>;
}

/// Persistent coordinator backed by `SqliteFileJournalStore`.
pub struct PersistentCoordinator {
    store: Arc<SqliteFileJournalStore>,
}

impl PersistentCoordinator {
    pub fn new(store: Arc<SqliteFileJournalStore>) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &SqliteFileJournalStore {
        &self.store
    }

    pub fn create_task(
        &self,
        task_id: &str,
        project_id: &str,
        account_id: &str,
        title: &str,
        mode: &str,
    ) -> Result<TaskRecord, CoordinatorError> {
        let now = Utc::now().to_rfc3339();
        let task = TaskRecord {
            task_id: task_id.to_string(),
            project_id: project_id.to_string(),
            account_id: account_id.to_string(),
            title: title.to_string(),
            mode: mode.to_string(),
            state: TaskState::Draft.as_str().to_string(),
            active_run_id: None,
            write_lock_owner: None,
            created_at: now.clone(),
            updated_at: now,
        };
        self.store.upsert_task(&task)?;
        self.store.append(NewJournalEntry {
            task_id: task.task_id.clone(),
            run_id: None,
            kind: "task_created".into(),
            payload: json!({
                "project_id": project_id,
                "mode": mode,
                "title": title,
                "state": TaskState::Draft.as_str(),
            }),
        })?;
        Ok(task)
    }

    pub fn transition_task(
        &self,
        task_id: &str,
        to: TaskState,
        reason: Option<&str>,
    ) -> Result<TaskRecord, CoordinatorError> {
        let mut task = self
            .store
            .get_task(task_id)?
            .ok_or_else(|| CoordinatorError::TaskNotFound(task_id.to_string()))?;
        let from = TaskState::from_str(&task.state)
            .map_err(|reason| CoordinatorError::CorruptedState { reason })?;

        if from == TaskState::OutcomeUnknown {
            return Err(CoordinatorError::OutcomeUnknownRequiresResolution(
                task_id.to_string(),
            ));
        }

        if !from.can_transition(to) {
            return Err(CoordinatorError::InvalidTransition { from, to });
        }

        let now = Utc::now().to_rfc3339();
        task.state = to.as_str().to_string();
        task.updated_at = now;
        if to.is_terminal() {
            task.active_run_id = None;
            task.write_lock_owner = None;
            self.store.release_write_locks_for_task(task_id)?;
        }

        self.store.upsert_task(&task)?;
        self.store.append(NewJournalEntry {
            task_id: task.task_id.clone(),
            run_id: task.active_run_id.clone(),
            kind: "task_state_changed".into(),
            payload: json!({
                "from": from.as_str(),
                "to": to.as_str(),
                "reason": reason,
            }),
        })?;
        Ok(task)
    }

    /// Start a new Run for a `Ready` (or `WaitingUser` / `WaitingDependency` / `Reviewing`) task,
    /// acquiring a persistent write lock for the task's resource scope.
    pub fn start_run(
        &self,
        task_id: &str,
        resource_key: &str,
        pid: Option<u32>,
        has_external_side_effects: bool,
    ) -> Result<(TaskRecord, RunRecord), CoordinatorError> {
        self.start_run_with_id(task_id, None, resource_key, pid, has_external_side_effects)
    }

    /// Start a new Run with an optional caller-supplied `run_id` (e.g. from `/desktop/v1/runs/authorize`).
    pub fn start_run_with_id(
        &self,
        task_id: &str,
        run_id_override: Option<&str>,
        resource_key: &str,
        pid: Option<u32>,
        has_external_side_effects: bool,
    ) -> Result<(TaskRecord, RunRecord), CoordinatorError> {
        let mut task = self
            .store
            .get_task(task_id)?
            .ok_or_else(|| CoordinatorError::TaskNotFound(task_id.to_string()))?;
        let from = TaskState::from_str(&task.state)
            .map_err(|reason| CoordinatorError::CorruptedState { reason })?;

        if !from.can_transition(TaskState::Running) {
            return Err(CoordinatorError::InvalidTransition {
                from,
                to: TaskState::Running,
            });
        }

        let now = Utc::now().to_rfc3339();
        let run_id = run_id_override
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("run-{}", Uuid::new_v4()));

        self.store
            .acquire_or_transfer_write_lock(&WriteLockRecord {
                resource_key: resource_key.to_string(),
                task_id: task.task_id.clone(),
                run_id: Some(run_id.clone()),
                reason: "active_run".into(),
                acquired_at: now.clone(),
            })?;

        let run = RunRecord {
            run_id: run_id.clone(),
            task_id: task.task_id.clone(),
            state: TaskState::Running.as_str().to_string(),
            stop_reason: None,
            outcome_unknown_reason: None,
            pid,
            process_start_time: None,
            has_external_side_effects,
            started_at: now.clone(),
            ended_at: None,
            updated_at: now.clone(),
        };
        self.store.upsert_run(&run)?;

        task.state = TaskState::Running.as_str().to_string();
        task.active_run_id = Some(run_id.clone());
        task.write_lock_owner = Some(task.task_id.clone());
        task.updated_at = now;
        self.store.upsert_task(&task)?;

        self.store.append(NewJournalEntry {
            task_id: task.task_id.clone(),
            run_id: Some(run_id),
            kind: "run_started".into(),
            payload: json!({
                "resource_key": resource_key,
                "pid": pid,
                "has_external_side_effects": has_external_side_effects,
            }),
        })?;

        Ok((task, run))
    }

    /// Pause a running task (`Running` -> `WaitingUser`), preserving its pause context.
    pub fn pause_task(&self, task_id: &str, reason: &str) -> Result<TaskRecord, CoordinatorError> {
        let task = self.transition_task(task_id, TaskState::WaitingUser, Some(reason))?;
        self.store.append(NewJournalEntry {
            task_id: task.task_id.clone(),
            run_id: task.active_run_id.clone(),
            kind: "task_paused".into(),
            payload: json!({ "reason": reason }),
        })?;
        Ok(task)
    }

    /// Stop a task explicitly (01 §4: pause and stop are handled separately).
    /// If process exit or external side-effect outcome cannot be confirmed, transitions to
    /// `OutcomeUnknown` and retains the write lock.
    pub fn stop_task(
        &self,
        task_id: &str,
        confirmed_stopped: bool,
        reason: &str,
    ) -> Result<TaskRecord, CoordinatorError> {
        let mut task = self
            .store
            .get_task(task_id)?
            .ok_or_else(|| CoordinatorError::TaskNotFound(task_id.to_string()))?;
        let from = TaskState::from_str(&task.state)
            .map_err(|reason| CoordinatorError::CorruptedState { reason })?;

        let target = if confirmed_stopped {
            TaskState::Cancelled
        } else {
            TaskState::OutcomeUnknown
        };

        if !from.can_transition(target) {
            return Err(CoordinatorError::InvalidTransition { from, to: target });
        }

        let now = Utc::now().to_rfc3339();
        if let Some(run_id) = &task.active_run_id {
            if let Some(mut run) = self.store.get_run(run_id)? {
                run.state = target.as_str().to_string();
                run.stop_reason = Some(reason.to_string());
                if !confirmed_stopped {
                    run.outcome_unknown_reason = Some(reason.to_string());
                } else {
                    run.ended_at = Some(now.clone());
                }
                run.updated_at = now.clone();
                self.store.upsert_run(&run)?;
            }
        }

        task.state = target.as_str().to_string();
        task.updated_at = now.clone();
        if confirmed_stopped {
            task.active_run_id = None;
            task.write_lock_owner = None;
            self.store.release_write_locks_for_task(task_id)?;
        } else {
            task.write_lock_owner = Some(task.task_id.clone());
            if self.store.list_write_locks_for_task(task_id)?.is_empty() {
                self.store.acquire_write_lock(&WriteLockRecord {
                    resource_key: format!("task:{task_id}"),
                    task_id: task.task_id.clone(),
                    run_id: task.active_run_id.clone(),
                    reason: reason.to_string(),
                    acquired_at: now,
                })?;
            }
        }

        self.store.upsert_task(&task)?;
        self.store.append(NewJournalEntry {
            task_id: task.task_id.clone(),
            run_id: task.active_run_id.clone(),
            kind: if confirmed_stopped {
                "task_stopped_cancelled".into()
            } else {
                "task_stop_outcome_unknown".into()
            },
            payload: json!({
                "confirmed_stopped": confirmed_stopped,
                "reason": reason,
            }),
        })?;

        Ok(task)
    }

    /// Explicitly resolve an `OutcomeUnknown` task after human/external verification,
    /// releasing its write locks.
    pub fn resolve_outcome_unknown(
        &self,
        task_id: &str,
        resolution: TaskState,
        reason: &str,
    ) -> Result<TaskRecord, CoordinatorError> {
        if !resolution.is_terminal() {
            return Err(CoordinatorError::InvalidResolutionState(resolution));
        }
        let mut task = self
            .store
            .get_task(task_id)?
            .ok_or_else(|| CoordinatorError::TaskNotFound(task_id.to_string()))?;
        let from = TaskState::from_str(&task.state)
            .map_err(|reason| CoordinatorError::CorruptedState { reason })?;
        if from != TaskState::OutcomeUnknown {
            return Err(CoordinatorError::InvalidTransition {
                from,
                to: resolution,
            });
        }

        let now = Utc::now().to_rfc3339();
        if let Some(run_id) = &task.active_run_id {
            if let Some(mut run) = self.store.get_run(run_id)? {
                run.state = resolution.as_str().to_string();
                run.ended_at = Some(now.clone());
                run.updated_at = now.clone();
                self.store.upsert_run(&run)?;
            }
        }

        task.state = resolution.as_str().to_string();
        task.active_run_id = None;
        task.write_lock_owner = None;
        task.updated_at = now;
        self.store.upsert_task(&task)?;
        self.store.release_write_locks_for_task(task_id)?;

        self.store.append(NewJournalEntry {
            task_id: task.task_id.clone(),
            run_id: None,
            kind: "outcome_unknown_resolved".into(),
            payload: json!({
                "resolution": resolution.as_str(),
                "reason": reason,
            }),
        })?;

        Ok(task)
    }

    /// Manually releases a task's write lock after an unconfirmed stop while explicitly
    /// preserving `outcome_unknown` state and auditing "停止未确认（已手动释放）" (01 §8).
    pub fn manual_release_write_lock(
        &self,
        task_id: &str,
        released_by: &str,
        reason: &str,
    ) -> Result<TaskRecord, CoordinatorError> {
        let mut task = self
            .store
            .get_task(task_id)?
            .ok_or_else(|| CoordinatorError::TaskNotFound(task_id.to_string()))?;
        let from = TaskState::from_str(&task.state)
            .map_err(|reason| CoordinatorError::CorruptedState { reason })?;
        if from != TaskState::OutcomeUnknown {
            return Err(CoordinatorError::InvalidTransition {
                from,
                to: TaskState::OutcomeUnknown,
            });
        }

        let now = Utc::now().to_rfc3339();
        task.write_lock_owner = None;
        task.updated_at = now;
        self.store.upsert_task(&task)?;
        self.store.release_write_locks_for_task(task_id)?;

        self.store.append(NewJournalEntry {
            task_id: task.task_id.clone(),
            run_id: task.active_run_id.clone(),
            kind: "write_lock_manually_released".into(),
            payload: json!({
                "released_by": released_by,
                "reason": reason,
                "stop_status": "停止未确认（已手动释放）",
                "state_preserved": "outcome_unknown",
            }),
        })?;

        Ok(task)
    }

    /// Attaches this coordinator as an `ApprovalAuditSink` on `ApprovalService` so every
    /// approval mode switch and human confirmation event is persisted in the task journal (06 §13.2).
    pub fn attach_approval_service(self: &Arc<Self>, approval: &ApprovalService) {
        approval.add_audit_sink(Arc::clone(self) as Arc<dyn ApprovalAuditSink>);
    }
}

impl ApprovalAuditSink for PersistentCoordinator {
    fn on_audit_event(&self, event: &ApprovalAuditEvent) {
        let (task_id, run_id, kind, payload) = match event {
            ApprovalAuditEvent::ModeSwitched {
                audit_id,
                task_id,
                run_ids,
                from_mode,
                to_mode,
                direction,
                switched_by,
                reason,
                active_warning,
                ..
            } => (
                task_id.as_str(),
                None,
                "approval_mode_switched",
                json!({
                    "audit_id": audit_id,
                    "run_ids": run_ids,
                    "from_mode": from_mode.as_str(),
                    "to_mode": to_mode.as_str(),
                    "direction": direction,
                    "switched_by": switched_by,
                    "reason": reason,
                    "active_warning": active_warning,
                }),
            ),
            ApprovalAuditEvent::ModeSwitchRejected {
                audit_id,
                task_id,
                requested_mode,
                ceiling,
                switched_by,
                reason,
                ..
            } => (
                task_id.as_str(),
                None,
                "approval_mode_switch_rejected",
                json!({
                    "audit_id": audit_id,
                    "requested_mode": requested_mode.as_str(),
                    "ceiling": ceiling.as_str(),
                    "switched_by": switched_by,
                    "reason": reason,
                }),
            ),
            ApprovalAuditEvent::HumanConfirmationGranted {
                audit_id,
                task_id,
                run_id,
                confirmation_id,
                approved_by,
                approved,
                ..
            } => (
                task_id.as_str(),
                Some(run_id.as_str()),
                "approval_human_confirmation_granted",
                json!({
                    "audit_id": audit_id,
                    "confirmation_id": confirmation_id,
                    "approved_by": approved_by,
                    "approved": approved,
                }),
            ),
            ApprovalAuditEvent::HumanConfirmationConsumed {
                audit_id,
                task_id,
                run_id,
                confirmation_id,
                action_label,
                ..
            } => (
                task_id.as_str(),
                Some(run_id.as_str()),
                "approval_human_confirmation_consumed",
                json!({
                    "audit_id": audit_id,
                    "confirmation_id": confirmation_id,
                    "action_label": action_label,
                }),
            ),
            ApprovalAuditEvent::RuntimeRestartApplied {
                audit_id,
                task_id,
                run_id,
                target_mode,
                recovered,
                detail,
                ..
            } => (
                task_id.as_str(),
                Some(run_id.as_str()),
                "approval_runtime_restart_applied",
                json!({
                    "audit_id": audit_id,
                    "target_mode": target_mode.as_str(),
                    "recovered": recovered,
                    "detail": detail,
                }),
            ),
            _ => return,
        };

        // Persist to task journal if the task exists in SQLite store.
        if let Ok(Some(_)) = self.store.get_task(task_id) {
            let _ = self.store.append(NewJournalEntry {
                task_id: task_id.to_string(),
                run_id: run_id.map(str::to_string),
                kind: kind.to_string(),
                payload,
            });
        }
    }
}

impl TaskCoordinator for PersistentCoordinator {
    fn current_state(&self, task_id: &str) -> Result<Option<TaskState>, CoordinatorError> {
        let Some(task) = self.store.get_task(task_id)? else {
            return Ok(None);
        };
        let state = TaskState::from_str(&task.state)
            .map_err(|reason| CoordinatorError::CorruptedState { reason })?;
        Ok(Some(state))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use tempfile::TempDir;

    struct FixedProbe(ProbeOutcome);

    impl ProcessAndExternalProbe for FixedProbe {
        fn probe_run(&self, _task: &TaskRecord, _run: Option<&RunRecord>) -> ProbeOutcome {
            self.0.clone()
        }
    }

    #[test]
    fn state_machine_enforces_valid_transitions_and_blocks_terminal() {
        assert!(TaskState::Draft.can_transition(TaskState::Ready));
        assert!(TaskState::Ready.can_transition(TaskState::Running));
        assert!(TaskState::Running.can_transition(TaskState::WaitingUser));
        assert!(TaskState::Running.can_transition(TaskState::WaitingDependency));
        assert!(TaskState::Running.can_transition(TaskState::Reviewing));
        assert!(TaskState::Running.can_transition(TaskState::OutcomeUnknown));
        assert!(TaskState::Reviewing.can_transition(TaskState::Succeeded));

        assert!(!TaskState::Draft.can_transition(TaskState::Succeeded));
        assert!(!TaskState::Succeeded.can_transition(TaskState::Running));
        assert!(!TaskState::Failed.can_transition(TaskState::Ready));
        assert!(!TaskState::Cancelled.can_transition(TaskState::Running));
        assert!(!TaskState::OutcomeUnknown.can_transition(TaskState::Running));
        assert!(!TaskState::OutcomeUnknown.can_transition(TaskState::Succeeded));
    }

    #[test]
    fn pause_and_unconfirmed_stop_behave_distinctly() {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(SqliteFileJournalStore::open(dir.path()).unwrap());
        let coord = PersistentCoordinator::new(store.clone());

        coord
            .create_task("t-pause", "proj-1", "acc-1", "Pause Test", "research")
            .unwrap();
        coord
            .transition_task("t-pause", TaskState::Ready, None)
            .unwrap();
        coord
            .start_run("t-pause", "repo:proj-1", Some(111), false)
            .unwrap();

        let paused = coord.pause_task("t-pause", "user_requested_pause").unwrap();
        assert_eq!(paused.state, "waiting_user");

        coord
            .create_task("t-stop-unk", "proj-1", "acc-1", "Stop Unknown", "dev")
            .unwrap();
        coord
            .transition_task("t-stop-unk", TaskState::Ready, None)
            .unwrap();
        coord
            .start_run("t-stop-unk", "repo:proj-1-dev", Some(222), true)
            .unwrap();

        let stopped = coord
            .stop_task("t-stop-unk", false, "orphan process could not be verified")
            .unwrap();
        assert_eq!(stopped.state, "outcome_unknown");
        assert!(!store
            .list_write_locks_for_task("t-stop-unk")
            .unwrap()
            .is_empty());

        let err = coord
            .transition_task("t-stop-unk", TaskState::Running, None)
            .unwrap_err();
        assert!(matches!(
            err,
            CoordinatorError::OutcomeUnknownRequiresResolution(_)
        ));
    }

    #[test]
    fn crash_recovery_retains_outcome_unknown_and_write_locks_across_restarts() {
        let dir = TempDir::new().unwrap();

        // Simulate session 1 crashing while t-running is active and t-unknown is already unknown.
        {
            let store = Arc::new(SqliteFileJournalStore::open(dir.path()).unwrap());
            let coord = PersistentCoordinator::new(store.clone());

            coord
                .create_task("t-running", "proj-1", "acc-1", "In Flight", "ops")
                .unwrap();
            coord
                .transition_task("t-running", TaskState::Ready, None)
                .unwrap();
            coord
                .start_run("t-running", "deploy:prod", Some(9999), true)
                .unwrap();

            coord
                .create_task("t-done", "proj-1", "acc-1", "Already Done", "research")
                .unwrap();
            coord
                .transition_task("t-done", TaskState::Ready, None)
                .unwrap();
            coord
                .transition_task("t-done", TaskState::Running, None)
                .unwrap();
            coord
                .transition_task("t-done", TaskState::Succeeded, None)
                .unwrap();
        }

        // Restart 1: Conservative probe cannot confirm external side effects -> marks outcome_unknown & keeps lock.
        {
            let store = SqliteFileJournalStore::open(dir.path()).unwrap();
            let report = recover_on_startup(&store, &ConservativeProbe).unwrap();
            assert_eq!(report.marked_outcome_unknown, vec!["t-running"]);
            assert_eq!(report.retained_write_locks.len(), 1);
            assert_eq!(report.retained_write_locks[0].task_id, "t-running");
            assert_eq!(
                store.get_task("t-running").unwrap().unwrap().state,
                "outcome_unknown"
            );
        }

        // Restart 2: Even on another restart, `outcome_unknown` and its write lock are retained.
        {
            let store = SqliteFileJournalStore::open(dir.path()).unwrap();
            let report = recover_on_startup(
                &store,
                &FixedProbe(ProbeOutcome::ExitedConfirmed { succeeded: true }),
            )
            .unwrap();
            assert_eq!(report.retained_outcome_unknown, vec!["t-running"]);
            assert!(report.reconciled_tasks.is_empty());
            assert_eq!(report.retained_write_locks.len(), 1);
            assert_eq!(
                store.get_task("t-running").unwrap().unwrap().state,
                "outcome_unknown"
            );
        }

        // Explicit human/external resolution clears outcome_unknown and releases the write lock.
        {
            let store = Arc::new(SqliteFileJournalStore::open(dir.path()).unwrap());
            let coord = PersistentCoordinator::new(store.clone());
            let resolved = coord
                .resolve_outcome_unknown(
                    "t-running",
                    TaskState::Failed,
                    "operator confirmed not deployed",
                )
                .unwrap();
            assert_eq!(resolved.state, "failed");
            assert!(store
                .list_write_locks_for_task("t-running")
                .unwrap()
                .is_empty());
        }
    }

    #[test]
    fn crash_recovery_detects_corrupted_file_journal_and_marks_outcome_unknown() {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(SqliteFileJournalStore::open(dir.path()).unwrap());
        let coord = PersistentCoordinator::new(store.clone());

        coord
            .create_task("t-bad-log", "proj-1", "acc-1", "Corrupt Log", "research")
            .unwrap();
        coord
            .transition_task("t-bad-log", TaskState::Ready, None)
            .unwrap();

        let path = store.journal_file_path("t-bad-log").unwrap();
        let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(f, "{{\"broken_tail\":").unwrap();

        let report = recover_on_startup(&store, &ConservativeProbe).unwrap();
        assert_eq!(report.marked_outcome_unknown, vec!["t-bad-log"]);
        assert_eq!(report.retained_write_locks.len(), 1);
        assert_eq!(
            store.get_task("t-bad-log").unwrap().unwrap().state,
            "outcome_unknown"
        );
    }

    #[test]
    fn approval_mode_switches_persist_into_task_journal() {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(SqliteFileJournalStore::open(dir.path()).unwrap());
        let coord = Arc::new(PersistentCoordinator::new(store.clone()));
        coord
            .create_task("t-appr", "proj-1", "acc-1", "Approval Audit", "dev")
            .unwrap();

        let svc = ApprovalService::new();
        coord.attach_approval_service(&svc);
        let policy = rj_approval::ProjectApprovalPolicy {
            project_id: "proj-1".into(),
            ceiling: rj_approval::ApprovalMode::FullAccess,
            default_mode: rj_approval::ApprovalMode::Auto,
            allow_unsandboxed_shell_auto_approve: false,
            ..Default::default()
        };
        svc.register_task(
            "t-appr",
            policy,
            Some(rj_approval::ApprovalMode::Auto),
            "dev",
        )
        .unwrap();
        svc.switch_task_mode(
            "t-appr",
            rj_approval::ApprovalMode::Manual,
            "alice",
            "user tightened",
        )
        .unwrap();

        let entries = store.read_task_journal("t-appr").unwrap();
        let sw = entries
            .iter()
            .find(|e| e.kind == "approval_mode_switched")
            .expect("approval_mode_switched entry must be written to task journal");
        assert_eq!(sw.payload["from_mode"].as_str(), Some("auto"));
        assert_eq!(sw.payload["to_mode"].as_str(), Some("manual"));
        assert_eq!(sw.payload["switched_by"].as_str(), Some("alice"));
    }

    #[test]
    fn manual_release_write_lock_releases_lock_but_preserves_outcome_unknown() {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(SqliteFileJournalStore::open(dir.path()).unwrap());
        let coord = PersistentCoordinator::new(store.clone());

        coord
            .create_task("t-manual-rel", "proj-1", "acc-1", "Ops Stop", "ops")
            .unwrap();
        coord
            .transition_task("t-manual-rel", TaskState::Ready, None)
            .unwrap();
        coord
            .start_run("t-manual-rel", "deploy:prod", Some(333), true)
            .unwrap();
        let stopped = coord
            .stop_task("t-manual-rel", false, "deploy timeout")
            .unwrap();
        assert_eq!(stopped.state, "outcome_unknown");
        assert!(!store
            .list_write_locks_for_task("t-manual-rel")
            .unwrap()
            .is_empty());

        let released = coord
            .manual_release_write_lock("t-manual-rel", "acc-ops", "operator reviewed logs")
            .unwrap();
        assert_eq!(released.state, "outcome_unknown");
        assert!(released.write_lock_owner.is_none());
        assert!(store
            .list_write_locks_for_task("t-manual-rel")
            .unwrap()
            .is_empty());
        let entries = store.read_task_journal("t-manual-rel").unwrap();
        let ev = entries
            .iter()
            .find(|e| e.kind == "write_lock_manually_released")
            .expect("audit entry must exist");
        assert_eq!(
            ev.payload["stop_status"].as_str(),
            Some("停止未确认（已手动释放）")
        );
    }
}
