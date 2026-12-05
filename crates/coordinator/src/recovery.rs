use crate::state::TaskState;
use crate::CoordinatorError;
use chrono::Utc;
use rj_journal::{
    Journal, NewJournalEntry, RunRecord, SqliteFileJournalStore, TaskRecord, WriteLockRecord,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::str::FromStr;

/// Result of probing a previously running process and its external side effects on startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Process is still alive (e.g., detached orphan); cannot safely assume completion.
    StillAlive,
    /// Process exited and external results were explicitly confirmed.
    ExitedConfirmed { succeeded: bool },
    /// Process exit or external side-effect outcome cannot be confirmed.
    Indeterminate { reason: String },
}

/// Abstracts OS process & external side-effect verification during startup recovery.
pub trait ProcessAndExternalProbe: Send + Sync {
    fn probe_run(&self, task: &TaskRecord, run: Option<&RunRecord>) -> ProbeOutcome;
}

/// Default conservative probe used when no runtime supervisor is attached yet.
#[derive(Debug, Default)]
pub struct ConservativeProbe;

impl ProcessAndExternalProbe for ConservativeProbe {
    fn probe_run(&self, _task: &TaskRecord, run: Option<&RunRecord>) -> ProbeOutcome {
        match run {
            Some(r) => ProbeOutcome::Indeterminate {
                reason: format!(
                    "startup recovery cannot verify run {} (pid={:?}, external_side_effects={})",
                    r.run_id, r.pid, r.has_external_side_effects
                ),
            },
            None => ProbeOutcome::Indeterminate {
                reason: "task was running without an active run record".into(),
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryReport {
    pub scanned_tasks: usize,
    pub reconciled_tasks: Vec<String>,
    pub marked_outcome_unknown: Vec<String>,
    pub retained_outcome_unknown: Vec<String>,
    pub retained_write_locks: Vec<WriteLockRecord>,
    pub warnings: Vec<String>,
}

/// Scan SQLite + file journals after an unexpected restart/crash (01 §4, 06 §15.4).
/// - Verifies per-task JSONL file journals for integrity.
/// - Preserves any existing `outcome_unknown` state and its write locks.
/// - Reconciles `running` / `reviewing` tasks via `ProcessAndExternalProbe`; if indeterminate
///   or still alive, transitions to `outcome_unknown` and retains a write lock.
pub fn recover_on_startup(
    store: &SqliteFileJournalStore,
    probe: &dyn ProcessAndExternalProbe,
) -> Result<RecoveryReport, CoordinatorError> {
    let tasks = store.list_all_tasks()?;
    let mut report = RecoveryReport {
        scanned_tasks: tasks.len(),
        reconciled_tasks: Vec::new(),
        marked_outcome_unknown: Vec::new(),
        retained_outcome_unknown: Vec::new(),
        retained_write_locks: Vec::new(),
        warnings: Vec::new(),
    };

    for mut task in tasks {
        let state = TaskState::from_str(&task.state)
            .map_err(|reason| CoordinatorError::CorruptedState { reason })?;

        let verify = store.verify_file_journal(&task.task_id)?;
        if !verify.valid && !state.is_terminal() {
            let reason = verify
                .corruption_reason
                .unwrap_or_else(|| "corrupted file journal".into());
            mark_task_outcome_unknown(
                store,
                &mut task,
                None,
                &reason,
                "crash_recovery_journal_corrupted",
            )?;
            report.marked_outcome_unknown.push(task.task_id.clone());
            report.warnings.push(format!(
                "task {} file journal corrupted ({}); marked outcome_unknown with write lock",
                task.task_id, reason
            ));
            continue;
        }

        if state == TaskState::OutcomeUnknown {
            ensure_write_lock_for_unknown(
                store,
                &task,
                "retained outcome_unknown across startup recovery",
            )?;
            store.append(NewJournalEntry {
                task_id: task.task_id.clone(),
                run_id: task.active_run_id.clone(),
                kind: "crash_recovery_retained_outcome_unknown".into(),
                payload: json!({ "state": "outcome_unknown" }),
            })?;
            report.retained_outcome_unknown.push(task.task_id.clone());
            continue;
        }

        if matches!(state, TaskState::Running | TaskState::Reviewing) {
            let active_run = match &task.active_run_id {
                Some(run_id) => store.get_run(run_id)?,
                None => None,
            };

            match probe.probe_run(&task, active_run.as_ref()) {
                ProbeOutcome::StillAlive => {
                    let reason =
                        "process still alive after restart; refusing automatic retry".to_string();
                    mark_task_outcome_unknown(
                        store,
                        &mut task,
                        active_run,
                        &reason,
                        "crash_recovery_marked_outcome_unknown",
                    )?;
                    report.marked_outcome_unknown.push(task.task_id.clone());
                    report
                        .warnings
                        .push(format!("task {}: {reason}", task.task_id));
                }
                ProbeOutcome::Indeterminate { reason } => {
                    mark_task_outcome_unknown(
                        store,
                        &mut task,
                        active_run,
                        &reason,
                        "crash_recovery_marked_outcome_unknown",
                    )?;
                    report.marked_outcome_unknown.push(task.task_id.clone());
                    report
                        .warnings
                        .push(format!("task {}: {reason}", task.task_id));
                }
                ProbeOutcome::ExitedConfirmed { succeeded } => {
                    let now = Utc::now().to_rfc3339();
                    let next_state = if succeeded {
                        TaskState::Succeeded
                    } else {
                        TaskState::Failed
                    };
                    if let Some(mut run) = active_run {
                        run.state = next_state.as_str().to_string();
                        run.ended_at = Some(now.clone());
                        run.updated_at = now.clone();
                        store.upsert_run(&run)?;
                    }
                    task.state = next_state.as_str().to_string();
                    task.active_run_id = None;
                    task.write_lock_owner = None;
                    task.updated_at = now;
                    store.upsert_task(&task)?;
                    store.release_write_locks_for_task(&task.task_id)?;
                    store.append(NewJournalEntry {
                        task_id: task.task_id.clone(),
                        run_id: None,
                        kind: "crash_recovery_reconciled".into(),
                        payload: json!({ "resolved_state": next_state.as_str() }),
                    })?;
                    report.reconciled_tasks.push(task.task_id.clone());
                }
            }
        }
    }

    report.retained_write_locks = store.list_all_write_locks()?;
    Ok(report)
}

fn mark_task_outcome_unknown(
    store: &SqliteFileJournalStore,
    task: &mut TaskRecord,
    active_run: Option<RunRecord>,
    reason: &str,
    journal_kind: &str,
) -> Result<(), CoordinatorError> {
    let now = Utc::now().to_rfc3339();
    if let Some(mut run) = active_run {
        run.state = TaskState::OutcomeUnknown.as_str().to_string();
        run.outcome_unknown_reason = Some(reason.to_string());
        run.updated_at = now.clone();
        store.upsert_run(&run)?;
    }

    task.state = TaskState::OutcomeUnknown.as_str().to_string();
    task.write_lock_owner = Some(task.task_id.clone());
    task.updated_at = now;
    store.upsert_task(task)?;

    ensure_write_lock_for_unknown(store, task, reason)?;

    store.append(NewJournalEntry {
        task_id: task.task_id.clone(),
        run_id: task.active_run_id.clone(),
        kind: journal_kind.into(),
        payload: json!({
            "state": "outcome_unknown",
            "reason": reason,
        }),
    })?;

    Ok(())
}

fn ensure_write_lock_for_unknown(
    store: &SqliteFileJournalStore,
    task: &TaskRecord,
    reason: &str,
) -> Result<(), CoordinatorError> {
    let existing = store.list_write_locks_for_task(&task.task_id)?;
    if existing.is_empty() {
        store.acquire_write_lock(&WriteLockRecord {
            resource_key: format!("task:{}", task.task_id),
            task_id: task.task_id.clone(),
            run_id: task.active_run_id.clone(),
            reason: reason.to_string(),
            acquired_at: Utc::now().to_rfc3339(),
        })?;
    }
    Ok(())
}
