use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use rj_coordinator::{ProbeOutcome, ProcessAndExternalProbe};
use rj_env_runtime::{LocalEnvRuntime, RunIsolationLayout, RunProcessProbe, RunProcessStatus};
use rj_journal::{
    NewJournalEntry, RunRecord, SqliteFileJournalStore, SupervisorRunStateRecord, TaskRecord,
    WriteLockRecord,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::SupervisorError;
use crate::process::{
    is_pid_alive, read_process_parent_pid, read_process_program, read_process_start_time,
    read_process_start_time_ticks, DisplayedProcess, MarkedProcessInfo, ProcessStopResult,
    SupervisedProcess,
};

static RUN_MARKER_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_run_marker(run_id: &str) -> String {
    let seq = RUN_MARKER_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{run_id}-{}-{nanos}-{seq}", std::process::id())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum StopOutcome {
    ExitedCleanly,
    Terminated,
    OutcomeUnknown,
    OutcomeUnknownManuallyReleased,
}

impl StopOutcome {
    pub fn is_confirmed(&self) -> bool {
        matches!(self, Self::ExitedCleanly | Self::Terminated)
    }

    pub fn is_unknown(&self) -> bool {
        matches!(
            self,
            Self::OutcomeUnknown | Self::OutcomeUnknownManuallyReleased
        )
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ExitedCleanly => "exited_cleanly",
            Self::Terminated => "terminated",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::OutcomeUnknownManuallyReleased => "outcome_unknown_manually_released",
        }
    }

    pub fn from_str_name(s: &str) -> Option<Self> {
        match s {
            "exited_cleanly" => Some(Self::ExitedCleanly),
            "terminated" => Some(Self::Terminated),
            "outcome_unknown" | "running" => Some(Self::OutcomeUnknown),
            "outcome_unknown_manually_released" => Some(Self::OutcomeUnknownManuallyReleased),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManualReleaseEvidence {
    pub displayed_processes: Vec<DisplayedProcess>,
    pub displayed_failure_reasons: Vec<String>,
    pub operator_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManualReleaseAudit {
    pub run_id: String,
    pub task_id: String,
    pub resource_key: String,
    pub evidence: ManualReleaseEvidence,
    pub stop_outcome: StopOutcome,
    pub released_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkedTerminateResult {
    Terminated {
        refreshed_list: Vec<MarkedProcessInfo>,
    },
    AlreadyExited {
        refreshed_list: Vec<MarkedProcessInfo>,
    },
    StartTimeMismatch {
        refreshed_list: Vec<MarkedProcessInfo>,
    },
    SignalFailed {
        errno: i32,
        refreshed_list: Vec<MarkedProcessInfo>,
    },
    Unconfirmed {
        reason: String,
        refreshed_list: Vec<MarkedProcessInfo>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HomeCleanupStatus {
    Cleaned,
    Deferred { reason: String },
}

pub type ChildStdioHandles = (Option<ChildStdin>, Option<ChildStdout>, Option<ChildStderr>);

pub trait RunSupervisor: Send + Sync {
    fn stop_run(&self, run_id: &str) -> Result<StopOutcome, SupervisorError>;
}

struct SupervisedRunEntry {
    task_id: String,
    resource_key: String,
    /// `Some(key)` only if `LocalRunSupervisor` itself newly inserted that `write_locks` row
    /// (i.e. not pre-acquired by `PersistentCoordinator`). Only supervisor-acquired locks are
    /// released by supervisor on confirmed stop / spawn rollback (P1-12).
    supervisor_acquired_lock_key: Option<String>,
    process: Option<SupervisedProcess>,
    descendant_pids: Vec<(u32, String)>,
    browser_profile_locks: Vec<PathBuf>,
    browser_profile_cleanup_failures: Vec<String>,
    external_side_effect_pending: bool,
    write_lock_held: bool,
    stopping: bool,
    stop_outcome: Option<StopOutcome>,
    last_stop_reason: Option<String>,
    last_alive_processes: Vec<DisplayedProcess>,
    listed_marked_processes: Vec<MarkedProcessInfo>,
    kept_marked_processes: BTreeMap<u32, String>,
    layout: Option<RunIsolationLayout>,
    prewarm_home: Option<PathBuf>,
    is_prewarm: bool,
}

struct RunStartGuard<'a> {
    starting: &'a Mutex<BTreeSet<String>>,
    run_id: String,
}

impl Drop for RunStartGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.starting.lock() {
            guard.remove(&self.run_id);
        }
    }
}

fn reap_adopted_child(child: Child) {
    if let Ok(mut proc) = SupervisedProcess::adopt(child) {
        let _ = proc.stop_and_reap(&[], Duration::from_millis(500));
    }
}

/// Concrete cross-platform RunSupervisor managing independent sessions / Windows Job Objects,
/// kernel-kinship descendant tracking, `waitpid`-before-Home-cleanup, pre-start write locks,
/// manual lock release with audit, and marked-only process inspection.
pub struct LocalRunSupervisor {
    starting: Mutex<BTreeSet<String>>,
    runs: Mutex<BTreeMap<String, SupervisedRunEntry>>,
    journal: Option<Arc<SqliteFileJournalStore>>,
    bundled_program_dirs: Mutex<Vec<PathBuf>>,
    manual_release_audits: Mutex<Vec<ManualReleaseAudit>>,
    default_grace: Duration,
    #[cfg(any(test, feature = "test-utils"))]
    delay_after_lock_for_test: AtomicU64,
}

impl Default for LocalRunSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalRunSupervisor {
    pub fn new() -> Self {
        Self {
            starting: Mutex::new(BTreeSet::new()),
            runs: Mutex::new(BTreeMap::new()),
            journal: None,
            bundled_program_dirs: Mutex::new(Vec::new()),
            manual_release_audits: Mutex::new(Vec::new()),
            default_grace: Duration::from_secs(2),
            #[cfg(any(test, feature = "test-utils"))]
            delay_after_lock_for_test: AtomicU64::new(0),
        }
    }

    /// Creates a `LocalRunSupervisor` backed by SQLite journal state.
    /// Returns an error if persisted states or write locks cannot be read (P2-50).
    /// Note: persisted `OutcomeUnknown` (including `"running"` from before restart) Runs
    /// loaded on restart have `process: None` (OS process/Job handles do not survive process
    /// restart), so `stop_run` cannot retry, `list_marked_only_processes` and
    /// `cleanup_run_home_checked` report missing handle; operators inspect `stop_reason(run_id)`
    /// and release via `manual_release_write_lock`, while orphaned directories are cleaned by
    /// `env-runtime` startup recovery.
    pub fn with_journal(journal: Arc<SqliteFileJournalStore>) -> Result<Self, SupervisorError> {
        let mut initial_runs = BTreeMap::new();
        let states = journal.list_supervisor_run_states()?;
        let locks = journal.list_all_write_locks()?;
        for st in states {
            let outcome = StopOutcome::from_str_name(&st.stop_outcome);
            let lock_for_run = locks
                .iter()
                .find(|l| l.run_id.as_deref() == Some(st.run_id.as_str()));
            let lock_present = lock_for_run.is_some();
            let resource_key = st
                .resource_key
                .unwrap_or_else(|| format!("task:{}", st.task_id));
            initial_runs.insert(
                st.run_id,
                SupervisedRunEntry {
                    task_id: st.task_id,
                    resource_key,
                    supervisor_acquired_lock_key: lock_for_run.map(|l| l.resource_key.clone()),
                    process: None,
                    descendant_pids: Vec::new(),
                    browser_profile_locks: Vec::new(),
                    browser_profile_cleanup_failures: Vec::new(),
                    external_side_effect_pending: false,
                    write_lock_held: st.write_lock_held || lock_present,
                    stopping: false,
                    stop_outcome: outcome,
                    last_stop_reason: st.stop_reason,
                    last_alive_processes: Vec::new(),
                    listed_marked_processes: Vec::new(),
                    kept_marked_processes: BTreeMap::new(),
                    layout: None,
                    prewarm_home: None,
                    is_prewarm: false,
                },
            );
        }
        Ok(Self {
            starting: Mutex::new(BTreeSet::new()),
            runs: Mutex::new(initial_runs),
            journal: Some(journal),
            bundled_program_dirs: Mutex::new(Vec::new()),
            manual_release_audits: Mutex::new(Vec::new()),
            default_grace: Duration::from_secs(2),
            #[cfg(any(test, feature = "test-utils"))]
            delay_after_lock_for_test: AtomicU64::new(0),
        })
    }

    pub fn set_bundled_program_dirs(&self, dirs: Vec<PathBuf>) {
        if let Ok(mut g) = self.bundled_program_dirs.lock() {
            *g = dirs;
        }
    }

    /// Spawns a supervised command under a real resource key, persisting the write lock
    /// BEFORE spawning (fail-closed: never spawns if lock persistence fails).
    pub fn spawn_supervised_with_resource(
        &self,
        run_id: impl Into<String>,
        task_id: impl Into<String>,
        resource_key: impl Into<String>,
        cmd: Command,
        layout: Option<RunIsolationLayout>,
    ) -> Result<u32, SupervisorError> {
        self.spawn_inner(
            run_id.into(),
            task_id.into(),
            resource_key.into(),
            cmd,
            layout,
            None,
            false,
        )
    }

    /// Spawns a supervised command using `task:<task_id>` as the default resource key.
    pub fn spawn_supervised(
        &self,
        run_id: impl Into<String>,
        task_id: impl Into<String>,
        cmd: Command,
        layout: Option<RunIsolationLayout>,
    ) -> Result<u32, SupervisorError> {
        let run_id = run_id.into();
        let task_id = task_id.into();
        let resource_key = format!("task:{task_id}");
        self.spawn_inner(run_id, task_id, resource_key, cmd, layout, None, false)
    }

    /// Spawns a prewarm process belonging to the main `run_id` and `task_id` (P2-44, M-18b).
    pub fn spawn_prewarm(
        &self,
        main_run_id: impl Into<String>,
        task_id: impl Into<String>,
        resource_key: Option<&str>,
        cmd: Command,
        prewarm_home: PathBuf,
        layout: Option<RunIsolationLayout>,
    ) -> Result<u32, SupervisorError> {
        let main_run_id = main_run_id.into();
        let task_id = task_id.into();
        let rkey = resource_key
            .map(str::to_string)
            .unwrap_or_else(|| format!("task:{task_id}"));
        self.spawn_inner(
            main_run_id,
            task_id,
            rkey,
            cmd,
            layout,
            Some(prewarm_home),
            true,
        )
    }

    fn reserve_starting_run(&self, run_id: &str) -> Result<RunStartGuard<'_>, SupervisorError> {
        let mut guard = self
            .starting
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.to_string(),
                reason: "supervisor starting mutex poisoned".into(),
            })?;
        if !guard.insert(run_id.to_string()) {
            return Err(SupervisorError::AlreadyRunning(run_id.to_string()));
        }
        Ok(RunStartGuard {
            starting: &self.starting,
            run_id: run_id.to_string(),
        })
    }

    fn ensure_run_not_registered(&self, run_id: &str) -> Result<(), SupervisorError> {
        let guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.to_string(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        if guard.contains_key(run_id) {
            return Err(SupervisorError::AlreadyRunning(run_id.to_string()));
        }
        Ok(())
    }

    fn acquire_lock_and_record_running_for_start(
        &self,
        run_id: &str,
        task_id: &str,
        resource_key: &str,
        reason: &str,
    ) -> Result<Option<String>, SupervisorError> {
        let Some(store) = &self.journal else {
            return Ok(None);
        };
        let now = Utc::now().to_rfc3339();
        let newly_acquired = store
            .acquire_write_lock_and_record_state(
                &WriteLockRecord {
                    resource_key: resource_key.to_string(),
                    task_id: task_id.to_string(),
                    run_id: Some(run_id.to_string()),
                    reason: reason.to_string(),
                    acquired_at: now.clone(),
                },
                &SupervisorRunStateRecord {
                    run_id: run_id.to_string(),
                    task_id: task_id.to_string(),
                    resource_key: Some(resource_key.to_string()),
                    stop_outcome: "running".to_string(),
                    stop_reason: Some("running".to_string()),
                    write_lock_held: true,
                    updated_at: now,
                },
            )
            .map_err(|e| match e {
                rj_journal::JournalError::WriteLockConflict {
                    resource_key,
                    held_by_task_id,
                } => SupervisorError::WriteLockConflict(format!(
                    "resource '{resource_key}' locked by task '{held_by_task_id}'"
                )),
                other => SupervisorError::Journal(other),
            })?;
        #[cfg(any(test, feature = "test-utils"))]
        {
            let delay_ms = self.delay_after_lock_for_test.load(Ordering::Relaxed);
            if delay_ms > 0 {
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
        }
        Ok(newly_acquired.then(|| resource_key.to_string()))
    }

    fn persist_run_state(
        &self,
        run_id: &str,
        task_id: &str,
        resource_key: &str,
        stop_outcome: &str,
        stop_reason: Option<&str>,
        write_lock_held: bool,
    ) -> Result<(), SupervisorError> {
        let Some(store) = &self.journal else {
            return Ok(());
        };
        store.upsert_supervisor_run_state(&SupervisorRunStateRecord {
            run_id: run_id.to_string(),
            task_id: task_id.to_string(),
            resource_key: Some(resource_key.to_string()),
            stop_outcome: stop_outcome.to_string(),
            stop_reason: stop_reason.map(str::to_string),
            write_lock_held,
            updated_at: Utc::now().to_rfc3339(),
        })?;
        Ok(())
    }

    fn rollback_start_failure(
        &self,
        run_id: &str,
        task_id: &str,
        resource_key: &str,
        acquired_lock_key: Option<&str>,
        reason: &str,
    ) {
        let _ = self.persist_run_state(
            run_id,
            task_id,
            resource_key,
            StopOutcome::Terminated.as_str(),
            Some(reason),
            false,
        );
        if let (Some(store), Some(key)) = (&self.journal, acquired_lock_key) {
            let _ = store.release_write_lock_for_run_resource(run_id, key);
        }
    }

    fn insert_running_entry(
        &self,
        run_id: String,
        mut process: SupervisedProcess,
        entry: SupervisedRunEntry,
    ) -> Result<u32, SupervisorError> {
        let pid = process.pid();
        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.clone(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        if guard.contains_key(&run_id) {
            drop(guard);
            let _ = process.stop_and_reap(&[], Duration::from_millis(500));
            self.rollback_start_failure(
                &run_id,
                &entry.task_id,
                &entry.resource_key,
                entry.supervisor_acquired_lock_key.as_deref(),
                "duplicate run_id already registered",
            );
            return Err(SupervisorError::AlreadyRunning(run_id));
        }

        #[cfg(unix)]
        process.start_descendant_tracker();

        let mut full_entry = entry;
        full_entry.process = Some(process);
        guard.insert(run_id, full_entry);
        Ok(pid)
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_inner(
        &self,
        run_id: String,
        task_id: String,
        resource_key: String,
        mut cmd: Command,
        layout: Option<RunIsolationLayout>,
        prewarm_home: Option<PathBuf>,
        is_prewarm: bool,
    ) -> Result<u32, SupervisorError> {
        // Reserve `run_id` before taking write locks so concurrent duplicate callers fail
        // immediately and Drop cleans up on every return or panic path (P2-52).
        let _start_guard = self.reserve_starting_run(&run_id)?;
        self.ensure_run_not_registered(&run_id)?;

        // Persist write lock and `running` state BEFORE spawning; any failure aborts startup (M-17, P1-15).
        let lock_reason = if is_prewarm {
            "active_prewarm"
        } else {
            "active_run"
        };
        let acquired_lock_key = self.acquire_lock_and_record_running_for_start(
            &run_id,
            &task_id,
            &resource_key,
            lock_reason,
        )?;

        let run_marker = next_run_marker(&run_id);
        cmd.env("RJ_RUN_MARKER", &run_marker);

        let mut process = match SupervisedProcess::spawn(cmd) {
            Ok(p) => p,
            Err(e) => {
                self.rollback_start_failure(
                    &run_id,
                    &task_id,
                    &resource_key,
                    acquired_lock_key.as_deref(),
                    "spawn failed before process start",
                );
                return Err(e);
            }
        };
        process.set_run_marker(Some(run_marker));

        self.insert_running_entry(
            run_id,
            process,
            SupervisedRunEntry {
                task_id,
                resource_key,
                supervisor_acquired_lock_key: acquired_lock_key,
                process: None,
                descendant_pids: Vec::new(),
                browser_profile_locks: Vec::new(),
                browser_profile_cleanup_failures: Vec::new(),
                external_side_effect_pending: false,
                write_lock_held: true,
                stopping: false,
                stop_outcome: None,
                last_stop_reason: None,
                last_alive_processes: Vec::new(),
                listed_marked_processes: Vec::new(),
                kept_marked_processes: BTreeMap::new(),
                layout,
                prewarm_home,
                is_prewarm,
            },
        )
    }

    /// Adopts an already-spawned `Child` into supervision.
    pub fn register_child(
        &self,
        run_id: impl Into<String>,
        task_id: impl Into<String>,
        child: Child,
        layout: Option<RunIsolationLayout>,
    ) -> Result<u32, SupervisorError> {
        let run_id = run_id.into();
        let task_id = task_id.into();
        let resource_key = format!("task:{task_id}");

        let _start_guard = match self.reserve_starting_run(&run_id) {
            Ok(g) => g,
            Err(e) => {
                reap_adopted_child(child);
                return Err(e);
            }
        };
        if let Err(e) = self.ensure_run_not_registered(&run_id) {
            reap_adopted_child(child);
            return Err(e);
        }

        let acquired_lock_key = match self.acquire_lock_and_record_running_for_start(
            &run_id,
            &task_id,
            &resource_key,
            "active_run",
        ) {
            Ok(k) => k,
            Err(e) => {
                reap_adopted_child(child);
                return Err(e);
            }
        };

        let process = match SupervisedProcess::adopt(child) {
            Ok(p) => p,
            Err(e) => {
                self.rollback_start_failure(
                    &run_id,
                    &task_id,
                    &resource_key,
                    acquired_lock_key.as_deref(),
                    "adopt failed before registration",
                );
                return Err(e);
            }
        };

        self.insert_running_entry(
            run_id,
            process,
            SupervisedRunEntry {
                task_id,
                resource_key,
                supervisor_acquired_lock_key: acquired_lock_key,
                process: None,
                descendant_pids: Vec::new(),
                browser_profile_locks: Vec::new(),
                browser_profile_cleanup_failures: Vec::new(),
                external_side_effect_pending: false,
                write_lock_held: true,
                stopping: false,
                stop_outcome: None,
                last_stop_reason: None,
                last_alive_processes: Vec::new(),
                listed_marked_processes: Vec::new(),
                kept_marked_processes: BTreeMap::new(),
                layout,
                prewarm_home: None,
                is_prewarm: false,
            },
        )
    }

    /// Spawns an additional managed root (e.g., stdio MCP, managed Git, built-in browser)
    /// under an existing Run with its own independent session (`setsid`).
    pub fn spawn_managed_root(&self, run_id: &str, cmd: Command) -> Result<u32, SupervisorError> {
        #[cfg(windows)]
        let _spawn_guard = rj_env_runtime::acquire_windows_child_spawn_lock();
        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        let proc = entry
            .process
            .as_mut()
            .ok_or_else(|| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "run process missing".into(),
            })?;
        proc.spawn_additional_root_unlocked(cmd)
    }

    /// Spawns an additional managed root (e.g. backend stdio MCP for ToolBroker) via
    /// `spawn_additional_root` and returns `(pid, stdio_handles)` while keeping the `Child`
    /// inside `SupervisedProcess` for full supervision, Job Object / session tracking, and reaping.
    pub fn spawn_managed_root_with_stdio(
        &self,
        run_id: &str,
        cmd: Command,
    ) -> Result<(u32, ChildStdioHandles), SupervisorError> {
        #[cfg(windows)]
        let _spawn_guard = rj_env_runtime::acquire_windows_child_spawn_lock();
        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        let proc = entry
            .process
            .as_mut()
            .ok_or_else(|| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "run process missing".into(),
            })?;
        let pid = proc.spawn_additional_root_unlocked(cmd)?;
        let stdio = proc.take_extra_child_stdio(pid);
        Ok((pid, stdio))
    }

    /// Serializes `create_inheritable_handles -> spawn -> close` against every child-process
    /// spawn in the application on Windows so concurrent Run spawns cannot inherit CDP pipes (P2-140).
    #[cfg(windows)]
    pub fn spawn_managed_root_with_windows_inherit_setup<T, E, F>(
        &self,
        run_id: &str,
        prepare_cmd_and_handles: F,
    ) -> Result<u32, E>
    where
        F: FnOnce() -> Result<(Command, T), E>,
        E: From<SupervisorError>,
    {
        let _spawn_guard = rj_env_runtime::acquire_windows_child_spawn_lock();
        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        let proc = entry
            .process
            .as_mut()
            .ok_or_else(|| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "run process missing".into(),
            })?;
        let (cmd, owned_inherit_handles) = prepare_cmd_and_handles()?;
        let pid = proc.spawn_additional_root_unlocked(cmd)?;
        drop(owned_inherit_handles);
        Ok(pid)
    }

    /// Registers a temporary browser profile lock file to be tracked and cleaned with the Run.
    pub fn register_browser_profile_lock(
        &self,
        run_id: &str,
        lock_path: PathBuf,
    ) -> Result<(), SupervisorError> {
        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        if !entry.browser_profile_locks.contains(&lock_path) {
            entry.browser_profile_locks.push(lock_path);
        }
        Ok(())
    }

    /// Returns registered browser profile lock/directory paths still pending cleanup for `run_id`.
    pub fn pending_browser_profile_locks(&self, run_id: &str) -> Vec<PathBuf> {
        self.runs
            .lock()
            .ok()
            .and_then(|g| g.get(run_id).map(|e| e.browser_profile_locks.clone()))
            .unwrap_or_default()
    }

    /// Returns recorded post-stop browser profile cleanup failure messages for `run_id`.
    pub fn browser_profile_cleanup_failures(&self, run_id: &str) -> Vec<String> {
        self.runs
            .lock()
            .ok()
            .and_then(|g| {
                g.get(run_id)
                    .map(|e| e.browser_profile_cleanup_failures.clone())
            })
            .unwrap_or_default()
    }

    pub fn take_stdio(&self, run_id: &str) -> Result<ChildStdioHandles, SupervisorError> {
        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        let proc = entry
            .process
            .as_mut()
            .ok_or_else(|| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "run is currently stopping".into(),
            })?;
        Ok(proc.take_stdio())
    }

    pub fn pid_and_start_time(
        &self,
        run_id: &str,
    ) -> Result<(u32, Option<String>), SupervisorError> {
        let guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        let proc = entry
            .process
            .as_ref()
            .ok_or_else(|| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "run is currently stopping".into(),
            })?;
        Ok((proc.pid(), proc.start_time_token().map(str::to_string)))
    }

    /// Verifies that `peer_pid` is a live direct descendant of `run_id`'s unreaped CLI process
    /// (checking start-time token at CLI root and monotonic start times along up to `max_hops`
    /// parent hops to tolerate npm/cmd wrapper launchers without admitting non-Run peers, 01 §8).
    pub fn verify_cli_descendant_lineage(
        &self,
        run_id: &str,
        peer_pid: u32,
        max_hops: usize,
    ) -> Result<u32, SupervisorError> {
        if peer_pid <= 1 || peer_pid == std::process::id() {
            return Err(SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: format!("invalid peer pid {peer_pid}"),
            });
        }

        let (cli_pid, cli_start_token) = {
            let guard = self
                .runs
                .lock()
                .map_err(|_| SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: "supervisor mutex poisoned".into(),
                })?;
            let entry = guard
                .get(run_id)
                .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
            if entry.stopping {
                return Err(SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: "run is stopping".into(),
                });
            }
            let proc = entry
                .process
                .as_ref()
                .ok_or_else(|| SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: "run process missing".into(),
                })?;
            if proc.is_reaped() {
                return Err(SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: "CLI root process already reaped".into(),
                });
            }
            (proc.pid(), proc.start_time_token().map(str::to_string))
        };

        let Some(expected_cli_tok) = cli_start_token else {
            return Err(SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "CLI root start_time_token missing".into(),
            });
        };
        if !is_pid_alive(cli_pid)
            || read_process_start_time(cli_pid).as_deref() != Some(expected_cli_tok.as_str())
        {
            return Err(SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: format!("CLI root pid {cli_pid} exited or start time mismatched"),
            });
        }
        let cli_ticks = read_process_start_time_ticks(cli_pid);

        let mut cur = peer_pid;
        for hop in 0..=max_hops {
            if !is_pid_alive(cur) {
                return Err(SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: format!("ancestor pid {cur} at hop {hop} is not alive"),
                });
            }
            if cur == cli_pid {
                if read_process_start_time(cur).as_deref() == Some(expected_cli_tok.as_str()) {
                    return Ok(cli_pid);
                }
                return Err(SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: format!("CLI root pid {cli_pid} start_time mismatch"),
                });
            }
            if let (Some(c_ticks), Some(cur_ticks)) =
                (cli_ticks, read_process_start_time_ticks(cur))
            {
                if cur_ticks < c_ticks {
                    return Err(SupervisorError::InvalidState {
                        run_id: run_id.into(),
                        reason: format!(
                            "peer ancestor pid {cur} started before CLI root pid {cli_pid}"
                        ),
                    });
                }
            }
            if hop == max_hops {
                break;
            }
            let Some(ppid) = read_process_parent_pid(cur) else {
                return Err(SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: format!("failed to read parent pid for pid {cur}"),
                });
            };
            if ppid <= 1 || ppid == cur {
                break;
            }
            cur = ppid;
        }

        Err(SupervisorError::InvalidState {
            run_id: run_id.into(),
            reason: format!(
                "peer pid {peer_pid} is not in direct lineage of Run CLI pid {cli_pid}"
            ),
        })
    }

    /// Verifies that `peer_pid` is a live descendant of a specific unreaped managed root
    /// (`root_pid`, either the CLI root or an additional managed root such as `git`) within `run_id`,
    /// checking start-time tokens, monotonic start times, and that any intermediate hop program
    /// basename is in `allowed_intermediate_basenames` (e.g. `["git-remote-https"]`, never shell wrappers).
    pub fn verify_descendant_chain_to_root(
        &self,
        run_id: &str,
        root_pid: u32,
        peer_pid: u32,
        max_hops: usize,
        allowed_intermediate_basenames: &[&str],
    ) -> Result<u32, SupervisorError> {
        if peer_pid <= 1 || peer_pid == std::process::id() || root_pid <= 1 {
            return Err(SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: format!("invalid root ({root_pid}) or peer pid ({peer_pid})"),
            });
        }

        let expected_root_tok = {
            let guard = self
                .runs
                .lock()
                .map_err(|_| SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: "supervisor mutex poisoned".into(),
                })?;
            let entry = guard
                .get(run_id)
                .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
            if entry.stopping {
                return Err(SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: "run is stopping".into(),
                });
            }
            let proc = entry
                .process
                .as_ref()
                .ok_or_else(|| SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: "run process missing".into(),
                })?;
            if proc.pid() == root_pid {
                if proc.is_reaped() {
                    return Err(SupervisorError::InvalidState {
                        run_id: run_id.into(),
                        reason: "managed root process already reaped".into(),
                    });
                }
                proc.start_time_token().map(str::to_string)
            } else if let Some((tok, reaped)) = proc.extra_root_info(root_pid) {
                if reaped {
                    return Err(SupervisorError::InvalidState {
                        run_id: run_id.into(),
                        reason: format!("managed root pid {root_pid} already reaped"),
                    });
                }
                tok
            } else {
                return Err(SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: format!(
                        "pid {root_pid} is not a registered managed root of run {run_id}"
                    ),
                });
            }
        };

        let Some(expected_tok) = expected_root_tok else {
            return Err(SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: format!("managed root pid {root_pid} start_time_token missing"),
            });
        };
        verify_pid_lineage_to_anchor(
            run_id,
            root_pid,
            &expected_tok,
            peer_pid,
            max_hops,
            allowed_intermediate_basenames,
        )
    }

    /// Non-blocking wait on a previously spawned additional managed root (only call after
    /// IPC credential/lineage verification has closed).
    pub fn try_wait_managed_root(
        &self,
        run_id: &str,
        pid: u32,
    ) -> Result<Option<std::process::ExitStatus>, SupervisorError> {
        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        let proc = entry
            .process
            .as_mut()
            .ok_or_else(|| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "run process missing".into(),
            })?;
        proc.try_wait_extra_root(pid)
    }
}

/// Verifies that `peer_pid` is a live direct descendant of an unreaped `root_pid` matching
/// `expected_root_tok`, checking monotonic start times and that any intermediate hop program
/// basename (e.g. `git-remote-https`) is in `allowed_intermediate_basenames`.
pub fn verify_pid_lineage_to_anchor(
    run_id: &str,
    root_pid: u32,
    expected_root_tok: &str,
    peer_pid: u32,
    max_hops: usize,
    allowed_intermediate_basenames: &[&str],
) -> Result<u32, SupervisorError> {
    if !is_pid_alive(root_pid)
        || read_process_start_time(root_pid).as_deref() != Some(expected_root_tok)
    {
        return Err(SupervisorError::InvalidState {
            run_id: run_id.into(),
            reason: format!("managed root pid {root_pid} exited or start time mismatched"),
        });
    }
    let root_ticks = read_process_start_time_ticks(root_pid);

    let mut cur = peer_pid;
    for hop in 0..=max_hops {
        if !is_pid_alive(cur) {
            return Err(SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: format!("ancestor pid {cur} at hop {hop} is not alive"),
            });
        }
        if cur == root_pid {
            if read_process_start_time(cur).as_deref() == Some(expected_root_tok) {
                return Ok(root_pid);
            }
            return Err(SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: format!("managed root pid {root_pid} start_time mismatch"),
            });
        }
        if let (Some(r_ticks), Some(cur_ticks)) = (root_ticks, read_process_start_time_ticks(cur)) {
            if cur_ticks < r_ticks {
                return Err(SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: format!(
                        "peer ancestor pid {cur} started before managed root pid {root_pid}"
                    ),
                });
            }
        }
        if hop > 0 {
            let Some(prog) = read_process_program(cur) else {
                return Err(SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: format!("unable to read executable for intermediate pid {cur}"),
                });
            };
            let stem = Path::new(&prog)
                .file_name()
                .and_then(|s| s.to_str())
                .map(|s| {
                    let lower = s.to_ascii_lowercase();
                    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
                })
                .unwrap_or_default();
            let allowed = allowed_intermediate_basenames
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&stem));
            if !allowed {
                return Err(SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: format!(
                        "intermediate ancestor pid {cur} ('{prog}') is not an allowed controlled binary"
                    ),
                });
            }
        }
        if hop == max_hops {
            break;
        }
        let Some(ppid) = read_process_parent_pid(cur) else {
            return Err(SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: format!("failed to read parent pid for pid {cur}"),
            });
        };
        if ppid <= 1 || ppid == cur {
            break;
        }
        cur = ppid;
    }

    Err(SupervisorError::InvalidState {
        run_id: run_id.into(),
        reason: format!(
            "peer pid {peer_pid} is not in direct lineage of managed root pid {root_pid}"
        ),
    })
}

impl LocalRunSupervisor {
    pub fn register_descendant_pid(&self, run_id: &str, pid: u32) -> Result<(), SupervisorError> {
        if pid <= 1 || pid == std::process::id() {
            return Ok(());
        }
        let Some(start_time) = read_process_start_time(pid) else {
            return Ok(());
        };
        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        if !entry.descendant_pids.iter().any(|(p, _)| *p == pid) {
            entry.descendant_pids.push((pid, start_time.clone()));
            if let Some(proc) = entry.process.as_mut() {
                proc.register_tracked_pid_fixed(pid, Some(&start_time), false)?;
            }
        }
        Ok(())
    }

    pub fn set_external_side_effect_pending(
        &self,
        run_id: &str,
        pending: bool,
    ) -> Result<(), SupervisorError> {
        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        entry.external_side_effect_pending = pending;
        Ok(())
    }

    pub fn is_write_lock_held(&self, run_id: &str) -> bool {
        if let Some(store) = &self.journal {
            if let Ok(locks) = store.list_all_write_locks() {
                if locks.iter().any(|l| l.run_id.as_deref() == Some(run_id)) {
                    return true;
                }
            }
        }
        self.runs
            .lock()
            .ok()
            .and_then(|g| g.get(run_id).map(|e| e.write_lock_held))
            .unwrap_or(false)
    }

    pub fn stop_outcome(&self, run_id: &str) -> Option<StopOutcome> {
        self.runs
            .lock()
            .ok()
            .and_then(|g| g.get(run_id).and_then(|e| e.stop_outcome.clone()))
    }

    pub fn stop_reason(&self, run_id: &str) -> Option<String> {
        self.runs
            .lock()
            .ok()
            .and_then(|g| g.get(run_id).and_then(|e| e.last_stop_reason.clone()))
    }

    pub fn alive_processes_for_run(&self, run_id: &str) -> Vec<DisplayedProcess> {
        self.runs
            .lock()
            .ok()
            .and_then(|g| g.get(run_id).map(|e| e.last_alive_processes.clone()))
            .unwrap_or_default()
    }

    pub fn manual_release_audits(&self) -> Vec<ManualReleaseAudit> {
        self.manual_release_audits
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn is_reaped(&self, run_id: &str) -> bool {
        self.runs
            .lock()
            .ok()
            .and_then(|g| {
                g.get(run_id)
                    .map(|e| e.process.as_ref().is_some_and(|p| p.is_reaped()))
            })
            .unwrap_or(false)
    }

    /// Non-blocking check of whether the main supervised process has exited.
    /// Returns `Ok(None)` if still running, or `Ok(Some(exit_code))` if exited.
    pub fn try_wait_run(&self, run_id: &str) -> Result<Option<Option<i32>>, SupervisorError> {
        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        let proc = entry
            .process
            .as_mut()
            .ok_or_else(|| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "run is currently stopping".into(),
            })?;
        if proc.is_reaped() || proc.try_wait()?.is_some() {
            Ok(Some(proc.exit_code()))
        } else {
            Ok(None)
        }
    }

    pub fn wait_run(&self, run_id: &str) -> Result<Option<i32>, SupervisorError> {
        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        let proc = entry
            .process
            .as_mut()
            .ok_or_else(|| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "run is currently stopping".into(),
            })?;
        proc.wait_reap()
    }

    pub fn wait_run_timeout(
        &self,
        run_id: &str,
        timeout: Duration,
    ) -> Result<Option<i32>, SupervisorError> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let pid = {
                let mut guard = self
                    .runs
                    .lock()
                    .map_err(|_| SupervisorError::InvalidState {
                        run_id: run_id.into(),
                        reason: "supervisor mutex poisoned".into(),
                    })?;
                let entry = guard
                    .get_mut(run_id)
                    .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
                let proc = entry
                    .process
                    .as_mut()
                    .ok_or_else(|| SupervisorError::InvalidState {
                        run_id: run_id.into(),
                        reason: "run is currently stopping".into(),
                    })?;
                if proc.is_reaped() || proc.try_wait()?.is_some() {
                    return proc.wait_reap();
                }
                proc.pid()
            };
            if std::time::Instant::now() >= deadline {
                return Err(SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: format!("timed out waiting for pid {pid} to be reaped"),
                });
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Removes a confirmed prewarm/ephemeral Run entry ONLY after confirmed stop, releasing its lock.
    pub fn discard_confirmed_run(&self, run_id: &str) -> Result<(), SupervisorError> {
        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        if entry
            .stop_outcome
            .as_ref()
            .is_some_and(StopOutcome::is_unknown)
            || entry.write_lock_held
        {
            return Err(SupervisorError::OutcomeUnknown(format!(
                "refusing to discard run {run_id}: stop outcome is unknown or write lock held"
            )));
        }
        if !entry
            .stop_outcome
            .as_ref()
            .is_some_and(StopOutcome::is_confirmed)
        {
            return Err(SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "run stop has not been confirmed yet".into(),
            });
        }
        let removed = guard.remove(run_id);
        drop(guard);
        if let (Some(store), Some(entry)) = (&self.journal, removed) {
            if let Some(key) = entry.supervisor_acquired_lock_key.as_deref() {
                let _ = store.release_write_lock_for_run_resource(run_id, key);
            }
        }
        Ok(())
    }

    /// Stops the supervised Run with the specified grace period.
    pub fn stop_run_with_grace(
        &self,
        run_id: &str,
        grace: Duration,
    ) -> Result<StopOutcome, SupervisorError> {
        self.stop_run_with_grace_impl(
            run_id,
            grace,
            BROWSER_PROFILE_REMOVE_BACKOFFS_MS,
            remove_path_default,
        )
    }

    fn stop_run_with_grace_impl<F>(
        &self,
        run_id: &str,
        grace: Duration,
        profile_remove_backoffs_ms: &[u64],
        mut remove_profile_path: F,
    ) -> Result<StopOutcome, SupervisorError>
    where
        F: FnMut(&Path) -> std::io::Result<()>,
    {
        let (
            mut proc,
            descendant_pids,
            external_pending,
            task_id,
            resource_key,
            mut acquired_lock_key,
            prev_outcome,
        ) = {
            let mut guard = self
                .runs
                .lock()
                .map_err(|_| SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: "supervisor mutex poisoned".into(),
                })?;
            let entry = guard
                .get_mut(run_id)
                .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
            if entry.stopping {
                return Err(SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: "run is already stopping".into(),
                });
            }
            if entry.process.is_none() {
                if let Some(out) = &entry.stop_outcome {
                    if out.is_unknown() {
                        return Ok(out.clone());
                    }
                }
                return Err(SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: "run process missing while stopping".into(),
                });
            }
            entry.stopping = true;
            let proc = entry.process.take().unwrap();
            (
                proc,
                entry.descendant_pids.clone(),
                entry.external_side_effect_pending,
                entry.task_id.clone(),
                entry.resource_key.clone(),
                entry.supervisor_acquired_lock_key.clone(),
                entry.stop_outcome.clone(),
            )
        };

        let result = proc.stop_and_reap(&descendant_pids, grace);
        let (outcome, write_lock_reason, alive_processes) = match result {
            ProcessStopResult::ExitedCleanly { .. } => {
                if external_pending {
                    (
                        StopOutcome::OutcomeUnknown,
                        Some("external side-effect pending after process stop".to_string()),
                        Vec::new(),
                    )
                } else {
                    (StopOutcome::ExitedCleanly, None, Vec::new())
                }
            }
            ProcessStopResult::Terminated { .. } => {
                if external_pending {
                    (
                        StopOutcome::OutcomeUnknown,
                        Some("external side-effect pending after process stop".to_string()),
                        Vec::new(),
                    )
                } else {
                    (StopOutcome::Terminated, None, Vec::new())
                }
            }
            ProcessStopResult::OutcomeUnknown {
                reason,
                alive_processes,
            } => {
                let kept_outcome =
                    if prev_outcome == Some(StopOutcome::OutcomeUnknownManuallyReleased) {
                        StopOutcome::OutcomeUnknownManuallyReleased
                    } else {
                        StopOutcome::OutcomeUnknown
                    };
                (kept_outcome, Some(reason), alive_processes)
            }
        };

        let hold_lock = outcome == StopOutcome::OutcomeUnknown;
        let now_str = Utc::now().to_rfc3339();
        if let Some(store) = &self.journal {
            if hold_lock {
                if let Ok(true) = store.acquire_write_lock_tracking(&WriteLockRecord {
                    resource_key: resource_key.clone(),
                    task_id: task_id.clone(),
                    run_id: Some(run_id.into()),
                    reason: write_lock_reason
                        .clone()
                        .unwrap_or_else(|| "stop outcome unknown".to_string()),
                    acquired_at: now_str.clone(),
                }) {
                    acquired_lock_key = Some(resource_key.clone());
                }
            } else if outcome.is_confirmed() {
                if let Some(key) = acquired_lock_key.take() {
                    let _ = store.release_write_lock_for_run_resource(run_id, &key);
                }
            }
            let _ = store.upsert_supervisor_run_state(&SupervisorRunStateRecord {
                run_id: run_id.into(),
                task_id: task_id.clone(),
                resource_key: Some(resource_key),
                stop_outcome: outcome.as_str().to_string(),
                stop_reason: write_lock_reason.clone(),
                write_lock_held: hold_lock,
                updated_at: now_str,
            });
        }

        let proc_reaped = proc.is_reaped();
        let mut locks_to_clean = Vec::new();
        if let Ok(mut guard) = self.runs.lock() {
            if let Some(entry) = guard.get_mut(run_id) {
                entry.process = Some(proc);
                entry.stopping = false;
                entry.write_lock_held = hold_lock;
                entry.supervisor_acquired_lock_key = acquired_lock_key;
                entry.stop_outcome = Some(outcome.clone());
                entry.last_stop_reason = write_lock_reason;
                entry.last_alive_processes = alive_processes;
                if outcome.is_confirmed() && proc_reaped && !entry.browser_profile_locks.is_empty()
                {
                    locks_to_clean = std::mem::take(&mut entry.browser_profile_locks);
                }
            }
        }

        if outcome.is_confirmed() && proc_reaped && !locks_to_clean.is_empty() {
            let mut failed_locks: Vec<(PathBuf, String)> = Vec::new();
            for lock_path in locks_to_clean {
                if let Err(err) = remove_path_with_backoff_using(
                    &lock_path,
                    profile_remove_backoffs_ms,
                    &mut remove_profile_path,
                ) {
                    let msg = format!(
                        "deferred browser profile cleanup failed after backoff retries (run_id={run_id}): path {} still present: {err}",
                        lock_path.display()
                    );
                    eprintln!("[run-supervisor] {msg}");
                    failed_locks.push((lock_path, msg));
                }
            }
            if !failed_locks.is_empty() {
                if let Ok(mut guard) = self.runs.lock() {
                    if let Some(entry) = guard.get_mut(run_id) {
                        for (path, msg) in &failed_locks {
                            if !entry.browser_profile_locks.contains(path) {
                                entry.browser_profile_locks.push(path.clone());
                            }
                            entry.browser_profile_cleanup_failures.push(msg.clone());
                        }
                    }
                }
                if let Some(store) = &self.journal {
                    for (path, msg) in &failed_locks {
                        let _ = store.append_entry(NewJournalEntry {
                            task_id: task_id.clone(),
                            run_id: Some(run_id.into()),
                            kind: "browser_profile_cleanup_failed".into(),
                            payload: json!({
                                "path": path.display().to_string(),
                                "still_present": true,
                                "error": msg,
                            }),
                        });
                    }
                }
            }
        }

        Ok(outcome)
    }

    /// Manually releases the write lock while in `OutcomeUnknown` (M-16).
    /// Requires non-empty displayed alive/unconfirmed processes or failure reasons,
    /// writes an audit record, and keeps the stop outcome as `OutcomeUnknownManuallyReleased`.
    pub fn manual_release_write_lock(
        &self,
        run_id: &str,
        evidence: ManualReleaseEvidence,
    ) -> Result<StopOutcome, SupervisorError> {
        let has_proc = !evidence.displayed_processes.is_empty();
        let has_reason = evidence
            .displayed_failure_reasons
            .iter()
            .any(|r| !r.trim().is_empty());
        if !has_proc && !has_reason {
            return Err(SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "manual release requires displayed alive/unconfirmed processes or failure reasons".into(),
            });
        }

        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        if entry.stop_outcome != Some(StopOutcome::OutcomeUnknown) || !entry.write_lock_held {
            return Err(SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: format!(
                    "manual release only valid in OutcomeUnknown with held lock (outcome={:?}, lock={})",
                    entry.stop_outcome, entry.write_lock_held
                ),
            });
        }

        let released_at = Utc::now().to_rfc3339();
        let new_outcome = StopOutcome::OutcomeUnknownManuallyReleased;
        let task_id = entry.task_id.clone();
        let resource_key = entry.resource_key.clone();
        let stop_reason = entry.last_stop_reason.clone();

        if let Some(store) = &self.journal {
            store.manual_release_write_lock_atomic(
                run_id,
                &SupervisorRunStateRecord {
                    run_id: run_id.into(),
                    task_id: task_id.clone(),
                    resource_key: Some(resource_key.clone()),
                    stop_outcome: new_outcome.as_str().to_string(),
                    stop_reason,
                    write_lock_held: false,
                    updated_at: released_at.clone(),
                },
                NewJournalEntry {
                    task_id: task_id.clone(),
                    run_id: Some(run_id.into()),
                    kind: "manual_write_lock_released".into(),
                    payload: json!({
                        "resource_key": resource_key,
                        "stop_outcome": new_outcome.as_str(),
                        "displayed_processes": evidence.displayed_processes,
                        "displayed_failure_reasons": evidence.displayed_failure_reasons,
                        "operator_note": evidence.operator_note,
                        "released_at": released_at,
                    }),
                },
            )?;
        }

        entry.write_lock_held = false;
        entry.supervisor_acquired_lock_key = None;
        entry.stop_outcome = Some(new_outcome.clone());

        let audit = ManualReleaseAudit {
            run_id: run_id.into(),
            task_id,
            resource_key,
            evidence,
            stop_outcome: new_outcome.clone(),
            released_at,
        };
        drop(guard);
        if let Ok(mut audits) = self.manual_release_audits.lock() {
            audits.push(audit);
        }

        Ok(new_outcome)
    }

    /// Lists processes outside this Run's kinship ledger that carry this Run's unique
    /// `RJ_RUN_MARKER` in their OS environment (M-11, M-12).
    /// Note (01 §8): first-release Windows does not list marked-only processes (returns empty;
    /// UI and docs must not claim Windows checked marked processes).
    pub fn list_marked_only_processes(
        &self,
        run_id: &str,
    ) -> Result<Vec<MarkedProcessInfo>, SupervisorError> {
        let bundled = self
            .bundled_program_dirs
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        let proc = entry
            .process
            .as_ref()
            .ok_or_else(|| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "run process missing".into(),
            })?;
        let list = proc.list_marked_only_processes(&bundled)?;
        entry.listed_marked_processes = list.clone();
        Ok(list)
    }

    /// Marks a listed marked-only process as user-chosen "keep" (M-12, M-18a, P2-49).
    /// Rejects any `(pid, start_time)` not present in the Run's latest listed marked processes.
    pub fn keep_marked_process(
        &self,
        run_id: &str,
        pid: u32,
        start_time: &str,
    ) -> Result<(), SupervisorError> {
        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        if !entry
            .listed_marked_processes
            .iter()
            .any(|m| m.pid == pid && m.start_time == start_time)
        {
            return Err(SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: format!(
                    "pid {pid} ({start_time}) is not in listed marked-only processes for run {run_id}"
                ),
            });
        }
        entry
            .kept_marked_processes
            .insert(pid, start_time.to_string());
        Ok(())
    }

    /// Terminates a user-selected marked-only process ONLY after re-verifying `(pid, start_time)`
    /// against both the recorded listing and the live OS start time (M-12).
    pub fn terminate_marked_process(
        &self,
        run_id: &str,
        pid: u32,
        start_time: &str,
    ) -> Result<MarkedTerminateResult, SupervisorError> {
        if pid <= 1 || pid == std::process::id() {
            let refreshed_list = self.list_marked_only_processes(run_id)?;
            return Ok(MarkedTerminateResult::StartTimeMismatch { refreshed_list });
        }

        let bundled = self
            .bundled_program_dirs
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();

        let (recorded_match, actual_start) = {
            let guard = self
                .runs
                .lock()
                .map_err(|_| SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: "supervisor mutex poisoned".into(),
                })?;
            let entry = guard
                .get(run_id)
                .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
            let rec = entry
                .listed_marked_processes
                .iter()
                .find(|m| m.pid == pid)
                .map(|m| m.start_time.clone());
            let act = read_process_start_time(pid);
            let matches_rec = rec.as_deref() == Some(start_time);
            let matches_act = act.as_deref() == Some(start_time);
            (matches_rec && matches_act, act)
        };

        if !recorded_match || actual_start.is_none() {
            let refreshed_list = self.list_marked_only_processes(run_id)?;
            return Ok(MarkedTerminateResult::StartTimeMismatch { refreshed_list });
        }

        enum MarkedKillOutcome {
            AlreadyExited,
            Terminated,
            SignalFailed(i32),
            Unconfirmed(String),
        }

        fn wait_for_marked_process_exit(pid: u32, start_time: &str, timeout: Duration) {
            let deadline = std::time::Instant::now() + timeout;
            while std::time::Instant::now() < deadline {
                // Only treat as exited when the PID is gone or reused by a different start_time.
                // If the process is still visible but start_time is transiently unreadable, keep waiting (P1-16).
                if !is_pid_alive(pid)
                    || read_process_start_time(pid).is_some_and(|t| t != start_time)
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        fn evaluate_remaining_marked_process(
            pid: u32,
            start_time: &str,
            stage: &str,
        ) -> MarkedKillOutcome {
            if !is_pid_alive(pid) {
                return MarkedKillOutcome::Terminated;
            }
            match read_process_start_time(pid).as_deref() {
                Some(act) if act == start_time => MarkedKillOutcome::Unconfirmed(format!(
                    "marked process pid {pid} still alive after {stage}"
                )),
                None => MarkedKillOutcome::Unconfirmed(format!(
                    "marked process pid {pid} status unreadable after {stage}"
                )),
                Some(_) => MarkedKillOutcome::Terminated,
            }
        }

        #[cfg(unix)]
        let sig_res = {
            let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
            if rc != 0 {
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno == libc::ESRCH {
                    MarkedKillOutcome::AlreadyExited
                } else {
                    MarkedKillOutcome::SignalFailed(errno)
                }
            } else {
                wait_for_marked_process_exit(pid, start_time, Duration::from_millis(200));
                if is_pid_alive(pid) && read_process_start_time(pid).as_deref() == Some(start_time)
                {
                    let krc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                    if krc != 0 {
                        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                        if errno != libc::ESRCH {
                            MarkedKillOutcome::SignalFailed(errno)
                        } else {
                            MarkedKillOutcome::Terminated
                        }
                    } else {
                        wait_for_marked_process_exit(pid, start_time, Duration::from_millis(500));
                        evaluate_remaining_marked_process(pid, start_time, "SIGKILL")
                    }
                } else {
                    evaluate_remaining_marked_process(pid, start_time, "SIGTERM")
                }
            }
        };

        #[cfg(windows)]
        let sig_res: MarkedKillOutcome = {
            if !is_pid_alive(pid) || read_process_start_time(pid).is_some_and(|t| t != start_time) {
                MarkedKillOutcome::AlreadyExited
            } else if read_process_start_time(pid).as_deref() != Some(start_time) {
                MarkedKillOutcome::Unconfirmed(format!(
                    "marked process pid {pid} status unreadable before OpenProcess"
                ))
            } else {
                use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
                use windows_sys::Win32::System::Threading::{
                    OpenProcess, TerminateProcess, PROCESS_TERMINATE,
                };
                unsafe {
                    let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
                    if handle == 0 {
                        let err = GetLastError() as i32;
                        if !is_pid_alive(pid) {
                            MarkedKillOutcome::AlreadyExited
                        } else {
                            MarkedKillOutcome::SignalFailed(err)
                        }
                    } else if !is_pid_alive(pid)
                        || read_process_start_time(pid).is_some_and(|t| t != start_time)
                    {
                        CloseHandle(handle);
                        MarkedKillOutcome::AlreadyExited
                    } else if read_process_start_time(pid).as_deref() != Some(start_time) {
                        CloseHandle(handle);
                        MarkedKillOutcome::Unconfirmed(format!(
                            "marked process pid {pid} status unreadable before TerminateProcess"
                        ))
                    } else {
                        let ok = TerminateProcess(handle, 1);
                        let err = if ok == 0 { GetLastError() as i32 } else { 0 };
                        CloseHandle(handle);
                        if ok == 0 {
                            if !is_pid_alive(pid) {
                                MarkedKillOutcome::AlreadyExited
                            } else {
                                MarkedKillOutcome::SignalFailed(err)
                            }
                        } else {
                            wait_for_marked_process_exit(
                                pid,
                                start_time,
                                Duration::from_millis(500),
                            );
                            evaluate_remaining_marked_process(pid, start_time, "TerminateProcess")
                        }
                    }
                }
            }
        };

        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        let refreshed_list = if let Some(proc) = entry.process.as_ref() {
            let list = proc.list_marked_only_processes(&bundled)?;
            entry.listed_marked_processes = list.clone();
            list
        } else {
            Vec::new()
        };

        match sig_res {
            MarkedKillOutcome::AlreadyExited => {
                entry.kept_marked_processes.remove(&pid);
                Ok(MarkedTerminateResult::AlreadyExited { refreshed_list })
            }
            MarkedKillOutcome::Terminated => {
                entry.kept_marked_processes.remove(&pid);
                Ok(MarkedTerminateResult::Terminated { refreshed_list })
            }
            MarkedKillOutcome::SignalFailed(errno) => Ok(MarkedTerminateResult::SignalFailed {
                errno,
                refreshed_list,
            }),
            MarkedKillOutcome::Unconfirmed(reason) => Ok(MarkedTerminateResult::Unconfirmed {
                reason,
                refreshed_list,
            }),
        }
    }

    /// Cleans up the Run's virtual Home (and any prewarm dir / browser profile locks)
    /// ONLY after `waitpid`/Job reaping and confirmed stop.
    /// Defers cleanup ONLY when (1) a user-kept marked process is still alive, or
    /// (2) OS directory deletion errors after brief backoff retries (M-18a).
    pub fn cleanup_run_home_checked(
        &self,
        env_runtime: &LocalEnvRuntime,
        run_id: &str,
    ) -> Result<HomeCleanupStatus, SupervisorError> {
        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;

        if entry
            .stop_outcome
            .as_ref()
            .is_some_and(StopOutcome::is_unknown)
        {
            return Err(SupervisorError::OutcomeUnknown(format!(
                "refusing to delete home for run {run_id}: stop is unconfirmed"
            )));
        }

        if entry.stopping {
            return Err(SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "run is currently stopping".into(),
            });
        }
        let proc = entry
            .process
            .as_mut()
            .ok_or_else(|| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "run process missing".into(),
            })?;

        let _ = proc.try_wait()?;
        if !proc.is_reaped() {
            return Err(SupervisorError::CleanupFailed(format!(
                "run {run_id} process {} has not been reaped yet",
                proc.pid()
            )));
        }
        if entry.write_lock_held {
            return Err(SupervisorError::CleanupFailed(format!(
                "refusing to delete home for run {run_id}: write lock is still held (stop not completed)"
            )));
        }

        if proc.is_alive_or_descendants(&entry.descendant_pids) {
            entry.write_lock_held = true;
            entry.stop_outcome = Some(StopOutcome::OutcomeUnknown);
            let task_id = entry.task_id.clone();
            let resource_key = entry.resource_key.clone();
            drop(guard);
            if let Some(store) = &self.journal {
                let now: DateTime<Utc> = Utc::now();
                let _ = store.acquire_write_lock(&WriteLockRecord {
                    resource_key: resource_key.clone(),
                    task_id: task_id.clone(),
                    run_id: Some(run_id.into()),
                    reason: "alive or unconfirmed descendants detected before home cleanup".into(),
                    acquired_at: now.to_rfc3339(),
                });
                let _ = store.upsert_supervisor_run_state(&SupervisorRunStateRecord {
                    run_id: run_id.into(),
                    task_id,
                    resource_key: Some(resource_key),
                    stop_outcome: StopOutcome::OutcomeUnknown.as_str().to_string(),
                    stop_reason: Some(
                        "alive or unconfirmed descendants detected before home cleanup".into(),
                    ),
                    write_lock_held: true,
                    updated_at: now.to_rfc3339(),
                });
            }
            return Err(SupervisorError::OutcomeUnknown(format!(
                "refusing to delete home for run {run_id}: alive or unconfirmed descendants remain"
            )));
        }

        // Deferral condition 1: user-kept marked process still alive (with matching start time).
        let mut stale_kept = Vec::new();
        for (&kpid, kstart) in &entry.kept_marked_processes {
            if is_pid_alive(kpid)
                && read_process_start_time(kpid).as_deref() == Some(kstart.as_str())
            {
                return Ok(HomeCleanupStatus::Deferred {
                    reason: format!("user-kept marked process pid {kpid} is still alive"),
                });
            } else {
                stale_kept.push(kpid);
            }
        }
        for kpid in stale_kept {
            entry.kept_marked_processes.remove(&kpid);
        }

        // Clean tracked browser profile locks first.
        let mut remaining_locks = Vec::new();
        let mut first_lock_err: Option<(PathBuf, std::io::Error)> = None;
        for lock_path in std::mem::take(&mut entry.browser_profile_locks) {
            if let Err(e) = remove_path_with_backoff(&lock_path) {
                if first_lock_err.is_none() {
                    first_lock_err = Some((lock_path.clone(), e));
                }
                remaining_locks.push(lock_path);
            }
        }
        entry.browser_profile_locks = remaining_locks;
        if let Some((lock_path, e)) = first_lock_err {
            return Ok(HomeCleanupStatus::Deferred {
                reason: format!(
                    "browser profile lock deletion deferred ({}): {e}",
                    lock_path.display()
                ),
            });
        }

        // Deferral condition 2: OS directory deletion error after brief backoff retries.
        if let Some(prewarm_dir) = &entry.prewarm_home {
            if prewarm_dir.exists() {
                if let Err(e) = remove_dir_with_backoff(prewarm_dir) {
                    return Ok(HomeCleanupStatus::Deferred {
                        reason: format!(
                            "prewarm directory deletion deferred ({}): {e}",
                            prewarm_dir.display()
                        ),
                    });
                }
            }
            entry.prewarm_home = None;
        }

        if let Some(layout) = &entry.layout {
            if let Err(e) = cleanup_layout_with_backoff(env_runtime, layout) {
                return Ok(HomeCleanupStatus::Deferred {
                    reason: format!("run home deletion deferred: {e}"),
                });
            }
            entry.layout = None;
        }

        Ok(HomeCleanupStatus::Cleaned)
    }

    /// Standard Home cleanup returning `Err(CleanupDeferred)` if deferred.
    pub fn cleanup_run_home(
        &self,
        env_runtime: &LocalEnvRuntime,
        run_id: &str,
    ) -> Result<(), SupervisorError> {
        match self.cleanup_run_home_checked(env_runtime, run_id)? {
            HomeCleanupStatus::Cleaned => Ok(()),
            HomeCleanupStatus::Deferred { reason } => Err(SupervisorError::CleanupDeferred(reason)),
        }
    }

    // ---- Test / Fault-injection forwarding ----

    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_simulate_enumeration_failure(
        &self,
        run_id: &str,
        fail: bool,
    ) -> Result<(), SupervisorError> {
        let guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        if let Some(proc) = entry.process.as_ref() {
            proc.set_simulate_enumeration_failure(fail);
        }
        Ok(())
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_simulate_enumeration_failure_after_calls(
        &self,
        run_id: &str,
        succeed_calls: isize,
    ) -> Result<(), SupervisorError> {
        let guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        if let Some(proc) = entry.process.as_ref() {
            proc.set_simulate_enumeration_failure_after_calls(succeed_calls);
        }
        Ok(())
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_simulate_member_status_unreadable(
        &self,
        run_id: &str,
        unreadable: bool,
    ) -> Result<(), SupervisorError> {
        let guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        if let Some(proc) = entry.process.as_ref() {
            proc.set_simulate_member_status_unreadable(unreadable);
        }
        Ok(())
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_simulate_signal_eperm(
        &self,
        run_id: &str,
        eperm: bool,
    ) -> Result<(), SupervisorError> {
        let guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        if let Some(proc) = entry.process.as_ref() {
            proc.set_simulate_signal_eperm(eperm);
        }
        Ok(())
    }

    #[cfg(all(windows, any(test, feature = "test-utils")))]
    pub fn set_simulate_job_query_failure(
        &self,
        run_id: &str,
        fail: bool,
    ) -> Result<(), SupervisorError> {
        let guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        if let Some(proc) = entry.process.as_ref() {
            proc.set_simulate_job_query_failure(fail);
        }
        Ok(())
    }

    #[cfg(all(windows, any(test, feature = "test-utils")))]
    pub fn set_simulate_windows_job_assign_failure(
        &self,
        run_id: &str,
        fail: bool,
    ) -> Result<(), SupervisorError> {
        let guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        if let Some(proc) = entry.process.as_ref() {
            proc.set_simulate_windows_job_assign_failure(fail);
        }
        Ok(())
    }

    #[cfg(all(unix, any(test, feature = "test-utils")))]
    pub fn tracked_descendants_for_run(&self, run_id: &str) -> Result<Vec<u32>, SupervisorError> {
        let guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        let proc = entry
            .process
            .as_ref()
            .ok_or_else(|| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "run process missing".into(),
            })?;
        Ok(proc.tracked_descendants_pids())
    }

    #[cfg(all(unix, any(test, feature = "test-utils")))]
    pub fn corrupt_recorded_start_time_for_test(
        &self,
        run_id: &str,
        pid: u32,
        fake_start_time: &str,
    ) -> Result<bool, SupervisorError> {
        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        for (dpid, dstart) in &mut entry.descendant_pids {
            if *dpid == pid {
                *dstart = fake_start_time.to_string();
            }
        }
        Ok(entry
            .process
            .as_ref()
            .is_some_and(|p| p.corrupt_recorded_start_time_for_test(pid, fake_start_time)))
    }

    #[cfg(all(unix, any(test, feature = "test-utils")))]
    pub fn set_test_pgid_sid_override(
        &self,
        run_id: &str,
        pid: u32,
        pgid: i32,
        sid: i32,
    ) -> Result<(), SupervisorError> {
        let guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        if let Some(proc) = entry.process.as_ref() {
            proc.set_test_pgid_sid_override(pid, pgid, sid);
        }
        Ok(())
    }

    #[cfg(all(unix, any(test, feature = "test-utils")))]
    pub fn recorded_pgids_and_sids_for_test(
        &self,
        run_id: &str,
    ) -> Result<(Vec<i32>, Vec<i32>), SupervisorError> {
        let guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        Ok(entry
            .process
            .as_ref()
            .map(|p| p.recorded_pgids_and_sids_for_test())
            .unwrap_or_default())
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn override_listed_marked_start_time_for_test(
        &self,
        run_id: &str,
        pid: u32,
        fake_start_time: &str,
    ) -> Result<bool, SupervisorError> {
        let mut guard = self
            .runs
            .lock()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "supervisor mutex poisoned".into(),
            })?;
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SupervisorError::RunNotFound(run_id.into()))?;
        if let Some(item) = entry
            .listed_marked_processes
            .iter_mut()
            .find(|m| m.pid == pid)
        {
            item.start_time = fake_start_time.to_string();
            return Ok(true);
        }
        Ok(false)
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_delay_after_lock_for_test(&self, delay_ms: u64) {
        self.delay_after_lock_for_test
            .store(delay_ms, Ordering::Relaxed);
    }

    pub fn is_prewarm_entry(&self, run_id: &str) -> bool {
        self.runs
            .lock()
            .ok()
            .and_then(|g| g.get(run_id).map(|e| e.is_prewarm))
            .unwrap_or(false)
    }
}

fn remove_dir_with_backoff(path: &Path) -> std::io::Result<()> {
    let backoffs = [0u64, 50, 100];
    let mut last_err = None;
    for delay_ms in backoffs {
        if delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
        if !path.exists() {
            return Ok(());
        }
        match std::fs::remove_dir_all(path) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("remove_dir_all failed")))
}

const BROWSER_PROFILE_REMOVE_BACKOFFS_MS: &[u64] = &[0, 50, 100, 200];

fn remove_path_default(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                std::fs::remove_dir_all(path)
            } else {
                std::fs::remove_file(path)
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn remove_path_with_backoff_using<F>(
    path: &Path,
    backoffs_ms: &[u64],
    mut remove_fn: F,
) -> std::io::Result<()>
where
    F: FnMut(&Path) -> std::io::Result<()>,
{
    let mut last_err = None;
    for &delay_ms in backoffs_ms {
        if delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            _ => {}
        }
        match remove_fn(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("remove_path failed")))
}

fn remove_path_with_backoff(path: &Path) -> std::io::Result<()> {
    remove_path_with_backoff_using(
        path,
        BROWSER_PROFILE_REMOVE_BACKOFFS_MS,
        remove_path_default,
    )
}

fn cleanup_layout_with_backoff(
    env_runtime: &LocalEnvRuntime,
    layout: &RunIsolationLayout,
) -> Result<(), rj_env_runtime::EnvRuntimeError> {
    let backoffs = [0u64, 50, 100];
    let mut last_err = None;
    for delay_ms in backoffs {
        if delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
        match env_runtime.cleanup_run(layout, true) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap())
}

impl RunSupervisor for LocalRunSupervisor {
    fn stop_run(&self, run_id: &str) -> Result<StopOutcome, SupervisorError> {
        self.stop_run_with_grace(run_id, self.default_grace)
    }
}

impl RunProcessProbe for LocalRunSupervisor {
    fn probe_run_dir(&self, dir_name: &str, _dir_path: &Path) -> RunProcessStatus {
        let Ok(mut guard) = self.runs.lock() else {
            return RunProcessStatus::Unknown;
        };
        let Some(entry) = guard.get_mut(dir_name) else {
            return RunProcessStatus::Unknown;
        };
        if entry.stopping {
            return RunProcessStatus::StillAlive;
        }
        if entry
            .stop_outcome
            .as_ref()
            .is_some_and(StopOutcome::is_unknown)
        {
            return RunProcessStatus::Unknown;
        }
        let Some(proc) = entry.process.as_mut() else {
            return RunProcessStatus::Unknown;
        };
        if proc.is_alive_or_descendants(&entry.descendant_pids) {
            RunProcessStatus::StillAlive
        } else {
            RunProcessStatus::Exited
        }
    }
}

impl ProcessAndExternalProbe for LocalRunSupervisor {
    fn probe_run(&self, _task: &TaskRecord, run: Option<&RunRecord>) -> ProbeOutcome {
        let Some(run) = run else {
            return ProbeOutcome::Indeterminate {
                reason: "no active run record".into(),
            };
        };
        if run.has_external_side_effects {
            return ProbeOutcome::Indeterminate {
                reason: format!("run {} has unverified external side effects", run.run_id),
            };
        }
        if let Some(pid) = run.pid {
            if is_pid_alive(pid) {
                if let (Some(expected_tok), Some(actual_tok)) = (
                    run.process_start_time.as_deref(),
                    read_process_start_time(pid),
                ) {
                    if expected_tok != actual_tok {
                        return ProbeOutcome::Indeterminate {
                            reason: format!(
                                "pid {pid} start_time_token mismatch (original process no longer exists; outcome unconfirmed)"
                            ),
                        };
                    }
                }
                return ProbeOutcome::StillAlive;
            }
            return ProbeOutcome::Indeterminate {
                reason: format!("pid {pid} not alive, but post-crash exit status is unconfirmed"),
            };
        }
        ProbeOutcome::Indeterminate {
            reason: format!("run {} missing pid", run.run_id),
        }
    }
}

#[cfg(test)]
mod supervisor_unit_tests {
    use super::*;

    #[test]
    fn p2_52_run_start_guard_releases_reservation_on_panic() {
        let sup = LocalRunSupervisor::new();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = sup.reserve_starting_run("run-panic-guard").unwrap();
            panic!("simulated panic during start");
        }));
        assert!(res.is_err());
        // Reservation MUST have been removed by Drop even across panic unwind.
        assert!(sup.reserve_starting_run("run-panic-guard").is_ok());
    }

    #[test]
    fn try_wait_run_reports_exited_process_and_exit_code() {
        let sup = LocalRunSupervisor::new();
        #[cfg(unix)]
        let mut cmd = {
            let mut c = Command::new("sh");
            c.args(["-c", "exit 7"]);
            c
        };
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("cmd");
            c.args(["/C", "exit 7"]);
            c
        };
        let _ = &mut cmd;
        sup.spawn_supervised("run-try-wait-exit", "task-try-wait", cmd, None)
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut observed = None;
        while std::time::Instant::now() < deadline {
            if let Some(code) = sup.try_wait_run("run-try-wait-exit").unwrap() {
                observed = Some(code);
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(observed, Some(Some(7)));
    }

    fn spawn_sleep_cmd() -> Command {
        #[cfg(unix)]
        {
            let mut c = Command::new("sh");
            c.args(["-c", "sleep 30"]);
            c
        }
        #[cfg(windows)]
        {
            let mut c = Command::new("cmd");
            c.args(["/C", "ping -n 30 127.0.0.1 >nul"]);
            c
        }
    }

    #[test]
    fn p1_61_stop_run_cleans_registered_browser_profile_with_retry_and_retains_on_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(SqliteFileJournalStore::open(tmp.path().join("journal")).unwrap());
        let sup = LocalRunSupervisor::with_journal(store.clone()).unwrap();

        // Case 1: Confirmed stop deletes registered profile lock & dir after transient retry.
        let run_ok = "run-p1-61-ok";
        let task_ok = "task-p1-61-ok";
        sup.spawn_supervised(run_ok, task_ok, spawn_sleep_cmd(), None)
            .unwrap();
        let profile_ok = tmp.path().join("browser-profile-ok");
        std::fs::create_dir_all(&profile_ok).unwrap();
        let lock_ok = profile_ok.join("SingletonLock");
        std::fs::write(&lock_ok, "run:ok\n").unwrap();
        sup.register_browser_profile_lock(run_ok, lock_ok.clone())
            .unwrap();
        sup.register_browser_profile_lock(run_ok, profile_ok.clone())
            .unwrap();

        let mut dir_attempts = 0usize;
        let outcome = sup
            .stop_run_with_grace_impl(run_ok, Duration::from_secs(2), &[0, 5, 10], |p| {
                if p == profile_ok.as_path() {
                    dir_attempts += 1;
                    if dir_attempts == 1 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "simulated transient Windows sharing violation",
                        ));
                    }
                }
                remove_path_default(p)
            })
            .unwrap();
        assert!(
            outcome.is_confirmed(),
            "expected confirmed stop: {outcome:?}"
        );
        assert_eq!(dir_attempts, 2, "must retry after first transient failure");
        assert!(!lock_ok.exists(), "lock file must be removed");
        assert!(!profile_ok.exists(), "profile directory must be removed");
        assert!(sup.pending_browser_profile_locks(run_ok).is_empty());
        assert!(sup.browser_profile_cleanup_failures(run_ok).is_empty());

        // Case 2: Deletion failure after all retries retains dir, keeps lock pending,
        // records failure log & journal audit, and does NOT report cleaned.
        let run_fail = "run-p1-61-fail";
        let task_fail = "task-p1-61-fail";
        sup.spawn_supervised(run_fail, task_fail, spawn_sleep_cmd(), None)
            .unwrap();
        let profile_fail = tmp.path().join("browser-profile-fail");
        std::fs::create_dir_all(&profile_fail).unwrap();
        std::fs::write(profile_fail.join("Cookies"), "secret").unwrap();
        sup.register_browser_profile_lock(run_fail, profile_fail.clone())
            .unwrap();

        let mut fail_attempts = 0usize;
        let outcome_fail = sup
            .stop_run_with_grace_impl(run_fail, Duration::from_secs(2), &[0, 5, 10], |_p| {
                fail_attempts += 1;
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated persistent file lock",
                ))
            })
            .unwrap();
        assert!(outcome_fail.is_confirmed());
        assert_eq!(fail_attempts, 3, "must exhaust all backoff attempts");
        assert!(
            profile_fail.exists(),
            "directory must remain on disk when deletion fails"
        );
        assert_eq!(
            sup.pending_browser_profile_locks(run_fail),
            vec![profile_fail.clone()],
            "failed path must remain registered for cleanup_run_home_checked"
        );
        let failures = sup.browser_profile_cleanup_failures(run_fail);
        assert_eq!(failures.len(), 1);
        assert!(failures[0].contains("still present"));
        assert!(failures[0].contains("simulated persistent file lock"));

        let journal_entries = store.read_task_journal(task_fail).unwrap();
        assert!(
            journal_entries.iter().any(|e| {
                e.kind == "browser_profile_cleanup_failed"
                    && e.payload.get("still_present").and_then(|v| v.as_bool()) == Some(true)
            }),
            "journal must record browser_profile_cleanup_failed with still_present=true"
        );
        assert!(
            !journal_entries
                .iter()
                .any(|e| e.kind == "browser_profile_cleaned"),
            "must never report cleaned on failure"
        );

        // Once the transient lock clears, cleanup_run_home_checked cleans the retained directory.
        let acc =
            rj_env_runtime::AccountRuntimePaths::new(tmp.path().join("ws"), "acc_p1_61").unwrap();
        let env_rt = LocalEnvRuntime::new(acc, tmp.path().join("env-rt")).unwrap();
        let status = sup.cleanup_run_home_checked(&env_rt, run_fail).unwrap();
        assert_eq!(status, HomeCleanupStatus::Cleaned);
        assert!(!profile_fail.exists());
        assert!(sup.pending_browser_profile_locks(run_fail).is_empty());

        // Case 3: Unconfirmed stop (OutcomeUnknown) must NOT delete registered profile dir.
        let run_unk = "run-p1-61-unk";
        let task_unk = "task-p1-61-unk";
        sup.spawn_supervised(run_unk, task_unk, spawn_sleep_cmd(), None)
            .unwrap();
        sup.set_external_side_effect_pending(run_unk, true).unwrap();
        let profile_unk = tmp.path().join("browser-profile-unk");
        std::fs::create_dir_all(&profile_unk).unwrap();
        sup.register_browser_profile_lock(run_unk, profile_unk.clone())
            .unwrap();

        let mut unk_attempts = 0usize;
        let outcome_unk = sup
            .stop_run_with_grace_impl(run_unk, Duration::from_secs(2), &[0, 5, 10], |p| {
                unk_attempts += 1;
                remove_path_default(p)
            })
            .unwrap();
        assert_eq!(outcome_unk, StopOutcome::OutcomeUnknown);
        assert_eq!(
            unk_attempts, 0,
            "must not attempt deletion when stop is not confirmed"
        );
        assert!(profile_unk.exists());
        assert_eq!(
            sup.pending_browser_profile_locks(run_unk),
            vec![profile_unk]
        );
    }
}
