use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::SupervisorError;
#[cfg(all(unix, not(target_os = "macos")))]
use crate::process_os::wait_pipe_or_timeout;
#[cfg(windows)]
use crate::process_os::{
    assign_to_restricted_job, open_process_for_job, query_job_active_processes_handle,
    resume_process_threads, terminate_job_handle, wait_iocp_wakeup_handle, WindowsHandle,
    WindowsJobHandle,
};
#[cfg(unix)]
use crate::process_os::{
    create_wake_pipe, enumerate_os_snapshots, is_app_bundle_program, is_rjdesktop_bundled_program,
    now_unix_micros, process_env_has_marker, read_process_start_micros,
    read_process_start_time_and_micros, read_unix_pgid, read_unix_sid, OsProcSnapshot,
};
#[cfg(target_os = "macos")]
use crate::process_os::{drain_pipe, read_single_proc_group_session, set_cloexec, sleep_with_stop};
pub use crate::process_os::{
    is_pid_alive, read_process_parent_pid, read_process_program, read_process_start_time,
    read_process_start_time_ticks,
};

/// Fallback scan interval (2–5 s per R14-mini §4) complementing kqueue `NOTE_FORK` on macOS
/// and `/proc` polling on Linux.
#[cfg(unix)]
const TRACKER_FALLBACK_INTERVAL: Duration = Duration::from_millis(3000);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DisplayedProcess {
    pub pid: u32,
    pub start_time: Option<String>,
    pub program: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MarkedProcessInfo {
    pub pid: u32,
    pub start_time: String,
    pub program: String,
    pub is_app: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessStopResult {
    ExitedCleanly {
        exit_code: Option<i32>,
    },
    Terminated {
        exit_code: Option<i32>,
    },
    OutcomeUnknown {
        reason: String,
        alive_processes: Vec<DisplayedProcess>,
    },
}

#[cfg(unix)]
#[derive(Debug, Clone)]
pub(crate) struct TrackedProcess {
    pub pid: u32,
    pub start_time: String,
    pub pgid: i32,
    pub sid: i32,
}

#[cfg(unix)]
#[derive(Debug, Clone)]
pub(crate) struct GroupSessionEntry {
    pub leader_start_time: Option<String>,
    pub anchor_start_time_us: u64,
}

#[cfg(unix)]
#[derive(Debug, Clone)]
pub(crate) struct ProcessLedger {
    pub roots: BTreeMap<u32, TrackedProcess>,
    pub descendants: BTreeMap<u32, TrackedProcess>,
    pub pgids: BTreeMap<i32, GroupSessionEntry>,
    pub sids: BTreeMap<i32, GroupSessionEntry>,
    /// PIDs, PGIDs, and SIDs already judged as reused; never re-added (P1-13).
    pub reused_pids: BTreeSet<u32>,
    pub reused_pgids: BTreeSet<i32>,
    pub reused_sids: BTreeSet<i32>,
    pub host_pgid: i32,
    pub host_sid: i32,
    pub run_started_at_us: u64,
}

#[cfg(unix)]
impl ProcessLedger {
    fn new(host_pgid: i32, host_sid: i32, run_started_at_us: u64) -> Self {
        Self {
            roots: BTreeMap::new(),
            descendants: BTreeMap::new(),
            pgids: BTreeMap::new(),
            sids: BTreeMap::new(),
            reused_pids: BTreeSet::new(),
            reused_pgids: BTreeSet::new(),
            reused_sids: BTreeSet::new(),
            host_pgid,
            host_sid,
            run_started_at_us,
        }
    }

    fn contains_pid(&self, pid: u32) -> bool {
        self.roots.contains_key(&pid) || self.descendants.contains_key(&pid)
    }

    fn all_recorded_pids(&self) -> Vec<u32> {
        let mut out: BTreeSet<u32> = self.roots.keys().copied().collect();
        out.extend(self.descendants.keys().copied());
        out.into_iter().collect()
    }

    fn record_group(
        &mut self,
        pgid: i32,
        leader_start_time: Option<String>,
        anchor_start_time_us: u64,
    ) {
        if pgid <= 1 || pgid == self.host_pgid || self.reused_pgids.contains(&pgid) {
            return;
        }
        Self::insert_group_session(
            &mut self.pgids,
            pgid,
            leader_start_time,
            anchor_start_time_us,
        );
    }

    fn record_session(
        &mut self,
        sid: i32,
        leader_start_time: Option<String>,
        anchor_start_time_us: u64,
    ) {
        if sid <= 1 || sid == self.host_sid || self.reused_sids.contains(&sid) {
            return;
        }
        Self::insert_group_session(&mut self.sids, sid, leader_start_time, anchor_start_time_us);
    }

    fn insert_group_session(
        map: &mut BTreeMap<i32, GroupSessionEntry>,
        id: i32,
        leader_start_time: Option<String>,
        anchor_start_time_us: u64,
    ) {
        if let Some(existing) = map.get_mut(&id) {
            // Never backfill `None` with a later leader start time (P1-13a).
            if anchor_start_time_us < existing.anchor_start_time_us {
                existing.anchor_start_time_us = anchor_start_time_us;
            }
        } else {
            map.insert(
                id,
                GroupSessionEntry {
                    leader_start_time,
                    anchor_start_time_us,
                },
            );
        }
    }
}

/// Platform-specific process supervision handle (independent Unix session/ledger or Windows Job Object).
pub struct SupervisedProcess {
    child: Option<Child>,
    pid: u32,
    start_time_token: Option<String>,
    run_marker: Option<String>,
    reaped: bool,
    exit_code: Option<i32>,
    extra_children: Vec<Child>,
    extra_root_start_times: BTreeMap<u32, String>,
    reaped_extra_roots: BTreeSet<u32>,
    #[cfg(unix)]
    ledger: Arc<Mutex<ProcessLedger>>,
    #[cfg(unix)]
    tracker_stop: Arc<AtomicBool>,
    #[cfg(unix)]
    tracker_wake_write_fd: Arc<Mutex<Option<i32>>>,
    #[cfg(unix)]
    tracker_handle: Option<std::thread::JoinHandle<()>>,
    #[cfg(windows)]
    job_handle: Option<WindowsJobHandle>,
    #[cfg(windows)]
    iocp_handle: Option<WindowsHandle>,
    #[cfg(windows)]
    windows_unconfirmed_pids: Vec<(u32, Option<String>, String)>,
    simulate_enumeration_failure: Arc<AtomicBool>,
    simulate_enumeration_failure_countdown: Arc<AtomicIsize>,
    simulate_member_status_unreadable: Arc<AtomicBool>,
    simulate_signal_eperm: Arc<AtomicBool>,
    #[cfg(windows)]
    simulate_job_query_failure: Arc<AtomicBool>,
    #[cfg(windows)]
    simulate_windows_job_assign_failure: Arc<AtomicBool>,
    #[cfg(unix)]
    test_pgid_sid_overrides: Arc<Mutex<BTreeMap<u32, (i32, i32)>>>,
}

#[cfg(unix)]
impl Drop for SupervisedProcess {
    fn drop(&mut self) {
        self.stop_descendant_tracker();
    }
}

impl SupervisedProcess {
    fn from_child_with_handles(
        child: Child,
        pid: u32,
        #[cfg(unix)] before_spawn_us: u64,
        #[cfg(windows)] job_handle: Option<WindowsJobHandle>,
        #[cfg(windows)] iocp_handle: Option<WindowsHandle>,
    ) -> Self {
        let start_time_token = read_process_start_time(pid);

        #[cfg(unix)]
        let ledger = {
            let host_pgid = unsafe { libc::getpgrp() };
            let host_sid = unsafe { libc::getsid(0) };
            let root_start_us = read_process_start_micros(pid).unwrap_or(before_spawn_us);
            let mut l = ProcessLedger::new(host_pgid, host_sid, root_start_us.min(before_spawn_us));
            if let Some(tok) = start_time_token.clone() {
                let pgid = read_unix_pgid(pid).unwrap_or(0);
                let sid = read_unix_sid(pid).unwrap_or(0);
                l.roots.insert(
                    pid,
                    TrackedProcess {
                        pid,
                        start_time: tok.clone(),
                        pgid,
                        sid,
                    },
                );
                if pgid > 1 && pgid != host_pgid {
                    let ltok = read_process_start_time(pgid as u32).or_else(|| Some(tok.clone()));
                    l.record_group(pgid, ltok, root_start_us);
                }
                if sid > 1 && sid != host_sid {
                    let ltok = read_process_start_time(sid as u32).or(Some(tok));
                    l.record_session(sid, ltok, root_start_us);
                }
            }
            Arc::new(Mutex::new(l))
        };

        Self {
            child: Some(child),
            pid,
            start_time_token,
            run_marker: None,
            reaped: false,
            exit_code: None,
            extra_children: Vec::new(),
            extra_root_start_times: BTreeMap::new(),
            reaped_extra_roots: BTreeSet::new(),
            #[cfg(unix)]
            ledger,
            #[cfg(unix)]
            tracker_stop: Arc::new(AtomicBool::new(false)),
            #[cfg(unix)]
            tracker_wake_write_fd: Arc::new(Mutex::new(None)),
            #[cfg(unix)]
            tracker_handle: None,
            #[cfg(windows)]
            job_handle,
            #[cfg(windows)]
            iocp_handle,
            #[cfg(windows)]
            windows_unconfirmed_pids: Vec::new(),
            simulate_enumeration_failure: Arc::new(AtomicBool::new(false)),
            simulate_enumeration_failure_countdown: Arc::new(AtomicIsize::new(-1)),
            simulate_member_status_unreadable: Arc::new(AtomicBool::new(false)),
            simulate_signal_eperm: Arc::new(AtomicBool::new(false)),
            #[cfg(windows)]
            simulate_job_query_failure: Arc::new(AtomicBool::new(false)),
            #[cfg(windows)]
            simulate_windows_job_assign_failure: Arc::new(AtomicBool::new(false)),
            #[cfg(unix)]
            test_pgid_sid_overrides: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Spawns `cmd` inside an independent session (`setsid()` on Unix) or restricted
    /// Job Object (`KILL_ON_JOB_CLOSE`, breakaway disabled) on Windows.
    pub fn spawn(mut cmd: Command) -> Result<Self, SupervisorError> {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_SUSPENDED);
        }

        #[cfg(unix)]
        let before_spawn_us = now_unix_micros();

        let child = {
            #[cfg(windows)]
            let _spawn_guard = rj_env_runtime::acquire_windows_child_spawn_lock();
            cmd.spawn().map_err(|e| {
                SupervisorError::SpawnFailed(format!("failed to spawn process: {e}"))
            })?
        };
        let pid = child.id();

        #[cfg(windows)]
        let (job_handle, iocp_handle) =
            match assign_to_restricted_job(&child).and_then(|(job, iocp)| {
                resume_process_threads(pid)?;
                Ok((job, iocp))
            }) {
                Ok((j, i)) => (Some(j), i),
                Err(e) => {
                    let mut c = child;
                    let _ = c.kill();
                    let _ = c.wait();
                    return Err(e);
                }
            };

        Ok(Self::from_child_with_handles(
            child,
            pid,
            #[cfg(unix)]
            before_spawn_us,
            #[cfg(windows)]
            job_handle,
            #[cfg(windows)]
            iocp_handle,
        ))
    }

    /// Adopts an already-spawned `Child` into supervision.
    /// Never records host's own pgid/sid or 0/1 into the ledger.
    #[cfg_attr(not(windows), allow(unused_mut))]
    pub fn adopt(mut child: Child) -> Result<Self, SupervisorError> {
        let pid = child.id();
        #[cfg(windows)]
        let (job_handle, iocp_handle) = match assign_to_restricted_job(&child) {
            Ok((j, i)) => (Some(j), i),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };
        #[cfg(unix)]
        let now_us = now_unix_micros();

        Ok(Self::from_child_with_handles(
            child,
            pid,
            #[cfg(unix)]
            now_us,
            #[cfg(windows)]
            job_handle,
            #[cfg(windows)]
            iocp_handle,
        ))
    }

    pub fn set_run_marker(&mut self, marker: Option<String>) {
        self.run_marker = marker;
    }

    pub fn run_marker(&self) -> Option<&str> {
        self.run_marker.as_deref()
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn start_time_token(&self) -> Option<&str> {
        self.start_time_token.as_deref()
    }

    pub fn is_reaped(&self) -> bool {
        self.reaped
    }

    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    /// Registers an additional managed root or known descendant with a fixed `(pid, start_time)`.
    /// Never re-registers a bare PID after reuse detection (P1-13b).
    /// On Windows, failing to open or assign a live/unreadable process to the Job records it
    /// as unconfirmed and returns an error instead of silently ignoring the failure (P2-58).
    pub fn register_tracked_pid_fixed(
        &mut self,
        pid: u32,
        expected_start_time: Option<&str>,
        as_root: bool,
    ) -> Result<(), SupervisorError> {
        if pid <= 1 || pid == std::process::id() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            let Some(tok) = read_process_start_time(pid) else {
                return Ok(());
            };
            if let Some(exp) = expected_start_time {
                if tok != exp {
                    if let Ok(mut guard) = self.ledger.lock() {
                        guard.reused_pids.insert(pid);
                        guard.descendants.remove(&pid);
                    }
                    return Ok(());
                }
            }
            let start_us = read_process_start_micros(pid).unwrap_or_else(now_unix_micros);
            let pgid = read_unix_pgid(pid).unwrap_or(0);
            let sid = read_unix_sid(pid).unwrap_or(0);
            if let Ok(mut guard) = self.ledger.lock() {
                if guard.reused_pids.contains(&pid) {
                    return Ok(());
                }
                let tp = TrackedProcess {
                    pid,
                    start_time: tok.clone(),
                    pgid,
                    sid,
                };
                if as_root {
                    guard.roots.insert(pid, tp);
                } else {
                    guard.descendants.entry(pid).or_insert(tp);
                }
                let l_pgid = read_process_start_time(pgid as u32);
                guard.record_group(pgid, l_pgid, start_us);
                let l_sid = read_process_start_time(sid as u32);
                guard.record_session(sid, l_sid, start_us);
            }
            self.wake_tracker();
            Ok(())
        }
        #[cfg(windows)]
        {
            let _ = as_root;
            if let Some(exp) = expected_start_time {
                match read_process_start_time(pid) {
                    Some(actual) if actual != exp => return Ok(()),
                    Some(_) => {}
                    None => {
                        if !is_pid_alive(pid) {
                            return Ok(());
                        }
                        let reason =
                            format!("tracked pid {pid} start_time unreadable while still alive");
                        self.record_windows_unconfirmed(pid, Some(exp.to_string()), reason.clone());
                        return Err(SupervisorError::InvalidState {
                            run_id: format!("pid:{}", self.pid),
                            reason,
                        });
                    }
                }
            }
            if self
                .simulate_windows_job_assign_failure
                .load(Ordering::Relaxed)
            {
                if !is_pid_alive(pid) {
                    return Ok(());
                }
                let reason = format!(
                    "simulated Windows OpenProcess/AssignProcessToJobObject failure for pid {pid}"
                );
                self.record_windows_unconfirmed(
                    pid,
                    expected_start_time.map(str::to_string),
                    reason.clone(),
                );
                return Err(SupervisorError::SpawnFailed(reason));
            }
            let Some(job) = self.job_handle.as_ref() else {
                if pid != self.pid && is_pid_alive(pid) {
                    let reason =
                        format!("Windows Job handle missing when registering live pid {pid}");
                    self.record_windows_unconfirmed(
                        pid,
                        expected_start_time.map(str::to_string),
                        reason.clone(),
                    );
                    return Err(SupervisorError::InvalidState {
                        run_id: format!("pid:{}", self.pid),
                        reason,
                    });
                }
                return Ok(());
            };
            let proc_h = match open_process_for_job(pid) {
                Ok(h) => h,
                Err(e) => {
                    if !is_pid_alive(pid) {
                        return Ok(());
                    }
                    let reason = format!("OpenProcess({pid}) failed for live process: {e}");
                    self.record_windows_unconfirmed(
                        pid,
                        expected_start_time.map(str::to_string),
                        reason.clone(),
                    );
                    return Err(SupervisorError::SpawnFailed(reason));
                }
            };
            let ok = unsafe {
                windows_sys::Win32::System::JobObjects::AssignProcessToJobObject(
                    job.0 as windows_sys::Win32::Foundation::HANDLE,
                    proc_h.0 as windows_sys::Win32::Foundation::HANDLE,
                )
            };
            if ok == 0 {
                let os_err = std::io::Error::last_os_error();
                if !is_pid_alive(pid) {
                    return Ok(());
                }
                let reason =
                    format!("AssignProcessToJobObject({pid}) failed for live process: {os_err}");
                self.record_windows_unconfirmed(
                    pid,
                    expected_start_time.map(str::to_string),
                    reason.clone(),
                );
                return Err(SupervisorError::SpawnFailed(reason));
            }
            Ok(())
        }
    }

    #[cfg(windows)]
    fn record_windows_unconfirmed(
        &mut self,
        pid: u32,
        expected_start_time: Option<String>,
        reason: String,
    ) {
        if !self
            .windows_unconfirmed_pids
            .iter()
            .any(|(p, _, _)| *p == pid)
        {
            self.windows_unconfirmed_pids
                .push((pid, expected_start_time, reason));
        }
    }

    /// Registers an additional managed root or known descendant PID into the Run's ledger.
    pub fn register_tracked_pid(&mut self, pid: u32, as_root: bool) {
        let tok = read_process_start_time(pid);
        let _ = self.register_tracked_pid_fixed(pid, tok.as_deref(), as_root);
    }

    /// Spawns and binds an additional managed root (e.g. stdio MCP, managed Git, browser)
    /// into this Run's supervision with an independent session (`setsid`) or Job Object.
    pub fn spawn_additional_root(&mut self, cmd: Command) -> Result<u32, SupervisorError> {
        #[cfg(windows)]
        let _spawn_guard = rj_env_runtime::acquire_windows_child_spawn_lock();
        self.spawn_additional_root_unlocked(cmd)
    }

    pub(crate) fn spawn_additional_root_unlocked(
        &mut self,
        mut cmd: Command,
    ) -> Result<u32, SupervisorError> {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_SUSPENDED);
        }
        let child = cmd.spawn().map_err(|e| {
            SupervisorError::SpawnFailed(format!("failed to spawn managed root: {e}"))
        })?;
        let pid = child.id();
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            if let Some(job) = self.job_handle.as_ref() {
                let ok = unsafe {
                    windows_sys::Win32::System::JobObjects::AssignProcessToJobObject(
                        job.0 as windows_sys::Win32::Foundation::HANDLE,
                        child.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE,
                    )
                };
                if ok == 0 {
                    let mut c = child;
                    let _ = c.kill();
                    let _ = c.wait();
                    return Err(SupervisorError::SpawnFailed(
                        "AssignProcessToJobObject failed for additional managed root".into(),
                    ));
                }
            }
            resume_process_threads(pid)?;
        }
        if let Some(tok) = read_process_start_time(pid) {
            self.extra_root_start_times.insert(pid, tok.clone());
            let _ = self.register_tracked_pid_fixed(pid, Some(&tok), true);
        } else {
            self.register_tracked_pid(pid, true);
        }
        self.extra_children.push(child);
        Ok(pid)
    }

    /// Returns `(start_time_token, already_reaped)` for an additional managed root spawned by
    /// `spawn_additional_root`.
    pub fn extra_root_info(&self, pid: u32) -> Option<(Option<String>, bool)> {
        if !self.extra_children.iter().any(|c| c.id() == pid) {
            return None;
        }
        Some((
            self.extra_root_start_times.get(&pid).cloned(),
            self.reaped_extra_roots.contains(&pid),
        ))
    }

    /// Non-blocking wait on a specific additional managed root (only call after IPC/lineage checks).
    pub fn try_wait_extra_root(&mut self, pid: u32) -> Result<Option<ExitStatus>, SupervisorError> {
        let Some(extra) = self.extra_children.iter_mut().find(|c| c.id() == pid) else {
            return Err(SupervisorError::InvalidState {
                run_id: format!("pid:{}", self.pid),
                reason: format!("extra managed root pid {pid} not found"),
            });
        };
        match extra.try_wait() {
            Ok(Some(status)) => {
                self.reaped_extra_roots.insert(pid);
                Ok(Some(status))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(SupervisorError::InvalidState {
                run_id: format!("pid:{}", self.pid),
                reason: format!("try_wait on extra root {pid} failed: {e}"),
            }),
        }
    }

    #[cfg(unix)]
    pub fn tracked_descendants_pids(&self) -> Vec<u32> {
        self.ledger
            .lock()
            .map(|g| g.descendants.keys().copied().collect())
            .unwrap_or_default()
    }

    #[cfg(unix)]
    pub fn start_descendant_tracker(&mut self) {
        if self.tracker_handle.is_some() {
            return;
        }
        self.tracker_stop.store(false, Ordering::SeqCst);
        let ledger = self.ledger.clone();
        let stop_flag = self.tracker_stop.clone();
        let wake_fd_slot = self.tracker_wake_write_fd.clone();
        let sim_fail = self.simulate_enumeration_failure.clone();
        let sim_cd = self.simulate_enumeration_failure_countdown.clone();
        let sim_unreadable = self.simulate_member_status_unreadable.clone();
        let overrides = self.test_pgid_sid_overrides.clone();
        let main_pid = self.pid;
        let main_start = self.start_time_token.clone();

        #[cfg(unix)]
        let (wake_r, wake_w) = create_wake_pipe();
        if let Ok(mut g) = wake_fd_slot.lock() {
            *g = wake_w;
        }

        let handle = std::thread::spawn(move || {
            #[cfg(target_os = "macos")]
            let kq = unsafe {
                let fd = libc::kqueue();
                if fd >= 0 {
                    set_cloexec(fd);
                    if let Some(rfd) = wake_r {
                        let mut ev: libc::kevent = std::mem::zeroed();
                        ev.ident = rfd as usize;
                        ev.filter = libc::EVFILT_READ;
                        ev.flags = libc::EV_ADD | libc::EV_CLEAR;
                        let _ = libc::kevent(fd, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null());
                    }
                    Some(fd)
                } else {
                    None
                }
            };
            #[cfg(target_os = "macos")]
            let mut registered_kq_pids: BTreeSet<u32> = BTreeSet::new();

            while !stop_flag.load(Ordering::SeqCst) {
                let skip_scan =
                    sim_fail.load(Ordering::Relaxed) || sim_cd.load(Ordering::Relaxed) >= 0;
                if !skip_scan {
                    let ov = overrides.lock().map(|g| g.clone()).unwrap_or_default();
                    let _ = scan_and_update_ledger(
                        main_pid,
                        main_start.as_deref(),
                        false,
                        &ledger,
                        sim_unreadable.load(Ordering::Relaxed),
                        &ov,
                    );
                }

                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }

                #[cfg(target_os = "macos")]
                {
                    let all_pids = ledger
                        .lock()
                        .map(|g| g.all_recorded_pids())
                        .unwrap_or_default();
                    if let Some(kq_fd) = kq {
                        let mut newly_added = false;
                        for &p in &all_pids {
                            if !registered_kq_pids.contains(&p) {
                                unsafe {
                                    let mut ev: libc::kevent = std::mem::zeroed();
                                    ev.ident = p as usize;
                                    ev.filter = libc::EVFILT_PROC;
                                    ev.flags = libc::EV_ADD | libc::EV_CLEAR;
                                    ev.fflags = libc::NOTE_FORK;
                                    let _ = libc::kevent(
                                        kq_fd,
                                        &ev,
                                        1,
                                        std::ptr::null_mut(),
                                        0,
                                        std::ptr::null(),
                                    );
                                }
                                registered_kq_pids.insert(p);
                                newly_added = true;
                            }
                        }
                        registered_kq_pids.retain(|p| all_pids.contains(p));

                        if newly_added && !skip_scan {
                            // Refresh pgid/sid of already recorded PIDs since `setsid()` occurs after `fork()`.
                            refresh_recorded_groups_and_sessions(&ledger);
                        }

                        if !stop_flag.load(Ordering::SeqCst) {
                            let ts = libc::timespec {
                                tv_sec: TRACKER_FALLBACK_INTERVAL.as_secs() as libc::time_t,
                                tv_nsec: TRACKER_FALLBACK_INTERVAL.subsec_nanos() as libc::c_long,
                            };
                            let mut out: libc::kevent = unsafe { std::mem::zeroed() };
                            let n = unsafe {
                                libc::kevent(kq_fd, std::ptr::null(), 0, &mut out, 1, &ts)
                            };
                            if n > 0 && out.filter == libc::EVFILT_READ {
                                if let Some(rfd) = wake_r {
                                    drain_pipe(rfd);
                                }
                            }
                        }
                    } else {
                        sleep_with_stop(&stop_flag, TRACKER_FALLBACK_INTERVAL);
                    }
                }

                #[cfg(not(target_os = "macos"))]
                {
                    wait_pipe_or_timeout(wake_r, &stop_flag, TRACKER_FALLBACK_INTERVAL);
                }
            }

            #[cfg(target_os = "macos")]
            if let Some(kq_fd) = kq {
                unsafe {
                    libc::close(kq_fd);
                }
            }
            if let Some(rfd) = wake_r {
                unsafe {
                    libc::close(rfd);
                }
            }
            if let Ok(mut g) = wake_fd_slot.lock() {
                if let Some(wfd) = g.take() {
                    unsafe {
                        libc::close(wfd);
                    }
                }
            }
        });
        self.tracker_handle = Some(handle);
    }

    #[cfg(unix)]
    fn wake_tracker(&self) {
        if let Ok(g) = self.tracker_wake_write_fd.lock() {
            if let Some(wfd) = *g {
                let b = [1u8; 1];
                unsafe {
                    libc::write(wfd, b.as_ptr().cast(), 1);
                }
            }
        }
    }

    #[cfg(unix)]
    fn stop_descendant_tracker(&mut self) {
        self.tracker_stop.store(true, Ordering::SeqCst);
        self.wake_tracker();
        if let Some(h) = self.tracker_handle.take() {
            let _ = h.join();
        }
    }

    pub fn take_stdio(&mut self) -> (Option<ChildStdin>, Option<ChildStdout>, Option<ChildStderr>) {
        if let Some(child) = self.child.as_mut() {
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        } else {
            (None, None, None)
        }
    }

    pub fn take_extra_child_stdio(
        &mut self,
        pid: u32,
    ) -> (Option<ChildStdin>, Option<ChildStdout>, Option<ChildStderr>) {
        if let Some(extra) = self.extra_children.iter_mut().find(|c| c.id() == pid) {
            (extra.stdin.take(), extra.stdout.take(), extra.stderr.take())
        } else {
            (None, None, None)
        }
    }

    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>, SupervisorError> {
        #[cfg(unix)]
        for extra in &mut self.extra_children {
            let _ = extra.try_wait();
        }
        #[cfg(windows)]
        for extra in &mut self.extra_children {
            let _ = extra.try_wait();
        }
        if self.reaped {
            return Ok(None);
        }
        let Some(child) = self.child.as_mut() else {
            return Ok(None);
        };
        match child.try_wait() {
            Ok(Some(status)) => {
                self.reaped = true;
                self.exit_code = status.code();
                Ok(Some(status))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(SupervisorError::InvalidState {
                run_id: format!("pid:{}", self.pid),
                reason: format!("try_wait failed: {e}"),
            }),
        }
    }

    pub fn wait_reap(&mut self) -> Result<Option<i32>, SupervisorError> {
        #[cfg(unix)]
        for extra in &mut self.extra_children {
            let _ = extra.try_wait();
        }
        if self.reaped {
            return Ok(self.exit_code);
        }
        let Some(child) = self.child.as_mut() else {
            return Ok(self.exit_code);
        };
        let status = child.wait().map_err(|e| SupervisorError::InvalidState {
            run_id: format!("pid:{}", self.pid),
            reason: format!("wait failed: {e}"),
        })?;
        self.reaped = true;
        self.exit_code = status.code();
        Ok(self.exit_code)
    }

    pub fn wait_reap_timeout(&mut self, timeout: Duration) -> Result<Option<i32>, SupervisorError> {
        let deadline = Instant::now() + timeout;
        loop {
            for extra in &mut self.extra_children {
                let _ = extra.try_wait();
            }
            if !self.reaped {
                if let Some(status) = self.try_wait()? {
                    return Ok(status.code());
                }
            } else {
                return Ok(self.exit_code);
            }
            if Instant::now() >= deadline {
                return Err(SupervisorError::InvalidState {
                    run_id: format!("pid:{}", self.pid),
                    reason: format!("timed out waiting for pid {} to be reaped", self.pid),
                });
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Checks whether the supervised process or any verified kinship descendant/member is alive,
    /// or if enumeration/status fails (fail-closed -> `true`).
    pub fn is_alive_or_descendants(&mut self, extra_pids: &[(u32, String)]) -> bool {
        if !self.reaped {
            match self.try_wait() {
                Ok(Some(_)) => {}
                Ok(None) => return true,
                Err(_) => return true,
            }
        }
        #[cfg(unix)]
        {
            for (dpid, dstart) in extra_pids {
                let _ = self.register_tracked_pid_fixed(*dpid, Some(dstart), false);
            }
            if self.check_enumeration_injection().is_err() {
                return true;
            }
            let sim_unreadable = self
                .simulate_member_status_unreadable
                .load(Ordering::Relaxed);
            let ov = self
                .test_pgid_sid_overrides
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            match scan_and_update_ledger(
                self.pid,
                self.start_time_token.as_deref(),
                self.reaped,
                &self.ledger,
                sim_unreadable,
                &ov,
            ) {
                Ok(snap) => !snap.verified_alive.is_empty(),
                Err(_) => true,
            }
        }
        #[cfg(windows)]
        {
            if self.simulate_enumeration_failure.load(Ordering::Relaxed)
                || self.simulate_job_query_failure.load(Ordering::Relaxed)
            {
                return true;
            }
            if !self.windows_unconfirmed_alive_processes().is_empty() {
                return true;
            }
            for (dpid, dstart) in extra_pids {
                if is_pid_alive(*dpid)
                    && read_process_start_time(*dpid).as_deref() == Some(dstart.as_str())
                {
                    return true;
                }
            }
            match self.query_job_active_processes() {
                Ok(active) => active > 0,
                Err(_) => true,
            }
        }
    }

    /// Stops all managed roots and verified kinship processes (ledger descendants,
    /// non-reused pgid/sid members) using per-PID verification and signaling.
    /// Keeps the observation tracker running throughout the stop grace period (M-08).
    pub fn stop_and_reap(
        &mut self,
        extra_pids: &[(u32, String)],
        grace_period: Duration,
    ) -> ProcessStopResult {
        if !self.reaped {
            let _ = self.try_wait();
        }
        let main_already_reaped = self.reaped;

        #[cfg(unix)]
        {
            for (dpid, dstart) in extra_pids {
                let _ = self.register_tracked_pid_fixed(*dpid, Some(dstart), false);
            }

            if let Err(reason) = self.check_enumeration_injection() {
                self.stop_descendant_tracker();
                return ProcessStopResult::OutcomeUnknown {
                    reason,
                    alive_processes: self.snapshot_ledger_alive(),
                };
            }

            let sim_unreadable = self
                .simulate_member_status_unreadable
                .load(Ordering::Relaxed);
            let sim_eperm = self.simulate_signal_eperm.load(Ordering::Relaxed);
            let ov = self
                .test_pgid_sid_overrides
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();

            if main_already_reaped {
                match scan_and_update_ledger(
                    self.pid,
                    self.start_time_token.as_deref(),
                    true,
                    &self.ledger,
                    sim_unreadable,
                    &ov,
                ) {
                    Err(reason) => {
                        self.stop_descendant_tracker();
                        return ProcessStopResult::OutcomeUnknown {
                            reason,
                            alive_processes: self.snapshot_ledger_alive(),
                        };
                    }
                    Ok(snap) if snap.verified_alive.is_empty() => {
                        self.stop_descendant_tracker();
                        return ProcessStopResult::ExitedCleanly {
                            exit_code: self.exit_code,
                        };
                    }
                    Ok(_) => {}
                }
            }

            // Ensure tracker stays active during SIGTERM + grace window (M-08).
            if self.tracker_handle.is_none() {
                self.start_descendant_tracker();
            }

            // Initial SIGTERM per verified PID (never blind killpg).
            if let Ok(snap) = scan_and_update_ledger(
                self.pid,
                self.start_time_token.as_deref(),
                self.reaped,
                &self.ledger,
                sim_unreadable,
                &ov,
            ) {
                for target in &snap.verified_alive {
                    let _ = safe_signal_verified_pid(target, libc::SIGTERM, sim_eperm);
                }
            }

            let deadline = Instant::now() + grace_period;
            while Instant::now() < deadline {
                if !self.reaped {
                    let _ = self.try_wait();
                }
                if self.reaped {
                    if let Ok(snap) = scan_and_update_ledger(
                        self.pid,
                        self.start_time_token.as_deref(),
                        true,
                        &self.ledger,
                        sim_unreadable,
                        &ov,
                    ) {
                        if snap.verified_alive.is_empty() {
                            break;
                        }
                        for target in &snap.verified_alive {
                            let _ = safe_signal_verified_pid(target, libc::SIGTERM, sim_eperm);
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(25));
            }

            // Escalate to SIGKILL for main process and extra children if not reaped yet.
            if !self.reaped {
                let mut main_kill_err = None;
                if let Some(tok) = self.start_time_token.clone() {
                    let target = VerifiedSignalTarget {
                        pid: self.pid,
                        expected_start_time: Some(tok),
                        anchor_start_time_us: 0,
                    };
                    if let SignalStatus::Failed(errno) =
                        safe_signal_verified_pid(&target, libc::SIGKILL, false)
                    {
                        main_kill_err = Some(errno);
                    }
                }
                if let Err(e) = self.wait_reap_timeout(Duration::from_secs(3)) {
                    self.stop_descendant_tracker();
                    let detail = main_kill_err
                        .map(|en| format!(" (SIGKILL errno={en})"))
                        .unwrap_or_default();
                    return ProcessStopResult::OutcomeUnknown {
                        reason: format!("waitpid failed after SIGKILL{detail}: {e}"),
                        alive_processes: self.snapshot_ledger_alive(),
                    };
                }
            }

            // Stabilization window: keep tracker active while killing any newly observed
            // descendants (e.g., spawned in SIGTERM handler) and confirming 2 consecutive clean scans.
            let stabilize_deadline = Instant::now() + Duration::from_secs(3);
            let mut consecutive_clean = 0u8;
            let mut last_signal_error: Option<String> = None;

            loop {
                if let Err(reason) = self.check_enumeration_injection() {
                    self.stop_descendant_tracker();
                    return ProcessStopResult::OutcomeUnknown {
                        reason,
                        alive_processes: self.snapshot_ledger_alive(),
                    };
                }

                let snap = match scan_and_update_ledger(
                    self.pid,
                    self.start_time_token.as_deref(),
                    self.reaped,
                    &self.ledger,
                    sim_unreadable,
                    &ov,
                ) {
                    Ok(s) => s,
                    Err(reason) => {
                        self.stop_descendant_tracker();
                        return ProcessStopResult::OutcomeUnknown {
                            reason,
                            alive_processes: self.snapshot_ledger_alive(),
                        };
                    }
                };

                let mut any_alive = !snap.verified_alive.is_empty();
                let mut current_signal_err = None;
                for target in &snap.verified_alive {
                    match safe_signal_verified_pid(target, libc::SIGKILL, sim_eperm) {
                        SignalStatus::Sent => {}
                        SignalStatus::AlreadyExited => {
                            // ESRCH is the ONLY error treated as already exited.
                        }
                        SignalStatus::ReusedOrUnrelated => {
                            // Do not signal reused PIDs.
                        }
                        SignalStatus::StatusUnreadable => {
                            self.stop_descendant_tracker();
                            return ProcessStopResult::OutcomeUnknown {
                                reason: format!("member pid {} status unreadable", target.pid),
                                alive_processes: self.snapshot_ledger_alive(),
                            };
                        }
                        SignalStatus::Failed(errno) => {
                            any_alive = true;
                            current_signal_err = Some(format!(
                                "kill({}, SIGKILL) failed with errno {}",
                                target.pid, errno
                            ));
                        }
                    }
                }
                if current_signal_err.is_some() {
                    last_signal_error = current_signal_err.clone();
                } else if !any_alive {
                    // Clear stale transient signal errors once all members are gone (P2-51).
                    last_signal_error = None;
                }

                // Reap any tracked extra managed root children.
                for extra in &mut self.extra_children {
                    let _ = extra.try_wait();
                }

                if !any_alive && current_signal_err.is_none() {
                    consecutive_clean += 1;
                    if consecutive_clean >= 2 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(60));
                    continue;
                }

                consecutive_clean = 0;
                if Instant::now() >= stabilize_deadline {
                    self.stop_descendant_tracker();
                    let alive = self.snapshot_ledger_alive();
                    let reason = last_signal_error.unwrap_or_else(|| {
                        format!(
                            "run processes still alive after SIGKILL stabilization window (count={})",
                            alive.len()
                        )
                    });
                    return ProcessStopResult::OutcomeUnknown {
                        reason,
                        alive_processes: alive,
                    };
                }
                std::thread::sleep(Duration::from_millis(50));
            }

            self.stop_descendant_tracker();
            if main_already_reaped && last_signal_error.is_none() {
                // Main had exited before stop_and_reap, though descendants may have been terminated.
                ProcessStopResult::Terminated {
                    exit_code: self.exit_code,
                }
            } else {
                ProcessStopResult::Terminated {
                    exit_code: self.exit_code,
                }
            }
        }

        #[cfg(windows)]
        {
            let _ = grace_period;
            for (dpid, dstart) in extra_pids {
                let _ = self.register_tracked_pid_fixed(*dpid, Some(dstart), false);
            }
            if let Err(reason) = self.check_enumeration_injection() {
                return ProcessStopResult::OutcomeUnknown {
                    reason,
                    alive_processes: self.windows_unconfirmed_alive_processes(),
                };
            }
            if self.simulate_job_query_failure.load(Ordering::Relaxed) {
                return ProcessStopResult::OutcomeUnknown {
                    reason: "simulated Windows Job query failure".into(),
                    alive_processes: self.windows_unconfirmed_alive_processes(),
                };
            }
            if main_already_reaped {
                match self.query_job_active_processes() {
                    Ok(0) => {
                        let unconfirmed = self.windows_unconfirmed_alive_processes();
                        if unconfirmed.is_empty() {
                            return ProcessStopResult::ExitedCleanly {
                                exit_code: self.exit_code,
                            };
                        }
                        let reason = unconfirmed
                            .iter()
                            .map(|d| d.reason.as_str())
                            .collect::<Vec<_>>()
                            .join("; ");
                        return ProcessStopResult::OutcomeUnknown {
                            reason,
                            alive_processes: unconfirmed,
                        };
                    }
                    Ok(_) => {}
                    Err(e) => {
                        return ProcessStopResult::OutcomeUnknown {
                            reason: e,
                            alive_processes: self.windows_unconfirmed_alive_processes(),
                        };
                    }
                }
            }
            if self.simulate_signal_eperm.load(Ordering::Relaxed) {
                return ProcessStopResult::OutcomeUnknown {
                    reason: "simulated TerminateJobObject access denied".into(),
                    alive_processes: vec![DisplayedProcess {
                        pid: self.pid,
                        start_time: self.start_time_token.clone(),
                        program: None,
                        reason: "signal failed (access denied)".into(),
                    }],
                };
            }
            if let Some(job) = self.job_handle.as_ref() {
                if !terminate_job_handle(job) {
                    return ProcessStopResult::OutcomeUnknown {
                        reason: "TerminateJobObject failed".into(),
                        alive_processes: self.windows_unconfirmed_alive_processes(),
                    };
                }
            } else if let Some(child) = self.child.as_mut() {
                let _ = child.kill();
            }

            if let Err(e) = self.wait_reap_timeout(Duration::from_secs(3)) {
                return ProcessStopResult::OutcomeUnknown {
                    reason: format!(
                        "WaitForSingleObject/wait failed after TerminateJobObject: {e}"
                    ),
                    alive_processes: vec![DisplayedProcess {
                        pid: self.pid,
                        start_time: self.start_time_token.clone(),
                        program: None,
                        reason: "main process handle not reaped".into(),
                    }],
                };
            }

            // Bounded polling of QueryInformationJobObject(ActiveProcesses == 0) using
            // IOCP JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO purely as a wakeup signal (M-19).
            let poll_deadline = Instant::now() + Duration::from_secs(5);
            loop {
                for extra in &mut self.extra_children {
                    let _ = extra.try_wait();
                }
                match self.query_job_active_processes() {
                    Ok(0) if self.reaped => {
                        let unconfirmed = self.windows_unconfirmed_alive_processes();
                        if !unconfirmed.is_empty() {
                            let reason = unconfirmed
                                .iter()
                                .map(|d| d.reason.as_str())
                                .collect::<Vec<_>>()
                                .join("; ");
                            return ProcessStopResult::OutcomeUnknown {
                                reason,
                                alive_processes: unconfirmed,
                            };
                        }
                        return ProcessStopResult::Terminated {
                            exit_code: self.exit_code,
                        };
                    }
                    Ok(active) => {
                        if Instant::now() >= poll_deadline {
                            return ProcessStopResult::OutcomeUnknown {
                                reason: format!(
                                    "Windows Job ActiveProcesses={active} did not reach 0 before timeout"
                                ),
                                alive_processes: self.windows_unconfirmed_alive_processes(),
                            };
                        }
                        wait_iocp_wakeup_handle(self.iocp_handle.as_ref(), 50);
                    }
                    Err(e) => {
                        return ProcessStopResult::OutcomeUnknown {
                            reason: e,
                            alive_processes: self.windows_unconfirmed_alive_processes(),
                        };
                    }
                }
            }
        }
    }

    #[cfg(unix)]
    fn snapshot_ledger_alive(&self) -> Vec<DisplayedProcess> {
        let mut out = Vec::new();
        if let Ok(guard) = self.ledger.lock() {
            for tp in guard.roots.values().chain(guard.descendants.values()) {
                if is_pid_alive(tp.pid)
                    && !is_pid_reused_strict(tp.pid, Some(tp.start_time.as_str()))
                {
                    out.push(DisplayedProcess {
                        pid: tp.pid,
                        start_time: Some(tp.start_time.clone()),
                        program: read_process_program(tp.pid),
                        reason: "kinship process still alive or unconfirmed".to_string(),
                    });
                }
            }
        }
        out
    }

    /// Lists processes outside this Run's kinship ledger that carry this Run's unique
    /// `RJ_RUN_MARKER` in their OS environment (never matching `argv`), excluding RJDeskTop's
    /// own bundled programs (M-11, M-12).
    pub fn list_marked_only_processes(
        &self,
        bundled_program_dirs: &[PathBuf],
    ) -> Result<Vec<MarkedProcessInfo>, SupervisorError> {
        let Some(marker) = self.run_marker.as_deref() else {
            return Ok(Vec::new());
        };
        #[cfg(unix)]
        {
            let self_pid = std::process::id();
            let ledger_guard = self
                .ledger
                .lock()
                .map_err(|_| SupervisorError::InvalidState {
                    run_id: format!("pid:{}", self.pid),
                    reason: "ledger mutex poisoned".into(),
                })?;
            let snaps =
                enumerate_os_snapshots(&BTreeMap::new()).map_err(SupervisorError::CleanupFailed)?;
            let mut out = Vec::new();
            for snap in snaps {
                if snap.pid <= 1 || snap.pid == self_pid {
                    continue;
                }
                if ledger_guard.contains_pid(snap.pid) {
                    continue;
                }
                if snap.pgid > 1 && ledger_guard.pgids.contains_key(&snap.pgid) {
                    continue;
                }
                if snap.sid > 1 && ledger_guard.sids.contains_key(&snap.sid) {
                    continue;
                }
                if !process_env_has_marker(snap.pid, "RJ_RUN_MARKER", marker) {
                    continue;
                }
                let program =
                    read_process_program(snap.pid).unwrap_or_else(|| format!("pid:{}", snap.pid));
                if is_rjdesktop_bundled_program(&program, bundled_program_dirs) {
                    continue;
                }
                let is_app = is_app_bundle_program(&program);
                out.push(MarkedProcessInfo {
                    pid: snap.pid,
                    start_time: snap.start_time,
                    program,
                    is_app,
                });
            }
            Ok(out)
        }
        #[cfg(windows)]
        {
            // Per 01 §8 (P2-49): first-release Windows does not list marked-only processes
            // (no public Windows API reads another process's environment block).
            let _ = (marker, bundled_program_dirs);
            Ok(Vec::new())
        }
    }

    fn check_enumeration_injection(&self) -> Result<(), String> {
        if self.simulate_enumeration_failure.load(Ordering::Relaxed) {
            return Err("simulated process enumeration failure".to_string());
        }
        let cd = self
            .simulate_enumeration_failure_countdown
            .load(Ordering::Relaxed);
        if cd >= 0 {
            if cd == 0 {
                return Err("simulated process enumeration failure (countdown)".to_string());
            }
            let _ = self
                .simulate_enumeration_failure_countdown
                .compare_exchange(cd, cd - 1, Ordering::Relaxed, Ordering::Relaxed);
        }
        Ok(())
    }

    // ---- Test / Fault-injection hooks ----

    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_simulate_enumeration_failure(&self, fail: bool) {
        self.simulate_enumeration_failure
            .store(fail, Ordering::Relaxed);
        if !fail {
            self.simulate_enumeration_failure_countdown
                .store(-1, Ordering::Relaxed);
        }
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_simulate_enumeration_failure_after_calls(&self, succeed_calls: isize) {
        self.simulate_enumeration_failure_countdown
            .store(succeed_calls, Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_simulate_member_status_unreadable(&self, unreadable: bool) {
        self.simulate_member_status_unreadable
            .store(unreadable, Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_simulate_signal_eperm(&self, eperm: bool) {
        self.simulate_signal_eperm.store(eperm, Ordering::Relaxed);
    }

    #[cfg(all(windows, any(test, feature = "test-utils")))]
    pub fn set_simulate_job_query_failure(&self, fail: bool) {
        self.simulate_job_query_failure
            .store(fail, Ordering::Relaxed);
    }

    #[cfg(all(windows, any(test, feature = "test-utils")))]
    pub fn set_simulate_windows_job_assign_failure(&self, fail: bool) {
        self.simulate_windows_job_assign_failure
            .store(fail, Ordering::Relaxed);
    }

    #[cfg(all(unix, any(test, feature = "test-utils")))]
    pub fn corrupt_recorded_start_time_for_test(&self, pid: u32, fake_start_time: &str) -> bool {
        if let Ok(mut g) = self.ledger.lock() {
            if let Some(r) = g.roots.get_mut(&pid) {
                r.start_time = fake_start_time.to_string();
                return true;
            }
            if let Some(d) = g.descendants.get_mut(&pid) {
                d.start_time = fake_start_time.to_string();
                return true;
            }
        }
        false
    }

    #[cfg(all(unix, any(test, feature = "test-utils")))]
    pub fn set_test_pgid_sid_override(&self, pid: u32, pgid: i32, sid: i32) {
        if let Ok(mut g) = self.test_pgid_sid_overrides.lock() {
            g.insert(pid, (pgid, sid));
        }
    }

    #[cfg(all(unix, any(test, feature = "test-utils")))]
    pub fn recorded_pgids_and_sids_for_test(&self) -> (Vec<i32>, Vec<i32>) {
        self.ledger
            .lock()
            .map(|g| {
                (
                    g.pgids.keys().copied().collect(),
                    g.sids.keys().copied().collect(),
                )
            })
            .unwrap_or_default()
    }
}

#[cfg(windows)]
impl SupervisedProcess {
    fn query_job_active_processes(&self) -> Result<u32, String> {
        if self.simulate_job_query_failure.load(Ordering::Relaxed) {
            return Err("simulated Windows Job query failure".into());
        }
        let Some(job) = self.job_handle.as_ref() else {
            return Err("Windows Job Object handle missing".into());
        };
        query_job_active_processes_handle(job)
    }

    fn windows_unconfirmed_alive_processes(&self) -> Vec<DisplayedProcess> {
        let mut out = Vec::new();
        for (pid, exp_start, reason) in &self.windows_unconfirmed_pids {
            if !is_pid_alive(*pid) {
                continue;
            }
            if let Some(exp) = exp_start.as_deref() {
                if let Some(actual) = read_process_start_time(*pid) {
                    if actual != exp {
                        // Reused PID does not belong to this Run.
                        continue;
                    }
                }
            }
            out.push(DisplayedProcess {
                pid: *pid,
                start_time: exp_start.clone(),
                program: read_process_program(*pid),
                reason: reason.clone(),
            });
        }
        out
    }
}

#[cfg(unix)]
struct VerifiedSignalTarget {
    pid: u32,
    expected_start_time: Option<String>,
    anchor_start_time_us: u64,
}

#[cfg(unix)]
struct LedgerScanOutput {
    verified_alive: Vec<VerifiedSignalTarget>,
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum SignalStatus {
    Sent,
    AlreadyExited,
    ReusedOrUnrelated,
    StatusUnreadable,
    Failed(i32),
}

/// Bounded poll parameters for re-checking a live PID whose start time is momentarily unreadable
/// during kernel teardown (e.g. macOS `exit1()` window; see P1-67).
#[cfg(unix)]
const START_TIME_RECHECK_INTERVAL: Duration = Duration::from_millis(2);
#[cfg(unix)]
const START_TIME_RECHECK_TIMEOUT: Duration = Duration::from_millis(100);

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum PidStartTimeProbe {
    Readable(String, u64),
    Exited,
    Unreadable,
}

#[cfg(unix)]
fn probe_pid_start_time_with_retry<FRead, FAlive>(
    pid: u32,
    poll_interval: Duration,
    max_wait: Duration,
    mut read_start_time: FRead,
    mut check_alive: FAlive,
) -> PidStartTimeProbe
where
    FRead: FnMut(u32) -> Option<(String, u64)>,
    FAlive: FnMut(u32) -> bool,
{
    if let Some((tok, us)) = read_start_time(pid) {
        return PidStartTimeProbe::Readable(tok, us);
    }
    if !check_alive(pid) {
        return PidStartTimeProbe::Exited;
    }

    let deadline = Instant::now() + max_wait;
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let sleep_dur = poll_interval.min(deadline.saturating_duration_since(now));
        if !sleep_dur.is_zero() {
            std::thread::sleep(sleep_dur);
        }
        if let Some((tok, us)) = read_start_time(pid) {
            return PidStartTimeProbe::Readable(tok, us);
        }
        if !check_alive(pid) {
            return PidStartTimeProbe::Exited;
        }
    }

    PidStartTimeProbe::Unreadable
}

#[cfg(unix)]
fn safe_signal_verified_pid(
    target: &VerifiedSignalTarget,
    sig: libc::c_int,
    simulate_eperm: bool,
) -> SignalStatus {
    safe_signal_verified_pid_with_probes(
        target,
        sig,
        simulate_eperm,
        START_TIME_RECHECK_INTERVAL,
        START_TIME_RECHECK_TIMEOUT,
        read_process_start_time_and_micros,
        is_pid_alive,
        |pid, s| {
            let rc = unsafe { libc::kill(pid as libc::pid_t, s) };
            if rc == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
            }
        },
    )
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn safe_signal_verified_pid_with_probes<FRead, FAlive, FKill>(
    target: &VerifiedSignalTarget,
    sig: libc::c_int,
    simulate_eperm: bool,
    poll_interval: Duration,
    max_wait: Duration,
    read_start_time: FRead,
    mut check_alive: FAlive,
    mut send_signal: FKill,
) -> SignalStatus
where
    FRead: FnMut(u32) -> Option<(String, u64)>,
    FAlive: FnMut(u32) -> bool,
    FKill: FnMut(u32, libc::c_int) -> Result<(), i32>,
{
    if target.pid <= 1 || target.pid == std::process::id() {
        return SignalStatus::ReusedOrUnrelated;
    }
    let (actual_tok, actual_us) = match probe_pid_start_time_with_retry(
        target.pid,
        poll_interval,
        max_wait,
        read_start_time,
        &mut check_alive,
    ) {
        PidStartTimeProbe::Readable(tok, us) => (tok, us),
        PidStartTimeProbe::Exited => return SignalStatus::AlreadyExited,
        PidStartTimeProbe::Unreadable => return SignalStatus::StatusUnreadable,
    };
    if let Some(exp) = target.expected_start_time.as_deref() {
        if actual_tok != exp {
            return SignalStatus::ReusedOrUnrelated;
        }
    } else if actual_us < target.anchor_start_time_us {
        return SignalStatus::ReusedOrUnrelated;
    }

    if simulate_eperm {
        return if check_alive(target.pid) {
            SignalStatus::Failed(libc::EPERM)
        } else {
            SignalStatus::AlreadyExited
        };
    }

    match send_signal(target.pid, sig) {
        Ok(()) => SignalStatus::Sent,
        Err(errno) if errno == libc::ESRCH => SignalStatus::AlreadyExited,
        Err(errno) => SignalStatus::Failed(errno),
    }
}

#[cfg(target_os = "macos")]
fn refresh_recorded_groups_and_sessions(ledger: &Arc<Mutex<ProcessLedger>>) {
    let Ok(mut guard) = ledger.lock() else {
        return;
    };
    let pids = guard.all_recorded_pids();
    for pid in pids {
        let Some((pgid, sid, tok, start_us)) = read_single_proc_group_session(pid) else {
            continue;
        };
        let expected = guard
            .roots
            .get(&pid)
            .or_else(|| guard.descendants.get(&pid))
            .map(|t| t.start_time.clone());
        if expected.as_deref() != Some(tok.as_str()) {
            continue;
        }
        if let Some(entry) = guard.roots.get_mut(&pid) {
            entry.pgid = pgid;
            entry.sid = sid;
        }
        if let Some(entry) = guard.descendants.get_mut(&pid) {
            entry.pgid = pgid;
            entry.sid = sid;
        }
        let l_pgid = read_process_start_time(pgid as u32);
        guard.record_group(pgid, l_pgid, start_us);
        let l_sid = read_process_start_time(sid as u32);
        guard.record_session(sid, l_sid, start_us);
    }
}

#[cfg(unix)]
fn scan_and_update_ledger(
    main_pid: u32,
    main_start_token: Option<&str>,
    reaped: bool,
    ledger: &Arc<Mutex<ProcessLedger>>,
    simulate_member_unreadable: bool,
    pgid_sid_overrides: &BTreeMap<u32, (i32, i32)>,
) -> Result<LedgerScanOutput, String> {
    let self_pid = std::process::id();
    let mut rescan_deadline: Option<Instant> = None;

    let (by_pid, mut guard) = loop {
        let snaps = enumerate_os_snapshots(pgid_sid_overrides)?;
        let mut by_pid: BTreeMap<u32, OsProcSnapshot> = BTreeMap::new();
        for s in snaps {
            if s.pid > 1 && s.pid != self_pid {
                by_pid.insert(s.pid, s);
            }
        }

        // Completeness check (M-20): if main_pid is alive and not reaped, it must be present.
        if !reaped
            && main_pid > 1
            && !by_pid.contains_key(&main_pid)
            && is_pid_alive(main_pid)
            && !is_pid_reused_strict(main_pid, main_start_token)
        {
            return Err(format!(
                "process enumeration incomplete: live main process {main_pid} missing"
            ));
        }

        let guard = ledger
            .lock()
            .map_err(|_| "process ledger mutex poisoned".to_string())?;

        // If member status read failure is injected and any known recorded PID is alive, fail closed.
        if simulate_member_unreadable {
            for pid in guard.all_recorded_pids() {
                if !(pid == main_pid && reaped) && is_pid_alive(pid) {
                    return Err(format!("member process {pid} status unreadable (injected)"));
                }
            }
        }

        // Check if any already-recorded live non-zombie PID is missing from snapshot (unreadable status).
        // Collect candidates under the ledger lock, then release the lock before bounded polling and
        // any re-enumeration so the tracker thread is never blocked or deadlocked (P1-67, P1-68).
        let missing_live_pids: Vec<u32> = guard
            .all_recorded_pids()
            .into_iter()
            .filter(|&pid| {
                !(pid == main_pid && reaped) && !by_pid.contains_key(&pid) && is_pid_alive(pid)
            })
            .collect();
        if missing_live_pids.is_empty() {
            break (by_pid, guard);
        }

        drop(guard);
        let deadline =
            *rescan_deadline.get_or_insert_with(|| Instant::now() + START_TIME_RECHECK_TIMEOUT);
        let mut recovered_pid: Option<u32> = None;
        for pid in missing_live_pids {
            match probe_pid_start_time_with_retry(
                pid,
                START_TIME_RECHECK_INTERVAL,
                START_TIME_RECHECK_TIMEOUT,
                read_process_start_time_and_micros,
                is_pid_alive,
            ) {
                PidStartTimeProbe::Unreadable => {
                    return Err(format!("tracked process {pid} status unreadable"));
                }
                PidStartTimeProbe::Readable(_, _) => {
                    if recovered_pid.is_none() {
                        recovered_pid = Some(pid);
                    }
                }
                PidStartTimeProbe::Exited => {}
            }
        }

        if let Some(pid) = recovered_pid {
            let now = Instant::now();
            if now >= deadline {
                return Err(format!(
                    "tracked process {pid} readable but missing from process snapshot after re-enumeration timeout"
                ));
            }
            let sleep_dur =
                START_TIME_RECHECK_INTERVAL.min(deadline.saturating_duration_since(now));
            if !sleep_dur.is_zero() {
                std::thread::sleep(sleep_dur);
            }
            continue;
        }

        let guard = ledger
            .lock()
            .map_err(|_| "process ledger mutex poisoned".to_string())?;
        break (by_pid, guard);
    };

    // 1. Refresh pgid/sid of all already-recorded live processes (since `setsid` happens after `fork`),
    //    and ignore/quarantine any recorded PID whose start_time no longer matches (PID reuse).
    let mut reused_desc = Vec::new();
    let mut reused_any = Vec::new();
    let recorded_pids = guard.all_recorded_pids();
    for pid in recorded_pids {
        let Some(snap) = by_pid.get(&pid) else {
            continue;
        };
        let expected_tok = guard
            .roots
            .get(&pid)
            .or_else(|| guard.descendants.get(&pid))
            .map(|t| t.start_time.clone());
        if expected_tok.as_deref() != Some(snap.start_time.as_str()) {
            reused_any.push(pid);
            if guard.descendants.contains_key(&pid) {
                reused_desc.push(pid);
            }
            continue;
        }
        if let Some(r) = guard.roots.get_mut(&pid) {
            r.pgid = snap.pgid;
            r.sid = snap.sid;
        }
        if let Some(d) = guard.descendants.get_mut(&pid) {
            d.pgid = snap.pgid;
            d.sid = snap.sid;
        }
        let l_pgid = by_pid
            .get(&(snap.pgid as u32))
            .map(|x| x.start_time.clone());
        guard.record_group(snap.pgid, l_pgid, snap.start_time_us);
        let l_sid = by_pid.get(&(snap.sid as u32)).map(|x| x.start_time.clone());
        guard.record_session(snap.sid, l_sid, snap.start_time_us);
    }
    for pid in reused_any {
        guard.reused_pids.insert(pid);
    }
    for pid in reused_desc {
        guard.descendants.remove(&pid);
    }

    // 2. Immediately remove any recorded pgid/sid that:
    //    (a) has a leader PID belonging to a process with a different start time, OR
    //    (b) is confirmed to have zero live members.
    prune_invalid_groups_and_sessions(&mut guard, &by_pid);

    // 3. Fixed-point discovery over verified kinship edges:
    //    - PPID parent is a verified live root/descendant,
    //    - PGID is in active `guard.pgids` and `start_time_us >= anchor_start_time_us`,
    //    - SID is in active `guard.sids` and `start_time_us >= anchor_start_time_us`.
    let mut matched: BTreeSet<u32> = BTreeSet::new();
    for (&pid, r) in &guard.roots {
        if pid == main_pid && reaped {
            continue;
        }
        if let Some(snap) = by_pid.get(&pid) {
            if snap.start_time == r.start_time {
                matched.insert(pid);
            }
        }
    }
    for (&pid, d) in &guard.descendants {
        if let Some(snap) = by_pid.get(&pid) {
            if snap.start_time == d.start_time {
                matched.insert(pid);
            }
        }
    }

    loop {
        let before = matched.len();
        let mut newly_matched: Vec<OsProcSnapshot> = Vec::new();
        for (&pid, snap) in &by_pid {
            if matched.contains(&pid) {
                continue;
            }
            if snap.start_time_us < guard.run_started_at_us {
                continue;
            }
            let by_ppid = matched.contains(&snap.ppid)
                && by_pid
                    .get(&snap.ppid)
                    .is_none_or(|parent| snap.start_time_us >= parent.start_time_us);
            let by_pgid = snap.pgid > 1
                && snap.pgid != guard.host_pgid
                && guard
                    .pgids
                    .get(&snap.pgid)
                    .is_some_and(|g| snap.start_time_us >= g.anchor_start_time_us);
            let by_sid = snap.sid > 1
                && snap.sid != guard.host_sid
                && guard
                    .sids
                    .get(&snap.sid)
                    .is_some_and(|s| snap.start_time_us >= s.anchor_start_time_us);

            if by_ppid || by_pgid || by_sid {
                matched.insert(pid);
                newly_matched.push(snap.clone());
            }
        }
        for snap in newly_matched {
            let pid = snap.pid;
            if !guard.roots.contains_key(&pid) {
                guard.descendants.insert(
                    pid,
                    TrackedProcess {
                        pid,
                        start_time: snap.start_time.clone(),
                        pgid: snap.pgid,
                        sid: snap.sid,
                    },
                );
            }
            let l_pgid = by_pid
                .get(&(snap.pgid as u32))
                .map(|x| x.start_time.clone());
            guard.record_group(snap.pgid, l_pgid, snap.start_time_us);
            let l_sid = by_pid.get(&(snap.sid as u32)).map(|x| x.start_time.clone());
            guard.record_session(snap.sid, l_sid, snap.start_time_us);
        }
        if matched.len() == before {
            break;
        }
    }

    // Re-prune after expansion in case any new group/session was invalid.
    prune_invalid_groups_and_sessions(&mut guard, &by_pid);

    let mut verified_alive = Vec::new();
    for pid in matched {
        if let Some(snap) = by_pid.get(&pid) {
            let expected = guard
                .roots
                .get(&pid)
                .or_else(|| guard.descendants.get(&pid))
                .map(|t| t.start_time.clone())
                .unwrap_or_else(|| snap.start_time.clone());
            verified_alive.push(VerifiedSignalTarget {
                pid,
                expected_start_time: Some(expected),
                anchor_start_time_us: guard.run_started_at_us,
            });
        }
    }

    Ok(LedgerScanOutput { verified_alive })
}

#[cfg(unix)]
fn prune_invalid_groups_and_sessions(
    ledger: &mut ProcessLedger,
    by_pid: &BTreeMap<u32, OsProcSnapshot>,
) {
    let run_start = ledger.run_started_at_us;
    let mut reused_pgids = Vec::new();
    let mut dead_pgids = Vec::new();
    for (&gid, rec) in &ledger.pgids {
        if let Some(leader) = by_pid.get(&(gid as u32)) {
            match &rec.leader_start_time {
                Some(exp) if &leader.start_time == exp => {}
                // Either leader start_time mismatches OR leader_start_time is None (leader
                // already exited, so any live process with PID == gid is PID reuse; P1-13a).
                _ => {
                    reused_pgids.push(gid);
                    continue;
                }
            }
        }
        let has_live_member = by_pid.values().any(|p| {
            p.pgid == gid
                && p.start_time_us >= rec.anchor_start_time_us
                && p.start_time_us >= run_start
        });
        if !has_live_member {
            dead_pgids.push(gid);
        }
    }
    for gid in reused_pgids {
        ledger.pgids.remove(&gid);
        ledger.reused_pgids.insert(gid);
    }
    for gid in dead_pgids {
        ledger.pgids.remove(&gid);
    }

    let mut reused_sids = Vec::new();
    let mut dead_sids = Vec::new();
    for (&sid, rec) in &ledger.sids {
        if let Some(leader) = by_pid.get(&(sid as u32)) {
            match &rec.leader_start_time {
                Some(exp) if &leader.start_time == exp => {}
                _ => {
                    reused_sids.push(sid);
                    continue;
                }
            }
        }
        let has_live_member = by_pid.values().any(|p| {
            p.sid == sid
                && p.start_time_us >= rec.anchor_start_time_us
                && p.start_time_us >= run_start
        });
        if !has_live_member {
            dead_sids.push(sid);
        }
    }
    for sid in reused_sids {
        ledger.sids.remove(&sid);
        ledger.reused_sids.insert(sid);
    }
    for sid in dead_sids {
        ledger.sids.remove(&sid);
    }
}

#[cfg(unix)]
fn is_pid_reused_strict(pid: u32, expected_start_time: Option<&str>) -> bool {
    let (Some(expected), Some(actual)) = (expected_start_time, read_process_start_time(pid)) else {
        return false;
    };
    actual != expected
}

#[cfg(all(test, unix))]
mod process_unit_tests {
    use super::*;

    #[test]
    fn m14_prune_removes_reused_leader_and_dead_sessions() {
        let mut ledger = ProcessLedger::new(10, 10, 1_000_000);
        ledger.record_group(200, Some("100:1".into()), 1_000_100);
        ledger.record_session(200, Some("100:1".into()), 1_000_100);
        ledger.record_group(300, Some("100:2".into()), 1_000_200);
        ledger.record_session(300, Some("100:2".into()), 1_000_200);

        // Host pgid/sid and 0/1 must never be recorded.
        ledger.record_group(0, None, 1_000_000);
        ledger.record_group(1, None, 1_000_000);
        ledger.record_group(10, None, 1_000_000);
        ledger.record_session(0, None, 1_000_000);
        ledger.record_session(1, None, 1_000_000);
        ledger.record_session(10, None, 1_000_000);
        assert!(!ledger.pgids.contains_key(&0));
        assert!(!ledger.pgids.contains_key(&1));
        assert!(!ledger.pgids.contains_key(&10));
        assert!(!ledger.sids.contains_key(&0));
        assert!(!ledger.sids.contains_key(&1));
        assert!(!ledger.sids.contains_key(&10));

        let mut by_pid = BTreeMap::new();
        // PID 200 now belongs to a DIFFERENT start time -> must be pruned even if members exist!
        by_pid.insert(
            200,
            OsProcSnapshot {
                pid: 200,
                ppid: 1,
                pgid: 200,
                sid: 200,
                start_time: "999:9".into(),
                start_time_us: 2_000_000,
            },
        );
        // Group/session 300 has 0 live members -> must be pruned!
        prune_invalid_groups_and_sessions(&mut ledger, &by_pid);
        assert!(ledger.pgids.is_empty());
        assert!(ledger.sids.is_empty());
    }

    #[test]
    fn m14_unknown_leader_start_time_reuse_and_pipe_premise() {
        use std::os::unix::process::CommandExt;

        // Part 1 (>=5 samples): when leader_start_time is None and a live unrelated setsid process
        // appears with PID == pgid/sid, it must be treated as PID reuse, pruned immediately,
        // never backfilled with the new leader's start time, and never signaled.
        for iter in 0..5 {
            let mut cmd = Command::new("/bin/sleep");
            cmd.arg("60")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            unsafe {
                cmd.pre_exec(|| {
                    libc::setsid();
                    Ok(())
                });
            }
            let mut unrel = cmd.spawn().unwrap();
            let upid = unrel.id() as i32;
            let u_us = read_process_start_micros(unrel.id()).unwrap();

            let ledger = Arc::new(Mutex::new(ProcessLedger::new(
                10,
                10,
                u_us.saturating_sub(10_000),
            )));
            {
                let mut g = ledger.lock().unwrap();
                g.record_group(upid, None, u_us.saturating_sub(5_000));
                g.record_session(upid, None, u_us.saturating_sub(5_000));
                // Insert again with a non-None start time: must NEVER backfill `None`.
                g.record_group(upid, Some("999:9".into()), u_us.saturating_sub(5_000));
                assert!(g.pgids.get(&upid).unwrap().leader_start_time.is_none());
            }

            let out =
                scan_and_update_ledger(10, None, true, &ledger, false, &BTreeMap::new()).unwrap();
            assert!(
                !out.verified_alive.iter().any(|v| v.pid == unrel.id()),
                "P1-13a iter {iter}: unrelated process reusing unknown-leader PID MUST NOT be targeted"
            );
            {
                let g = ledger.lock().unwrap();
                assert!(!g.pgids.contains_key(&upid));
                assert!(!g.sids.contains_key(&upid));
                assert!(g.reused_pgids.contains(&upid));
                assert!(g.reused_sids.contains(&upid));
            }
            let alive = is_pid_alive(unrel.id());
            let _ = unrel.kill();
            let _ = unrel.wait();
            assert!(alive);
        }

        // Part 2 (>=5 valid samples): job-control pipe fixture creates real `(pgid, None)` in ledger
        // when group leader exits while group member remains alive, and member is still stopped.
        let td = tempfile::TempDir::new().unwrap();
        let pipe_src = td.path().join("pipe_fixture.c");
        let pipe_bin = td.path().join("pipe_fixture");
        std::fs::write(
            &pipe_src,
            r#"
#include <stdio.h>
#include <unistd.h>
#include <sys/wait.h>
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    usleep(50000);
    int p1[2], p2[2], p3[2];
    if (pipe(p1) != 0 || pipe(p2) != 0 || pipe(p3) != 0) return 1;
    pid_t a = fork();
    if (a == 0) {
        close(p1[0]); close(p2[1]); close(p3[0]); close(p3[1]);
        setpgid(0, 0);
        char c = 1; write(p1[1], &c, 1); close(p1[1]);
        read(p2[0], &c, 1); close(p2[0]);
        _exit(0);
    }
    close(p1[1]); close(p2[0]);
    char c; read(p1[0], &c, 1); close(p1[0]);
    setpgid(a, a);
    pid_t b = fork();
    if (b == 0) {
        close(p2[1]); close(p3[0]);
        setpgid(0, a);
        char c2 = 1; write(p3[1], &c2, 1); close(p3[1]);
        execl("/bin/sleep", "sleep", "60", (char *)NULL);
        _exit(127);
    }
    close(p3[1]); read(p3[0], &c, 1); close(p3[0]);
    setpgid(b, a);
    write(p2[1], &c, 1); close(p2[1]);
    waitpid(a, NULL, 0);
    FILE *f = fopen(argv[1], "w");
    if (f) { fprintf(f, "%d,%d", (int)a, (int)b); fclose(f); }
    sleep(60);
    return 0;
}
"#,
        )
        .unwrap();
        assert!(Command::new("cc")
            .arg(&pipe_src)
            .arg("-o")
            .arg(&pipe_bin)
            .status()
            .unwrap()
            .success());

        for iter in 0..5 {
            let out_file = td.path().join(format!("ab_{iter}.txt"));
            let mut cmd = Command::new(&pipe_bin);
            cmd.arg(&out_file);
            let mut proc = SupervisedProcess::spawn(cmd).unwrap();

            let deadline = Instant::now() + Duration::from_secs(5);
            let raw = loop {
                if let Ok(s) = std::fs::read_to_string(&out_file) {
                    if s.contains(',') {
                        break s;
                    }
                }
                assert!(
                    Instant::now() < deadline,
                    "iter {iter}: timed out waiting for pipe_fixture output"
                );
                std::thread::sleep(Duration::from_millis(20));
            };
            proc.start_descendant_tracker();
            std::thread::sleep(Duration::from_millis(200));
            let (a_s, b_s) = raw.trim().split_once(',').unwrap();
            let a_pid: i32 = a_s.parse().unwrap();
            let b_pid: u32 = b_s.parse().unwrap();
            {
                let g = proc.ledger.lock().unwrap();
                let rec = g
                    .pgids
                    .get(&a_pid)
                    .unwrap_or_else(|| panic!("iter {iter}: missing pgid {a_pid} in ledger"));
                assert!(
                    rec.leader_start_time.is_none(),
                    "iter {iter}: expected (pgid={a_pid}, None), got {:?}",
                    rec.leader_start_time
                );
            }
            let stop_res = proc.stop_and_reap(&[], Duration::from_millis(300));
            assert!(
                matches!(
                    stop_res,
                    ProcessStopResult::Terminated { .. } | ProcessStopResult::ExitedCleanly { .. }
                ),
                "iter {iter}: normal group member with exited leader must still stop cleanly, got {stop_res:?}"
            );
            assert!(
                !is_pid_alive(b_pid),
                "iter {iter}: member b={b_pid} must be terminated"
            );
        }
    }

    #[test]
    fn p2_51_transient_signal_error_cleared_after_all_exit() {
        let mut child = Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let child_pid = child.id();
        let mut cmd = Command::new("/bin/sleep");
        cmd.arg("60");
        let mut proc = SupervisedProcess::spawn(cmd).unwrap();
        proc.register_tracked_pid(child_pid, false);
        proc.set_simulate_signal_eperm(true);
        let sim_eperm = proc.simulate_signal_eperm.clone();
        let killer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(350));
            sim_eperm.store(false, Ordering::Relaxed);
            let _ = child.kill();
            let _ = child.wait();
        });
        let res = proc.stop_and_reap(&[], Duration::from_millis(50));
        let _ = killer.join();
        assert!(
            matches!(
                res,
                ProcessStopResult::Terminated { .. } | ProcessStopResult::ExitedCleanly { .. }
            ),
            "P2-51: transient signal error must clear once processes exit, got {res:?}"
        );
    }

    #[test]
    fn p1_67_start_time_recheck_unreadable_then_exited() {
        let mut read_calls = 0usize;
        let mut alive_calls = 0usize;
        let probe = probe_pid_start_time_with_retry(
            42424,
            Duration::from_millis(1),
            Duration::from_millis(50),
            |_| {
                read_calls += 1;
                None
            },
            |_| {
                alive_calls += 1;
                alive_calls <= 3
            },
        );
        assert_eq!(probe, PidStartTimeProbe::Exited);
        assert_eq!(read_calls, 4);
        assert_eq!(alive_calls, 4);

        let target = VerifiedSignalTarget {
            pid: 42424,
            expected_start_time: Some("tok-orig".to_string()),
            anchor_start_time_us: 1000,
        };
        let mut signal_calls = 0usize;
        let mut alive_steps = 0usize;
        let status = safe_signal_verified_pid_with_probes(
            &target,
            libc::SIGKILL,
            false,
            Duration::from_millis(1),
            Duration::from_millis(50),
            |_| None,
            |_| {
                alive_steps += 1;
                alive_steps <= 2
            },
            |_, _| {
                signal_calls += 1;
                Ok(())
            },
        );
        assert_eq!(status, SignalStatus::AlreadyExited);
        assert_eq!(
            signal_calls, 0,
            "P1-67: must never signal when process exits before identity is verified"
        );
    }

    #[test]
    fn p1_67_start_time_recheck_unreadable_then_readable() {
        let mut attempts = 0usize;
        let probe = probe_pid_start_time_with_retry(
            42425,
            Duration::from_millis(1),
            Duration::from_millis(50),
            |_| {
                attempts += 1;
                if attempts >= 4 {
                    Some(("tok-recovered".to_string(), 2000))
                } else {
                    None
                }
            },
            |_| true,
        );
        assert_eq!(
            probe,
            PidStartTimeProbe::Readable("tok-recovered".to_string(), 2000)
        );
        assert_eq!(attempts, 4);

        // Matching identity after recovery proceeds to send signal.
        let matching_target = VerifiedSignalTarget {
            pid: 42425,
            expected_start_time: Some("tok-recovered".to_string()),
            anchor_start_time_us: 1000,
        };
        let mut read_steps = 0usize;
        let mut signaled = Vec::new();
        let status_ok = safe_signal_verified_pid_with_probes(
            &matching_target,
            libc::SIGKILL,
            false,
            Duration::from_millis(1),
            Duration::from_millis(50),
            |_| {
                read_steps += 1;
                if read_steps >= 3 {
                    Some(("tok-recovered".to_string(), 2000))
                } else {
                    None
                }
            },
            |_| true,
            |pid, sig| {
                signaled.push((pid, sig));
                Ok(())
            },
        );
        assert_eq!(status_ok, SignalStatus::Sent);
        assert_eq!(signaled, vec![(42425, libc::SIGKILL)]);

        // Mismatched identity (PID reuse) after recovery refuses to signal.
        let reused_target = VerifiedSignalTarget {
            pid: 42425,
            expected_start_time: Some("tok-old".to_string()),
            anchor_start_time_us: 1000,
        };
        let mut reuse_steps = 0usize;
        let mut reuse_signal_calls = 0usize;
        let status_reused = safe_signal_verified_pid_with_probes(
            &reused_target,
            libc::SIGKILL,
            false,
            Duration::from_millis(1),
            Duration::from_millis(50),
            |_| {
                reuse_steps += 1;
                if reuse_steps >= 3 {
                    Some(("tok-new".to_string(), 3000))
                } else {
                    None
                }
            },
            |_| true,
            |_, _| {
                reuse_signal_calls += 1;
                Ok(())
            },
        );
        assert_eq!(status_reused, SignalStatus::ReusedOrUnrelated);
        assert_eq!(reuse_signal_calls, 0);
    }

    #[test]
    fn p1_67_start_time_recheck_persistent_unreadable() {
        let mut read_calls = 0usize;
        let probe = probe_pid_start_time_with_retry(
            42426,
            Duration::from_millis(1),
            Duration::from_millis(15),
            |_| {
                read_calls += 1;
                None
            },
            |_| true,
        );
        assert_eq!(probe, PidStartTimeProbe::Unreadable);
        assert!(
            read_calls >= 2,
            "P1-67: bounded polling must retry before declaring Unreadable (calls={read_calls})"
        );

        let target = VerifiedSignalTarget {
            pid: 42426,
            expected_start_time: Some("tok-orig".to_string()),
            anchor_start_time_us: 1000,
        };
        let mut signal_calls = 0usize;
        let status = safe_signal_verified_pid_with_probes(
            &target,
            libc::SIGKILL,
            false,
            Duration::from_millis(1),
            Duration::from_millis(15),
            |_| None,
            |_| true,
            |_, _| {
                signal_calls += 1;
                Ok(())
            },
        );
        assert_eq!(status, SignalStatus::StatusUnreadable);
        assert_eq!(
            signal_calls, 0,
            "P1-67: must never signal when process start time stays unreadable"
        );
    }

    #[test]
    fn p1_68_recovered_member_stopped_and_reported_alive() {
        // Part 1: is_alive_or_descendants() must return true when main exited and a live member
        // is unreadable for 30ms then recovers.
        {
            let mut child = Command::new("/bin/sleep").arg("60").spawn().unwrap();
            let cpid = child.id();
            let mut cmd = Command::new("/bin/sh");
            cmd.arg("-c").arg("exit 0");
            let mut proc = SupervisedProcess::spawn(cmd).unwrap();
            proc.register_tracked_pid(cpid, false);
            proc.stop_descendant_tracker();
            while proc.try_wait().unwrap().is_none() {
                std::thread::sleep(Duration::from_millis(5));
            }
            let _guard = crate::process_os::test_hooks::inject_pid_unreadable_window(
                cpid,
                Duration::from_millis(30),
            );
            let alive = proc.is_alive_or_descendants(&[]);
            drop(_guard);
            let _ = child.kill();
            let _ = child.wait();
            assert!(
                alive,
                "P1-68: is_alive_or_descendants() must return true when live member recovers after 30ms unreadable window"
            );
        }

        // Part 2: stop_and_reap() must actually stop the recovered live member (not return ExitedCleanly).
        {
            let mut child = Command::new("/bin/sleep").arg("60").spawn().unwrap();
            let cpid = child.id();
            let mut cmd = Command::new("/bin/sh");
            cmd.arg("-c").arg("exit 0");
            let mut proc = SupervisedProcess::spawn(cmd).unwrap();
            proc.register_tracked_pid(cpid, false);
            proc.stop_descendant_tracker();
            while proc.try_wait().unwrap().is_none() {
                std::thread::sleep(Duration::from_millis(5));
            }
            let _guard = crate::process_os::test_hooks::inject_pid_unreadable_window(
                cpid,
                Duration::from_millis(30),
            );
            let res = proc.stop_and_reap(&[], Duration::from_millis(50));
            drop(_guard);
            let member_still_alive = is_pid_alive(cpid);
            let _ = child.kill();
            let _ = child.wait();
            assert!(
                !member_still_alive,
                "P1-68: recovered live member (pid={cpid}) must be stopped after stop_and_reap(), got res={res:?}"
            );
            assert!(
                matches!(res, ProcessStopResult::Terminated { .. }),
                "P1-68: stop_and_reap() with recovered live member must return Terminated, got {res:?}"
            );
        }
    }

    #[test]
    fn p1_68_member_unreadable_over_100ms_returns_outcome_unknown() {
        let mut child = Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let cpid = child.id();
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg("exit 0");
        let mut proc = SupervisedProcess::spawn(cmd).unwrap();
        proc.register_tracked_pid(cpid, false);
        proc.stop_descendant_tracker();
        while proc.try_wait().unwrap().is_none() {
            std::thread::sleep(Duration::from_millis(5));
        }
        let _guard = crate::process_os::test_hooks::inject_pid_unreadable_window(
            cpid,
            Duration::from_millis(300),
        );
        let res = proc.stop_and_reap(&[], Duration::from_millis(50));
        drop(_guard);
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            matches!(res, ProcessStopResult::OutcomeUnknown { .. }),
            "P1-68: member unreadable > 100ms must return OutcomeUnknown, got {res:?}"
        );
    }

    #[test]
    fn p1_68_readable_member_always_missing_from_snapshot_returns_outcome_unknown() {
        let mut child = Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let cpid = child.id();
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg("exit 0");
        let mut proc = SupervisedProcess::spawn(cmd).unwrap();
        proc.register_tracked_pid(cpid, false);
        proc.stop_descendant_tracker();
        while proc.try_wait().unwrap().is_none() {
            std::thread::sleep(Duration::from_millis(5));
        }
        let _guard = crate::process_os::test_hooks::inject_pid_always_omitted_from_snapshot(cpid);
        let alive = proc.is_alive_or_descendants(&[]);
        let res = proc.stop_and_reap(&[], Duration::from_millis(50));
        drop(_guard);
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            alive,
            "P1-68: is_alive_or_descendants() must fail closed (true) when readable member is always missing from snapshot"
        );
        assert!(
            matches!(res, ProcessStopResult::OutcomeUnknown { .. }),
            "P1-68: readable member always missing from snapshot must return OutcomeUnknown, got {res:?}"
        );
    }
}

#[cfg(all(test, windows))]
mod windows_p2_58_tests {
    use super::*;

    #[test]
    fn p2_58_windows_job_assign_failure_returns_err_and_outcome_unknown() {
        let mut outside_child = Command::new("ping")
            .args(["-n", "31", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let child_pid = outside_child.id();
        let child_start = read_process_start_time(child_pid).unwrap();

        let mut cmd = Command::new("ping");
        cmd.args(["-n", "31", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut proc = SupervisedProcess::spawn(cmd).unwrap();
        proc.set_simulate_windows_job_assign_failure(true);

        let reg_res = proc.register_tracked_pid_fixed(child_pid, Some(&child_start), false);
        assert!(
            reg_res.is_err(),
            "P2-58: failing to assign live descendant to Windows Job must return Err"
        );

        let stop_res = proc.stop_and_reap(&[], Duration::from_millis(200));
        let _ = outside_child.kill();
        let _ = outside_child.wait();

        assert!(
            matches!(stop_res, ProcessStopResult::OutcomeUnknown { .. }),
            "P2-58: Windows stop with unconfirmed/unassigned live descendant must return OutcomeUnknown, got {stop_res:?}"
        );
    }
}
