use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::error::ManagedGitError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoLockMetadata {
    pub task_id: String,
    pub run_id: String,
    pub pid: u32,
    pub start_time: Option<String>,
    pub acquired_at: String,
}

/// Exclusive OS-level file lock protecting shared `repos/<repo-id>/` mutations
/// (`clone`, `fetch`, `ref` updates, `worktree add/remove`, integration) (01 §6, A05).
pub struct RepoFileLock {
    lock_path: PathBuf,
    file: File,
}

impl RepoFileLock {
    pub fn acquire(
        lock_path: impl Into<PathBuf>,
        task_id: &str,
        run_id: &str,
    ) -> Result<Self, ManagedGitError> {
        let lock_path = lock_path.into();
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;

        if !try_lock_exclusive(&file)? {
            let holder = read_holder_summary(&mut file);
            return Err(ManagedGitError::RepoFileLockConflict {
                path: lock_path,
                holder,
            });
        }

        let pid = std::process::id();
        let meta = RepoLockMetadata {
            task_id: task_id.to_string(),
            run_id: run_id.to_string(),
            pid,
            start_time: rj_run_supervisor::read_process_start_time(pid),
            acquired_at: Utc::now().to_rfc3339(),
        };
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        let json = serde_json::to_vec_pretty(&meta).unwrap_or_default();
        file.write_all(&json)?;
        file.sync_all()?;

        Ok(Self { lock_path, file })
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }
}

impl Drop for RepoFileLock {
    fn drop(&mut self) {
        let _ = unlock_exclusive(&self.file);
    }
}

fn read_holder_summary(file: &mut File) -> String {
    let _ = file.seek(SeekFrom::Start(0));
    let mut buf = String::new();
    if file.read_to_string(&mut buf).is_ok() && !buf.trim().is_empty() {
        if let Ok(meta) = serde_json::from_str::<RepoLockMetadata>(&buf) {
            return format!("task={} run={} pid={}", meta.task_id, meta.run_id, meta.pid);
        }
    }
    "unknown active holder".to_string()
}

/// Checks an existing lock file after a crash: if the recorded PID has exited (or start time
/// differs), clears stale metadata; if still alive, refuses release.
pub fn cleanup_stale_repo_lock(lock_path: &Path) -> Result<bool, ManagedGitError> {
    if !lock_path.exists() {
        return Ok(false);
    }
    let mut file = OpenOptions::new().read(true).write(true).open(lock_path)?;
    if !try_lock_exclusive(&file)? {
        let holder = read_holder_summary(&mut file);
        return Err(ManagedGitError::RepoFileLockConflict {
            path: lock_path.to_path_buf(),
            holder,
        });
    }
    let mut raw = String::new();
    let _ = file.read_to_string(&mut raw);
    if let Ok(meta) = serde_json::from_str::<RepoLockMetadata>(&raw) {
        if rj_run_supervisor::is_pid_alive(meta.pid)
            && rj_run_supervisor::read_process_start_time(meta.pid).as_deref()
                == meta.start_time.as_deref()
        {
            let _ = unlock_exclusive(&file);
            return Err(ManagedGitError::RepoFileLockConflict {
                path: lock_path.to_path_buf(),
                holder: format!("live pid {}", meta.pid),
            });
        }
    }
    let _ = unlock_exclusive(&file);
    let _ = fs::remove_file(lock_path);
    Ok(true)
}

#[cfg(unix)]
fn try_lock_exclusive(file: &File) -> Result<bool, ManagedGitError> {
    use std::os::unix::io::AsRawFd;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
        return Ok(false);
    }
    Err(ManagedGitError::Io(err))
}

#[cfg(unix)]
fn unlock_exclusive(file: &File) -> Result<(), ManagedGitError> {
    use std::os::unix::io::AsRawFd;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
    if rc == 0 {
        Ok(())
    } else {
        Err(ManagedGitError::Io(std::io::Error::last_os_error()))
    }
}

#[cfg(windows)]
fn try_lock_exclusive(file: &File) -> Result<bool, ManagedGitError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{ERROR_LOCK_VIOLATION, HANDLE};
    use windows_sys::Win32::Storage::FileSystem::{
        LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    };
    let mut overlapped: windows_sys::Win32::System::IO::OVERLAPPED = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        LockFileEx(
            file.as_raw_handle() as HANDLE,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut overlapped,
        )
    };
    if ok != 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
        return Ok(false);
    }
    Err(ManagedGitError::Io(err))
}

#[cfg(windows)]
fn unlock_exclusive(file: &File) -> Result<(), ManagedGitError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
    let mut overlapped: windows_sys::Win32::System::IO::OVERLAPPED = unsafe { std::mem::zeroed() };
    let ok = unsafe { UnlockFileEx(file.as_raw_handle() as HANDLE, 0, 1, 0, &mut overlapped) };
    if ok != 0 {
        Ok(())
    } else {
        Err(ManagedGitError::Io(std::io::Error::last_os_error()))
    }
}
