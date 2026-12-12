#[cfg(unix)]
use std::collections::BTreeMap;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Child;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(all(unix, test))]
pub(crate) mod test_hooks {
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    #[derive(Clone, Copy)]
    enum Mode {
        UnreadableWindow {
            window: Duration,
            started: Option<Instant>,
        },
        AlwaysOmitFromSnapshot,
    }

    static HOOK_STATE: Mutex<BTreeMap<u32, Mode>> = Mutex::new(BTreeMap::new());

    pub(crate) struct TestHookGuard(u32);

    impl Drop for TestHookGuard {
        fn drop(&mut self) {
            if let Ok(mut g) = HOOK_STATE.lock() {
                g.remove(&self.0);
            }
        }
    }

    pub(crate) fn inject_pid_unreadable_window(pid: u32, window: Duration) -> TestHookGuard {
        let mut g = HOOK_STATE.lock().unwrap_or_else(|e| e.into_inner());
        g.insert(
            pid,
            Mode::UnreadableWindow {
                window,
                started: None,
            },
        );
        TestHookGuard(pid)
    }

    pub(crate) fn inject_pid_always_omitted_from_snapshot(pid: u32) -> TestHookGuard {
        let mut g = HOOK_STATE.lock().unwrap_or_else(|e| e.into_inner());
        g.insert(pid, Mode::AlwaysOmitFromSnapshot);
        TestHookGuard(pid)
    }

    pub(crate) fn should_omit_from_snapshot(pid: u32) -> bool {
        let mut g = HOOK_STATE.lock().unwrap_or_else(|e| e.into_inner());
        match g.get_mut(&pid) {
            Some(Mode::UnreadableWindow { window, started }) => {
                let t0 = *started.get_or_insert_with(Instant::now);
                t0.elapsed() < *window
            }
            Some(Mode::AlwaysOmitFromSnapshot) => true,
            _ => false,
        }
    }

    pub(crate) fn should_fail_start_time_read(pid: u32) -> bool {
        let mut g = HOOK_STATE.lock().unwrap_or_else(|e| e.into_inner());
        match g.get_mut(&pid) {
            Some(Mode::UnreadableWindow { window, started }) => {
                let t0 = *started.get_or_insert_with(Instant::now);
                t0.elapsed() < *window
            }
            _ => false,
        }
    }
}

#[cfg(windows)]
use crate::error::SupervisorError;

#[cfg(unix)]
#[derive(Debug, Clone)]
pub(crate) struct OsProcSnapshot {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: i32,
    pub sid: i32,
    pub start_time: String,
    pub start_time_us: u64,
}

#[cfg(windows)]
pub(crate) struct WindowsJobHandle(pub isize);
#[cfg(windows)]
unsafe impl Send for WindowsJobHandle {}
#[cfg(windows)]
unsafe impl Sync for WindowsJobHandle {}
#[cfg(windows)]
impl Drop for WindowsJobHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(
                    self.0 as windows_sys::Win32::Foundation::HANDLE,
                );
            }
            self.0 = 0;
        }
    }
}

#[cfg(windows)]
pub(crate) struct WindowsHandle(pub isize);
#[cfg(windows)]
unsafe impl Send for WindowsHandle {}
#[cfg(windows)]
unsafe impl Sync for WindowsHandle {}
#[cfg(windows)]
impl Drop for WindowsHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(
                    self.0 as windows_sys::Win32::Foundation::HANDLE,
                );
            }
            self.0 = 0;
        }
    }
}

#[cfg(unix)]
pub(crate) fn now_unix_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

#[cfg(unix)]
pub(crate) fn set_cloexec(fd: i32) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

#[cfg(unix)]
pub(crate) fn create_wake_pipe() -> (Option<i32>, Option<i32>) {
    let mut fds = [0i32; 2];
    let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
    if rc != 0 {
        return (None, None);
    }
    for fd in fds {
        set_cloexec(fd);
        unsafe {
            let fl = libc::fcntl(fd, libc::F_GETFL);
            if fl >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
            }
        }
    }
    (Some(fds[0]), Some(fds[1]))
}

#[cfg(unix)]
pub(crate) fn drain_pipe(fd: i32) {
    let mut buf = [0u8; 64];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
    }
}

#[cfg(unix)]
#[allow(dead_code)]
pub(crate) fn sleep_with_stop(stop: &AtomicBool, dur: Duration) {
    let end = Instant::now() + dur;
    while Instant::now() < end && !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn wait_pipe_or_timeout(wake_r: Option<i32>, stop: &AtomicBool, dur: Duration) {
    let Some(rfd) = wake_r else {
        sleep_with_stop(stop, dur);
        return;
    };
    let mut pfd = libc::pollfd {
        fd: rfd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = dur.as_millis().min(i32::MAX as u128) as libc::c_int;
    let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
    if rc > 0 {
        drain_pipe(rfd);
    }
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
struct ProcBsdInfo {
    pbi_flags: u32,
    pbi_status: u32,
    pbi_xstatus: u32,
    pbi_pid: u32,
    pbi_ppid: u32,
    pbi_uid: u32,
    pbi_gid: u32,
    pbi_ruid: u32,
    pbi_rgid: u32,
    pbi_svuid: u32,
    pbi_svgid: u32,
    rfu_1: u32,
    pbi_comm: [u8; 16],
    pbi_name: [u8; 32],
    pbi_nfiles: u32,
    pbi_pgid: u32,
    pbi_pjobc: u32,
    e_tdev: u32,
    e_tpgid: u32,
    pbi_nice: i32,
    pbi_start_tvsec: u64,
    pbi_start_tvusec: u64,
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn proc_listallpids(buffer: *mut libc::c_void, buffersize: libc::c_int) -> libc::c_int;
    fn proc_pidinfo(
        pid: libc::c_int,
        flavor: libc::c_int,
        arg: u64,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
    fn proc_pidpath(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
}

#[cfg(target_os = "macos")]
const MACOS_SZOMB: u32 = 5;

#[cfg(target_os = "macos")]
fn read_macos_bsdinfo(pid: u32) -> Option<ProcBsdInfo> {
    const PROC_PIDTBSDINFO: libc::c_int = 3;
    let mut info: ProcBsdInfo = unsafe { std::mem::zeroed() };
    let expected = std::mem::size_of::<ProcBsdInfo>() as libc::c_int;
    let ret = unsafe {
        proc_pidinfo(
            pid as libc::c_int,
            PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut ProcBsdInfo).cast(),
            expected,
        )
    };
    if ret == expected {
        Some(info)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn is_macos_zombie(pid: u32) -> bool {
    if read_macos_bsdinfo(pid).is_some_and(|i| i.pbi_status == MACOS_SZOMB) {
        return true;
    }
    // XNU `proc_pidinfo(PROC_PIDTBSDINFO)` returns 0 on SZOMB processes because `proc_find`
    // skips zombies; fall back to `sysctl(KERN_PROC_PID)` which populates `kp_proc.p_stat`.
    let mut mib: [libc::c_int; 4] = [
        libc::CTL_KERN,
        libc::KERN_PROC,
        libc::KERN_PROC_PID,
        pid as libc::c_int,
    ];
    let mut buf = [0u8; 648];
    let mut size = buf.len();
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    rc == 0 && size == buf.len() && (buf[36] as u32) == MACOS_SZOMB
}

#[cfg(target_os = "macos")]
pub(crate) fn read_unix_pgid(pid: u32) -> Option<i32> {
    read_macos_bsdinfo(pid).map(|i| i.pbi_pgid as i32)
}

#[cfg(target_os = "macos")]
pub(crate) fn read_unix_sid(pid: u32) -> Option<i32> {
    let sid = unsafe { libc::getsid(pid as libc::pid_t) };
    if sid >= 0 {
        Some(sid)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn read_process_start_micros(pid: u32) -> Option<u64> {
    read_macos_bsdinfo(pid).map(|info| info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec)
}

#[cfg(target_os = "macos")]
pub(crate) fn read_process_start_time_and_micros(pid: u32) -> Option<(String, u64)> {
    #[cfg(test)]
    if test_hooks::should_fail_start_time_read(pid) {
        return None;
    }
    read_macos_bsdinfo(pid).map(|info| {
        (
            format!("{}:{}", info.pbi_start_tvsec, info.pbi_start_tvusec),
            info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec,
        )
    })
}

#[cfg(target_os = "macos")]
pub(crate) fn read_single_proc_group_session(pid: u32) -> Option<(i32, i32, String, u64)> {
    let info = read_macos_bsdinfo(pid)?;
    let sid = unsafe { libc::getsid(pid as libc::pid_t) };
    let sid = if sid >= 0 { sid } else { 0 };
    Some((
        info.pbi_pgid as i32,
        sid,
        format!("{}:{}", info.pbi_start_tvsec, info.pbi_start_tvusec),
        info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec,
    ))
}

#[cfg(target_os = "macos")]
pub(crate) fn enumerate_os_snapshots(
    pgid_sid_overrides: &BTreeMap<u32, (i32, i32)>,
) -> Result<Vec<OsProcSnapshot>, String> {
    let estimated_count = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
    if estimated_count <= 0 {
        return Err("proc_listallpids failed".to_string());
    }
    let mut cap = (estimated_count as usize).saturating_add(128);
    let mut pids: Vec<i32> = Vec::new();
    let mut count = 0usize;
    let mut filled = false;
    for _ in 0..5 {
        pids.resize(cap, 0);
        let actual_count = unsafe {
            proc_listallpids(
                pids.as_mut_ptr().cast(),
                (pids.len() * std::mem::size_of::<libc::c_int>()) as libc::c_int,
            )
        };
        if actual_count <= 0 {
            return Err("proc_listallpids buffer read failed".to_string());
        }
        count = actual_count as usize;
        if count < cap {
            filled = true;
            break;
        }
        cap = cap.saturating_mul(2);
    }
    if !filled {
        return Err("proc_listallpids buffer remained full after retries".to_string());
    }

    let self_pid = std::process::id();
    let mut saw_self = false;
    let mut list = Vec::with_capacity(count);
    for &raw_pid in pids.iter().take(count) {
        if raw_pid <= 1 {
            continue;
        }
        let pid = raw_pid as u32;
        #[cfg(test)]
        if test_hooks::should_omit_from_snapshot(pid) {
            continue;
        }
        if let Some(info) = read_macos_bsdinfo(pid) {
            if pid == self_pid {
                saw_self = true;
            }
            if info.pbi_status == MACOS_SZOMB {
                continue;
            }
            let (pgid, sid) = if let Some(&(ov_pgid, ov_sid)) = pgid_sid_overrides.get(&pid) {
                (ov_pgid, ov_sid)
            } else {
                let s = unsafe { libc::getsid(pid as libc::pid_t) };
                (info.pbi_pgid as i32, if s >= 0 { s } else { 0 })
            };
            let start_us = info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec;
            list.push(OsProcSnapshot {
                pid,
                ppid: info.pbi_ppid,
                pgid,
                sid,
                start_time: format!("{}:{}", info.pbi_start_tvsec, info.pbi_start_tvusec),
                start_time_us: start_us,
            });
        }
    }

    if !saw_self {
        return Err(format!(
            "proc_listallpids enumeration incomplete: self PID {self_pid} missing"
        ));
    }
    Ok(list)
}

#[cfg(target_os = "macos")]
pub fn read_process_program(pid: u32) -> Option<String> {
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;
    let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    let len = unsafe {
        proc_pidpath(
            pid as libc::c_int,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
        )
    };
    if len > 0 {
        let len = (len as usize).min(buf.len());
        if let Ok(s) = std::str::from_utf8(&buf[..len]) {
            let trimmed = s.trim_end_matches('\0');
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    read_macos_bsdinfo(pid).and_then(|info| {
        let end = info
            .pbi_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(info.pbi_name.len());
        let name = std::str::from_utf8(&info.pbi_name[..end]).ok()?.trim();
        if name.is_empty() {
            let cend = info
                .pbi_comm
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(info.pbi_comm.len());
            let comm = std::str::from_utf8(&info.pbi_comm[..cend]).ok()?.trim();
            (!comm.is_empty()).then(|| comm.to_string())
        } else {
            Some(name.to_string())
        }
    })
}

#[cfg(target_os = "macos")]
pub(crate) fn process_env_has_marker(pid: u32, key: &str, value: &str) -> bool {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as libc::c_int];
    let mut size: libc::size_t = 0;
    let r1 = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if r1 != 0 || size < 4 {
        return false;
    }
    let mut buf = vec![0u8; size];
    let r2 = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if r2 != 0 || size < 4 {
        return false;
    }
    buf.truncate(size);
    parse_kern_procargs2_env_matches(&buf, &[(key.to_string(), value.to_string())])
}

#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) fn parse_kern_procargs2_env_matches(buf: &[u8], markers: &[(String, String)]) -> bool {
    if buf.len() < 4 || markers.is_empty() {
        return false;
    }
    let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if argc < 0 {
        return false;
    }
    let mut pos = 4usize;
    while pos < buf.len() && buf[pos] != 0 {
        pos += 1;
    }
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }
    for _ in 0..argc {
        while pos < buf.len() && buf[pos] != 0 {
            pos += 1;
        }
        if pos < buf.len() && buf[pos] == 0 {
            pos += 1;
        }
    }
    while pos < buf.len() {
        let start = pos;
        while pos < buf.len() && buf[pos] != 0 {
            pos += 1;
        }
        if pos > start {
            if let Ok(entry) = std::str::from_utf8(&buf[start..pos]) {
                if let Some((k, v)) = entry.split_once('=') {
                    if markers.iter().any(|(mk, mv)| mk == k && mv == v) {
                        return true;
                    }
                }
            }
        }
        if pos < buf.len() && buf[pos] == 0 {
            pos += 1;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn linux_boot_time_secs() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    stat.lines()
        .find_map(|line| line.strip_prefix("btime ")?.trim().parse::<u64>().ok())
}

#[cfg(target_os = "linux")]
fn parse_linux_stat(
    pid: u32,
    btime_secs: Option<u64>,
    tck: u64,
) -> Option<(u32, i32, i32, String, u64)> {
    parse_linux_stat_with_state(pid, btime_secs, tck)
        .filter(|(state, _, _, _, _, _)| *state != 'Z' && *state != 'X')
        .map(|(_, ppid, pgid, sid, tok, us)| (ppid, pgid, sid, tok, us))
}

#[cfg(target_os = "linux")]
fn parse_linux_stat_with_state(
    pid: u32,
    btime_secs: Option<u64>,
    tck: u64,
) -> Option<(char, u32, i32, i32, String, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 2..)?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    let state = fields.first()?.chars().next()?;
    let ppid = fields.get(1)?.parse::<u32>().ok()?;
    let pgid = fields.get(2)?.parse::<i32>().ok()?;
    let sid = fields.get(3)?.parse::<i32>().ok()?;
    let ticks_str = *fields.get(19)?;
    let ticks = ticks_str.parse::<u64>().ok()?;
    let start_us = btime_secs
        .map(|b| b * 1_000_000 + (ticks.saturating_mul(1_000_000)) / tck)
        .unwrap_or(0);
    Some((state, ppid, pgid, sid, ticks_str.to_string(), start_us))
}

#[cfg(target_os = "linux")]
fn is_linux_zombie(pid: u32) -> bool {
    parse_linux_stat_with_state(pid, None, 100)
        .is_some_and(|(state, _, _, _, _, _)| state == 'Z' || state == 'X')
}

#[cfg(target_os = "linux")]
pub(crate) fn read_unix_pgid(pid: u32) -> Option<i32> {
    parse_linux_stat(pid, None, 100).map(|(_, pgid, _, _, _)| pgid)
}

#[cfg(target_os = "linux")]
pub(crate) fn read_unix_sid(pid: u32) -> Option<i32> {
    parse_linux_stat(pid, None, 100).map(|(_, _, sid, _, _)| sid)
}

#[cfg(target_os = "linux")]
pub(crate) fn read_process_start_micros(pid: u32) -> Option<u64> {
    let btime = linux_boot_time_secs()?;
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let tck = if clk_tck > 0 { clk_tck as u64 } else { 100 };
    parse_linux_stat(pid, Some(btime), tck).map(|(_, _, _, _, us)| us)
}

#[cfg(target_os = "linux")]
pub(crate) fn read_process_start_time_and_micros(pid: u32) -> Option<(String, u64)> {
    #[cfg(test)]
    if test_hooks::should_fail_start_time_read(pid) {
        return None;
    }
    let btime = linux_boot_time_secs();
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let tck = if clk_tck > 0 { clk_tck as u64 } else { 100 };
    parse_linux_stat(pid, btime, tck).map(|(_, _, _, tok, us)| (tok, us))
}

#[cfg(target_os = "linux")]
pub(crate) fn enumerate_os_snapshots(
    pgid_sid_overrides: &BTreeMap<u32, (i32, i32)>,
) -> Result<Vec<OsProcSnapshot>, String> {
    let rd = std::fs::read_dir("/proc")
        .map_err(|e| format!("failed to read /proc for enumeration: {e}"))?;
    let btime_secs = linux_boot_time_secs();
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let tck = if clk_tck > 0 { clk_tck as u64 } else { 100 };
    let self_pid = std::process::id();
    let mut saw_self = false;
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let Some(pid_str) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        #[cfg(test)]
        if test_hooks::should_omit_from_snapshot(pid) {
            continue;
        }
        if let Some((ppid, pgid, sid, start_time, start_time_us)) =
            parse_linux_stat(pid, btime_secs, tck)
        {
            if pid == self_pid {
                saw_self = true;
            }
            let (pgid, sid) = pgid_sid_overrides.get(&pid).copied().unwrap_or((pgid, sid));
            out.push(OsProcSnapshot {
                pid,
                ppid,
                pgid,
                sid,
                start_time,
                start_time_us,
            });
        }
    }
    if !saw_self {
        return Err(format!(
            "/proc enumeration incomplete: self PID {self_pid} missing"
        ));
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
pub fn read_process_program(pid: u32) -> Option<String> {
    if let Ok(p) = std::fs::read_link(format!("/proc/{pid}/exe")) {
        return Some(p.to_string_lossy().into_owned());
    }
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(target_os = "linux")]
pub(crate) fn process_env_has_marker(pid: u32, key: &str, value: &str) -> bool {
    let Ok(bytes) = std::fs::read(format!("/proc/{pid}/environ")) else {
        return false;
    };
    bytes.split(|&b| b == 0).any(|kv| {
        std::str::from_utf8(kv)
            .ok()
            .and_then(|s| s.split_once('='))
            .is_some_and(|(k, v)| k == key && v == value)
    })
}

#[cfg(unix)]
pub(crate) fn is_rjdesktop_bundled_program(program: &str, bundled_dirs: &[PathBuf]) -> bool {
    let prog_path = Path::new(program);
    let canon_prog = std::fs::canonicalize(prog_path).unwrap_or_else(|_| prog_path.to_path_buf());
    for dir in bundled_dirs {
        if dir.as_os_str().is_empty() {
            continue;
        }
        if prog_path.starts_with(dir) || canon_prog.starts_with(dir) {
            return true;
        }
        if let Ok(canon_dir) = std::fs::canonicalize(dir) {
            if prog_path.starts_with(&canon_dir) || canon_prog.starts_with(&canon_dir) {
                return true;
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let canon_exe = std::fs::canonicalize(&exe).unwrap_or_else(|_| exe.clone());
        if prog_path == exe || canon_prog == canon_exe {
            return true;
        }
        for anc in canon_exe.ancestors() {
            if anc.extension().is_some_and(|e| e == "app")
                && anc.join("Contents/Info.plist").is_file()
                && (prog_path.starts_with(anc) || canon_prog.starts_with(anc))
            {
                return true;
            }
        }
    }
    false
}

#[cfg(unix)]
pub(crate) fn is_app_bundle_program(program: &str) -> bool {
    let prog_path = Path::new(program);
    for anc in prog_path.ancestors() {
        if anc.extension().is_some_and(|e| e == "app") && anc.join("Contents/Info.plist").is_file()
        {
            let inside_framework = anc
                .ancestors()
                .skip(1)
                .any(|p| p.extension().is_some_and(|e| e == "framework"));
            if !inside_framework {
                return true;
            }
        }
    }
    false
}

#[cfg(unix)]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        #[cfg(target_os = "macos")]
        if is_macos_zombie(pid) {
            return false;
        }
        #[cfg(target_os = "linux")]
        if is_linux_zombie(pid) {
            return false;
        }
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(windows)]
pub fn is_pid_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return false;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle == 0 {
            return false;
        }
        let mut exit_code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        CloseHandle(handle);
        ok != 0 && exit_code == STILL_ACTIVE as u32
    }
}

#[cfg(windows)]
pub(crate) fn open_process_for_job(pid: u32) -> Result<WindowsHandle, SupervisorError> {
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };
    let h = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
    if h == 0 {
        Err(SupervisorError::SpawnFailed(format!(
            "OpenProcess({pid}) failed"
        )))
    } else {
        Ok(WindowsHandle(h as isize))
    }
}

#[cfg(windows)]
pub(crate) fn query_job_active_processes_handle(job: &WindowsJobHandle) -> Result<u32, String> {
    use windows_sys::Win32::System::JobObjects::{
        JobObjectBasicAccountingInformation, QueryInformationJobObject,
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    };
    let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
    let mut ret_len: u32 = 0;
    let ok = unsafe {
        QueryInformationJobObject(
            job.0 as windows_sys::Win32::Foundation::HANDLE,
            JobObjectBasicAccountingInformation,
            (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
            &mut ret_len,
        )
    };
    if ok == 0 {
        return Err(format!(
            "QueryInformationJobObject failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(info.ActiveProcesses)
}

#[cfg(windows)]
pub(crate) fn wait_iocp_wakeup_handle(iocp: Option<&WindowsHandle>, timeout_ms: u32) {
    let Some(iocp) = iocp else {
        std::thread::sleep(std::time::Duration::from_millis(timeout_ms as u64));
        return;
    };
    let mut bytes: u32 = 0;
    let mut key: usize = 0;
    let mut overlapped: *mut windows_sys::Win32::System::IO::OVERLAPPED = std::ptr::null_mut();
    unsafe {
        let _ = windows_sys::Win32::System::IO::GetQueuedCompletionStatus(
            iocp.0 as windows_sys::Win32::Foundation::HANDLE,
            &mut bytes,
            &mut key,
            &mut overlapped,
            timeout_ms,
        );
    }
}

#[cfg(windows)]
pub(crate) fn terminate_job_handle(job: &WindowsJobHandle) -> bool {
    unsafe {
        windows_sys::Win32::System::JobObjects::TerminateJobObject(
            job.0 as windows_sys::Win32::Foundation::HANDLE,
            1,
        ) != 0
    }
}

#[cfg(windows)]
pub(crate) fn assign_to_restricted_job(
    child: &Child,
) -> Result<(WindowsJobHandle, Option<WindowsHandle>), SupervisorError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectAssociateCompletionPortInformation,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
        JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::IO::CreateIoCompletionPort;

    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job == 0 {
            return Err(SupervisorError::SpawnFailed(
                "CreateJobObjectW returned null".into(),
            ));
        }

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        let set_ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if set_ok == 0 {
            CloseHandle(job);
            return Err(SupervisorError::SpawnFailed(
                "SetInformationJobObject failed".into(),
            ));
        }

        let iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 1);
        let iocp_handle = if iocp != 0 {
            let port_info = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
                CompletionKey: job as *mut core::ffi::c_void,
                CompletionPort: iocp,
            };
            let assoc_ok = SetInformationJobObject(
                job,
                JobObjectAssociateCompletionPortInformation,
                (&port_info as *const JOBOBJECT_ASSOCIATE_COMPLETION_PORT).cast(),
                std::mem::size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
            );
            if assoc_ok != 0 {
                Some(WindowsHandle(iocp as isize))
            } else {
                CloseHandle(iocp);
                None
            }
        } else {
            None
        };

        let proc_handle = child.as_raw_handle() as HANDLE;
        let assign_ok = AssignProcessToJobObject(job, proc_handle);
        if assign_ok == 0 {
            CloseHandle(job);
            return Err(SupervisorError::SpawnFailed(
                "AssignProcessToJobObject failed".into(),
            ));
        }

        Ok((WindowsJobHandle(job as isize), iocp_handle))
    }
}

#[cfg(windows)]
pub(crate) fn resume_process_threads(pid: u32) -> Result<(), SupervisorError> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snap == INVALID_HANDLE_VALUE {
            return Err(SupervisorError::SpawnFailed(
                "CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD) failed".into(),
            ));
        }
        let mut entry: THREADENTRY32 = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut resumed_any = false;
        if Thread32First(snap, &mut entry) != 0 {
            loop {
                if entry.th32OwnerProcessID == pid {
                    let th = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                    if th != 0 {
                        let prev = ResumeThread(th);
                        CloseHandle(th);
                        if prev != u32::MAX {
                            resumed_any = true;
                        }
                    }
                }
                if Thread32Next(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        if !resumed_any {
            return Err(SupervisorError::SpawnFailed(format!(
                "failed to resume primary thread for suspended pid {pid}"
            )));
        }
        Ok(())
    }
}

/// Reads an OS-level process start time token to guard against PID reuse (01 §8).
pub fn read_process_start_time(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        parse_linux_stat(pid, None, 100).map(|(_, _, _, tok, _)| tok)
    }
    #[cfg(target_os = "macos")]
    {
        read_macos_bsdinfo(pid)
            .map(|info| format!("{}:{}", info.pbi_start_tvsec, info.pbi_start_tvusec))
    }
    #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
    {
        let _ = pid;
        None
    }
    #[cfg(windows)]
    {
        use std::mem::MaybeUninit;
        use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
        use windows_sys::Win32::System::Threading::{
            GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle == 0 {
                return None;
            }
            let mut creation = MaybeUninit::<FILETIME>::uninit();
            let mut exit = MaybeUninit::<FILETIME>::uninit();
            let mut kernel = MaybeUninit::<FILETIME>::uninit();
            let mut user = MaybeUninit::<FILETIME>::uninit();
            let ok = GetProcessTimes(
                handle,
                creation.as_mut_ptr(),
                exit.as_mut_ptr(),
                kernel.as_mut_ptr(),
                user.as_mut_ptr(),
            );
            CloseHandle(handle);
            if ok == 0 {
                return None;
            }
            let ft = creation.assume_init();
            Some(format!("{}:{}", ft.dwHighDateTime, ft.dwLowDateTime))
        }
    }
}

/// Reads the canonical OS executable path of `pid` on Windows (`QueryFullProcessImageNameW`).
#[cfg(windows)]
pub fn read_process_program(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle == 0 {
            return None;
        }
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 || len == 0 {
            return None;
        }
        let s = String::from_utf16_lossy(&buf[..len as usize]);
        let trimmed = s.trim_end_matches('\0').trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    }
}

/// Reads the OS parent PID (`ppid`) of `pid` for direct-lineage verification (01 §8).
pub fn read_process_parent_pid(pid: u32) -> Option<u32> {
    #[cfg(target_os = "macos")]
    {
        read_macos_bsdinfo(pid)
            .filter(|i| i.pbi_status != MACOS_SZOMB)
            .map(|i| i.pbi_ppid)
    }
    #[cfg(target_os = "linux")]
    {
        parse_linux_stat(pid, None, 100).map(|(ppid, _, _, _, _)| ppid)
    }
    #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
    {
        let _ = pid;
        None
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };
        if pid == 0 {
            return None;
        }
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut found = None;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    if entry.th32ProcessID == pid {
                        found = Some(entry.th32ParentProcessID);
                        break;
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
            found
        }
    }
}

/// Reads a monotonic comparable start-time number (microseconds on Unix, 100ns FILETIME on Windows).
pub fn read_process_start_time_ticks(pid: u32) -> Option<u64> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        read_process_start_micros(pid)
    }
    #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
    {
        let _ = pid;
        None
    }
    #[cfg(windows)]
    {
        use std::mem::MaybeUninit;
        use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
        use windows_sys::Win32::System::Threading::{
            GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle == 0 {
                return None;
            }
            let mut creation = MaybeUninit::<FILETIME>::uninit();
            let mut exit = MaybeUninit::<FILETIME>::uninit();
            let mut kernel = MaybeUninit::<FILETIME>::uninit();
            let mut user = MaybeUninit::<FILETIME>::uninit();
            let ok = GetProcessTimes(
                handle,
                creation.as_mut_ptr(),
                exit.as_mut_ptr(),
                kernel.as_mut_ptr(),
                user.as_mut_ptr(),
            );
            CloseHandle(handle);
            if ok == 0 {
                return None;
            }
            let ft = creation.assume_init();
            Some(((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64))
        }
    }
}

#[cfg(all(test, unix))]
mod process_os_unit_tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::process::{Command, Stdio};

    #[test]
    fn m20_enumeration_completeness_matches_ps_and_covers_test_processes() {
        let mut children = Vec::new();
        for _ in 0..10 {
            let c = Command::new("/bin/sleep")
                .arg("10")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            children.push(c);
        }
        let child_pids: BTreeSet<u32> = children.iter().map(|c| c.id()).collect();

        let ps_out = Command::new("ps")
            .args(["-ax", "-o", "pid="])
            .output()
            .unwrap();
        assert!(ps_out.status.success());
        let ps_pids: BTreeSet<u32> = String::from_utf8_lossy(&ps_out.stdout)
            .lines()
            .filter_map(|l| l.trim().parse::<u32>().ok())
            .filter(|&p| p > 1)
            .collect();

        let entries = enumerate_os_snapshots(&BTreeMap::new()).unwrap();
        let enum_pids: BTreeSet<u32> = entries.iter().map(|e| e.pid).collect();

        for mut c in children {
            let _ = c.kill();
            let _ = c.wait();
        }

        for pid in &child_pids {
            assert!(ps_pids.contains(pid), "ps -ax should see test child {pid}");
            assert!(
                enum_pids.contains(pid),
                "enumerate_os_snapshots must not miss test child {pid}"
            );
        }
        assert!(
            enum_pids.len() * 2 >= ps_pids.len(),
            "enum_pids={} is suspiciously smaller than ps_pids={}",
            enum_pids.len(),
            ps_pids.len()
        );
    }

    #[test]
    fn m11_kern_procargs2_parser_never_matches_argv() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&2i32.to_ne_bytes());
        buf.extend_from_slice(b"/bin/sleep\0\0\0");
        buf.extend_from_slice(b"/bin/sleep\0");
        buf.extend_from_slice(b"RJ_RUN_MARKER=secret\0");
        buf.extend_from_slice(b"HOME=/tmp\0");
        assert!(!parse_kern_procargs2_env_matches(
            &buf,
            &[("RJ_RUN_MARKER".into(), "secret".into())]
        ));
        buf.extend_from_slice(b"RJ_RUN_MARKER=secret\0");
        assert!(parse_kern_procargs2_env_matches(
            &buf,
            &[("RJ_RUN_MARKER".into(), "secret".into())]
        ));
    }
}
