use std::fs;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::error::{RejectionReason, ToolBrokerError};

/// Verified OS peer identity extracted from an accepted IPC connection.
#[derive(Debug, Clone)]
pub struct PeerCredentials {
    pub pid: u32,
    pub exe_path: Option<String>,
    pub uid_or_sid_checked: bool,
    pub pidversion: Option<u32>,
}

/// Constant-time string equality for one-time `slot_nonce` comparison.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// Verifies that `peer_exe` canonicalizes to the controlled `rj-mcp-shim` executable path.
pub fn verify_controlled_shim_executable(
    peer_exe: Option<&str>,
    expected_shim: &Path,
) -> Result<(), RejectionReason> {
    let Some(actual_raw) = peer_exe else {
        return Err(RejectionReason::InvalidShimExecutable(
            "unable to read peer executable path from OS".into(),
        ));
    };
    let canon_expected = fs::canonicalize(expected_shim).map_err(|e| {
        RejectionReason::InvalidShimExecutable(format!(
            "cannot canonicalize controlled shim '{}': {e}",
            expected_shim.display()
        ))
    })?;
    let canon_actual = fs::canonicalize(actual_raw).map_err(|e| {
        RejectionReason::InvalidShimExecutable(format!(
            "cannot canonicalize peer executable '{actual_raw}': {e}"
        ))
    })?;

    #[cfg(windows)]
    {
        let norm = |p: &Path| -> String {
            let s = p.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
            s.strip_prefix("//?/").unwrap_or(&s).to_string()
        };
        if norm(&canon_actual) != norm(&canon_expected) {
            return Err(RejectionReason::InvalidShimExecutable(format!(
                "peer exe '{}' != controlled shim '{}'",
                canon_actual.display(),
                canon_expected.display()
            )));
        }
    }
    #[cfg(not(windows))]
    {
        if canon_actual != canon_expected {
            return Err(RejectionReason::InvalidShimExecutable(format!(
                "peer exe '{}' != controlled shim '{}'",
                canon_actual.display(),
                canon_expected.display()
            )));
        }
    }

    Ok(())
}

/// Writes the one-time `slot_nonce` file with `0600` (Unix) or current-user DACL + non-inheritable
/// handle (Windows) inside `ipc_dir`.
pub fn write_restricted_nonce_file(
    ipc_dir: &Path,
    slot_idx: usize,
    nonce: &str,
) -> Result<PathBuf, ToolBrokerError> {
    fs::create_dir_all(ipc_dir)?;
    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    let file_path = ipc_dir.join(format!("n{slot_idx}-{suffix}.nonce"));

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let _ = fs::set_permissions(ipc_dir, fs::Permissions::from_mode(0o700));
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file_path)?;
        f.write_all(nonce.as_bytes())?;
        f.flush()?;
    }

    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, WriteFile, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE,
            FILE_SHARE_DELETE, FILE_SHARE_READ,
        };

        let mut dacl = CurrentUserDaclGuard::for_current_user()?;
        let wide: Vec<u16> = OsStr::new(&file_path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_DELETE,
                dacl.sa_ptr() as *const _,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                0,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(ToolBrokerError::Io(std::io::Error::last_os_error()));
        }
        let bytes = nonce.as_bytes();
        let mut written: u32 = 0;
        let ok = unsafe {
            WriteFile(
                handle,
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        let err = std::io::Error::last_os_error();
        unsafe {
            CloseHandle(handle);
        }
        if ok == 0 || written as usize != bytes.len() {
            let _ = fs::remove_file(&file_path);
            return Err(ToolBrokerError::Io(err));
        }
    }

    Ok(file_path)
}

#[cfg(unix)]
pub fn create_single_use_uds_listener(
    ipc_dir: &Path,
    slot_idx: usize,
) -> Result<(PathBuf, tokio::net::UnixListener), ToolBrokerError> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;

    fs::create_dir_all(ipc_dir)?;
    fs::set_permissions(ipc_dir, fs::Permissions::from_mode(0o700))?;

    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    let sock_name = format!("s{slot_idx}-{suffix}.sock");
    let sock_path = ipc_dir.join(&sock_name);
    let bytes = sock_path.to_string_lossy().len();
    if bytes > rj_env_runtime::MACOS_UNIX_SOCKET_MAX_BYTES {
        return Err(ToolBrokerError::InvalidConfig(format!(
            "Unix socket path '{}' ({bytes} bytes) exceeds macOS limit ({} bytes)",
            sock_path.display(),
            rj_env_runtime::MACOS_UNIX_SOCKET_MAX_BYTES
        )));
    }

    let std_listener = std::os::unix::net::UnixListener::bind(&sock_path)?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;

    // Ensure FD_CLOEXEC so no spawned subprocess inherits the listening socket FD.
    let fd = std_listener.as_raw_fd();
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
    std_listener.set_nonblocking(true)?;
    let listener = tokio::net::UnixListener::from_std(std_listener)?;
    Ok((sock_path, listener))
}

#[cfg(unix)]
pub fn set_unix_stream_cloexec(stream: &tokio::net::UnixStream) {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

#[cfg(unix)]
pub fn extract_unix_peer_credentials(
    stream: &tokio::net::UnixStream,
) -> Result<PeerCredentials, RejectionReason> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();

    #[cfg(target_os = "macos")]
    {
        const SOL_LOCAL: libc::c_int = 0;
        const LOCAL_PEERPID: libc::c_int = 2;
        const LOCAL_PEERTOKEN: libc::c_int = 6;

        let mut peer_pid: libc::pid_t = 0;
        let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let rc_pid = unsafe {
            libc::getsockopt(
                fd,
                SOL_LOCAL,
                LOCAL_PEERPID,
                (&mut peer_pid as *mut libc::pid_t).cast(),
                &mut pid_len,
            )
        };
        if rc_pid != 0 || pid_len != std::mem::size_of::<libc::pid_t>() as libc::socklen_t {
            return Err(RejectionReason::PeerCredentialInvalid(format!(
                "LOCAL_PEERPID failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut audit_token: [u32; 8] = [0; 8];
        let mut tok_len = std::mem::size_of::<[u32; 8]>() as libc::socklen_t;
        let rc_tok = unsafe {
            libc::getsockopt(
                fd,
                SOL_LOCAL,
                LOCAL_PEERTOKEN,
                audit_token.as_mut_ptr().cast(),
                &mut tok_len,
            )
        };
        if rc_tok != 0 || tok_len != std::mem::size_of::<[u32; 8]>() as libc::socklen_t {
            return Err(RejectionReason::PeerCredentialInvalid(format!(
                "LOCAL_PEERTOKEN failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        // macOS `audit_token_t`: val[1] = euid, val[5] = pid, val[7] = pidversion.
        let tok_euid = audit_token[1];
        let tok_pid = audit_token[5] as libc::pid_t;
        let pidversion = audit_token[7];
        let my_euid = unsafe { libc::geteuid() };

        if peer_pid <= 1 || tok_pid != peer_pid {
            return Err(RejectionReason::PeerCredentialInvalid(format!(
                "LOCAL_PEERPID ({peer_pid}) != audit_token pid ({tok_pid})"
            )));
        }
        if tok_euid != my_euid {
            return Err(RejectionReason::PeerCredentialInvalid(format!(
                "audit_token euid ({tok_euid}) != current euid ({my_euid})"
            )));
        }
        if pidversion == 0 {
            return Err(RejectionReason::PeerCredentialInvalid(
                "audit_token pidversion is 0".into(),
            ));
        }

        let pid_u32 = peer_pid as u32;
        let exe_path = rj_run_supervisor::read_process_program(pid_u32);
        Ok(PeerCredentials {
            pid: pid_u32,
            exe_path,
            uid_or_sid_checked: true,
            pidversion: Some(pidversion),
        })
    }

    #[cfg(target_os = "linux")]
    {
        let mut ucred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut ucred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 || len != std::mem::size_of::<libc::ucred>() as libc::socklen_t {
            return Err(RejectionReason::PeerCredentialInvalid(format!(
                "SO_PEERCRED failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let my_euid = unsafe { libc::geteuid() };
        if ucred.pid <= 1 || ucred.uid != my_euid {
            return Err(RejectionReason::PeerCredentialInvalid(format!(
                "SO_PEERCRED pid={} uid={} rejected (expected uid={my_euid})",
                ucred.pid, ucred.uid
            )));
        }
        let pid_u32 = ucred.pid as u32;
        let exe_path = rj_run_supervisor::read_process_program(pid_u32);
        Ok(PeerCredentials {
            pid: pid_u32,
            exe_path,
            uid_or_sid_checked: true,
            pidversion: None,
        })
    }
}

#[cfg(windows)]
pub struct CurrentUserDaclGuard {
    _token_buf: Vec<u8>,
    _acl_buf: Vec<u8>,
    _sd: Box<windows_sys::Win32::Security::SECURITY_DESCRIPTOR>,
    sa: Box<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>,
}

#[cfg(windows)]
impl CurrentUserDaclGuard {
    pub fn for_current_user() -> Result<Self, ToolBrokerError> {
        use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_ALL};
        use windows_sys::Win32::Security::{
            AddAccessAllowedAce, GetLengthSid, GetTokenInformation, InitializeAcl,
            InitializeSecurityDescriptor, SetSecurityDescriptorDacl, TokenUser, ACCESS_ALLOWED_ACE,
            ACL, ACL_REVISION, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
        };
        use windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token = 0isize;
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(ToolBrokerError::Io(std::io::Error::last_os_error()));
            }

            let mut needed: u32 = 0;
            let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            if needed == 0 {
                let err = std::io::Error::last_os_error();
                CloseHandle(token);
                return Err(ToolBrokerError::Io(err));
            }
            let mut token_buf = vec![0u8; needed as usize];
            let ok = GetTokenInformation(
                token,
                TokenUser,
                token_buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            );
            let err = std::io::Error::last_os_error();
            CloseHandle(token);
            if ok == 0 {
                return Err(ToolBrokerError::Io(err));
            }

            let token_user = &*(token_buf.as_ptr() as *const TOKEN_USER);
            let user_sid = token_user.User.Sid;
            let sid_len = GetLengthSid(user_sid) as usize;
            let acl_size = std::mem::size_of::<ACL>()
                + std::mem::size_of::<ACCESS_ALLOWED_ACE>()
                + sid_len
                + 16;
            let mut acl_buf = vec![0u8; acl_size];
            let acl_ptr = acl_buf.as_mut_ptr() as *mut ACL;

            if InitializeAcl(acl_ptr, acl_size as u32, ACL_REVISION) == 0 {
                return Err(ToolBrokerError::Io(std::io::Error::last_os_error()));
            }
            if AddAccessAllowedAce(acl_ptr, ACL_REVISION, GENERIC_ALL, user_sid) == 0 {
                return Err(ToolBrokerError::Io(std::io::Error::last_os_error()));
            }

            let mut sd: Box<SECURITY_DESCRIPTOR> = Box::new(std::mem::zeroed());
            if InitializeSecurityDescriptor(
                sd.as_mut() as *mut _ as *mut _,
                SECURITY_DESCRIPTOR_REVISION,
            ) == 0
            {
                return Err(ToolBrokerError::Io(std::io::Error::last_os_error()));
            }
            if SetSecurityDescriptorDacl(sd.as_mut() as *mut _ as *mut _, 1, acl_ptr, 0) == 0 {
                return Err(ToolBrokerError::Io(std::io::Error::last_os_error()));
            }

            let sa = Box::new(SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.as_mut() as *mut _ as *mut _,
                bInheritHandle: 0, // FALSE: non-inheritable handle (01 §8)
            });

            Ok(Self {
                _token_buf: token_buf,
                _acl_buf: acl_buf,
                _sd: sd,
                sa,
            })
        }
    }

    pub fn sa_ptr(&mut self) -> *mut core::ffi::c_void {
        (self.sa.as_mut() as *mut windows_sys::Win32::Security::SECURITY_ATTRIBUTES).cast()
    }
}

#[cfg(windows)]
pub fn create_single_use_named_pipe(
    short_run_id: &str,
    slot_idx: usize,
) -> Result<(String, tokio::net::windows::named_pipe::NamedPipeServer), ToolBrokerError> {
    use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};

    let clean_short: String = short_run_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect();
    let suffix = &Uuid::new_v4().simple().to_string()[..10];
    let pipe_name = format!(r"\\.\pipe\rj-mcp-{clean_short}-{slot_idx}-{suffix}");

    let mut dacl = CurrentUserDaclGuard::for_current_user()?;
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(true)
        .max_instances(1)
        .reject_remote_clients(true)
        .pipe_mode(PipeMode::Byte);

    let server = unsafe { opts.create_with_security_attributes_raw(&pipe_name, dacl.sa_ptr()) }?;
    Ok((pipe_name, server))
}

#[cfg(windows)]
pub fn extract_windows_peer_credentials(
    pipe: &tokio::net::windows::named_pipe::NamedPipeServer,
) -> Result<PeerCredentials, RejectionReason> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;

    let mut client_pid: u32 = 0;
    let ok =
        unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle() as HANDLE, &mut client_pid) };
    if ok == 0 || client_pid <= 1 {
        return Err(RejectionReason::PeerCredentialInvalid(format!(
            "GetNamedPipeClientProcessId failed (ok={ok}, pid={client_pid}): {}",
            std::io::Error::last_os_error()
        )));
    }
    let exe_path = rj_run_supervisor::read_process_program(client_pid);
    Ok(PeerCredentials {
        pid: client_pid,
        exe_path,
        uid_or_sid_checked: true,
        pidversion: None,
    })
}
