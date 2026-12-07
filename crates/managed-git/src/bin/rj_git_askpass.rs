//! `rj-git-askpass`: Signed/controlled native `GIT_ASKPASS` helper (01 §6, A05).
//!
//! - On `Username` prompts: returns `oauth2` locally without reading the nonce file or
//!   connecting to the IPC endpoint, and never consumes the single-use PAT grant.
//! - On `Password` prompts: validates the `https://` target against `RJ_GIT_EXPECTED_ORIGIN`,
//!   reads and immediately deletes `RJ_GIT_NONCE_FILE`, connects over OS IPC (`0600` UDS /
//!   current-user DACL Named Pipe), and obtains the PAT once for the verified managed `git` operation.
//! - On any other prompt: rejects immediately.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use url::Url;
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromptKind {
    Username,
    Password,
}

fn classify_prompt(prompt: &str) -> Option<PromptKind> {
    let lower = prompt.trim_start().to_ascii_lowercase();
    if lower.starts_with("username") {
        Some(PromptKind::Username)
    } else if lower.starts_with("password") {
        Some(PromptKind::Password)
    } else {
        None
    }
}

fn extract_prompt_target_url(prompt: &str) -> Option<String> {
    let first = prompt.find('\'')?;
    let rest = &prompt[first + 1..];
    let second = rest.find('\'')?;
    Some(rest[..second].to_string())
}

fn validate_prompt_target(prompt: &str, expected_origin: Option<&str>) -> Result<String, String> {
    let raw_target = extract_prompt_target_url(prompt)
        .ok_or_else(|| "GIT_ASKPASS prompt missing quoted target URL".to_string())?;
    let parsed = Url::parse(&raw_target)
        .map_err(|e| format!("invalid target URL '{raw_target}' in GIT_ASKPASS prompt: {e}"))?;
    if parsed.scheme() != "https" {
        return Err(format!(
            "GIT_ASKPASS rejected non-HTTPS target scheme '{}'",
            parsed.scheme()
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "target URL missing host".to_string())?
        .to_ascii_lowercase();
    let port = parsed.port_or_known_default().unwrap_or(443);

    if let Some(exp) = expected_origin {
        let exp_parsed =
            Url::parse(exp).map_err(|e| format!("invalid RJ_GIT_EXPECTED_ORIGIN '{exp}': {e}"))?;
        let exp_host = exp_parsed
            .host_str()
            .ok_or_else(|| "RJ_GIT_EXPECTED_ORIGIN missing host".to_string())?
            .to_ascii_lowercase();
        let exp_port = exp_parsed.port_or_known_default().unwrap_or(443);
        if exp_parsed.scheme() != "https" || host != exp_host || port != exp_port {
            return Err(format!(
                "GIT_ASKPASS target 'https://{host}:{port}' mismatches bound instance 'https://{exp_host}:{exp_port}'"
            ));
        }
    }

    Ok(raw_target)
}

fn consume_nonce_file(path: &PathBuf) -> Result<String, String> {
    let read_res = fs::read_to_string(path);
    // Always unlink on first read attempt so the single-use grant file never stays on disk.
    let _ = fs::remove_file(path);
    let mut raw =
        read_res.map_err(|e| format!("failed to read nonce file '{}': {e}", path.display()))?;
    let nonce = raw.trim().to_string();
    raw.zeroize();
    if nonce.is_empty() {
        return Err("nonce file was empty".to_string());
    }
    Ok(nonce)
}

#[cfg(unix)]
async fn connect_ipc(endpoint: &str) -> Result<tokio::net::UnixStream, String> {
    use std::os::unix::io::AsRawFd;
    let stream = tokio::net::UnixStream::connect(endpoint)
        .await
        .map_err(|e| format!("failed to connect UDS '{endpoint}': {e}"))?;
    let fd = stream.as_raw_fd();
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
    Ok(stream)
}

#[cfg(windows)]
async fn connect_ipc(
    endpoint: &str,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, String> {
    use tokio::net::windows::named_pipe::ClientOptions;
    const ERROR_PIPE_BUSY: i32 = 231;

    for attempt in 0..50 {
        match ClientOptions::new().open(endpoint) {
            Ok(client) => return Ok(client),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempt < 49 => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => {
                return Err(format!("failed to open Named Pipe '{endpoint}': {e}"));
            }
        }
    }
    Err(format!("timed out waiting for Named Pipe '{endpoint}'"))
}

async fn read_line_limited<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String, String> {
    let mut buf = Vec::with_capacity(512);
    let mut b = [0u8; 1];
    let fut = async {
        loop {
            let n = reader
                .read(&mut b)
                .await
                .map_err(|e| format!("failed reading IPC response: {e}"))?;
            if n == 0 {
                if buf.is_empty() {
                    return Err("IPC closed before response".to_string());
                }
                break;
            }
            if b[0] == b'\n' {
                break;
            }
            if buf.len() >= 16 * 1024 {
                return Err("IPC response line too long".to_string());
            }
            buf.push(b[0]);
        }
        String::from_utf8(buf).map_err(|e| format!("invalid utf8 IPC response: {e}"))
    };
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .map_err(|_| "timed out waiting for managed-git IPC response".to_string())?
}

async fn fetch_password_over_ipc<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    nonce: &str,
    target_url: &str,
    prompt: &str,
) -> Result<String, String> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let req = serde_json::json!({
        "nonce": nonce,
        "prompt_kind": "password",
        "target_url": target_url,
        "prompt": prompt,
    })
    .to_string();
    writer
        .write_all(format!("{req}\n").as_bytes())
        .await
        .map_err(|e| format!("failed writing IPC request: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("failed flushing IPC request: {e}"))?;

    let mut resp_line = read_line_limited(&mut reader).await?;
    let parsed: serde_json::Value =
        serde_json::from_str(&resp_line).map_err(|e| format!("invalid IPC JSON: {e}"))?;
    resp_line.zeroize();

    if parsed.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let err = parsed
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("IPC credential request rejected");
        return Err(err.to_string());
    }
    let token = parsed
        .get("token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "IPC response missing token".to_string())?
        .to_string();
    Ok(token)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let prompt = std::env::args().nth(1).unwrap_or_default();
    let Some(kind) = classify_prompt(&prompt) else {
        eprintln!("rj-git-askpass: unsupported prompt rejected");
        return ExitCode::from(2);
    };

    if kind == PromptKind::Username {
        // Username returns static `oauth2` locally without reading nonce or connecting to IPC.
        let mut out = std::io::stdout().lock();
        if out.write_all(b"oauth2\n").is_err() || out.flush().is_err() {
            return ExitCode::from(3);
        }
        return ExitCode::SUCCESS;
    }

    let expected_origin = std::env::var("RJ_GIT_EXPECTED_ORIGIN").ok();
    let target_url = match validate_prompt_target(&prompt, expected_origin.as_deref()) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("rj-git-askpass: {e}");
            return ExitCode::from(4);
        }
    };

    let endpoint = match std::env::var("RJ_GIT_IPC_ENDPOINT") {
        Ok(e) if !e.trim().is_empty() => e,
        _ => {
            eprintln!("rj-git-askpass: missing RJ_GIT_IPC_ENDPOINT");
            return ExitCode::from(5);
        }
    };
    let nonce_file = match std::env::var("RJ_GIT_NONCE_FILE") {
        Ok(p) if !p.trim().is_empty() => PathBuf::from(p),
        _ => {
            eprintln!("rj-git-askpass: missing RJ_GIT_NONCE_FILE");
            return ExitCode::from(6);
        }
    };

    let mut nonce = match consume_nonce_file(&nonce_file) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("rj-git-askpass: {e}");
            return ExitCode::from(7);
        }
    };

    let stream = match connect_ipc(&endpoint).await {
        Ok(s) => s,
        Err(e) => {
            nonce.zeroize();
            eprintln!("rj-git-askpass: {e}");
            return ExitCode::from(8);
        }
    };

    let mut token = match fetch_password_over_ipc(stream, &nonce, &target_url, &prompt).await {
        Ok(t) => t,
        Err(e) => {
            nonce.zeroize();
            eprintln!("rj-git-askpass: {e}");
            return ExitCode::from(9);
        }
    };
    nonce.zeroize();

    let write_res = {
        let mut out = std::io::stdout().lock();
        out.write_all(token.as_bytes())
            .and_then(|_| out.write_all(b"\n"))
            .and_then(|_| out.flush())
    };
    token.zeroize();

    if write_res.is_err() {
        return ExitCode::from(10);
    }
    ExitCode::SUCCESS
}
