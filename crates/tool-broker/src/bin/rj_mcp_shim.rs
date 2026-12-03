//! `rj-mcp-shim`: CLI-side stdio MCP bridge (01 §8).
//!
//! Reads the one-time `slot_nonce` from `--nonce-file`, immediately deletes/unlinks that file,
//! connects over the single-use OS IPC channel (`0600` UDS on Unix / DACL Named Pipe on Windows),
//! authenticates with `slot_nonce`, and forwards stdio MCP JSON-RPC frames bidirectionally.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

struct ShimArgs {
    endpoint: String,
    nonce_file: PathBuf,
}

fn parse_args() -> Result<ShimArgs, String> {
    let mut endpoint = None;
    let mut nonce_file = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--endpoint" => {
                endpoint = args.next();
            }
            "--nonce-file" => {
                nonce_file = args.next().map(PathBuf::from);
            }
            other => {
                return Err(format!("unexpected argument '{other}'"));
            }
        }
    }
    let endpoint = endpoint.ok_or_else(|| "missing --endpoint".to_string())?;
    let nonce_file = nonce_file.ok_or_else(|| "missing --nonce-file".to_string())?;
    Ok(ShimArgs {
        endpoint,
        nonce_file,
    })
}

/// Reads the one-time `slot_nonce` and immediately deletes/unlinks the nonce file (01 §8).
fn consume_nonce_file(path: &PathBuf) -> Result<String, String> {
    let read_res = fs::read_to_string(path);
    // Always unlink immediately on first read attempt so nonce never remains on disk.
    let _ = fs::remove_file(path);
    let raw =
        read_res.map_err(|e| format!("failed to read nonce file '{}': {e}", path.display()))?;
    let nonce = raw.trim().to_string();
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

    // Brief retry ONLY on ERROR_PIPE_BUSY (231) in case server is entering ConnectNamedPipe;
    // ERROR_FILE_NOT_FOUND (consumed/closed slot) fails immediately without retrying.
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

async fn read_ack_line<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String, String> {
    let mut buf = Vec::with_capacity(128);
    let mut b = [0u8; 1];
    let fut = async {
        loop {
            let n = reader
                .read(&mut b)
                .await
                .map_err(|e| format!("failed reading ToolBroker auth ack: {e}"))?;
            if n == 0 {
                return Err("ToolBroker closed IPC before auth ack".to_string());
            }
            if b[0] == b'\n' {
                break;
            }
            if buf.len() >= 1024 {
                return Err("ToolBroker auth ack too long".to_string());
            }
            buf.push(b[0]);
        }
        String::from_utf8(buf).map_err(|e| format!("invalid utf8 ack: {e}"))
    };
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .map_err(|_| "timed out waiting for ToolBroker auth ack".to_string())?
}

async fn bridge_stdio<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    nonce: &str,
) -> Result<(), String> {
    let (mut ipc_read, mut ipc_write) = tokio::io::split(stream);
    let auth_payload = serde_json::json!({ "rj_auth_nonce": nonce }).to_string();
    ipc_write
        .write_all(format!("{auth_payload}\n").as_bytes())
        .await
        .map_err(|e| format!("failed sending auth frame: {e}"))?;
    ipc_write
        .flush()
        .await
        .map_err(|e| format!("failed flushing auth frame: {e}"))?;

    let ack_raw = read_ack_line(&mut ipc_read).await?;
    let ack: serde_json::Value =
        serde_json::from_str(&ack_raw).map_err(|e| format!("invalid auth ack json: {e}"))?;
    if ack.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return Err(format!("ToolBroker rejected shim connection: {ack_raw}"));
    }

    let mut stdin_lines = BufReader::new(tokio::io::stdin()).lines();
    let mut ipc_lines = BufReader::new(ipc_read).lines();
    let mut stdout = tokio::io::stdout();

    loop {
        tokio::select! {
            in_res = stdin_lines.next_line() => {
                match in_res {
                    Ok(Some(line)) => {
                        if ipc_write.write_all(line.as_bytes()).await.is_err()
                            || ipc_write.write_all(b"\n").await.is_err()
                            || ipc_write.flush().await.is_err()
                        {
                            return Err("ToolBroker IPC write failed".into());
                        }
                    }
                    Ok(None) => {
                        let _ = ipc_write.shutdown().await;
                        break;
                    }
                    Err(e) => return Err(format!("stdin read error: {e}")),
                }
            }
            ipc_res = ipc_lines.next_line() => {
                match ipc_res {
                    Ok(Some(line)) => {
                        if stdout.write_all(line.as_bytes()).await.is_err()
                            || stdout.write_all(b"\n").await.is_err()
                            || stdout.flush().await.is_err()
                        {
                            return Err("stdout write error".into());
                        }
                    }
                    Ok(None) => {
                        return Err("ToolBroker IPC bridge closed".into());
                    }
                    Err(e) => return Err(format!("ToolBroker IPC read error: {e}")),
                }
            }
        }
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("rj-mcp-shim arg error: {e}");
            return ExitCode::from(2);
        }
    };
    let nonce = match consume_nonce_file(&args.nonce_file) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("rj-mcp-shim nonce error: {e}");
            return ExitCode::from(3);
        }
    };
    let stream = match connect_ipc(&args.endpoint).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rj-mcp-shim connect error: {e}");
            return ExitCode::from(4);
        }
    };
    if let Err(e) = bridge_stdio(stream, &nonce).await {
        eprintln!("rj-mcp-shim bridge exit: {e}");
        return ExitCode::from(5);
    }
    ExitCode::SUCCESS
}
