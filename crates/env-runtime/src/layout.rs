use crate::error::EnvRuntimeError;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Unix domain socket `sun_path` limit on macOS is 104 bytes (including NUL).
pub const MACOS_UNIX_SOCKET_MAX_BYTES: usize = 103;
/// Conservative Windows MAX_PATH limit when long-path manifest/registry is not guaranteed.
pub const WINDOWS_MAX_PATH_CHARS: usize = 260;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum CliKind {
    Codex,
    OpenCode,
    Hermes,
}

impl CliKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            CliKind::Codex => "codex",
            CliKind::OpenCode => "opencode",
            CliKind::Hermes => "hermes",
        }
    }
}

/// Validates that an identifier (`account_id`, `run_id`, `short_run_id`) cannot escape directories.
pub fn validate_safe_id(id: &str) -> Result<(), EnvRuntimeError> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(EnvRuntimeError::InvalidId(id.to_string()));
    }
    Ok(())
}

/// Account-scoped managed runtime directories under `<workspace>/.rjdesktop/<account_id>/`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountRuntimePaths {
    pub workspace_root: PathBuf,
    pub account_id: String,
    pub account_root: PathBuf,
    pub runtime_root: PathBuf,
    pub runs_root: PathBuf,
    pub cache_root: PathBuf,
    pub m2_cache: PathBuf,
    pub npm_cache: PathBuf,
    pub gradle_cache: PathBuf,
}

impl AccountRuntimePaths {
    pub fn new(
        workspace_root: impl AsRef<Path>,
        account_id: impl Into<String>,
    ) -> Result<Self, EnvRuntimeError> {
        let account_id = account_id.into();
        validate_safe_id(&account_id)?;

        let workspace_root = workspace_root.as_ref().to_path_buf();
        let account_root = workspace_root.join(".rjdesktop").join(&account_id);
        let runtime_root = account_root.join("runtime");
        let runs_root = runtime_root.join("runs");
        let cache_root = account_root.join("cache");

        Ok(Self {
            workspace_root,
            account_id,
            account_root,
            runtime_root,
            runs_root,
            m2_cache: cache_root.join("m2"),
            npm_cache: cache_root.join("npm"),
            gradle_cache: cache_root.join("gradle"),
            cache_root,
        })
    }

    /// Managed long-lived runtime root for a specific CLI: `<account_root>/runtime/<cli>/`.
    pub fn cli_engine_home(&self, cli: CliKind) -> PathBuf {
        self.runtime_root.join(cli.as_str())
    }

    /// Template directory inside `<cli_engine_home>/template/` copied into each Run's virtual Home.
    pub fn cli_template_dir(&self, cli: CliKind) -> PathBuf {
        self.cli_engine_home(cli).join("template")
    }

    /// Ensures the managed runtime and cache directory skeleton exists.
    pub fn ensure_base_dirs(&self) -> Result<(), EnvRuntimeError> {
        for dir in [
            &self.runtime_root,
            &self.runs_root,
            &self.cache_root,
            &self.m2_cache,
            &self.npm_cache,
            &self.gradle_cache,
        ] {
            create_dir_all_checked(dir)?;
        }
        for cli in [CliKind::Codex, CliKind::OpenCode, CliKind::Hermes] {
            create_dir_all_checked(&self.cli_engine_home(cli))?;
        }
        Ok(())
    }
}

/// Complete two-tier virtual Home and short temp root layout for a single Run (06 §15.1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunIsolationLayout {
    pub run_id: String,
    pub short_run_id: String,
    pub cli: CliKind,
    /// Layer 1: account-scoped long-lived managed CLI root.
    pub engine_home: PathBuf,
    /// Run directory `<runs_root>/<run_id>`.
    pub run_dir: PathBuf,
    /// Layer 2: per-Run virtual Home `<runs_root>/<run_id>/home`.
    pub run_home: PathBuf,
    /// Short per-Run temp root `<short_tmp_base>/<short_run_id>`.
    pub run_tmp_root: PathBuf,
    /// IPC socket directory `<run_tmp_root>/ipc`.
    pub ipc_dir: PathBuf,
    pub xdg_config_home: PathBuf,
    pub xdg_data_home: PathBuf,
    pub xdg_cache_home: PathBuf,
    pub xdg_state_home: PathBuf,
    pub appdata_dir: PathBuf,
    pub local_appdata_dir: PathBuf,
    pub codex_home: PathBuf,
    pub hermes_home: PathBuf,
    pub opencode_config_dir: PathBuf,
}

impl RunIsolationLayout {
    /// Validates IPC socket path length against macOS 104-byte UDS limit (or custom socket name).
    pub fn validate_socket_path(&self, socket_filename: &str) -> Result<PathBuf, EnvRuntimeError> {
        let sock_path = self.ipc_dir.join(socket_filename);
        let bytes = sock_path.to_string_lossy().len();
        if bytes > MACOS_UNIX_SOCKET_MAX_BYTES {
            return Err(EnvRuntimeError::SocketPathTooLong {
                path: sock_path,
                actual_bytes: bytes,
                max_bytes: MACOS_UNIX_SOCKET_MAX_BYTES,
            });
        }
        Ok(sock_path)
    }

    /// Validates that key paths do not exceed Windows MAX_PATH (260 chars).
    pub fn validate_windows_path_limits(&self) -> Result<(), EnvRuntimeError> {
        let candidates = [
            self.run_tmp_root.join("ipc").join("tool-broker.pipe"),
            self.local_appdata_dir.clone(),
            self.opencode_config_dir.join("opencode.json"),
            self.hermes_home.join("config.yaml"),
            self.codex_home.join("config.toml"),
        ];
        for path in candidates {
            let chars = path.to_string_lossy().chars().count();
            if chars > WINDOWS_MAX_PATH_CHARS {
                return Err(EnvRuntimeError::PathTooLong {
                    path,
                    actual_chars: chars,
                    max_chars: WINDOWS_MAX_PATH_CHARS,
                });
            }
        }
        Ok(())
    }
}

/// Manages two-tier virtual Home, short temp root, and Run lifecycle cleanup.
#[derive(Debug, Clone)]
pub struct LocalEnvRuntime {
    account_paths: AccountRuntimePaths,
    short_tmp_base: PathBuf,
}

impl LocalEnvRuntime {
    pub fn new(
        account_paths: AccountRuntimePaths,
        short_tmp_base: impl AsRef<Path>,
    ) -> Result<Self, EnvRuntimeError> {
        let short_tmp_base = short_tmp_base.as_ref().to_path_buf();
        account_paths.ensure_base_dirs()?;
        create_dir_all_checked(&short_tmp_base)?;
        Ok(Self {
            account_paths,
            short_tmp_base,
        })
    }

    pub fn account_paths(&self) -> &AccountRuntimePaths {
        &self.account_paths
    }

    pub fn short_tmp_base(&self) -> &Path {
        &self.short_tmp_base
    }

    /// Prepares an isolated two-tier virtual Home and short temp root for `run_id`.
    /// Rejects duplicate `run_id` / pre-existing directories (no merging), uses random
    /// components rather than truncating `run_id`, and rejects if path limits are exceeded.
    pub fn prepare_run_layout(
        &self,
        cli: CliKind,
        run_id: &str,
        short_run_id: Option<&str>,
    ) -> Result<RunIsolationLayout, EnvRuntimeError> {
        validate_safe_id(run_id)?;
        let derived_short = match short_run_id {
            Some(s) => {
                validate_safe_id(s)?;
                format!("{s}-{}", random_hex(8))
            }
            None => format!("rj-{}", random_hex(12)),
        };

        let engine_home = self.account_paths.cli_engine_home(cli);
        let run_dir = self.account_paths.runs_root.join(run_id);
        let run_home = run_dir.join(format!("home-{}", random_hex(8)));
        let run_tmp_root = self.short_tmp_base.join(&derived_short);
        let ipc_dir = run_tmp_root.join("ipc");

        let xdg_config_home = run_home.join(".config");
        let xdg_data_home = run_home.join(".local").join("share");
        let xdg_cache_home = run_home.join(".cache");
        let xdg_state_home = run_home.join(".local").join("state");
        let appdata_dir = run_home.join("AppData").join("Roaming");
        let local_appdata_dir = run_home.join("AppData").join("Local");
        let codex_home = run_home.join(".codex");
        let hermes_home = run_home.join(".hermes");
        let opencode_config_dir = xdg_config_home.join("opencode");

        let layout = RunIsolationLayout {
            run_id: run_id.to_string(),
            short_run_id: derived_short,
            cli,
            engine_home: engine_home.clone(),
            run_dir,
            run_home: run_home.clone(),
            run_tmp_root: run_tmp_root.clone(),
            ipc_dir: ipc_dir.clone(),
            xdg_config_home,
            xdg_data_home,
            xdg_cache_home,
            xdg_state_home,
            appdata_dir,
            local_appdata_dir,
            codex_home,
            hermes_home,
            opencode_config_dir,
        };

        // Validate path limits before creating directories on disk.
        #[cfg(unix)]
        layout.validate_socket_path("tool-broker.sock")?;
        #[cfg(windows)]
        layout.validate_windows_path_limits()?;

        // Ensure parent roots exist, then exclusively create run_dir, run_home, and run_tmp_root.
        create_dir_all_checked(&self.account_paths.runs_root)?;
        create_dir_all_checked(&self.short_tmp_base)?;

        match fs::create_dir(&layout.run_dir) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                return Err(EnvRuntimeError::DuplicateRunId(run_id.to_string()));
            }
            Err(source) => {
                return Err(EnvRuntimeError::Io {
                    path: layout.run_dir.clone(),
                    source,
                });
            }
        }

        if let Err(err) = (|| -> Result<(), EnvRuntimeError> {
            create_dir_exclusive(&layout.run_home)?;
            create_dir_exclusive(&layout.run_tmp_root)?;
            for dir in [
                &layout.ipc_dir,
                &layout.xdg_config_home,
                &layout.xdg_data_home,
                &layout.xdg_cache_home,
                &layout.xdg_state_home,
                &layout.appdata_dir,
                &layout.local_appdata_dir,
                &layout.codex_home,
                &layout.hermes_home,
                &layout.opencode_config_dir,
            ] {
                create_dir_all_checked(dir)?;
            }
            let template_dir = self.account_paths.cli_template_dir(cli);
            if template_dir.is_dir() {
                copy_dir_recursive(&template_dir, &layout.run_home)?;
            }
            Ok(())
        })() {
            let _ = remove_dir_if_exists(&layout.run_tmp_root);
            let _ = remove_dir_if_exists(&layout.run_dir);
            return Err(err);
        }

        Ok(layout)
    }

    /// Destroys per-Run virtual Home and short temp root ONLY after child processes have been reaped.
    pub fn cleanup_run(
        &self,
        layout: &RunIsolationLayout,
        process_reaped: bool,
    ) -> Result<(), EnvRuntimeError> {
        if !process_reaped {
            return Err(EnvRuntimeError::ProcessNotReaped {
                run_id: layout.run_id.clone(),
            });
        }
        remove_dir_if_exists(&layout.run_dir)?;
        remove_dir_if_exists(&layout.run_tmp_root)?;
        Ok(())
    }
}

fn random_hex(len: usize) -> String {
    let hex = Uuid::new_v4().simple().to_string();
    hex[..len.min(hex.len())].to_string()
}

fn create_dir_exclusive(path: &Path) -> Result<(), EnvRuntimeError> {
    fs::create_dir(path).map_err(|source| EnvRuntimeError::Io {
        path: path.to_path_buf(),
        source,
    })
}

pub(crate) fn create_dir_all_checked(path: &Path) -> Result<(), EnvRuntimeError> {
    fs::create_dir_all(path).map_err(|source| EnvRuntimeError::Io {
        path: path.to_path_buf(),
        source,
    })
}

pub(crate) fn remove_dir_if_exists(path: &Path) -> Result<(), EnvRuntimeError> {
    if path.exists() {
        fs::remove_dir_all(path).map_err(|source| EnvRuntimeError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), EnvRuntimeError> {
    create_dir_all_checked(dst)?;
    let entries = fs::read_dir(src).map_err(|source| EnvRuntimeError::Io {
        path: src.to_path_buf(),
        source,
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|source| EnvRuntimeError::Io {
            path: src.to_path_buf(),
            source,
        })?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let file_type = entry.file_type().map_err(|source| EnvRuntimeError::Io {
            path: src_path.clone(),
            source,
        })?;
        if file_type.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path).map_err(|source| EnvRuntimeError::Io {
                path: dst_path,
                source,
            })?;
        }
    }
    Ok(())
}
