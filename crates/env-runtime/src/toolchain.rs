use crate::error::EnvRuntimeError;
use crate::layout::{create_dir_all_checked, AccountRuntimePaths};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ToolchainKind {
    Jdk,
    Maven,
    Node,
    Npm,
    Python,
    Rust,
    Go,
}

impl ToolchainKind {
    pub fn binary_names(&self) -> &'static [&'static str] {
        match self {
            ToolchainKind::Jdk => &["java", "javac"],
            ToolchainKind::Maven => &["mvn"],
            ToolchainKind::Node => &["node"],
            ToolchainKind::Npm => &["npm"],
            ToolchainKind::Python => &["python3", "python"],
            ToolchainKind::Rust => &["rustc"],
            ToolchainKind::Go => &["go"],
        }
    }

    pub fn version_args(&self) -> &'static [&'static str] {
        match self {
            ToolchainKind::Jdk => &["-version"],
            ToolchainKind::Go => &["version"],
            _ => &["--version"],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolchainRequirement {
    pub kind: ToolchainKind,
    /// Optional required version prefix (e.g., `"21."`, `"v20."`, `"3.9"`).
    pub version_prefix: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedToolchain {
    pub kind: ToolchainKind,
    pub executable: PathBuf,
    pub bin_dir: PathBuf,
    pub version: String,
    pub matches_requirement: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConfirmedToolchain {
    pub kind: ToolchainKind,
    pub executable: PathBuf,
    pub bin_dir: PathBuf,
    pub version: String,
    pub confirmed_by_user: bool,
}

/// Confirms (or declines) a detected toolchain for inclusion in the isolated `PATH`.
pub fn confirm_toolchain(
    detected: DetectedToolchain,
    confirmed_by_user: bool,
) -> ConfirmedToolchain {
    ConfirmedToolchain {
        kind: detected.kind,
        executable: detected.executable,
        bin_dir: detected.bin_dir,
        version: detected.version,
        confirmed_by_user,
    }
}

/// Detects installed toolchains in `search_dirs` (never relying on user global PATH order at runtime).
pub fn detect_toolchains(
    requirements: &[ToolchainRequirement],
    search_dirs: &[PathBuf],
) -> Vec<DetectedToolchain> {
    let mut results = Vec::new();

    for req in requirements {
        for dir in search_dirs {
            if !dir.is_dir() {
                continue;
            }
            for bin_name in req.kind.binary_names() {
                if let Some(exe_path) = resolve_executable(dir, bin_name) {
                    if let Some(version) = probe_version(&exe_path, req.kind.version_args()) {
                        let matches_requirement = req
                            .version_prefix
                            .as_ref()
                            .map(|prefix| version.contains(prefix))
                            .unwrap_or(true);
                        results.push(DetectedToolchain {
                            kind: req.kind,
                            executable: exe_path,
                            bin_dir: dir.clone(),
                            version,
                            matches_requirement,
                        });
                        break;
                    }
                }
            }
        }
    }

    results
}

fn resolve_executable(dir: &Path, bin_name: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        for ext in ["exe", "cmd", "bat"] {
            let candidate = dir.join(format!("{bin_name}.{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let candidate = dir.join(bin_name);
    if candidate.is_file() {
        Some(candidate)
    } else {
        None
    }
}

fn probe_version(executable: &Path, args: &[&str]) -> Option<String> {
    #[cfg(windows)]
    let _spawn_guard = crate::acquire_windows_child_spawn_lock();
    let output = Command::new(executable)
        .args(args)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = if stdout.trim().is_empty() {
        stderr.trim().to_string()
    } else {
        stdout.trim().to_string()
    };
    combined.lines().next().map(|l| l.trim().to_string())
}

/// Account-scoped managed dependency caches (`cache/m2`, `cache/npm`, `cache/gradle`) per 06 §15.3.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManagedCacheLayout {
    pub m2_repo: PathBuf,
    pub npm_cache: PathBuf,
    pub gradle_home: PathBuf,
}

impl ManagedCacheLayout {
    pub fn from_account_paths(paths: &AccountRuntimePaths) -> Self {
        Self {
            m2_repo: paths.m2_cache.clone(),
            npm_cache: paths.npm_cache.clone(),
            gradle_home: paths.gradle_cache.clone(),
        }
    }

    pub fn ensure_dirs(&self) -> Result<(), EnvRuntimeError> {
        create_dir_all_checked(&self.m2_repo)?;
        create_dir_all_checked(&self.npm_cache)?;
        create_dir_all_checked(&self.gradle_home)?;
        Ok(())
    }

    /// Writes a managed Maven `settings.xml` inside the Run's virtual Home pointing ONLY to
    /// `<account>/cache/m2` (and optional local ArtifactProxy), never `~/.m2`.
    pub fn write_managed_maven_settings(
        &self,
        run_home: &Path,
        artifact_proxy_url: Option<&str>,
    ) -> Result<PathBuf, EnvRuntimeError> {
        self.write_managed_maven_settings_with_token(run_home, artifact_proxy_url, None)
    }

    /// Writes a managed Maven `settings.xml` inside the Run's virtual Home pointing ONLY to
    /// `<account>/cache/m2` and optional local ArtifactProxy with an ephemeral per-Run proxy token
    /// (never real upstream credentials).
    pub fn write_managed_maven_settings_with_token(
        &self,
        run_home: &Path,
        artifact_proxy_url: Option<&str>,
        run_proxy_token: Option<&str>,
    ) -> Result<PathBuf, EnvRuntimeError> {
        self.ensure_dirs()?;
        let m2_dir = run_home.join(".m2");
        create_dir_all_checked(&m2_dir)?;
        let settings_path = m2_dir.join("settings.xml");

        let mirror_block = match artifact_proxy_url {
            Some(url) => format!(
                r#"  <mirrors>
    <mirror>
      <id>rj-artifact-proxy</id>
      <mirrorOf>*</mirrorOf>
      <url>{url}</url>
    </mirror>
  </mirrors>
"#
            ),
            None => String::new(),
        };

        let server_block = match run_proxy_token {
            Some(tok) => format!(
                r#"  <servers>
    <server>
      <id>rj-artifact-proxy</id>
      <username>rj-run</username>
      <password>{tok}</password>
    </server>
  </servers>
"#
            ),
            None => String::new(),
        };

        let content = format!(
            r#"<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0">
  <localRepository>{}</localRepository>
{mirror_block}{server_block}</settings>
"#,
            self.m2_repo.to_string_lossy()
        );

        write_restricted_file(&settings_path, content.as_bytes())?;
        Ok(settings_path)
    }

    /// Writes a managed `.npmrc` inside the Run's virtual Home pointing ONLY to
    /// `<account>/cache/npm` (and optional local ArtifactProxy), never `~/.npm`.
    pub fn write_managed_npmrc(
        &self,
        run_home: &Path,
        artifact_proxy_registry: Option<&str>,
    ) -> Result<PathBuf, EnvRuntimeError> {
        self.write_managed_npmrc_with_token(run_home, artifact_proxy_registry, None)
    }

    /// Writes a managed `.npmrc` inside the Run's virtual Home pointing ONLY to
    /// `<account>/cache/npm` and optional local ArtifactProxy with an ephemeral per-Run `_authToken`
    /// (never real upstream credentials).
    pub fn write_managed_npmrc_with_token(
        &self,
        run_home: &Path,
        artifact_proxy_registry: Option<&str>,
        run_proxy_token: Option<&str>,
    ) -> Result<PathBuf, EnvRuntimeError> {
        self.ensure_dirs()?;
        let npmrc_path = run_home.join(".npmrc");
        let mut lines = vec![format!("cache={}", self.npm_cache.to_string_lossy())];
        if let Some(registry) = artifact_proxy_registry {
            lines.push(format!("registry={registry}"));
            if let Some(tok) = run_proxy_token {
                let without_scheme = registry
                    .strip_prefix("http:")
                    .or_else(|| registry.strip_prefix("https:"))
                    .unwrap_or(registry);
                let normalized = if without_scheme.ends_with('/') {
                    without_scheme.to_string()
                } else {
                    format!("{without_scheme}/")
                };
                lines.push(format!("{normalized}:_authToken={tok}"));
            }
        }
        let content = format!("{}\n", lines.join("\n"));

        write_restricted_file(&npmrc_path, content.as_bytes())?;
        Ok(npmrc_path)
    }
}

fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), EnvRuntimeError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|source| EnvRuntimeError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        f.write_all(bytes).map_err(|source| EnvRuntimeError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        f.flush().map_err(|source| EnvRuntimeError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes).map_err(|source| EnvRuntimeError::Io {
            path: path.to_path_buf(),
            source,
        })
    }
}
