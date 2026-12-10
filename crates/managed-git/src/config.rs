use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::ManagedGitError;

pub const MIN_GIT_MAJOR: u32 = 2;
pub const MIN_GIT_MINOR: u32 = 31;

/// Parses `git --version` output and enforces Git >= 2.31.0 (01 §6: required for `GIT_CONFIG_COUNT`).
pub fn verify_git_version(git_bin: &Path) -> Result<(u32, u32, u32), ManagedGitError> {
    let out = {
        #[cfg(windows)]
        let _spawn_guard = rj_env_runtime::acquire_windows_child_spawn_lock();
        Command::new(git_bin).arg("--version").output()
    }
    .map_err(ManagedGitError::Io)?;
    if !out.status.success() {
        return Err(ManagedGitError::UnsupportedGitVersion {
            found: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let parsed =
        parse_git_version_str(&text).ok_or_else(|| ManagedGitError::UnsupportedGitVersion {
            found: text.trim().to_string(),
        })?;
    if parsed.0 < MIN_GIT_MAJOR || (parsed.0 == MIN_GIT_MAJOR && parsed.1 < MIN_GIT_MINOR) {
        return Err(ManagedGitError::UnsupportedGitVersion {
            found: format!("{}.{}.{}", parsed.0, parsed.1, parsed.2),
        });
    }
    Ok(parsed)
}

pub fn parse_git_version_str(raw: &str) -> Option<(u32, u32, u32)> {
    for token in raw.split_whitespace() {
        let trimmed = token.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
        let mut parts = trimmed.split('.');
        let (Some(a), Some(b)) = (parts.next(), parts.next()) else {
            continue;
        };
        if let (Ok(major), Ok(minor)) = (a.parse::<u32>(), b.parse::<u32>()) {
            let patch = parts
                .next()
                .and_then(|p| p.parse::<u32>().ok())
                .unwrap_or(0);
            return Some((major, minor, patch));
        }
    }
    None
}

/// Safe Git configuration overrides applied identically to BOTH Rust managed Git invocations
/// (via env + `-c`) and isolated CLI Shell environments (01 §6).
#[derive(Debug, Clone)]
pub struct ManagedGitHardening {
    pub empty_hooks_dir: PathBuf,
    pub global_config_path: PathBuf,
    pub deny_helper_path: PathBuf,
}

impl ManagedGitHardening {
    /// Initializes controlled empty `hooks/` and minimal `gitconfig_global` inside `base_dir`.
    pub fn prepare(base_dir: &Path, deny_helper_path: PathBuf) -> Result<Self, ManagedGitError> {
        fs::create_dir_all(base_dir)?;
        let empty_hooks_dir = base_dir.join("empty-hooks");
        fs::create_dir_all(&empty_hooks_dir)?;
        let global_config_path = base_dir.join("gitconfig_global");
        fs::write(
            &global_config_path,
            "# RJDeskTop managed minimal gitconfig\n[http]\n\tfollowRedirects = false\n",
        )?;
        Ok(Self {
            empty_hooks_dir,
            global_config_path,
            deny_helper_path,
        })
    }

    /// Ordered `(key, value)` pairs injected via `GIT_CONFIG_COUNT` and `-c key=value`.
    pub fn config_pairs(&self) -> Vec<(String, String)> {
        let deny = format_git_command_path(&self.deny_helper_path);
        vec![
            (
                "core.hooksPath".to_string(),
                self.empty_hooks_dir.to_string_lossy().into_owned(),
            ),
            ("core.fsmonitor".to_string(), "false".to_string()),
            ("protocol.ext.allow".to_string(), "never".to_string()),
            ("credential.helper".to_string(), "".to_string()),
            ("core.sshCommand".to_string(), deny.clone()),
            ("diff.external".to_string(), deny),
            ("core.pager".to_string(), "cat".to_string()),
            ("http.followRedirects".to_string(), "false".to_string()),
        ]
    }

    /// Builds `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL`, `GIT_TERMINAL_PROMPT=0`, and
    /// `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*` for `EnvBuildConfig::managed_git_env`.
    pub fn build_env_overrides(&self) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        env.insert("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string());
        env.insert(
            "GIT_CONFIG_GLOBAL".to_string(),
            self.global_config_path.to_string_lossy().into_owned(),
        );
        env.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());

        let pairs = self.config_pairs();
        env.insert("GIT_CONFIG_COUNT".to_string(), pairs.len().to_string());
        for (idx, (k, v)) in pairs.into_iter().enumerate() {
            env.insert(format!("GIT_CONFIG_KEY_{idx}"), k);
            env.insert(format!("GIT_CONFIG_VALUE_{idx}"), v);
        }
        env
    }

    /// Builds `-c key=value` CLI arguments matching `config_pairs()`.
    pub fn build_cli_c_args(&self) -> Vec<String> {
        let mut args = Vec::new();
        for (k, v) in self.config_pairs() {
            args.push("-c".to_string());
            args.push(format!("{k}={v}"));
        }
        args
    }
}

fn format_git_command_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    if raw.contains(' ') {
        format!("\"{raw}\"")
    } else {
        raw
    }
}

/// Pre-flight check of repository `.git/config` and `.gitmodules` (01 §6, A05).
/// Rejects `filter.*.(clean|smudge|process)`, `ext::`, repo-level hooks/fsmonitor/sshCommand/
/// diff.external/credential.helper overrides, and unapproved `.gitmodules`.
pub fn preflight_check_repo_git_config(
    repo_dir: &Path,
    allow_approved_submodules: bool,
) -> Result<(), ManagedGitError> {
    let git_entry = repo_dir.join(".git");
    if git_entry.exists() {
        let config_path = if git_entry.is_dir() {
            git_entry.join("config")
        } else {
            let content = fs::read_to_string(&git_entry)?;
            if let Some(gitdir_line) = content
                .lines()
                .find_map(|l| l.trim().strip_prefix("gitdir:"))
            {
                let p = PathBuf::from(gitdir_line.trim());
                if p.is_absolute() {
                    p.join("config")
                } else {
                    repo_dir.join(p).join("config")
                }
            } else {
                git_entry.join("config")
            }
        };
        if config_path.is_file() {
            let raw = fs::read_to_string(&config_path)?;
            validate_git_config_text(&config_path, &raw)?;
        }
    }

    let gitmodules = repo_dir.join(".gitmodules");
    if gitmodules.is_file() {
        let raw = fs::read_to_string(&gitmodules)?;
        if !allow_approved_submodules {
            return Err(ManagedGitError::UnsafeGitConfig {
                path: gitmodules,
                reason:
                    "submodules require explicit server approval (--no-recurse-submodules enforced)"
                        .into(),
            });
        }
        validate_gitmodules_text(&gitmodules, &raw)?;
    }

    Ok(())
}

fn validate_git_config_text(path: &Path, raw: &str) -> Result<(), ManagedGitError> {
    let mut section = String::new();
    for (line_no, raw_line) in raw.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.contains("ext::") {
            return Err(ManagedGitError::UnsafeGitConfig {
                path: path.to_path_buf(),
                reason: format!("line {}: forbidden 'ext::' protocol detected", line_no + 1),
            });
        }
        let key = line
            .split('=')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();

        if (section.starts_with("filter ") || section == "filter")
            && matches!(key.as_str(), "clean" | "smudge" | "process")
        {
            return Err(ManagedGitError::UnsafeGitConfig {
                path: path.to_path_buf(),
                reason: format!(
                    "line {}: forbidden repo filter '{section}.{key}' (external filter/LFS)",
                    line_no + 1
                ),
            });
        }
        if section == "core"
            && matches!(
                key.as_str(),
                "hookspath" | "fsmonitor" | "sshcommand" | "askpass"
            )
        {
            return Err(ManagedGitError::UnsafeGitConfig {
                path: path.to_path_buf(),
                reason: format!(
                    "line {}: forbidden repo override 'core.{key}' in .git/config",
                    line_no + 1
                ),
            });
        }
        if section == "diff" && key == "external" {
            return Err(ManagedGitError::UnsafeGitConfig {
                path: path.to_path_buf(),
                reason: format!(
                    "line {}: forbidden 'diff.external' in .git/config",
                    line_no + 1
                ),
            });
        }
        if section == "credential" && key == "helper" {
            return Err(ManagedGitError::UnsafeGitConfig {
                path: path.to_path_buf(),
                reason: format!(
                    "line {}: forbidden 'credential.helper' in .git/config",
                    line_no + 1
                ),
            });
        }
        if (section == "protocol" || section == "protocol \"ext\"")
            && key == "allow"
            && lower.contains("always")
        {
            return Err(ManagedGitError::UnsafeGitConfig {
                path: path.to_path_buf(),
                reason: format!("line {}: forbidden protocol.allow=always", line_no + 1),
            });
        }
    }
    Ok(())
}

fn validate_gitmodules_text(path: &Path, raw: &str) -> Result<(), ManagedGitError> {
    for (line_no, raw_line) in raw.lines().enumerate() {
        let lower = raw_line.trim().to_ascii_lowercase();
        if lower.contains("ext::") {
            return Err(ManagedGitError::UnsafeGitConfig {
                path: path.to_path_buf(),
                reason: format!(
                    "line {}: malicious 'ext::' submodule URL rejected",
                    line_no + 1
                ),
            });
        }
        if lower.starts_with("url") && !lower.contains("https://") {
            return Err(ManagedGitError::UnsafeGitConfig {
                path: path.to_path_buf(),
                reason: format!("line {}: non-HTTPS submodule URL rejected", line_no + 1),
            });
        }
    }
    Ok(())
}
