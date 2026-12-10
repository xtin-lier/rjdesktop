use crate::error::EnvRuntimeError;
use crate::layout::{CliKind, RunIsolationLayout};
use crate::toolchain::ConfirmedToolchain;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

pub const DEFAULT_NO_PROXY: &str = "127.0.0.1,localhost,::1";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TargetPlatform {
    Unix,
    Windows,
}

impl TargetPlatform {
    pub fn current() -> Self {
        #[cfg(windows)]
        {
            TargetPlatform::Windows
        }
        #[cfg(not(windows))]
        {
            TargetPlatform::Unix
        }
    }

    pub fn path_separator(&self) -> &'static str {
        match self {
            TargetPlatform::Unix => ":",
            TargetPlatform::Windows => ";",
        }
    }
}

/// Configuration for building a clean, allowlist-based environment map for a Run.
#[derive(Debug, Clone)]
pub struct EnvBuildConfig {
    pub platform: TargetPlatform,
    pub bundled_bin_dirs: Vec<PathBuf>,
    pub confirmed_toolchains: Vec<ConfirmedToolchain>,
    pub system_bin_dirs: Vec<PathBuf>,
    /// 受管模型端点变量（例如 `OPENAI_BASE_URL`、`ANTHROPIC_BASE_URL` 直连 ModelBroker）。
    pub model_endpoint_vars: BTreeMap<String, String>,
    /// 受控出站代理 URL（仅用于非模型外联）。
    pub egress_proxy_url: Option<String>,
    /// 附加的 NO_PROXY 条目（总是包含 `127.0.0.1,localhost,::1`）。
    pub extra_no_proxy: Vec<String>,
    /// 宿主系统环境变量来源（仅从中读取平台最小系统变量，其余一律不继承）。
    pub system_env_source: BTreeMap<String, String>,
    /// 显式受管覆写变量（仍受黑名单保护，防止意外注入敏感或劫持变量）。
    pub explicit_overrides: BTreeMap<String, String>,
    /// 受管 Git 安全配置覆写（仅允许受控 `GIT_CONFIG_*` / `GIT_TERMINAL_PROMPT` / `GIT_ASKPASS` / `GIT_SSL_CAINFO`）。
    pub managed_git_env: BTreeMap<String, String>,
    /// 受管 npm 制品库代理地址（必须为回环 `http://127.0.0.1:<port>/...`）。
    pub managed_npm_registry: Option<String>,
}

impl Default for EnvBuildConfig {
    fn default() -> Self {
        Self {
            platform: TargetPlatform::current(),
            bundled_bin_dirs: Vec::new(),
            confirmed_toolchains: Vec::new(),
            system_bin_dirs: Vec::new(),
            model_endpoint_vars: BTreeMap::new(),
            egress_proxy_url: None,
            extra_no_proxy: Vec::new(),
            system_env_source: read_host_minimal_system_env(),
            explicit_overrides: BTreeMap::new(),
            managed_git_env: BTreeMap::new(),
            managed_npm_registry: None,
        }
    }
}

/// Reads only minimal platform-required system variables from the current host process.
pub fn read_host_minimal_system_env() -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();

    #[cfg(windows)]
    {
        for key in [
            "SystemRoot",
            "WINDIR",
            "COMSPEC",
            "PATHEXT",
            "OS",
            "SYSTEMDRIVE",
            "NUMBER_OF_PROCESSORS",
            "PROCESSOR_ARCHITECTURE",
        ] {
            if let Ok(val) = std::env::var(key) {
                map.insert(key.to_string(), val);
            }
        }
    }

    #[cfg(unix)]
    {
        for key in ["LANG", "LC_ALL", "TERM"] {
            if let Ok(val) = std::env::var(key) {
                map.insert(key.to_string(), val);
            }
        }
    }

    map
}

/// Returns `true` if `name` is a forbidden/sensitive/hijack environment variable per 06 §15.2.
pub fn is_forbidden_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();

    if upper.ends_with("_API_KEY")
        || upper.ends_with("_SECRET_KEY")
        || upper.ends_with("_ACCESS_KEY")
        || upper.ends_with("_AUTH_TOKEN")
    {
        return true;
    }

    if matches!(
        upper.as_str(),
        "SSH_AUTH_SOCK"
            | "SSH_AGENT_PID"
            | "KUBECONFIG"
            | "NODE_OPTIONS"
            | "PYTHONPATH"
            | "PYTHONHOME"
            | "PYTHONSTARTUP"
            | "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "JAVA_TOOL_OPTIONS"
            | "_JAVA_OPTIONS"
            | "PERL5OPT"
            | "RUBYOPT"
            | "GOOGLE_APPLICATION_CREDENTIALS"
    ) {
        return true;
    }

    const FORBIDDEN_PREFIXES: &[&str] = &[
        "GIT_",
        "NPM_CONFIG_",
        "PIP_",
        "UV_",
        "DOCKER_",
        "AWS_",
        "AZURE_",
        "DYLD_",
    ];

    FORBIDDEN_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

/// Builds the complete, allowlist-reconstructed environment variables for a Run.
///
/// The caller should launch child processes with `Command::env_clear().envs(env_map)`.
pub fn build_isolated_env(
    layout: &RunIsolationLayout,
    config: &EnvBuildConfig,
) -> Result<BTreeMap<String, String>, EnvRuntimeError> {
    let mut env = BTreeMap::new();

    // 1. Minimal platform system variables (taken from host/system source, never user shell).
    match config.platform {
        TargetPlatform::Windows => {
            apply_windows_system_vars(&mut env, &config.system_env_source);
        }
        TargetPlatform::Unix => {
            apply_unix_system_vars(&mut env, &config.system_env_source);
        }
    }

    // 2. Two-tier virtual Home, XDG, Windows known folders, and short temp root.
    let run_home = layout.run_home.to_string_lossy().into_owned();
    let run_tmp = layout.run_tmp_root.to_string_lossy().into_owned();
    env.insert("HOME".to_string(), run_home.clone());
    env.insert("USERPROFILE".to_string(), run_home);
    env.insert(
        "APPDATA".to_string(),
        layout.appdata_dir.to_string_lossy().into_owned(),
    );
    env.insert(
        "LOCALAPPDATA".to_string(),
        layout.local_appdata_dir.to_string_lossy().into_owned(),
    );
    env.insert(
        "XDG_CONFIG_HOME".to_string(),
        layout.xdg_config_home.to_string_lossy().into_owned(),
    );
    env.insert(
        "XDG_DATA_HOME".to_string(),
        layout.xdg_data_home.to_string_lossy().into_owned(),
    );
    env.insert(
        "XDG_CACHE_HOME".to_string(),
        layout.xdg_cache_home.to_string_lossy().into_owned(),
    );
    env.insert(
        "XDG_STATE_HOME".to_string(),
        layout.xdg_state_home.to_string_lossy().into_owned(),
    );
    env.insert("TMPDIR".to_string(), run_tmp.clone());
    env.insert("TEMP".to_string(), run_tmp.clone());
    env.insert("TMP".to_string(), run_tmp);

    // Prevent bundled Python/Hermes (and any Python child processes) from writing .pyc
    // files into the signed bundled runtime directory (P1-53).
    env.insert("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string());

    // 3. CLI-specific home/config roots inside the virtual Home.
    match layout.cli {
        CliKind::Codex => {
            env.insert(
                "CODEX_HOME".to_string(),
                layout.codex_home.to_string_lossy().into_owned(),
            );
        }
        CliKind::Hermes => {
            env.insert(
                "HERMES_HOME".to_string(),
                layout.hermes_home.to_string_lossy().into_owned(),
            );
        }
        CliKind::OpenCode => {
            env.insert(
                "OPENCODE_DISABLE_PROJECT_CONFIG".to_string(),
                "true".to_string(),
            );
        }
    }

    // 4. Reconstructed PATH: bundled bins -> user-confirmed toolchains -> minimal system dirs.
    let path_value = build_allowlisted_path(config);
    if !path_value.is_empty() {
        env.insert("PATH".to_string(), path_value);
    }

    // 5. Model endpoint variables (direct to loopback ModelBroker, bypassing egress proxy).
    for (k, v) in &config.model_endpoint_vars {
        if is_forbidden_env_var(k) {
            return Err(EnvRuntimeError::ForbiddenEnvVar(k.clone()));
        }
        env.insert(k.clone(), v.clone());
    }

    // 6. Egress proxy + both uppercase and lowercase NO_PROXY (C1b F-07).
    if let Some(proxy) = &config.egress_proxy_url {
        for key in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"] {
            env.insert(key.to_string(), proxy.clone());
        }
    }
    let no_proxy_value = build_no_proxy_value(&config.extra_no_proxy);
    env.insert("NO_PROXY".to_string(), no_proxy_value.clone());
    env.insert("no_proxy".to_string(), no_proxy_value);

    // 7. Explicit managed overrides (still guarded against forbidden variables).
    for (k, v) in &config.explicit_overrides {
        if is_forbidden_env_var(k) {
            return Err(EnvRuntimeError::ForbiddenEnvVar(k.clone()));
        }
        env.insert(k.clone(), v.clone());
    }

    // 8. Managed Git hardening overrides (strict allowlist of safe GIT_* config keys only).
    for (k, v) in &config.managed_git_env {
        if !is_allowed_managed_git_env_var(k) {
            return Err(EnvRuntimeError::ForbiddenEnvVar(k.clone()));
        }
        env.insert(k.clone(), v.clone());
    }

    // 9. Managed loopback npm registry (ArtifactProxy) for OpenCode/build tools.
    if let Some(reg) = &config.managed_npm_registry {
        if !is_loopback_http_url(reg) {
            return Err(EnvRuntimeError::ForbiddenEnvVar(
                "npm_config_registry (must be loopback http://127.0.0.1:<port>)".into(),
            ));
        }
        env.insert("npm_config_registry".to_string(), reg.clone());
    }

    Ok(env)
}

fn is_allowed_managed_git_env_var(name: &str) -> bool {
    if matches!(
        name,
        "GIT_CONFIG_NOSYSTEM"
            | "GIT_CONFIG_GLOBAL"
            | "GIT_CONFIG_COUNT"
            | "GIT_TERMINAL_PROMPT"
            | "GIT_ASKPASS"
            | "GIT_SSL_CAINFO"
    ) {
        return true;
    }
    if let Some(idx) = name.strip_prefix("GIT_CONFIG_KEY_") {
        return !idx.is_empty() && idx.chars().all(|c| c.is_ascii_digit());
    }
    if let Some(idx) = name.strip_prefix("GIT_CONFIG_VALUE_") {
        return !idx.is_empty() && idx.chars().all(|c| c.is_ascii_digit());
    }
    false
}

fn is_loopback_http_url(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.starts_with("http://127.0.0.1:")
        || trimmed.starts_with("http://[::1]:")
        || trimmed == "http://127.0.0.1"
}

fn apply_unix_system_vars(env: &mut BTreeMap<String, String>, source: &BTreeMap<String, String>) {
    let lang = source
        .get("LANG")
        .cloned()
        .unwrap_or_else(|| "en_US.UTF-8".to_string());
    env.insert("LANG".to_string(), lang);

    if let Some(lc_all) = source.get("LC_ALL") {
        env.insert("LC_ALL".to_string(), lc_all.clone());
    }

    let term = source
        .get("TERM")
        .cloned()
        .unwrap_or_else(|| "xterm-256color".to_string());
    env.insert("TERM".to_string(), term);
}

fn apply_windows_system_vars(
    env: &mut BTreeMap<String, String>,
    source: &BTreeMap<String, String>,
) {
    let defaults = [
        ("SystemRoot", r"C:\Windows"),
        ("WINDIR", r"C:\Windows"),
        ("COMSPEC", r"C:\Windows\System32\cmd.exe"),
        (
            "PATHEXT",
            ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
        ),
        ("OS", "Windows_NT"),
        ("SYSTEMDRIVE", "C:"),
    ];

    for (key, fallback) in defaults {
        let val = lookup_case_insensitive(source, key).unwrap_or_else(|| fallback.to_string());
        env.insert(key.to_string(), val);
    }

    for optional_key in ["NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE"] {
        if let Some(val) = lookup_case_insensitive(source, optional_key) {
            env.insert(optional_key.to_string(), val);
        }
    }
}

fn lookup_case_insensitive(map: &BTreeMap<String, String>, target: &str) -> Option<String> {
    if let Some(exact) = map.get(target) {
        return Some(exact.clone());
    }
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.clone())
}

fn build_allowlisted_path(config: &EnvBuildConfig) -> String {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut seen = BTreeSet::new();

    let mut push_unique = |p: PathBuf| {
        let key = p.to_string_lossy().into_owned();
        if !key.is_empty() && seen.insert(key) {
            dirs.push(p);
        }
    };

    for dir in &config.bundled_bin_dirs {
        push_unique(dir.clone());
    }
    for tc in &config.confirmed_toolchains {
        if tc.confirmed_by_user {
            push_unique(tc.bin_dir.clone());
        }
    }
    if config.system_bin_dirs.is_empty() {
        match config.platform {
            TargetPlatform::Unix => {
                for p in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
                    push_unique(PathBuf::from(p));
                }
            }
            TargetPlatform::Windows => {
                let sys_root = lookup_case_insensitive(&config.system_env_source, "SystemRoot")
                    .unwrap_or_else(|| r"C:\Windows".to_string());
                push_unique(PathBuf::from(format!(r"{sys_root}\System32")));
                push_unique(PathBuf::from(&sys_root));
                push_unique(PathBuf::from(format!(r"{sys_root}\System32\Wbem")));
            }
        }
    } else {
        for dir in &config.system_bin_dirs {
            push_unique(dir.clone());
        }
    }

    dirs.into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(config.platform.path_separator())
}

fn build_no_proxy_value(extra: &[String]) -> String {
    let mut items = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in ["127.0.0.1", "localhost", "::1"]
        .into_iter()
        .map(str::to_string)
        .chain(extra.iter().cloned())
    {
        let trimmed = entry.trim().to_string();
        if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
            items.push(trimmed);
        }
    }
    items.join(",")
}
