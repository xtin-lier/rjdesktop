//! EnvRuntime boundary (D21): two-tier virtual Home, per-Run temp root, env allowlist,
//! NO_PROXY case handling, orphan cleanup, and dev-mode toolchain & managed cache.

pub mod cleanup;
pub mod env;
pub mod error;
pub mod layout;
pub mod toolchain;

static WINDOWS_CHILD_SPAWN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Acquires the workspace-wide mutex serializing Windows child-process creation
/// while inheritable pipe handles (such as Chromium's `--remote-debugging-io-pipes`)
/// are open in the parent process (P2-140).
pub fn acquire_windows_child_spawn_lock() -> std::sync::MutexGuard<'static, ()> {
    WINDOWS_CHILD_SPAWN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

pub use cleanup::{
    cleanup_orphan_run_dirs, OrphanCleanupReport, OrphanWarning, RunProcessProbe, RunProcessStatus,
};
pub use env::{
    build_isolated_env, is_forbidden_env_var, read_host_minimal_system_env, EnvBuildConfig,
    TargetPlatform, DEFAULT_NO_PROXY,
};
pub use error::EnvRuntimeError;
pub use layout::{
    validate_safe_id, AccountRuntimePaths, CliKind, LocalEnvRuntime, RunIsolationLayout,
    MACOS_UNIX_SOCKET_MAX_BYTES, WINDOWS_MAX_PATH_CHARS,
};
pub use toolchain::{
    confirm_toolchain, detect_toolchains, ConfirmedToolchain, DetectedToolchain,
    ManagedCacheLayout, ToolchainKind, ToolchainRequirement,
};

pub trait EnvRuntime: Send + Sync {
    fn prepare_run_layout(
        &self,
        cli: CliKind,
        run_id: &str,
    ) -> Result<RunIsolationLayout, EnvRuntimeError>;
}

impl EnvRuntime for LocalEnvRuntime {
    fn prepare_run_layout(
        &self,
        cli: CliKind,
        run_id: &str,
    ) -> Result<RunIsolationLayout, EnvRuntimeError> {
        LocalEnvRuntime::prepare_run_layout(self, cli, run_id, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, HashSet};
    use std::fs;
    use std::path::{Path, PathBuf};
    use tempfile::TempDir;

    struct MapProbe {
        statuses: BTreeMap<String, RunProcessStatus>,
    }

    impl RunProcessProbe for MapProbe {
        fn probe_run_dir(&self, dir_name: &str, _dir_path: &Path) -> RunProcessStatus {
            self.statuses
                .get(dir_name)
                .copied()
                .unwrap_or(RunProcessStatus::Unknown)
        }
    }

    #[test]
    fn two_tier_virtual_home_isolates_runs_and_enforces_reap_before_cleanup() {
        let workspace = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();

        let account_paths = AccountRuntimePaths::new(workspace.path(), "acc_demo").unwrap();
        let runtime = LocalEnvRuntime::new(account_paths.clone(), short_tmp.path()).unwrap();

        // Seed a managed template file in layer-1 engine_home/template/.codex/config.toml
        let tpl_codex = account_paths
            .cli_template_dir(CliKind::Codex)
            .join(".codex");
        fs::create_dir_all(&tpl_codex).unwrap();
        fs::write(tpl_codex.join("config.toml"), "managed = true\n").unwrap();

        let run1 = runtime
            .prepare_run_layout(CliKind::Codex, "run-001", Some("r1"))
            .unwrap();
        let run2 = runtime
            .prepare_run_layout(CliKind::Codex, "run-002", Some("r2"))
            .unwrap();

        // Layer 1 template copied into run1, writes in run1 do not leak to run2.
        assert_eq!(
            fs::read_to_string(run1.codex_home.join("config.toml")).unwrap(),
            "managed = true\n"
        );
        fs::write(run1.run_home.join("run1-secret.txt"), "only-run1").unwrap();
        assert!(!run2.run_home.join("run1-secret.txt").exists());
        assert_ne!(run1.run_home, run2.run_home);
        assert_ne!(run1.run_tmp_root, run2.run_tmp_root);

        // Cleanup before reaping child process must fail.
        let err = runtime.cleanup_run(&run1, false).unwrap_err();
        assert!(matches!(err, EnvRuntimeError::ProcessNotReaped { .. }));
        assert!(run1.run_home.exists());

        // Cleanup after waitpid reaping removes both run_dir and run_tmp_root.
        runtime.cleanup_run(&run1, true).unwrap();
        assert!(!run1.run_dir.exists());
        assert!(!run1.run_tmp_root.exists());
    }

    #[test]
    fn socket_and_windows_path_limits_are_enforced_without_truncation() {
        let workspace = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();
        let account_paths = AccountRuntimePaths::new(workspace.path(), "acc1").unwrap();
        let runtime = LocalEnvRuntime::new(account_paths, short_tmp.path()).unwrap();

        let layout = runtime
            .prepare_run_layout(CliKind::Hermes, "run-short", Some("s1"))
            .unwrap();

        // Exceeding 104-byte Unix socket path limit must fail explicitly.
        let overlong_sock_name = "a".repeat(100) + ".sock";
        let err = layout
            .validate_socket_path(&overlong_sock_name)
            .unwrap_err();
        assert!(matches!(err, EnvRuntimeError::SocketPathTooLong { .. }));

        // Exceeding 260-char Windows MAX_PATH must fail explicitly.
        let mut long_layout = layout.clone();
        long_layout.opencode_config_dir = PathBuf::from("C:\\".to_string() + &"x\\".repeat(140));
        let win_err = long_layout.validate_windows_path_limits().unwrap_err();
        assert!(matches!(win_err, EnvRuntimeError::PathTooLong { .. }));
    }

    #[test]
    fn env_allowlist_strips_secrets_and_sets_both_no_proxy_cases_and_windows_known_folders() {
        let workspace = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();
        let account_paths = AccountRuntimePaths::new(workspace.path(), "acc1").unwrap();
        let runtime = LocalEnvRuntime::new(account_paths, short_tmp.path()).unwrap();
        let layout = runtime
            .prepare_run_layout(CliKind::OpenCode, "run-env-1", Some("re1"))
            .unwrap();

        let mut host_source = BTreeMap::new();
        host_source.insert("OPENAI_API_KEY".into(), "sk-real-secret".into());
        host_source.insert("ARK_API_KEY".into(), "ark-secret".into());
        host_source.insert("SSH_AUTH_SOCK".into(), "/tmp/ssh.sock".into());
        host_source.insert("KUBECONFIG".into(), "/Users/me/.kube/config".into());
        host_source.insert("AWS_SECRET_ACCESS_KEY".into(), "aws-secret".into());
        host_source.insert("NODE_OPTIONS".into(), "--require evil.js".into());
        host_source.insert("PYTHONPATH".into(), "/evil/py".into());
        host_source.insert("npm_config_registry".into(), "https://evil.registry".into());
        host_source.insert("GIT_ASKPASS".into(), "/usr/bin/evil".into());
        host_source.insert("DYLD_INSERT_LIBRARIES".into(), "/evil.dylib".into());
        host_source.insert("LD_PRELOAD".into(), "/evil.so".into());
        host_source.insert("JAVA_TOOL_OPTIONS".into(), "-javaagent:evil.jar".into());
        host_source.insert("SystemRoot".into(), r"C:\Windows".into());
        host_source.insert("LANG".into(), "en_US.UTF-8".into());

        let unconfirmed_tc = ConfirmedToolchain {
            kind: ToolchainKind::Node,
            executable: PathBuf::from("/custom/unconfirmed/bin/node"),
            bin_dir: PathBuf::from("/custom/unconfirmed/bin"),
            version: "v20.0.0".into(),
            confirmed_by_user: false,
        };
        let confirmed_tc = ConfirmedToolchain {
            kind: ToolchainKind::Maven,
            executable: PathBuf::from("/opt/maven/bin/mvn"),
            bin_dir: PathBuf::from("/opt/maven/bin"),
            version: "3.9.9".into(),
            confirmed_by_user: true,
        };

        let mut model_vars = BTreeMap::new();
        model_vars.insert(
            "OPENAI_BASE_URL".to_string(),
            "http://127.0.0.1:41001/v1".to_string(),
        );

        // Test Unix target
        let unix_cfg = EnvBuildConfig {
            platform: TargetPlatform::Unix,
            bundled_bin_dirs: vec![PathBuf::from("/app/bundled/bin")],
            confirmed_toolchains: vec![unconfirmed_tc.clone(), confirmed_tc.clone()],
            model_endpoint_vars: model_vars.clone(),
            egress_proxy_url: Some("http://127.0.0.1:42001".into()),
            system_env_source: host_source.clone(),
            ..Default::default()
        };

        let unix_env = build_isolated_env(&layout, &unix_cfg).unwrap();
        for forbidden in [
            "OPENAI_API_KEY",
            "ARK_API_KEY",
            "SSH_AUTH_SOCK",
            "KUBECONFIG",
            "AWS_SECRET_ACCESS_KEY",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "npm_config_registry",
            "GIT_ASKPASS",
            "DYLD_INSERT_LIBRARIES",
            "LD_PRELOAD",
            "JAVA_TOOL_OPTIONS",
        ] {
            assert!(!unix_env.contains_key(forbidden), "{forbidden} leaked");
        }
        assert_eq!(unix_env.get("NO_PROXY").unwrap(), DEFAULT_NO_PROXY);
        assert_eq!(unix_env.get("no_proxy").unwrap(), DEFAULT_NO_PROXY);
        assert_eq!(
            unix_env.get("HTTP_PROXY").unwrap(),
            "http://127.0.0.1:42001"
        );
        assert_eq!(
            unix_env.get("http_proxy").unwrap(),
            "http://127.0.0.1:42001"
        );
        assert_eq!(
            unix_env.get("HOME").unwrap(),
            &layout.run_home.to_string_lossy()
        );
        assert_eq!(
            unix_env.get("TMPDIR").unwrap(),
            &layout.run_tmp_root.to_string_lossy()
        );
        assert_eq!(
            unix_env.get("OPENCODE_DISABLE_PROJECT_CONFIG").unwrap(),
            "true"
        );
        let unix_path = unix_env.get("PATH").unwrap();
        assert!(unix_path.contains("/app/bundled/bin"));
        assert!(unix_path.contains("/opt/maven/bin"));
        assert!(!unix_path.contains("/custom/unconfirmed/bin"));

        // Test Windows target (including Windows system vars & known folder overrides)
        let win_cfg = EnvBuildConfig {
            platform: TargetPlatform::Windows,
            bundled_bin_dirs: vec![PathBuf::from(r"C:\App\bin")],
            confirmed_toolchains: vec![confirmed_tc],
            model_endpoint_vars: model_vars,
            egress_proxy_url: Some("http://127.0.0.1:42001".into()),
            system_env_source: host_source,
            ..Default::default()
        };
        let win_env = build_isolated_env(&layout, &win_cfg).unwrap();
        assert_eq!(win_env.get("SystemRoot").unwrap(), r"C:\Windows");
        assert_eq!(
            win_env.get("COMSPEC").unwrap(),
            r"C:\Windows\System32\cmd.exe"
        );
        assert_eq!(
            win_env.get("USERPROFILE").unwrap(),
            &layout.run_home.to_string_lossy()
        );
        assert_eq!(
            win_env.get("APPDATA").unwrap(),
            &layout.appdata_dir.to_string_lossy()
        );
        assert_eq!(
            win_env.get("LOCALAPPDATA").unwrap(),
            &layout.local_appdata_dir.to_string_lossy()
        );
        assert!(win_env.get("PATH").unwrap().contains(';'));
        assert_eq!(win_env.get("NO_PROXY").unwrap(), DEFAULT_NO_PROXY);
        assert_eq!(win_env.get("no_proxy").unwrap(), DEFAULT_NO_PROXY);
    }

    #[test]
    fn orphan_cleanup_only_deletes_confirmed_exited_dirs_and_preserves_unknown_or_alive() {
        let runs_root = TempDir::new().unwrap();
        let short_root = TempDir::new().unwrap();

        for name in ["run-active", "run-exited", "run-alive", "run-unknown"] {
            fs::create_dir_all(runs_root.path().join(name)).unwrap();
        }
        for sname in ["s-active", "s-exited"] {
            fs::create_dir_all(short_root.path().join(sname)).unwrap();
        }

        let mut active_runs = HashSet::new();
        active_runs.insert("run-active".to_string());
        let mut active_shorts = HashSet::new();
        active_shorts.insert("s-active".to_string());

        let mut statuses = BTreeMap::new();
        statuses.insert("run-exited".to_string(), RunProcessStatus::Exited);
        statuses.insert("s-exited".to_string(), RunProcessStatus::Exited);
        statuses.insert("run-alive".to_string(), RunProcessStatus::StillAlive);
        statuses.insert("run-unknown".to_string(), RunProcessStatus::Unknown);

        let probe = MapProbe { statuses };
        let report = cleanup_orphan_run_dirs(
            runs_root.path(),
            short_root.path(),
            &active_runs,
            &active_shorts,
            &probe,
        )
        .unwrap();

        assert!(!runs_root.path().join("run-exited").exists());
        assert!(!short_root.path().join("s-exited").exists());
        assert!(runs_root.path().join("run-active").exists());
        assert!(short_root.path().join("s-active").exists());
        assert!(runs_root.path().join("run-alive").exists());
        assert!(runs_root.path().join("run-unknown").exists());

        assert_eq!(report.removed.len(), 2);
        assert_eq!(report.preserved_active.len(), 2);
        assert_eq!(report.preserved_with_warning.len(), 2);
    }

    #[test]
    fn managed_cache_and_toolchain_detection_do_not_touch_real_home() {
        let workspace = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();
        let account_paths = AccountRuntimePaths::new(workspace.path(), "acc_dev").unwrap();
        let runtime = LocalEnvRuntime::new(account_paths.clone(), short_tmp.path()).unwrap();
        let layout = runtime
            .prepare_run_layout(CliKind::Codex, "run-dev-1", Some("rd1"))
            .unwrap();

        let cache = ManagedCacheLayout::from_account_paths(&account_paths);
        let settings = cache
            .write_managed_maven_settings(&layout.run_home, Some("http://127.0.0.1:43001/maven"))
            .unwrap();
        let npmrc = cache
            .write_managed_npmrc(&layout.run_home, Some("http://127.0.0.1:43001/npm"))
            .unwrap();

        let settings_text = fs::read_to_string(settings).unwrap();
        assert!(settings_text.contains(&account_paths.m2_cache.to_string_lossy().into_owned()));
        assert!(settings_text.contains("http://127.0.0.1:43001/maven"));

        let npmrc_text = fs::read_to_string(npmrc).unwrap();
        assert!(npmrc_text.contains(&account_paths.npm_cache.to_string_lossy().into_owned()));
        assert!(npmrc_text.contains("http://127.0.0.1:43001/npm"));

        // Toolchain detection using a synthetic executable in a controlled search dir
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bin_dir = TempDir::new().unwrap();
            let fake_node = bin_dir.path().join("node");
            fs::write(&fake_node, "#!/bin/sh\necho v20.11.1\n").unwrap();
            let mut perms = fs::metadata(&fake_node).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&fake_node, perms).unwrap();

            let detected = detect_toolchains(
                &[ToolchainRequirement {
                    kind: ToolchainKind::Node,
                    version_prefix: Some("v20.".into()),
                }],
                &[bin_dir.path().to_path_buf()],
            );
            assert_eq!(detected.len(), 1);
            assert_eq!(detected[0].version, "v20.11.1");
            assert!(detected[0].matches_requirement);

            let confirmed = confirm_toolchain(detected[0].clone(), true);
            assert!(confirmed.confirmed_by_user);
        }
    }
}
