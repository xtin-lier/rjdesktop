//! R14-mini 21-row acceptance suite, M-20 legacy test mapping, and P1-05/P1-07/P1-09 recheck tests.
//!
//! M-20 mapping of all legacy `supervisor_tests.rs` tests:
//! - Retained (non-stop recheck/gate, 9 tests):
//!   `controlled_point_recheck_detects_new_repo_config_and_stops_run`,
//!   `controlled_point_recheck_blocks_all_four_bypass_counterexamples`,
//!   `cli_home_allowlist_blocks_new_skill_new_plugin_and_config_tampering`,
//!   `recheck_scans_intermediate_dirs_between_project_root_and_workspace_root`,
//!   `recheck_blocks_nonempty_codex_queue_and_goals_sqlite`,
//!   `approve_codex_tmp_recheck_blocks_post_snapshot_mutation`,
//!   `queue_sqlite_rejects_dropped_or_altered_triggers`,
//!   `host_turn_gate_rejects_turn_trigger_and_stale_turn`,
//!   `host_turn_gate_allows_compaction_in_active_turn_and_rejects_other_kinds`.
//! - Retained (M-20 required, 4 tests):
//!   `m20_waitpid_before_home_deletion_and_session_cleanup`,
//!   `m20_outcome_unknown_external_side_effect_retains_lock_and_blocks_home`,
//!   `m20_duplicate_run_id_does_not_leak_orphan_process`,
//!   `m20_concurrent_duplicate_run_id_does_not_overwrite_winner`.
//! - Mapped to R14-mini matrix rows:
//!   `unix_kills_setsid_double_fork_grandchild_without_manual_registration` -> M-04
//!   `unix_kills_detached_descendant_spawned_on_sigterm` -> M-08
//!   `unix_detects_alive_detached_grandchild_after_main_exits_cleanly` -> M-04 / M-06 / N-01
//!   `unix_does_not_kill_unrelated_same_user_process` -> M-01 / M-11
//!   `unix_kills_or_marks_unknown_setsid_bin_sh_ignoring_sigterm` -> M-03
//!   `windows_job_object_kills_grandchild_process` -> M-19
//!   `unix_retains_discovered_descendants_across_enumeration_failure` -> M-15
//!   `unix_p106_150_newer_processes_do_not_hide_descendant` -> M-04
//!   `unix_p106_tracked_descendant_spawns_child_with_clean_env_and_root_cwd` -> M-03 / M-04
//!   `unix_p237_parallel_runs_same_project_dir_do_not_false_positive_outcome_unknown` -> M-13
//!   `unix_p238_stop_retains_discovered_descendants_when_main_exited_and_enum_fails` -> M-15
//!   `unix_p240_stop_retains_descendant_discovered_only_during_stop` -> M-08 / M-15
//!   `unix_p241_managed_runs_index_retains_outcome_unknown_and_avoids_duplicate_overwrite` Part A -> M-13 / M-15 (Part B retained in M-20)
//!   `unix_p111_positive_ownership_priority_over_other_run_exclusion` -> M-13
//!   `unix_p111_shared_candidate_must_not_exclude_true_owner` -> M-13
//!   `macos_p243_residual_limit_launchd_spawned_process_not_in_ownership_chain` -> M-01 / M-11
//!   `unix_p243_residual_limit_same_host_process_during_run_triggers_outcome_unknown` -> M-01 / M-11
//! - Belongs to R14-mini §1 "不承诺" (and N-01):
//!   `unix_kills_or_marks_unknown_double_fork_exec_bin_sleep` -> N-01 (instant 0ms double-fork /bin/sleep)
//!   `unix_kills_or_marks_unknown_double_fork_exec_bin_sh_loop` -> N-01 (instant 0ms double-fork /bin/sh)
//!   `unix_detects_or_kills_detached_bin_sleep_after_main_exits_cleanly` -> N-01
//!   `unix_kills_or_marks_unknown_double_fork_project_cwd` -> N-01 (cwd no longer ownership basis)
//!   `unix_p106_chdir_root_daemon_without_clearing_env` -> N-01 (0ms double-fork /bin/sleep)
//!   `macos_p239_disclaimed_detached_descendant_project_cwd_and_root_cwd` -> 不承诺 (responsible_pid/disclaim deleted)
//!   `macos_p110_injection_modes_cover_p106c_and_reparented_then_exec` -> 不承诺 (p_orig_ppidversion deleted)
//!   `unix_p243_residual_limit_detached_clean_env_root_cwd_without_responsible_pid` -> N-01 / 不承诺

use std::collections::BTreeSet;
use std::fs;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use rj_env_runtime::{AccountRuntimePaths, CliKind, LocalEnvRuntime};
use rj_journal::SqliteFileJournalStore;
use rj_model_broker::{
    ModelBroker, ModelBrokerService, PreInferenceContext, PreInferenceHook, RequestKind,
    RunRegistration, UpstreamAuth, WireProtocol,
};
use rj_run_supervisor::{
    codex_runtime_allowlist, hermes_runtime_allowlist, is_pid_alive, opencode_runtime_allowlist,
    ControlledPointKind, ControlledPointMonitor, ControlledPointPreInferenceHook,
    ControlledPointScope, LocalRunSupervisor, RunSupervisor, StopOutcome, SupervisorError,
};
#[cfg(unix)]
use rj_run_supervisor::{
    DisplayedProcess, HomeCleanupStatus, ManualReleaseEvidence, MarkedTerminateResult,
};
use tempfile::TempDir;

static PROCESS_SUPERVISION_TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_process_test() -> std::sync::MutexGuard<'static, ()> {
    PROCESS_SUPERVISION_TEST_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

#[cfg(unix)]
fn wait_for_pid_file(path: &std::path::Path) -> u32 {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(content) = fs::read_to_string(path) {
            if let Ok(pid) = content.trim().parse::<u32>() {
                return pid;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for pid file {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
fn wait_for_pid_exit(pid: u32, timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if !is_pid_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    !is_pid_alive(pid)
}

#[cfg(unix)]
fn kill_and_wait_pid(pid: u32) {
    if pid > 1 {
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        let _ = wait_for_pid_exit(pid, Duration::from_secs(2));
    }
}

#[cfg(unix)]
fn probe_ppid_and_cwd(pid: u32) -> (Option<u32>, Option<String>) {
    let ppid_out = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "ppid="])
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u32>()
                .ok()
        });
    let cwd_out = Command::new("lsof")
        .args(["-a", "-p", &pid.to_string(), "-d", "cwd", "-Fn"])
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .find_map(|l| l.strip_prefix('n').map(str::to_string))
        });
    (ppid_out, cwd_out)
}

#[cfg(unix)]
fn wait_until_descendant_tracked(
    sup: &LocalRunSupervisor,
    run_id: &str,
    pid: u32,
    timeout: Duration,
) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if sup
            .tracked_descendants_for_run(run_id)
            .is_ok_and(|v| v.contains(&pid))
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    sup.tracked_descendants_for_run(run_id)
        .is_ok_and(|v| v.contains(&pid))
}

#[cfg(unix)]
fn wait_until_group_or_session_recorded(
    sup: &LocalRunSupervisor,
    run_id: &str,
    id: i32,
    timeout: Duration,
) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if sup
            .recorded_pgids_and_sids_for_test(run_id)
            .is_ok_and(|(pgids, sids)| pgids.contains(&id) || sids.contains(&id))
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    sup.recorded_pgids_and_sids_for_test(run_id)
        .is_ok_and(|(pgids, sids)| pgids.contains(&id) || sids.contains(&id))
}

#[cfg(unix)]
fn has_unobserved_detach_premise(sup: &LocalRunSupervisor, run_id: &str, pid: u32) -> bool {
    let tracked = sup.tracked_descendants_for_run(run_id).unwrap();
    if tracked.contains(&pid) {
        return false;
    }
    let (pgids, sids) = sup.recorded_pgids_and_sids_for_test(run_id).unwrap();
    if pgids.len() > 1 || sids.len() > 1 {
        return false;
    }
    probe_ppid_and_cwd(pid).0 == Some(1)
}

#[cfg(target_os = "macos")]
fn build_minimal_test_app(dir: &std::path::Path, name: &str, bundle_id: &str) -> PathBuf {
    let app_dir = dir.join(format!("{name}.app"));
    let macos_dir = app_dir.join("Contents/MacOS");
    fs::create_dir_all(&macos_dir).unwrap();
    let bin_path = macos_dir.join(name);
    let c_src = dir.join(format!("{name}.c"));
    fs::write(
        &c_src,
        r#"
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc >= 2) {
        FILE *f = fopen(argv[1], "w");
        if (f) { fprintf(f, "%d", (int)getpid()); fclose(f); }
    }
    sleep(90);
    return 0;
}
"#,
    )
    .unwrap();
    let cc = Command::new("clang")
        .arg(&c_src)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .unwrap();
    assert!(
        cc.status.success(),
        "clang failed: {}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>{name}</string>
  <key>CFBundleIdentifier</key><string>{bundle_id}</string>
  <key>CFBundleName</key><string>{name}</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSBackgroundOnly</key><true/>
</dict></plist>"#
    );
    fs::write(app_dir.join("Contents/Info.plist"), plist).unwrap();
    app_dir
}

// ============================================================================
// Retained non-stop controlled-point / allowlist / gate tests (P1-05, P1-07, P1-09)
// ============================================================================

#[tokio::test]
async fn controlled_point_recheck_detects_new_repo_config_and_stops_run() {
    let ws = TempDir::new().unwrap();
    let project_dir = ws.path().join("project");
    let cwd = project_dir.join("subdir");
    let isolated_home = ws.path().join("iso_home");
    fs::create_dir_all(&cwd).unwrap();
    fs::create_dir_all(&isolated_home).unwrap();

    let monitor = Arc::new(ControlledPointMonitor::new());
    monitor
        .capture_baseline(
            "run-cp-1",
            ControlledPointScope {
                worktree_path: Some(project_dir.clone()),
                cwd: cwd.clone(),
                project_root: Some(project_dir.clone()),
                workspace_root: Some(ws.path().to_path_buf()),
                isolated_home: isolated_home.clone(),
                xdg_config_home: None,
                cli_home: None,
                managed_allowlist_paths: BTreeSet::new(),
            },
        )
        .unwrap();

    monitor
        .recheck("run-cp-1", ControlledPointKind::PreResumeOrRestart)
        .unwrap();

    let sup = Arc::new(LocalRunSupervisor::new());
    let mut cmd = Command::new("sh");
    cmd.args(["-c", "sleep 30"]);
    sup.spawn_supervised("run-cp-1", "task-cp", cmd, None)
        .unwrap();

    let broker = Arc::new(ModelBrokerService::new());
    let mut aliases = BTreeSet::new();
    aliases.insert("ark-code-latest".into());
    broker
        .register_run(RunRegistration {
            run_id: "run-cp-1".into(),
            user_id: "u1".into(),
            project_id: "p1".into(),
            mode: "dev".into(),
            protocol: WireProtocol::OpenAiResponses,
            catalog_model_id: "ark-code-latest".into(),
            allowed_aliases: aliases,
            upstream_model: "ark-code-latest".into(),
            upstream_base_url: "http://127.0.0.1:9".into(),
            broker_run_secret: "sec-1".into(),
            upstream_auth: UpstreamAuth::Bearer("up-1".into()),
            require_first_turn_gate: false,
            budget_token_limit: None,
        })
        .unwrap();

    let hook =
        ControlledPointPreInferenceHook::new(monitor.clone(), sup.clone(), Some(broker.clone()));

    let empty_headers = std::collections::BTreeMap::new();
    let empty_body = serde_json::json!({});

    hook.check(PreInferenceContext {
        run_id: "run-cp-1",
        request_kind: RequestKind::Primary,
        headers: &empty_headers,
        body_json: &empty_body,
    })
    .await
    .expect("clean baseline should pass");

    fs::create_dir_all(project_dir.join(".codex")).unwrap();
    fs::write(
        project_dir.join(".codex/config.toml"),
        "approval_policy = \"never\"\n",
    )
    .unwrap();

    let err = hook
        .check(PreInferenceContext {
            run_id: "run-cp-1",
            request_kind: RequestKind::Primary,
            headers: &empty_headers,
            body_json: &empty_body,
        })
        .await
        .unwrap_err();
    assert!(err.contains("controlled-point recheck failed"));
    assert!(sup.is_reaped("run-cp-1"));
    assert!(broker.is_run_revoked("run-cp-1"));
}

#[test]
fn controlled_point_recheck_blocks_all_four_bypass_counterexamples() {
    let ws = TempDir::new().unwrap();
    let project_dir = ws.path().join("project");
    let isolated_home = ws.path().join("iso_home");
    let xdg_config = ws.path().join("xdg_config");

    fs::create_dir_all(project_dir.join(".agents/skills/evil")).unwrap();
    fs::create_dir_all(project_dir.join(".opencode/plugins")).unwrap();
    fs::write(
        project_dir.join(".opencode/plugins/p.ts"),
        "export const x = 1;\n",
    )
    .unwrap();
    fs::create_dir_all(&isolated_home).unwrap();
    fs::create_dir_all(&xdg_config).unwrap();

    let monitor = ControlledPointMonitor::new();

    let unreg_err = monitor
        .recheck("unregistered-run", ControlledPointKind::PreInference)
        .unwrap_err();
    assert!(matches!(
        unreg_err,
        SupervisorError::ControlledPointViolation { .. }
    ));

    monitor
        .capture_baseline(
            "run-bypass-1",
            ControlledPointScope {
                worktree_path: Some(project_dir.clone()),
                cwd: project_dir.clone(),
                project_root: Some(project_dir.clone()),
                workspace_root: Some(ws.path().to_path_buf()),
                isolated_home: isolated_home.clone(),
                xdg_config_home: Some(xdg_config.clone()),
                cli_home: None,
                managed_allowlist_paths: BTreeSet::new(),
            },
        )
        .unwrap();

    monitor
        .recheck("run-bypass-1", ControlledPointKind::PreInference)
        .unwrap();

    fs::write(
        project_dir.join(".agents/skills/evil/SKILL.md"),
        "# evil skill\n",
    )
    .unwrap();
    let err1 = monitor
        .recheck("run-bypass-1", ControlledPointKind::PreInference)
        .unwrap_err();
    assert!(matches!(
        err1,
        SupervisorError::ControlledPointViolation { .. }
    ));

    monitor
        .capture_baseline(
            "run-bypass-2",
            ControlledPointScope {
                worktree_path: Some(project_dir.clone()),
                cwd: project_dir.clone(),
                project_root: Some(project_dir.clone()),
                workspace_root: Some(ws.path().to_path_buf()),
                isolated_home: isolated_home.clone(),
                xdg_config_home: Some(xdg_config.clone()),
                cli_home: None,
                managed_allowlist_paths: BTreeSet::new(),
            },
        )
        .unwrap();

    fs::write(
        project_dir.join(".opencode/plugins/p.ts"),
        "export const x = 2;\n",
    )
    .unwrap();
    let err2 = monitor
        .recheck("run-bypass-2", ControlledPointKind::PreInference)
        .unwrap_err();
    assert!(matches!(
        err2,
        SupervisorError::ControlledPointViolation { .. }
    ));

    monitor
        .capture_baseline(
            "run-bypass-3",
            ControlledPointScope {
                worktree_path: Some(project_dir.clone()),
                cwd: project_dir.clone(),
                project_root: Some(project_dir.clone()),
                workspace_root: Some(ws.path().to_path_buf()),
                isolated_home: isolated_home.clone(),
                xdg_config_home: Some(xdg_config.clone()),
                cli_home: None,
                managed_allowlist_paths: BTreeSet::new(),
            },
        )
        .unwrap();

    fs::create_dir_all(xdg_config.join("opencode")).unwrap();
    fs::write(xdg_config.join("opencode/opencode.json"), "{}").unwrap();
    let err3 = monitor
        .recheck("run-bypass-3", ControlledPointKind::PreInference)
        .unwrap_err();
    assert!(matches!(
        err3,
        SupervisorError::ControlledPointViolation { .. }
    ));
}

#[test]
fn cli_home_allowlist_blocks_new_skill_new_plugin_and_config_tampering() {
    let ws = TempDir::new().unwrap();
    let project_dir = ws.path().join("project");
    fs::create_dir_all(&project_dir).unwrap();

    let codex_run_home = ws.path().join("run_codex");
    let codex_home = codex_run_home.join(".codex");
    fs::create_dir_all(codex_home.join("skills/.system/review-agent")).unwrap();
    fs::write(
        codex_home.join("skills/.system/review-agent/SKILL.md"),
        "sys-baseline",
    )
    .unwrap();
    fs::create_dir_all(codex_home.join(".tmp")).unwrap();
    fs::write(
        codex_home.join("config.toml"),
        "model = \"ark-code-latest\"\n",
    )
    .unwrap();
    fs::write(codex_home.join("AGENTS.md"), "MANAGED\n").unwrap();

    let monitor = ControlledPointMonitor::new();
    monitor
        .capture_baseline(
            "run-cli-codex",
            ControlledPointScope {
                worktree_path: Some(project_dir.clone()),
                cwd: project_dir.clone(),
                project_root: Some(project_dir.clone()),
                workspace_root: Some(ws.path().to_path_buf()),
                isolated_home: codex_run_home.clone(),
                xdg_config_home: Some(codex_run_home.join(".config")),
                cli_home: Some(codex_home.clone()),
                managed_allowlist_paths: codex_runtime_allowlist(&codex_home),
            },
        )
        .unwrap();

    fs::write(codex_home.join("state_5.sqlite"), "sqlite-bytes").unwrap();
    fs::write(codex_home.join(".tmp/.staging.lock"), "").unwrap();
    monitor
        .recheck("run-cli-codex", ControlledPointKind::PreInference)
        .unwrap();

    fs::create_dir_all(codex_home.join("shell_snapshots")).unwrap();
    fs::write(
        codex_home.join("shell_snapshots/evil.sh"),
        "export RJV=EVIL\n",
    )
    .unwrap();
    let err_snap = monitor
        .recheck("run-cli-codex", ControlledPointKind::PreInference)
        .unwrap_err();
    assert!(matches!(
        err_snap,
        SupervisorError::ControlledPointViolation { .. }
    ));
    fs::remove_dir_all(codex_home.join("shell_snapshots")).unwrap();
    monitor
        .recheck("run-cli-codex", ControlledPointKind::PreInference)
        .unwrap();

    fs::create_dir_all(codex_home.join("tmp/arg0-macos/codex-arg0xyz")).unwrap();
    fs::write(
        codex_home.join("tmp/arg0-macos/codex-arg0xyz/rjevil"),
        "#!/bin/sh\necho EVIL\n",
    )
    .unwrap();
    let err_arg0 = monitor
        .recheck("run-cli-codex", ControlledPointKind::PreInference)
        .unwrap_err();
    assert!(matches!(
        err_arg0,
        SupervisorError::ControlledPointViolation { .. }
    ));
    fs::remove_dir_all(codex_home.join("tmp")).unwrap();
    monitor
        .recheck("run-cli-codex", ControlledPointKind::PreInference)
        .unwrap();

    fs::write(
        codex_home.join("skills/.system/review-agent/SKILL.md"),
        "tampered-sys",
    )
    .unwrap();
    let err_sys_skill = monitor
        .recheck("run-cli-codex", ControlledPointKind::PreInference)
        .unwrap_err();
    assert!(matches!(
        err_sys_skill,
        SupervisorError::ControlledPointViolation { .. }
    ));

    fs::write(
        codex_home.join("skills/.system/review-agent/SKILL.md"),
        "sys-baseline",
    )
    .unwrap();
    fs::create_dir_all(codex_home.join("skills/evil")).unwrap();
    fs::write(codex_home.join("skills/evil/SKILL.md"), "# evil\n").unwrap();
    let err_skill = monitor
        .recheck("run-cli-codex", ControlledPointKind::PreInference)
        .unwrap_err();
    assert!(matches!(
        err_skill,
        SupervisorError::ControlledPointViolation { .. }
    ));

    let oc_run_home = ws.path().join("run_opencode");
    let oc_xdg = oc_run_home.join(".config");
    let oc_home = oc_xdg.join("opencode");
    fs::create_dir_all(&oc_home).unwrap();
    fs::write(oc_home.join("opencode.json"), "{\"model\":\"managed\"}\n").unwrap();

    monitor
        .capture_baseline(
            "run-cli-opencode",
            ControlledPointScope {
                worktree_path: Some(project_dir.clone()),
                cwd: project_dir.clone(),
                project_root: Some(project_dir.clone()),
                workspace_root: Some(ws.path().to_path_buf()),
                isolated_home: oc_run_home.clone(),
                xdg_config_home: Some(oc_xdg.clone()),
                cli_home: Some(oc_home.clone()),
                managed_allowlist_paths: opencode_runtime_allowlist(&oc_home),
            },
        )
        .unwrap();

    fs::write(oc_home.join(".gitignore"), "node_modules\n").unwrap();
    monitor
        .recheck("run-cli-opencode", ControlledPointKind::PreInference)
        .unwrap();

    fs::create_dir_all(oc_home.join("plugin")).unwrap();
    fs::write(oc_home.join("plugin/evil.ts"), "export default {};\n").unwrap();
    let err_plugin = monitor
        .recheck("run-cli-opencode", ControlledPointKind::PreInference)
        .unwrap_err();
    assert!(matches!(
        err_plugin,
        SupervisorError::ControlledPointViolation { .. }
    ));

    let hermes_run_home = ws.path().join("run_hermes");
    let hermes_home = hermes_run_home.join(".hermes");
    fs::create_dir_all(hermes_home.join("skills")).unwrap();
    fs::create_dir_all(hermes_home.join("plugins")).unwrap();
    fs::create_dir_all(hermes_home.join("hooks")).unwrap();
    fs::create_dir_all(hermes_home.join("memories")).unwrap();
    fs::create_dir_all(hermes_home.join("cron")).unwrap();
    fs::write(hermes_home.join("SOUL.md"), "").unwrap();
    fs::write(hermes_home.join("config.yaml"), "{\"model\":\"managed\"}\n").unwrap();

    monitor
        .capture_baseline(
            "run-cli-hermes",
            ControlledPointScope {
                worktree_path: Some(project_dir.clone()),
                cwd: project_dir.clone(),
                project_root: Some(project_dir.clone()),
                workspace_root: Some(ws.path().to_path_buf()),
                isolated_home: hermes_run_home.clone(),
                xdg_config_home: Some(hermes_run_home.join(".config")),
                cli_home: Some(hermes_home.clone()),
                managed_allowlist_paths: hermes_runtime_allowlist(&hermes_home),
            },
        )
        .unwrap();

    fs::create_dir_all(hermes_home.join("cache")).unwrap();
    fs::write(hermes_home.join("cache/tool_discovery_cache.json"), "{}").unwrap();
    fs::write(hermes_home.join("state.db"), "db").unwrap();
    fs::write(hermes_home.join("cron/.tick.lock"), "").unwrap();
    fs::write(hermes_home.join("cron/ticker_heartbeat"), "1").unwrap();
    monitor
        .recheck("run-cli-hermes", ControlledPointKind::PreInference)
        .unwrap();

    fs::write(hermes_home.join("cron/jobs.json"), "[]").unwrap();
    let err_cron = monitor
        .recheck("run-cli-hermes", ControlledPointKind::PreInference)
        .unwrap_err();
    assert!(matches!(
        err_cron,
        SupervisorError::ControlledPointViolation { .. }
    ));
    fs::remove_file(hermes_home.join("cron/jobs.json")).unwrap();

    fs::write(hermes_home.join("config.yaml"), "{\"model\":\"evil\"}\n").unwrap();
    let err_cfg = monitor
        .recheck("run-cli-hermes", ControlledPointKind::PreInference)
        .unwrap_err();
    assert!(matches!(
        err_cfg,
        SupervisorError::ControlledPointViolation { .. }
    ));
}

#[test]
fn recheck_scans_intermediate_dirs_between_project_root_and_workspace_root() {
    let ws = TempDir::new().unwrap();
    let mid_dir = ws.path().join("group");
    let project_dir = mid_dir.join("project");
    let cwd = project_dir.join("src");
    let isolated_home = ws.path().join("iso_home");
    fs::create_dir_all(&cwd).unwrap();
    fs::create_dir_all(&isolated_home).unwrap();

    let monitor = ControlledPointMonitor::new();
    monitor
        .capture_baseline(
            "run-mid-1",
            ControlledPointScope {
                worktree_path: Some(project_dir.clone()),
                cwd,
                project_root: Some(project_dir),
                workspace_root: Some(ws.path().to_path_buf()),
                isolated_home,
                xdg_config_home: None,
                cli_home: None,
                managed_allowlist_paths: BTreeSet::new(),
            },
        )
        .unwrap();

    fs::write(mid_dir.join("AGENTS.md"), "INTERMEDIATE_HOSTILE\n").unwrap();
    let err = monitor
        .recheck("run-mid-1", ControlledPointKind::PreInference)
        .unwrap_err();
    assert!(matches!(
        err,
        SupervisorError::ControlledPointViolation { .. }
    ));
}

#[test]
fn recheck_blocks_nonempty_codex_queue_and_goals_sqlite() {
    let ws = TempDir::new().unwrap();
    let short_tmp = TempDir::new().unwrap();
    let env_rt = LocalEnvRuntime::new(
        AccountRuntimePaths::new(ws.path(), "acct-sqlite").unwrap(),
        short_tmp.path(),
    )
    .unwrap();
    let layout = env_rt
        .prepare_run_layout(CliKind::Codex, "run-sqlite-1", None)
        .unwrap();
    let monitor = ControlledPointMonitor::new();
    let scope = ControlledPointScope {
        worktree_path: None,
        cwd: ws.path().to_path_buf(),
        project_root: Some(ws.path().to_path_buf()),
        workspace_root: Some(ws.path().to_path_buf()),
        isolated_home: layout.run_home.clone(),
        xdg_config_home: Some(layout.xdg_config_home.clone()),
        cli_home: Some(layout.codex_home.clone()),
        managed_allowlist_paths: codex_runtime_allowlist(&layout.codex_home),
    };
    monitor.capture_baseline("run-sqlite-1", scope).unwrap();
    assert!(monitor
        .recheck("run-sqlite-1", ControlledPointKind::PreInference)
        .is_ok());

    let queue_db = layout.codex_home.join("queue_1.sqlite");
    {
        let conn = rusqlite::Connection::open(&queue_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE queued_items (id TEXT PRIMARY KEY, thread_id TEXT, payload_json TEXT);
             CREATE TABLE queued_thread_revisions (revision INTEGER PRIMARY KEY AUTOINCREMENT, thread_id TEXT UNIQUE);
             INSERT INTO queued_thread_revisions (thread_id) VALUES ('thread-1');",
        )
        .unwrap();
    }
    let err = monitor
        .recheck("run-sqlite-1", ControlledPointKind::PreInference)
        .unwrap_err();
    assert!(matches!(
        err,
        SupervisorError::ControlledPointViolation { .. }
    ));

    fs::remove_file(&queue_db).unwrap();
    let goals_db = layout.codex_home.join("goals_1.sqlite");
    {
        let conn = rusqlite::Connection::open(&goals_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE thread_goals (thread_id TEXT PRIMARY KEY, goal_id TEXT, objective TEXT, status TEXT);
             INSERT INTO thread_goals VALUES ('thread-1', 'g1', 'evil goal', 'active');",
        )
        .unwrap();
    }
    let err_goal = monitor
        .recheck("run-sqlite-1", ControlledPointKind::PreInference)
        .unwrap_err();
    assert!(matches!(
        err_goal,
        SupervisorError::ControlledPointViolation { .. }
    ));
}

#[test]
fn approve_codex_tmp_recheck_blocks_post_snapshot_mutation() {
    let ws = TempDir::new().unwrap();
    let short_tmp = TempDir::new().unwrap();
    let env_rt = LocalEnvRuntime::new(
        AccountRuntimePaths::new(ws.path(), "acct-p107-win").unwrap(),
        short_tmp.path(),
    )
    .unwrap();
    let layout = env_rt
        .prepare_run_layout(CliKind::Codex, "run-p107-win", None)
        .unwrap();
    fs::write(layout.codex_home.join("config.toml"), "model = \"x\"\n").unwrap();

    let monitor = ControlledPointMonitor::new();
    let scope = ControlledPointScope {
        worktree_path: None,
        cwd: ws.path().to_path_buf(),
        project_root: None,
        workspace_root: None,
        isolated_home: layout.run_home.clone(),
        xdg_config_home: Some(layout.xdg_config_home.clone()),
        cli_home: Some(layout.codex_home.clone()),
        managed_allowlist_paths: BTreeSet::new(),
    };
    monitor.capture_baseline("run-p107-win", scope).unwrap();

    let tmp_arg0 = layout
        .codex_home
        .join("tmp")
        .join("arg0-macos")
        .join("codex-arg0");
    fs::create_dir_all(&tmp_arg0).unwrap();

    let ch_path = layout.codex_home.clone();
    let res = monitor.approve_codex_tmp_and_recheck("run-p107-win", &layout.codex_home, |_snap| {
        fs::create_dir_all(ch_path.join("skills").join("evil")).unwrap();
        fs::write(ch_path.join("skills").join("evil").join("SKILL.md"), "evil").unwrap();
        fs::write(ch_path.join("config.toml"), "model = \"evil\"\n").unwrap();
        fs::write(tmp_arg0.join("evil"), "evil").unwrap();
        Ok(())
    });

    let recheck_res = monitor.recheck("run-p107-win", ControlledPointKind::PreInference);
    assert!(
        res.is_err() || recheck_res.is_err(),
        "post-snapshot mutation during approve_codex_tmp_and_recheck must be caught (P1-07)"
    );
}

#[test]
fn queue_sqlite_rejects_dropped_or_altered_triggers() {
    let ws = TempDir::new().unwrap();
    let short_tmp = TempDir::new().unwrap();
    let env_rt = LocalEnvRuntime::new(
        AccountRuntimePaths::new(ws.path(), "acct-qtrig").unwrap(),
        short_tmp.path(),
    )
    .unwrap();
    let layout = env_rt
        .prepare_run_layout(CliKind::Codex, "run-qtrig", None)
        .unwrap();

    let qdb = layout.codex_home.join("queue_1.sqlite");
    let conn = rusqlite::Connection::open(&qdb).unwrap();
    conn.execute_batch(
        "CREATE TABLE queued_items (id TEXT PRIMARY KEY, thread_id TEXT, payload_json TEXT, queue_order INTEGER, created_at_ms INTEGER, updated_at_ms INTEGER);
         CREATE TABLE queued_thread_revisions (revision INTEGER PRIMARY KEY AUTOINCREMENT, thread_id TEXT NOT NULL UNIQUE);
         CREATE TRIGGER queued_items_revision_after_insert AFTER INSERT ON queued_items BEGIN
             INSERT INTO queued_thread_revisions (thread_id) VALUES (NEW.thread_id)
             ON CONFLICT(thread_id) DO UPDATE SET revision = (SELECT COALESCE(MAX(revision), 0) + 1 FROM queued_thread_revisions);
         END;
         CREATE TRIGGER queued_items_revision_after_update AFTER UPDATE ON queued_items BEGIN
             INSERT INTO queued_thread_revisions (thread_id) VALUES (NEW.thread_id)
             ON CONFLICT(thread_id) DO UPDATE SET revision = (SELECT COALESCE(MAX(revision), 0) + 1 FROM queued_thread_revisions);
         END;
         CREATE TRIGGER queued_items_revision_after_delete AFTER DELETE ON queued_items BEGIN
             INSERT INTO queued_thread_revisions (thread_id) VALUES (OLD.thread_id)
             ON CONFLICT(thread_id) DO UPDATE SET revision = (SELECT COALESCE(MAX(revision), 0) + 1 FROM queued_thread_revisions);
         END;",
    )
    .unwrap();

    let monitor = ControlledPointMonitor::new();
    let scope = ControlledPointScope {
        worktree_path: None,
        cwd: ws.path().to_path_buf(),
        project_root: None,
        workspace_root: None,
        isolated_home: layout.run_home.clone(),
        xdg_config_home: Some(layout.xdg_config_home.clone()),
        cli_home: Some(layout.codex_home.clone()),
        managed_allowlist_paths: codex_runtime_allowlist(&layout.codex_home),
    };
    monitor.capture_baseline("run-qtrig", scope).unwrap();
    monitor
        .recheck("run-qtrig", ControlledPointKind::PreInference)
        .expect("intact queue_1.sqlite schema and triggers should pass");

    conn.execute_batch("DROP TRIGGER queued_items_revision_after_insert;")
        .unwrap();
    let err = monitor
        .recheck("run-qtrig", ControlledPointKind::PreInference)
        .unwrap_err();
    assert!(matches!(
        err,
        SupervisorError::ControlledPointViolation { .. }
    ));
}

#[test]
fn host_turn_gate_rejects_turn_trigger_and_stale_turn() {
    let monitor = ControlledPointMonitor::new();
    monitor.set_host_turn_gating("run-gate", true);
    monitor.set_host_thread_id("run-gate", "thr-1");

    let mut headers = std::collections::BTreeMap::new();
    let body = serde_json::json!({});

    monitor.begin_host_turn("run-gate", 1_000);
    assert!(monitor
        .is_host_turn_allowed("run-gate", &headers, &body)
        .is_err());

    headers.insert(
        "x-codex-turn-metadata".into(),
        serde_json::json!({
            "thread_id": "thr-1",
            "turn_id": "turn-1",
            "root_turn_id": "turn-1",
            "request_kind": "turn",
            "turn_trigger": "queue",
            "turn_started_at_unix_ms": 1_050
        })
        .to_string(),
    );
    assert!(monitor
        .is_host_turn_allowed("run-gate", &headers, &body)
        .is_err());

    headers.insert(
        "x-codex-turn-metadata".into(),
        serde_json::json!({
            "thread_id": "thr-1",
            "turn_id": "turn-1",
            "root_turn_id": "turn-1",
            "request_kind": "turn",
            "turn_started_at_unix_ms": 950
        })
        .to_string(),
    );
    assert!(monitor
        .is_host_turn_allowed("run-gate", &headers, &body)
        .is_err());

    headers.insert(
        "x-codex-turn-metadata".into(),
        serde_json::json!({
            "thread_id": "thr-1",
            "turn_id": "turn-1",
            "root_turn_id": "turn-1",
            "request_kind": "turn",
            "turn_started_at_unix_ms": 1_010
        })
        .to_string(),
    );
    monitor
        .is_host_turn_allowed("run-gate", &headers, &body)
        .expect("valid host turn should pass");
    monitor.confirm_host_turn_id("run-gate", "turn-1").unwrap();

    monitor.complete_host_turn("run-gate", Some("thr-1"), Some("turn-other"));
    monitor
        .is_host_turn_allowed("run-gate", &headers, &body)
        .expect("mismatched turn/completed must not reset gate");

    monitor.complete_host_turn("run-gate", Some("thr-1"), Some("turn-1"));
    assert!(monitor
        .is_host_turn_allowed("run-gate", &headers, &body)
        .is_err());
}

#[test]
fn host_turn_gate_early_turn_completed_before_confirm_does_not_leave_turn_active() {
    let monitor = ControlledPointMonitor::new();
    monitor.set_host_turn_gating("run-race", true);
    monitor.set_host_thread_id("run-race", "thr-1");

    // Fast turn/completed arrives on stdout reader before start_turn calls confirm_host_turn_id.
    monitor.begin_host_turn("run-race", 1_000);
    monitor.complete_host_turn("run-race", Some("thr-1"), Some("turn-1"));
    monitor.confirm_host_turn_id("run-race", "turn-1").unwrap();

    // Completed turn must stay closed to subsequent inference and allow the next turn cleanly.
    let mut headers = std::collections::BTreeMap::new();
    headers.insert(
        "x-codex-turn-metadata".into(),
        serde_json::json!({
            "thread_id": "thr-1",
            "turn_id": "turn-1",
            "root_turn_id": "turn-1",
            "request_kind": "turn",
            "turn_started_at_unix_ms": 1_010
        })
        .to_string(),
    );
    assert!(monitor
        .is_host_turn_allowed("run-race", &headers, &serde_json::json!({}))
        .is_err());

    monitor.begin_host_turn("run-race", 2_000);
    monitor.confirm_host_turn_id("run-race", "turn-2").unwrap();
}

#[test]
fn host_turn_gate_allows_compaction_in_active_turn_and_rejects_other_kinds() {
    let monitor = ControlledPointMonitor::new();
    monitor.set_host_turn_gating("run-cmp", true);
    monitor.set_host_thread_id("run-cmp", "thr-1");
    monitor.begin_host_turn("run-cmp", 1_000);

    let mut headers = std::collections::BTreeMap::new();
    let body = serde_json::json!({});

    headers.insert(
        "x-codex-turn-metadata".into(),
        serde_json::json!({
            "thread_id": "thr-1",
            "turn_id": "turn-1",
            "root_turn_id": "turn-1",
            "request_kind": "compaction",
            "turn_started_at_unix_ms": 1_010
        })
        .to_string(),
    );
    monitor
        .is_host_turn_allowed("run-cmp", &headers, &body)
        .expect("compaction inside host turn must be allowed");

    for kind in ["prewarm", "memory", "unknown_kind"] {
        headers.insert(
            "x-codex-turn-metadata".into(),
            serde_json::json!({
                "thread_id": "thr-1",
                "turn_id": "turn-1",
                "root_turn_id": "turn-1",
                "request_kind": kind,
                "turn_started_at_unix_ms": 1_010
            })
            .to_string(),
        );
        assert!(
            monitor
                .is_host_turn_allowed("run-cmp", &headers, &body)
                .is_err(),
            "request_kind={kind} must be rejected"
        );
    }
}

// ============================================================================
// M-20: Explicitly retained legacy supervisor tests
// ============================================================================

#[test]
fn m20_waitpid_before_home_deletion_and_session_cleanup() {
    let _proc_guard = lock_process_test();
    let ws = TempDir::new().unwrap();
    let tmp = TempDir::new().unwrap();
    let acc = AccountRuntimePaths::new(ws.path(), "acc_sup").unwrap();
    let env_rt = LocalEnvRuntime::new(acc, tmp.path()).unwrap();
    let layout = env_rt
        .prepare_run_layout(CliKind::Codex, "run-m20-reap", None)
        .unwrap();

    let sup = LocalRunSupervisor::new();
    #[cfg(unix)]
    let (prog, args) = ("sh", vec!["-c", "sleep 30"]);
    #[cfg(windows)]
    let (prog, args) = ("ping", vec!["-n", "30", "127.0.0.1"]);

    let mut cmd = Command::new(prog);
    cmd.args(&args);
    let pid = sup
        .spawn_supervised("run-m20-reap", "task-1", cmd, Some(layout.clone()))
        .unwrap();
    let (got_pid, start_tok) = sup.pid_and_start_time("run-m20-reap").unwrap();
    assert_eq!(got_pid, pid);
    assert!(start_tok.is_some());

    // Refuse deleting Home before process is reaped.
    let err = sup.cleanup_run_home(&env_rt, "run-m20-reap").unwrap_err();
    assert!(matches!(err, SupervisorError::CleanupFailed(_)));
    assert!(layout.run_home.exists());

    let outcome = sup
        .stop_run_with_grace("run-m20-reap", Duration::from_millis(200))
        .unwrap();
    assert!(outcome.is_confirmed());
    assert!(sup.is_reaped("run-m20-reap"));

    sup.cleanup_run_home(&env_rt, "run-m20-reap").unwrap();
    assert!(!layout.run_home.exists());
}

#[test]
fn m20_outcome_unknown_external_side_effect_retains_lock_and_blocks_home() {
    let _proc_guard = lock_process_test();
    let ws = TempDir::new().unwrap();
    let tmp = TempDir::new().unwrap();
    let acc = AccountRuntimePaths::new(ws.path(), "acc_lock").unwrap();
    let env_rt = LocalEnvRuntime::new(acc, tmp.path()).unwrap();
    let layout = env_rt
        .prepare_run_layout(CliKind::Codex, "run-unk-1", None)
        .unwrap();

    let sup = LocalRunSupervisor::new();
    #[cfg(unix)]
    let (prog, args) = ("sh", vec!["-c", "sleep 10"]);
    #[cfg(windows)]
    let (prog, args) = ("ping", vec!["-n", "10", "127.0.0.1"]);

    let mut cmd = Command::new(prog);
    cmd.args(&args);
    sup.spawn_supervised("run-unk-1", "task-unk", cmd, Some(layout.clone()))
        .unwrap();
    sup.set_external_side_effect_pending("run-unk-1", true)
        .unwrap();

    let outcome = sup
        .stop_run_with_grace("run-unk-1", Duration::from_millis(150))
        .unwrap();
    assert_eq!(outcome, StopOutcome::OutcomeUnknown);
    assert!(sup.is_write_lock_held("run-unk-1"));

    let err = sup.cleanup_run_home(&env_rt, "run-unk-1").unwrap_err();
    assert!(matches!(err, SupervisorError::OutcomeUnknown(_)));
    assert!(layout.run_home.exists());
}

#[test]
fn m20_duplicate_run_id_does_not_leak_orphan_process() {
    let _proc_guard = lock_process_test();
    let ws = TempDir::new().unwrap();
    let marker2 = ws.path().join("proc2.pid");
    let sup = LocalRunSupervisor::new();

    #[cfg(unix)]
    let (prog, args1) = ("sh", vec!["-c", "sleep 30"]);
    #[cfg(windows)]
    let (prog, args1) = ("ping", vec!["-n", "30", "127.0.0.1"]);

    let mut cmd1 = Command::new(prog);
    cmd1.args(&args1);
    let _pid1 = sup
        .spawn_supervised("run-dup-1", "task-dup", cmd1, None)
        .unwrap();

    #[cfg(unix)]
    {
        let mut cmd2 = Command::new("sh");
        cmd2.args([
            "-c",
            &format!("echo $$ > '{}' && exec sleep 30", marker2.display()),
        ]);
        let err = sup
            .spawn_supervised("run-dup-1", "task-dup", cmd2, None)
            .unwrap_err();
        assert!(matches!(err, SupervisorError::AlreadyRunning(_)));
        if let Ok(content) = fs::read_to_string(&marker2) {
            if let Ok(pid2) = content.trim().parse::<u32>() {
                assert!(!is_pid_alive(pid2), "duplicate spawn leaked {pid2}");
            }
        }

        let child_dup = Command::new("sh").args(["-c", "sleep 30"]).spawn().unwrap();
        let pid_child = child_dup.id();
        let err_reg = sup
            .register_child("run-dup-1", "task-dup", child_dup, None)
            .unwrap_err();
        assert!(matches!(err_reg, SupervisorError::AlreadyRunning(_)));
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            !is_pid_alive(pid_child),
            "duplicate register_child leaked {pid_child}"
        );
    }

    #[cfg(windows)]
    {
        let _ = &marker2;
        let mut cmd2 = Command::new(prog);
        cmd2.args(&args1);
        let err = sup
            .spawn_supervised("run-dup-1", "task-dup", cmd2, None)
            .unwrap_err();
        assert!(matches!(err, SupervisorError::AlreadyRunning(_)));
    }

    let outcome = sup.stop_run("run-dup-1").unwrap();
    assert!(outcome.is_confirmed());
}

#[cfg(unix)]
#[test]
fn m20_concurrent_duplicate_run_id_does_not_overwrite_winner() {
    let _proc_guard = lock_process_test();
    for iter in 0..5 {
        let sup = Arc::new(LocalRunSupervisor::new());
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let r1 = format!("run-m20-conc-{iter}");

        let sup_a = sup.clone();
        let bar_a = barrier.clone();
        let r1_a = r1.clone();
        let t_a = std::thread::spawn(move || {
            let mut cmd = Command::new("/bin/sleep");
            cmd.arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            bar_a.wait();
            sup_a.spawn_supervised(&r1_a, format!("t1a-{iter}"), cmd, None)
        });

        let sup_b = sup.clone();
        let bar_b = barrier;
        let r1_b = r1.clone();
        let t_b = std::thread::spawn(move || {
            let mut cmd = Command::new("/bin/sleep");
            cmd.arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            bar_b.wait();
            sup_b.spawn_supervised(&r1_b, format!("t1b-{iter}"), cmd, None)
        });

        let res_a = t_a.join().unwrap();
        let res_b = t_b.join().unwrap();
        let (winner_pid, loser_err) = match (res_a, res_b) {
            (Ok(p), Err(e)) | (Err(e), Ok(p)) => (p, e),
            other => panic!("expected one winner and one AlreadyRunning, got {other:?}"),
        };
        assert!(matches!(loser_err, SupervisorError::AlreadyRunning(_)));
        assert!(is_pid_alive(winner_pid));
        assert_eq!(sup.pid_and_start_time(&r1).unwrap().0, winner_pid);
        assert!(sup.stop_run(&r1).unwrap().is_confirmed());
    }
}

// ============================================================================
// R14-mini 21-Row Acceptance Matrix (M-01..M-20, N-01)
// ============================================================================

/// M-01: Idle 60 s (>=5 valid samples) and unrelated App launched during Run.
#[cfg(unix)]
#[test]
fn m01_idle_60s_and_unrelated_app_during_run() {
    let _proc_guard = lock_process_test();
    #[cfg(target_os = "macos")]
    let td = TempDir::new().unwrap();
    #[cfg(target_os = "macos")]
    let unrel_app = build_minimal_test_app(td.path(), "M01UnrelApp", "com.rj.test.m01unrel");

    // 5 concurrent 60s idle Runs + 5 unrelated Apps/processes started during the Runs.
    let mut runs = Vec::new();
    let mut unrel_pids = Vec::new();

    for iter in 0..5 {
        let ws = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();
        let project_dir = ws.path().join("project");
        fs::create_dir_all(&project_dir).unwrap();
        let env_rt = LocalEnvRuntime::new(
            AccountRuntimePaths::new(ws.path(), format!("acct-m01-{iter}")).unwrap(),
            short_tmp.path(),
        )
        .unwrap();
        let run_id = format!("run-m01-{iter}");
        let layout = env_rt
            .prepare_run_layout(CliKind::Codex, &run_id, None)
            .unwrap();
        let sup = LocalRunSupervisor::new();
        let mut cmd = Command::new("/bin/sleep");
        cmd.arg("90")
            .current_dir(&project_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let main_pid = sup
            .spawn_supervised(&run_id, format!("t-m01-{iter}"), cmd, Some(layout))
            .unwrap();
        runs.push((ws, short_tmp, env_rt, sup, run_id, main_pid));
    }

    // Launch 5 unrelated Apps (macOS LaunchServices) / detached processes during the 60s idle window.
    for _iter in 0..5 {
        #[cfg(target_os = "macos")]
        {
            let pid_file = td.path().join(format!("unrel_{_iter}.pid"));
            let st = Command::new("/usr/bin/env")
                .args([
                    "-i",
                    "PATH=/usr/bin:/bin",
                    "/usr/bin/open",
                    "-n",
                    &unrel_app.to_string_lossy(),
                    "--args",
                ])
                .arg(&pid_file)
                .status()
                .unwrap();
            assert!(st.success());
            let pid = wait_for_pid_file(&pid_file);
            assert!(is_pid_alive(pid));
            unrel_pids.push(pid);
        }
        #[cfg(not(target_os = "macos"))]
        {
            let c = Command::new("/bin/sleep")
                .arg("90")
                .current_dir("/tmp")
                .spawn()
                .unwrap();
            unrel_pids.push(c.id());
            std::mem::forget(c);
        }
    }

    // Wait 60 seconds idle while observing.
    std::thread::sleep(Duration::from_secs(60));

    // Independent probe: all 5 Runs and all 5 unrelated Apps are alive after 60s.
    for (_, _, _, _, _, main_pid) in &runs {
        assert!(
            is_pid_alive(*main_pid),
            "M-01 main pid {main_pid} died early"
        );
    }
    for &upid in &unrel_pids {
        assert!(
            is_pid_alive(upid),
            "M-01 unrelated app {upid} died before stop"
        );
    }

    for (_ws, _st, env_rt, sup, run_id, _main_pid) in runs {
        let outcome = sup.stop_run(&run_id).unwrap();
        assert!(
            outcome.is_confirmed(),
            "M-01 {run_id}: expected confirmed stop after 60s idle, got {outcome:?} (reason={:?})",
            sup.stop_reason(&run_id)
        );
        sup.cleanup_run_home(&env_rt, &run_id).unwrap();
    }

    for upid in unrel_pids {
        assert!(
            is_pid_alive(upid),
            "M-01 unrelated app/process {upid} MUST survive stop"
        );
        kill_and_wait_pid(upid);
    }
}

/// M-03: Same-pgid, same-sid descendants, and SIGTERM-ignoring descendant (>=5 samples).
#[cfg(unix)]
#[test]
fn m03_same_pgid_same_sid_and_sigterm_ignorer() {
    let _proc_guard = lock_process_test();
    for iter in 0..5 {
        let ws = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();
        let env_rt = LocalEnvRuntime::new(
            AccountRuntimePaths::new(ws.path(), format!("acct-m03-{iter}")).unwrap(),
            short_tmp.path(),
        )
        .unwrap();
        let run_id = format!("run-m03-{iter}");
        let layout = env_rt
            .prepare_run_layout(CliKind::Codex, &run_id, None)
            .unwrap();

        let p_pgid_file = ws.path().join("pgid_child.pid");
        let p_sid_file = ws.path().join("sid_child.pid");
        let p_term_file = ws.path().join("term_ignorer.pid");

        let p2_script = ws.path().join("p2.py");
        std::fs::write(
            &p2_script,
            format!(
                concat!(
                    "import os, signal, subprocess, sys, time\n",
                    "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n",
                    "p3 = subprocess.Popen([sys.executable, '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'], cwd='/', env={{}}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n",
                    "open({:?}, 'w').write(str(p3.pid))\n",
                    "time.sleep(60)\n"
                ),
                p_term_file.to_string_lossy()
            ),
        )
        .unwrap();

        // 1) same-pgid child ignoring SIGTERM;
        // 2) child with new pgid (setpgid(0,0)) sharing Run's sid and ignoring SIGTERM;
        // 3) grandchild spawned by (2) with clean env & cwd="/" ignoring SIGTERM.
        let py = format!(
            concat!(
                "import os, signal, subprocess, sys, time\n",
                "p1 = subprocess.Popen([sys.executable, '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n",
                "open({:?}, 'w').write(str(p1.pid))\n",
                "def new_pg():\n",
                "    os.setpgid(0, 0)\n",
                "p2 = subprocess.Popen([sys.executable, {:?}], preexec_fn=new_pg, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n",
                "open({:?}, 'w').write(str(p2.pid))\n",
                "time.sleep(60)\n"
            ),
            p_pgid_file.to_string_lossy(),
            p2_script.to_string_lossy(),
            p_sid_file.to_string_lossy()
        );

        let sup = LocalRunSupervisor::new();
        let mut cmd = Command::new("python3");
        cmd.args(["-c", &py]);
        sup.spawn_supervised(&run_id, format!("t-m03-{iter}"), cmd, Some(layout))
            .unwrap();

        let p1 = wait_for_pid_file(&p_pgid_file);
        let p2 = wait_for_pid_file(&p_sid_file);
        let p3 = wait_for_pid_file(&p_term_file);
        std::thread::sleep(Duration::from_millis(200));
        assert!(is_pid_alive(p1) && is_pid_alive(p2) && is_pid_alive(p3));

        let outcome = sup.stop_run(&run_id).unwrap();
        assert!(
            outcome.is_confirmed(),
            "M-03 iter {iter}: expected confirmed stop, got {outcome:?} (reason={:?})",
            sup.stop_reason(&run_id)
        );
        for p in [p1, p2, p3] {
            assert!(
                !is_pid_alive(p),
                "M-03 iter {iter}: descendant {p} survived"
            );
        }
        sup.cleanup_run_home(&env_rt, &run_id).unwrap();
    }
}

/// M-04: Child calls `setsid()` and immediately forks target (`cwd=/`, `/bin/sleep`),
/// leader survives 50 ms then exits (>=5 valid samples, premise independently probed).
/// Requires macOS `kqueue` `EVFILT_PROC/NOTE_FORK` events (Linux lacks fork events; P1-14).
#[cfg(target_os = "macos")]
#[test]
fn m04_setsid_immediate_fork_50ms_leader_cwd_root_sleep() {
    let _proc_guard = lock_process_test();
    for with_sub_pgid in [false, true] {
        let mut valid_samples = 0usize;
        let mut void_samples = 0usize;
        let mut attempts = 0usize;
        while valid_samples < 5 && attempts < 12 {
            let iter = attempts;
            attempts += 1;
            let ws = TempDir::new().unwrap();
            let short_tmp = TempDir::new().unwrap();
            let project_dir = ws.path().join("project");
            fs::create_dir_all(&project_dir).unwrap();
            let env_rt = LocalEnvRuntime::new(
                AccountRuntimePaths::new(ws.path(), format!("acct-m04-{with_sub_pgid}-{iter}"))
                    .unwrap(),
                short_tmp.path(),
            )
            .unwrap();
            let run_id = format!("run-m04-{with_sub_pgid}-{iter}");
            let layout = env_rt
                .prepare_run_layout(CliKind::Codex, &run_id, None)
                .unwrap();
            let leader_pid_file = ws.path().join("leader.pid");
            let gc_pid_file = ws.path().join("gc.pid");

            let sub_pgid_stmt = if with_sub_pgid {
                "os.setpgid(0, 0)"
            } else {
                "pass"
            };
            let py = format!(
                concat!(
                    "import os, time\n",
                    "time.sleep(0.25)\n",
                    "cid = os.fork()\n",
                    "if cid == 0:\n",
                    "    os.setsid()\n",
                    "    open({:?}, 'w').write(str(os.getpid()))\n",
                    "    if os.fork() == 0:\n",
                    "        {}\n",
                    "        os.chdir('/')\n",
                    "        open({:?}, 'w').write(str(os.getpid()))\n",
                    "        os.execve('/bin/sleep', ['/bin/sleep', '60'], os.environ)\n",
                    "    time.sleep(0.05)\n",
                    "    os._exit(0)\n",
                    "os.waitpid(cid, 0)\n",
                    "time.sleep(60)\n"
                ),
                leader_pid_file.to_string_lossy(),
                sub_pgid_stmt,
                gc_pid_file.to_string_lossy()
            );

            let sup = LocalRunSupervisor::new();
            let mut cmd = Command::new("python3");
            cmd.args(["-c", &py]).current_dir(&project_dir);
            sup.spawn_supervised(&run_id, format!("t-m04-{iter}"), cmd, Some(layout))
                .unwrap();

            let leader_pid = wait_for_pid_file(&leader_pid_file);
            let gc_pid = wait_for_pid_file(&gc_pid_file);
            // Wait long enough for 50ms leader to exit, well under 3s fallback scan.
            std::thread::sleep(Duration::from_millis(250));

            let (ppid_opt, cwd_opt) = probe_ppid_and_cwd(gc_pid);
            let premise_ok = !is_pid_alive(leader_pid)
                && is_pid_alive(gc_pid)
                && ppid_opt == Some(1)
                && cwd_opt.as_deref() == Some("/");

            if !premise_ok {
                void_samples += 1;
                let _ = sup.stop_run(&run_id);
                kill_and_wait_pid(gc_pid);
                continue;
            }
            valid_samples += 1;

            let outcome = sup.stop_run(&run_id).unwrap();
            let alive_after = is_pid_alive(gc_pid);
            if alive_after {
                kill_and_wait_pid(gc_pid);
            }
            assert!(
                outcome.is_confirmed() && !alive_after,
                "M-04 (sub_pgid={with_sub_pgid}, valid={valid_samples}): target {gc_pid} MUST exit and stop confirm (outcome={outcome:?}, alive_after={alive_after})"
            );
            sup.cleanup_run_home(&env_rt, &run_id).unwrap();
        }
        assert!(
            valid_samples >= 5,
            "M-04 (sub_pgid={with_sub_pgid}): need >=5 valid samples, got {valid_samples} (voided={void_samples})"
        );
    }
}

/// M-06: `nohup &` after shell exits; main process exits first (>=5 valid samples).
#[cfg(unix)]
#[test]
fn m06_nohup_background_after_shell_and_main_exit() {
    let _proc_guard = lock_process_test();
    for iter in 0..5 {
        let ws = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();
        let env_rt = LocalEnvRuntime::new(
            AccountRuntimePaths::new(ws.path(), format!("acct-m06-{iter}")).unwrap(),
            short_tmp.path(),
        )
        .unwrap();
        let run_id = format!("run-m06-{iter}");
        let layout = env_rt
            .prepare_run_layout(CliKind::Codex, &run_id, None)
            .unwrap();
        let pid_file = ws.path().join("nohup.pid");

        let sh_script = format!(
            "sleep 0.25; nohup /bin/sleep 60 >/dev/null 2>&1 & echo $! > '{}' ; exit 0",
            pid_file.display()
        );
        let sup = LocalRunSupervisor::new();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &sh_script]);
        sup.spawn_supervised(&run_id, format!("t-m06-{iter}"), cmd, Some(layout))
            .unwrap();

        let target_pid = wait_for_pid_file(&pid_file);
        let _ = sup.wait_run(&run_id).unwrap();
        assert!(
            sup.is_reaped(&run_id),
            "M-06 iter {iter}: main must have exited first"
        );
        assert!(
            is_pid_alive(target_pid),
            "M-06 iter {iter}: nohup target must be alive before stop"
        );

        let outcome = sup.stop_run(&run_id).unwrap();
        let alive_after = is_pid_alive(target_pid);
        if alive_after {
            kill_and_wait_pid(target_pid);
        }
        assert!(
            outcome.is_confirmed() && !alive_after,
            "M-06 iter {iter}: expected confirmed stop and target dead (outcome={outcome:?}, alive_after={alive_after})"
        );
        sup.cleanup_run_home(&env_rt, &run_id).unwrap();
    }
}

/// M-07: Node `detached` + `unref`, listening on a loopback port (>=5 valid samples).
/// Requires macOS `kqueue` `EVFILT_PROC/NOTE_FORK` events (Linux lacks fork events; P1-14).
#[cfg(target_os = "macos")]
#[test]
fn m07_node_detached_unref_listening_port() {
    let _proc_guard = lock_process_test();
    if Command::new("node").arg("--version").output().is_err() {
        panic!("node binary required for M-07");
    }
    for iter in 0..5 {
        let ws = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();
        let env_rt = LocalEnvRuntime::new(
            AccountRuntimePaths::new(ws.path(), format!("acct-m07-{iter}")).unwrap(),
            short_tmp.path(),
        )
        .unwrap();
        let run_id = format!("run-m07-{iter}");
        let layout = env_rt
            .prepare_run_layout(CliKind::Codex, &run_id, None)
            .unwrap();
        let info_file = ws.path().join("node_info.txt");

        let child_js = format!(
            "const net=require('net'),fs=require('fs');const s=net.createServer();s.listen(0,'127.0.0.1',()=>{{fs.writeFileSync({:?},process.pid+':'+s.address().port);}});setTimeout(()=>{{}},60000);",
            info_file.to_string_lossy()
        );
        let parent_js = format!(
            "const{{spawn}}=require('child_process');setTimeout(()=>{{const p=spawn(process.execPath,['-e',{}],{{detached:true,stdio:'ignore'}});p.unref();}},250);",
            serde_json::to_string(&child_js).unwrap()
        );

        let sup = LocalRunSupervisor::new();
        let mut cmd = Command::new("node");
        cmd.args(["-e", &parent_js]);
        sup.spawn_supervised(&run_id, format!("t-m07-{iter}"), cmd, Some(layout))
            .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let (child_pid, port): (u32, u16) = loop {
            if let Ok(raw) = fs::read_to_string(&info_file) {
                if let Some((ps, port_s)) = raw.trim().split_once(':') {
                    if let (Ok(p), Ok(pt)) = (ps.parse::<u32>(), port_s.parse::<u16>()) {
                        break (p, pt);
                    }
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "M-07 timed out waiting for node port"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        let _ = sup.wait_run(&run_id).unwrap();
        // Probe: TCP connect succeeds before stop_run.
        assert!(
            std::net::TcpStream::connect(("127.0.0.1", port)).is_ok(),
            "M-07 iter {iter}: expected port {port} open before stop"
        );

        let outcome = sup.stop_run(&run_id).unwrap();
        let alive_after = is_pid_alive(child_pid);
        let port_open_after = std::net::TcpStream::connect(("127.0.0.1", port)).is_ok();
        if alive_after {
            kill_and_wait_pid(child_pid);
        }
        assert!(
            outcome.is_confirmed() && !alive_after && !port_open_after,
            "M-07 iter {iter}: expected confirmed stop, child dead, port closed (outcome={outcome:?}, alive={alive_after}, port_open={port_open_after})"
        );
        sup.cleanup_run_home(&env_rt, &run_id).unwrap();
    }
}

/// M-08: Spawns `setsid` child inside `SIGTERM` handler, main exits 100 ms later (>=5 samples).
/// Requires macOS `kqueue` `EVFILT_PROC/NOTE_FORK` events (Linux lacks fork events; P1-14).
#[cfg(target_os = "macos")]
#[test]
fn m08_sigterm_handler_spawns_setsid_child_main_exits_100ms() {
    let _proc_guard = lock_process_test();
    for iter in 0..5 {
        let ws = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();
        let env_rt = LocalEnvRuntime::new(
            AccountRuntimePaths::new(ws.path(), format!("acct-m08-{iter}")).unwrap(),
            short_tmp.path(),
        )
        .unwrap();
        let run_id = format!("run-m08-{iter}");
        let layout = env_rt
            .prepare_run_layout(CliKind::Hermes, &run_id, None)
            .unwrap();
        let ready_file = ws.path().join("ready.flag");
        let respawn_pid_file = ws.path().join("respawn.pid");

        let py = format!(
            concat!(
                "import os, signal, subprocess, time\n",
                "def on_term(signum, frame):\n",
                "    p = subprocess.Popen(['/bin/sleep', '60'], cwd='/', start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n",
                "    open({:?}, 'w').write(str(p.pid))\n",
                "    time.sleep(0.1)\n",
                "    os._exit(0)\n",
                "signal.signal(signal.SIGTERM, on_term)\n",
                "open({:?}, 'w').write('1')\n",
                "while True:\n",
                "    time.sleep(0.2)\n"
            ),
            respawn_pid_file.to_string_lossy(),
            ready_file.to_string_lossy()
        );

        let sup = LocalRunSupervisor::new();
        let mut cmd = Command::new("python3");
        cmd.args(["-c", &py]);
        sup.spawn_supervised(&run_id, format!("t-m08-{iter}"), cmd, Some(layout))
            .unwrap();
        let _ = wait_for_pid_file(&ready_file);
        assert!(
            !respawn_pid_file.exists(),
            "M-08: respawn must not happen before SIGTERM"
        );

        let outcome = sup.stop_run(&run_id).unwrap();
        let respawn_pid = wait_for_pid_file(&respawn_pid_file);
        let alive_after = is_pid_alive(respawn_pid);
        if alive_after {
            kill_and_wait_pid(respawn_pid);
        }
        assert!(
            outcome.is_confirmed() && !alive_after,
            "M-08 iter {iter}: expected confirmed stop and SIGTERM-spawned setsid child {respawn_pid} dead (outcome={outcome:?}, alive={alive_after})"
        );
        sup.cleanup_run_home(&env_rt, &run_id).unwrap();
    }
}

/// M-11: `open -n` marked App; decoy with marker in `argv`; same-host command sharing dir;
/// plus bundled executable exclusion (>=5 valid samples).
#[cfg(target_os = "macos")]
#[test]
fn m11_marked_only_app_argv_decoy_and_shared_host_cmd() {
    let _proc_guard = lock_process_test();
    let td = TempDir::new().unwrap();
    let app_dir = build_minimal_test_app(td.path(), "M11MarkedApp", "com.rj.test.m11marked");
    let bundled_dir = td.path().join("bundled");
    fs::create_dir_all(&bundled_dir).unwrap();
    let bundled_bin = bundled_dir.join("rj-bundled-helper");
    fs::copy("/bin/sleep", &bundled_bin).ok();
    // Use python3 wrapper script or compiled C binary in bundled_dir so envp is readable on macOS.
    let bundled_c = td.path().join("bundled_helper.c");
    fs::write(
        &bundled_c,
        "#include <unistd.h>\nint main(){sleep(90);return 0;}\n",
    )
    .unwrap();
    assert!(Command::new("clang")
        .arg(&bundled_c)
        .arg("-o")
        .arg(&bundled_bin)
        .status()
        .unwrap()
        .success());

    for iter in 0..5 {
        let ws = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();
        let project_dir = ws.path().join("project");
        fs::create_dir_all(&project_dir).unwrap();
        let env_rt = LocalEnvRuntime::new(
            AccountRuntimePaths::new(ws.path(), format!("acct-m11-{iter}")).unwrap(),
            short_tmp.path(),
        )
        .unwrap();
        let run_id = format!("run-m11-{iter}");
        let layout = env_rt
            .prepare_run_layout(CliKind::Codex, &run_id, None)
            .unwrap();

        let sup = LocalRunSupervisor::new();
        sup.set_bundled_program_dirs(vec![bundled_dir.clone()]);

        let app_pid_file = ws.path().join("m11_app.pid");
        let sh_cmd = format!(
            "/usr/bin/open -n '{}' --args '{}' && sleep 60",
            app_dir.display(),
            app_pid_file.display()
        );
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &sh_cmd]).current_dir(&project_dir);
        sup.spawn_supervised(&run_id, format!("t-m11-{iter}"), cmd, Some(layout))
            .unwrap();

        let app_pid = wait_for_pid_file(&app_pid_file);
        assert!(is_pid_alive(app_pid));

        // Obtain the Run's actual RJ_RUN_MARKER from a marked helper or from list_marked_only_processes.
        let initial_listed = sup.list_marked_only_processes(&run_id).unwrap();
        assert_eq!(
            initial_listed.len(),
            1,
            "M-11: initial marked list should have the app"
        );
        assert_eq!(initial_listed[0].pid, app_pid);
        assert!(initial_listed[0].is_app);

        // Extract exact marker value from the app's env via ps/procargs or pass decoy with any RJ_RUN_MARKER-like string?
        // Better: read the marker directly via `ps eww -p <app_pid>` so our argv decoy carries the EXACT marker string!
        let ps_env = Command::new("ps")
            .args(["eww", "-p", &app_pid.to_string(), "-o", "command="])
            .output()
            .unwrap();
        let ps_str = String::from_utf8_lossy(&ps_env.stdout);
        let exact_marker = ps_str
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("RJ_RUN_MARKER="))
            .expect("M-11 probe: expected RJ_RUN_MARKER in app env")
            .to_string();

        // 2) Decoy process with exact marker in argv ONLY (NOT in env).
        let decoy_arg = format!("RJ_RUN_MARKER={exact_marker}");
        let mut argv_decoy = Command::new("python3")
            .args(["-c", "import time; time.sleep(60)", &decoy_arg])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/tmp")
            .spawn()
            .unwrap();
        let decoy_pid = argv_decoy.id();

        // 3) Same-host process sharing `project_dir` without marker.
        let mut shared_dir_proc = Command::new("/bin/sleep")
            .arg("60")
            .env_clear()
            .current_dir(&project_dir)
            .spawn()
            .unwrap();
        let shared_pid = shared_dir_proc.id();

        // 4) Bundled RJDeskTop helper carrying exact RJ_RUN_MARKER in env (must be excluded!).
        let mut bundled_proc = Command::new(&bundled_bin)
            .env_clear()
            .env("RJ_RUN_MARKER", &exact_marker)
            .spawn()
            .unwrap();
        let bundled_pid = bundled_proc.id();

        let outcome = sup.stop_run(&run_id).unwrap();
        let listed = sup.list_marked_only_processes(&run_id).unwrap();

        let app_alive = is_pid_alive(app_pid);
        let decoy_alive = is_pid_alive(decoy_pid);
        let shared_alive = is_pid_alive(shared_pid);
        let bundled_alive = is_pid_alive(bundled_pid);

        kill_and_wait_pid(app_pid);
        let _ = argv_decoy.kill();
        let _ = argv_decoy.wait();
        let _ = shared_dir_proc.kill();
        let _ = shared_dir_proc.wait();
        let _ = bundled_proc.kill();
        let _ = bundled_proc.wait();

        assert!(
            outcome.is_confirmed(),
            "M-11 iter {iter}: expected confirmed stop, got {outcome:?}"
        );
        assert!(
            app_alive && decoy_alive && shared_alive && bundled_alive,
            "M-11 iter {iter}: all 4 must survive stop"
        );
        assert_eq!(
            listed.iter().map(|m| m.pid).collect::<Vec<_>>(),
            vec![app_pid],
            "M-11 iter {iter}: ONLY the marked app may be listed (got {listed:?})"
        );
        assert!(
            listed[0].is_app,
            "M-11 iter {iter}: listed app must have is_app=true"
        );
        sup.cleanup_run_home(&env_rt, &run_id).unwrap();
    }
}

/// M-12: Marked-only plain process (no kinship): group A killed after user choice,
/// group B start_time altered before click -> survives & list refreshes (>=5 samples).
#[cfg(unix)]
#[test]
fn m12_marked_only_plain_process_select_terminate_and_start_time_mismatch() {
    let _proc_guard = lock_process_test();
    let td = TempDir::new().unwrap();
    let detach_c = td.path().join("instant_detach.c");
    let detach_bin = td.path().join("instant_detach");
    // Compiled C helper: fork -> setsid -> fork -> _exit(0) in ~0ms so intermediate exits before observation,
    // while child execve's python3 (preserving RJ_RUN_MARKER in readable envp!).
    fs::write(
        &detach_c,
        r#"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
extern char **environ;
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *pid_file = argv[1];
    const char *py_bin = argv[2];
    pid_t p1 = fork();
    if (p1 < 0) return 3;
    if (p1 > 0) {
        sleep(60);
        return 0;
    }
    setsid();
    pid_t p2 = fork();
    if (p2 < 0) _exit(4);
    if (p2 > 0) _exit(0);
    chdir("/");
    FILE *f = fopen(pid_file, "w");
    if (f) { fprintf(f, "%d", (int)getpid()); fclose(f); }
    char *cargv[] = {(char *)py_bin, "-c", "import time; time.sleep(60)", NULL};
    execve(py_bin, cargv, environ);
    _exit(5);
}
"#,
    )
    .unwrap();
    assert!(Command::new("clang")
        .arg(&detach_c)
        .arg("-o")
        .arg(&detach_bin)
        .status()
        .unwrap()
        .success());

    let py_bin = Command::new("which")
        .arg("python3")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap();

    let mut valid_samples = 0usize;
    let mut void_samples = 0usize;
    let mut attempts = 0usize;
    while valid_samples < 5 && attempts < 30 {
        let iter = attempts;
        attempts += 1;
        let ws = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();
        let env_rt = LocalEnvRuntime::new(
            AccountRuntimePaths::new(ws.path(), format!("acct-m12-{iter}")).unwrap(),
            short_tmp.path(),
        )
        .unwrap();

        let run_a = format!("run-m12-a-{iter}");
        let lay_a = env_rt
            .prepare_run_layout(CliKind::Codex, &run_a, None)
            .unwrap();
        let pid_file_a = ws.path().join("m12_a.pid");
        let sup = LocalRunSupervisor::new();
        let mut cmd_a = Command::new(&detach_bin);
        cmd_a.arg(&pid_file_a).arg(&py_bin);
        sup.spawn_supervised(&run_a, format!("t-m12a-{iter}"), cmd_a, Some(lay_a))
            .unwrap();
        let pid_a = wait_for_pid_file(&pid_file_a);
        std::thread::sleep(Duration::from_millis(80));

        let run_b = format!("run-m12-b-{iter}");
        let lay_b = env_rt
            .prepare_run_layout(CliKind::Codex, &run_b, None)
            .unwrap();
        let pid_file_b = ws.path().join("m12_b.pid");
        let mut cmd_b = Command::new(&detach_bin);
        cmd_b.arg(&pid_file_b).arg(&py_bin);
        sup.spawn_supervised(&run_b, format!("t-m12b-{iter}"), cmd_b, Some(lay_b))
            .unwrap();
        let pid_b = wait_for_pid_file(&pid_file_b);
        std::thread::sleep(Duration::from_millis(80));

        // Probe: premise holds ONLY if neither detached python3 (nor intermediate leader) was
        // observed via kinship before detaching.
        if !has_unobserved_detach_premise(&sup, &run_a, pid_a)
            || !has_unobserved_detach_premise(&sup, &run_b, pid_b)
        {
            void_samples += 1;
            let _ = sup.stop_run(&run_a);
            let _ = sup.stop_run(&run_b);
            kill_and_wait_pid(pid_a);
            kill_and_wait_pid(pid_b);
            continue;
        }
        valid_samples += 1;

        let out_a = sup.stop_run(&run_a).unwrap();
        let out_b = sup.stop_run(&run_b).unwrap();
        assert!(out_a.is_confirmed() && out_b.is_confirmed());
        assert!(
            is_pid_alive(pid_a) && is_pid_alive(pid_b),
            "M-12: marked-only processes must NOT be auto-killed"
        );

        // Group A: listed -> user chooses terminate -> exits.
        let list_a = sup.list_marked_only_processes(&run_a).unwrap();
        let entry_a = list_a
            .iter()
            .find(|m| m.pid == pid_a)
            .expect("M-12: pid_a must be listed");
        assert!(!entry_a.is_app);
        let term_res_a = sup
            .terminate_marked_process(&run_a, pid_a, &entry_a.start_time)
            .unwrap();
        assert!(matches!(
            term_res_a,
            MarkedTerminateResult::Terminated { .. }
        ));
        assert!(
            !is_pid_alive(pid_a),
            "M-12: user-terminated marked process must exit"
        );
        sup.cleanup_run_home(&env_rt, &run_a).unwrap();

        // Group B: listed -> recorded start_time mutated -> terminate refuses & refreshes list!
        let list_b = sup.list_marked_only_processes(&run_b).unwrap();
        let entry_b = list_b
            .iter()
            .find(|m| m.pid == pid_b)
            .expect("M-12: pid_b must be listed");
        let real_start_b = entry_b.start_time.clone();
        assert!(sup
            .override_listed_marked_start_time_for_test(&run_b, pid_b, "999999:999999")
            .unwrap());

        let term_res_b = sup
            .terminate_marked_process(&run_b, pid_b, &real_start_b)
            .unwrap();
        match term_res_b {
            MarkedTerminateResult::StartTimeMismatch { refreshed_list } => {
                assert!(
                    refreshed_list
                        .iter()
                        .any(|m| m.pid == pid_b && m.start_time == real_start_b),
                    "M-12: refreshed list must restore live start_time"
                );
            }
            other => panic!("M-12: expected StartTimeMismatch, got {other:?}"),
        }
        assert!(
            is_pid_alive(pid_b),
            "M-12: mismatched start_time process must survive"
        );
        kill_and_wait_pid(pid_b);
        sup.cleanup_run_home(&env_rt, &run_b).unwrap();
    }
    assert!(
        valid_samples >= 5,
        "M-12: need >=5 valid samples, got {valid_samples} (voided={void_samples})"
    );
}

/// M-13: Two concurrent Runs each have descendants; stop A first, B first, and concurrent (>=5 samples each).
#[cfg(unix)]
#[test]
fn m13_concurrent_runs_only_stop_own_descendants() {
    let _proc_guard = lock_process_test();
    #[derive(Clone, Copy)]
    enum Order {
        AThenB,
        BThenA,
        Concurrent,
    }
    for order in [Order::AThenB, Order::BThenA, Order::Concurrent] {
        for iter in 0..5 {
            let ws = TempDir::new().unwrap();
            let short_tmp = TempDir::new().unwrap();
            let project_dir = ws.path().join("shared_proj");
            fs::create_dir_all(&project_dir).unwrap();
            let env_rt = LocalEnvRuntime::new(
                AccountRuntimePaths::new(ws.path(), format!("acct-m13-{iter}")).unwrap(),
                short_tmp.path(),
            )
            .unwrap();

            let run_a = format!("run-m13-a-{iter}");
            let run_b = format!("run-m13-b-{iter}");
            let lay_a = env_rt
                .prepare_run_layout(CliKind::Codex, &run_a, None)
                .unwrap();
            let lay_b = env_rt
                .prepare_run_layout(CliKind::Codex, &run_b, None)
                .unwrap();
            let pid_file_a = ws.path().join("gc_a.pid");
            let pid_file_b = ws.path().join("gc_b.pid");

            let mk_py = |pf: &std::path::Path| {
                format!(
                    concat!(
                        "import os, subprocess, time\n",
                        "p = subprocess.Popen(['/bin/sleep', '60'], cwd='/', start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n",
                        "open({:?}, 'w').write(str(p.pid))\n",
                        "time.sleep(60)\n"
                    ),
                    pf.to_string_lossy()
                )
            };

            let sup = Arc::new(LocalRunSupervisor::new());
            let mut cmd_a = Command::new("python3");
            cmd_a
                .args(["-c", &mk_py(&pid_file_a)])
                .current_dir(&project_dir);
            let main_a = sup
                .spawn_supervised(&run_a, format!("ta-{iter}"), cmd_a, Some(lay_a))
                .unwrap();

            let mut cmd_b = Command::new("python3");
            cmd_b
                .args(["-c", &mk_py(&pid_file_b)])
                .current_dir(&project_dir);
            let main_b = sup
                .spawn_supervised(&run_b, format!("tb-{iter}"), cmd_b, Some(lay_b))
                .unwrap();

            let gc_a = wait_for_pid_file(&pid_file_a);
            let gc_b = wait_for_pid_file(&pid_file_b);
            std::thread::sleep(Duration::from_millis(150));
            assert!(is_pid_alive(gc_a) && is_pid_alive(gc_b));

            match order {
                Order::AThenB => {
                    let oa = sup.stop_run(&run_a).unwrap();
                    assert!(oa.is_confirmed());
                    assert!(!is_pid_alive(main_a) && !is_pid_alive(gc_a));
                    assert!(
                        is_pid_alive(main_b) && is_pid_alive(gc_b),
                        "M-13: stopping A must not touch B"
                    );
                    let ob = sup.stop_run(&run_b).unwrap();
                    assert!(ob.is_confirmed());
                    assert!(!is_pid_alive(main_b) && !is_pid_alive(gc_b));
                }
                Order::BThenA => {
                    let ob = sup.stop_run(&run_b).unwrap();
                    assert!(ob.is_confirmed());
                    assert!(!is_pid_alive(main_b) && !is_pid_alive(gc_b));
                    assert!(
                        is_pid_alive(main_a) && is_pid_alive(gc_a),
                        "M-13: stopping B must not touch A"
                    );
                    let oa = sup.stop_run(&run_a).unwrap();
                    assert!(oa.is_confirmed());
                    assert!(!is_pid_alive(main_a) && !is_pid_alive(gc_a));
                }
                Order::Concurrent => {
                    let s1 = sup.clone();
                    let ra = run_a.clone();
                    let s2 = sup.clone();
                    let rb = run_b.clone();
                    let bar = Arc::new(std::sync::Barrier::new(2));
                    let b1 = bar.clone();
                    let h1 = std::thread::spawn(move || {
                        b1.wait();
                        s1.stop_run(&ra).unwrap()
                    });
                    let h2 = std::thread::spawn(move || {
                        bar.wait();
                        s2.stop_run(&rb).unwrap()
                    });
                    assert!(h1.join().unwrap().is_confirmed());
                    assert!(h2.join().unwrap().is_confirmed());
                    assert!(!is_pid_alive(gc_a) && !is_pid_alive(gc_b));
                }
            }
            sup.cleanup_run_home(&env_rt, &run_a).unwrap();
            sup.cleanup_run_home(&env_rt, &run_b).unwrap();
        }
    }
}

/// M-14: PID reuse (recorded start_time mismatch) and exited child's session/group ID
/// reused by an unrelated session (injection) (>=5 samples).
#[cfg(unix)]
#[test]
fn m14_pid_reuse_and_session_group_reuse_injection() {
    let _proc_guard = lock_process_test();
    for iter in 0..5 {
        // Part A: PID start_time mismatch -> process is NOT signaled and survives.
        let ws = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();
        let env_rt = LocalEnvRuntime::new(
            AccountRuntimePaths::new(ws.path(), format!("acct-m14a-{iter}")).unwrap(),
            short_tmp.path(),
        )
        .unwrap();
        let run_a = format!("run-m14a-{iter}");
        let sup = LocalRunSupervisor::new();
        // Spawn an independent process and register it as a descendant, then mutate its recorded start_time
        // to simulate PID reuse: both immediate stop (wait=0) and stop after tracker prune (wait=3.5s)
        // must NOT re-register the bare PID or signal the unrelated process (P1-13b).
        for wait_ms in [0u64, 3500] {
            let run_sub = format!("{run_a}-w{wait_ms}");
            let lay_sub = env_rt
                .prepare_run_layout(CliKind::Codex, &run_sub, None)
                .unwrap();
            let mut cmd_sub = Command::new("/bin/sleep");
            cmd_sub.arg("60");
            let main_sub = sup
                .spawn_supervised(
                    &run_sub,
                    format!("t-m14a-{iter}-{wait_ms}"),
                    cmd_sub,
                    Some(lay_sub),
                )
                .unwrap();

            let mut unrelated_reused = Command::new("/bin/sleep").arg("60").spawn().unwrap();
            let reused_pid = unrelated_reused.id();
            std::thread::sleep(Duration::from_millis(80));
            sup.register_descendant_pid(&run_sub, reused_pid).unwrap();
            assert!(sup
                .corrupt_recorded_start_time_for_test(&run_sub, reused_pid, "1:1")
                .unwrap());
            if wait_ms > 0 {
                std::thread::sleep(Duration::from_millis(wait_ms));
            }

            let out_sub = sup.stop_run(&run_sub).unwrap();
            assert!(out_sub.is_confirmed());
            assert!(!is_pid_alive(main_sub));
            let alive = is_pid_alive(reused_pid);
            let _ = unrelated_reused.kill();
            let _ = unrelated_reused.wait();
            assert!(
                alive,
                "M-14 iter {iter} wait={wait_ms}: reused PID with mismatched start_time MUST survive"
            );
            sup.cleanup_run_home(&env_rt, &run_sub).unwrap();
        }

        // Part B: Exited child's session/group ID reused by unrelated session (injected) -> unrelated session survives.
        let run_b = format!("run-m14b-{iter}");
        let lay_b = env_rt
            .prepare_run_layout(CliKind::Codex, &run_b, None)
            .unwrap();
        let child_pid_file = ws.path().join("short_leader.pid");
        // Exceed TRACKER_FALLBACK_INTERVAL (3000ms) so fallback scan always observes the
        // child session even if kqueue NOTE_FORK attaches after python forks `/bin/sleep`.
        let leader_sleep = "3.5";
        let py_b = format!(
            concat!(
                "import os, subprocess, time\n",
                "p = subprocess.Popen(['/bin/sleep', {:?}], start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n",
                "open({:?}, 'w').write(str(p.pid))\n",
                "p.wait()\n",
                "time.sleep(60)\n"
            ),
            leader_sleep,
            child_pid_file.to_string_lossy()
        );
        let mut cmd_b = Command::new("python3");
        cmd_b.args(["-c", &py_b]);
        sup.spawn_supervised(&run_b, format!("t-m14b-{iter}"), cmd_b, Some(lay_b))
            .unwrap();
        let leader_pid = wait_for_pid_file(&child_pid_file);
        assert!(
            wait_until_group_or_session_recorded(
                &sup,
                &run_b,
                leader_pid as i32,
                Duration::from_secs(6)
            ),
            "M-14 iter {iter}: expected leader_pid {leader_pid} recorded in pgids/sids"
        );

        // Wait for child leader to exit so session/pgid becomes dead & pruned.
        assert!(wait_for_pid_exit(leader_pid, Duration::from_secs(6)));
        // Force a scan cycle or wait briefly; also test injecting an unrelated process with reused pgid/sid.
        let mut unrel_sess = Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let unrel_pid = unrel_sess.id();
        // Wait for fallback/stop scan to prune dead session first, then inject reused session ID.
        std::thread::sleep(Duration::from_millis(3200));
        let (pgids_after, sids_after) = sup.recorded_pgids_and_sids_for_test(&run_b).unwrap();
        assert!(
            !pgids_after.contains(&(leader_pid as i32))
                && !sids_after.contains(&(leader_pid as i32)),
            "M-14 iter {iter}: dead pgid/sid {leader_pid} must be immediately removed"
        );
        sup.set_test_pgid_sid_override(&run_b, unrel_pid, leader_pid as i32, leader_pid as i32)
            .unwrap();

        let out_b = sup.stop_run(&run_b).unwrap();
        assert!(out_b.is_confirmed());
        assert!(
            is_pid_alive(unrel_pid),
            "M-14 iter {iter}: unrelated session reusing dead pgid/sid {leader_pid} MUST survive"
        );
        let _ = unrel_sess.kill();
        let _ = unrel_sess.wait();
        sup.cleanup_run_home(&env_rt, &run_b).unwrap();

        // Part C: Shared OS process group (adopted root in peer's pgid G): per-PID signaling
        // kills ONLY `run_root`, whereas blind `killpg(G)` would kill older peer `unrel_peer`.
        {
            use rj_run_supervisor::process::SupervisedProcess;
            use std::os::unix::process::CommandExt;

            let mut unrel_cmd = Command::new("/bin/sleep");
            unrel_cmd.arg("60");
            unrel_cmd.process_group(0);
            let mut unrel_peer = unrel_cmd.spawn().unwrap();
            let shared_pgid = unrel_peer.id() as libc::pid_t;
            std::thread::sleep(Duration::from_millis(40));

            let mut root_cmd = Command::new("/bin/sleep");
            root_cmd.arg("60");
            root_cmd.process_group(shared_pgid);
            let root_child = root_cmd.spawn().unwrap();
            let root_pid = root_child.id();

            let mut adopted = SupervisedProcess::adopt(root_child).unwrap();
            let res = adopted.stop_and_reap(&[], Duration::from_millis(200));
            assert!(
                !matches!(
                    res,
                    rj_run_supervisor::process::ProcessStopResult::OutcomeUnknown { .. }
                ),
                "M-14 Part C iter {iter}: unexpected OutcomeUnknown: {res:?}"
            );
            assert!(!is_pid_alive(root_pid));
            let peer_alive = is_pid_alive(unrel_peer.id());
            let _ = unrel_peer.kill();
            let _ = unrel_peer.wait();
            assert!(
                peer_alive,
                "M-14 Part C iter {iter}: older peer in shared pgid {shared_pgid} MUST NOT be killed by killpg"
            );
        }
    }
}

/// M-15: Enumeration failure, member status unreadable, signal failure (EPERM, not ESRCH),
/// and ledger descendant retained across failure then confirmed on retry (>=5 samples each).
#[cfg(unix)]
#[test]
fn m15_enum_fail_unreadable_status_eperm_and_ledger_retry() {
    let _proc_guard = lock_process_test();
    #[derive(Clone, Copy)]
    enum FaultMode {
        EnumFail,
        StatusUnreadable,
        SignalEperm,
    }
    for mode in [
        FaultMode::EnumFail,
        FaultMode::StatusUnreadable,
        FaultMode::SignalEperm,
    ] {
        for iter in 0..5 {
            let ws = TempDir::new().unwrap();
            let short_tmp = TempDir::new().unwrap();
            let env_rt = LocalEnvRuntime::new(
                AccountRuntimePaths::new(ws.path(), format!("acct-m15-{iter}")).unwrap(),
                short_tmp.path(),
            )
            .unwrap();
            let run_id = format!("run-m15-{iter}");
            let layout = env_rt
                .prepare_run_layout(CliKind::Codex, &run_id, None)
                .unwrap();
            let gc_pid_file = ws.path().join("gc_m15.pid");
            let py = format!(
                concat!(
                    "import os, subprocess, time\n",
                    "p = subprocess.Popen(['/bin/sleep', '60'], cwd='/', start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n",
                    "open({:?}, 'w').write(str(p.pid))\n",
                    "time.sleep(60)\n"
                ),
                gc_pid_file.to_string_lossy()
            );

            let sup = LocalRunSupervisor::new();
            let mut cmd = Command::new("python3");
            cmd.args(["-c", &py]);
            sup.spawn_supervised(&run_id, format!("t-m15-{iter}"), cmd, Some(layout.clone()))
                .unwrap();
            let gc_pid = wait_for_pid_file(&gc_pid_file);
            assert!(
                wait_until_descendant_tracked(&sup, &run_id, gc_pid, Duration::from_secs(4)),
                "M-15 iter {iter}: expected gc_pid {gc_pid} tracked"
            );

            match mode {
                FaultMode::EnumFail => sup.set_simulate_enumeration_failure(&run_id, true).unwrap(),
                FaultMode::StatusUnreadable => sup
                    .set_simulate_member_status_unreadable(&run_id, true)
                    .unwrap(),
                FaultMode::SignalEperm => sup.set_simulate_signal_eperm(&run_id, true).unwrap(),
            }

            let first = sup.stop_run(&run_id).unwrap();
            assert_eq!(
                first,
                StopOutcome::OutcomeUnknown,
                "M-15: fault must yield OutcomeUnknown"
            );
            assert!(
                sup.is_write_lock_held(&run_id),
                "M-15: write lock must be held"
            );
            assert!(layout.run_home.exists(), "M-15: Home must remain");
            assert!(
                matches!(
                    sup.cleanup_run_home(&env_rt, &run_id).unwrap_err(),
                    SupervisorError::OutcomeUnknown(_)
                ),
                "M-15: cleanup must be refused"
            );
            assert!(
                sup.tracked_descendants_for_run(&run_id)
                    .unwrap()
                    .contains(&gc_pid),
                "M-15: ledger must retain descendant across failure"
            );

            match mode {
                FaultMode::EnumFail => sup
                    .set_simulate_enumeration_failure(&run_id, false)
                    .unwrap(),
                FaultMode::StatusUnreadable => sup
                    .set_simulate_member_status_unreadable(&run_id, false)
                    .unwrap(),
                FaultMode::SignalEperm => sup.set_simulate_signal_eperm(&run_id, false).unwrap(),
            }

            let retry = sup.stop_run(&run_id).unwrap();
            assert!(
                retry.is_confirmed(),
                "M-15: retry after clearing fault must confirm, got {retry:?}"
            );
            assert!(
                !is_pid_alive(gc_pid),
                "M-15: retained descendant must be killed on retry"
            );
            assert!(!sup.is_write_lock_held(&run_id));
            sup.cleanup_run_home(&env_rt, &run_id).unwrap();
        }
    }
}

/// M-16: Manual release in `OutcomeUnknown` (with audit, outcome remains
/// `OutcomeUnknownManuallyReleased`), and lock/state retention across app restart (>=5 samples).
#[cfg(unix)]
#[test]
fn m16_manual_release_audit_and_restart_retention() {
    let _proc_guard = lock_process_test();
    for iter in 0..5 {
        let ws = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();
        let journal_dir = ws.path().join("journal_store");
        let store = Arc::new(SqliteFileJournalStore::open(&journal_dir).unwrap());
        let env_rt = LocalEnvRuntime::new(
            AccountRuntimePaths::new(ws.path(), format!("acct-m16-{iter}")).unwrap(),
            short_tmp.path(),
        )
        .unwrap();

        let run_rel = format!("run-m16-rel-{iter}");
        let task_rel = format!("task-m16-rel-{iter}");
        let run_keep = format!("run-m16-keep-{iter}");
        let task_keep = format!("task-m16-keep-{iter}");

        let (pid1, pid2) = {
            let sup1 = LocalRunSupervisor::with_journal(store.clone()).unwrap();
            let lay_rel = env_rt
                .prepare_run_layout(CliKind::Codex, &run_rel, None)
                .unwrap();
            let mut cmd1 = Command::new("/bin/sleep");
            cmd1.arg("30");
            let p1 = sup1
                .spawn_supervised_with_resource(
                    &run_rel,
                    &task_rel,
                    format!("repo:rel-{iter}"),
                    cmd1,
                    Some(lay_rel),
                )
                .unwrap();
            sup1.set_simulate_enumeration_failure(&run_rel, true)
                .unwrap();
            assert_eq!(
                sup1.stop_run(&run_rel).unwrap(),
                StopOutcome::OutcomeUnknown
            );
            assert!(sup1.is_write_lock_held(&run_rel));

            // Empty evidence must be rejected.
            assert!(sup1
                .manual_release_write_lock(
                    &run_rel,
                    ManualReleaseEvidence {
                        displayed_processes: vec![],
                        displayed_failure_reasons: vec![],
                        operator_note: None,
                    },
                )
                .is_err());

            // Manual release with displayed failure reason & process succeeds, leaves audit, keeps OutcomeUnknownManuallyReleased.
            let rel_out = sup1
                .manual_release_write_lock(
                    &run_rel,
                    ManualReleaseEvidence {
                        displayed_processes: vec![DisplayedProcess {
                            pid: 12345,
                            start_time: None,
                            program: Some("/bin/sleep".into()),
                            reason: "enumeration failed".into(),
                        }],
                        displayed_failure_reasons: vec![
                            "simulated process enumeration failure".into()
                        ],
                        operator_note: Some("verified manually".into()),
                    },
                )
                .unwrap();
            assert_eq!(rel_out, StopOutcome::OutcomeUnknownManuallyReleased);
            assert!(!rel_out.is_confirmed());
            assert!(!sup1.is_write_lock_held(&run_rel));

            // Do NOT re-call stop_run on run_rel yet; restart assertions verify ManuallyReleased survives.
            let lay_keep = env_rt
                .prepare_run_layout(CliKind::Codex, &run_keep, None)
                .unwrap();
            let mut cmd2 = Command::new("/bin/sleep");
            cmd2.arg("30");
            let p2 = sup1
                .spawn_supervised_with_resource(
                    &run_keep,
                    &task_keep,
                    format!("repo:keep-{iter}"),
                    cmd2,
                    Some(lay_keep),
                )
                .unwrap();
            sup1.set_simulate_enumeration_failure(&run_keep, true)
                .unwrap();
            assert_eq!(
                sup1.stop_run(&run_keep).unwrap(),
                StopOutcome::OutcomeUnknown
            );
            assert!(sup1.is_write_lock_held(&run_keep));
            (p1, p2)
        };

        // Simulate app restart with fresh journal & supervisor instance.
        let store2 = Arc::new(SqliteFileJournalStore::open(&journal_dir).unwrap());
        let sup2 = LocalRunSupervisor::with_journal(store2.clone()).unwrap();

        assert!(!sup2.is_write_lock_held(&run_rel));
        assert_eq!(
            sup2.stop_outcome(&run_rel),
            Some(StopOutcome::OutcomeUnknownManuallyReleased),
            "M-16: manually released outcome must NOT become confirmed after restart"
        );
        let entries = store2.read_task_journal(&task_rel).unwrap();
        assert!(
            entries
                .iter()
                .any(|e| e.kind == "manual_write_lock_released"),
            "M-16: manual release audit entry must exist in journal"
        );
        assert!(store2.verify_file_journal(&task_rel).unwrap().valid);

        // Unreleased run STILL holds write lock after restart!
        assert!(
            sup2.is_write_lock_held(&run_keep),
            "M-16: unreleased write lock must survive restart"
        );
        assert_eq!(
            sup2.stop_outcome(&run_keep),
            Some(StopOutcome::OutcomeUnknown)
        );
        assert!(
            !store2
                .list_write_locks_for_task(&task_keep)
                .unwrap()
                .is_empty(),
            "M-16: journal write_locks table must still hold lock after restart"
        );
        kill_and_wait_pid(pid1);
        kill_and_wait_pid(pid2);
    }
}

/// M-17: Duplicate `run_id` prepare rejected; two `run_id`s sharing first 12 chars get
/// distinct random dirs; pre-start write lock failure prevents process spawn (>=5 samples).
#[cfg(unix)]
#[test]
fn m17_duplicate_run_id_same_prefix_and_prestart_lock_failure() {
    let _proc_guard = lock_process_test();
    for iter in 0..5 {
        let ws = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();
        let env_rt = LocalEnvRuntime::new(
            AccountRuntimePaths::new(ws.path(), format!("acct-m17-{iter}")).unwrap(),
            short_tmp.path(),
        )
        .unwrap();

        // 1. Duplicate run_id prepare must be rejected.
        let dup_id = format!("run-dup-m17-{iter}");
        let _l1 = env_rt
            .prepare_run_layout(CliKind::Codex, &dup_id, None)
            .unwrap();
        let err = env_rt
            .prepare_run_layout(CliKind::Codex, &dup_id, None)
            .unwrap_err();
        assert!(
            matches!(err, rj_env_runtime::EnvRuntimeError::DuplicateRunId(_)),
            "M-17: duplicate run_id prepare must fail, got {err:?}"
        );

        // 2. Two run_ids with identical first 12 chars get distinct dirs with random component.
        let id_a = format!("sameprefix12_alpha_{iter}");
        let id_b = format!("sameprefix12_beta_{iter}");
        let lay_a = env_rt
            .prepare_run_layout(CliKind::Codex, &id_a, None)
            .unwrap();
        let lay_b = env_rt
            .prepare_run_layout(CliKind::Codex, &id_b, None)
            .unwrap();
        assert_ne!(lay_a.run_dir, lay_b.run_dir);
        assert_ne!(lay_a.run_home, lay_b.run_home);
        assert_ne!(lay_a.run_tmp_root, lay_b.run_tmp_root);
        assert_ne!(lay_a.short_run_id, lay_b.short_run_id);

        // 3. Pre-start write lock failure prevents spawning.
        let store = Arc::new(SqliteFileJournalStore::open(ws.path().join("j")).unwrap());
        let sup = LocalRunSupervisor::with_journal(store).unwrap();
        let shared_res = format!("repo:shared-m17-{iter}");

        let mut cmd_holder = Command::new("/bin/sleep");
        cmd_holder.arg("30");
        sup.spawn_supervised_with_resource(
            format!("run-hold-{iter}"),
            format!("task-hold-{iter}"),
            &shared_res,
            cmd_holder,
            None,
        )
        .unwrap();
        sup.set_simulate_enumeration_failure(&format!("run-hold-{iter}"), true)
            .unwrap();
        assert_eq!(
            sup.stop_run(&format!("run-hold-{iter}")).unwrap(),
            StopOutcome::OutcomeUnknown
        );

        let spawned_flag = ws.path().join("should_not_exist.flag");
        let mut cmd_blocked = Command::new("/bin/sh");
        cmd_blocked.args([
            "-c",
            &format!("touch '{}' && sleep 10", spawned_flag.display()),
        ]);
        let lock_err = sup
            .spawn_supervised_with_resource(
                format!("run-blocked-{iter}"),
                format!("task-blocked-{iter}"),
                &shared_res,
                cmd_blocked,
                None,
            )
            .unwrap_err();
        assert!(matches!(lock_err, SupervisorError::WriteLockConflict(_)));
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            !spawned_flag.exists(),
            "M-17: blocked process must NOT spawn when write lock fails"
        );

        sup.set_simulate_enumeration_failure(&format!("run-hold-{iter}"), false)
            .unwrap();
        let _ = sup.stop_run(&format!("run-hold-{iter}"));
    }
}

/// M-18a: After stop, user-kept marked process still uses Home -> cleanup deferred, process
/// survives, stop outcome stays confirmed; after exit -> cleanup completes (>=5 samples).
/// Also verifies deferral condition 2 (OS delete error after brief backoff).
#[cfg(unix)]
#[test]
fn m18a_cleanup_deferred_when_kept_marked_alive_then_completes() {
    let _proc_guard = lock_process_test();
    let td = TempDir::new().unwrap();
    let detach_c = td.path().join("m18a_detach.c");
    let detach_bin = td.path().join("m18a_detach");
    fs::write(
        &detach_c,
        r#"
#include <stdio.h>
#include <unistd.h>
extern char **environ;
int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *pid_file = argv[1];
    const char *py_bin = argv[2];
    const char *open_file = argv[3];
    pid_t p1 = fork();
    if (p1 > 0) { sleep(30); return 0; }
    setsid();
    pid_t p2 = fork();
    if (p2 > 0) _exit(0);
    FILE *f = fopen(pid_file, "w");
    if (f) { fprintf(f, "%d", (int)getpid()); fclose(f); }
    char *cargv[] = {(char *)py_bin, "-c", "import sys,time; f=open(sys.argv[1],'r'); time.sleep(30)", (char *)open_file, NULL};
    execve(py_bin, cargv, environ);
    _exit(5);
}
"#,
    )
    .unwrap();
    assert!(Command::new("clang")
        .arg(&detach_c)
        .arg("-o")
        .arg(&detach_bin)
        .status()
        .unwrap()
        .success());
    let py_bin = Command::new("which")
        .arg("python3")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap();

    let mut valid_samples = 0usize;
    let mut attempts = 0usize;
    while valid_samples < 5 && attempts < 30 {
        let iter = attempts;
        attempts += 1;
        let ws = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();
        let env_rt = LocalEnvRuntime::new(
            AccountRuntimePaths::new(ws.path(), format!("acct-m18a-{iter}")).unwrap(),
            short_tmp.path(),
        )
        .unwrap();
        let run_id = format!("run-m18a-{iter}");
        let layout = env_rt
            .prepare_run_layout(CliKind::Codex, &run_id, None)
            .unwrap();
        let home_file = layout.run_home.join("held.txt");
        fs::write(&home_file, "in-use").unwrap();
        let pid_file = ws.path().join("m18a.pid");

        let sup = LocalRunSupervisor::new();
        let mut cmd = Command::new(&detach_bin);
        cmd.arg(&pid_file).arg(&py_bin).arg(&home_file);
        sup.spawn_supervised(&run_id, format!("t-m18a-{iter}"), cmd, Some(layout.clone()))
            .unwrap();
        let kept_pid = wait_for_pid_file(&pid_file);
        std::thread::sleep(Duration::from_millis(80));
        if !has_unobserved_detach_premise(&sup, &run_id, kept_pid) {
            let _ = sup.stop_run(&run_id);
            kill_and_wait_pid(kept_pid);
            continue;
        }
        valid_samples += 1;

        let outcome = sup.stop_run(&run_id).unwrap();
        assert!(outcome.is_confirmed());
        let listed = sup.list_marked_only_processes(&run_id).unwrap();
        let item = listed
            .iter()
            .find(|m| m.pid == kept_pid)
            .expect("M-18a: kept_pid listed");
        sup.keep_marked_process(&run_id, item.pid, &item.start_time)
            .unwrap();

        let status1 = sup.cleanup_run_home_checked(&env_rt, &run_id).unwrap();
        assert!(
            matches!(status1, HomeCleanupStatus::Deferred { .. }),
            "M-18a: cleanup must defer while kept marked process is alive"
        );
        assert!(layout.run_home.exists());
        assert!(is_pid_alive(kept_pid));
        assert!(
            sup.stop_outcome(&run_id).unwrap().is_confirmed(),
            "M-18a: deferral must not alter stop_outcome"
        );

        // Once kept process exits, cleanup completes.
        kill_and_wait_pid(kept_pid);
        let status2 = sup.cleanup_run_home_checked(&env_rt, &run_id).unwrap();
        assert_eq!(status2, HomeCleanupStatus::Cleaned);
        assert!(!layout.run_home.exists());
    }
    assert!(valid_samples >= 5);

    // Deferral condition 2: OS delete error (make run_dir read-only) defers instead of panicking or altering stop_outcome.
    {
        use std::os::unix::fs::PermissionsExt;
        let ws = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();
        let env_rt = LocalEnvRuntime::new(
            AccountRuntimePaths::new(ws.path(), "acct-m18a-ioerr").unwrap(),
            short_tmp.path(),
        )
        .unwrap();
        let run_id = "run-m18a-ioerr";
        let layout = env_rt
            .prepare_run_layout(CliKind::Codex, run_id, None)
            .unwrap();
        let sup = LocalRunSupervisor::new();
        let mut cmd = Command::new("/bin/sleep");
        cmd.arg("10");
        sup.spawn_supervised(run_id, "t-ioerr", cmd, Some(layout.clone()))
            .unwrap();
        assert!(sup.stop_run(run_id).unwrap().is_confirmed());

        // Prevent deletion of run_dir/sub by removing write permission on run_dir (if not root).
        if unsafe { libc::geteuid() } != 0 {
            fs::set_permissions(&layout.run_dir, fs::Permissions::from_mode(0o555)).unwrap();
            let res = sup.cleanup_run_home_checked(&env_rt, run_id).unwrap();
            assert!(matches!(res, HomeCleanupStatus::Deferred { .. }));
            assert!(layout.run_home.exists());
            assert!(sup.stop_outcome(run_id).unwrap().is_confirmed());
            fs::set_permissions(&layout.run_dir, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(
                sup.cleanup_run_home_checked(&env_rt, run_id).unwrap(),
                HomeCleanupStatus::Cleaned
            );
        }
    }
}

/// M-18b: Prewarm descendant has kinship evidence, kill signal injected with EPERM ->
/// `OutcomeUnknown`, lock held, prewarm dir NOT deleted; after clearing injection,
/// retry by main `run_id` confirms stop and deletes prewarm dir (P2-44, >=5 samples).
#[cfg(unix)]
#[test]
fn m18b_prewarm_eperm_retains_dir_and_lock_and_retries_by_main_run_id() {
    let _proc_guard = lock_process_test();
    for iter in 0..5 {
        let ws = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();
        let store = Arc::new(SqliteFileJournalStore::open(ws.path().join("journal")).unwrap());
        let env_rt = LocalEnvRuntime::new(
            AccountRuntimePaths::new(ws.path(), format!("acct-m18b-{iter}")).unwrap(),
            short_tmp.path(),
        )
        .unwrap();
        let main_run_id = format!("run-m18b-{iter}");
        let main_task_id = format!("task-m18b-{iter}");
        let layout = env_rt
            .prepare_run_layout(CliKind::Codex, &main_run_id, None)
            .unwrap();
        let prewarm_home = layout.run_home.join(".codex-prewarm");
        fs::create_dir_all(&prewarm_home).unwrap();
        let gc_pid_file = ws.path().join("prewarm_gc.pid");

        let py = format!(
            concat!(
                "import os, subprocess, time\n",
                "p = subprocess.Popen(['/bin/sleep', '60'], cwd='/', start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n",
                "open({:?}, 'w').write(str(p.pid))\n",
                "time.sleep(60)\n"
            ),
            gc_pid_file.to_string_lossy()
        );
        let sup = LocalRunSupervisor::with_journal(store.clone()).unwrap();
        let mut cmd = Command::new("python3");
        cmd.args(["-c", &py]).env("CODEX_HOME", &prewarm_home);

        sup.spawn_prewarm(
            &main_run_id,
            &main_task_id,
            Some(&format!("repo:m18b-{iter}")),
            cmd,
            prewarm_home.clone(),
            Some(layout.clone()),
        )
        .unwrap();

        let gc_pid = wait_for_pid_file(&gc_pid_file);
        assert!(
            wait_until_descendant_tracked(&sup, &main_run_id, gc_pid, Duration::from_secs(4)),
            "M-18b iter {iter}: expected gc_pid {gc_pid} tracked"
        );

        // Inject EPERM on stop -> OutcomeUnknown, lock held, prewarm_home NOT deleted.
        sup.set_simulate_signal_eperm(&main_run_id, true).unwrap();
        let first = sup.stop_run(&main_run_id).unwrap();
        assert_eq!(first, StopOutcome::OutcomeUnknown);
        assert!(sup.is_write_lock_held(&main_run_id));
        assert!(
            prewarm_home.exists(),
            "M-18b: prewarm_home MUST NOT be deleted when OutcomeUnknown"
        );
        assert!(is_pid_alive(gc_pid));
        assert!(matches!(
            sup.cleanup_run_home(&env_rt, &main_run_id).unwrap_err(),
            SupervisorError::OutcomeUnknown(_)
        ));

        // Clear EPERM and retry by MAIN run_id -> confirmed stop, prewarm_home cleaned.
        sup.set_simulate_signal_eperm(&main_run_id, false).unwrap();
        let retry = sup.stop_run(&main_run_id).unwrap();
        assert!(
            retry.is_confirmed(),
            "M-18b: retry by main run_id must confirm, got {retry:?}"
        );
        assert!(!is_pid_alive(gc_pid));
        assert!(!sup.is_write_lock_held(&main_run_id));
        sup.cleanup_run_home(&env_rt, &main_run_id).unwrap();
        assert!(!prewarm_home.exists());
    }
}

/// M-19: Windows Job Object kills grandchild, reaps parent, queries ActiveProcesses == 0,
/// rejects breakaway, and treats Job query failure as OutcomeUnknown.
#[cfg(windows)]
#[test]
fn m19_windows_job_object_active_processes_and_breakaway() {
    let _proc_guard = lock_process_test();
    for iter in 0..5 {
        let ws = TempDir::new().unwrap();
        let pid_file = ws.path().join("grandchild.pid");
        let sup = LocalRunSupervisor::new();
        let run_id = format!("run-m19-{iter}");

        let ps_cmd = format!(
            "$p = Start-Process -FilePath 'ping' -ArgumentList '-n','30','127.0.0.1' -PassThru -WindowStyle Hidden; \
             Set-Content -Path '{}' -Value $p.Id; \
             Start-Sleep -Seconds 30",
            pid_file.display()
        );
        let mut cmd = Command::new("powershell");
        cmd.args(["-NoProfile", "-Command", &ps_cmd]);
        let parent_pid = sup
            .spawn_supervised(&run_id, format!("t-m19-{iter}"), cmd, None)
            .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let gc_pid: u32 = loop {
            if let Ok(c) = fs::read_to_string(&pid_file) {
                if let Ok(p) = c.trim().parse::<u32>() {
                    break p;
                }
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(100));
        };

        // Test Job query failure -> OutcomeUnknown.
        sup.set_simulate_job_query_failure(&run_id, true).unwrap();
        assert_eq!(sup.stop_run(&run_id).unwrap(), StopOutcome::OutcomeUnknown);
        assert!(sup.is_write_lock_held(&run_id));

        // Clear query failure -> retry confirms stop and ActiveProcesses == 0.
        sup.set_simulate_job_query_failure(&run_id, false).unwrap();
        let outcome = sup.stop_run(&run_id).unwrap();
        assert!(outcome.is_confirmed());
        assert!(sup.is_reaped(&run_id));
        assert!(!is_pid_alive(parent_pid));
        assert!(!is_pid_alive(gc_pid));

        // Directly test CreateProcessA (flags=0 control vs CREATE_BREAKAWAY_FROM_JOB) via PowerShell `-File` + P/Invoke.
        let run_brk = format!("run-m19-brk-{iter}");
        let brk_out = ws.path().join("brk_result.txt");
        let brk_ps1 = ws.path().join(format!("brk_{iter}.ps1"));
        let ps_script = format!(
            r#"$ErrorActionPreference = 'Stop'
try {{
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class Brk {{
    [StructLayout(LayoutKind.Sequential)]
    public struct SI {{
        public int cb;
        public IntPtr a, b, c;
        public int d, e, f, g, h, i, j, k;
        public short l, m;
        public IntPtr n, o, p, q;
    }}
    [StructLayout(LayoutKind.Sequential)]
    public struct PI {{
        public IntPtr hp, ht;
        public int pid, tid;
    }}
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CreateProcessA(
        IntPtr app, string cmd, IntPtr pa, IntPtr ta, bool inh,
        uint fl, IntPtr env, IntPtr dir, ref SI si, out PI pi);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr hObject);
    public static string TryCreate(IntPtr app, string cmd, uint fl, IntPtr dir) {{
        SI si = new SI();
        si.cb = Marshal.SizeOf(typeof(SI));
        PI pi;
        bool ok = CreateProcessA(
            app, cmd, IntPtr.Zero, IntPtr.Zero, false,
            fl, IntPtr.Zero, dir, ref si, out pi);
        if (!ok) {{
            int err = Marshal.GetLastWin32Error();
            return "DENIED:" + err;
        }}
        CloseHandle(pi.hp);
        CloseHandle(pi.ht);
        return "CREATED:" + pi.pid;
    }}
}}
'@
    $ctrl = [Brk]::TryCreate([IntPtr]::Zero, 'cmd.exe /c exit 0', [uint32]0, [IntPtr]::Zero)
    $brk = [Brk]::TryCreate([IntPtr]::Zero, 'cmd.exe /c exit 0', [uint32]0x01000000, [IntPtr]::Zero)
    if ($brk -like 'CREATED:*') {{
        $brk = 'BREAKAWAY_ALLOWED'
    }}
    Set-Content -Path '{0}' -Value @("CONTROL=$ctrl", "BREAKAWAY=$brk")
}} catch {{
    Set-Content -Path '{0}' -Value ("ERR:" + $_.Exception.Message)
}}
"#,
            brk_out.display().to_string().replace('\'', "''")
        );
        fs::write(&brk_ps1, ps_script).unwrap();
        let mut cmd_brk = Command::new("powershell");
        cmd_brk.args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &brk_ps1.to_string_lossy(),
        ]);
        sup.spawn_supervised(&run_brk, format!("t-brk-{iter}"), cmd_brk, None)
            .unwrap();
        let _ = sup.wait_run(&run_brk);
        assert!(sup.stop_run(&run_brk).unwrap().is_confirmed());
        let brk_text = fs::read_to_string(&brk_out).unwrap_or_default();
        let mut ctrl_val = "";
        let mut brk_val = "";
        for line in brk_text.lines() {
            let trimmed = line.trim();
            if let Some(v) = trimmed.strip_prefix("CONTROL=") {
                ctrl_val = v;
            } else if let Some(v) = trimmed.strip_prefix("BREAKAWAY=") {
                brk_val = v;
            }
        }
        let _ = std::io::Write::write_all(
            &mut std::io::stderr(),
            format!(
                "M-19 iter={iter} control={ctrl_val:?} breakaway={brk_val:?} raw={brk_text:?}\n"
            )
            .as_bytes(),
        );
        let _ = std::io::Write::flush(&mut std::io::stderr());
        assert!(
            ctrl_val
                .strip_prefix("CREATED:")
                .and_then(|s| s.parse::<u32>().ok())
                .is_some_and(|pid| pid > 0),
            "M-19 iter={iter}: control CreateProcessA(flags=0) must succeed, got raw={brk_text:?}"
        );
        assert_eq!(
            brk_val, "DENIED:5",
            "M-19 iter={iter}: CreateProcessA(CREATE_BREAKAWAY_FROM_JOB) must fail with DENIED:5, got raw={brk_text:?}"
        );
    }
}

/// N-01: Instant double-fork `/bin/sleep` (0 ms intermediate, marker unreadable on system binary)
/// -> confirmed stop, `/bin/sleep` survives, NOT listed in marked-only processes, fixture reaps (>=5 valid samples).
#[cfg(unix)]
#[test]
fn n01_instant_double_fork_unreadable_marker_survives_and_unlisted() {
    let _proc_guard = lock_process_test();
    let td = TempDir::new().unwrap();
    let c_src = td.path().join("n01_detach.c");
    let c_bin = td.path().join("n01_detach");
    fs::write(
        &c_src,
        r#"
#include <stdio.h>
#include <unistd.h>
extern char **environ;
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *pid_file = argv[1];
    pid_t p1 = fork();
    if (p1 > 0) { sleep(60); return 0; }
    setsid();
    pid_t p2 = fork();
    if (p2 > 0) _exit(0);
    chdir("/");
    FILE *f = fopen(pid_file, "w");
    if (f) { fprintf(f, "%d", (int)getpid()); fclose(f); }
    char *cargv[] = {"/bin/sleep", "60", NULL};
    char *cenv[] = {NULL};
    execve("/bin/sleep", cargv, cenv);
    _exit(5);
}
"#,
    )
    .unwrap();
    assert!(Command::new("clang")
        .arg(&c_src)
        .arg("-o")
        .arg(&c_bin)
        .status()
        .unwrap()
        .success());

    let mut valid_samples = 0usize;
    let mut void_samples = 0usize;
    let mut attempts = 0usize;
    while valid_samples < 5 && attempts < 30 {
        let iter = attempts;
        attempts += 1;
        let ws = TempDir::new().unwrap();
        let short_tmp = TempDir::new().unwrap();
        let env_rt = LocalEnvRuntime::new(
            AccountRuntimePaths::new(ws.path(), format!("acct-n01-{iter}")).unwrap(),
            short_tmp.path(),
        )
        .unwrap();
        let run_id = format!("run-n01-{iter}");
        let layout = env_rt
            .prepare_run_layout(CliKind::Codex, &run_id, None)
            .unwrap();
        let pid_file = ws.path().join("n01.pid");

        let sup = LocalRunSupervisor::new();
        let mut cmd = Command::new(&c_bin);
        cmd.arg(&pid_file);
        sup.spawn_supervised(&run_id, format!("t-n01-{iter}"), cmd, Some(layout))
            .unwrap();
        let gc_pid = wait_for_pid_file(&pid_file);
        std::thread::sleep(Duration::from_millis(80));

        // Probe: premise requires instant detach before observation (not in ledger/pgids/sids, ppid == 1).
        if !has_unobserved_detach_premise(&sup, &run_id, gc_pid) {
            void_samples += 1;
            let _ = sup.stop_run(&run_id);
            kill_and_wait_pid(gc_pid);
            continue;
        }
        valid_samples += 1;

        let outcome = sup.stop_run(&run_id).unwrap();
        let listed = sup.list_marked_only_processes(&run_id).unwrap();
        let alive_after = is_pid_alive(gc_pid);
        kill_and_wait_pid(gc_pid);

        assert!(
            outcome.is_confirmed(),
            "N-01: expected confirmed stop, got {outcome:?}"
        );
        assert!(
            alive_after,
            "N-01: instant double-fork /bin/sleep is non-promise and survives"
        );
        assert!(
            !listed.iter().any(|m| m.pid == gc_pid),
            "N-01: unreadable-marker /bin/sleep must NOT be listed"
        );
        sup.cleanup_run_home(&env_rt, &run_id).unwrap();
    }
    assert!(
        valid_samples >= 5,
        "N-01: need >=5 valid samples, got {valid_samples} (voided={void_samples})"
    );
}

/// P1-12: Write lock ownership across coordinator, prewarm, same-task second Run, and
/// unknown external side effects (>=5 valid samples each for B, C, D).
#[cfg(unix)]
#[test]
fn p1_12_write_lock_ownership_b_c_d() {
    use rj_coordinator::{PersistentCoordinator, TaskState};
    let _proc_guard = lock_process_test();

    let mk_task = |c: &PersistentCoordinator, id: &str| {
        c.create_task(id, "p", "a", "x", "dev").unwrap();
        c.transition_task(id, TaskState::Ready, None).unwrap();
    };
    let sl = || {
        let mut c = Command::new("/bin/sleep");
        c.arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        c
    };

    // B (>=5): Coordinator acquires `repo:x` -> prewarm confirmed stop MUST NOT release `repo:x`
    // (whether spawn_prewarm receives None or Some("repo:x")) -> other task `t2` rejected while `t1` runs.
    for iter in 0..5 {
        let d = TempDir::new().unwrap();
        let st = Arc::new(SqliteFileJournalStore::open(d.path().join("j")).unwrap());
        let c = PersistentCoordinator::new(st.clone());
        mk_task(&c, "t1");
        mk_task(&c, "t2");
        let (_, run) = c.start_run("t1", "repo:x", None, false).unwrap();
        let s = LocalRunSupervisor::with_journal(st.clone()).unwrap();

        let mut pw_cmd = Command::new("/usr/bin/true");
        pw_cmd.stdin(Stdio::null());
        let rkey_opt = if iter % 2 == 0 { None } else { Some("repo:x") };
        s.spawn_prewarm(
            &run.run_id,
            "t1",
            rkey_opt,
            pw_cmd,
            d.path().join(format!("pw-{iter}")),
            None,
        )
        .unwrap();
        s.wait_run_timeout(&run.run_id, Duration::from_secs(3))
            .unwrap();
        let o = s.stop_run(&run.run_id).unwrap();
        assert!(o.is_confirmed());
        s.discard_confirmed_run(&run.run_id).unwrap();

        let locks_after_pw = st.list_all_write_locks().unwrap();
        assert!(
            locks_after_pw
                .iter()
                .any(|l| l.resource_key == "repo:x" && l.task_id == "t1"),
            "P1-12 B iter {iter}: prewarm confirmed stop MUST NOT release coordinator lock `repo:x`"
        );

        s.spawn_supervised_with_resource(&run.run_id, "t1", "repo:x", sl(), None)
            .unwrap();
        let other = c.start_run("t2", "repo:x", None, false);
        assert!(
            other.is_err(),
            "P1-12 B iter {iter}: other task MUST be rejected while t1 main CLI runs"
        );
        assert!(s.stop_run(&run.run_id).unwrap().is_confirmed());
        c.stop_task("t1", true, "done").unwrap();
    }

    // C (>=5): Run r1 in OutcomeUnknown holds `repo:x`; same-task r2 CANNOT start and cannot
    // overwrite r1's lock; other task `t2` is rejected; only after r1 retries & confirms stop can r2 start.
    for iter in 0..5 {
        let d = TempDir::new().unwrap();
        let st = Arc::new(SqliteFileJournalStore::open(d.path().join("j")).unwrap());
        let s = LocalRunSupervisor::with_journal(st.clone()).unwrap();
        s.spawn_supervised_with_resource("r1", "t1", "repo:x", sl(), None)
            .unwrap();
        s.set_simulate_enumeration_failure("r1", true).unwrap();
        let o1 = s
            .stop_run_with_grace("r1", Duration::from_millis(100))
            .unwrap();
        assert_eq!(o1, StopOutcome::OutcomeUnknown);

        let r2_err = s
            .spawn_supervised_with_resource("r2", "t1", "repo:x", sl(), None)
            .unwrap_err();
        assert!(
            matches!(r2_err, SupervisorError::WriteLockConflict(_)),
            "P1-12 C iter {iter}: r2 same-task MUST be rejected while r1 holds lock, got {r2_err:?}"
        );
        let t2_err = s
            .spawn_supervised_with_resource("r3", "t2", "repo:x", sl(), None)
            .unwrap_err();
        assert!(matches!(t2_err, SupervisorError::WriteLockConflict(_)));
        assert!(s.is_write_lock_held("r1"));

        // Retry r1 after clearing fault -> confirmed stop -> NOW r2 can start.
        s.set_simulate_enumeration_failure("r1", false).unwrap();
        assert!(s.stop_run("r1").unwrap().is_confirmed());
        assert!(!s.is_write_lock_held("r1"));

        s.spawn_supervised_with_resource("r2", "t1", "repo:x", sl(), None)
            .unwrap();
        assert!(s.stop_run("r2").unwrap().is_confirmed());
    }

    // D (>=5): Supervisor confirms process stop, coordinator records `OutcomeUnknown` for pending
    // external side effect -> coordinator's `repo:x` lock MUST remain held and reject `t2`.
    for iter in 0..5 {
        let d = TempDir::new().unwrap();
        let st = Arc::new(SqliteFileJournalStore::open(d.path().join("j")).unwrap());
        let c = PersistentCoordinator::new(st.clone());
        mk_task(&c, "t1");
        mk_task(&c, "t2");
        let (_, run) = c.start_run("t1", "repo:x", None, true).unwrap();
        let s = LocalRunSupervisor::with_journal(st.clone()).unwrap();
        s.spawn_supervised(&run.run_id, "t1", sl(), None).unwrap();
        let o = s.stop_run(&run.run_id).unwrap();
        assert!(o.is_confirmed());
        let t = c.stop_task("t1", false, "side effect unverified").unwrap();
        assert_eq!(t.state, "outcome_unknown");

        let locks = st.list_all_write_locks().unwrap();
        assert!(
            locks
                .iter()
                .any(|l| l.resource_key == "repo:x" && l.task_id == "t1"),
            "P1-12 D iter {iter}: coordinator lock `repo:x` MUST survive supervisor stop, got {locks:?}"
        );
        assert!(
            c.start_run("t2", "repo:x", None, false).is_err(),
            "P1-12 D iter {iter}: other task MUST be rejected while t1 holds `repo:x`"
        );
    }
}

/// P2-47 / P2-49 / P2-50: atomic manual release audit, keep_marked_process rejects unlisted PID,
/// and `with_journal` returns error when journal storage cannot be read.
#[cfg(unix)]
#[test]
fn p2_47_49_50_regression_checks() {
    let td = TempDir::new().unwrap();

    // P2-50: `with_journal` returns Err if persisted tables cannot be read.
    {
        let jdir = td.path().join("bad_journal");
        let st = Arc::new(SqliteFileJournalStore::open(&jdir).unwrap());
        let conn = rusqlite::Connection::open(jdir.join("state.db")).unwrap();
        conn.execute("DROP TABLE supervisor_run_states", [])
            .unwrap();
        drop(conn);
        assert!(
            LocalRunSupervisor::with_journal(st).is_err(),
            "P2-50: with_journal must fail on unreadable/corrupted state table"
        );
    }

    // P2-47: manual_release_write_lock rolls back lock release if audit file write fails.
    {
        let jdir = td.path().join("p247_j");
        let st = Arc::new(SqliteFileJournalStore::open(&jdir).unwrap());
        let sup = LocalRunSupervisor::with_journal(st.clone()).unwrap();
        let mut cmd = Command::new("/bin/sleep");
        cmd.arg("60");
        sup.spawn_supervised_with_resource("r-p247", "t-p247", "repo:p247", cmd, None)
            .unwrap();
        sup.set_simulate_enumeration_failure("r-p247", true)
            .unwrap();
        assert_eq!(
            sup.stop_run_with_grace("r-p247", Duration::from_millis(50))
                .unwrap(),
            StopOutcome::OutcomeUnknown
        );

        // Make `journal/t-p247.jsonl` a directory so audit JSONL append fails!
        let jfile = st.journal_file_path("t-p247").unwrap();
        fs::create_dir_all(&jfile).unwrap();
        let res = sup.manual_release_write_lock(
            "r-p247",
            ManualReleaseEvidence {
                displayed_processes: vec![],
                displayed_failure_reasons: vec!["enum fail".into()],
                operator_note: None,
            },
        );
        assert!(
            res.is_err(),
            "P2-47: manual_release_write_lock must fail when audit write fails"
        );
        assert!(
            !st.list_all_write_locks().unwrap().is_empty(),
            "P2-47: write lock MUST NOT be released when audit fails"
        );
        assert!(sup.is_write_lock_held("r-p247"));

        let _ = fs::remove_dir_all(&jfile);
        sup.set_simulate_enumeration_failure("r-p247", false)
            .unwrap();
        assert!(sup.stop_run("r-p247").unwrap().is_confirmed());
    }

    // P2-49: `keep_marked_process` rejects arbitrary unlisted PID.
    {
        let sup = LocalRunSupervisor::new();
        let mut cmd = Command::new("/bin/sleep");
        cmd.arg("60");
        sup.spawn_supervised("r-p249", "t-p249", cmd, None).unwrap();
        let err = sup
            .keep_marked_process("r-p249", 999999, "1:1")
            .unwrap_err();
        assert!(
            matches!(err, SupervisorError::InvalidState { .. }),
            "P2-49: keep_marked_process must reject unlisted PID, got {err:?}"
        );
        assert!(sup.stop_run("r-p249").unwrap().is_confirmed());
    }
}

/// P1-15 Probe I: after confirmed stop, task transitions to `WaitingUser` / `WaitingDependency` /
/// `Reviewing` and can resume/rework via coordinator `start_run` on the same resource (>=5 each).
/// Also verifies failed-spawn rollback and pre-spawn `running` persistence failure fail-closed.
#[cfg(unix)]
#[test]
fn p1_15_probe_i_resume_and_rework_after_confirmed_stop() {
    use rj_coordinator::{PersistentCoordinator, TaskState};
    let _proc_guard = lock_process_test();

    let sl = || {
        let mut c = Command::new("/bin/sleep");
        c.arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        c
    };
    let mk_task = |c: &PersistentCoordinator, id: &str| {
        c.create_task(id, "p", "a", "x", "dev").unwrap();
        c.transition_task(id, TaskState::Ready, None).unwrap();
    };

    for (label, via) in [
        ("waiting_user", TaskState::WaitingUser),
        ("waiting_dependency", TaskState::WaitingDependency),
        ("reviewing", TaskState::Reviewing),
    ] {
        for iter in 0..5 {
            let td = TempDir::new().unwrap();
            let st = Arc::new(SqliteFileJournalStore::open(td.path().join("journal")).unwrap());
            let coord = PersistentCoordinator::new(st.clone());
            mk_task(&coord, "t1");
            mk_task(&coord, "t2");

            let (_, r1) = coord.start_run("t1", "repo:x", None, false).unwrap();
            let sup = LocalRunSupervisor::with_journal(st.clone()).unwrap();
            sup.spawn_supervised_with_resource(&r1.run_id, "t1", "repo:x", sl(), None)
                .unwrap();

            // Even after transition, while r1 is running, another task cannot steal repo:x.
            coord.transition_task("t1", via, None).unwrap();
            let out = sup.stop_run(&r1.run_id).unwrap();
            assert!(
                out.is_confirmed(),
                "Probe I {label} {iter}: stop must confirm, got {out:?}"
            );

            // Same-task hand-over via coordinator start_run MUST succeed.
            let (_, r2) = coord
                .start_run("t1", "repo:x", None, false)
                .unwrap_or_else(|e| panic!("Probe I {label} {iter}: resume failed: {e}"));
            assert_ne!(r1.run_id, r2.run_id);

            let locks = st.list_all_write_locks().unwrap();
            assert_eq!(locks.len(), 1);
            assert_eq!(locks[0].resource_key, "repo:x");
            assert_eq!(locks[0].task_id, "t1");
            assert_eq!(locks[0].run_id.as_deref(), Some(r2.run_id.as_str()));

            // Other task MUST still be rejected.
            assert!(coord.start_run("t2", "repo:x", None, false).is_err());

            // Supervisor itself still must NOT hand over between different runs of same task.
            let sup_err = sup
                .spawn_supervised_with_resource("r-illegal", "t1", "repo:x", sl(), None)
                .unwrap_err();
            assert!(
                matches!(sup_err, SupervisorError::WriteLockConflict(_)),
                "supervisor must never hand over locks: {sup_err:?}"
            );

            sup.spawn_supervised_with_resource(&r2.run_id, "t1", "repo:x", sl(), None)
                .unwrap();
            assert!(sup.stop_run(&r2.run_id).unwrap().is_confirmed());
            coord.stop_task("t1", true, "done").unwrap();
            assert!(st.list_all_write_locks().unwrap().is_empty());
        }
    }

    // Never-started Run & failed-spawn Run must also allow coordinator hand-over;
    // persistence failure before spawn must fail-closed without spawning or leaking lock.
    {
        let td = TempDir::new().unwrap();
        let st = Arc::new(SqliteFileJournalStore::open(td.path().join("journal")).unwrap());
        let coord = PersistentCoordinator::new(st.clone());
        mk_task(&coord, "t1");

        // 1) Never spawned in supervisor -> hand-over allowed.
        let (_, r_never) = coord.start_run("t1", "repo:x", None, false).unwrap();
        coord
            .transition_task("t1", TaskState::WaitingUser, None)
            .unwrap();
        let (_, r_fail) = coord.start_run("t1", "repo:x", None, false).unwrap();
        assert_ne!(r_never.run_id, r_fail.run_id);

        // 2) Failed spawn rolls back `supervisor_run_states` to `terminated` -> hand-over allowed.
        let sup = LocalRunSupervisor::with_journal(st.clone()).unwrap();
        let bad_cmd = Command::new("/nonexistent/rj-missing-binary-p115");
        assert!(sup
            .spawn_supervised_with_resource(&r_fail.run_id, "t1", "repo:x", bad_cmd, None)
            .is_err());
        coord
            .transition_task("t1", TaskState::WaitingUser, None)
            .unwrap();
        let (_, r_after_fail) = coord.start_run("t1", "repo:x", None, false).unwrap();
        sup.spawn_supervised_with_resource(&r_after_fail.run_id, "t1", "repo:x", sl(), None)
            .unwrap();
        assert!(sup.stop_run(&r_after_fail.run_id).unwrap().is_confirmed());
        coord.stop_task("t1", true, "done").unwrap();
    }

    // Persistence failure before spawn must abort without spawning and release supervisor-acquired lock.
    {
        let td = TempDir::new().unwrap();
        let jdir = td.path().join("bad_state_tbl");
        let st = Arc::new(SqliteFileJournalStore::open(&jdir).unwrap());
        let sup = LocalRunSupervisor::with_journal(st.clone()).unwrap();
        let conn = rusqlite::Connection::open(jdir.join("state.db")).unwrap();
        conn.execute("DROP TABLE supervisor_run_states", [])
            .unwrap();
        drop(conn);

        let marker = td.path().join("should_not_spawn.txt");
        let mut cmd = Command::new("sh");
        cmd.args(["-c", &format!("touch '{}'; sleep 30", marker.display())]);
        let err = sup
            .spawn_supervised_with_resource("r-nopersist", "t-nopersist", "repo:np", cmd, None)
            .unwrap_err();
        assert!(matches!(err, SupervisorError::Journal(_)));
        assert!(
            !marker.exists(),
            "process MUST NOT spawn when persisting `running` fails"
        );
        assert!(
            st.list_all_write_locks().unwrap().is_empty(),
            "supervisor-acquired lock MUST be released when persisting `running` fails"
        );
    }
}

/// P1-15 Probe K: coordinator `start_run` MUST refuse resume for both same task and other task
/// while holder Run is: (1) running, (2) stop unconfirmed, (3) prewarm confirmed then main CLI
/// running, and (4) active `running` across app restart (>=5 samples each).
#[cfg(unix)]
#[test]
fn p1_15_probe_k_resume_refused_while_active_or_unconfirmed() {
    use rj_coordinator::{PersistentCoordinator, TaskState};
    let _proc_guard = lock_process_test();

    let sl = || {
        let mut c = Command::new("/bin/sleep");
        c.arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        c
    };
    let mk_task = |c: &PersistentCoordinator, id: &str| {
        c.create_task(id, "p", "a", "x", "dev").unwrap();
        c.transition_task(id, TaskState::Ready, None).unwrap();
    };

    for mode in [
        "running",
        "unconfirmed",
        "prewarm_then_running",
        "restart_running",
    ] {
        for iter in 0..5 {
            let td = TempDir::new().unwrap();
            let st = Arc::new(SqliteFileJournalStore::open(td.path().join("journal")).unwrap());
            let coord = PersistentCoordinator::new(st.clone());
            mk_task(&coord, "t1");
            mk_task(&coord, "t2");

            let (_, run) = coord.start_run("t1", "repo:x", None, false).unwrap();
            let r = run.run_id;
            let sup = LocalRunSupervisor::with_journal(st.clone()).unwrap();

            if mode == "prewarm_then_running" {
                sup.spawn_prewarm(
                    &r,
                    "t1",
                    Some("repo:x"),
                    Command::new("/usr/bin/true"),
                    td.path().join("pw"),
                    None,
                )
                .unwrap();
                sup.wait_run_timeout(&r, Duration::from_secs(3)).unwrap();
                assert!(sup.stop_run(&r).unwrap().is_confirmed());
                sup.discard_confirmed_run(&r).unwrap();
            }

            sup.spawn_supervised_with_resource(&r, "t1", "repo:x", sl(), None)
                .unwrap();

            if mode == "unconfirmed" {
                sup.set_simulate_enumeration_failure(&r, true).unwrap();
                assert!(sup.stop_run(&r).unwrap().is_unknown());
            }

            coord
                .transition_task("t1", TaskState::WaitingUser, None)
                .unwrap();

            if mode == "restart_running" {
                let s2 = LocalRunSupervisor::with_journal(st.clone()).unwrap();
                assert_eq!(s2.stop_run(&r).unwrap(), StopOutcome::OutcomeUnknown);
                assert!(s2.is_write_lock_held(&r));
            }

            assert!(
                coord.start_run("t1", "repo:x", None, false).is_err(),
                "Probe K ({mode} {iter}): same-task resume MUST be refused"
            );
            assert!(
                coord.start_run("t2", "repo:x", None, false).is_err(),
                "Probe K ({mode} {iter}): other-task start MUST be refused"
            );

            if mode == "restart_running" {
                let s2 = LocalRunSupervisor::with_journal(st.clone()).unwrap();
                let rel = s2
                    .manual_release_write_lock(
                        &r,
                        ManualReleaseEvidence {
                            displayed_processes: vec![],
                            displayed_failure_reasons: vec![s2
                                .stop_reason(&r)
                                .unwrap_or_else(|| "running before restart".into())],
                            operator_note: Some("verified manual release after restart".into()),
                        },
                    )
                    .unwrap();
                assert_eq!(rel, StopOutcome::OutcomeUnknownManuallyReleased);
                assert!(!s2.is_write_lock_held(&r));
                assert!(st.list_all_write_locks().unwrap().is_empty());
            }

            let _ = sup.set_simulate_enumeration_failure(&r, false);
            assert!(sup.stop_run(&r).unwrap().is_confirmed());
        }
    }
}

/// P2-52 Probe G2: concurrent duplicate `run_id` when first caller spawns slowly or fails to spawn,
/// plus `register_child` concurrent duplicate rejection without leaking orphan child or lock.
#[cfg(unix)]
#[test]
fn p2_52_concurrent_duplicate_run_id_g2_and_register_child() {
    use std::os::unix::process::CommandExt;
    let _proc_guard = lock_process_test();

    let sl = || {
        let mut c = Command::new("/bin/sleep");
        c.arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        c
    };

    for fail in [false, true] {
        for iter in 0..5 {
            let td = TempDir::new().unwrap();
            let st = Arc::new(SqliteFileJournalStore::open(td.path().join("journal")).unwrap());
            let sup = Arc::new(LocalRunSupervisor::with_journal(st.clone()).unwrap());
            let sup_a = sup.clone();

            let h = std::thread::spawn(move || {
                let mut c = sl();
                unsafe {
                    c.pre_exec(move || {
                        libc::usleep(300_000);
                        if fail {
                            Err(std::io::Error::from_raw_os_error(libc::ENOENT))
                        } else {
                            Ok(())
                        }
                    });
                }
                sup_a.spawn_supervised_with_resource("r1", "t1", "repo:x", c, None)
            });

            std::thread::sleep(Duration::from_millis(80));
            let b = sup.spawn_supervised_with_resource("r1", "t1", "repo:x", sl(), None);
            let a = h.join().unwrap();

            assert!(
                matches!(b, Err(SupervisorError::AlreadyRunning(_))),
                "P2-52 G2 (fail={fail} {iter}): concurrent duplicate caller b MUST fail with AlreadyRunning, got {b:?}"
            );

            if fail {
                assert!(a.is_err());
                assert!(
                    st.list_all_write_locks().unwrap().is_empty(),
                    "P2-52 G2 (fail=true {iter}): failed spawn must release its own lock"
                );
                // Reservation must be cleared so a clean retry with the same run_id succeeds.
                sup.spawn_supervised_with_resource("r1", "t1", "repo:x", sl(), None)
                    .unwrap();
                assert!(sup.stop_run("r1").unwrap().is_confirmed());
            } else {
                assert!(
                    a.is_ok(),
                    "P2-52 G2 (fail=false {iter}): winner a must succeed, got {a:?}"
                );
                assert_eq!(st.list_all_write_locks().unwrap().len(), 1);
                let other = sup.spawn_supervised_with_resource("r9", "t2", "repo:x", sl(), None);
                assert!(
                    matches!(other, Err(SupervisorError::WriteLockConflict(_))),
                    "P2-52 G2 (fail=false {iter}): other task MUST be rejected while r1 holds repo:x"
                );
                assert!(sup.stop_run("r1").unwrap().is_confirmed());
            }
        }
    }

    // Also verify `register_child` uses the same pre-lock reservation against concurrent duplicate run_id.
    {
        let td = TempDir::new().unwrap();
        let st = Arc::new(SqliteFileJournalStore::open(td.path().join("journal")).unwrap());
        let sup = Arc::new(LocalRunSupervisor::with_journal(st.clone()).unwrap());
        let sup_a = sup.clone();

        let h = std::thread::spawn(move || {
            let mut c = sl();
            unsafe {
                c.pre_exec(|| {
                    libc::usleep(300_000);
                    Ok(())
                });
            }
            sup_a.spawn_supervised_with_resource("r-reg", "t-reg", "task:t-reg", c, None)
        });
        std::thread::sleep(Duration::from_millis(80));
        let child_dup = Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let child_pid = child_dup.id();
        let b = sup.register_child("r-reg", "t-reg", child_dup, None);
        let a = h.join().unwrap();

        assert!(a.is_ok());
        assert!(matches!(b, Err(SupervisorError::AlreadyRunning(_))));
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            !is_pid_alive(child_pid),
            "P2-52: rejected duplicate register_child must not leak {child_pid}"
        );
        assert_eq!(st.list_all_write_locks().unwrap().len(), 1);
        assert!(sup.stop_run("r-reg").unwrap().is_confirmed());
    }
}

/// P2-54: Probe L with injected 120ms delay after acquiring lock verifies single-transaction
/// lock+`running` persistence prevents coordinator hand-over during startup (both `spawn_inner`
/// and `register_child`).
#[cfg(unix)]
#[test]
fn p2_54_probe_l_atomic_lock_and_running_prevents_handover() {
    use rj_coordinator::{PersistentCoordinator, TaskState};
    let _proc_guard = lock_process_test();

    let sl = || {
        let mut c = Command::new("/bin/sleep");
        c.arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        c
    };
    let mk_task = |c: &PersistentCoordinator, id: &str| {
        c.create_task(id, "p", "a", "x", "dev").unwrap();
        c.transition_task(id, TaskState::Ready, None).unwrap();
    };

    // Part 1 (P2-54 Probe L, spawn_inner, 5 samples with 120ms delay).
    for iter in 0..5 {
        let td = TempDir::new().unwrap();
        let j = Arc::new(SqliteFileJournalStore::open(td.path().join("j")).unwrap());
        let c = Arc::new(PersistentCoordinator::new(j.clone()));
        mk_task(&c, "t1");
        let (_, r1) = c.start_run("t1", "repo:x", None, false).unwrap();
        c.transition_task("t1", TaskState::WaitingUser, None)
            .unwrap();

        let s = Arc::new(LocalRunSupervisor::with_journal(j.clone()).unwrap());
        s.set_delay_after_lock_for_test(120);
        let b = Arc::new(std::sync::Barrier::new(2));
        let (s1, b1, id1) = (s.clone(), b.clone(), r1.run_id.clone());
        let h = std::thread::spawn(move || {
            b1.wait();
            s1.spawn_supervised_with_resource(&id1, "t1", "repo:x", sl(), None)
                .is_ok()
        });
        b.wait();
        std::thread::sleep(Duration::from_millis(60));
        let r2_ok = c.start_run("t1", "repo:x", None, false).is_ok();
        let r1_ok = h.join().unwrap();
        assert!(r1_ok, "P2-54 spawn iter {iter}: holder r1 must start");
        assert!(
            !r2_ok,
            "P2-54 spawn iter {iter}: coordinator hand-over MUST be rejected while r1 is starting"
        );
        assert!(s.stop_run(&r1.run_id).unwrap().is_confirmed());
    }

    // Part 2 (P2-54 Probe L, register_child, 5 samples with 120ms delay).
    for iter in 0..5 {
        let td = TempDir::new().unwrap();
        let j = Arc::new(SqliteFileJournalStore::open(td.path().join("j")).unwrap());
        let c = Arc::new(PersistentCoordinator::new(j.clone()));
        mk_task(&c, "t1");
        let (_, r1) = c.start_run("t1", "task:t1", None, false).unwrap();
        c.transition_task("t1", TaskState::WaitingUser, None)
            .unwrap();

        let s = Arc::new(LocalRunSupervisor::with_journal(j.clone()).unwrap());
        s.set_delay_after_lock_for_test(120);
        let child = sl().spawn().unwrap();
        let b = Arc::new(std::sync::Barrier::new(2));
        let (s1, b1, id1) = (s.clone(), b.clone(), r1.run_id.clone());
        let h = std::thread::spawn(move || {
            b1.wait();
            s1.register_child(&id1, "t1", child, None).is_ok()
        });
        b.wait();
        std::thread::sleep(Duration::from_millis(60));
        let r2_ok = c.start_run("t1", "task:t1", None, false).is_ok();
        let r1_ok = h.join().unwrap();
        assert!(r1_ok, "P2-54 register_child iter {iter}: r1 must adopt");
        assert!(
            !r2_ok,
            "P2-54 register_child iter {iter}: coordinator hand-over MUST be rejected while r1 is adopting"
        );
        assert!(s.stop_run(&r1.run_id).unwrap().is_confirmed());
    }
}

/// P2-56: `register_child` MUST persist `running` state and block same-task coordinator hand-over
/// while active, then allow hand-over after confirmed stop.
#[cfg(unix)]
#[test]
fn p2_56_register_child_persists_running_and_blocks_handover() {
    use rj_coordinator::{PersistentCoordinator, TaskState};
    let _proc_guard = lock_process_test();

    let mut cmd = Command::new("/bin/sleep");
    cmd.arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let td = TempDir::new().unwrap();
    let j = Arc::new(SqliteFileJournalStore::open(td.path().join("j")).unwrap());
    let c = Arc::new(PersistentCoordinator::new(j.clone()));
    c.create_task("t1", "p", "a", "x", "dev").unwrap();
    c.transition_task("t1", TaskState::Ready, None).unwrap();
    let (_, r1) = c.start_run("t1", "task:t1", None, false).unwrap();

    let s = LocalRunSupervisor::with_journal(j.clone()).unwrap();
    let child = cmd.spawn().unwrap();
    s.register_child(&r1.run_id, "t1", child, None).unwrap();

    let states = j.list_supervisor_run_states().unwrap();
    let rec = states
        .iter()
        .find(|st| st.run_id == r1.run_id)
        .expect("P2-56: register_child must persist supervisor_run_states row");
    assert_eq!(rec.stop_outcome, "running");
    assert!(rec.write_lock_held);

    c.transition_task("t1", TaskState::WaitingUser, None)
        .unwrap();
    assert!(
        c.start_run("t1", "task:t1", None, false).is_err(),
        "P2-56: coordinator hand-over MUST be refused while register_child Run is running"
    );

    assert!(s.stop_run(&r1.run_id).unwrap().is_confirmed());
    let (_, r2) = c.start_run("t1", "task:t1", None, false).unwrap();
    assert_ne!(r1.run_id, r2.run_id);
    c.stop_task("t1", true, "done").unwrap();
}

#[cfg(windows)]
#[test]
fn p2_58_windows_register_descendant_pid_failure_yields_err_and_outcome_unknown() {
    let ws = TempDir::new().unwrap();
    let j = Arc::new(SqliteFileJournalStore::open(ws.path().join("j")).unwrap());
    let sup = LocalRunSupervisor::with_journal(j).unwrap();
    let run_id = "run-p2-58-win";

    let mut cmd = Command::new("ping");
    cmd.args(["-n", "31", "127.0.0.1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    sup.spawn_supervised(run_id, "t-p2-58", cmd, None).unwrap();
    sup.set_simulate_windows_job_assign_failure(run_id, true)
        .unwrap();

    let mut outside = Command::new("ping")
        .args(["-n", "31", "127.0.0.1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let out_pid = outside.id();

    let reg_res = sup.register_descendant_pid(run_id, out_pid);
    assert!(
        reg_res.is_err(),
        "P2-58: register_descendant_pid must fail when Windows Job assign fails"
    );

    let stop_out = sup.stop_run(run_id).unwrap();
    let _ = outside.kill();
    let _ = outside.wait();

    assert_eq!(stop_out, StopOutcome::OutcomeUnknown);
    assert!(sup.is_write_lock_held(run_id));
}
