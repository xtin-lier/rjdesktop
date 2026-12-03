#[cfg(not(target_os = "macos"))]
fn main() {}

#[cfg(target_os = "macos")]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == "--job") {
        let job_path = args
            .get(pos + 1)
            .expect("missing value after --job argument");
        run_ls_child(std::path::Path::new(job_path));
    } else if let Some(pos) = args.iter().position(|a| a == "--unrelated-pid-file") {
        let pid_path = args
            .get(pos + 1)
            .expect("missing value after --unrelated-pid-file");
        std::fs::write(pid_path, std::process::id().to_string()).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(30));
    } else {
        run_ls_parent();
    }
}

#[cfg(target_os = "macos")]
fn run_open_with_timeout(
    app_dir: &std::path::Path,
    job_path: &std::path::Path,
    stdout_log: &std::path::Path,
    stderr_log: &std::path::Path,
    timeout: std::time::Duration,
) -> Result<std::process::ExitStatus, String> {
    use std::process::{Command, Stdio};

    let mut child = Command::new("open")
        .args(["-W", "-n", "--stdout"])
        .arg(stdout_log)
        .arg("--stderr")
        .arg(stderr_log)
        .arg(app_dir)
        .arg("--args")
        .arg("--job")
        .arg(job_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn `open`: {e}"))?;

    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "`open -W -n` timed out after {}s for job {}",
                        timeout.as_secs(),
                        job_path.display()
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("`open` try_wait failed: {e}"));
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn build_probe_app(app_dir: &std::path::Path, bundle_id: &str, bundle_name: &str) {
    let macos_dir = app_dir.join("Contents/MacOS");
    std::fs::create_dir_all(&macos_dir).unwrap();
    let exe_dst = macos_dir.join("macos_p110_ls_probe");
    std::fs::copy(std::env::current_exe().unwrap(), &exe_dst).unwrap();
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>macos_p110_ls_probe</string>
  <key>CFBundleIdentifier</key>
  <string>{bundle_id}</string>
  <key>CFBundleName</key>
  <string>{bundle_name}</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSUIElement</key>
  <true/>
</dict>
</plist>
"#
    );
    std::fs::write(app_dir.join("Contents/Info.plist"), plist).unwrap();
}

#[cfg(target_os = "macos")]
fn run_ls_parent() {
    use std::fs;
    use std::process::Command;
    use tempfile::TempDir;

    let td = TempDir::new().unwrap();
    let objc_path = td.path().join("p110_helper.m");
    let dylib_path = td.path().join("libp110.dylib");
    let objc_src = r#"
#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>

void rj_p110_init_app(void) {
    NSApplication *app = [NSApplication sharedApplication];
    [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
    [app finishLaunching];
}

void *rj_p110_create_webview(void) {
    WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
    WKWebView *wv = [[WKWebView alloc] initWithFrame:NSMakeRect(0, 0, 200, 200) configuration:cfg];
    [wv loadHTMLString:@"<html><body>p110</body></html>" baseURL:nil];
    return (__bridge_retained void *)wv;
}

void rj_p110_open_and_cancel_open_panel(const char *dir_path) {
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    if (dir_path != NULL) {
        NSString *s = [NSString stringWithUTF8String:dir_path];
        panel.directoryURL = [NSURL fileURLWithPath:s];
    }
    panel.animationBehavior = NSWindowAnimationBehaviorNone;
    panel.alphaValue = 0.0;
    panel.ignoresMouseEvents = YES;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [panel cancel:nil];
    });
    [panel runModal];
}

void rj_p110_pump_runloop(double seconds) {
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:seconds]];
}
"#;
    fs::write(&objc_path, objc_src).unwrap();
    let cc = Command::new("clang")
        .args([
            "-shared",
            "-fobjc-arc",
            "-framework",
            "Cocoa",
            "-framework",
            "WebKit",
        ])
        .arg(&objc_path)
        .arg("-o")
        .arg(&dylib_path)
        .output()
        .unwrap();
    assert!(
        cc.status.success(),
        "clang failed: {}",
        String::from_utf8_lossy(&cc.stderr)
    );

    let app_dir = td.path().join("P110Probe.app");
    build_probe_app(&app_dir, "com.rj.test.p110probe", "P110Probe");

    let unrelated_app_dir = td.path().join("P110Unrelated.app");
    build_probe_app(
        &unrelated_app_dir,
        "com.rj.test.p110unrelated",
        "P110Unrelated",
    );

    let repeats = 5usize;
    let timeout = std::time::Duration::from_secs(90);

    // 1. Batch launch: M-02 (WKWebView before Run, WKWebView during Run) + M-01 (unrelated App during Run).
    let batch_dir = td.path().join("batch");
    fs::create_dir_all(batch_dir.join("work")).unwrap();
    let batch_result = batch_dir.join("result.txt");
    let batch_job = batch_dir.join("job.json");
    let batch_stdout = batch_dir.join("stdout.log");
    let batch_stderr = batch_dir.join("stderr.log");
    let job_json = serde_json::json!({
        "kind": "batch",
        "dylib_path": dylib_path.to_string_lossy(),
        "unrelated_app_dir": unrelated_app_dir.to_string_lossy(),
        "result_path": batch_result.to_string_lossy(),
        "work_dir": batch_dir.join("work").to_string_lossy(),
        "repeats": repeats
    });
    fs::write(&batch_job, job_json.to_string()).unwrap();

    let status = run_open_with_timeout(&app_dir, &batch_job, &batch_stdout, &batch_stderr, timeout)
        .unwrap_or_else(|e| panic!("M-01/M-02 LaunchServices batch failed: {e}"));
    let result = fs::read_to_string(&batch_result).unwrap_or_else(|_| {
        format!(
            "NO_RESULT_FILE (status={status:?}, app_stdout={}, app_stderr={})",
            fs::read_to_string(&batch_stdout).unwrap_or_default(),
            fs::read_to_string(&batch_stderr).unwrap_or_default(),
        )
    });
    assert_eq!(
        result, "OK",
        "M-01/M-02 LaunchServices batch probe failed:\n{result}"
    );

    // 2. Panel launch (M-02, P2-42): restart App on EVERY iteration (5x) so openAndSavePanelService
    //    is freshly spawned during each Run.
    for iter in 0..repeats {
        let panel_dir = td.path().join(format!("panel_{iter}"));
        fs::create_dir_all(panel_dir.join("work")).unwrap();
        let panel_result = panel_dir.join("result.txt");
        let panel_job = panel_dir.join("job.json");
        let panel_stdout = panel_dir.join("stdout.log");
        let panel_stderr = panel_dir.join("stderr.log");
        let pjson = serde_json::json!({
            "kind": "panel_single",
            "iter": iter,
            "dylib_path": dylib_path.to_string_lossy(),
            "result_path": panel_result.to_string_lossy(),
            "work_dir": panel_dir.join("work").to_string_lossy(),
        });
        fs::write(&panel_job, pjson.to_string()).unwrap();

        let pstatus =
            run_open_with_timeout(&app_dir, &panel_job, &panel_stdout, &panel_stderr, timeout)
                .unwrap_or_else(|e| panic!("M-02 panel (iter {iter}) launch failed: {e}"));
        let presult = fs::read_to_string(&panel_result).unwrap_or_else(|_| {
            format!(
                "NO_RESULT_FILE (status={pstatus:?}, app_stdout={}, app_stderr={})",
                fs::read_to_string(&panel_stdout).unwrap_or_default(),
                fs::read_to_string(&panel_stderr).unwrap_or_default(),
            )
        });
        assert_eq!(
            presult, "OK",
            "M-02 LaunchServices panel probe (iter {iter}) failed:\n{presult}"
        );
    }

    println!("macos_p110_ls_probe: OK");
}

#[cfg(target_os = "macos")]
fn wait_for_pid_file(path: &std::path::Path) -> u32 {
    for _ in 0..100 {
        if let Ok(s) = std::fs::read_to_string(path) {
            if let Ok(pid) = s.trim().parse::<u32>() {
                return pid;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("timed out waiting for pid file {}", path.display());
}

#[cfg(target_os = "macos")]
fn run_ls_child(job_path: &std::path::Path) {
    use rj_env_runtime::{CliKind, LocalEnvRuntime};
    use rj_run_supervisor::process::is_pid_alive;
    use rj_run_supervisor::{LocalRunSupervisor, RunSupervisor, StopOutcome};
    use std::fs;
    use std::process::{Command, Stdio};

    let job_str = fs::read_to_string(job_path)
        .unwrap_or_else(|e| panic!("missing job file {}: {e}", job_path.display()));
    let job: serde_json::Value = serde_json::from_str(&job_str).unwrap();
    let kind = job["kind"].as_str().unwrap();
    let dylib_path = job["dylib_path"].as_str().unwrap();
    let result_path = std::path::PathBuf::from(job["result_path"].as_str().unwrap());
    let work_dir = std::path::PathBuf::from(job["work_dir"].as_str().unwrap());
    let repeats = job["repeats"].as_u64().unwrap_or(5) as usize;
    let single_iter = job["iter"].as_u64().unwrap_or(0) as usize;

    let run_inner = || -> Result<(), String> {
        let c_dylib = std::ffi::CString::new(dylib_path).unwrap();
        let handle = unsafe { libc::dlopen(c_dylib.as_ptr(), libc::RTLD_NOW) };
        if handle.is_null() {
            return Err("dlopen failed".into());
        }
        type InitFn = unsafe extern "C" fn();
        type WebViewFn = unsafe extern "C" fn() -> *mut libc::c_void;
        type OpenPanelFn = unsafe extern "C" fn(*const libc::c_char);
        type PumpFn = unsafe extern "C" fn(f64);
        let init_app: InitFn =
            unsafe { std::mem::transmute(libc::dlsym(handle, c"rj_p110_init_app".as_ptr())) };
        let create_webview: WebViewFn =
            unsafe { std::mem::transmute(libc::dlsym(handle, c"rj_p110_create_webview".as_ptr())) };
        let open_panel: OpenPanelFn = unsafe {
            std::mem::transmute(libc::dlsym(
                handle,
                c"rj_p110_open_and_cancel_open_panel".as_ptr(),
            ))
        };
        let pump: PumpFn =
            unsafe { std::mem::transmute(libc::dlsym(handle, c"rj_p110_pump_runloop".as_ptr())) };

        unsafe { init_app() };

        // Independent probe verifying this process runs as a real LaunchServices App host.
        type RespFn = unsafe extern "C" fn(libc::pid_t) -> libc::pid_t;
        let resp_fn: RespFn = unsafe {
            std::mem::transmute(libc::dlsym(
                libc::RTLD_DEFAULT,
                c"responsibility_get_pid_responsible_for_pid".as_ptr(),
            ))
        };
        let self_pid = std::process::id() as libc::pid_t;
        let self_resp = unsafe { resp_fn(self_pid) };
        if self_resp != self_pid {
            return Err(format!(
                "expected LaunchServices responsible PID == {self_pid}, got {self_resp}"
            ));
        }

        let list_aux_helpers = move |exclude: &[u32]| -> Vec<(u32, String, String)> {
            let out = Command::new("ps")
                .args(["-ax", "-o", "pid=,comm="])
                .output()
                .unwrap();
            let mut helpers = Vec::new();
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let trimmed = line.trim_start();
                let Some((pid_part, comm_part)) = trimmed.split_once(char::is_whitespace) else {
                    continue;
                };
                if let Ok(pid) = pid_part.trim().parse::<u32>() {
                    if pid <= 1 || pid == self_pid as u32 || exclude.contains(&pid) {
                        continue;
                    }
                    if unsafe { resp_fn(pid as libc::pid_t) } == self_pid {
                        if let Some(st) = rj_run_supervisor::process::read_process_start_time(pid) {
                            helpers.push((pid, st, comm_part.trim_start().to_string()));
                        }
                    }
                }
            }
            helpers
        };

        let mut failures = Vec::new();
        let ws = work_dir.join("ws");
        let short_tmp_td = tempfile::Builder::new().prefix("rj").tempdir().unwrap();
        let short_tmp = short_tmp_td.path();
        let project_dir = work_dir.join("project");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&project_dir).unwrap();
        let env_rt = LocalEnvRuntime::new(
            rj_env_runtime::AccountRuntimePaths::new(&ws, "acct-m02").unwrap(),
            short_tmp,
        )
        .unwrap();

        if kind == "panel_single" {
            let c_proj = std::ffi::CString::new(project_dir.to_string_lossy().as_bytes()).unwrap();
            let run_id = format!("run-m02-panel-{single_iter}");
            let layout = env_rt
                .prepare_run_layout(CliKind::Codex, &run_id, None)
                .unwrap();
            let sup = std::sync::Arc::new(LocalRunSupervisor::new());
            let mut cmd = Command::new("/bin/sleep");
            cmd.arg("120")
                .current_dir(&project_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let main_pid = sup
                .spawn_supervised(&run_id, format!("t-panel-{single_iter}"), cmd, Some(layout))
                .unwrap();
            let sup_bg = sup.clone();
            let run_id_bg = run_id.clone();
            let env_bg = LocalEnvRuntime::new(
                rj_env_runtime::AccountRuntimePaths::new(&ws, "acct-m02").unwrap(),
                short_tmp,
            )
            .unwrap();
            let jh = std::thread::spawn(move || -> Result<(), String> {
                // Wait so NSOpenPanel and its XPC service (openAndSavePanelService) are active
                // DURING stop_run (P2-55: fail if hidden panel prevents XPC service from appearing).
                std::thread::sleep(std::time::Duration::from_millis(400));
                let wait_deadline =
                    std::time::Instant::now() + std::time::Duration::from_millis(1200);
                let before = loop {
                    let helpers = list_aux_helpers(&[main_pid]);
                    if helpers
                        .iter()
                        .any(|(_, _, comm)| comm.contains("openAndSavePanelService"))
                    {
                        break helpers;
                    }
                    if std::time::Instant::now() >= wait_deadline {
                        let _ = sup_bg.stop_run(&run_id_bg);
                        return Err(format!(
                            "M-02 openpanel-during-run iter {single_iter}: openAndSavePanelService not present at stop time; helpers={helpers:?}"
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                };
                let outcome = sup_bg.stop_run(&run_id_bg).unwrap();
                let lock_held = sup_bg.is_write_lock_held(&run_id_bg);
                if outcome != StopOutcome::Terminated || lock_held {
                    return Err(format!(
                        "M-02 openpanel-during-run iter {single_iter}: outcome={outcome:?} lock={lock_held} reason={:?}",
                        sup_bg.stop_reason(&run_id_bg)
                    ));
                }
                for (hpid, hst, _comm) in before {
                    if !is_pid_alive(hpid)
                        || rj_run_supervisor::process::read_process_start_time(hpid).as_deref()
                            != Some(hst.as_str())
                    {
                        return Err(format!(
                            "M-02 openpanel-during-run iter {single_iter}: auxiliary helper {hpid} died on stop"
                        ));
                    }
                }
                sup_bg
                    .cleanup_run_home(&env_bg, &run_id_bg)
                    .map_err(|e| format!("M-02 openpanel cleanup failed: {e}"))?;
                Ok(())
            });
            unsafe { open_panel(c_proj.as_ptr()) };
            unsafe { pump(0.2) };
            if let Err(msg) = jh.join().unwrap() {
                failures.push(msg);
            }
            if failures.is_empty() {
                return Ok(());
            } else {
                return Err(failures.join("\n"));
            }
        }

        // Batch M-02: WKWebView created BEFORE Run (5x).
        let _wv_before = unsafe { create_webview() };
        unsafe { pump(0.8) };
        let baseline_wv_helpers = list_aux_helpers(&[]);
        if baseline_wv_helpers.is_empty() {
            failures.push("M-02 probe: expected WKWebView before-run to launch at least 1 responsible auxiliary process".into());
        }
        for iter in 0..repeats {
            let run_id = format!("run-m02-ctrl-{iter}");
            let layout = env_rt
                .prepare_run_layout(CliKind::Codex, &run_id, None)
                .unwrap();
            let sup = LocalRunSupervisor::new();
            let mut cmd = Command::new("/bin/sleep");
            cmd.arg("120")
                .current_dir(&project_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            sup.spawn_supervised(&run_id, format!("t-ctrl-{iter}"), cmd, Some(layout))
                .unwrap();
            let outcome = sup.stop_run(&run_id).unwrap();
            if outcome != StopOutcome::Terminated || sup.is_write_lock_held(&run_id) {
                failures.push(format!(
                    "M-02 wkwebview-before-run iter {iter}: outcome={outcome:?} lock={} reason={:?}",
                    sup.is_write_lock_held(&run_id),
                    sup.stop_reason(&run_id)
                ));
            } else {
                for (hpid, hst, _comm) in &baseline_wv_helpers {
                    if !is_pid_alive(*hpid)
                        || rj_run_supervisor::process::read_process_start_time(*hpid).as_deref()
                            != Some(hst.as_str())
                    {
                        failures.push(format!(
                            "M-02 wkwebview-before-run iter {iter}: helper {hpid} died on stop"
                        ));
                    }
                }
                if let Err(e) = sup.cleanup_run_home(&env_rt, &run_id) {
                    failures.push(format!(
                        "M-02 wkwebview-before-run iter {iter}: cleanup failed: {e}"
                    ));
                }
            }
        }

        // Batch M-02: WKWebView created DURING Run (5x).
        for iter in 0..repeats {
            let run_id = format!("run-m02-wv-{iter}");
            let layout = env_rt
                .prepare_run_layout(CliKind::Codex, &run_id, None)
                .unwrap();
            let sup = LocalRunSupervisor::new();
            let mut cmd = Command::new("/bin/sleep");
            cmd.arg("120")
                .current_dir(&project_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let main_pid = sup
                .spawn_supervised(&run_id, format!("t-wv-{iter}"), cmd, Some(layout))
                .unwrap();
            let _wv = unsafe { create_webview() };
            unsafe { pump(0.8) };
            let live_helpers = list_aux_helpers(&[main_pid]);
            if live_helpers.is_empty() {
                failures.push(format!(
                    "M-02 wkwebview-during-run iter {iter}: no live helper observed"
                ));
            }
            let outcome = sup.stop_run(&run_id).unwrap();
            if outcome != StopOutcome::Terminated || sup.is_write_lock_held(&run_id) {
                failures.push(format!(
                    "M-02 wkwebview-during-run iter {iter}: outcome={outcome:?} lock={} reason={:?}",
                    sup.is_write_lock_held(&run_id),
                    sup.stop_reason(&run_id)
                ));
            } else {
                for (hpid, hst, _comm) in live_helpers {
                    if !is_pid_alive(hpid)
                        || rj_run_supervisor::process::read_process_start_time(hpid).as_deref()
                            != Some(hst.as_str())
                    {
                        failures.push(format!(
                            "M-02 wkwebview-during-run iter {iter}: helper {hpid} died on stop"
                        ));
                    }
                }
                if let Err(e) = sup.cleanup_run_home(&env_rt, &run_id) {
                    failures.push(format!(
                        "M-02 wkwebview-during-run iter {iter}: cleanup failed: {e}"
                    ));
                }
            }
        }

        // Batch M-01: Unrelated App launched via LaunchServices DURING Run (5x).
        let unrelated_app = job["unrelated_app_dir"].as_str().unwrap();
        for iter in 0..repeats {
            let run_id = format!("run-m01-unrel-app-{iter}");
            let layout = env_rt
                .prepare_run_layout(CliKind::Codex, &run_id, None)
                .unwrap();
            let sup = LocalRunSupervisor::new();
            let mut cmd = Command::new("/bin/sleep");
            cmd.arg("120")
                .current_dir(&project_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            sup.spawn_supervised(&run_id, format!("t-m01-{iter}"), cmd, Some(layout))
                .unwrap();

            let unrel_pid_file = work_dir.join(format!("unrel_app_{iter}.pid"));
            let open_st = Command::new("/usr/bin/env")
                .args([
                    "-i",
                    "PATH=/usr/bin:/bin",
                    "/usr/bin/open",
                    "-n",
                    unrelated_app,
                    "--args",
                    "--unrelated-pid-file",
                ])
                .arg(&unrel_pid_file)
                .status()
                .map_err(|e| format!("open unrelated app failed: {e}"))?;
            if !open_st.success() {
                failures.push(format!(
                    "M-01 iter {iter}: open unrelated app exited {open_st}"
                ));
                let _ = sup.stop_run(&run_id);
                continue;
            }
            let unrel_pid = wait_for_pid_file(&unrel_pid_file);
            if !is_pid_alive(unrel_pid) {
                failures.push(format!(
                    "M-01 iter {iter}: unrelated app {unrel_pid} died prematurely"
                ));
                let _ = sup.stop_run(&run_id);
                continue;
            }

            let outcome = sup.stop_run(&run_id).unwrap();
            let unrel_alive_after = is_pid_alive(unrel_pid);
            unsafe { libc::kill(unrel_pid as libc::pid_t, libc::SIGKILL) };
            if outcome != StopOutcome::Terminated || !unrel_alive_after {
                failures.push(format!(
                    "M-01 unrelated-app iter {iter}: outcome={outcome:?} unrel_alive_after={unrel_alive_after}"
                ));
            } else if let Err(e) = sup.cleanup_run_home(&env_rt, &run_id) {
                failures.push(format!(
                    "M-01 unrelated-app iter {iter}: cleanup failed: {e}"
                ));
            }
        }

        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures.join("\n"))
        }
    };

    match run_inner() {
        Ok(()) => fs::write(&result_path, "OK").unwrap(),
        Err(msg) => {
            fs::write(&result_path, format!("FAIL:\n{msg}")).unwrap();
        }
    }
}
