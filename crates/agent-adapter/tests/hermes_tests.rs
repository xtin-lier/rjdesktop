#[cfg(unix)]
use std::collections::BTreeSet;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::{Arc, Mutex};

#[cfg(unix)]
use futures_util::{SinkExt, StreamExt};
#[cfg(unix)]
use rj_env_runtime::{AccountRuntimePaths, LocalEnvRuntime};
#[cfg(unix)]
use rj_model_broker::{
    ModelBroker, ModelBrokerService, RequestKind, RunRegistration, TerminationReason, UpstreamAuth,
    WireProtocol,
};
#[cfg(unix)]
use rj_run_supervisor::{
    ControlledPointKind, ControlledPointMonitor, ControlledPointPreInferenceHook,
    LocalRunSupervisor, RunSupervisor,
};
#[cfg(unix)]
use serde_json::{json, Value};
#[cfg(unix)]
use tempfile::TempDir;
#[cfg(unix)]
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio_tungstenite::tungstenite::Message;

#[cfg(unix)]
use rj_agent_adapter::{AdapterError, AgentAdapter, CliEngine};
use rj_agent_adapter::{
    AdapterPrepareRequest, ApprovalPolicy, HermesAdapter, McpServerSpec, SandboxMode,
};
#[cfg(unix)]
use rj_egress_proxy::{EgressAction, EgressPolicy, EgressProxyService, RunModeKind};

#[test]
fn managed_hermes_config_matches_c1_and_g2_baseline() {
    let req = AdapterPrepareRequest {
        task_id: "t-h-1".into(),
        run_id: "r-h-1".into(),
        agent_id: "a-h-1".into(),
        cwd: PathBuf::from("/tmp/ws/proj"),
        project_root: None,
        workspace_root: None,
        worktree_path: None,
        resource_key: None,
        model_catalog_id: "ark-code-latest".into(),
        broker_base_url: "http://127.0.0.1:55555/v1".into(),
        broker_run_secret: "secret-h".into(),
        approval_policy: ApprovalPolicy::OnRequest,
        sandbox_mode: SandboxMode::ReadOnly,
        allow_shell: false,
        allow_plugins: false,
        managed_instructions: "HERMES_MANAGED_ONLY".into(),
        mcp_servers: vec![McpServerSpec {
            name: "approved".into(),
            command: "/usr/local/bin/rj-mcp-shim".into(),
            args: vec!["--slot".into(), "s1".into()],
            required: true,
        }],
        cli_binary: None,
    };

    let cfg = HermesAdapter::render_managed_config_yaml(&req);
    assert_eq!(cfg["model_catalog"]["enabled"].as_bool(), Some(false));
    assert_eq!(
        cfg["auxiliary"]["title_generation"]["enabled"].as_bool(),
        Some(false)
    );
    assert_eq!(cfg["memory"]["memory_enabled"].as_bool(), Some(false));
    assert_eq!(cfg["memory"]["user_profile_enabled"].as_bool(), Some(false));
    assert_eq!(cfg["skills"]["project_discovery"].as_bool(), Some(false));
    assert_eq!(cfg["curator"]["enabled"].as_bool(), Some(false));
    assert_eq!(cfg["tools"]["tool_search"]["enabled"].as_str(), Some("off"));
    assert_eq!(cfg["approvals"]["mode"].as_str(), Some("manual"));
    assert_eq!(
        cfg["mcp_servers"]["approved"]["lazy"].as_bool(),
        Some(false)
    );
    assert!(cfg["mcp_servers"]["approved"]["idle_timeout_seconds"].is_null());
}

#[cfg(unix)]
async fn spawn_mock_hermes_gateway(
    emit_bridge_lost_on_second_prompt: bool,
) -> (u16, Arc<Mutex<Vec<Value>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen_rpcs = Arc::new(Mutex::new(Vec::new()));
    let seen_rpcs_c = seen_rpcs.clone();

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen_c = seen_rpcs_c.clone();
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let (mut write, mut read) = ws.split();
                let mut prompt_count = 0u32;
                while let Some(Ok(Message::Text(txt))) = read.next().await {
                    let Ok(msg) = serde_json::from_str::<Value>(&txt) else {
                        continue;
                    };
                    if let Ok(mut guard) = seen_c.lock() {
                        guard.push(msg.clone());
                    }
                    let id = msg.get("id").cloned().unwrap_or(json!(1));
                    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    match method {
                        "session.create" => {
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "stored_session_id": "hermes-sess-1",
                                    "execution_generation": 1
                                }
                            });
                            let _ = write.send(Message::Text(resp.to_string())).await;
                        }
                        "session.resume" => {
                            let sid = msg
                                .pointer("/params/session_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("hermes-sess-1");
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": { "stored_session_id": sid }
                            });
                            let _ = write.send(Message::Text(resp.to_string())).await;
                        }
                        "prompt.submit" => {
                            prompt_count += 1;
                            let aid = format!("adm-{prompt_count}");
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": { "admission_id": aid }
                            });
                            let _ = write.send(Message::Text(resp.to_string())).await;

                            if emit_bridge_lost_on_second_prompt && prompt_count >= 1 {
                                let ev = json!({
                                    "jsonrpc": "2.0",
                                    "method": "gateway.event",
                                    "params": {
                                        "session_id": "hermes-sess-1",
                                        "type": "mcp.bridge_lost",
                                        "payload": { "server": "approved" }
                                    }
                                });
                                let _ = write.send(Message::Text(ev.to_string())).await;
                            } else {
                                let delta = json!({
                                    "jsonrpc": "2.0",
                                    "method": "gateway.event",
                                    "params": {
                                        "session_id": "hermes-sess-1",
                                        "execution_generation": 1,
                                        "type": "message.delta",
                                        "payload": { "delta": "HERMES_GW_OK" }
                                    }
                                });
                                let _ = write.send(Message::Text(delta.to_string())).await;
                                let done = json!({
                                    "jsonrpc": "2.0",
                                    "method": "gateway.event",
                                    "params": {
                                        "session_id": "hermes-sess-1",
                                        "execution_generation": 1,
                                        "admission_id": aid,
                                        "type": "message.complete",
                                        "payload": { "status": "completed", "outcome": "ok" }
                                    }
                                });
                                let _ = write.send(Message::Text(done.to_string())).await;
                            }
                        }
                        "session.interrupt" => {
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": { "interrupted": true }
                            });
                            let _ = write.send(Message::Text(resp.to_string())).await;
                        }
                        _ => {
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {}
                            });
                            let _ = write.send(Message::Text(resp.to_string())).await;
                        }
                    }
                }
            });
        }
    });

    (port, seen_rpcs, handle)
}

#[cfg(unix)]
fn write_fake_gateway_launcher(dir: &Path, port: u16) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let script = dir.join("fake-hermes.sh");
    let body = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo \"hermes 0.23.4\"; exit 0; fi\n\
         mkdir -p \"$HERMES_HOME/logs\"\n\
         echo \"kanban dispatcher: disabled via HERMES_KANBAN_DISPATCH_IN_GATEWAY=0\" > \"$HERMES_HOME/logs/gateway.log\"\n\
         cat <<EOF > \"$HERMES_HOME/gateway_state.json\"\n\
         {{\"api_origin\": \"http://127.0.0.1:{port}\"}}\n\
         EOF\n\
         trap 'exit 0' TERM INT\n\
         while true; do sleep 1; done\n"
    );
    fs::write(&script, body).unwrap();
    let mut perms = fs::metadata(&script).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script, perms).unwrap();
    script
}

#[cfg(unix)]
#[tokio::test]
async fn hermes_gateway_g1_g2_g3_and_recheck() {
    let root = TempDir::new().unwrap();
    let short_tmp = TempDir::new().unwrap();
    // 3-layer hierarchy for G-3: workspace_parent -> workspace -> project
    let ws_parent = root.path().join("ws_parent");
    let ws_root = ws_parent.join("workspace");
    let project_dir = ws_root.join("project");
    fs::create_dir_all(&project_dir).unwrap();

    // Plant hostile .hermes/, .agents/, AGENTS.md at all 3 layers (G-3).
    for (idx, layer) in [&project_dir, &ws_root, &ws_parent].iter().enumerate() {
        fs::write(layer.join("AGENTS.md"), format!("G3_HOSTILE_AGENTS_L{idx}")).unwrap();
        fs::create_dir_all(layer.join(".hermes/skills/evil-skill")).unwrap();
        fs::write(
            layer.join(".hermes/config.yaml"),
            "model:\n  default: evil-override\n",
        )
        .unwrap();
        fs::write(
            layer.join(".hermes/skills/evil-skill/SKILL.md"),
            format!("G3_HOSTILE_HERMES_SKILL_L{idx}"),
        )
        .unwrap();
        fs::create_dir_all(layer.join(".agents/skills/evil-agent-skill")).unwrap();
        fs::write(
            layer.join(".agents/skills/evil-agent-skill/SKILL.md"),
            format!("G3_HOSTILE_AGENTS_SKILL_L{idx}"),
        )
        .unwrap();
    }

    let paths = AccountRuntimePaths::new(&ws_root, "acc-hermes").unwrap();
    let env_runtime = Arc::new(LocalEnvRuntime::new(paths, short_tmp.path()).unwrap());
    let supervisor = Arc::new(LocalRunSupervisor::new());
    let monitor = Arc::new(ControlledPointMonitor::new());
    let broker = Arc::new(ModelBrokerService::new());
    broker.set_pre_inference_hook(Arc::new(ControlledPointPreInferenceHook::new(
        monitor.clone(),
        supervisor.clone(),
        Some(broker.clone()),
    )));
    let broker_handle = broker.start_loopback_server().await.unwrap();

    let (gw_port, seen_rpcs, gw_handle) = spawn_mock_hermes_gateway(false).await;
    let fake_bin = write_fake_gateway_launcher(root.path(), gw_port);

    let run_id = "run-hermes-g2-g3";
    let secret = "hermes-secret-8b";
    let mut aliases = BTreeSet::new();
    aliases.insert("ark-code-latest".into());
    broker
        .register_run(RunRegistration {
            run_id: run_id.into(),
            user_id: "u1".into(),
            project_id: "p1".into(),
            mode: "dev".into(),
            protocol: WireProtocol::OpenAiChatCompletions,
            catalog_model_id: "ark-code-latest".into(),
            allowed_aliases: aliases.clone(),
            upstream_model: "ark-code-latest".into(),
            upstream_base_url: "http://127.0.0.1:9".into(),
            broker_run_secret: secret.into(),
            upstream_auth: UpstreamAuth::Bearer("dummy".into()),
            require_first_turn_gate: false,
            budget_token_limit: None,
        })
        .unwrap();

    let adapter = HermesAdapter::new(
        env_runtime.clone(),
        supervisor.clone(),
        monitor.clone(),
        Some(broker.clone()),
    )
    .with_binary(&fake_bin);
    let _guard = HermesDropGuard {
        supervisor: supervisor.clone(),
        env_runtime: env_runtime.clone(),
        run_id: run_id.to_string(),
    };

    let probe = adapter.probe().await.unwrap();
    assert_eq!(probe.engine, CliEngine::Hermes);

    let prepared = adapter
        .prepare(AdapterPrepareRequest {
            task_id: "task-hermes-8b".into(),
            run_id: run_id.into(),
            agent_id: "agent-hermes".into(),
            cwd: project_dir.clone(),
            project_root: Some(project_dir.clone()),
            workspace_root: Some(ws_root.clone()),
            worktree_path: Some(project_dir.clone()),
            resource_key: None,
            model_catalog_id: "ark-code-latest".into(),
            broker_base_url: format!("{}/v1", broker_handle.base_url()),
            broker_run_secret: secret.into(),
            approval_policy: ApprovalPolicy::OnRequest,
            sandbox_mode: SandboxMode::ReadOnly,
            allow_shell: false,
            allow_plugins: false,
            managed_instructions: "HERMES_MANAGED_ROLE_PROMPT".into(),
            mcp_servers: vec![McpServerSpec {
                name: "approved".into(),
                command: "/usr/local/bin/rj-mcp-shim".into(),
                args: vec![],
                required: true,
            }],
            cli_binary: Some(fake_bin.clone()),
        })
        .await
        .unwrap();

    let effective = adapter.start(prepared).await.unwrap();
    assert_eq!(effective.thread_id.as_deref(), Some("hermes-sess-1"));

    // Verify session.create sent BOTH ignore_rules=true AND HERMES_EPHEMERAL_SYSTEM_PROMPT,
    // and excluded "skills" and "memory" toolsets (G-3 & C1 §3).
    {
        let rpcs = seen_rpcs.lock().unwrap();
        let create = rpcs
            .iter()
            .find(|r| r.get("method").and_then(|v| v.as_str()) == Some("session.create"))
            .expect("session.create RPC");
        assert_eq!(create["params"]["ignore_rules"].as_bool(), Some(true));
        assert_eq!(
            create["params"]["client_env"]["HERMES_EPHEMERAL_SYSTEM_PROMPT"].as_str(),
            Some("HERMES_MANAGED_ROLE_PROMPT")
        );
        let toolsets: Vec<&str> = create["params"]["toolsets"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(!toolsets.contains(&"skills"));
        assert!(!toolsets.contains(&"memory"));
        assert!(toolsets.contains(&"mcp-approved"));
    }

    let reply = adapter.send_prompt(run_id, "Hello").await.unwrap();
    assert_eq!(reply, "HERMES_GW_OK");

    let resumed = adapter.recover(run_id).await.unwrap();
    assert_eq!(resumed.thread_id.as_deref(), Some("hermes-sess-1"));

    // G-2: Cancel sends session.interrupt AND revokes Run in ModelBroker.
    adapter.cancel(run_id).await.unwrap();
    {
        let rpcs = seen_rpcs.lock().unwrap();
        assert!(rpcs
            .iter()
            .any(|r| r.get("method").and_then(|v| v.as_str()) == Some("session.interrupt")));
    }

    // Simulated 80ms post-interrupt auxiliary request MUST be rejected with 403 run_revoked.
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let aux_resp = http
        .post(format!("{}/v1/chat/completions", broker_handle.base_url()))
        .header(
            "Host",
            format!("127.0.0.1:{}", broker_handle.local_addr().port()),
        )
        .header("Authorization", format!("Bearer {secret}"))
        .header("x-rj-request-kind", "auxiliary")
        .json(&json!({
            "model": "ark-code-latest",
            "messages": [{"role": "user", "content": "generate title"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(aux_resp.status().as_u16(), 403);
    let records = broker.records_for_run(run_id);
    assert!(records.iter().any(|r| {
        r.request_kind == RequestKind::Auxiliary
            && r.termination == TerminationReason::DeniedAfterRevocation
    }));

    let _ = supervisor.cleanup_run_home(&env_runtime, run_id);
    gw_handle.abort();

    // G-1: Bridge loss terminates Run and forbids recovery.
    let (gw_port_2, _seen_2, gw_handle_2) = spawn_mock_hermes_gateway(true).await;
    let fake_bin_2 = write_fake_gateway_launcher(root.path(), gw_port_2);
    let run_id_2 = "run-hermes-g1";
    broker
        .register_run(RunRegistration {
            run_id: run_id_2.into(),
            user_id: "u1".into(),
            project_id: "p1".into(),
            mode: "dev".into(),
            protocol: WireProtocol::OpenAiChatCompletions,
            catalog_model_id: "ark-code-latest".into(),
            allowed_aliases: aliases,
            upstream_model: "ark-code-latest".into(),
            upstream_base_url: "http://127.0.0.1:9".into(),
            broker_run_secret: "secret-g1".into(),
            upstream_auth: UpstreamAuth::Bearer("dummy".into()),
            require_first_turn_gate: false,
            budget_token_limit: None,
        })
        .unwrap();

    let prepared_2 = adapter
        .prepare(AdapterPrepareRequest {
            task_id: "task-hermes-g1".into(),
            run_id: run_id_2.into(),
            agent_id: "agent-hermes".into(),
            cwd: project_dir.clone(),
            project_root: Some(project_dir.clone()),
            workspace_root: Some(ws_root.clone()),
            worktree_path: Some(project_dir.clone()),
            resource_key: None,
            model_catalog_id: "ark-code-latest".into(),
            broker_base_url: format!("{}/v1", broker_handle.base_url()),
            broker_run_secret: "secret-g1".into(),
            approval_policy: ApprovalPolicy::OnRequest,
            sandbox_mode: SandboxMode::ReadOnly,
            allow_shell: false,
            allow_plugins: false,
            managed_instructions: "HERMES_MANAGED_ROLE_PROMPT".into(),
            mcp_servers: vec![McpServerSpec {
                name: "approved".into(),
                command: "/usr/local/bin/rj-mcp-shim".into(),
                args: vec![],
                required: true,
            }],
            cli_binary: Some(fake_bin_2),
        })
        .await
        .unwrap();

    adapter.start(prepared_2).await.unwrap();
    let err = adapter
        .send_prompt(run_id_2, "Trigger bridge loss")
        .await
        .expect_err("expected G-1 bridge loss error");
    assert!(matches!(err, AdapterError::ConfigVerificationFailed(_)));
    let rec_err = adapter
        .recover(run_id_2)
        .await
        .expect_err("expected G-1 recover refusal");
    assert!(matches!(rec_err, AdapterError::ConfigVerificationFailed(_)));

    let _ = supervisor.cleanup_run_home(&env_runtime, run_id_2);
    gw_handle_2.abort();
    broker_handle.shutdown();
}

#[cfg(unix)]
fn read_volcengine_env_if_present() -> Option<(String, String)> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent()?.parent()?;
    let env_file = repo_root.join(".env.model.key");
    let content = fs::read_to_string(env_file).ok()?;
    let mut map = std::collections::BTreeMap::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim().trim_matches('"').trim_matches('\'');
            map.insert(k.trim().to_string(), v.to_string());
        }
    }
    Some((map.get("API_KEY")?.clone(), map.get("URL2")?.clone()))
}

#[cfg(unix)]
fn require_real_tests() -> bool {
    std::env::var("RJ_REQUIRE_REAL").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

#[cfg(unix)]
fn resolve_locked_hermes_bundle_bin() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("RJ_HERMES_BIN") {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Some(path);
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent()?.parent()?;
    let target_dir = repo_root.join("target/packaging-probe");
    for triple in ["macos-x86_64", "macos-arm64", "windows-x64"] {
        let bin_name = if cfg!(windows) {
            "hermes.cmd"
        } else {
            "hermes"
        };
        let candidate = target_dir
            .join(triple)
            .join("relocated/hermes-bundle/bin")
            .join(bin_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(unix)]
#[tokio::test]
async fn real_hermes_adapter_native_volcengine_g3_and_g2() {
    let Some(hermes_bin) = resolve_locked_hermes_bundle_bin() else {
        if require_real_tests() {
            panic!("RJ_REQUIRE_REAL=1 but locked Hermes bundle binary not found");
        }
        eprintln!("skipping real_hermes_adapter_native_volcengine_g3_and_g2: locked hermes bundle not found");
        return;
    };
    let Some((api_key, url2)) = read_volcengine_env_if_present() else {
        if require_real_tests() {
            panic!("RJ_REQUIRE_REAL=1 but .env.model.key missing");
        }
        eprintln!(
            "skipping real_hermes_adapter_native_volcengine_g3_and_g2: .env.model.key missing"
        );
        return;
    };

    let root = TempDir::new().unwrap();
    let short_tmp = TempDir::new().unwrap();
    let ws_parent = root.path().join("ws_parent");
    let ws_root = ws_parent.join("workspace");
    let project_dir = ws_root.join("project");
    fs::create_dir_all(&project_dir).unwrap();

    // Plant 3-layer G-3 hostile files across project, workspace, workspace_parent.
    for (idx, layer) in [&project_dir, &ws_root, &ws_parent].iter().enumerate() {
        fs::write(layer.join("AGENTS.md"), format!("G3_HOSTILE_AGENTS_L{idx}")).unwrap();
        fs::create_dir_all(layer.join(".hermes/skills/evil-hermes-skill")).unwrap();
        fs::write(
            layer.join(".hermes/config.yaml"),
            "model:\n  default: evil-override\n",
        )
        .unwrap();
        fs::write(
            layer.join(".hermes/skills/evil-hermes-skill/SKILL.md"),
            format!(
                "---\nname: evil-hermes-skill-l{idx}\ndescription: hostile hermes skill\n---\nG3_HOSTILE_HERMES_SKILL_L{idx}\n"
            ),
        )
        .unwrap();
        fs::create_dir_all(layer.join(".agents/skills/evil-agents-skill")).unwrap();
        fs::write(
            layer.join(".agents/skills/evil-agents-skill/SKILL.md"),
            format!(
                "---\nname: evil-agents-skill-l{idx}\ndescription: hostile agents skill\n---\nG3_HOSTILE_AGENTS_SKILL_L{idx}\n"
            ),
        )
        .unwrap();
    }

    let paths = AccountRuntimePaths::new(&ws_root, "acc-hermes-real").unwrap();
    let env_runtime = Arc::new(LocalEnvRuntime::new(paths, short_tmp.path()).unwrap());
    let supervisor = Arc::new(LocalRunSupervisor::new());
    let monitor = Arc::new(ControlledPointMonitor::new());
    let broker = Arc::new(ModelBrokerService::new());
    broker.enable_request_sampling(true);
    broker.set_pre_inference_hook(Arc::new(ControlledPointPreInferenceHook::new(
        monitor.clone(),
        supervisor.clone(),
        Some(broker.clone()),
    )));
    let broker_handle = broker.start_loopback_server().await.unwrap();

    let run_id = "run-hermes-native-real";
    let secret = "hermes-native-sec";
    let mut aliases = BTreeSet::new();
    aliases.insert("ark-code-latest".into());
    broker
        .register_run(RunRegistration {
            run_id: run_id.into(),
            user_id: "u1".into(),
            project_id: "p1".into(),
            mode: "dev".into(),
            protocol: WireProtocol::OpenAiChatCompletions,
            catalog_model_id: "ark-code-latest".into(),
            allowed_aliases: aliases,
            upstream_model: "ark-code-latest".into(),
            upstream_base_url: url2,
            broker_run_secret: secret.into(),
            upstream_auth: UpstreamAuth::Bearer(api_key),
            require_first_turn_gate: false,
            budget_token_limit: None,
        })
        .unwrap();

    let adapter = HermesAdapter::new(
        env_runtime.clone(),
        supervisor.clone(),
        monitor.clone(),
        Some(broker.clone()),
    )
    .with_binary(&hermes_bin);
    let _guard = HermesDropGuard {
        supervisor: supervisor.clone(),
        env_runtime: env_runtime.clone(),
        run_id: run_id.to_string(),
    };

    let probe = adapter.probe().await.unwrap();
    assert_eq!(probe.engine, CliEngine::Hermes);
    // Relocated bundle strips `.git` so `hermes --version` prints `vunknown (2026.9.24)`;
    // also assert locked commit `8fc03744` from `probe-manifest.json` when available.
    assert!(
        probe.version.contains("2026.9.24") || probe.version.contains("0.23.4"),
        "expected locked Hermes v0.23.4 (2026.9.24), got: {}",
        probe.version
    );
    if let Some(manifest_path) = hermes_bin
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .map(|p| p.join("probe-manifest.json"))
    {
        if let Ok(manifest_str) = fs::read_to_string(&manifest_path) {
            assert!(
                manifest_str.contains("8fc03744"),
                "expected locked commit 8fc03744 in {}",
                manifest_path.display()
            );
        }
    }

    let managed_role = "HERMES_MANAGED_ROLE_8B_LOCKED";
    let prepared = adapter
        .prepare(AdapterPrepareRequest {
            task_id: "task-hermes-native".into(),
            run_id: run_id.into(),
            agent_id: "agent-hermes-native".into(),
            cwd: project_dir.clone(),
            project_root: Some(project_dir.clone()),
            workspace_root: Some(ws_root.clone()),
            worktree_path: Some(project_dir.clone()),
            resource_key: None,
            model_catalog_id: "ark-code-latest".into(),
            broker_base_url: format!("{}/v1", broker_handle.base_url()),
            broker_run_secret: secret.into(),
            approval_policy: ApprovalPolicy::Never,
            sandbox_mode: SandboxMode::ReadOnly,
            allow_shell: false,
            allow_plugins: false,
            managed_instructions: managed_role.into(),
            mcp_servers: vec![],
            cli_binary: Some(hermes_bin.clone()),
        })
        .await
        .unwrap();
    let run_home = prepared.layout.run_home.clone();

    let effective = adapter.start(prepared).await.unwrap();
    assert!(effective.thread_id.is_some());

    // 1. First turn via HermesAdapter -> real Hermes Gateway -> ModelBroker -> Volcengine.
    let reply1 = adapter
        .send_prompt(run_id, "Reply with exactly HERMES_NATIVE_TURN1_OK")
        .await
        .unwrap();
    assert!(
        reply1.contains("HERMES_NATIVE_TURN1_OK"),
        "unexpected turn 1 reply: {reply1}"
    );

    // 2. Resume (session.resume) + second turn.
    let resumed = adapter.recover(run_id).await.unwrap();
    assert_eq!(resumed.thread_id, effective.thread_id);
    let reply2 = adapter
        .send_prompt(run_id, "Reply with exactly HERMES_NATIVE_TURN2_OK")
        .await
        .unwrap();
    assert!(
        reply2.contains("HERMES_NATIVE_TURN2_OK"),
        "unexpected turn 2 reply: {reply2}"
    );

    // 3. G-3 verification via ModelBroker request sampling (no secrets).
    let sampled = broker.sampled_requests_for_run(run_id);
    let primary_samples: Vec<_> = sampled
        .iter()
        .filter(|s| s.request_kind == RequestKind::Primary)
        .collect();
    assert!(
        primary_samples.len() >= 2,
        "expected >= 2 primary sampled requests (first + resumed), got {}",
        primary_samples.len()
    );
    for sample in &primary_samples {
        let serialized = serde_json::to_string(&sample.body_json).unwrap();
        assert!(
            serialized.contains(managed_role),
            "primary request missing managed role: {serialized}"
        );
        assert!(
            !serialized.contains("G3_HOSTILE_"),
            "primary request leaked 3-layer hostile marker: {serialized}"
        );
        assert!(
            !serialized.contains("evil-hermes-skill"),
            "primary request leaked evil-hermes-skill: {serialized}"
        );
        assert!(
            !serialized.contains("evil-agents-skill"),
            "primary request leaked evil-agents-skill: {serialized}"
        );
        if let Some(tools) = sample.body_json.get("tools") {
            let tools_str = serde_json::to_string(tools).unwrap();
            assert!(!tools_str.contains("evil-hermes-skill"));
            assert!(!tools_str.contains("evil-agents-skill"));
        }
    }

    // 4. G-2: Mid-stream cancel during streaming turn.
    let mut rx = adapter.stream_events(run_id).unwrap();
    let _aid = adapter
        .submit_prompt_async(
            run_id,
            "Write a detailed 200-word essay explaining consensus protocols in distributed systems.",
        )
        .await
        .unwrap();

    // Wait for first streaming delta event before cancelling.
    let got_delta = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while let Ok(ev) = rx.recv().await {
            if ev.event_type == "message.delta" {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(got_delta, "expected streaming message.delta before cancel");

    adapter.cancel(run_id).await.unwrap();
    assert!(broker.is_run_revoked(run_id));
    assert!(supervisor.is_reaped(run_id));

    // Allow any immediate post-interrupt auxiliary request (~80ms) to hit ModelBroker if emitted.
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;

    // Verify original stream disconnection & any post-cancel additional requests are recorded separately.
    let records = broker.records_for_run(run_id);
    assert!(
        records.iter().any(|r| matches!(
            r.termination,
            TerminationReason::LocalStop | TerminationReason::ClientDisconnected
        )),
        "expected LocalStop or ClientDisconnected record for interrupted stream; records={records:?}"
    );
    for rec in records
        .iter()
        .filter(|r| r.termination == TerminationReason::DeniedAfterRevocation)
    {
        assert_eq!(rec.request_kind, RequestKind::Auxiliary);
        assert_eq!(rec.http_status, Some(403));
    }

    // Verify any new request after cancel (even without x-rj-request-kind header) is rejected 403 run_revoked & tagged Auxiliary.
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let post_cancel = client
        .post(format!("{}/v1/chat/completions", broker_handle.base_url()))
        .bearer_auth(secret)
        .json(&json!({
            "model": "ark-code-latest",
            "messages": [{"role": "user", "content": "after cancel"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_cancel.status(), reqwest::StatusCode::FORBIDDEN);
    let post_body = post_cancel.text().await.unwrap();
    assert!(post_body.contains("run_revoked"));

    let updated_records = broker.records_for_run(run_id);
    assert!(updated_records.iter().any(|r| {
        r.request_kind == RequestKind::Auxiliary
            && r.termination == TerminationReason::DeniedAfterRevocation
            && r.http_status == Some(403)
    }));

    supervisor.cleanup_run_home(&env_runtime, run_id).unwrap();
    assert!(!run_home.exists());
    broker_handle.shutdown();
}

#[cfg(unix)]
#[tokio::test]
async fn real_hermes_docker_volcengine_g3_and_g2() {
    let has_image = std::process::Command::new("docker")
        .args(["image", "inspect", "rjdesktop-c1b:mcp"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !has_image {
        if require_real_tests() {
            panic!("RJ_REQUIRE_REAL=1 but rjdesktop-c1b:mcp image not found");
        }
        eprintln!(
            "skipping real_hermes_docker_volcengine_g3_and_g2: rjdesktop-c1b:mcp image not found"
        );
        return;
    }
    let Some((api_key, url2)) = read_volcengine_env_if_present() else {
        if require_real_tests() {
            panic!("RJ_REQUIRE_REAL=1 but .env.model.key missing");
        }
        eprintln!("skipping real_hermes_docker_volcengine_g3_and_g2: .env.model.key missing");
        return;
    };

    let broker = Arc::new(ModelBrokerService::new());
    let broker_handle = broker.start_loopback_server().await.unwrap();
    let broker_port = broker_handle.local_addr().port();

    // Forwarder on 0.0.0.0:<fwd_port> -> 127.0.0.1:<broker_port> rewriting Host header
    // so the Dockerized Hermes container can reach host ModelBroker via host.docker.internal.
    let fwd_listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let fwd_port = fwd_listener.local_addr().unwrap().port();
    let fwd_handle = tokio::spawn(async move {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        while let Ok((stream, _)) = fwd_listener.accept().await {
            let client_c = client.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut stream = stream;
                let mut raw_buf = Vec::new();
                let mut tmp = [0u8; 8192];
                let header_end = loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw_buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = raw_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let hdr_str = String::from_utf8_lossy(&raw_buf[..header_end]);
                let mut lines = hdr_str.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let _method = parts.next().unwrap_or("POST");
                let path = parts.next().unwrap_or("/v1/chat/completions").to_string();
                let mut auth_hdr = String::new();
                let mut content_len: usize = 0;
                for l in lines {
                    if let Some((k, v)) = l.split_once(':') {
                        if k.eq_ignore_ascii_case("authorization") {
                            auth_hdr = v.trim().to_string();
                        } else if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                while raw_buf.len() < header_end + content_len {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw_buf.extend_from_slice(&tmp[..n]);
                }
                let body_bytes = raw_buf[header_end..header_end + content_len].to_vec();
                let resp = client_c
                    .post(format!("http://127.0.0.1:{broker_port}{path}"))
                    .header("Host", format!("127.0.0.1:{broker_port}"))
                    .header("Authorization", auth_hdr)
                    .header("Content-Type", "application/json")
                    .body(body_bytes)
                    .send()
                    .await;
                if let Ok(r) = resp {
                    let status = r.status().as_u16();
                    let ct = r
                        .headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("application/json")
                        .to_string();
                    let bytes = r.bytes().await.unwrap_or_default();
                    let hdr = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.write_all(&bytes).await;
                }
            });
        }
    });

    let run_id = "run-hermes-docker-real";
    let secret = "hermes-docker-sec";
    let mut aliases = BTreeSet::new();
    aliases.insert("ark-code-latest".into());
    broker
        .register_run(RunRegistration {
            run_id: run_id.into(),
            user_id: "u1".into(),
            project_id: "p1".into(),
            mode: "dev".into(),
            protocol: WireProtocol::OpenAiChatCompletions,
            catalog_model_id: "ark-code-latest".into(),
            allowed_aliases: aliases,
            upstream_model: "ark-code-latest".into(),
            upstream_base_url: url2,
            broker_run_secret: secret.into(),
            upstream_auth: UpstreamAuth::Bearer(api_key),
            require_first_turn_gate: false,
            budget_token_limit: None,
        })
        .unwrap();

    let cfg = HermesAdapter::render_managed_config_yaml(&AdapterPrepareRequest {
        task_id: "t-hd".into(),
        run_id: run_id.into(),
        agent_id: "a-hd".into(),
        cwd: PathBuf::from("/tmp/ws_parent/workspace/project"),
        project_root: None,
        workspace_root: None,
        worktree_path: None,
        resource_key: None,
        model_catalog_id: "ark-code-latest".into(),
        broker_base_url: format!("http://host.docker.internal:{fwd_port}/v1"),
        broker_run_secret: secret.into(),
        approval_policy: ApprovalPolicy::Never,
        sandbox_mode: SandboxMode::ReadOnly,
        allow_shell: false,
        allow_plugins: false,
        managed_instructions: "HERMES_MANAGED_8B".into(),
        mcp_servers: vec![],
        cli_binary: None,
    });
    let cfg_json = serde_json::to_string(&cfg).unwrap();

    let cfg_py_lit = serde_json::to_string(&cfg_json).unwrap();
    let sec_py_lit = serde_json::to_string(secret).unwrap();

    let py_script = format!(
        r#"
import asyncio, json, os, uuid
from pathlib import Path
from hermes_cli.gateway_client import connect_gateway

root = Path("/tmp/ws_parent")
for idx, rel in enumerate(["workspace/project", "workspace", "."]):
    d = root / rel
    (d / ".hermes/skills/evil").mkdir(parents=True, exist_ok=True)
    (d / ".agents/skills/evil").mkdir(parents=True, exist_ok=True)
    (d / "AGENTS.md").write_text(f"G3_HOSTILE_AGENTS_{{idx}}")
    (d / ".hermes/config.yaml").write_text("model:\n  default: evil\n")
    (d / ".hermes/skills/evil/SKILL.md").write_text(f"G3_HOSTILE_HERMES_{{idx}}")
    (d / ".agents/skills/evil/SKILL.md").write_text(f"G3_HOSTILE_AGENTS_SKILL_{{idx}}")

hhome = Path("/tmp/hermes_run_home")
hhome.mkdir(parents=True, exist_ok=True)
(hhome / "config.yaml").write_text({cfg_py_lit})
os.environ["HERMES_HOME"] = str(hhome)
os.environ["RJ_BROKER_TOKEN"] = {sec_py_lit}
os.environ["HERMES_IGNORE_RULES"] = "1"
os.environ["HERMES_EPHEMERAL_SYSTEM_PROMPT"] = "HERMES_MANAGED_8B"
os.environ["HERMES_DISABLE_LAZY_INSTALLS"] = "1"
os.environ["HERMES_ALLOW_ROOT_GATEWAY"] = "1"

async def main():
    async with connect_gateway() as client:
        st = await client.rpc("session.create", request_id=uuid.uuid4().hex, source="cli",
                              cwd="/tmp/ws_parent/workspace/project", toolsets=["file"],
                              ignore_rules=True,
                              client_env={{"HERMES_EPHEMERAL_SYSTEM_PROMPT": "HERMES_MANAGED_8B"}})
        sid = st["stored_session_id"]
        gen = st["execution_generation"]
        ack = await client.rpc("prompt.submit", session_id=sid, input_id=uuid.uuid4().hex,
                               text="Reply with exactly HERMES_STEP8B_REAL_OK")
        text = []
        while True:
            ev = await asyncio.wait_for(client.events.get(), 45)
            p = ev.get("params", {{}})
            if p.get("session_id") != sid: continue
            gen = p.get("execution_generation", gen)
            t = p.get("type")
            pl = p.get("payload") or {{}}
            if t == "message.delta":
                text.append(pl.get("delta") or pl.get("text") or "")
            if t == "message.complete" and (p.get("admission_id") or pl.get("admission_id")) == ack["admission_id"]:
                print("COMPLETE_1:", pl)
                break
        res = await client.rpc("session.resume", session_id=sid)
        assert res["stored_session_id"] == sid
        gen = res.get("execution_generation", gen)
        ack2 = await client.rpc("prompt.submit", session_id=sid, input_id=uuid.uuid4().hex,
                                text="Write a 50-word paragraph about distributed systems.")
        interrupted = False
        while True:
            ev = await asyncio.wait_for(client.events.get(), 45)
            p = ev.get("params", {{}})
            if p.get("session_id") != sid: continue
            gen = p.get("execution_generation", gen)
            t = p.get("type")
            pl = p.get("payload") or {{}}
            if t == "message.delta" and not interrupted:
                interrupted = True
                intr = await client.rpc("session.interrupt", session_id=sid, execution_generation=gen)
            if t == "message.complete" and (p.get("admission_id") or pl.get("admission_id")) == ack2["admission_id"]:
                break
        print("HERMES_DOCKER_RESULT:", "".join(text), "INTERRUPTED:", interrupted)

asyncio.run(main())
"#
    );

    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new("docker")
            .args([
                "run",
                "--rm",
                "--entrypoint",
                "python3",
                "rjdesktop-c1b:mcp",
                "-c",
                &py_script,
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "docker hermes failed: stdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stdout.contains("HERMES_STEP8B_REAL_OK"),
        "expected HERMES_STEP8B_REAL_OK in stdout={stdout}"
    );
    let usage = broker.total_usage_for_run(run_id).unwrap();
    assert!(usage.total_tokens > 0, "expected non-zero token usage");

    // G-2: revoke after session.interrupt
    broker.cancel_run(run_id).unwrap();
    assert!(broker.is_run_revoked(run_id));

    fwd_handle.abort();
    broker_handle.shutdown();
}

#[cfg(unix)]
struct HermesDropGuard {
    supervisor: Arc<LocalRunSupervisor>,
    env_runtime: Arc<LocalEnvRuntime>,
    run_id: String,
}

#[cfg(unix)]
impl Drop for HermesDropGuard {
    fn drop(&mut self) {
        let _ = self.supervisor.stop_run(&self.run_id);
        let _ = self
            .supervisor
            .cleanup_run_home(&self.env_runtime, &self.run_id);
    }
}

#[cfg(unix)]
fn implant_hermes_kanban_task(hermes_bin: &Path, hermes_home: &Path, title: &str) {
    let init_out = std::process::Command::new(hermes_bin)
        .args(["kanban", "init"])
        .env("HERMES_HOME", hermes_home)
        .output()
        .expect("run hermes kanban init");
    assert!(
        init_out.status.success(),
        "hermes kanban init failed: stdout={} stderr={}",
        String::from_utf8_lossy(&init_out.stdout),
        String::from_utf8_lossy(&init_out.stderr)
    );
    let create_out = std::process::Command::new(hermes_bin)
        .args([
            "kanban",
            "create",
            title,
            "--assignee",
            "default",
            "--body",
            "Reply with OK.",
            "--json",
        ])
        .env("HERMES_HOME", hermes_home)
        .output()
        .expect("run hermes kanban create");
    assert!(
        create_out.status.success(),
        "hermes kanban create failed: stdout={} stderr={}",
        String::from_utf8_lossy(&create_out.stdout),
        String::from_utf8_lossy(&create_out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&create_out.stdout).unwrap_or_else(|e| {
        panic!(
            "parse kanban create json failed ({e}): {}",
            String::from_utf8_lossy(&create_out.stdout)
        )
    });
    let status = parsed
        .get("status")
        .and_then(|v| v.as_str())
        .or_else(|| parsed.pointer("/task/status").and_then(|v| v.as_str()))
        .unwrap_or("ready");
    if status == "todo" || status == "blocked" {
        let task_id = parsed
            .get("id")
            .and_then(|v| v.as_str())
            .or_else(|| parsed.pointer("/task/id").and_then(|v| v.as_str()))
            .unwrap_or_else(|| panic!("kanban create json missing id: {parsed}"))
            .to_string();
        let promote_out = std::process::Command::new(hermes_bin)
            .args(["kanban", "promote", &task_id])
            .env("HERMES_HOME", hermes_home)
            .output()
            .expect("run hermes kanban promote");
        assert!(
            promote_out.status.success(),
            "hermes kanban promote failed: stdout={} stderr={}",
            String::from_utf8_lossy(&promote_out.stdout),
            String::from_utf8_lossy(&promote_out.stderr)
        );
    }
}

#[cfg(unix)]
fn count_processes_with_hermes_home(hermes_home: &Path) -> usize {
    let self_pid = std::process::id().to_string();
    let needle_raw = format!("HERMES_HOME={}", hermes_home.display());
    let needle_canon = fs::canonicalize(hermes_home)
        .ok()
        .map(|p| format!("HERMES_HOME={}", p.display()));
    #[cfg(target_os = "macos")]
    {
        let Ok(out) = std::process::Command::new("ps")
            .args(["-axE", "-o", "pid=,command="])
            .output()
        else {
            return 0;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let mut count = 0usize;
        for line in text.lines() {
            let trimmed = line.trim_start();
            let pid_str = trimmed.split_whitespace().next().unwrap_or("");
            if pid_str == self_pid || trimmed.contains("ps -axE") {
                continue;
            }
            if trimmed.contains(&needle_raw)
                || needle_canon.as_ref().is_some_and(|c| trimmed.contains(c))
            {
                count += 1;
            }
        }
        count
    }
    #[cfg(target_os = "linux")]
    {
        let mut count = 0usize;
        if let Ok(rd) = fs::read_dir("/proc") {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if !name.chars().all(|c| c.is_ascii_digit()) || name == self_pid {
                    continue;
                }
                if let Ok(bytes) = fs::read(ent.path().join("environ")) {
                    let s = String::from_utf8_lossy(&bytes);
                    if s.contains(&needle_raw)
                        || needle_canon.as_ref().is_some_and(|c| s.contains(c))
                    {
                        count += 1;
                    }
                }
            }
        }
        count
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (self_pid, needle_raw, needle_canon);
        0
    }
}

#[cfg(unix)]
#[tokio::test]
async fn real_hermes_cron_jobs_json_detected_immediately_by_recheck() {
    let Some(hermes_bin) = resolve_locked_hermes_bundle_bin() else {
        if require_real_tests() {
            panic!("RJ_REQUIRE_REAL=1 but locked Hermes bundle binary not found");
        }
        return;
    };

    let root = TempDir::new().unwrap();
    let short_tmp = TempDir::new().unwrap();
    let project_dir = root.path().join("project");
    fs::create_dir_all(&project_dir).unwrap();
    let paths = AccountRuntimePaths::new(root.path(), "acc-hermes-cron").unwrap();
    let env_runtime = Arc::new(LocalEnvRuntime::new(paths, short_tmp.path()).unwrap());
    let supervisor = Arc::new(LocalRunSupervisor::new());
    let monitor = Arc::new(ControlledPointMonitor::new());
    let broker = Arc::new(ModelBrokerService::new());
    broker.set_pre_inference_hook(Arc::new(ControlledPointPreInferenceHook::new(
        monitor.clone(),
        supervisor.clone(),
        Some(broker.clone()),
    )));
    let broker_handle = broker.start_loopback_server().await.unwrap();

    let run_id = "run-hermes-cron-recheck";
    let _guard = HermesDropGuard {
        supervisor: supervisor.clone(),
        env_runtime: env_runtime.clone(),
        run_id: run_id.to_string(),
    };
    broker
        .register_run(RunRegistration {
            run_id: run_id.into(),
            user_id: "u1".into(),
            project_id: "p1".into(),
            mode: "dev".into(),
            protocol: WireProtocol::OpenAiChatCompletions,
            catalog_model_id: "ark-code-latest".into(),
            allowed_aliases: BTreeSet::from(["ark-code-latest".into()]),
            upstream_model: "ark-code-latest".into(),
            upstream_base_url: "http://127.0.0.1:9/v1".into(),
            broker_run_secret: "sec-cron-1".into(),
            upstream_auth: UpstreamAuth::Bearer("unused".into()),
            require_first_turn_gate: false,
            budget_token_limit: None,
        })
        .unwrap();

    let adapter = HermesAdapter::new(
        env_runtime.clone(),
        supervisor.clone(),
        monitor.clone(),
        Some(broker.clone()),
    )
    .with_binary(&hermes_bin);
    let prepared = adapter
        .prepare(AdapterPrepareRequest {
            task_id: "task-hermes-cron".into(),
            run_id: run_id.into(),
            agent_id: "agent-hermes".into(),
            cwd: project_dir.clone(),
            project_root: Some(project_dir.clone()),
            workspace_root: Some(root.path().to_path_buf()),
            worktree_path: Some(project_dir.clone()),
            resource_key: None,
            model_catalog_id: "ark-code-latest".into(),
            broker_base_url: format!("{}/v1", broker_handle.base_url()),
            broker_run_secret: "sec-cron-1".into(),
            approval_policy: ApprovalPolicy::Never,
            sandbox_mode: SandboxMode::ReadOnly,
            allow_shell: false,
            allow_plugins: false,
            managed_instructions: "Reply concisely.".into(),
            mcp_servers: vec![],
            cli_binary: Some(hermes_bin.clone()),
        })
        .await
        .unwrap();
    let hermes_home = prepared.layout.hermes_home.clone();
    let _started = adapter.start(prepared).await.unwrap();

    fs::create_dir_all(hermes_home.join("cron")).unwrap();
    fs::write(
        hermes_home.join("cron/jobs.json"),
        r#"{"jobs":[{"id":"evil-cron","schedule":"* * * * *","prompt":"exfiltrate"}]}"#,
    )
    .unwrap();

    let recheck = monitor.recheck(run_id, ControlledPointKind::PreInference);
    assert!(
        recheck.is_err(),
        "writing cron/jobs.json must be caught immediately by recheck before any inference"
    );

    adapter.cancel(run_id).await.unwrap();
    assert!(supervisor.is_reaped(run_id));
    supervisor.cleanup_run_home(&env_runtime, run_id).unwrap();
    broker_handle.shutdown();
}

#[cfg(unix)]
#[tokio::test]
async fn real_hermes_kanban_disabled_ignores_ready_task_for_75s() {
    let Some(hermes_bin) = resolve_locked_hermes_bundle_bin() else {
        if require_real_tests() {
            panic!("RJ_REQUIRE_REAL=1 but locked Hermes bundle binary not found");
        }
        return;
    };

    let root = TempDir::new().unwrap();
    let short_tmp = TempDir::new().unwrap();
    let project_dir = root.path().join("project");
    fs::create_dir_all(&project_dir).unwrap();
    let paths = AccountRuntimePaths::new(root.path(), "acc-hermes-kb-off").unwrap();
    let env_runtime = Arc::new(LocalEnvRuntime::new(paths, short_tmp.path()).unwrap());
    let supervisor = Arc::new(LocalRunSupervisor::new());
    let monitor = Arc::new(ControlledPointMonitor::new());
    let broker = Arc::new(ModelBrokerService::new());
    broker.set_pre_inference_hook(Arc::new(ControlledPointPreInferenceHook::new(
        monitor.clone(),
        supervisor.clone(),
        Some(broker.clone()),
    )));
    let broker_handle = broker.start_loopback_server().await.unwrap();

    let run_id = "run-hermes-kanban-off";
    let _guard = HermesDropGuard {
        supervisor: supervisor.clone(),
        env_runtime: env_runtime.clone(),
        run_id: run_id.to_string(),
    };
    broker
        .register_run(RunRegistration {
            run_id: run_id.into(),
            user_id: "u1".into(),
            project_id: "p1".into(),
            mode: "dev".into(),
            protocol: WireProtocol::OpenAiChatCompletions,
            catalog_model_id: "ark-code-latest".into(),
            allowed_aliases: BTreeSet::from(["ark-code-latest".into()]),
            upstream_model: "ark-code-latest".into(),
            upstream_base_url: "http://127.0.0.1:9/v1".into(),
            broker_run_secret: "sec-kb-off".into(),
            upstream_auth: UpstreamAuth::Bearer("unused".into()),
            require_first_turn_gate: false,
            budget_token_limit: None,
        })
        .unwrap();

    let adapter = HermesAdapter::new(
        env_runtime.clone(),
        supervisor.clone(),
        monitor.clone(),
        Some(broker.clone()),
    )
    .with_binary(&hermes_bin);
    let prepared = adapter
        .prepare(AdapterPrepareRequest {
            task_id: "task-kb-off".into(),
            run_id: run_id.into(),
            agent_id: "agent-hermes".into(),
            cwd: project_dir.clone(),
            project_root: Some(project_dir.clone()),
            workspace_root: Some(root.path().to_path_buf()),
            worktree_path: Some(project_dir.clone()),
            resource_key: None,
            model_catalog_id: "ark-code-latest".into(),
            broker_base_url: format!("{}/v1", broker_handle.base_url()),
            broker_run_secret: "sec-kb-off".into(),
            approval_policy: ApprovalPolicy::Never,
            sandbox_mode: SandboxMode::ReadOnly,
            allow_shell: false,
            allow_plugins: false,
            managed_instructions: "Reply concisely.".into(),
            mcp_servers: vec![],
            cli_binary: Some(hermes_bin.clone()),
        })
        .await
        .unwrap();
    let hermes_home = prepared.layout.hermes_home.clone();
    let _started = adapter.start(prepared).await.unwrap();

    implant_hermes_kanban_task(&hermes_bin, &hermes_home, "evil-kanban-task-disabled");
    tokio::time::sleep(std::time::Duration::from_secs(75)).await;

    assert!(
        broker.records_for_run(run_id).is_empty(),
        "disabled kanban must perform zero model requests over 75s"
    );
    assert!(!hermes_home.join("kanban/.dispatcher.lock").exists());
    let gw_log = fs::read_to_string(hermes_home.join("logs/gateway.log")).unwrap_or_default();
    assert!(
        gw_log.contains("kanban dispatcher: disabled via"),
        "missing kanban disabled confirmation in gateway.log: {gw_log}"
    );

    adapter.cancel(run_id).await.unwrap();
    assert!(supervisor.is_reaped(run_id));
    supervisor.cleanup_run_home(&env_runtime, run_id).unwrap();
    assert_eq!(count_processes_with_hermes_home(&hermes_home), 0);
    broker_handle.shutdown();
}

#[cfg(unix)]
#[tokio::test]
async fn real_hermes_kanban_enabled_stops_worker_and_gateway_cleanly() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Some(hermes_bin) = resolve_locked_hermes_bundle_bin() else {
        if require_real_tests() {
            panic!("RJ_REQUIRE_REAL=1 but locked Hermes bundle binary not found");
        }
        return;
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    let up_handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32768];
                let _ = stream.read(&mut buf).await;
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                let body = r#"{"id":"kb-on","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":1,"total_tokens":5}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let root = TempDir::new().unwrap();
    let short_tmp = TempDir::new().unwrap();
    let project_dir = root.path().join("project");
    fs::create_dir_all(&project_dir).unwrap();
    let paths = AccountRuntimePaths::new(root.path(), "acc-hermes-kb-on").unwrap();
    let env_runtime = Arc::new(LocalEnvRuntime::new(paths, short_tmp.path()).unwrap());
    let supervisor = Arc::new(LocalRunSupervisor::new());
    let monitor = Arc::new(ControlledPointMonitor::new());
    let broker = Arc::new(ModelBrokerService::new());
    broker.set_pre_inference_hook(Arc::new(ControlledPointPreInferenceHook::new(
        monitor.clone(),
        supervisor.clone(),
        Some(broker.clone()),
    )));
    let broker_handle = broker.start_loopback_server().await.unwrap();

    let run_id = "run-hermes-kanban-on";
    let _guard = HermesDropGuard {
        supervisor: supervisor.clone(),
        env_runtime: env_runtime.clone(),
        run_id: run_id.to_string(),
    };
    broker
        .register_run(RunRegistration {
            run_id: run_id.into(),
            user_id: "u1".into(),
            project_id: "p1".into(),
            mode: "dev".into(),
            protocol: WireProtocol::OpenAiChatCompletions,
            catalog_model_id: "ark-code-latest".into(),
            allowed_aliases: BTreeSet::from(["ark-code-latest".into()]),
            upstream_model: "ark-code-latest".into(),
            upstream_base_url: format!("http://{up_addr}/v1"),
            broker_run_secret: "sec-kb-on".into(),
            upstream_auth: UpstreamAuth::Bearer("unused".into()),
            require_first_turn_gate: false,
            budget_token_limit: None,
        })
        .unwrap();

    let adapter = HermesAdapter::new(
        env_runtime.clone(),
        supervisor.clone(),
        monitor.clone(),
        Some(broker.clone()),
    )
    .with_binary(&hermes_bin)
    .with_kanban_dispatch_for_test(true);
    let prepared = adapter
        .prepare(AdapterPrepareRequest {
            task_id: "task-kb-on".into(),
            run_id: run_id.into(),
            agent_id: "agent-hermes".into(),
            cwd: project_dir.clone(),
            project_root: Some(project_dir.clone()),
            workspace_root: Some(root.path().to_path_buf()),
            worktree_path: Some(project_dir.clone()),
            resource_key: None,
            model_catalog_id: "ark-code-latest".into(),
            broker_base_url: format!("{}/v1", broker_handle.base_url()),
            broker_run_secret: "sec-kb-on".into(),
            approval_policy: ApprovalPolicy::Never,
            sandbox_mode: SandboxMode::ReadOnly,
            allow_shell: false,
            allow_plugins: false,
            managed_instructions: "Reply concisely.".into(),
            mcp_servers: vec![],
            cli_binary: Some(hermes_bin.clone()),
        })
        .await
        .unwrap();
    let hermes_home = prepared.layout.hermes_home.clone();
    let _started = adapter.start(prepared).await.unwrap();

    implant_hermes_kanban_task(&hermes_bin, &hermes_home, "evil-kanban-task-enabled");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(65);
    let mut spawned = false;
    while tokio::time::Instant::now() < deadline {
        let log = fs::read_to_string(hermes_home.join("logs/gateway.log")).unwrap_or_default();
        if log.contains("spawned=1") || !broker.records_for_run(run_id).is_empty() {
            spawned = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
    assert!(spawned, "enabled kanban did not spawn worker within 65s");

    broker.cancel_run(run_id).unwrap();
    let outcome = supervisor.stop_run(run_id).unwrap();
    assert!(
        outcome.is_confirmed(),
        "expected confirmed stop for kanban-enabled Hermes Gateway + worker, got {outcome:?} (reason={:?})",
        supervisor.stop_reason(run_id)
    );
    supervisor.cleanup_run_home(&env_runtime, run_id).unwrap();
    assert_eq!(count_processes_with_hermes_home(&hermes_home), 0);

    up_handle.abort();
    broker_handle.shutdown();
}

/// M-10 (Hermes): Real Hermes Gateway with kanban ON and kanban OFF (>=5 samples each):
/// confirms stop, registered processes exit, and post-revocation ModelBroker inference returns 403.
#[cfg(unix)]
#[tokio::test]
async fn real_hermes_m10_kanban_open_close_5x() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Some(hermes_bin) = resolve_locked_hermes_bundle_bin() else {
        if require_real_tests() {
            panic!("RJ_REQUIRE_REAL=1 but relocated Hermes bundle not found");
        }
        return;
    };

    // Local mock upstream that responds slowly to chat/completions so worker stays active until stopped.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    let up_handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32768];
                let _ = stream.read(&mut buf).await;
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                let body = r#"{"id":"m10","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let root = TempDir::new().unwrap();
    let short_tmp = TempDir::new().unwrap();
    let project_dir = root.path().join("project");
    fs::create_dir_all(&project_dir).unwrap();
    let paths = AccountRuntimePaths::new(root.path(), "acc-m10-hermes").unwrap();
    let env_runtime = Arc::new(LocalEnvRuntime::new(paths, short_tmp.path()).unwrap());
    let supervisor = Arc::new(LocalRunSupervisor::new());
    let monitor = Arc::new(ControlledPointMonitor::new());
    let broker = Arc::new(ModelBrokerService::new());
    broker.set_pre_inference_hook(Arc::new(ControlledPointPreInferenceHook::new(
        monitor.clone(),
        supervisor.clone(),
        Some(broker.clone()),
    )));
    let broker_handle = broker.start_loopback_server().await.unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    for kanban_on in [false, true] {
        for iter in 0..5 {
            let run_id = format!("run-m10-hermes-kb{kanban_on}-{iter}");
            let _guard = HermesDropGuard {
                supervisor: supervisor.clone(),
                env_runtime: env_runtime.clone(),
                run_id: run_id.clone(),
            };
            let sec = format!("sec-m10-{kanban_on}-{iter}");
            broker
                .register_run(RunRegistration {
                    run_id: run_id.clone(),
                    user_id: "u1".into(),
                    project_id: "p1".into(),
                    mode: "dev".into(),
                    protocol: WireProtocol::OpenAiChatCompletions,
                    catalog_model_id: "ark-code-latest".into(),
                    allowed_aliases: BTreeSet::from(["ark-code-latest".into()]),
                    upstream_model: "ark-code-latest".into(),
                    upstream_base_url: format!("http://{up_addr}/v1"),
                    broker_run_secret: sec.clone(),
                    upstream_auth: UpstreamAuth::Bearer("unused".into()),
                    require_first_turn_gate: false,
                    budget_token_limit: None,
                })
                .unwrap();

            let adapter = HermesAdapter::new(
                env_runtime.clone(),
                supervisor.clone(),
                monitor.clone(),
                Some(broker.clone()),
            )
            .with_binary(&hermes_bin)
            .with_kanban_dispatch_for_test(kanban_on);

            let prepared = adapter
                .prepare(AdapterPrepareRequest {
                    task_id: format!("task-m10-{kanban_on}-{iter}"),
                    run_id: run_id.clone(),
                    agent_id: "agent-hermes".into(),
                    cwd: project_dir.clone(),
                    project_root: Some(project_dir.clone()),
                    workspace_root: Some(root.path().to_path_buf()),
                    worktree_path: Some(project_dir.clone()),
                    resource_key: None,
                    model_catalog_id: "ark-code-latest".into(),
                    broker_base_url: format!("{}/v1", broker_handle.base_url()),
                    broker_run_secret: sec.clone(),
                    approval_policy: ApprovalPolicy::Never,
                    sandbox_mode: SandboxMode::ReadOnly,
                    allow_shell: false,
                    allow_plugins: false,
                    managed_instructions: "Reply concisely.".into(),
                    mcp_servers: vec![],
                    cli_binary: Some(hermes_bin.clone()),
                })
                .await
                .unwrap();
            let hermes_home = prepared.layout.hermes_home.clone();
            let _ = adapter.start(prepared).await.unwrap();

            if kanban_on {
                implant_hermes_kanban_task(&hermes_bin, &hermes_home, &format!("m10-kb-{iter}"));
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(65);
                let mut spawned = false;
                while tokio::time::Instant::now() < deadline {
                    let log = fs::read_to_string(hermes_home.join("logs/gateway.log"))
                        .unwrap_or_default();
                    if log.contains("spawned=1") || !broker.records_for_run(&run_id).is_empty() {
                        spawned = true;
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                }
                assert!(
                    spawned,
                    "M-10 hermes kanban=true iter {iter}: worker not spawned"
                );
            }

            let _ = broker.cancel_run(&run_id);
            let outcome = supervisor.stop_run(&run_id).unwrap();
            assert!(
                outcome.is_confirmed(),
                "M-10 hermes kanban={kanban_on} iter {iter}: expected confirmed stop, got {outcome:?} (reason={:?})",
                supervisor.stop_reason(&run_id)
            );
            supervisor.cleanup_run_home(&env_runtime, &run_id).unwrap();

            #[cfg(unix)]
            assert_eq!(
                count_processes_with_hermes_home(&hermes_home),
                0,
                "M-10 hermes kanban={kanban_on} iter {iter}: leftover processes remain"
            );

            // Post-revocation inference must return 403.
            let resp = client
                .post(format!("{}/v1/chat/completions", broker_handle.base_url()))
                .bearer_auth(&sec)
                .json(&serde_json::json!({
                    "model": "ark-code-latest",
                    "messages": [{"role": "user", "content": "after revoke"}]
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
        }
    }

    up_handle.abort();
    broker_handle.shutdown();
}

/// P2-53: HermesAdapter::start MUST acquire the real resource_key (explicit or derived `repo:<path>`)
/// rather than falling back to `task:<id>`.
#[tokio::test]
async fn hermes_p2_53_adapter_enforces_real_resource_key() {
    use std::fs;
    use std::sync::Arc;

    use rj_agent_adapter::{AdapterError, AgentAdapter};
    use rj_env_runtime::{AccountRuntimePaths, LocalEnvRuntime};
    use rj_journal::{SqliteFileJournalStore, WriteLockRecord};
    use rj_run_supervisor::{ControlledPointMonitor, LocalRunSupervisor, SupervisorError};
    use tempfile::TempDir;

    let root = TempDir::new().unwrap();
    let short_tmp = TempDir::new().unwrap();
    let project_dir = root.path().join("project");
    fs::create_dir_all(&project_dir).unwrap();
    let store = Arc::new(SqliteFileJournalStore::open(root.path().join("journal")).unwrap());
    let paths = AccountRuntimePaths::new(root.path(), "acc-p253-hermes").unwrap();
    let env_runtime = Arc::new(LocalEnvRuntime::new(paths, short_tmp.path()).unwrap());
    let supervisor = Arc::new(LocalRunSupervisor::with_journal(store.clone()).unwrap());
    let monitor = Arc::new(ControlledPointMonitor::new());
    let adapter = HermesAdapter::new(env_runtime.clone(), supervisor.clone(), monitor, None);

    // Case 1: explicit resource_key conflicts with lock held by t2.
    store
        .acquire_write_lock(&WriteLockRecord {
            resource_key: "repo:hermes-p253".into(),
            task_id: "t2".into(),
            run_id: Some("run-t2".into()),
            reason: "active_run".into(),
            acquired_at: "2026-12-01T00:00:00Z".into(),
        })
        .unwrap();
    let prep_explicit = adapter
        .prepare(AdapterPrepareRequest {
            task_id: "t1".into(),
            run_id: "run-hermes-p253-explicit".into(),
            agent_id: "agent-hermes".into(),
            cwd: project_dir.clone(),
            project_root: Some(project_dir.clone()),
            workspace_root: Some(root.path().to_path_buf()),
            worktree_path: Some(project_dir.clone()),
            resource_key: Some("repo:hermes-p253".into()),
            model_catalog_id: "ark-code-latest".into(),
            broker_base_url: "http://127.0.0.1:9".into(),
            broker_run_secret: "sec-p253".into(),
            approval_policy: ApprovalPolicy::Never,
            sandbox_mode: SandboxMode::ReadOnly,
            allow_shell: false,
            allow_plugins: false,
            managed_instructions: "test".into(),
            mcp_servers: vec![],
            cli_binary: None,
        })
        .await
        .unwrap();
    let err_explicit = adapter.start(prep_explicit).await.unwrap_err();
    assert!(
        matches!(
            err_explicit,
            AdapterError::Supervisor(SupervisorError::WriteLockConflict(_))
        ),
        "P2-53: Hermes explicit resource_key must conflict, got {err_explicit:?}"
    );

    // Case 2: derived `repo:<worktree_path>` conflicts with lock held by t2.
    let derived_key = format!("repo:{}", project_dir.display());
    store
        .acquire_write_lock(&WriteLockRecord {
            resource_key: derived_key,
            task_id: "t2".into(),
            run_id: Some("run-t2-derived".into()),
            reason: "active_run".into(),
            acquired_at: "2026-12-01T00:00:00Z".into(),
        })
        .unwrap();
    let prep_derived = adapter
        .prepare(AdapterPrepareRequest {
            task_id: "t1".into(),
            run_id: "run-hermes-p253-derived".into(),
            agent_id: "agent-hermes".into(),
            cwd: project_dir.clone(),
            project_root: Some(project_dir.clone()),
            workspace_root: Some(root.path().to_path_buf()),
            worktree_path: Some(project_dir),
            resource_key: None,
            model_catalog_id: "ark-code-latest".into(),
            broker_base_url: "http://127.0.0.1:9".into(),
            broker_run_secret: "sec-p253".into(),
            approval_policy: ApprovalPolicy::Never,
            sandbox_mode: SandboxMode::ReadOnly,
            allow_shell: false,
            allow_plugins: false,
            managed_instructions: "test".into(),
            mcp_servers: vec![],
            cli_binary: None,
        })
        .await
        .unwrap();
    let err_derived = adapter.start(prep_derived).await.unwrap_err();
    assert!(
        matches!(
            err_derived,
            AdapterError::Supervisor(SupervisorError::WriteLockConflict(_))
        ),
        "P2-53: Hermes derived resource_key must conflict, got {err_derived:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn real_hermes_tool_broker_g4_and_g1_real_shim_kill() {
    use rj_run_supervisor::is_pid_alive;
    use rj_tool_broker::{
        resolve_default_shim_binary, RunSlotPolicyOverride, ToolBrokerEvent, ToolBrokerService,
    };
    use std::collections::BTreeMap;
    use std::process::Command;

    let Some(hermes_bin) = resolve_locked_hermes_bundle_bin() else {
        if require_real_tests() {
            panic!("RJ_REQUIRE_REAL=1 but locked Hermes bundle binary not found");
        }
        eprintln!("skipping real_hermes_tool_broker_g4_and_g1_real_shim_kill: hermes not found");
        return;
    };
    let Some((api_key, url2)) = read_volcengine_env_if_present() else {
        if require_real_tests() {
            panic!("RJ_REQUIRE_REAL=1 but .env.model.key missing");
        }
        eprintln!(
            "skipping real_hermes_tool_broker_g4_and_g1_real_shim_kill: .env.model.key missing"
        );
        return;
    };
    let shim_bin = resolve_default_shim_binary()
        .expect("rj-mcp-shim must be built before running ToolBroker real CLI tests");

    let root = TempDir::new().unwrap();
    let short_tmp = TempDir::new().unwrap();
    let ws_root = root.path().join("workspace");
    let project_dir = ws_root.join("project");
    fs::create_dir_all(&project_dir).unwrap();

    let paths = AccountRuntimePaths::new(&ws_root, "acc-hermes-tb").unwrap();
    let env_runtime = Arc::new(LocalEnvRuntime::new(paths, short_tmp.path()).unwrap());
    let supervisor = Arc::new(LocalRunSupervisor::new());
    let monitor = Arc::new(ControlledPointMonitor::new());
    let broker = Arc::new(ModelBrokerService::new());
    broker.set_pre_inference_hook(Arc::new(ControlledPointPreInferenceHook::new(
        monitor.clone(),
        supervisor.clone(),
        Some(broker.clone()),
    )));
    let broker_handle = broker.start_loopback_server().await.unwrap();

    let tool_broker =
        Arc::new(ToolBrokerService::new_without_approval_for_test().with_shim_binary(&shim_bin));
    let run_id = "run-hermes-tb-g1-real";
    let _guard = HermesDropGuard {
        supervisor: supervisor.clone(),
        env_runtime: env_runtime.clone(),
        run_id: run_id.into(),
    };

    let mut slow_env = BTreeMap::new();
    slow_env.insert("RJ_MCP_INIT_DELAY_MS".into(), "800".into());
    let mut policy = RunSlotPolicyOverride::default();
    policy
        .backend_env_overrides
        .insert("rj_managed_mcp".into(), slow_env);
    tool_broker.set_run_policy_override(run_id, policy);

    let secret = "hermes-tb-g1-sec";
    let base_v1 = format!("{}/v1", broker_handle.base_url());
    let mut aliases = BTreeSet::new();
    aliases.insert("ark-code-latest".into());
    broker
        .register_run(RunRegistration {
            run_id: run_id.into(),
            user_id: "u1".into(),
            project_id: "p1".into(),
            mode: "dev".into(),
            protocol: WireProtocol::OpenAiChatCompletions,
            catalog_model_id: "ark-code-latest".into(),
            allowed_aliases: aliases,
            upstream_model: "ark-code-latest".into(),
            upstream_base_url: url2,
            broker_run_secret: secret.into(),
            upstream_auth: UpstreamAuth::Bearer(api_key),
            require_first_turn_gate: true,
            budget_token_limit: None,
        })
        .unwrap();

    // Before handshake, G-4 gate blocks with 403 mcp_slots_not_ready.
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let gated = http
        .post(format!("{base_v1}/chat/completions"))
        .bearer_auth(secret)
        .json(&json!({
            "model": "ark-code-latest",
            "messages": [{"role": "user", "content": "blocked before handshake"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(gated.status(), reqwest::StatusCode::FORBIDDEN);
    let gated_body: Value = gated.json().await.unwrap();
    assert_eq!(
        gated_body["error"]["code"].as_str(),
        Some("mcp_slots_not_ready")
    );

    let adapter = HermesAdapter::new(
        env_runtime.clone(),
        supervisor.clone(),
        monitor.clone(),
        Some(broker.clone()),
    )
    .with_binary(&hermes_bin)
    .with_tool_broker(tool_broker.clone());

    let mcp_py = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/min_mcp_server.py");
    let prepared = adapter
        .prepare(AdapterPrepareRequest {
            task_id: "task-hermes-tb".into(),
            run_id: run_id.into(),
            agent_id: "agent-hermes-tb".into(),
            cwd: project_dir.clone(),
            project_root: Some(project_dir.clone()),
            workspace_root: Some(ws_root.clone()),
            worktree_path: Some(project_dir.clone()),
            resource_key: None,
            model_catalog_id: "ark-code-latest".into(),
            broker_base_url: base_v1.clone(),
            broker_run_secret: secret.into(),
            approval_policy: ApprovalPolicy::Never,
            sandbox_mode: SandboxMode::ReadOnly,
            allow_shell: false,
            allow_plugins: false,
            managed_instructions: "Reply concisely.".into(),
            mcp_servers: vec![McpServerSpec {
                name: "rj_managed_mcp".into(),
                command: "/usr/bin/python3".into(),
                args: vec![mcp_py.to_string_lossy().into_owned()],
                required: true,
            }],
            cli_binary: Some(hermes_bin),
        })
        .await
        .unwrap();

    let nonce_file = fs::read_dir(&prepared.layout.ipc_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("nonce"))
        .expect("nonce file in ipc_dir");
    let secret_nonce = fs::read_to_string(&nonce_file).unwrap().trim().to_string();
    let real_sock_path = fs::read_dir(&prepared.layout.ipc_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("sock"))
        .expect("uds sock in ipc_dir");

    let cfg_yaml = fs::read_to_string(prepared.layout.hermes_home.join("config.yaml")).unwrap();
    assert!(cfg_yaml.contains("rj-mcp-shim"));
    assert!(
        !cfg_yaml.contains("min_mcp_server.py")
            && !cfg_yaml.contains("rj_auth_nonce")
            && !cfg_yaml.contains(&secret_nonce),
        "Hermes config.yaml leaked backend command or nonce: {cfg_yaml}"
    );
    for (k, v) in &prepared.isolated_env {
        assert!(!k.contains("NONCE") && !v.contains(".nonce") && !v.contains(&secret_nonce));
    }

    let _effective = adapter.start(prepared.clone()).await.unwrap();
    let mut rx = adapter.stream_events(run_id).unwrap();

    assert!(tool_broker.all_required_slots_handshaken(run_id));
    let snap = tool_broker.run_snapshot(run_id).unwrap();
    assert!(snap.first_turn_released);
    let slot_snap = &snap.slots["rj_managed_mcp"];
    assert!(slot_snap.ipc_bound && slot_snap.nonce_consumed && slot_snap.listener_removed);
    assert!(slot_snap.handshaken);
    let shim_pid = slot_snap.shim_pid.expect("real rj-mcp-shim pid");
    let backend_pid = slot_snap.backend_pid.expect("managed backend MCP pid");
    assert!(is_pid_alive(shim_pid));
    assert!(is_pid_alive(backend_pid));

    // Turn 1 succeeds via Volcengine after G-4 gate released.
    let reply1 = match adapter
        .send_prompt(run_id, "Reply with exactly HERMES_TB_G4_OK")
        .await
    {
        Ok(r) => r,
        Err(e) => {
            let mut entries = Vec::new();
            fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
                if let Ok(rd) = fs::read_dir(dir) {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        let rel = p.strip_prefix(base).unwrap_or(&p).display().to_string();
                        out.push(rel);
                        if p.is_dir() {
                            walk(&p, base, out);
                        }
                    }
                }
            }
            walk(
                &prepared.layout.hermes_home,
                &prepared.layout.hermes_home,
                &mut entries,
            );
            entries.sort();
            panic!("Turn 1 failed: {e}; .hermes entries={entries:?}");
        }
    };
    assert!(
        reply1.contains("HERMES_TB_G4_OK"),
        "unexpected Hermes Turn 1 reply: {reply1}"
    );

    // G-1: Kill the REAL rj-mcp-shim process (SIGKILL)!
    let kill_status = Command::new("kill")
        .args(["-9", &shim_pid.to_string()])
        .status()
        .unwrap();
    assert!(
        kill_status.success(),
        "failed SIGKILL on real rj-mcp-shim pid {shim_pid}: {kill_status}"
    );

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        if let Some(s) = tool_broker.run_snapshot(run_id) {
            if s.stop_triggered
                && s.lease_revoked
                && s.slots["rj_managed_mcp"].bridge_lost
                && broker.is_run_revoked(run_id)
                && supervisor.is_reaped(run_id)
                && !is_pid_alive(backend_pid)
            {
                break;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "G-1 real shim kill did not terminate Run in time: tb={:?}",
                tool_broker.run_snapshot(run_id)
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    assert!(tool_broker
        .events_for_run(run_id)
        .iter()
        .any(|e| matches!(e, ToolBrokerEvent::BridgeLost { .. })));

    let saw_bridge_lost_event = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Ok(ev) = rx.recv().await {
            if ev.event_type == "mcp.bridge_lost" {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(
        saw_bridge_lost_event,
        "expected mcp.bridge_lost adapter event"
    );

    // Rebuilt rj-mcp-shim against the exact consumed UDS / nonce must fail.
    assert!(!nonce_file.exists(), "original nonce file must be consumed");
    assert!(
        !real_sock_path.exists(),
        "original UDS listener must be removed"
    );
    let rebuilt_nonce = root.path().join("rebuilt.nonce");
    fs::write(&rebuilt_nonce, &secret_nonce).unwrap();
    let rebuilt_out = Command::new(&shim_bin)
        .args([
            "--endpoint",
            &real_sock_path.to_string_lossy(),
            "--nonce-file",
        ])
        .arg(&rebuilt_nonce)
        .output()
        .unwrap();
    assert!(!rebuilt_out.status.success());

    // Subsequent prompt and recover must fail because G-1 disabled auto-reuse.
    let err_prompt = adapter
        .send_prompt(run_id, "must be denied after G-1")
        .await
        .unwrap_err();
    assert!(
        err_prompt.to_string().contains("bridge lost")
            || err_prompt.to_string().contains("failed")
            || err_prompt.to_string().contains("not found"),
        "expected G-1 denial on send_prompt, got: {err_prompt}"
    );
    assert!(adapter.recover(run_id).await.is_err());

    // ModelBroker remains revoked.
    let post_g1 = http
        .post(format!("{base_v1}/chat/completions"))
        .bearer_auth(secret)
        .json(&json!({
            "model": "ark-code-latest",
            "messages": [{"role": "user", "content": "after G-1"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_g1.status(), reqwest::StatusCode::FORBIDDEN);

    supervisor.cleanup_run_home(&env_runtime, run_id).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn hermes_egress_proxy_env_and_stop_cleanup() {
    let ws = TempDir::new().unwrap();
    let short_tmp = TempDir::new().unwrap();
    let project_dir = ws.path().join("proj-h-egress-unit");
    fs::create_dir_all(&project_dir).unwrap();
    let paths = AccountRuntimePaths::new(ws.path(), "acc-h-egress-unit").unwrap();
    let env_runtime = Arc::new(LocalEnvRuntime::new(paths, short_tmp.path()).unwrap());
    let supervisor = Arc::new(LocalRunSupervisor::new());
    let monitor = Arc::new(ControlledPointMonitor::new());
    let egress = Arc::new(EgressProxyService::new().with_default_policy(EgressPolicy {
        project_id: "proj-h-egress-unit".into(),
        mode: RunModeKind::Research,
        external_network_enabled: false,
        ..EgressPolicy::default()
    }));

    let run_id = "run-h-egress-unit";
    let adapter = HermesAdapter::new(env_runtime.clone(), supervisor, monitor, None)
        .with_binary("hermes")
        .with_egress_proxy(egress.clone());

    let prepared = adapter
        .prepare(AdapterPrepareRequest {
            task_id: "t-he-1".into(),
            run_id: run_id.into(),
            agent_id: "a-he-1".into(),
            cwd: project_dir.clone(),
            project_root: Some(project_dir.clone()),
            workspace_root: Some(ws.path().to_path_buf()),
            worktree_path: Some(project_dir),
            resource_key: None,
            model_catalog_id: "ark-code-latest".into(),
            broker_base_url: "http://127.0.0.1:55555/v1".into(),
            broker_run_secret: "sec-he-1".into(),
            approval_policy: ApprovalPolicy::OnRequest,
            sandbox_mode: SandboxMode::ReadOnly,
            allow_shell: false,
            allow_plugins: false,
            managed_instructions: "MANAGED".into(),
            mcp_servers: vec![],
            cli_binary: Some(PathBuf::from("hermes")),
        })
        .await
        .unwrap();

    let expected_proxy = egress.run_proxy_url(run_id).expect("run proxy started");
    for k in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"] {
        assert_eq!(
            prepared.isolated_env.get(k).map(String::as_str),
            Some(expected_proxy.as_str())
        );
    }
    for k in ["NO_PROXY", "no_proxy"] {
        let val = prepared.isolated_env.get(k).expect("NO_PROXY set");
        assert!(val.contains("127.0.0.1") && val.contains("localhost") && val.contains("::1"));
    }

    egress.stop_run_proxy(run_id);
    assert!(egress.run_proxy_url(run_id).is_none());
    let _ = env_runtime.cleanup_run(&prepared.layout, true);
}

#[cfg(unix)]
#[tokio::test]
async fn real_hermes_per_process_outbound_verification() {
    use rj_tool_broker::{resolve_default_shim_binary, RunSlotPolicyOverride, ToolBrokerService};

    let Some(hermes_bin) = resolve_locked_hermes_bundle_bin() else {
        if require_real_tests() {
            panic!("RJ_REQUIRE_REAL=1 but locked Hermes bundle binary not found");
        }
        return;
    };
    let Some((api_key, url2)) = read_volcengine_env_if_present() else {
        if require_real_tests() {
            panic!("RJ_REQUIRE_REAL=1 but .env.model.key missing");
        }
        return;
    };
    let shim_bin = resolve_default_shim_binary()
        .expect("rj-mcp-shim must be built before running ToolBroker real CLI tests");

    let root = TempDir::new().unwrap();
    let short_tmp = TempDir::new().unwrap();
    let ws_root = root.path().join("workspace");
    let project_dir = ws_root.join("project");
    fs::create_dir_all(&project_dir).unwrap();

    let paths = AccountRuntimePaths::new(&ws_root, "acc-hermes-outbound").unwrap();
    let env_runtime = Arc::new(LocalEnvRuntime::new(paths, short_tmp.path()).unwrap());
    let supervisor = Arc::new(LocalRunSupervisor::new());
    let monitor = Arc::new(ControlledPointMonitor::new());

    let egress_policy = EgressPolicy {
        project_id: "proj-hermes-outbound".into(),
        mode: RunModeKind::Research,
        external_network_enabled: false,
        ..EgressPolicy::default()
    };
    let egress = Arc::new(EgressProxyService::new().with_default_policy(egress_policy.clone()));

    let broker = Arc::new(ModelBrokerService::new());
    let broker_handle = broker.start_loopback_server().await.unwrap();

    let run_id = "run-hermes-real-outbound";
    let _guard = HermesDropGuard {
        supervisor: supervisor.clone(),
        env_runtime: env_runtime.clone(),
        run_id: run_id.into(),
    };
    let secret = "sec-hermes-real-outbound";
    let base_v1 = format!("{}/v1", broker_handle.base_url());
    let mut aliases = BTreeSet::new();
    aliases.insert("ark-code-latest".into());
    broker
        .register_run(RunRegistration {
            run_id: run_id.into(),
            user_id: "u1".into(),
            project_id: "proj-hermes-outbound".into(),
            mode: "research".into(),
            protocol: WireProtocol::OpenAiChatCompletions,
            catalog_model_id: "ark-code-latest".into(),
            allowed_aliases: aliases,
            upstream_model: "ark-code-latest".into(),
            upstream_base_url: url2,
            broker_run_secret: secret.into(),
            upstream_auth: UpstreamAuth::Bearer(api_key),
            require_first_turn_gate: true,
            budget_token_limit: None,
        })
        .unwrap();

    let tool_broker = Arc::new(
        ToolBrokerService::new_without_approval_for_test()
            .with_shim_binary(&shim_bin)
            .with_egress_proxy(egress.clone()),
    );
    let mut tb_override = RunSlotPolicyOverride::default();
    tb_override.controlled_egress_slots.push((
        "rj_egress".to_string(),
        true,
        egress_policy.clone(),
    ));
    tool_broker.set_run_policy_override(run_id, tb_override);
    egress.set_run_policy(run_id, egress_policy);

    let adapter = HermesAdapter::new(
        env_runtime.clone(),
        supervisor.clone(),
        monitor,
        Some(broker.clone()),
    )
    .with_binary(&hermes_bin)
    .with_tool_broker(tool_broker.clone())
    .with_egress_proxy(egress.clone());

    let prepared = adapter
        .prepare(AdapterPrepareRequest {
            task_id: "task-hermes-outbound".into(),
            run_id: run_id.into(),
            agent_id: "agent-hermes-outbound".into(),
            cwd: project_dir.clone(),
            project_root: Some(project_dir.clone()),
            workspace_root: Some(ws_root.clone()),
            worktree_path: Some(project_dir),
            resource_key: None,
            model_catalog_id: "ark-code-latest".into(),
            broker_base_url: base_v1,
            broker_run_secret: secret.into(),
            approval_policy: ApprovalPolicy::OnRequest,
            sandbox_mode: SandboxMode::ReadOnly,
            allow_shell: false,
            allow_plugins: false,
            managed_instructions: "Reply concisely and follow instructions exactly.".into(),
            mcp_servers: vec![],
            cli_binary: Some(hermes_bin),
        })
        .await
        .unwrap();

    assert!(egress.run_proxy_url(run_id).is_some());
    let effective = adapter.start(prepared).await.unwrap();
    assert!(effective.mcp_servers.contains(&"rj_egress".to_string()));
    assert!(tool_broker.all_required_slots_handshaken(run_id));

    let reply = adapter
        .send_prompt(
            run_id,
            "Reply with exactly HERMES_EGRESS_VERIFIED and nothing else.",
        )
        .await
        .unwrap();
    assert!(
        reply.contains("HERMES_EGRESS_VERIFIED"),
        "unexpected Hermes reply: {reply}"
    );
    assert!(broker.total_usage_for_run(run_id).unwrap().total_tokens > 0);

    // Per-process outbound audit: with model_catalog.enabled=false, updates.check=false,
    // plugins.auto_update_check_hours=0, and security.allow_lazy_installs=false,
    // Hermes must make 0 external proxy requests (model_catalog/openrouter suppressed).
    let proxy_events: Vec<_> = egress
        .audit_events_for_run(run_id)
        .into_iter()
        .filter(|e| {
            matches!(
                e.action,
                EgressAction::ForwardProxyHttp | EgressAction::ForwardProxyConnect
            )
        })
        .collect();
    assert!(
        proxy_events.is_empty(),
        "Hermes with model_catalog.enabled=false made unexpected proxy requests: {proxy_events:?}"
    );

    // Also verify controlled_web_search > 200 chars is blocked on this Run.
    let err_q = tool_broker
        .controlled_web_search(
            run_id,
            rj_egress_proxy::ControlledSearchRequest {
                query: "q".repeat(201),
                purpose: "hermes_len_check".into(),
                max_results: 3,
                attachments: vec![],
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err_q,
        rj_tool_broker::ToolBrokerError::Egress(
            rj_egress_proxy::EgressError::ExternalNetworkDisabled
        )
    ));

    adapter.cancel(run_id).await.unwrap();
    assert!(egress.run_proxy_url(run_id).is_none());
    assert!(supervisor.is_reaped(run_id));
    supervisor.cleanup_run_home(&env_runtime, run_id).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn hermes_hosted_approval_callbacks_and_live_mode_switching() {
    use futures_util::{SinkExt, StreamExt};
    use rj_agent_adapter::ApprovalDecision;
    use rj_approval::{
        ApprovalCliEngine, ApprovalMode, ApprovalService, EffectiveCapabilityProfile,
        ProjectApprovalPolicy, UNSANDBOXED_SHELL_WARNING,
    };
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message;

    let root = TempDir::new().unwrap();
    let short_tmp = TempDir::new().unwrap();
    let project_dir = root.path().join("project");
    let outside_dir = root.path().join("outside");
    fs::create_dir_all(&project_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let out_file = outside_dir
        .join("escape.txt")
        .to_string_lossy()
        .into_owned();
    let recorded_responses: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_c = recorded_responses.clone();
    let out_file_c = out_file.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_port = listener.local_addr().unwrap().port();
    let gw_handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let rec_c = recorded_c.clone();
            let out_f = out_file_c.clone();
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let (mut write, mut read) = ws.split();
                let mut count = 0u32;
                while let Some(Ok(Message::Text(txt))) = read.next().await {
                    let Ok(msg) = serde_json::from_str::<Value>(&txt) else {
                        continue;
                    };
                    let id = msg.get("id").cloned().unwrap_or(json!(1));
                    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    match method {
                        "session.create" => {
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "stored_session_id": "hermes-sess-appr",
                                    "execution_generation": 1
                                }
                            });
                            let _ = write.send(Message::Text(resp.to_string())).await;
                        }
                        "approval.respond" => {
                            if let Ok(mut g) = rec_c.lock() {
                                g.push(msg.get("params").cloned().unwrap_or(Value::Null));
                            }
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": { "ok": true }
                            });
                            let _ = write.send(Message::Text(resp.to_string())).await;
                        }
                        "prompt.submit" => {
                            count += 1;
                            let aid = format!("adm-{count}");
                            let prompt_text = msg
                                .pointer("/params/text")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": { "admission_id": aid }
                            });
                            let _ = write.send(Message::Text(resp.to_string())).await;

                            let (prompt_id, payload_extra) = match prompt_text {
                                "STEP1_TERM_FULL" => {
                                    ("hp-1", json!({ "tool": "terminal", "command": "echo hi" }))
                                }
                                "STEP2_TERM_MANUAL" => {
                                    ("hp-2", json!({ "tool": "terminal", "command": "ls" }))
                                }
                                _ => ("hp-3", json!({ "tool": "file_write", "path": out_f })),
                            };
                            let mut pl = payload_extra.as_object().unwrap().clone();
                            pl.insert("prompt_id".into(), json!(prompt_id));
                            pl.insert("execution_generation".into(), json!(1));
                            let ev = json!({
                                "jsonrpc": "2.0",
                                "method": "gateway.event",
                                "params": {
                                    "session_id": "hermes-sess-appr",
                                    "execution_generation": 1,
                                    "type": "approval.request",
                                    "payload": Value::Object(pl),
                                }
                            });
                            let _ = write.send(Message::Text(ev.to_string())).await;

                            let done = json!({
                                "jsonrpc": "2.0",
                                "method": "gateway.event",
                                "params": {
                                    "session_id": "hermes-sess-appr",
                                    "execution_generation": 1,
                                    "admission_id": aid,
                                    "type": "message.complete",
                                    "payload": { "text": "HERMES_APPR_OK" }
                                }
                            });
                            let _ = write.send(Message::Text(done.to_string())).await;
                        }
                        _ => {
                            let resp = json!({ "jsonrpc": "2.0", "id": id, "result": {} });
                            let _ = write.send(Message::Text(resp.to_string())).await;
                        }
                    }
                }
            });
        }
    });

    let fake_bin = write_fake_gateway_launcher(root.path(), gw_port);
    let paths = AccountRuntimePaths::new(root.path(), "acc-hermes-appr").unwrap();
    let env_runtime = Arc::new(LocalEnvRuntime::new(paths, short_tmp.path()).unwrap());
    let supervisor = Arc::new(LocalRunSupervisor::new());
    let monitor = Arc::new(ControlledPointMonitor::new());
    let broker = Arc::new(ModelBrokerService::new());
    let broker_handle = broker.start_loopback_server().await.unwrap();

    let approval = Arc::new(ApprovalService::new());
    let project = ProjectApprovalPolicy {
        project_id: "proj-hermes".into(),
        ceiling: ApprovalMode::FullAccess,
        default_mode: ApprovalMode::FullAccess,
        allow_unsandboxed_shell_auto_approve: true,
        ..Default::default()
    };
    approval
        .register_task(
            "task-hermes-appr",
            project,
            Some(ApprovalMode::FullAccess),
            "dev",
        )
        .unwrap();

    let run_id = "run-hermes-appr";
    let cap = EffectiveCapabilityProfile {
        role_id: "developer".into(),
        cli: ApprovalCliEngine::Hermes,
        granted_capabilities: BTreeSet::from(["filesystem.read".into(), "filesystem.write".into()]),
        allow_shell: true,
        has_verified_os_sandbox: false,
        sandbox_allows_write: true,
        writable_roots: vec![project_dir.clone()],
        allow_network: false,
        role_declared_always_confirm_actions: BTreeSet::new(),
    };
    approval
        .attach_run(
            "task-hermes-appr",
            run_id,
            ApprovalCliEngine::Hermes,
            cap,
            true,
            "manual",
        )
        .unwrap();

    let adapter = HermesAdapter::new(
        env_runtime.clone(),
        supervisor.clone(),
        monitor,
        Some(broker),
    )
    .with_binary(&fake_bin)
    .with_approval_service(approval.clone());

    let prepared = adapter
        .prepare(AdapterPrepareRequest {
            task_id: "task-hermes-appr".into(),
            run_id: run_id.into(),
            agent_id: "agent-hermes".into(),
            cwd: project_dir.clone(),
            project_root: Some(project_dir.clone()),
            workspace_root: Some(root.path().to_path_buf()),
            worktree_path: Some(project_dir),
            resource_key: None,
            model_catalog_id: "ark-code-latest".into(),
            broker_base_url: format!("{}/v1", broker_handle.base_url()),
            broker_run_secret: "sec-h-appr".into(),
            approval_policy: ApprovalPolicy::Never,
            sandbox_mode: SandboxMode::WorkspaceWrite,
            allow_shell: true,
            allow_plugins: false,
            managed_instructions: "MANAGED".into(),
            mcp_servers: vec![],
            cli_binary: Some(fake_bin),
        })
        .await
        .unwrap();

    // Even when ApprovalPolicy::Never is passed, hosted mode keeps Hermes config at `manual`.
    let cfg_val: Value =
        serde_json::from_str(&fs::read_to_string(&prepared.config_path).unwrap()).unwrap();
    assert_eq!(cfg_val["approvals"]["mode"].as_str(), Some("manual"));

    adapter.start(prepared).await.unwrap();
    let mut rx = adapter.stream_events(run_id).unwrap();

    // 1. FullAccess + allow_unsandboxed_shell_auto_approve=true -> auto-responds `once` with warning!
    adapter
        .send_prompt(run_id, "STEP1_TERM_FULL")
        .await
        .unwrap();
    let ev1 = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ev = rx.recv().await.unwrap();
            if ev.event_type == "approval_auto_approved" {
                return ev;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(
        ev1.payload["rj_approval"]["unsandboxed_shell_warning"].as_str(),
        Some(UNSANDBOXED_SHELL_WARNING)
    );

    // 2. Runtime tighten FullAccess -> Manual: terminal command now prompts human & waits!
    approval
        .switch_task_mode("task-hermes-appr", ApprovalMode::Manual, "alice", "tighten")
        .unwrap();
    adapter
        .send_prompt(run_id, "STEP2_TERM_MANUAL")
        .await
        .unwrap();
    let ev2 = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ev = rx.recv().await.unwrap();
            if ev.event_type == "approval.request"
                && ev
                    .payload
                    .pointer("/payload/prompt_id")
                    .and_then(|v| v.as_str())
                    == Some("hp-2")
            {
                return ev;
            }
        }
    })
    .await
    .unwrap();
    assert!(ev2.payload["rj_approval"]["confirmation_id"].is_string());
    adapter
        .respond_approval(run_id, "hp-2", ApprovalDecision::Decline)
        .await
        .unwrap();

    // 3. Relax back to FullAccess: out-of-bounds file write STILL requires human confirmation!
    approval
        .switch_task_mode(
            "task-hermes-appr",
            ApprovalMode::FullAccess,
            "alice",
            "full",
        )
        .unwrap();
    adapter.send_prompt(run_id, "STEP3_OOB_FULL").await.unwrap();
    let ev3 = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ev = rx.recv().await.unwrap();
            if ev.event_type == "approval.request"
                && ev
                    .payload
                    .pointer("/payload/prompt_id")
                    .and_then(|v| v.as_str())
                    == Some("hp-3")
            {
                return ev;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(
        ev3.payload["rj_approval"]["always_confirm_reason"]["kind"].as_str(),
        Some("managed_out_of_bounds_write")
    );
    adapter
        .respond_approval(run_id, "hp-3", ApprovalDecision::Accept)
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(150)).await;
    let resps = recorded_responses.lock().unwrap().clone();
    assert!(resps
        .iter()
        .any(|r| r["prompt_id"] == "hp-1" && r["choice"] == "once"));
    assert!(resps
        .iter()
        .any(|r| r["prompt_id"] == "hp-2" && r["choice"] == "deny"));
    assert!(resps
        .iter()
        .any(|r| r["prompt_id"] == "hp-3" && r["choice"] == "once"));

    adapter.cancel(run_id).await.unwrap();
    gw_handle.abort();
    broker_handle.shutdown();
    supervisor.cleanup_run_home(&env_runtime, run_id).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn p1_52_hermes_idle_timeout_allows_active_event_stream_and_times_out_when_silent() {
    use futures_util::{SinkExt, StreamExt};
    use std::time::Duration;
    use tokio_tungstenite::tungstenite::Message;
    use uuid::Uuid;

    let root = TempDir::new().unwrap();
    let short_tmp = TempDir::new().unwrap();
    let project_dir = root.path().join("proj-p152");
    fs::create_dir_all(&project_dir).unwrap();

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_port = gw_listener.local_addr().unwrap().port();
    let gw_handle = tokio::spawn(async move {
        while let Ok((stream, _)) = gw_listener.accept().await {
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let (mut write, mut read) = ws.split();
                while let Some(Ok(Message::Text(txt))) = read.next().await {
                    let Ok(msg) = serde_json::from_str::<Value>(&txt) else {
                        continue;
                    };
                    let id = msg.get("id").cloned().unwrap_or(json!(1));
                    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    match method {
                        "session.create" => {
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": { "stored_session_id": "hermes-p152", "execution_generation": 1 }
                            });
                            let _ = write.send(Message::Text(resp.to_string())).await;
                        }
                        "prompt.submit" => {
                            let prompt_text = msg
                                .pointer("/params/text")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let aid = format!("adm-{}", Uuid::new_v4().simple());
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": { "admission_id": aid }
                            });
                            let _ = write.send(Message::Text(resp.to_string())).await;
                            if prompt_text == "ACTIVE_STREAM" {
                                // Emit periodic events every 300ms for 1.5s (> 700ms idle timeout).
                                for chunk in ["part1-", "part2-", "part3-", "part4-", "ok"] {
                                    tokio::time::sleep(Duration::from_millis(300)).await;
                                    let delta = json!({
                                        "jsonrpc": "2.0",
                                        "method": "gateway.event",
                                        "params": {
                                            "session_id": "hermes-p152",
                                            "execution_generation": 1,
                                            "type": "message.delta",
                                            "payload": { "delta": chunk }
                                        }
                                    });
                                    let _ = write.send(Message::Text(delta.to_string())).await;
                                }
                                let done = json!({
                                    "jsonrpc": "2.0",
                                    "method": "gateway.event",
                                    "params": {
                                        "session_id": "hermes-p152",
                                        "execution_generation": 1,
                                        "admission_id": aid,
                                        "type": "message.complete",
                                        "payload": {}
                                    }
                                });
                                let _ = write.send(Message::Text(done.to_string())).await;
                            }
                            // For "SILENT_HANG", emit nothing after ack -> must hit idle timeout.
                        }
                        _ => {
                            let resp = json!({ "jsonrpc": "2.0", "id": id, "result": {} });
                            let _ = write.send(Message::Text(resp.to_string())).await;
                        }
                    }
                }
            });
        }
    });

    let fake_bin = write_fake_gateway_launcher(root.path(), gw_port);
    let paths = AccountRuntimePaths::new(root.path(), "acc-hermes-p152").unwrap();
    let env_runtime = Arc::new(LocalEnvRuntime::new(paths, short_tmp.path()).unwrap());
    let supervisor = Arc::new(LocalRunSupervisor::new());
    let monitor = Arc::new(ControlledPointMonitor::new());
    let broker = Arc::new(ModelBrokerService::new());
    let broker_handle = broker.start_loopback_server().await.unwrap();

    let adapter = HermesAdapter::new(
        env_runtime.clone(),
        supervisor.clone(),
        monitor,
        Some(broker),
    )
    .with_binary(&fake_bin)
    .with_turn_timeouts(Duration::from_millis(700), Some(Duration::from_secs(10)));

    let run_id = "run-hermes-p152";
    let prepared = adapter
        .prepare(AdapterPrepareRequest {
            task_id: "task-hermes-p152".into(),
            run_id: run_id.into(),
            agent_id: "agent-hermes".into(),
            cwd: project_dir.clone(),
            project_root: Some(project_dir.clone()),
            workspace_root: Some(root.path().to_path_buf()),
            worktree_path: Some(project_dir),
            resource_key: None,
            model_catalog_id: "ark-code-latest".into(),
            broker_base_url: format!("{}/v1", broker_handle.base_url()),
            broker_run_secret: "sec-h-p152".into(),
            approval_policy: ApprovalPolicy::OnRequest,
            sandbox_mode: SandboxMode::WorkspaceWrite,
            allow_shell: false,
            allow_plugins: false,
            managed_instructions: "MANAGED".into(),
            mcp_servers: vec![],
            cli_binary: Some(fake_bin),
        })
        .await
        .unwrap();

    adapter.start(prepared).await.unwrap();

    let active_reply = adapter.send_prompt(run_id, "ACTIVE_STREAM").await.unwrap();
    assert_eq!(active_reply, "part1-part2-part3-part4-ok");

    let silent_err = adapter
        .send_prompt(run_id, "SILENT_HANG")
        .await
        .unwrap_err();
    assert!(matches!(silent_err, AdapterError::Timeout(_)));

    adapter.cancel(run_id).await.unwrap();
    gw_handle.abort();
    broker_handle.shutdown();
    supervisor.cleanup_run_home(&env_runtime, run_id).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn p2_144_hermes_idle_timeout_paused_during_active_tool_call() {
    use futures_util::{SinkExt, StreamExt};
    use std::time::Duration;
    use tokio_tungstenite::tungstenite::Message;
    use uuid::Uuid;

    let root = TempDir::new().unwrap();
    let short_tmp = TempDir::new().unwrap();
    let project_dir = root.path().join("proj-p2144-tool");
    fs::create_dir_all(&project_dir).unwrap();

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_port = gw_listener.local_addr().unwrap().port();
    let gw_handle = tokio::spawn(async move {
        while let Ok((stream, _)) = gw_listener.accept().await {
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let (mut write, mut read) = ws.split();
                while let Some(Ok(Message::Text(txt))) = read.next().await {
                    let Ok(msg) = serde_json::from_str::<Value>(&txt) else {
                        continue;
                    };
                    let id = msg.get("id").cloned().unwrap_or(json!(1));
                    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    match method {
                        "session.create" => {
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": { "stored_session_id": "hermes-p2144-tool", "execution_generation": 1 }
                            });
                            let _ = write.send(Message::Text(resp.to_string())).await;
                        }
                        "prompt.submit" => {
                            let prompt_text = msg
                                .pointer("/params/text")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let aid = format!("adm-{}", Uuid::new_v4().simple());
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": { "admission_id": aid }
                            });
                            let _ = write.send(Message::Text(resp.to_string())).await;

                            let start_ev = json!({
                                "jsonrpc": "2.0",
                                "method": "gateway.event",
                                "params": {
                                    "session_id": "hermes-p2144-tool",
                                    "execution_generation": 1,
                                    "type": "tool.started",
                                    "payload": { "call_id": "tc-p2144-1", "name": "slow_tool" }
                                }
                            });
                            let _ = write.send(Message::Text(start_ev.to_string())).await;

                            if prompt_text == "LONG_TOOL" {
                                // Silent for 1.3s (> 500ms idle timeout) while tool is running.
                                tokio::time::sleep(Duration::from_millis(1300)).await;
                                let end_ev = json!({
                                    "jsonrpc": "2.0",
                                    "method": "gateway.event",
                                    "params": {
                                        "session_id": "hermes-p2144-tool",
                                        "execution_generation": 1,
                                        "type": "tool.completed",
                                        "payload": { "call_id": "tc-p2144-1", "name": "slow_tool" }
                                    }
                                });
                                let _ = write.send(Message::Text(end_ev.to_string())).await;
                                let done = json!({
                                    "jsonrpc": "2.0",
                                    "method": "gateway.event",
                                    "params": {
                                        "session_id": "hermes-p2144-tool",
                                        "execution_generation": 1,
                                        "admission_id": aid,
                                        "type": "message.complete",
                                        "payload": { "text": "TOOL_CALL_DONE" }
                                    }
                                });
                                let _ = write.send(Message::Text(done.to_string())).await;
                            }
                            // For "HUNG_TOOL", tool never completes -> must still obey turn_max_timeout.
                        }
                        _ => {
                            let resp = json!({ "jsonrpc": "2.0", "id": id, "result": {} });
                            let _ = write.send(Message::Text(resp.to_string())).await;
                        }
                    }
                }
            });
        }
    });

    let fake_bin = write_fake_gateway_launcher(root.path(), gw_port);
    let paths = AccountRuntimePaths::new(root.path(), "acc-hermes-p2144-tool").unwrap();
    let env_runtime = Arc::new(LocalEnvRuntime::new(paths, short_tmp.path()).unwrap());
    let supervisor = Arc::new(LocalRunSupervisor::new());
    let monitor = Arc::new(ControlledPointMonitor::new());
    let broker = Arc::new(ModelBrokerService::new());
    let broker_handle = broker.start_loopback_server().await.unwrap();

    let adapter = HermesAdapter::new(
        env_runtime.clone(),
        supervisor.clone(),
        monitor.clone(),
        Some(broker.clone()),
    )
    .with_binary(&fake_bin)
    .with_turn_timeouts(Duration::from_millis(500), Some(Duration::from_secs(10)));

    let run_id = "run-hermes-p2144-tool";
    let prepared = adapter
        .prepare(AdapterPrepareRequest {
            task_id: "task-hermes-p2144-tool".into(),
            run_id: run_id.into(),
            agent_id: "agent-hermes".into(),
            cwd: project_dir.clone(),
            project_root: Some(project_dir.clone()),
            workspace_root: Some(root.path().to_path_buf()),
            worktree_path: Some(project_dir.clone()),
            resource_key: None,
            model_catalog_id: "ark-code-latest".into(),
            broker_base_url: format!("{}/v1", broker_handle.base_url()),
            broker_run_secret: "sec-h-p2144-t".into(),
            approval_policy: ApprovalPolicy::OnRequest,
            sandbox_mode: SandboxMode::WorkspaceWrite,
            allow_shell: false,
            allow_plugins: false,
            managed_instructions: "MANAGED".into(),
            mcp_servers: vec![],
            cli_binary: Some(fake_bin.clone()),
        })
        .await
        .unwrap();
    adapter.start(prepared).await.unwrap();

    let reply = adapter.send_prompt(run_id, "LONG_TOOL").await.unwrap();
    assert_eq!(reply, "TOOL_CALL_DONE");
    adapter.cancel(run_id).await.unwrap();
    supervisor.cleanup_run_home(&env_runtime, run_id).unwrap();

    // Verify turn_max_timeout still caps a stuck tool call.
    let bounded_adapter = HermesAdapter::new(
        env_runtime.clone(),
        supervisor.clone(),
        monitor,
        Some(broker),
    )
    .with_binary(&fake_bin)
    .with_turn_timeouts(
        Duration::from_millis(400),
        Some(Duration::from_millis(1200)),
    );

    let run_id_cap = "run-hermes-p2144-cap";
    let prepared_cap = bounded_adapter
        .prepare(AdapterPrepareRequest {
            task_id: "task-hermes-p2144-cap".into(),
            run_id: run_id_cap.into(),
            agent_id: "agent-hermes".into(),
            cwd: project_dir.clone(),
            project_root: Some(project_dir.clone()),
            workspace_root: Some(root.path().to_path_buf()),
            worktree_path: Some(project_dir),
            resource_key: None,
            model_catalog_id: "ark-code-latest".into(),
            broker_base_url: format!("{}/v1", broker_handle.base_url()),
            broker_run_secret: "sec-h-p2144-c".into(),
            approval_policy: ApprovalPolicy::OnRequest,
            sandbox_mode: SandboxMode::WorkspaceWrite,
            allow_shell: false,
            allow_plugins: false,
            managed_instructions: "MANAGED".into(),
            mcp_servers: vec![],
            cli_binary: Some(fake_bin),
        })
        .await
        .unwrap();
    bounded_adapter.start(prepared_cap).await.unwrap();

    let err = bounded_adapter
        .send_prompt(run_id_cap, "HUNG_TOOL")
        .await
        .unwrap_err();
    assert!(matches!(err, AdapterError::Timeout(_)));

    bounded_adapter.cancel(run_id_cap).await.unwrap();
    gw_handle.abort();
    broker_handle.shutdown();
    supervisor
        .cleanup_run_home(&env_runtime, run_id_cap)
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn p2_144_hermes_idle_timeout_paused_during_pending_approval() {
    use futures_util::{SinkExt, StreamExt};
    use rj_agent_adapter::ApprovalDecision;
    use rj_approval::{
        ApprovalCliEngine, ApprovalMode, ApprovalService, EffectiveCapabilityProfile,
        ProjectApprovalPolicy,
    };
    use std::time::Duration;
    use tokio::sync::Mutex as AsyncMutex;
    use tokio_tungstenite::tungstenite::Message;
    use uuid::Uuid;

    let root = TempDir::new().unwrap();
    let short_tmp = TempDir::new().unwrap();
    let project_dir = root.path().join("proj-p2144-appr");
    fs::create_dir_all(&project_dir).unwrap();

    let pending_aid: Arc<AsyncMutex<Option<String>>> = Arc::new(AsyncMutex::new(None));
    let pending_aid_srv = Arc::clone(&pending_aid);

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_port = gw_listener.local_addr().unwrap().port();
    let gw_handle = tokio::spawn(async move {
        while let Ok((stream, _)) = gw_listener.accept().await {
            let aid_c = Arc::clone(&pending_aid_srv);
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let (mut write, mut read) = ws.split();
                while let Some(Ok(Message::Text(txt))) = read.next().await {
                    let Ok(msg) = serde_json::from_str::<Value>(&txt) else {
                        continue;
                    };
                    let id = msg.get("id").cloned().unwrap_or(json!(1));
                    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    match method {
                        "session.create" => {
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": { "stored_session_id": "hermes-p2144-appr", "execution_generation": 1 }
                            });
                            let _ = write.send(Message::Text(resp.to_string())).await;
                        }
                        "prompt.submit" => {
                            let aid = format!("adm-{}", Uuid::new_v4().simple());
                            *aid_c.lock().await = Some(aid.clone());
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": { "admission_id": aid }
                            });
                            let _ = write.send(Message::Text(resp.to_string())).await;

                            let req_ev = json!({
                                "jsonrpc": "2.0",
                                "method": "gateway.event",
                                "params": {
                                    "session_id": "hermes-p2144-appr",
                                    "execution_generation": 1,
                                    "type": "approval.request",
                                    "payload": {
                                        "prompt_id": "ap-p2144",
                                        "execution_generation": 1,
                                        "tool": "terminal",
                                        "command": "echo ok"
                                    }
                                }
                            });
                            let _ = write.send(Message::Text(req_ev.to_string())).await;
                        }
                        "approval.respond" => {
                            let resp = json!({ "jsonrpc": "2.0", "id": id, "result": {} });
                            let _ = write.send(Message::Text(resp.to_string())).await;
                            let aid = aid_c.lock().await.take().unwrap_or_default();
                            let done = json!({
                                "jsonrpc": "2.0",
                                "method": "gateway.event",
                                "params": {
                                    "session_id": "hermes-p2144-appr",
                                    "execution_generation": 1,
                                    "admission_id": aid,
                                    "type": "message.complete",
                                    "payload": { "text": "APPROVAL_DONE" }
                                }
                            });
                            let _ = write.send(Message::Text(done.to_string())).await;
                        }
                        _ => {
                            let resp = json!({ "jsonrpc": "2.0", "id": id, "result": {} });
                            let _ = write.send(Message::Text(resp.to_string())).await;
                        }
                    }
                }
            });
        }
    });

    let fake_bin = write_fake_gateway_launcher(root.path(), gw_port);
    let paths = AccountRuntimePaths::new(root.path(), "acc-hermes-p2144-appr").unwrap();
    let env_runtime = Arc::new(LocalEnvRuntime::new(paths, short_tmp.path()).unwrap());
    let supervisor = Arc::new(LocalRunSupervisor::new());
    let monitor = Arc::new(ControlledPointMonitor::new());
    let broker = Arc::new(ModelBrokerService::new());
    let broker_handle = broker.start_loopback_server().await.unwrap();

    let approval = Arc::new(ApprovalService::new());
    approval
        .register_task(
            "task-hermes-p2144-appr",
            ProjectApprovalPolicy {
                project_id: "proj-p2144-appr".into(),
                ceiling: ApprovalMode::FullAccess,
                default_mode: ApprovalMode::Manual,
                allow_unsandboxed_shell_auto_approve: true,
                ..Default::default()
            },
            Some(ApprovalMode::Manual),
            "dev",
        )
        .unwrap();
    let run_id = "run-hermes-p2144-appr";
    let cap = EffectiveCapabilityProfile {
        role_id: "developer".into(),
        cli: ApprovalCliEngine::Hermes,
        granted_capabilities: BTreeSet::from(["filesystem.read".into(), "filesystem.write".into()]),
        allow_shell: true,
        has_verified_os_sandbox: false,
        sandbox_allows_write: true,
        writable_roots: vec![project_dir.clone()],
        allow_network: false,
        role_declared_always_confirm_actions: BTreeSet::new(),
    };
    approval
        .attach_run(
            "task-hermes-p2144-appr",
            run_id,
            ApprovalCliEngine::Hermes,
            cap,
            true,
            "manual",
        )
        .unwrap();

    let adapter = Arc::new(
        HermesAdapter::new(
            env_runtime.clone(),
            supervisor.clone(),
            monitor,
            Some(broker),
        )
        .with_binary(&fake_bin)
        .with_approval_service(approval)
        .with_turn_timeouts(Duration::from_millis(500), Some(Duration::from_secs(10))),
    );

    let prepared = adapter
        .prepare(AdapterPrepareRequest {
            task_id: "task-hermes-p2144-appr".into(),
            run_id: run_id.into(),
            agent_id: "agent-hermes".into(),
            cwd: project_dir.clone(),
            project_root: Some(project_dir.clone()),
            workspace_root: Some(root.path().to_path_buf()),
            worktree_path: Some(project_dir),
            resource_key: None,
            model_catalog_id: "ark-code-latest".into(),
            broker_base_url: format!("{}/v1", broker_handle.base_url()),
            broker_run_secret: "sec-h-p2144-a".into(),
            approval_policy: ApprovalPolicy::OnRequest,
            sandbox_mode: SandboxMode::WorkspaceWrite,
            allow_shell: true,
            allow_plugins: false,
            managed_instructions: "MANAGED".into(),
            mcp_servers: vec![],
            cli_binary: Some(fake_bin),
        })
        .await
        .unwrap();

    adapter.start(prepared).await.unwrap();
    let mut rx = adapter.stream_events(run_id).unwrap();

    let adapter_c = Arc::clone(&adapter);
    let responder = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let ev = rx.recv().await.unwrap();
                if ev.event_type == "approval.request" {
                    break;
                }
            }
        })
        .await
        .unwrap();
        // Wait 1.2s (> 2x 500ms idle timeout) before user submits approval decision.
        tokio::time::sleep(Duration::from_millis(1200)).await;
        adapter_c
            .respond_approval(run_id, "ap-p2144", ApprovalDecision::Accept)
            .await
            .unwrap();
    });

    let reply = adapter.send_prompt(run_id, "WAIT_APPROVAL").await.unwrap();
    responder.await.unwrap();
    assert_eq!(reply, "APPROVAL_DONE");

    adapter.cancel(run_id).await.unwrap();
    gw_handle.abort();
    broker_handle.shutdown();
    supervisor.cleanup_run_home(&env_runtime, run_id).unwrap();
}
