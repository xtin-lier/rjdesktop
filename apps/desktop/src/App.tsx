import { invoke } from "@tauri-apps/api/core";
import { useEffect, useState } from "react";
import { KnowledgeWorkspace } from "./components/KnowledgeWorkspace";
import { MarketWorkspace } from "./components/MarketWorkspace";
import { RoleWorkspace } from "./components/RoleWorkspace";
import { TaskWorkspace } from "./components/TaskWorkspace";

type NavSection = "tasks" | "roles" | "knowledge" | "market" | "settings";
type PublicTab = "login" | "diagnostics" | "about";

interface SessionIdentity {
  user_id: string;
  account_id: string;
  display_name: string;
  capabilities: string[];
}

interface RuntimeComponentCheckStatus {
  component_id: string;
  display_name: string;
  version: string;
  license: string;
  install_path: string;
  entrypoint: string;
  expected_sha256: string;
  actual_sha256: string | null;
  exists: boolean;
  sha256_verified: boolean;
  status: string;
  detail: string;
}

interface RuntimeSelfCheckReport {
  target: string;
  runtime_root: string | null;
  manifest_version: string;
  overall_ok: boolean;
  missing_count: number;
  failed_count: number;
  summary: string;
  components: RuntimeComponentCheckStatus[];
}

interface RuntimeStatus {
  version: string;
  authenticated: boolean;
  identity: SessionIdentity | null;
  cloud_base_url: string;
  ca_cert_path?: string | null;
  market_monitor_running: boolean;
  market_monitor_error: string | null;
  startup_recovery_status?: string | null;
  runtime_self_check: RuntimeSelfCheckReport;
}

interface NetworkDiagnostics {
  ok: boolean;
  cloud_base_url: string;
  issuer: string | null;
  authorization_endpoint: string | null;
  error: string | null;
}

interface LoginStartResult {
  authorize_url: string;
  browser_opened: boolean;
}

interface WorkspaceOwner {
  schema_version: number;
  account_id: string;
  bound_at: string;
}

interface WorkspaceBinding {
  root_path: string;
  owner: WorkspaceOwner;
  account_state_dir: string;
}

interface LocalProjectDir {
  project_id: string;
  name: string;
  project_dir: string;
  materials_dir: string;
  artifacts_dir: string;
  tasks_dir: string;
  knowledge_cache_dir: string;
}

interface WorkspaceStateView {
  binding: WorkspaceBinding | null;
  active_project: LocalProjectDir | null;
}

interface AuthorizedProject {
  project_id: string;
  name: string;
  capabilities: string[];
  approval_mode_ceiling: string;
  external_network_enabled: boolean;
}

interface GitLabTokenStatus {
  gitlab_instance_id: string;
  canonical_https_host: string;
  port: number;
  configured: boolean;
  invalidated: boolean;
  invalidated_reason: string | null;
  updated_at: string | null;
  storage_backend: string;
  os_boundary_note: string;
  remote_revocation_note: string;
}

interface LocalDeleteOutcome {
  gitlab_instance_id: string;
  deleted_from_os_store: boolean;
  remotely_revoked_on_gitlab: boolean;
  notice: string;
}

interface ArtifactRegistryStatus {
  registry_id: string;
  kind: string;
  canonical_base_url: string;
  auth_scheme: string;
  configured: boolean;
  updated_at: string | null;
  storage_backend: string;
}

const NAV_ITEMS: { id: NavSection; label: string }[] = [
  { id: "tasks", label: "任务会话" },
  { id: "roles", label: "角色" },
  { id: "knowledge", label: "知识" },
  { id: "market", label: "扩展市场" },
  { id: "settings", label: "设置" },
];

export function App() {
  const [status, setStatus] = useState<RuntimeStatus | null>(null);
  const [publicTab, setPublicTab] = useState<PublicTab>("login");
  const [activeNav, setActiveNav] = useState<NavSection>("tasks");

  const [cloudUrlInput, setCloudUrlInput] = useState("http://127.0.0.1:8787");
  const [caCertInput, setCaCertInput] = useState("");
  const [diagnostics, setDiagnostics] = useState<NetworkDiagnostics | null>(null);
  const [loginPendingUrl, setLoginPendingUrl] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [workspaceInput, setWorkspaceInput] = useState("");
  const [createIfMissing, setCreateIfMissing] = useState(true);
  const [workspaceState, setWorkspaceState] = useState<WorkspaceStateView>({
    binding: null,
    active_project: null,
  });
  const [projects, setProjects] = useState<AuthorizedProject[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState("");
  const [gitlabStatuses, setGitlabStatuses] = useState<GitLabTokenStatus[]>([]);
  const [selectedGitLabInstanceId, setSelectedGitLabInstanceId] = useState("");
  const [gitlabTokenInput, setGitlabTokenInput] = useState("");
  const [settingsNotice, setSettingsNotice] = useState<string | null>(null);
  const [artifactStatuses, setArtifactStatuses] = useState<ArtifactRegistryStatus[]>([]);
  const [selectedRegistryId, setSelectedRegistryId] = useState("");
  const [artifactSecretInput, setArtifactSecretInput] = useState("");
  const [showWorkspaceSetup, setShowWorkspaceSetup] = useState(false);
  const [selfCheck, setSelfCheck] = useState<RuntimeSelfCheckReport | null>(null);

  async function refreshStatus(currentProjectId?: string) {
    const res = await invoke<RuntimeStatus>("get_runtime_status");
    setStatus(res);
    setSelfCheck(res.runtime_self_check);
    setCloudUrlInput(res.cloud_base_url);
    setCaCertInput(res.ca_cert_path ?? "");
    if (res.authenticated) {
      const list = await invoke<AuthorizedProject[]>("list_authorized_projects");
      setProjects(list);
      if (list.length > 0 && !(currentProjectId ?? selectedProjectId)) {
        setSelectedProjectId(list[0].project_id);
      }
      const ws = await invoke<WorkspaceStateView>("get_workspace_state");
      setWorkspaceState(ws);
      const gl = await invoke<GitLabTokenStatus[]>("get_gitlab_token_statuses");
      setGitlabStatuses(gl);
      if (gl.length > 0 && !selectedGitLabInstanceId) {
        setSelectedGitLabInstanceId(gl[0].gitlab_instance_id);
      }
      const ar = await invoke<ArtifactRegistryStatus[]>("get_artifact_registry_statuses");
      setArtifactStatuses(ar);
      if (ar.length > 0 && !selectedRegistryId) {
        setSelectedRegistryId(ar[0].registry_id);
      }
    } else {
      setWorkspaceState({ binding: null, active_project: null });
      setProjects([]);
      setSelectedProjectId("");
      setGitlabStatuses([]);
      setSelectedGitLabInstanceId("");
      setGitlabTokenInput("");
      setArtifactStatuses([]);
      setSelectedRegistryId("");
      setArtifactSecretInput("");
      setSettingsNotice(null);
    }
  }

  useEffect(() => {
    void refreshStatus("").catch((err: unknown) => {
      setErrorMsg(String(err));
    });
  }, []);

  async function handleStartLogin() {
    setErrorMsg(null);
    setBusy(true);
    try {
      await invoke("set_cloud_base_url", { url: cloudUrlInput.trim() });
      await invoke("set_cloud_ca_cert", { path: caCertInput.trim() || null });
      const started = await invoke<LoginStartResult>("start_oidc_login");
      setLoginPendingUrl(started.authorize_url);
      await invoke<SessionIdentity>("complete_oidc_login");
      setLoginPendingUrl(null);
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
      setLoginPendingUrl(null);
    } finally {
      setBusy(false);
    }
  }

  async function handleDiagnostics() {
    setErrorMsg(null);
    setBusy(true);
    try {
      await invoke("set_cloud_base_url", { url: cloudUrlInput.trim() });
      await invoke("set_cloud_ca_cert", { path: caCertInput.trim() || null });
      const res = await invoke<NetworkDiagnostics>("check_network_diagnostics");
      setDiagnostics(res);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleBindWorkspace() {
    setErrorMsg(null);
    setBusy(true);
    try {
      await invoke<WorkspaceBinding>("select_workspace", {
        path: workspaceInput.trim(),
        createIfMissing,
      });
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleOpenProject() {
    if (!selectedProjectId) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      await invoke<LocalProjectDir>("open_authorized_project", {
        projectId: selectedProjectId,
      });
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleLogout() {
    setErrorMsg(null);
    setBusy(true);
    try {
      await invoke("logout");
      setLoginPendingUrl(null);
      setGitlabTokenInput("");
      setArtifactSecretInput("");
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveGitLabToken() {
    if (!selectedGitLabInstanceId || !gitlabTokenInput.trim()) return;
    setErrorMsg(null);
    setSettingsNotice(null);
    setBusy(true);
    const secret = gitlabTokenInput;
    setGitlabTokenInput("");
    try {
      const updated = await invoke<GitLabTokenStatus>("set_gitlab_token", {
        gitlabInstanceId: selectedGitLabInstanceId,
        token: secret,
      });
      setSettingsNotice(
        `已保存 ${updated.gitlab_instance_id} (${updated.canonical_https_host}:${updated.port}) 的个人 PAT 至 OS 凭据库（${updated.storage_backend}）。${updated.remote_revocation_note}`,
      );
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteGitLabToken(instanceId: string) {
    setErrorMsg(null);
    setSettingsNotice(null);
    setBusy(true);
    try {
      const res = await invoke<LocalDeleteOutcome>("delete_gitlab_token", {
        gitlabInstanceId: instanceId,
      });
      setSettingsNotice(res.notice);
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveArtifactSecret() {
    if (!selectedRegistryId || !artifactSecretInput.trim()) return;
    setErrorMsg(null);
    setSettingsNotice(null);
    setBusy(true);
    const secret = artifactSecretInput;
    setArtifactSecretInput("");
    try {
      const updated = await invoke<ArtifactRegistryStatus>("set_artifact_registry_credential", {
        registryId: selectedRegistryId,
        secret,
      });
      setSettingsNotice(
        `已保存制品库 ${updated.registry_id} 凭据至 OS 凭据库（${updated.storage_backend}），仅通过本地 ArtifactProxy 注入。`,
      );
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteArtifactSecret(registryId: string) {
    setErrorMsg(null);
    setSettingsNotice(null);
    setBusy(true);
    try {
      await invoke<boolean>("delete_artifact_registry_credential", { registryId });
      setSettingsNotice(`已从本机 OS 凭据库移除制品库 ${registryId} 的凭据。`);
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRunRuntimeSelfCheck() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const report = await invoke<RuntimeSelfCheckReport>("run_runtime_self_check");
      setSelfCheck(report);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  function renderRuntimeSelfCheckBox() {
    const report = selfCheck ?? status?.runtime_self_check ?? null;
    if (!report) return null;
    const gitComp = report.components.find((c) => c.component_id === "git");
    return (
      <div className={report.overall_ok ? "info-box" : "error-banner"} style={{ marginTop: 12 }}>
        <div className="inline-row" style={{ marginTop: 0, justifyContent: "space-between" }}>
          <strong>
            随包运行时自检（{report.target} · {report.overall_ok ? "全部通过" : "未通过"}）
          </strong>
          <button
            type="button"
            className="btn-inline"
            onClick={() => void handleRunRuntimeSelfCheck()}
            disabled={busy}
          >
            重新自检
          </button>
        </div>
        <div>{report.summary}</div>
        {gitComp && (!gitComp.exists || !gitComp.sha256_verified) && (
          <div className="error-banner" style={{ marginTop: 6 }}>
            缺少或未校验通过随包 Git 组件（<code>{gitComp.status}</code>）：{gitComp.detail}
            。受管 Git 禁止静默回退系统 PATH，开发/运维检出与推送不可用。
          </div>
        )}
        <div className="muted">
          清单版本：{report.manifest_version} · 随包根目录：
          <code>{report.runtime_root ?? "未配置（禁止回退系统 PATH）"}</code>
        </div>
        <ul style={{ margin: "6px 0 0 18px", padding: 0 }}>
          {report.components.map((c) => (
            <li key={c.component_id}>
              <code>{c.component_id}</code> ({c.version}, {c.license}):{" "}
              {c.exists && c.sha256_verified ? "OK" : `${c.status} — ${c.detail}`}
            </li>
          ))}
        </ul>
      </div>
    );
  }

  // Unauthenticated gate (A01): only Login, Network Diagnostics, About/Privacy are visible.
  if (!status?.authenticated) {
    return (
      <div className="gate-shell">
        <div className="gate-card">
          <div className="gate-header">
            <div className="brand">RJDeskTop</div>
            <span className="badge">v{status?.version ?? "0.1.0"} · 未登录门禁</span>
          </div>

          <div className="tab-row">
            <button
              type="button"
              className={`tab-btn ${publicTab === "login" ? "active" : ""}`}
              onClick={() => setPublicTab("login")}
            >
              登录
            </button>
            <button
              type="button"
              className={`tab-btn ${publicTab === "diagnostics" ? "active" : ""}`}
              onClick={() => setPublicTab("diagnostics")}
            >
              网络诊断
            </button>
            <button
              type="button"
              className={`tab-btn ${publicTab === "about" ? "active" : ""}`}
              onClick={() => setPublicTab("about")}
            >
              关于与隐私
            </button>
          </div>

          {errorMsg && <div className="error-banner">{errorMsg}</div>}

          {publicTab === "login" && (
            <div className="panel-body">
              <p className="muted">
                请通过企业 OIDC（Authorization Code + PKCE）完成登录。未登录状态无法访问项目、历史与本地工作区。
              </p>
              <label className="field">
                <span>云端服务地址</span>
                <input
                  type="url"
                  value={cloudUrlInput}
                  onChange={(e) => setCloudUrlInput(e.target.value)}
                  disabled={busy}
                />
              </label>
              <label className="field">
                <span>测试 CA 证书路径（可选，用于自签名 HTTPS）</span>
                <input
                  type="text"
                  placeholder="可选，例如 deploy/certs/ca.crt（或设置 RJ_CLOUD_CA_CERT）"
                  value={caCertInput}
                  onChange={(e) => setCaCertInput(e.target.value)}
                  disabled={busy}
                />
              </label>
              <button
                type="button"
                className="primary-btn"
                onClick={() => void handleStartLogin()}
                disabled={busy}
              >
                {busy ? "正在等待浏览器授权..." : "使用浏览器 OIDC 登录"}
              </button>
              {loginPendingUrl && (
                <div className="info-box">
                  <div>若系统浏览器未自动打开，请复制以下链接在浏览器完成登录：</div>
                  <code className="url-code">{loginPendingUrl}</code>
                </div>
              )}
            </div>
          )}

          {publicTab === "diagnostics" && (
            <div className="panel-body">
              <label className="field">
                <span>检测目标地址</span>
                <input
                  type="url"
                  value={cloudUrlInput}
                  onChange={(e) => setCloudUrlInput(e.target.value)}
                  disabled={busy}
                />
              </label>
              <label className="field">
                <span>测试 CA 证书路径（可选）</span>
                <input
                  type="text"
                  placeholder="可选，例如 deploy/certs/ca.crt"
                  value={caCertInput}
                  onChange={(e) => setCaCertInput(e.target.value)}
                  disabled={busy}
                />
              </label>
              <button
                type="button"
                className="primary-btn"
                onClick={() => void handleDiagnostics()}
                disabled={busy}
              >
                执行连通性与 OIDC Discovery 诊断
              </button>
              {diagnostics && (
                <div className={diagnostics.ok ? "info-box" : "error-banner"}>
                  <div>状态：{diagnostics.ok ? "连通正常" : "不可达"}</div>
                  {diagnostics.issuer && <div>Issuer: {diagnostics.issuer}</div>}
                  {diagnostics.authorization_endpoint && (
                    <div>授权端点：{diagnostics.authorization_endpoint}</div>
                  )}
                  {diagnostics.error && <div>错误：{diagnostics.error}</div>}
                </div>
              )}
            </div>
          )}

          {publicTab === "about" && (
            <div className="panel-body muted">
              <p>
                RJDeskTop 使用系统浏览器执行标准 OIDC PKCE 登录，桌面端不保存 client secret，令牌仅保留在 Rust 运行时与 OS 凭据存储中。
              </p>
              <p>
                本地 workspace 通过 <code>.rjdesktop/owner.json</code> 与单一 <code>account_id</code> 强绑定，用于应用层账号隔离；同一操作系统用户下的文件系统隔离需配合 OS 账户与磁盘加密策略。
              </p>
              {renderRuntimeSelfCheckBox()}
            </div>
          )}
        </div>
      </div>
    );
  }

  // Authenticated: bind workspace + select authorized project
  const bound = workspaceState.binding;
  const activeProj = workspaceState.active_project;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">RJDeskTop</div>
        <nav className="nav-list">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-item ${activeNav === item.id ? "active" : ""}`}
              onClick={() => setActiveNav(item.id)}
              disabled={item.id !== "settings" && (!bound || !activeProj)}
            >
              {item.label}
            </button>
          ))}
        </nav>
        <div className="auth-gate">
          <div>
            已登录：{status.identity?.display_name} ({status.identity?.account_id})
          </div>
          <button
            type="button"
            className="logout-btn"
            onClick={() => void handleLogout()}
            disabled={busy}
          >
            退出登录
          </button>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <h1>
            {bound && activeProj
              ? `${activeProj.name} · ${NAV_ITEMS.find((i) => i.id === activeNav)?.label}`
              : "初始化 Workspace 与授权项目"}
          </h1>
          <div className="inline-row" style={{ marginTop: 0 }}>
            {bound && activeProj && (
              <button
                type="button"
                className="btn-inline"
                onClick={() => setShowWorkspaceSetup((v) => !v)}
              >
                {showWorkspaceSetup ? "收起项目切换" : "切换 Workspace / 项目"}
              </button>
            )}
            <span className="badge">
              v{status.version} · 已认证
              {bound && activeProj
                ? status.market_monitor_running
                  ? " · 监视运行中"
                  : " · 监视未运行"
                : ""}
            </span>
          </div>
        </header>

        {status.startup_recovery_status && (
          <div className="info-box">
            <strong>启动升级恢复（P1-34）：</strong>
            {status.startup_recovery_status}
          </div>
        )}
        {status.market_monitor_error && (
          <div className="error-banner">
            后台扩展监视异常：{status.market_monitor_error}
          </div>
        )}
        {errorMsg && <div className="error-banner">{errorMsg}</div>}

        {(!bound || !activeProj || showWorkspaceSetup) && (
          <>
            <section className="content-card">
              <h2>1. 本地 Workspace 绑定（owner.json）</h2>
              {bound ? (
                <div className="info-box">
                  <div>根目录：<code>{bound.root_path}</code></div>
                  <div>绑定主体：<code>{bound.owner.account_id}</code>（绑定时间：{bound.owner.bound_at}）</div>
                </div>
              ) : (
                <p className="muted">请选择当前账号专属本地目录，系统将写入 <code>.rjdesktop/owner.json</code>。</p>
              )}
              <div className="inline-row">
                <input
                  type="text"
                  placeholder="输入本地 workspace 路径，例如 /Users/you/rj-workspace"
                  value={workspaceInput}
                  onChange={(e) => setWorkspaceInput(e.target.value)}
                  disabled={busy}
                />
                <label className="checkbox-label">
                  <input
                    type="checkbox"
                    checked={createIfMissing}
                    onChange={(e) => setCreateIfMissing(e.target.checked)}
                  />
                  目录不存在时创建空目录
                </label>
                <button
                  type="button"
                  className="primary-btn"
                  onClick={() => void handleBindWorkspace()}
                  disabled={busy || !workspaceInput.trim()}
                >
                  {bound ? "切换 Workspace" : "绑定 Workspace"}
                </button>
              </div>
            </section>

            {bound && (
              <section className="content-card">
                <h2>2. 选择已授权云端项目</h2>
                <p className="muted">
                  下拉列表仅包含当前账号在云端获准的项目，禁止自由输入项目 ID 或任意 Git URL。
                </p>
                <div className="inline-row">
                  <select
                    value={selectedProjectId}
                    onChange={(e) => setSelectedProjectId(e.target.value)}
                    disabled={busy || projects.length === 0}
                  >
                    {projects.map((p) => (
                      <option key={p.project_id} value={p.project_id}>
                        {p.name} ({p.project_id}) · 审批上限: {p.approval_mode_ceiling}
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    className="primary-btn"
                    onClick={() => {
                      void handleOpenProject().then(() => setShowWorkspaceSetup(false));
                    }}
                    disabled={busy || !selectedProjectId}
                  >
                    打开本地项目目录
                  </button>
                </div>
                {activeProj && (
                  <div className="info-box">
                    <div>项目目录：<code>{activeProj.project_dir}</code></div>
                    <div>子目录已就绪：<code>materials/</code>、<code>artifacts/</code>、<code>tasks/</code>、<code>knowledge-cache/</code>（未进入开发/运维模式，不建立 <code>repos/</code>）</div>
                  </div>
                )}
              </section>
            )}
          </>
        )}

        {activeNav === "tasks" && bound && activeProj && (
          <TaskWorkspace
            activeProject={projects.find((p) => p.project_id === activeProj.project_id) ?? null}
            localProject={activeProj}
            busy={busy}
            setBusy={setBusy}
            setErrorMsg={setErrorMsg}
          />
        )}

        {activeNav === "roles" && bound && activeProj && (
          <RoleWorkspace
            activeProject={projects.find((p) => p.project_id === activeProj.project_id) ?? null}
            localProject={activeProj}
            busy={busy}
            setBusy={setBusy}
            setErrorMsg={setErrorMsg}
          />
        )}

        {activeNav === "knowledge" && bound && activeProj && (
          <KnowledgeWorkspace
            activeProject={projects.find((p) => p.project_id === activeProj.project_id) ?? null}
            localProject={activeProj}
            busy={busy}
            setBusy={setBusy}
            setErrorMsg={setErrorMsg}
          />
        )}

        {activeNav === "market" && bound && activeProj && (
          <MarketWorkspace
            activeProject={projects.find((p) => p.project_id === activeProj.project_id) ?? null}
            localProject={activeProj}
            busy={busy}
            setBusy={setBusy}
            setErrorMsg={setErrorMsg}
          />
        )}

        {activeNav === "settings" && (
          <section className="content-card">
            <h2>3. 设置 · 个人 GitLab Token 与私有制品库凭据（OS 凭据库）</h2>
            <p className="muted">
              仅可为云端已登记的 GitLab 实例与制品库维护个人凭据；拒绝任意主机输入。录入后前端立即清空输入且不持久化、不回显，保存凭据不授予项目或部署权限。
            </p>
            {settingsNotice && <div className="info-box">{settingsNotice}</div>}

            <h3>随包运行时自检（CLI / Python / Node / Chromium / PDF 字体）</h3>
            {renderRuntimeSelfCheckBox()}

            <h3>GitLab 个人 PAT（仅开发/运维按需取码与推送）</h3>
            {gitlabStatuses.length === 0 ? (
              <p className="muted">当前云端未下发已登记 GitLab 实例。</p>
            ) : (
              <>
                <div className="inline-row">
                  <select
                    value={selectedGitLabInstanceId}
                    onChange={(e) => setSelectedGitLabInstanceId(e.target.value)}
                    disabled={busy}
                  >
                    {gitlabStatuses.map((g) => (
                      <option key={g.gitlab_instance_id} value={g.gitlab_instance_id}>
                        {g.gitlab_instance_id} ({g.canonical_https_host}:{g.port})
                      </option>
                    ))}
                  </select>
                  <input
                    type="password"
                    autoComplete="off"
                    placeholder="输入个人 GitLab PAT（录入后即清）"
                    value={gitlabTokenInput}
                    onChange={(e) => setGitlabTokenInput(e.target.value)}
                    disabled={busy}
                  />
                  <button
                    type="button"
                    className="primary-btn"
                    onClick={() => void handleSaveGitLabToken()}
                    disabled={busy || !selectedGitLabInstanceId || !gitlabTokenInput.trim()}
                  >
                    保存 / 替换 PAT
                  </button>
                </div>
                {gitlabStatuses.map((g) => (
                  <div key={g.gitlab_instance_id} className="info-box">
                    <div>
                      实例：<code>{g.gitlab_instance_id}</code> ({g.canonical_https_host}:{g.port}) ·
                      状态：{g.configured ? (g.invalidated ? "已失效（需更新）" : "已配置（脱敏）") : "未配置"} ·
                      存储：{g.storage_backend}
                    </div>
                    {g.invalidated_reason && <div>失效原因：{g.invalidated_reason}</div>}
                    <div className="muted">{g.os_boundary_note}</div>
                    {g.configured && (
                      <button
                        type="button"
                        className="logout-btn"
                        onClick={() => void handleDeleteGitLabToken(g.gitlab_instance_id)}
                        disabled={busy}
                      >
                        仅从本机删除 PAT
                      </button>
                    )}
                  </div>
                ))}
              </>
            )}

            <h3>私有制品库凭据（经本地 ArtifactProxy 注入）</h3>
            {artifactStatuses.length === 0 ? (
              <p className="muted">当前未登记私有制品库。</p>
            ) : (
              <>
                <div className="inline-row">
                  <select
                    value={selectedRegistryId}
                    onChange={(e) => setSelectedRegistryId(e.target.value)}
                    disabled={busy}
                  >
                    {artifactStatuses.map((r) => (
                      <option key={r.registry_id} value={r.registry_id}>
                        {r.registry_id} ({r.kind} · {r.canonical_base_url})
                      </option>
                    ))}
                  </select>
                  <input
                    type="password"
                    autoComplete="off"
                    placeholder="输入制品库 token 或 user:password"
                    value={artifactSecretInput}
                    onChange={(e) => setArtifactSecretInput(e.target.value)}
                    disabled={busy}
                  />
                  <button
                    type="button"
                    className="primary-btn"
                    onClick={() => void handleSaveArtifactSecret()}
                    disabled={busy || !selectedRegistryId || !artifactSecretInput.trim()}
                  >
                    保存制品库凭据
                  </button>
                </div>
                {artifactStatuses.map((r) => (
                  <div key={r.registry_id} className="info-box">
                    <div>
                      制品库：<code>{r.registry_id}</code> ({r.kind}) · {r.canonical_base_url} ·
                      状态：{r.configured ? "已配置（脱敏）" : "未配置"}
                    </div>
                    {r.configured && (
                      <button
                        type="button"
                        className="logout-btn"
                        onClick={() => void handleDeleteArtifactSecret(r.registry_id)}
                        disabled={busy}
                      >
                        从本机删除制品库凭据
                      </button>
                    )}
                  </div>
                ))}
              </>
            )}
          </section>
        )}
      </main>
    </div>
  );
}
