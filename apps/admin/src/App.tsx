import { useCallback, useEffect, useState } from "react";
import {
  clearStoredSession,
  completeAdminOidcCallback,
  fetchAdminAuthConfig,
  loadStoredSession,
  startAdminOidcLogin,
  type AdminSession,
  type AuthConfig,
} from "./auth";
import { MarketAdminTab } from "./components/MarketAdminTab";

type AdminTab = "modes" | "models" | "projects" | "knowledge" | "market" | "audit";
type CliKind = "hermes" | "opencode" | "codex";

interface ProviderItem {
  provider_id: string;
  name: string;
  kind: string;
  anthropic_base_url: string;
  openai_base_url: string;
  api_key_env_var: string;
  api_key_configured: boolean;
  active: boolean;
}

interface ModelItem {
  model_id: string;
  provider_id: string;
  provider_name: string;
  provider_active: boolean;
  upstream_model: string;
  aliases: string[];
  supports_tool_calling: boolean;
  context_window: number;
  supports_vision: boolean;
  supports_reasoning: boolean;
  supports_responses_api: boolean;
  available: boolean;
  effective_available: boolean;
  emergency_disabled: boolean;
  unavailable_reason: string | null;
  catalog_revision: string;
}

interface RoleItem {
  role_version_id: string;
  role_id: string;
  role_name: string;
  is_research_class: boolean;
  requires_os_sandbox: boolean;
  allowed_clis: CliKind[];
  max_capabilities: string[];
  status: string;
}

interface ModeAssignment {
  role_id: string;
  role_version_id: string;
  role_name: string;
  cli: CliKind;
  model_id: string;
  available: boolean;
  unavailable_reason: string | null;
  position: string;
  optional: boolean;
}

interface ModeConfigData {
  project_id: string;
  mode_config_revision: string;
  modes: Record<string, ModeAssignment[]>;
  custom_cli_defaults: Record<string, string>;
  diversity_warnings: string[];
}

interface ProjectMember {
  account_id: string;
  display_name: string;
  actor_type: string;
  capabilities: string[];
  revoked_capabilities: string[];
  effective_capabilities: string[];
  approval_mode_ceiling: string;
}

interface ProjectItem {
  project_id: string;
  name: string;
  approval_mode_ceiling: string;
  external_network_enabled: boolean;
  gitlab_instance_id: string | null;
  canonical_repo_https_url: string | null;
  members: ProjectMember[];
}

interface SnapshotItem {
  knowledge_snapshot_id: string;
  project_id: string;
  index_status: string;
  stale_reason: string | null;
  commit_sha: string;
  is_active: boolean;
  previous_snapshot_id: string | null;
}

interface RetentionPolicy {
  resource_category: string;
  retention_days: number | null;
  retention_note: string;
  updated_by_account_id: string;
}

interface InferenceLog {
  request_id: string;
  run_id: string;
  provider_id: string;
  protocol: string;
  request_alias: string;
  upstream_resolved_model: string | null;
  upstream_model_undisclosed: boolean;
  catalog_revision: string;
  http_status: number;
  termination_reason: string;
  total_tokens: number;
  created_at: string | null;
}

interface AuditLogItem {
  id: number;
  actor_account_id: string;
  action: string;
  resource_type: string;
  resource_id: string;
  project_id: string | null;
  detail: Record<string, unknown>;
  created_at: string | null;
}

interface BootstrapInfo {
  user_id: string;
  account_id: string;
  display_name: string;
  capabilities: string[];
}

interface AccountItem {
  account_id: string;
  display_name: string;
  actor_type: string;
}

export function App() {
  const [authConfig, setAuthConfig] = useState<AuthConfig | null>(null);
  const [session, setSession] = useState<AdminSession | null>(() => loadStoredSession());
  const [identity, setIdentity] = useState<BootstrapInfo | null>(null);
  const [tab, setTab] = useState<AdminTab>("modes");
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [noticeMsg, setNoticeMsg] = useState<string | null>(null);

  const [providers, setProviders] = useState<ProviderItem[]>([]);
  const [models, setModels] = useState<ModelItem[]>([]);
  const [roles, setRoles] = useState<RoleItem[]>([]);
  const [projects, setProjects] = useState<ProjectItem[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string>("");
  const [modeConfig, setModeConfig] = useState<ModeConfigData | null>(null);
  const [snapshots, setSnapshots] = useState<SnapshotItem[]>([]);
  const [policies, setPolicies] = useState<RetentionPolicy[]>([]);
  const [inferences, setInferences] = useState<InferenceLog[]>([]);
  const [audits, setAudits] = useState<AuditLogItem[]>([]);
  const [accounts, setAccounts] = useState<AccountItem[]>([]);
  const [marketRefreshToken, setMarketRefreshToken] = useState(0);

  // Quick model create form
  const [newModelId, setNewModelId] = useState("");
  const [newModelProvider, setNewModelProvider] = useState("volcengine");
  const [newModelUpstream, setNewModelUpstream] = useState("ark-code-latest");
  const [newModelResponses, setNewModelResponses] = useState(true);

  // Provider endpoint/key inline editor (P2-97)
  const [editingProviderId, setEditingProviderId] = useState<string | null>(null);
  const [editProvKind, setEditProvKind] = useState("");
  const [editProvAnthUrl, setEditProvAnthUrl] = useState("");
  const [editProvOaiUrl, setEditProvOaiUrl] = useState("");
  const [editProvEnvVar, setEditProvEnvVar] = useState("");

  const apiFetch = useCallback(
    async <T,>(path: string, init?: RequestInit): Promise<T> => {
      if (!session) throw new Error("未登录");
      const resp = await fetch(path, {
        ...init,
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${session.access_token}`,
          ...(init?.headers || {}),
        },
      });
      if (resp.status === 401) {
        clearStoredSession();
        setSession(null);
        setIdentity(null);
        throw new Error("会话已过期，请重新登录");
      }
      if (!resp.ok) {
        let detail = `HTTP ${resp.status}`;
        try {
          const j = (await resp.json()) as { detail?: string };
          if (j.detail) detail = j.detail;
        } catch {
          // ignore
        }
        throw new Error(detail);
      }
      return (await resp.json()) as T;
    },
    [session]
  );

  const loadAllAdminData = useCallback(
    async (projectHint?: string) => {
      if (!session) return;
      setBusy(true);
      setErrorMsg(null);
      try {
        const boot = await apiFetch<BootstrapInfo>("/desktop/v1/bootstrap");
        setIdentity(boot);

        const [provRes, modRes, roleRes, projRes, snapRes, polRes, infRes, audRes, acctRes] =
          await Promise.all([
            apiFetch<{ providers: ProviderItem[] }>("/admin/v1/providers"),
            apiFetch<{ models: ModelItem[] }>("/admin/v1/models"),
            apiFetch<{ roles: RoleItem[] }>("/admin/v1/roles"),
            apiFetch<{ projects: ProjectItem[] }>("/admin/v1/projects"),
            apiFetch<{ snapshots: SnapshotItem[] }>("/admin/v1/knowledge/snapshots"),
            apiFetch<{ policies: RetentionPolicy[] }>("/admin/v1/archives/retention-policies"),
            apiFetch<{ inference_records: InferenceLog[] }>("/admin/v1/inference-records?limit=30"),
            apiFetch<{ audit_logs: AuditLogItem[] }>("/admin/v1/audit-logs?limit=30"),
            apiFetch<{ accounts: AccountItem[] }>("/admin/v1/accounts"),
          ]);

        setProviders(provRes.providers);
        setModels(modRes.models);
        setRoles(roleRes.roles);
        setProjects(projRes.projects);
        setSnapshots(snapRes.snapshots);
        setPolicies(polRes.policies);
        setInferences(infRes.inference_records);
        setAudits(audRes.audit_logs);
        setAccounts(acctRes.accounts);
        setMarketRefreshToken((n) => n + 1);

        const pid = projectHint || selectedProjectId || projRes.projects[0]?.project_id || "";
        if (pid) {
          setSelectedProjectId(pid);
          const mc = await apiFetch<ModeConfigData>(
            `/admin/v1/mode-config?project_id=${encodeURIComponent(pid)}`
          );
          setModeConfig(mc);
        }
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : String(err));
      } finally {
        setBusy(false);
      }
    },
    [apiFetch, selectedProjectId, session]
  );

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const cfg = await fetchAdminAuthConfig();
        if (!active) return;
        setAuthConfig(cfg);
        if (window.location.pathname.endsWith("/admin/callback")) {
          const sess = await completeAdminOidcCallback(cfg);
          if (!active) return;
          setSession(sess);
        }
      } catch (err) {
        if (active) {
          setErrorMsg(err instanceof Error ? err.message : String(err));
        }
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (session) {
      void loadAllAdminData();
    }
  }, [session, loadAllAdminData]);

  async function handleSelectProject(pid: string) {
    setSelectedProjectId(pid);
    setErrorMsg(null);
    try {
      const mc = await apiFetch<ModeConfigData>(
        `/admin/v1/mode-config?project_id=${encodeURIComponent(pid)}`
      );
      setModeConfig(mc);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  }

  function updateAssignmentField(
    modeName: string,
    idx: number,
    patch: Partial<ModeAssignment>
  ) {
    if (!modeConfig) return;
    const nextModes = { ...modeConfig.modes };
    const entries = [...(nextModes[modeName] || [])];
    entries[idx] = { ...entries[idx], ...patch };
    nextModes[modeName] = entries;
    setModeConfig({ ...modeConfig, modes: nextModes });
  }

  async function handleSaveModeConfig() {
    if (!modeConfig) return;
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const saved = await apiFetch<ModeConfigData>("/admin/v1/mode-config", {
        method: "PUT",
        body: JSON.stringify({
          project_id: modeConfig.project_id,
          base_revision: modeConfig.mode_config_revision,
          modes: modeConfig.modes,
          custom_cli_defaults: modeConfig.custom_cli_defaults,
        }),
      });
      setModeConfig(saved);
      setNoticeMsg(`模式配置已保存，新版本：${saved.mode_config_revision}`);
      await loadAllAdminData(modeConfig.project_id);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleProvider(p: ProviderItem) {
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const res = await apiFetch<{ active: boolean; notice?: string | null }>(
        `/admin/v1/providers/${encodeURIComponent(p.provider_id)}`,
        {
          method: "PUT",
          body: JSON.stringify({ active: !p.active }),
        }
      );
      setNoticeMsg(
        res.notice || `供应商 ${p.provider_id} 状态已更新为 ${!p.active ? "启用" : "停用"}`
      );
      await loadAllAdminData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  function startEditProvider(p: ProviderItem) {
    setEditingProviderId(p.provider_id);
    setEditProvKind(p.kind);
    setEditProvAnthUrl(p.anthropic_base_url);
    setEditProvOaiUrl(p.openai_base_url);
    setEditProvEnvVar(p.api_key_env_var);
    setErrorMsg(null);
    setNoticeMsg(null);
  }

  async function handleSaveProviderEdit() {
    if (!editingProviderId) return;
    if (
      !window.confirm(
        `确认保存供应商 ${editingProviderId} 的端点与密钥变量配置？\n若修改端点、类型或密钥变量，仅影响新 Run，运行中的 Run 将暂停。`
      )
    ) {
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const res = await apiFetch<{ binding_changed?: boolean; notice?: string | null }>(
        `/admin/v1/providers/${encodeURIComponent(editingProviderId)}`,
        {
          method: "PUT",
          body: JSON.stringify({
            kind: editProvKind.trim(),
            anthropic_base_url: editProvAnthUrl.trim(),
            openai_base_url: editProvOaiUrl.trim(),
            api_key_env_var: editProvEnvVar.trim(),
          }),
        }
      );
      setNoticeMsg(res.notice || `供应商 ${editingProviderId} 配置已更新`);
      setEditingProviderId(null);
      await loadAllAdminData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleUpdateModel(m: ModelItem, patch: Record<string, unknown>) {
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const res = await apiFetch<{ catalog_revision: string; binding_changed?: boolean; notice?: string | null }>(
        `/admin/v1/models/${encodeURIComponent(m.model_id)}`,
        {
          method: "PUT",
          body: JSON.stringify({
            provider_id: m.provider_id,
            upstream_model: m.upstream_model,
            available: m.available,
            emergency_disabled: m.emergency_disabled,
            unavailable_reason: m.unavailable_reason,
            supports_responses_api: m.supports_responses_api,
            ...patch,
          }),
        }
      );
      setNoticeMsg(
        res.notice
          ? `${res.notice}（目录版本 ${res.catalog_revision}）`
          : `模型 ${m.model_id} 已更新（目录版本 ${res.catalog_revision}），桌面端下次刷新即生效`
      );
      await loadAllAdminData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleAddModel() {
    const mid = newModelId.trim();
    if (!mid) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      await apiFetch(`/admin/v1/models/${encodeURIComponent(mid)}`, {
        method: "PUT",
        body: JSON.stringify({
          provider_id: newModelProvider,
          upstream_model: newModelUpstream.trim() || mid,
          supports_responses_api: newModelResponses,
          available: true,
          emergency_disabled: false,
        }),
      });
      setNewModelId("");
      setNoticeMsg(`已新增/更新模型 ${mid}`);
      await loadAllAdminData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleProjectExternalNet(proj: ProjectItem) {
    setBusy(true);
    setErrorMsg(null);
    try {
      await apiFetch(`/admin/v1/projects/${encodeURIComponent(proj.project_id)}`, {
        method: "PUT",
        body: JSON.stringify({ external_network_enabled: !proj.external_network_enabled }),
      });
      setNoticeMsg(`项目 ${proj.project_id} 外网开关已更新`);
      await loadAllAdminData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleChangeProjectCeiling(proj: ProjectItem, ceiling: string) {
    setBusy(true);
    setErrorMsg(null);
    try {
      await apiFetch(`/admin/v1/projects/${encodeURIComponent(proj.project_id)}`, {
        method: "PUT",
        body: JSON.stringify({ approval_mode_ceiling: ceiling }),
      });
      setNoticeMsg(`项目 ${proj.project_id} 审批上限已更新为 ${ceiling}`);
      await loadAllAdminData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeMemberKnowledge(projectId: string, member: ProjectMember) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const alreadyRevoked = member.revoked_capabilities.includes("knowledge.source_snippet.read");
      const nextRevoked = alreadyRevoked
        ? member.revoked_capabilities.filter((c) => c !== "knowledge.source_snippet.read")
        : [...member.revoked_capabilities, "knowledge.source_snippet.read"];
      await apiFetch(
        `/admin/v1/projects/${encodeURIComponent(projectId)}/members/${encodeURIComponent(
          member.account_id
        )}/acl`,
        {
          method: "PUT",
          body: JSON.stringify({ revoked_capabilities: nextRevoked }),
        }
      );
      setNoticeMsg(`已即时更新 ${member.account_id} 在 ${projectId} 的 ACL 撤权状态`);
      await loadAllAdminData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleRoleResearch(r: RoleItem) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await apiFetch<RoleItem>(
        `/admin/v1/roles/${encodeURIComponent(r.role_version_id)}`,
        {
          method: "PUT",
          body: JSON.stringify({ is_research_class: !r.is_research_class }),
        }
      );
      setNoticeMsg(
        `已生成新角色版本 ${updated.role_version_id}（原版本 ${r.role_version_id} 保持不可变）`
      );
      await loadAllAdminData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleUpdateRetention(pol: RetentionPolicy, rawDays: string) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const days = rawDays.trim() === "" ? null : Number.parseInt(rawDays, 10);
      await apiFetch(
        `/admin/v1/archives/retention-policies/${encodeURIComponent(pol.resource_category)}`,
        {
          method: "PUT",
          body: JSON.stringify({ retention_days: days }),
        }
      );
      setNoticeMsg(`归档类目 ${pol.resource_category} 保留期限已更新`);
      await loadAllAdminData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  if (!session) {
    return (
      <div>
        <div className="topbar">
          <h1>RJDeskTop 企业管理台</h1>
          <span className="badge">
            OIDC: {authConfig ? authConfig.oidc_mode.toUpperCase() : "加载中..."}
          </span>
        </div>
        <div className="layout">
          {errorMsg && <div className="alert error">{errorMsg}</div>}
          <div className="card" style={{ maxWidth: 520, margin: "48px auto" }}>
            <h2>管理员身份认证（OIDC PKCE S256）</h2>
            <p className="muted">
              通过企业 OIDC 身份源（{authConfig?.oidc_mode === "keycloak" ? "Keycloak" : "Cloud Core 内置 OIDC"}）登录管理台。
              登录令牌仅用于控制面管理，模型与网关凭据由云端托管，不暴露给前端。
            </p>
            {authConfig && (
              <div className="muted mono" style={{ marginBottom: 16 }}>
                Issuer: {authConfig.issuer}
                <br />
                Client: {authConfig.client_id}
              </div>
            )}
            <button
              className="btn primary"
              disabled={!authConfig || busy}
              onClick={() => authConfig && void startAdminOidcLogin(authConfig)}
            >
              前往企业登录页授权
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div>
      <div className="topbar">
        <h1>RJDeskTop 企业管理台</h1>
        <div className="topbar-meta">
          <span className="badge ok">
            OIDC: {authConfig?.oidc_mode ?? "builtin"}
          </span>
          <span>
            {identity ? `${identity.display_name} (${identity.account_id})` : "加载身份中..."}
          </span>
          <button
            className="btn"
            onClick={() => {
              clearStoredSession();
              setSession(null);
              setIdentity(null);
            }}
          >
            退出登录
          </button>
        </div>
      </div>

      <div className="layout">
        {errorMsg && <div className="alert error">{errorMsg}</div>}
        {noticeMsg && <div className="alert ok">{noticeMsg}</div>}

        <div className="tabs">
          <button
            className={`tab-btn ${tab === "modes" ? "active" : ""}`}
            onClick={() => setTab("modes")}
          >
            模式与角色配置
          </button>
          <button
            className={`tab-btn ${tab === "models" ? "active" : ""}`}
            onClick={() => setTab("models")}
          >
            模型目录与供应商
          </button>
          <button
            className={`tab-btn ${tab === "projects" ? "active" : ""}`}
            onClick={() => setTab("projects")}
          >
            项目与权限 ACL
          </button>
          <button
            className={`tab-btn ${tab === "knowledge" ? "active" : ""}`}
            onClick={() => setTab("knowledge")}
          >
            知识索引与归档策略
          </button>
          <button
            className={`tab-btn ${tab === "market" ? "active" : ""}`}
            onClick={() => setTab("market")}
          >
            市场审核与管理
          </button>
          <button
            className={`tab-btn ${tab === "audit" ? "active" : ""}`}
            onClick={() => setTab("audit")}
          >
            网关推理与审计日志
          </button>
          <button className="btn" disabled={busy} onClick={() => void loadAllAdminData()}>
            刷新全部
          </button>
        </div>

        {tab === "modes" && (
          <>
            <div className="card">
              <div className="row" style={{ justifyContent: "space-between" }}>
                <div>
                  <h2 style={{ marginBottom: 4 }}>模式 × 角色 → CLI + 模型配置（06 §5）</h2>
                  <div className="muted">
                    保存时服务端强制校验 06 §8 双层规则（运维禁止 Hermes、调研类禁止运维、OS 沙箱匹配）及协议能力；仅影响新任务或未发送的空会话。
                  </div>
                </div>
                <div className="row">
                  <label>
                    项目：
                    <select
                      value={selectedProjectId}
                      onChange={(e) => void handleSelectProject(e.target.value)}
                    >
                      {projects.map((p) => (
                        <option key={p.project_id} value={p.project_id}>
                          {p.name} ({p.project_id})
                        </option>
                      ))}
                    </select>
                  </label>
                  {modeConfig && (
                    <span className="badge mono">{modeConfig.mode_config_revision}</span>
                  )}
                  <button
                    className="btn primary"
                    disabled={busy || !modeConfig}
                    onClick={() => void handleSaveModeConfig()}
                  >
                    保存并下发新版本
                  </button>
                </div>
              </div>

              {modeConfig && modeConfig.diversity_warnings.length > 0 && (
                <div className="alert warn" style={{ marginTop: 12 }}>
                  <strong>同模型多样性提醒：</strong>
                  {modeConfig.diversity_warnings.join("；")}
                </div>
              )}

              {modeConfig && (
                <table>
                  <thead>
                    <tr>
                      <th>模式</th>
                      <th>角色</th>
                      <th>协作位</th>
                      <th>执行 CLI</th>
                      <th>配置模型</th>
                      <th>状态</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(modeConfig.modes).map(([modeName, entries]) =>
                      entries.map((entry, idx) => (
                        <tr key={`${modeName}-${entry.role_id}-${idx}`}>
                          <td className="mono">{modeName}</td>
                          <td>
                            {entry.role_name} <span className="muted mono">({entry.role_id})</span>
                          </td>
                          <td className="mono">{entry.position}</td>
                          <td>
                            <select
                              value={entry.cli}
                              onChange={(e) =>
                                updateAssignmentField(modeName, idx, {
                                  cli: e.target.value as CliKind,
                                })
                              }
                            >
                              <option value="hermes">hermes</option>
                              <option value="opencode">opencode</option>
                              <option value="codex">codex</option>
                            </select>
                          </td>
                          <td>
                            <select
                              value={entry.model_id}
                              onChange={(e) =>
                                updateAssignmentField(modeName, idx, {
                                  model_id: e.target.value,
                                })
                              }
                            >
                              {models.map((m) => (
                                <option key={m.model_id} value={m.model_id}>
                                  {m.model_id} [{m.provider_id}]
                                  {!m.effective_available ? " (不可用)" : ""}
                                </option>
                              ))}
                            </select>
                          </td>
                          <td>
                            {entry.available ? (
                              <span className="badge ok">可用</span>
                            ) : (
                              <span className="badge danger">
                                {entry.unavailable_reason || "不可用"}
                              </span>
                            )}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              )}

              {modeConfig && (
                <div style={{ marginTop: 16 }}>
                  <h3>自定义模式默认 CLI → 模型</h3>
                  <div className="row">
                    {(["hermes", "opencode", "codex"] as CliKind[]).map((cli) => (
                      <label key={cli}>
                        <span className="mono">{cli}</span>：
                        <select
                          value={modeConfig.custom_cli_defaults[cli] || ""}
                          onChange={(e) =>
                            setModeConfig({
                              ...modeConfig,
                              custom_cli_defaults: {
                                ...modeConfig.custom_cli_defaults,
                                [cli]: e.target.value,
                              },
                            })
                          }
                        >
                          {models.map((m) => (
                            <option key={m.model_id} value={m.model_id}>
                              {m.model_id} ({m.provider_id})
                            </option>
                          ))}
                        </select>
                      </label>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="card">
              <h2>角色目录与安全基线（06 §6 / §8）</h2>
              <table>
                <thead>
                  <tr>
                    <th>角色</th>
                    <th>版本 ID</th>
                    <th>调研类标记</th>
                    <th>OS 沙箱要求</th>
                    <th>兼容 CLI</th>
                    <th>最大能力</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {roles.map((r) => (
                    <tr key={r.role_version_id}>
                      <td>{r.role_name}</td>
                      <td className="mono">{r.role_version_id}</td>
                      <td>
                        {r.is_research_class ? (
                          <span className="badge warn">调研类</span>
                        ) : (
                          <span className="badge">普通</span>
                        )}
                      </td>
                      <td>{r.requires_os_sandbox ? "是" : "否"}</td>
                      <td className="mono">{r.allowed_clis.join(", ")}</td>
                      <td className="mono">{r.max_capabilities.join(", ")}</td>
                      <td>
                        <button
                          className="btn"
                          disabled={busy}
                          onClick={() => void handleToggleRoleResearch(r)}
                        >
                          切换调研标记
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}

        {tab === "models" && (
          <>
            <div className="card">
              <h2>供应商列表与切换（06 §5 / P-02）</h2>
              <div className="muted">
                切换模型所属供应商仅影响新 Run；运行中的 Run 将在下次推理时暂停（不静默切换），并记录审计。真实 API Key 仅读取服务端环境变量，不在此界面明文回显。
              </div>
              <table>
                <thead>
                  <tr>
                    <th>Provider ID</th>
                    <th>名称</th>
                    <th>类型</th>
                    <th>OpenAI 兼容端点</th>
                    <th>环境变量</th>
                    <th>凭据状态</th>
                    <th>状态</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {providers.map((p) => (
                    <tr key={p.provider_id}>
                      <td className="mono">{p.provider_id}</td>
                      <td>{p.name}</td>
                      <td className="mono">{p.kind}</td>
                      <td className="mono">{p.openai_base_url}</td>
                      <td className="mono">{p.api_key_env_var}</td>
                      <td>
                        {p.api_key_configured ? (
                          <span className="badge ok">已配置</span>
                        ) : (
                          <span className="badge warn">未配置</span>
                        )}
                      </td>
                      <td>
                        {p.active ? (
                          <span className="badge ok">启用</span>
                        ) : (
                          <span className="badge danger">停用</span>
                        )}
                      </td>
                      <td className="row">
                        <button
                          className="btn"
                          disabled={busy}
                          onClick={() => void handleToggleProvider(p)}
                        >
                          {p.active ? "停用供应商" : "启用供应商"}
                        </button>
                        <button
                          className="btn"
                          disabled={busy}
                          onClick={() => startEditProvider(p)}
                        >
                          编辑端点/变量
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {editingProviderId && (
                <div className="card" style={{ marginTop: 12 }}>
                  <h3>编辑供应商：{editingProviderId}</h3>
                  <div className="muted" style={{ marginBottom: 8 }}>
                    修改端点、类型或密钥变量仅影响新 Run，运行中的 Run 将暂停（下次推理返回 409）。
                  </div>
                  <div className="row" style={{ flexWrap: "wrap", gap: 8 }}>
                    <input
                      placeholder="kind（如 volcengine / bailian）"
                      value={editProvKind}
                      onChange={(e) => setEditProvKind(e.target.value)}
                    />
                    <input
                      style={{ minWidth: 280 }}
                      placeholder="anthropic_base_url"
                      value={editProvAnthUrl}
                      onChange={(e) => setEditProvAnthUrl(e.target.value)}
                    />
                    <input
                      style={{ minWidth: 280 }}
                      placeholder="openai_base_url"
                      value={editProvOaiUrl}
                      onChange={(e) => setEditProvOaiUrl(e.target.value)}
                    />
                    <input
                      style={{ minWidth: 220 }}
                      placeholder="api_key_env_var"
                      value={editProvEnvVar}
                      onChange={(e) => setEditProvEnvVar(e.target.value)}
                    />
                    <button
                      className="btn primary"
                      disabled={busy}
                      onClick={() => void handleSaveProviderEdit()}
                    >
                      保存供应商配置
                    </button>
                    <button
                      className="btn"
                      disabled={busy}
                      onClick={() => setEditingProviderId(null)}
                    >
                      取消
                    </button>
                  </div>
                </div>
              )}
            </div>

            <div className="card">
              <h2>模型目录与紧急停用</h2>
              <div className="row" style={{ marginBottom: 12 }}>
                <input
                  placeholder="新模型 ID（如 ark-custom-1）"
                  value={newModelId}
                  onChange={(e) => setNewModelId(e.target.value)}
                />
                <select
                  value={newModelProvider}
                  onChange={(e) => setNewModelProvider(e.target.value)}
                >
                  {providers.map((p) => (
                    <option key={p.provider_id} value={p.provider_id}>
                      {p.provider_id}
                    </option>
                  ))}
                </select>
                <input
                  placeholder="上游模型名（upstream_model）"
                  value={newModelUpstream}
                  onChange={(e) => setNewModelUpstream(e.target.value)}
                />
                <label>
                  <input
                    type="checkbox"
                    checked={newModelResponses}
                    onChange={(e) => setNewModelResponses(e.target.checked)}
                  />{" "}
                  支持 Responses API
                </label>
                <button className="btn primary" disabled={busy} onClick={() => void handleAddModel()}>
                  新增/更新模型
                </button>
              </div>
              <table>
                <thead>
                  <tr>
                    <th>Model ID</th>
                    <th>所属供应商（可切换）</th>
                    <th>上游模型</th>
                    <th>协议/能力</th>
                    <th>目录版本</th>
                    <th>有效状态</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {models.map((m) => (
                    <tr key={m.model_id}>
                      <td className="mono">{m.model_id}</td>
                      <td>
                        <select
                          value={m.provider_id}
                          disabled={busy}
                          onChange={(e) => {
                            const nextProvider = e.target.value;
                            if (nextProvider === m.provider_id) return;
                            if (
                              !window.confirm(
                                `确认将模型 ${m.model_id} 从 ${m.provider_id} 切换至 ${nextProvider}？\n切换仅影响新 Run，运行中的 Run 将暂停（不静默切换供应商）。`
                              )
                            ) {
                              return;
                            }
                            void handleUpdateModel(m, { provider_id: nextProvider });
                          }}
                        >
                          {providers.map((p) => (
                            <option key={p.provider_id} value={p.provider_id}>
                              {p.provider_id} ({p.active ? "启用" : "停用"})
                            </option>
                          ))}
                        </select>
                      </td>
                      <td className="mono">{m.upstream_model}</td>
                      <td className="mono">
                        {m.supports_responses_api ? "Responses+Chat" : "ChatOnly"}
                        {m.supports_vision ? " · Vision" : ""}
                      </td>
                      <td className="mono">{m.catalog_revision}</td>
                      <td>
                        {m.effective_available ? (
                          <span className="badge ok">可用</span>
                        ) : (
                          <span className="badge danger">
                            {m.unavailable_reason || "不可用"}
                          </span>
                        )}
                      </td>
                      <td className="row">
                        <button
                          className={`btn ${m.emergency_disabled ? "primary" : "danger"}`}
                          disabled={busy}
                          onClick={() =>
                            void handleUpdateModel(m, {
                              emergency_disabled: !m.emergency_disabled,
                              unavailable_reason: !m.emergency_disabled
                                ? "管理员紧急停用（桌面端任务应暂停而不偷换模型）"
                                : null,
                            })
                          }
                        >
                          {m.emergency_disabled ? "解除紧急停用" : "紧急停用"}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}

        {tab === "projects" && (
          <div className="card">
            <h2>项目配置与成员权限 / 即时 ACL 撤销（01 §7 / 06 §13）</h2>
            {projects.map((proj) => (
              <div
                key={proj.project_id}
                style={{ borderTop: "1px solid var(--border)", paddingTop: 12, marginTop: 12 }}
              >
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <div>
                    <strong>{proj.name}</strong>{" "}
                    <span className="mono muted">({proj.project_id})</span>
                    {proj.canonical_repo_https_url && (
                      <div className="mono muted">Repo: {proj.canonical_repo_https_url}</div>
                    )}
                  </div>
                  <div className="row">
                    <label>
                      最高审批模式：
                      <select
                        value={proj.approval_mode_ceiling}
                        disabled={busy}
                        onChange={(e) => void handleChangeProjectCeiling(proj, e.target.value)}
                      >
                        <option value="manual">manual（手动）</option>
                        <option value="auto">auto（自动）</option>
                        <option value="full_access">full_access（完全权限）</option>
                      </select>
                    </label>
                    <button
                      className="btn"
                      disabled={busy}
                      onClick={() => void handleToggleProjectExternalNet(proj)}
                    >
                      外网：{proj.external_network_enabled ? "已开启" : "已关闭"}（切换）
                    </button>
                  </div>
                </div>
                <table>
                  <thead>
                    <tr>
                      <th>成员账号</th>
                      <th>类型</th>
                      <th>成员审批上限</th>
                      <th>当前生效能力</th>
                      <th>已即时撤销能力</th>
                      <th>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {proj.members.map((mem) => (
                      <tr key={mem.account_id}>
                        <td>
                          {mem.display_name}{" "}
                          <span className="mono muted">({mem.account_id})</span>
                        </td>
                        <td className="mono">{mem.actor_type}</td>
                        <td className="mono">{mem.approval_mode_ceiling}</td>
                        <td className="mono">{mem.effective_capabilities.join(", ")}</td>
                        <td className="mono">
                          {mem.revoked_capabilities.length > 0
                            ? mem.revoked_capabilities.join(", ")
                            : "无"}
                        </td>
                        <td>
                          <button
                            className="btn"
                            disabled={busy}
                            onClick={() => void handleRevokeMemberKnowledge(proj.project_id, mem)}
                          >
                            {mem.revoked_capabilities.includes("knowledge.source_snippet.read")
                              ? "恢复片段读取 ACL"
                              : "即时撤销片段读取"}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ))}
          </div>
        )}

        {tab === "knowledge" && (
          <>
            <div className="card">
              <h2>知识快照与索引状态（第 28 步服务端接口）</h2>
              <table>
                <thead>
                  <tr>
                    <th>Snapshot ID</th>
                    <th>项目</th>
                    <th>Commit</th>
                    <th>状态</th>
                    <th>活动快照</th>
                    <th>说明</th>
                  </tr>
                </thead>
                <tbody>
                  {snapshots.map((s) => (
                    <tr key={s.knowledge_snapshot_id}>
                      <td className="mono">{s.knowledge_snapshot_id}</td>
                      <td className="mono">{s.project_id}</td>
                      <td className="mono">{s.commit_sha}</td>
                      <td>
                        <span
                          className={`badge ${
                            s.index_status === "ready"
                              ? "ok"
                              : s.index_status === "stale"
                                ? "warn"
                                : "danger"
                          }`}
                        >
                          {s.index_status}
                        </span>
                      </td>
                      <td>{s.is_active ? "当前活动" : "历史"}</td>
                      <td className="muted">{s.stale_reason || "正常"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="card">
              <h2>归档保留期限配置（D08）</h2>
              <table>
                <thead>
                  <tr>
                    <th>资源类目</th>
                    <th>保留天数（null = 待企业管理员配置）</th>
                    <th>说明</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {policies.map((pol) => (
                    <tr key={pol.resource_category}>
                      <td className="mono">{pol.resource_category}</td>
                      <td className="mono">
                        {pol.retention_days === null ? "null (未配置)" : `${pol.retention_days} 天`}
                      </td>
                      <td>{pol.retention_note}</td>
                      <td className="row">
                        <button
                          className="btn"
                          disabled={busy}
                          onClick={() => void handleUpdateRetention(pol, "180")}
                        >
                          设为 180 天
                        </button>
                        <button
                          className="btn"
                          disabled={busy}
                          onClick={() => void handleUpdateRetention(pol, "")}
                        >
                          重置为待配置
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}

        {tab === "market" && (
          <MarketAdminTab
            apiFetch={apiFetch}
            identity={identity}
            projects={projects.map((p) => ({ project_id: p.project_id, name: p.name }))}
            accounts={accounts}
            busy={busy}
            setBusy={setBusy}
            setErrorMsg={setErrorMsg}
            setNoticeMsg={setNoticeMsg}
            refreshToken={marketRefreshToken}
          />
        )}

        {tab === "audit" && (
          <>
            <div className="card">
              <h2>模型网关推理记录（A04 / A10）</h2>
              <table>
                <thead>
                  <tr>
                    <th>Request ID</th>
                    <th>Run ID</th>
                    <th>供应商</th>
                    <th>协议</th>
                    <th>请求别名 / 上游模型</th>
                    <th>目录版本</th>
                    <th>状态 / 用量</th>
                  </tr>
                </thead>
                <tbody>
                  {inferences.map((inf) => (
                    <tr key={inf.request_id}>
                      <td className="mono">{inf.request_id}</td>
                      <td className="mono">{inf.run_id}</td>
                      <td className="mono">{inf.provider_id}</td>
                      <td className="mono">{inf.protocol}</td>
                      <td className="mono">
                        {inf.request_alias} →{" "}
                        {inf.upstream_model_undisclosed
                          ? "auto (undisclosed)"
                          : inf.upstream_resolved_model}
                      </td>
                      <td className="mono">{inf.catalog_revision}</td>
                      <td className="mono">
                        HTTP {inf.http_status} · {inf.termination_reason} · {inf.total_tokens} tok
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="card">
              <h2>管理操作最小审计日志</h2>
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>操作人</th>
                    <th>动作</th>
                    <th>资源</th>
                    <th>项目</th>
                    <th>详情</th>
                  </tr>
                </thead>
                <tbody>
                  {audits.map((a) => (
                    <tr key={a.id}>
                      <td className="mono">{a.id}</td>
                      <td className="mono">{a.actor_account_id}</td>
                      <td className="mono">{a.action}</td>
                      <td className="mono">
                        {a.resource_type}:{a.resource_id}
                      </td>
                      <td className="mono">{a.project_id || "-"}</td>
                      <td className="mono">{JSON.stringify(a.detail)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
