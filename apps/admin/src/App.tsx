import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  clearStoredSession,
  completeAdminOidcCallback,
  fetchAdminAuthConfig,
  loadStoredSession,
  logoutAdminOidc,
  startAdminOidcLogin,
  type AdminSession,
  type AuthConfig,
} from "./auth";
import { ArchiveTab } from "./components/ArchiveTab";
import { GitlabTab } from "./components/GitlabTab";
import { MarketAdminTab } from "./components/MarketAdminTab";
import { ProjectsTab } from "./components/ProjectsTab";
import { ProvidersTab } from "./components/ProvidersTab";
import {
  AgentAvatar,
  Button,
  Drawer,
  Field,
  Icon,
  Input,
  KeyValueList,
  Modal,
  Notice,
  Pill,
  Section,
  SegmentedControl,
  Select,
  Switch,
  Tag,
  type IconName,
} from "./components/ui";
import { UsageTab } from "./components/UsageTab";
import { UsersTab } from "./components/UsersTab";
import type {
  AccountItem,
  AdminTab,
  ArchivedChatSummary,
  BootstrapInfo,
  CliKind,
  GitLabConnectionData,
  ModeAssignment,
  ModeConfigData,
  ModelItem,
  ProjectItem,
  ProjectRoleTemplate,
  ProviderItem,
  RetentionPolicy,
  RoleItem,
  UsageSummaryData,
  UserItem,
} from "./types";
import {
  MODE_LABELS,
  MODE_ORDER,
  POSITION_LABELS,
  applyThemeMode,
  cliDisplayName,
  formatAdminError,
  formatCapabilityLabel,
  getCompatibleClisForRole,
  readStoredTheme,
  statusDisplay,
  type UiThemeMode,
} from "./utils/formatters";

const NAV_ITEMS: Array<{ id: AdminTab; icon: IconName; label: string }> = [
  { id: "modes", icon: "grid", label: "模式与角色配置" },
  { id: "models", icon: "sliders", label: "模型目录" },
  { id: "providers", icon: "key", label: "供应商与密钥" },
  { id: "users", icon: "user", label: "用户" },
  { id: "projects", icon: "users", label: "项目与成员" },
  { id: "gitlab", icon: "git", label: "GitLab 连接" },
  { id: "usage", icon: "chart", label: "用量统计" },
  { id: "market", icon: "shield", label: "市场审核" },
  { id: "archive", icon: "archive", label: "旧聊天归档" },
];

function formatModeRevisionBadge(rev: string): string {
  const m = rev.match(/(\d+)$/);
  return m ? `当前 r${m[1]}` : "当前配置";
}

function hasSameModelAuthorReviewer(entries: ModeAssignment[], modeKey: string): boolean {
  const authors = entries.filter((r) => r.position === "author");
  const reviewers = entries.filter((r) => r.position === "reviewer");
  if (reviewers.some((rv) => authors.some((a) => a.model_id === rv.model_id))) {
    return true;
  }
  return modeKey === "design" && entries.length > 1 && entries[0].model_id === entries[1].model_id;
}

export function App() {
  const [themeMode, setThemeMode] = useState<UiThemeMode>(() => readStoredTheme());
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
  const [users, setUsers] = useState<UserItem[]>([]);
  const [gitlab, setGitlab] = useState<GitLabConnectionData | null>(null);
  const [projectRoles, setProjectRoles] = useState<ProjectRoleTemplate[]>([]);
  const [usage, setUsage] = useState<UsageSummaryData | null>(null);
  const [usageProjectFilter, setUsageProjectFilter] = useState<string>("all");
  const [archivedChats, setArchivedChats] = useState<ArchivedChatSummary[]>([]);
  const [policies, setPolicies] = useState<RetentionPolicy[]>([]);
  const [accounts, setAccounts] = useState<AccountItem[]>([]);

  const [selectedProjectId, setSelectedProjectId] = useState<string>("");
  const [activeMemberProjectId, setActiveMemberProjectId] = useState<string>("");
  const [modeConfig, setModeConfig] = useState<ModeConfigData | null>(null);
  const [modeDirty, setModeDirty] = useState(false);
  const [pendingMarketCount, setPendingMarketCount] = useState<number>(0);
  const [marketRefreshToken, setMarketRefreshToken] = useState(0);

  const usageProjectFilterRef = useRef(usageProjectFilter);
  usageProjectFilterRef.current = usageProjectFilter;
  const selectedProjectIdRef = useRef(selectedProjectId);
  selectedProjectIdRef.current = selectedProjectId;
  const isAdminRef = useRef(Boolean(identity?.is_admin));
  isAdminRef.current = Boolean(identity?.is_admin);

  // Add model modal
  const [addModelOpen, setAddModelOpen] = useState(false);
  const [newModelId, setNewModelId] = useState("");
  const [newModelProvider, setNewModelProvider] = useState("volcengine");
  const [newModelUpstream, setNewModelUpstream] = useState("ark-code-latest");
  const [newModelResponses, setNewModelResponses] = useState(true);

  // Detail drawers / modals
  const [detailRole, setDetailRole] = useState<{
    role: RoleItem | null;
    assignment?: ModeAssignment;
  } | null>(null);
  const [detailModel, setDetailModel] = useState<ModelItem | null>(null);

  useEffect(() => {
    applyThemeMode(themeMode);
  }, [themeMode]);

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
        throw new Error(formatAdminError(detail));
      }
      return (await resp.json()) as T;
    },
    [session]
  );

  const loadUsageData = useCallback(
    async (projectFilter: string, isAdminFlag?: boolean) => {
      if (!session) return;
      const adminMode = isAdminFlag ?? isAdminRef.current;
      const qs =
        projectFilter && projectFilter !== "all"
          ? `?project_id=${encodeURIComponent(projectFilter)}`
          : "";
      const endpoint = adminMode ? `/admin/v1/usage/summary${qs}` : `/desktop/v1/usage/me${qs}`;
      const res = await apiFetch<UsageSummaryData>(endpoint);
      setUsage(res);
    },
    [apiFetch, session]
  );

  const loadAllAdminData = useCallback(
    async (projectHint?: string) => {
      if (!session) return;
      setBusy(true);
      setErrorMsg(null);
      try {
        const boot = await apiFetch<BootstrapInfo>("/desktop/v1/bootstrap");
        setIdentity(boot);

        if (!boot.is_admin) {
          setTab("usage");
          setProviders([]);
          setModels([]);
          setRoles([]);
          setUsers([]);
          setGitlab(null);
          setProjectRoles([]);
          setPolicies([]);
          setAccounts([]);
          setArchivedChats([]);
          setModeConfig(null);
          setModeDirty(false);
          setPendingMarketCount(0);

          const projRes = await apiFetch<{ projects: ProjectItem[] }>("/desktop/v1/projects");
          setProjects(projRes.projects);
          const currentFilter = usageProjectFilterRef.current;
          const nextFilter =
            currentFilter === "all" ||
            projRes.projects.some((p) => p.project_id === currentFilter)
              ? currentFilter
              : "all";
          if (nextFilter !== currentFilter) {
            setUsageProjectFilter(nextFilter);
          }
          await loadUsageData(nextFilter, false);
          return;
        }

        const [
          provRes,
          modRes,
          roleRes,
          projRes,
          userRes,
          glRes,
          prRes,
          polRes,
          acctRes,
          archRes,
        ] = await Promise.all([
          apiFetch<{ providers: ProviderItem[] }>("/admin/v1/providers"),
          apiFetch<{ models: ModelItem[] }>("/admin/v1/models"),
          apiFetch<{ roles: RoleItem[] }>("/admin/v1/roles"),
          apiFetch<{ projects: ProjectItem[] }>("/admin/v1/projects"),
          apiFetch<{ users: UserItem[] }>("/admin/v1/users"),
          apiFetch<GitLabConnectionData>("/admin/v1/gitlab"),
          apiFetch<{ project_roles: ProjectRoleTemplate[] }>("/admin/v1/project-roles"),
          apiFetch<{ policies: RetentionPolicy[] }>("/admin/v1/archives/retention-policies"),
          apiFetch<{ accounts: AccountItem[] }>("/admin/v1/accounts"),
          apiFetch<{ chats: ArchivedChatSummary[] }>("/desktop/v1/archives/chats").catch(() => ({
            chats: [],
          })),
        ]);

        setProviders(provRes.providers);
        setModels(modRes.models);
        setRoles(roleRes.roles);
        setProjects(projRes.projects);
        setUsers(userRes.users);
        setGitlab(glRes);
        setProjectRoles(prRes.project_roles);
        setPolicies(polRes.policies);
        setAccounts(acctRes.accounts);
        setArchivedChats(archRes.chats);
        setMarketRefreshToken((n) => n + 1);

        await loadUsageData(usageProjectFilterRef.current, true);

        if (provRes.providers.length > 0) {
          setNewModelProvider((prev) =>
            provRes.providers.some((p) => p.provider_id === prev)
              ? prev
              : provRes.providers[0].provider_id
          );
        }

        const pid =
          projectHint || selectedProjectIdRef.current || projRes.projects[0]?.project_id || "";
        if (pid) {
          setSelectedProjectId(pid);
          setActiveMemberProjectId((prev) => prev || pid);
          const mc = await apiFetch<ModeConfigData>(
            `/admin/v1/mode-config?project_id=${encodeURIComponent(pid)}`
          );
          setModeConfig(mc);
          setModeDirty(false);
        }
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : String(err));
      } finally {
        setBusy(false);
      }
    },
    [apiFetch, loadUsageData, session]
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

  const isAdmin = Boolean(identity?.is_admin);
  const visibleNavItems = useMemo(() => {
    if (!identity) return [];
    return identity.is_admin ? NAV_ITEMS : NAV_ITEMS.filter((item) => item.id === "usage");
  }, [identity]);

  const roleById = useMemo(() => {
    const map = new Map<string, RoleItem>();
    for (const r of roles) map.set(r.role_id, r);
    return map;
  }, [roles]);

  const modelsGroupedByProvider = useMemo(() => {
    const groups = new Map<string, { label: string; items: ModelItem[] }>();
    for (const m of models) {
      const key = m.provider_id;
      const existing = groups.get(key);
      if (existing) {
        existing.items.push(m);
      } else {
        groups.set(key, { label: m.provider_name || m.provider_id, items: [m] });
      }
    }
    return Array.from(groups.values());
  }, [models]);

  function renderGroupedModelOptions(cli: CliKind) {
    return modelsGroupedByProvider.map((grp) => (
      <optgroup key={grp.label} label={grp.label}>
        {grp.items.map((m) => {
          const isUnsupported = cli === "codex" && !m.supports_responses_api;
          const isPending =
            cli === "codex" && m.codex_protocol_status === "pending_verification";
          const disabled = !m.effective_available || isUnsupported;
          const tag = !m.effective_available
            ? " — 已停用"
            : isUnsupported
              ? " — 此 CLI 不支持"
              : isPending
                ? " — 协议待实测"
                : "";
          return (
            <option key={m.model_id} value={m.model_id} disabled={disabled}>
              {m.model_id}
              {m.source === "auto_discovered" ? "（自动发现）" : ""}
              {tag}
            </option>
          );
        })}
      </optgroup>
    ));
  }

  async function handleSelectProject(pid: string) {
    setSelectedProjectId(pid);
    setErrorMsg(null);
    try {
      const mc = await apiFetch<ModeConfigData>(
        `/admin/v1/mode-config?project_id=${encodeURIComponent(pid)}`
      );
      setModeConfig(mc);
      setModeDirty(false);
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
    setModeDirty(true);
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
      setModeDirty(false);
      setNoticeMsg("模式配置已保存并下发，只影响新任务或未发送的空会话。");
      await loadAllAdminData(modeConfig.project_id);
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
      const res = await apiFetch<{ catalog_revision: string; notice?: string | null }>(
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
      setNoticeMsg(res.notice || `模型「${m.model_id}」已更新，桌面端下次刷新即生效。`);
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
      setAddModelOpen(false);
      setNoticeMsg(`已新增/更新模型「${mid}」`);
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
      setNoticeMsg(`角色「${updated.role_name}」已生成新版本（原版本保持不可变）`);
      setDetailRole(null);
      await loadAllAdminData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const orderedModeKeys = useMemo(() => {
    if (!modeConfig) return [];
    const keys = Object.keys(modeConfig.modes);
    const known = MODE_ORDER.filter((k) => keys.includes(k));
    const rest = keys.filter((k) => !MODE_ORDER.includes(k as (typeof MODE_ORDER)[number]));
    return [...known, ...rest];
  }, [modeConfig]);

  const userInitial = identity?.display_name
    ? Array.from(identity.display_name.trim())[0] || "管"
    : "管";

  if (!session) {
    return (
      <div className="onb">
        <div className="onb-card">
          <div className="onb-logo">RJ</div>
          <h1>RJDeskTop 企业管理台</h1>
          <p className="lead">
            通过企业统一身份认证登录管理控制台。模型与网关凭据由云端托管，不暴露给前端。
          </p>
          {errorMsg && <Notice tone="bad">{errorMsg}</Notice>}
          <Button
            variant="primary"
            size="lg"
            style={{ width: "100%" }}
            disabled={!authConfig || busy}
            loading={!authConfig || busy}
            onClick={() => authConfig && void startAdminOidcLogin(authConfig)}
          >
            前往企业登录页授权
          </Button>
          {authConfig && (
            <details className="onb-details">
              <summary>身份连接详情</summary>
              <div className="mono" style={{ marginTop: 8, lineHeight: 1.65 }}>
                <div>认证模式：{authConfig.oidc_mode === "keycloak" ? "Keycloak" : "内置认证"}</div>
                <div>Issuer：{authConfig.issuer}</div>
                <div>Client：{authConfig.client_id}</div>
              </div>
            </details>
          )}
          <div className="onb-foot">
            <SegmentedControl
              value={themeMode}
              onChange={setThemeMode}
              options={[
                { value: "auto", label: "自动" },
                { value: "light", label: "浅色" },
                { value: "dark", label: "深色" },
              ]}
            />
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="admin">
      <aside className="admin-side">
        <div className="brand">
          <span className="proj-mark">RJ</span>
          <div>
            管理控制台
            <br />
            <small>Web · 企业治理</small>
          </div>
        </div>

        {visibleNavItems.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`admin-nav-btn ${tab === item.id ? "on" : ""}`}
            onClick={() => setTab(item.id)}
          >
            <Icon name={item.icon} />
            <span>{item.label}</span>
            {item.id === "market" && pendingMarketCount > 0 && (
              <span className="admin-nav-count">{pendingMarketCount}</span>
            )}
          </button>
        ))}

        <div className="admin-side-foot">
          <div className="micro faint" style={{ padding: "0 6px" }}>
            外观主题
          </div>
          <SegmentedControl
            value={themeMode}
            onChange={setThemeMode}
            options={[
              { value: "auto", label: "自动" },
              { value: "light", label: "浅色" },
              { value: "dark", label: "深色" },
            ]}
          />
        </div>
      </aside>

      <div className="admin-main">
        <header className="admin-top">
          <span className="grow">{window.location.host || "admin.rj.example"}</span>
          <Button
            size="sm"
            variant="ghost"
            disabled={busy}
            loading={busy}
            onClick={() => void loadAllAdminData()}
          >
            <Icon name="refresh" size="sm" />
            刷新
          </Button>
          <span className="avatar" aria-hidden="true">
            {userInitial}
          </span>
          <span style={{ color: "var(--text)" }}>
            {identity ? identity.display_name : "加载中…"}
          </span>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              const prevSession = session;
              clearStoredSession();
              setSession(null);
              setIdentity(null);
              setUsage(null);
              setProjects([]);
              setModeConfig(null);
              setErrorMsg(null);
              setNoticeMsg(null);
              setTab("modes");
              void logoutAdminOidc(authConfig, prevSession);
            }}
          >
            <Icon name="logout" size="sm" />
            退出
          </Button>
        </header>

        <div className="page-in">
          {errorMsg && <Notice tone="bad">{errorMsg}</Notice>}
          {noticeMsg && <Notice tone="ok">{noticeMsg}</Notice>}
          {!identity && busy && <div className="faint small">正在加载账户与权限…</div>}

          {isAdmin && tab === "modes" && (
            <>
              <div className="page-h">
                <div className="grow">
                  <h1>模式与角色配置</h1>
                  <p>
                    为五种固定模式中的每个角色指定 CLI
                    与模型，保存后下发到所有桌面端。用户不能在新建任务时修改。
                  </p>
                </div>
                <div className="row">
                  <Select
                    style={{ width: 200 }}
                    aria-label="选择项目"
                    value={selectedProjectId}
                    onChange={(e) => void handleSelectProject(e.target.value)}
                  >
                    {projects.map((p) => (
                      <option key={p.project_id} value={p.project_id}>
                        {p.name}
                      </option>
                    ))}
                  </Select>
                  {modeConfig && (
                    <Tag title={`修订版本：${modeConfig.mode_config_revision}`}>
                      {formatModeRevisionBadge(modeConfig.mode_config_revision)}
                    </Tag>
                  )}
                  <Button
                    variant="primary"
                    disabled={busy || !modeConfig || !modeDirty}
                    onClick={() => void handleSaveModeConfig()}
                  >
                    保存并下发
                  </Button>
                </div>
              </div>

              <Notice tone="info">
                只影响新任务，运行中的任务模型不变。建议作者与审查者使用不同 CLI、不同模型，审查才有独立性。
              </Notice>

              {modeConfig && modeConfig.diversity_warnings.length > 0 && (
                <Notice tone="warn">
                  <strong>同模型多样性提醒：</strong>
                  {modeConfig.diversity_warnings.join("；")}
                </Notice>
              )}

              {modeConfig &&
                orderedModeKeys.map((modeKey) => {
                  const entries = modeConfig.modes[modeKey] || [];
                  const sameModel = hasSameModelAuthorReviewer(entries, modeKey);
                  return (
                    <Section
                      key={modeKey}
                      title={MODE_LABELS[modeKey] || modeKey}
                      actions={
                        sameModel ? (
                          <Pill tone="warn">
                            <Icon name="alert" size="sm" />
                            作者与审查者同模型
                          </Pill>
                        ) : undefined
                      }
                    >
                      <div style={{ overflowX: "auto" }}>
                        <table className="tbl">
                          <thead>
                            <tr>
                              <th>角色</th>
                              <th>协作位</th>
                              <th>CLI</th>
                              <th>模型</th>
                              <th>状态</th>
                              <th></th>
                            </tr>
                          </thead>
                          <tbody>
                            {entries.map((entry, idx) => {
                              const roleMeta =
                                roles.find((r) => r.role_version_id === entry.role_version_id) ||
                                roleById.get(entry.role_id) ||
                                null;
                              const compatibleClis = getCompatibleClisForRole(
                                roleMeta,
                                modeKey,
                                entry.cli
                              );
                              const rev2SharesDevModel =
                                modeKey === "dev" &&
                                entry.role_id === "r-reviewer2" &&
                                entries.some(
                                  (other) =>
                                    other.position === "author" &&
                                    Boolean(other.model_id) &&
                                    other.model_id === entry.model_id
                                );
                              return (
                                <tr key={`${modeKey}-${entry.role_id}-${idx}`}>
                                  <td>
                                    <div className="row" style={{ gap: 6 }}>
                                      <strong>{entry.role_name}</strong>
                                      {roleMeta?.is_research_class && (
                                        <Pill title="调研类角色受限，不能进入运维模式或获得部署权限">
                                          调研类
                                        </Pill>
                                      )}
                                    </div>
                                    {rev2SharesDevModel && (
                                      <div
                                        className="small"
                                        style={{ color: "var(--warn)", marginTop: 2 }}
                                      >
                                        与开发者同模型，建议改选其他模型以保证独立审查
                                      </div>
                                    )}
                                  </td>
                                  <td className="small muted">
                                    {POSITION_LABELS[entry.position] || entry.position}
                                    {entry.optional ? " · 可选" : ""}
                                  </td>
                                  <td>
                                    <Select
                                      style={{ height: 28, width: 132 }}
                                      aria-label={`${entry.role_name} CLI`}
                                      value={entry.cli}
                                      onChange={(e) =>
                                        updateAssignmentField(modeKey, idx, {
                                          cli: e.target.value as CliKind,
                                        })
                                      }
                                    >
                                      {compatibleClis.map((cli) => (
                                        <option key={cli} value={cli}>
                                          {cliDisplayName(cli)}
                                        </option>
                                      ))}
                                    </Select>
                                  </td>
                                  <td>
                                    <Select
                                      style={{ height: 28, width: 250 }}
                                      aria-label={`${entry.role_name} 模型`}
                                      value={entry.model_id}
                                      onChange={(e) =>
                                        updateAssignmentField(modeKey, idx, {
                                          model_id: e.target.value,
                                        })
                                      }
                                    >
                                      {renderGroupedModelOptions(entry.cli)}
                                    </Select>
                                  </td>
                                  <td>
                                    {entry.available ? (
                                      <Pill tone="ok">可用</Pill>
                                    ) : (
                                      <Pill tone="bad" title={entry.unavailable_reason || undefined}>
                                        不可用
                                      </Pill>
                                    )}
                                  </td>
                                  <td style={{ textAlign: "right" }}>
                                    <Button
                                      size="sm"
                                      variant="ghost"
                                      onClick={() =>
                                        setDetailRole({ role: roleMeta, assignment: entry })
                                      }
                                    >
                                      查看角色
                                    </Button>
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    </Section>
                  );
                })}

              {modeConfig && (
                <Section
                  title="自定义模式 · 各 CLI 的模型"
                  description="用户在自定义编排中选择 CLI，模型按这里自动带出。"
                >
                  <table className="tbl">
                    <tbody>
                      {(["hermes", "opencode", "codex"] as CliKind[]).map((cli) => (
                        <tr key={cli}>
                          <td style={{ width: 180 }}>
                            <span className="row">
                              <AgentAvatar cli={cli} />
                              <span>{cliDisplayName(cli)}</span>
                            </span>
                          </td>
                          <td>
                            <Select
                              style={{ height: 28, width: 250 }}
                              aria-label={`自定义模式 ${cliDisplayName(cli)} 默认模型`}
                              value={modeConfig.custom_cli_defaults[cli] || ""}
                              onChange={(e) => {
                                setModeConfig({
                                  ...modeConfig,
                                  custom_cli_defaults: {
                                    ...modeConfig.custom_cli_defaults,
                                    [cli]: e.target.value,
                                  },
                                });
                                setModeDirty(true);
                              }}
                            >
                              {renderGroupedModelOptions(cli)}
                            </Select>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </Section>
              )}

              <Section
                title="角色目录与安全基线"
                description="管理内置与已发布角色的安全属性；调研类角色限制仅对新版本生效。"
              >
                <div style={{ overflowX: "auto" }}>
                  <table className="tbl">
                    <thead>
                      <tr>
                        <th>角色</th>
                        <th>分类</th>
                        <th>沙箱要求</th>
                        <th>兼容 CLI</th>
                        <th>状态</th>
                        <th></th>
                      </tr>
                    </thead>
                    <tbody>
                      {roles.map((r) => {
                        const st = statusDisplay(r.status);
                        return (
                          <tr key={r.role_version_id}>
                            <td>
                              <strong>{r.role_name}</strong>
                            </td>
                            <td>
                              {r.is_research_class ? (
                                <Pill tone="warn">调研类</Pill>
                              ) : (
                                <Pill>普通</Pill>
                              )}
                            </td>
                            <td className="small muted">
                              {r.requires_os_sandbox ? "需要 OS 沙箱" : "无需"}
                            </td>
                            <td>
                              <span className="row" style={{ gap: 6 }}>
                                {r.allowed_clis.map((cli) => (
                                  <span key={cli} className="row" style={{ gap: 4 }}>
                                    <AgentAvatar cli={cli} />
                                    <span className="small">{cliDisplayName(cli)}</span>
                                  </span>
                                ))}
                              </span>
                            </td>
                            <td>
                              <Pill tone={st.tone}>{st.label}</Pill>
                            </td>
                            <td style={{ textAlign: "right" }}>
                              <span className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                                <Button
                                  size="sm"
                                  disabled={busy}
                                  onClick={() => void handleToggleRoleResearch(r)}
                                >
                                  切换调研标记
                                </Button>
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  onClick={() => setDetailRole({ role: r })}
                                >
                                  详情
                                </Button>
                              </span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </Section>
            </>
          )}

          {isAdmin && tab === "models" && (
            <>
              <div className="page-h">
                <div className="grow">
                  <h1>模型目录</h1>
                  <p>
                    模型列表从各供应商的接口自动同步，也可以在“供应商与密钥”中手动刷新。这里决定哪些模型可以在“模式与角色配置”中选择。
                  </p>
                </div>
                <div className="row" style={{ gap: 8 }}>
                  <Button onClick={() => setTab("providers")}>
                    <Icon name="key" size="sm" />
                    供应商与密钥
                  </Button>
                  <Button variant="primary" onClick={() => setAddModelOpen(true)}>
                    <Icon name="plus" size="sm" />
                    新增模型
                  </Button>
                </div>
              </div>

              <Notice tone="info">
                停用模型后，使用它的配置在桌面端显示为不可运行；运行中的任务会暂停，不会换成别的模型。
              </Notice>

              <Section title="模型列表">
                <div style={{ overflowX: "auto" }}>
                  <table className="tbl">
                    <thead>
                      <tr>
                        <th>模型</th>
                        <th>供应商</th>
                        <th>来源</th>
                        <th style={{ textAlign: "center" }}>
                          <span className="row" style={{ justifyContent: "center", gap: 5 }}>
                            <AgentAvatar cli="hermes" />
                            <span>Hermes</span>
                          </span>
                        </th>
                        <th style={{ textAlign: "center" }}>
                          <span className="row" style={{ justifyContent: "center", gap: 5 }}>
                            <AgentAvatar cli="opencode" />
                            <span>OpenCode</span>
                          </span>
                        </th>
                        <th style={{ textAlign: "center" }}>
                          <span className="row" style={{ justifyContent: "center", gap: 5 }}>
                            <AgentAvatar cli="codex" />
                            <span>Codex</span>
                          </span>
                        </th>
                        <th>状态</th>
                        <th></th>
                      </tr>
                    </thead>
                    <tbody>
                      {models.map((m) => {
                        const enabled = !m.emergency_disabled && m.effective_available;
                        const hermesOk = m.effective_available;
                        const opencodeOk = m.effective_available;
                        return (
                          <tr key={m.model_id}>
                            <td>
                              <div className="mono">{m.model_id}</div>
                              {(m.aliases.length > 0 || m.supports_vision) && (
                                <div className="faint small">
                                  {m.aliases[0] || (m.supports_vision ? "支持图片输入" : "")}
                                </div>
                              )}
                            </td>
                            <td className="small">{m.provider_name}</td>
                            <td className="small">
                              {m.source === "auto_discovered" ? (
                                <Pill tone="accent">
                                  自动发现{m.is_new ? " · 新" : ""}
                                </Pill>
                              ) : (
                                <span className="faint">已登记</span>
                              )}
                            </td>
                            <td style={{ textAlign: "center" }}>
                              {hermesOk ? (
                                <Pill tone="ok">可用</Pill>
                              ) : (
                                <Pill tone="bad">不可用</Pill>
                              )}
                            </td>
                            <td style={{ textAlign: "center" }}>
                              {opencodeOk ? (
                                <Pill tone="ok">可用</Pill>
                              ) : (
                                <Pill tone="bad">不可用</Pill>
                              )}
                            </td>
                            <td style={{ textAlign: "center" }}>
                              {!m.effective_available ? (
                                <Pill tone="bad">不可用</Pill>
                              ) : m.codex_protocol_status === "pending_verification" ? (
                                <Pill tone="warn" title="F-04：新发现模型需验证 Codex Responses 协议">
                                  协议待实测
                                </Pill>
                              ) : m.supports_responses_api ? (
                                <Pill tone="ok">可用</Pill>
                              ) : (
                                <Pill tone="bad" title="不支持 OpenAI Responses 协议（F-04）">
                                  不支持
                                </Pill>
                              )}
                            </td>
                            <td>
                              <div className="row" style={{ gap: 8 }}>
                                <Switch
                                  checked={!m.emergency_disabled}
                                  disabled={busy}
                                  label={m.emergency_disabled ? `启用 ${m.model_id}` : `停用 ${m.model_id}`}
                                  onToggle={() =>
                                    void handleUpdateModel(m, {
                                      emergency_disabled: !m.emergency_disabled,
                                      unavailable_reason: !m.emergency_disabled
                                        ? "管理员紧急停用（桌面端任务将暂停而不偷换模型）"
                                        : null,
                                    })
                                  }
                                />
                                <span className="small">
                                  {enabled ? "启用" : m.emergency_disabled ? "已停用" : "不可用"}
                                </span>
                              </div>
                            </td>
                            <td style={{ textAlign: "right" }}>
                              <Button
                                size="sm"
                                variant="ghost"
                                onClick={() => setDetailModel(m)}
                              >
                                详情
                              </Button>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </Section>
              <div className="faint small">
                “协议待实测”对应门禁 F-04：Codex 主要使用 OpenAI Responses 协议。
              </div>
            </>
          )}

          {isAdmin && tab === "providers" && (
            <ProvidersTab
              apiFetch={apiFetch}
              providers={providers}
              models={models}
              busy={busy}
              setBusy={setBusy}
              setErrorMsg={setErrorMsg}
              setNoticeMsg={setNoticeMsg}
              onRefresh={() => loadAllAdminData()}
            />
          )}

          {isAdmin && tab === "users" && (
            <UsersTab
              apiFetch={apiFetch}
              users={users}
              busy={busy}
              setBusy={setBusy}
              setErrorMsg={setErrorMsg}
              setNoticeMsg={setNoticeMsg}
              onRefresh={() => loadAllAdminData()}
            />
          )}

          {isAdmin && tab === "projects" && (
            <ProjectsTab
              apiFetch={apiFetch}
              projects={projects}
              users={users}
              projectRoles={projectRoles}
              activeProjectId={activeMemberProjectId}
              setActiveProjectId={setActiveMemberProjectId}
              busy={busy}
              setBusy={setBusy}
              setErrorMsg={setErrorMsg}
              setNoticeMsg={setNoticeMsg}
              onRefresh={() => loadAllAdminData()}
            />
          )}

          {isAdmin && tab === "gitlab" && (
            <GitlabTab
              apiFetch={apiFetch}
              gitlab={gitlab}
              busy={busy}
              setBusy={setBusy}
              setErrorMsg={setErrorMsg}
              setNoticeMsg={setNoticeMsg}
              onRefresh={() => loadAllAdminData()}
            />
          )}

          {identity && tab === "usage" && (
            <UsageTab
              usage={usage}
              projects={projects}
              selectedProjectFilter={usageProjectFilter}
              onChangeProjectFilter={(pid) => {
                setUsageProjectFilter(pid);
                void loadUsageData(pid, isAdmin).catch((err) =>
                  setErrorMsg(err instanceof Error ? err.message : String(err))
                );
              }}
              accessToken={session.access_token}
              isAdmin={isAdmin}
              onError={setErrorMsg}
              onNotice={setNoticeMsg}
            />
          )}

          {isAdmin && tab === "market" && (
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
              onPendingCountChange={setPendingMarketCount}
            />
          )}

          {isAdmin && tab === "archive" && (
            <ArchiveTab
              apiFetch={apiFetch}
              chats={archivedChats}
              policies={policies}
              accessToken={session.access_token}
              busy={busy}
              setBusy={setBusy}
              setErrorMsg={setErrorMsg}
              setNoticeMsg={setNoticeMsg}
              onRefresh={() => loadAllAdminData()}
            />
          )}
        </div>
      </div>

      {/* Add Model Modal */}
      <Modal
        open={addModelOpen}
        onClose={() => setAddModelOpen(false)}
        title="新增 / 更新模型"
        size="sm"
        footer={
          <>
            <span className="grow" />
            <Button onClick={() => setAddModelOpen(false)}>取消</Button>
            <Button
              variant="primary"
              disabled={busy || !newModelId.trim()}
              onClick={() => void handleAddModel()}
            >
              保存模型
            </Button>
          </>
        }
      >
        <div className="col" style={{ gap: 12 }}>
          <Field label="模型标识">
            <Input
              placeholder="例如 ark-custom-1"
              value={newModelId}
              onChange={(e) => setNewModelId(e.target.value)}
            />
          </Field>
          <Field label="所属供应商">
            <Select
              value={newModelProvider}
              onChange={(e) => setNewModelProvider(e.target.value)}
            >
              {providers.map((p) => (
                <option key={p.provider_id} value={p.provider_id}>
                  {p.name} ({p.provider_id})
                </option>
              ))}
            </Select>
          </Field>
          <Field label="上游模型名">
            <Input
              placeholder="例如 ark-code-latest"
              value={newModelUpstream}
              onChange={(e) => setNewModelUpstream(e.target.value)}
            />
          </Field>
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={newModelResponses}
              onChange={(e) => setNewModelResponses(e.target.checked)}
            />
            <span>支持 OpenAI Responses API（Codex 需要）</span>
          </label>
        </div>
      </Modal>

      {/* Role Detail Drawer */}
      <Drawer
        open={Boolean(detailRole)}
        onClose={() => setDetailRole(null)}
        title={
          detailRole
            ? detailRole.role?.role_name || detailRole.assignment?.role_name || "角色详情"
            : ""
        }
        footer={
          detailRole?.role ? (
            <>
              <span className="grow" />
              <Button
                disabled={busy}
                onClick={() => detailRole.role && void handleToggleRoleResearch(detailRole.role)}
              >
                切换调研标记
              </Button>
              <Button variant="primary" onClick={() => setDetailRole(null)}>
                关闭
              </Button>
            </>
          ) : undefined
        }
      >
        {detailRole && (
          <div className="col" style={{ gap: 16 }}>
            <div className="subcard">
              <h4>角色标识与安全基线</h4>
              <KeyValueList
                items={[
                  {
                    label: "角色 ID",
                    value: (
                      <span className="mono">
                        {detailRole.role?.role_id || detailRole.assignment?.role_id}
                      </span>
                    ),
                  },
                  {
                    label: "版本 ID",
                    value: (
                      <span className="mono">
                        {detailRole.role?.role_version_id ||
                          detailRole.assignment?.role_version_id}
                      </span>
                    ),
                  },
                  {
                    label: "分类",
                    value: detailRole.role?.is_research_class ? "调研类" : "普通",
                  },
                  {
                    label: "OS 沙箱要求",
                    value: detailRole.role?.requires_os_sandbox ? "需要" : "无需",
                  },
                  {
                    label: "兼容 CLI",
                    value: detailRole.role
                      ? detailRole.role.allowed_clis.map(cliDisplayName).join(" / ")
                      : detailRole.assignment
                        ? cliDisplayName(detailRole.assignment.cli)
                        : "—",
                  },
                ]}
              />
            </div>

            {detailRole.role && (
              <div className="subcard">
                <h4>最大能力上限</h4>
                <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                  {detailRole.role.max_capabilities.length === 0 ? (
                    <span className="faint small">无额外能力</span>
                  ) : (
                    detailRole.role.max_capabilities.map((cap) => (
                      <Tag key={cap} title={cap}>
                        {formatCapabilityLabel(cap)}
                      </Tag>
                    ))
                  )}
                </div>
              </div>
            )}

            {detailRole.assignment && (
              <div className="subcard">
                <h4>当前模式绑定状态</h4>
                <KeyValueList
                  items={[
                    {
                      label: "协作位",
                      value:
                        POSITION_LABELS[detailRole.assignment.position] ||
                        detailRole.assignment.position,
                    },
                    { label: "执行 CLI", value: cliDisplayName(detailRole.assignment.cli) },
                    {
                      label: "配置模型",
                      value: <span className="mono">{detailRole.assignment.model_id}</span>,
                    },
                    {
                      label: "可用性",
                      value: detailRole.assignment.available
                        ? "可用"
                        : detailRole.assignment.unavailable_reason || "不可用",
                    },
                  ]}
                />
              </div>
            )}
          </div>
        )}
      </Drawer>

      {/* Model Detail Modal */}
      <Modal
        open={Boolean(detailModel)}
        onClose={() => setDetailModel(null)}
        title={detailModel ? `模型详情 · ${detailModel.model_id}` : ""}
        size="sm"
      >
        {detailModel && (
          <KeyValueList
            items={[
              { label: "模型标识", value: <span className="mono">{detailModel.model_id}</span> },
              {
                label: "所属供应商",
                value: `${detailModel.provider_name} (${detailModel.provider_id})`,
              },
              {
                label: "上游模型",
                value: <span className="mono">{detailModel.upstream_model}</span>,
              },
              {
                label: "来源",
                value: detailModel.source === "auto_discovered" ? "自动发现" : "已登记",
              },
              {
                label: "协议支持",
                value: detailModel.supports_responses_api
                  ? detailModel.codex_protocol_status === "pending_verification"
                    ? "OpenAI Chat · Codex 协议待实测 (F-04)"
                    : "OpenAI Responses + Chat"
                  : "仅 Chat",
              },
              {
                label: "上下文窗口",
                value: `${detailModel.context_window.toLocaleString()} tokens`,
              },
              {
                label: "视觉 / 推理",
                value: `${detailModel.supports_vision ? "支持视觉" : "无视觉"} · ${
                  detailModel.supports_reasoning ? "支持推理" : "标准"
                }`,
              },
              {
                label: "目录版本",
                value: <span className="mono">{detailModel.catalog_revision}</span>,
              },
              {
                label: "不可用原因",
                value: detailModel.unavailable_reason || "无",
              },
            ]}
          />
        )}
      </Modal>
    </div>
  );
}
