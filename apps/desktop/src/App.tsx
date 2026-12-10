import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { useCallback, useEffect, useMemo, useState } from "react";
import { KnowledgeWorkspace } from "./components/KnowledgeWorkspace";
import { MarketWorkspace } from "./components/MarketWorkspace";
import { OnboardingGate } from "./components/OnboardingGate";
import { RoleWorkspace } from "./components/RoleWorkspace";
import { SettingsView } from "./components/SettingsView";
import { TaskWorkspace, type TaskMode, type TaskSessionView } from "./components/TaskWorkspace";
import {
  Button,
  CrewChip,
  Icon,
  IconButton,
  Modal,
  Notice,
  Pill,
  PopoverContainer,
  SegmentedControl,
  StatusDot,
  type IconName,
} from "./components/ui";
import type {
  ArtifactRegistryStatus,
  AuthorizedProject,
  CliPlatformCapabilities,
  GitLabTokenStatus,
  LocalDeleteOutcome,
  LocalProjectDir,
  LoginStartResult,
  NavSection,
  NetworkDiagnostics,
  ReleaseManifest,
  ReleaseVerificationOutcome,
  RuntimeSelfCheckReport,
  RuntimeStatus,
  SessionIdentity,
  SettingsTab,
  WorkspaceBinding,
  WorkspaceStateView,
} from "./types/shell";
import {
  applyThemeMode,
  formatRelativeTime,
  getTaskStateMeta,
  MODE_DISPLAY_LABELS,
  projectInitials,
  readStoredTheme,
  type UiThemeMode,
} from "./utils/formatters";

const NAV_ITEMS: { id: NavSection; label: string; icon: IconName }[] = [
  { id: "tasks", label: "任务", icon: "tasks" },
  { id: "roles", label: "角色", icon: "badge" },
  { id: "knowledge", label: "资料与知识库", icon: "book" },
  { id: "market", label: "扩展市场", icon: "store" },
  { id: "settings", label: "设置", icon: "gear" },
];

const NEW_TASK_MODES: { id: TaskMode; title: string; desc: string }[] = [
  { id: "research", title: "调研", desc: "资料检索、访谈纪要、报告与计划" },
  { id: "design", title: "设计", desc: "业务＋技术现状，两份文档互审" },
  { id: "dev", title: "开发", desc: "编码、独立审查与可选测试" },
  { id: "test", title: "测试", desc: "黑盒或已有源码测试" },
  { id: "ops", title: "运维", desc: "定位、修复、受管部署" },
  { id: "custom", title: "自定义", desc: "自己组合角色与流程" },
];

interface NewTaskRoleAssignment {
  role_id: string;
  role_name: string;
  cli: string;
  model_id: string;
  available: boolean;
  unavailable_reason: string | null;
  optional: boolean;
}

interface NewTaskModeConfigPreview {
  config: {
    modes: Record<string, NewTaskRoleAssignment[]>;
  };
}

interface NewTaskWorkflowTemplate {
  template_id: string;
  version: string;
  name: string;
  description: string;
}

export function App() {
  const [status, setStatus] = useState<RuntimeStatus | null>(null);
  const [activeNav, setActiveNav] = useState<NavSection>("tasks");
  const [settingsTab, setSettingsTab] = useState<SettingsTab>("account");

  const [themeMode, setThemeMode] = useState<UiThemeMode>(() => readStoredTheme());
  const [cloudUrlInput, setCloudUrlInput] = useState("");
  const [caCertInput, setCaCertInput] = useState("");
  const [diagnostics, setDiagnostics] = useState<NetworkDiagnostics | null>(null);
  const [loginPendingUrl, setLoginPendingUrl] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [selfCheckBusy, setSelfCheckBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [workspaceInput, setWorkspaceInput] = useState("");
  const [createIfMissing, setCreateIfMissing] = useState(true);
  const [workspaceState, setWorkspaceState] = useState<WorkspaceStateView>({
    binding: null,
    active_project: null,
  });
  const [projects, setProjects] = useState<AuthorizedProject[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState("");
  const [projMenuOpen, setProjMenuOpen] = useState(false);

  const [sessions, setSessions] = useState<TaskSessionView[]>([]);
  const [selectedTaskId, setSelectedTaskId] = useState<string | null>(null);
  const [modeFilter, setModeFilter] = useState<"all" | TaskMode>("all");
  const [newTaskModalOpen, setNewTaskModalOpen] = useState(false);
  const [newTaskMode, setNewTaskMode] = useState<TaskMode>("research");
  const [newTaskTemplateId, setNewTaskTemplateId] = useState<string>("");
  const [modeConfigPreview, setModeConfigPreview] = useState<NewTaskModeConfigPreview | null>(null);
  const [workflowTemplates, setWorkflowTemplates] = useState<NewTaskWorkflowTemplate[]>([]);

  const [gitlabStatuses, setGitlabStatuses] = useState<GitLabTokenStatus[]>([]);
  const [selectedGitLabInstanceId, setSelectedGitLabInstanceId] = useState("");
  const [gitlabTokenInput, setGitlabTokenInput] = useState("");
  const [settingsNotice, setSettingsNotice] = useState<string | null>(null);
  const [artifactStatuses, setArtifactStatuses] = useState<ArtifactRegistryStatus[]>([]);
  const [selectedRegistryId, setSelectedRegistryId] = useState("");
  const [artifactSecretInput, setArtifactSecretInput] = useState("");
  const [platformCaps, setPlatformCaps] = useState<CliPlatformCapabilities | null>(null);
  const [selfCheck, setSelfCheck] = useState<RuntimeSelfCheckReport | null>(null);

  const [releases, setReleases] = useState<ReleaseManifest[]>([]);
  const [releaseCheckBusy, setReleaseCheckBusy] = useState(false);
  const [releaseCheckedOnce, setReleaseCheckedOnce] = useState(false);
  const [downloadOutcome, setDownloadOutcome] = useState<ReleaseVerificationOutcome | null>(null);
  const [downloadBusy, setDownloadBusy] = useState(false);
  const [updateBannerDismissed, setUpdateBannerDismissed] = useState(false);

  const isReleaseBuild = status?.is_release_build ?? !import.meta.env.DEV;

  useEffect(() => {
    applyThemeMode(themeMode);
  }, [themeMode]);

  const loadSessionsForProject = useCallback(async (projectId: string) => {
    try {
      const list = await invoke<TaskSessionView[]>("list_task_sessions", { projectId });
      setSessions(list);
      setSelectedTaskId((cur) => {
        if (cur && list.some((s) => s.task_id === cur)) return cur;
        return list[0]?.task_id ?? null;
      });
    } catch {
      // Keep sidebar usable if initial session listing fails transiently.
    }
  }, []);

  const refreshStatus = useCallback(
    async (currentProjectId?: string) => {
      const res = await invoke<RuntimeStatus>("get_runtime_status");
      setStatus(res);
      setSelfCheck(res.runtime_self_check);
      if (import.meta.env.DEV && !(res.is_release_build ?? false)) {
        setCloudUrlInput(res.cloud_base_url);
        setCaCertInput(res.ca_cert_path ?? "");
      }
      if (res.authenticated) {
        const [list, ws, gl, ar] = await Promise.all([
          invoke<AuthorizedProject[]>("list_authorized_projects"),
          invoke<WorkspaceStateView>("get_workspace_state"),
          invoke<GitLabTokenStatus[]>("get_gitlab_token_statuses"),
          invoke<ArtifactRegistryStatus[]>("get_artifact_registry_statuses"),
        ]);
        setProjects(list);
        if (list.length > 0 && !(currentProjectId ?? selectedProjectId)) {
          setSelectedProjectId(list[0].project_id);
        }
        setWorkspaceState(ws);
        setGitlabStatuses(gl);
        if (gl.length > 0 && !selectedGitLabInstanceId) {
          setSelectedGitLabInstanceId(gl[0].gitlab_instance_id);
        }
        setArtifactStatuses(ar);
        if (ar.length > 0 && !selectedRegistryId) {
          setSelectedRegistryId(ar[0].registry_id);
        }
        void invoke<CliPlatformCapabilities>("get_platform_capabilities")
          .then(setPlatformCaps)
          .catch(() => {});
        if (ws.binding && ws.active_project) {
          void loadSessionsForProject(ws.active_project.project_id);
        } else {
          setSessions([]);
          setSelectedTaskId(null);
        }
        void invoke<ReleaseManifest[]>("check_desktop_releases")
          .then((rel) => {
            setReleases(rel);
            setReleaseCheckedOnce(true);
          })
          .catch(() => {
            // Release check is best-effort when offline.
          });
      } else {
        setWorkspaceState({ binding: null, active_project: null });
        setProjects([]);
        setSelectedProjectId("");
        setSessions([]);
        setSelectedTaskId(null);
        setGitlabStatuses([]);
        setSelectedGitLabInstanceId("");
        setGitlabTokenInput("");
        setArtifactStatuses([]);
        setSelectedRegistryId("");
        setArtifactSecretInput("");
        setSettingsNotice(null);
        setReleases([]);
        setDownloadOutcome(null);
      }
    },
    [loadSessionsForProject, selectedGitLabInstanceId, selectedProjectId, selectedRegistryId],
  );

  useEffect(() => {
    void refreshStatus("").catch((err: unknown) => {
      setErrorMsg(String(err));
    });
    let unlisten: (() => void) | undefined;
    void listen<RuntimeSelfCheckReport>("runtime-self-check-completed", (event) => {
      setSelfCheck(event.payload);
      setStatus((prev) => (prev ? { ...prev, runtime_self_check: event.payload } : prev));
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {
        // Non-Tauri test environments may not support event listeners.
      });
    return () => {
      if (unlisten) unlisten();
    };
  }, []);

  useEffect(() => {
    const currentCheckState = selfCheck?.check_state ?? status?.runtime_self_check?.check_state;
    if (currentCheckState !== "checking") return;
    const timer = window.setInterval(() => {
      void invoke<RuntimeStatus>("get_runtime_status")
        .then((res) => {
          setStatus(res);
          setSelfCheck(res.runtime_self_check);
        })
        .catch(() => {});
    }, 800);
    return () => window.clearInterval(timer);
  }, [selfCheck?.check_state, status?.runtime_self_check?.check_state]);

  const bound = workspaceState.binding;
  const activeProj = workspaceState.active_project;

  useEffect(() => {
    const title = activeProj ? `${activeProj.name} — RJDeskTop` : "RJDeskTop";
    document.title = title;
    try {
      void getCurrentWindow().setTitle(title).catch(() => {});
    } catch {
      // Ignore outside Tauri runtime.
    }
  }, [activeProj]);

  async function handleStartLogin() {
    setErrorMsg(null);
    setBusy(true);
    try {
      if (import.meta.env.DEV && !isReleaseBuild) {
        await invoke("set_cloud_base_url", { url: cloudUrlInput.trim() });
        await invoke("set_cloud_ca_cert", { path: caCertInput.trim() || null });
      }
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
      if (import.meta.env.DEV && !isReleaseBuild) {
        await invoke("set_cloud_base_url", { url: cloudUrlInput.trim() });
        await invoke("set_cloud_ca_cert", { path: caCertInput.trim() || null });
      }
      const res = await invoke<NetworkDiagnostics>("check_network_diagnostics");
      setDiagnostics(res);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleBindWorkspace(overridePath?: string): Promise<boolean> {
    const targetPath = (overridePath ?? workspaceInput).trim();
    if (!targetPath) return false;
    setErrorMsg(null);
    setBusy(true);
    try {
      await invoke<WorkspaceBinding>("select_workspace", {
        path: targetPath,
        createIfMissing,
      });
      await refreshStatus();
      return true;
    } catch (err) {
      setErrorMsg(String(err));
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function handleOpenProject(projectIdOverride?: string): Promise<boolean> {
    const pid = projectIdOverride ?? selectedProjectId;
    if (!pid) return false;
    setErrorMsg(null);
    setBusy(true);
    try {
      await invoke<LocalProjectDir>("open_authorized_project", { projectId: pid });
      setSelectedProjectId(pid);
      setProjMenuOpen(false);
      await refreshStatus(pid);
      return true;
    } catch (err) {
      setErrorMsg(String(err));
      return false;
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
      setWorkspaceInput("");
      setGitlabTokenInput("");
      setArtifactSecretInput("");
      setProjMenuOpen(false);
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (!newTaskModalOpen || !activeProj) return;
    void invoke<NewTaskModeConfigPreview>("fetch_project_mode_config", {
      projectId: activeProj.project_id,
    })
      .then(setModeConfigPreview)
      .catch(() => {});
    void invoke<NewTaskWorkflowTemplate[]>("list_workflow_templates")
      .then(setWorkflowTemplates)
      .catch(() => {});
  }, [newTaskModalOpen, activeProj]);

  async function handleCreateNewTask() {
    setErrorMsg(null);
    setBusy(true);
    try {
      let created = await invoke<TaskSessionView>("create_task_session", {
        mode: newTaskMode,
      });
      if (newTaskMode === "custom" && newTaskTemplateId) {
        created = await invoke<TaskSessionView>("apply_workflow_template_cmd", {
          request: {
            task_id: created.task_id,
            template_id: newTaskTemplateId,
          },
        });
      }
      setSessions((prev) => [created, ...prev.filter((x) => x.task_id !== created.task_id)]);
      setSelectedTaskId(created.task_id);
      setActiveNav("tasks");
      setNewTaskModalOpen(false);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveGitLabToken(): Promise<boolean> {
    if (!selectedGitLabInstanceId || !gitlabTokenInput.trim()) return false;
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
        `已保存 ${updated.canonical_https_host} 的个人令牌至系统凭据库（${updated.storage_backend}）。${updated.remote_revocation_note}`,
      );
      await refreshStatus();
      return true;
    } catch (err) {
      setErrorMsg(String(err));
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteGitLabToken(instanceId: string): Promise<boolean> {
    setErrorMsg(null);
    setSettingsNotice(null);
    setBusy(true);
    try {
      const res = await invoke<LocalDeleteOutcome>("delete_gitlab_token", {
        gitlabInstanceId: instanceId,
      });
      setSettingsNotice(res.notice);
      await refreshStatus();
      return true;
    } catch (err) {
      setErrorMsg(String(err));
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveArtifactSecret(): Promise<boolean> {
    if (!selectedRegistryId || !artifactSecretInput.trim()) return false;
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
      setSettingsNotice(`已保存 ${updated.canonical_base_url} 凭据至系统凭据库。`);
      await refreshStatus();
      return true;
    } catch (err) {
      setErrorMsg(String(err));
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteArtifactSecret(registryId: string): Promise<boolean> {
    setErrorMsg(null);
    setSettingsNotice(null);
    setBusy(true);
    try {
      await invoke<boolean>("delete_artifact_registry_credential", { registryId });
      setSettingsNotice("已从本机系统凭据库移除该制品库凭据。");
      await refreshStatus();
      return true;
    } catch (err) {
      setErrorMsg(String(err));
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function handleRunRuntimeSelfCheck() {
    setSelfCheckBusy(true);
    setErrorMsg(null);
    try {
      const report = await invoke<RuntimeSelfCheckReport>("run_runtime_self_check");
      setSelfCheck(report);
      setStatus((prev) => (prev ? { ...prev, runtime_self_check: report } : prev));
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setSelfCheckBusy(false);
    }
  }

  async function handleCheckReleases() {
    setReleaseCheckBusy(true);
    setErrorMsg(null);
    try {
      const list = await invoke<ReleaseManifest[]>("check_desktop_releases");
      setReleases(list);
      setReleaseCheckedOnce(true);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setReleaseCheckBusy(false);
    }
  }

  async function handleDownloadRelease(version: string) {
    setDownloadBusy(true);
    setErrorMsg(null);
    try {
      const outcome = await invoke<ReleaseVerificationOutcome>("download_and_verify_release", {
        version,
      });
      setDownloadOutcome(outcome);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setDownloadBusy(false);
    }
  }

  const filteredSessions = useMemo(() => {
    if (modeFilter === "all") return sessions;
    return sessions.filter((s) => s.mode === modeFilter);
  }, [sessions, modeFilter]);

  const attentionSessions = useMemo(
    () => filteredSessions.filter((s) => getTaskStateMeta(s.state).needsAttention),
    [filteredSessions],
  );
  const otherSessions = useMemo(
    () => filteredSessions.filter((s) => !getTaskStateMeta(s.state).needsAttention),
    [filteredSessions],
  );

  // Onboarding gate: Login -> Choose Workspace -> Open First Project Workspace
  if (!status?.authenticated || !bound || !activeProj) {
    return (
      <OnboardingGate
        status={status}
        isReleaseBuild={isReleaseBuild}
        bound={bound}
        projects={projects}
        selectedProjectId={selectedProjectId}
        onSelectProjectId={setSelectedProjectId}
        cloudUrlInput={cloudUrlInput}
        onCloudUrlChange={setCloudUrlInput}
        caCertInput={caCertInput}
        onCaCertChange={setCaCertInput}
        workspaceInput={workspaceInput}
        onWorkspaceInputChange={setWorkspaceInput}
        createIfMissing={createIfMissing}
        onCreateIfMissingChange={setCreateIfMissing}
        loginPendingUrl={loginPendingUrl}
        diagnostics={diagnostics}
        selfCheck={selfCheck}
        busy={busy}
        selfCheckBusy={selfCheckBusy}
        errorMsg={errorMsg}
        onStartLogin={() => void handleStartLogin()}
        onCancelLoginWait={() => {
          setBusy(false);
          setLoginPendingUrl(null);
        }}
        onDiagnostics={() => void handleDiagnostics()}
        onRunSelfCheck={() => void handleRunRuntimeSelfCheck()}
        onBindWorkspace={(p) => void handleBindWorkspace(p)}
        onOpenProject={() => void handleOpenProject()}
        onLogout={() => void handleLogout()}
      />
    );
  }

  const activeAuthorizedProject =
    projects.find((p) => p.project_id === activeProj.project_id) ?? null;
  const activeSession = sessions.find((s) => s.task_id === selectedTaskId) ?? null;
  const newerRelease = releases.find((r) => r.version !== status.version) ?? null;
  const displayName = status.identity?.display_name ?? "企业成员";
  const userInitial = Array.from(displayName.trim())[0] ?? "我";
  const nextTheme: UiThemeMode =
    themeMode === "auto" ? "light" : themeMode === "light" ? "dark" : "auto";
  const themeIcon: IconName =
    themeMode === "light" ? "sun" : themeMode === "dark" ? "moon" : "monitor";
  const themeLabel =
    themeMode === "light"
      ? "当前浅色，点击切换深色"
      : themeMode === "dark"
        ? "当前深色，点击跟随系统"
        : "当前跟随系统，点击切换浅色";

  function renderTaskRow(s: TaskSessionView) {
    const meta = getTaskStateMeta(s.state);
    const active = activeNav === "tasks" && s.task_id === selectedTaskId;
    return (
      <button
        key={s.task_id}
        type="button"
        className={`task-item ${active ? "on" : ""}`}
        onClick={() => {
          setSelectedTaskId(s.task_id);
          setActiveNav("tasks");
          setProjMenuOpen(false);
        }}
      >
        <div className="t">{s.title}</div>
        <div className="m">
          <span>{MODE_DISPLAY_LABELS[s.mode] ?? s.mode}</span>
          {s.updated_at && (
            <>
              <span>·</span>
              <span>{formatRelativeTime(s.updated_at)}</span>
            </>
          )}
          <span className="grow" />
          <StatusDot tone={meta.tone} pulse={meta.pulse} title={meta.label} />
        </div>
      </button>
    );
  }

  return (
    <div className="window">
      <div className="body">
        <aside className="side" aria-label="工作区与任务导航">
          <div className="side-top">
            <button
              type="button"
              className="proj-btn"
              onClick={() => setProjMenuOpen((v) => !v)}
              aria-expanded={projMenuOpen}
            >
              <span className="proj-mark">{projectInitials(activeProj.name)}</span>
              <span className="grow" style={{ minWidth: 0 }}>
                <div className="proj-name ellipsis">{activeProj.name}</div>
                <div className="proj-meta ellipsis">
                  {activeSession?.has_local_code ? "已有本地代码" : "工作区已就绪"}
                </div>
              </span>
              <Icon name="down" size="sm" />
            </button>

            <PopoverContainer
              open={projMenuOpen}
              onClose={() => setProjMenuOpen(false)}
              className="proj-menu-pop"
            >
              <div className="card-b" style={{ padding: 6 }}>
                {projects.map((p) => (
                  <button
                    key={p.project_id}
                    type="button"
                    className={`task-item ${p.project_id === activeProj.project_id ? "on" : ""}`}
                    onClick={() => void handleOpenProject(p.project_id)}
                    disabled={busy}
                  >
                    <div className="row">
                      <span
                        className="proj-mark"
                        style={{ width: 22, height: 22, fontSize: 10, borderRadius: 6 }}
                      >
                        {projectInitials(p.name)}
                      </span>
                      <span className="grow ellipsis">{p.name}</span>
                      {p.project_id === activeProj.project_id && <Icon name="check" size="sm" />}
                    </div>
                  </button>
                ))}
              </div>
              <div className="card-f" style={{ padding: "6px 8px" }}>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    setProjMenuOpen(false);
                    setSettingsTab("account");
                    setActiveNav("settings");
                  }}
                >
                  <Icon name="gear" size="sm" />
                  管理工作区目录
                </Button>
              </div>
            </PopoverContainer>

            <Button
              variant="primary"
              style={{ width: "100%" }}
              disabled={busy}
              onClick={() => setNewTaskModalOpen(true)}
            >
              <Icon name="plus" size="sm" />
              新建任务
            </Button>

            <SegmentedControl
              variant="mode-filter"
              value={modeFilter}
              onChange={setModeFilter}
              options={[
                { value: "all", label: "全部" },
                { value: "research", label: "调研" },
                { value: "design", label: "设计" },
                { value: "dev", label: "开发" },
                { value: "test", label: "测试" },
                { value: "ops", label: "运维" },
                { value: "custom", label: "自定义" },
              ]}
            />
          </div>

          <div className="side-list">
            {attentionSessions.length > 0 && (
              <>
                <div className="side-label">需要关注</div>
                {attentionSessions.map(renderTaskRow)}
              </>
            )}
            {otherSessions.length > 0 && (
              <>
                <div className="side-label">其他任务</div>
                {otherSessions.map(renderTaskRow)}
              </>
            )}
            {filteredSessions.length === 0 && (
              <div className="faint small" style={{ padding: "16px 8px" }}>
                {modeFilter === "all"
                  ? "当前项目还没有任务，点击上方「新建任务」开始。"
                  : `${MODE_DISPLAY_LABELS[modeFilter]}分类下还没有任务。`}
              </div>
            )}
          </div>

          <nav className="side-nav" aria-label="主导航">
            {NAV_ITEMS.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${activeNav === item.id ? "on" : ""}`}
                onClick={() => {
                  setActiveNav(item.id);
                  setProjMenuOpen(false);
                }}
              >
                <Icon name={item.icon} />
                <span>{item.label}</span>
                {item.id === "settings" && newerRelease && (
                  <span className="count">
                    <Pill tone="accent">新版本</Pill>
                  </span>
                )}
              </button>
            ))}
          </nav>

          <div className="me">
            <span className="avatar">{userInitial}</span>
            <div className="grow" style={{ minWidth: 0 }}>
              <div className="ellipsis" style={{ fontWeight: 600, fontSize: 12.5 }}>
                {displayName}
              </div>
              <div className="faint ellipsis" style={{ fontSize: 11.5 }}>
                企业账号已登录
              </div>
            </div>
            <IconButton
              icon={themeIcon}
              label={themeLabel}
              onClick={() => setThemeMode(nextTheme)}
            />
            <IconButton
              icon="logout"
              label="退出登录"
              onClick={() => void handleLogout()}
              disabled={busy}
            />
          </div>
        </aside>

        <main className="main">
          {(status.startup_recovery_status ||
            status.market_monitor_error ||
            errorMsg ||
            (newerRelease && !updateBannerDismissed)) && (
            <div className="shell-banners">
              {status.startup_recovery_status && (
                <Notice tone="info">{status.startup_recovery_status}</Notice>
              )}
              {status.market_monitor_error && (
                <Notice tone="bad">后台扩展监视异常：{status.market_monitor_error}</Notice>
              )}
              {errorMsg && (
                <Notice tone="bad">
                  <div className="row">
                    <span className="grow">{errorMsg}</span>
                    <Button size="sm" variant="ghost" onClick={() => setErrorMsg(null)}>
                      关闭
                    </Button>
                  </div>
                </Notice>
              )}
              {newerRelease && !updateBannerDismissed && activeNav !== "settings" && (
                <Notice tone="info">
                  <div className="row" style={{ flexWrap: "wrap" }}>
                    <span className="grow">
                      <b>发现新版本 v{newerRelease.version}</b>，可前往设置下载并校验安装包。
                    </span>
                    <Button
                      size="sm"
                      variant="primary"
                      onClick={() => {
                        setSettingsTab("account");
                        setActiveNav("settings");
                      }}
                    >
                      查看更新
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => setUpdateBannerDismissed(true)}
                    >
                      稍后
                    </Button>
                  </div>
                </Notice>
              )}
            </div>
          )}

          {activeNav === "tasks" && (
            <TaskWorkspace
              activeProject={activeAuthorizedProject}
              localProject={activeProj}
              userDisplayName={displayName}
              busy={busy}
              setBusy={setBusy}
              setErrorMsg={setErrorMsg}
              shellSidebarManaged
              externalSessions={sessions}
              setExternalSessions={setSessions}
              externalSelectedTaskId={selectedTaskId}
              setExternalSelectedTaskId={setSelectedTaskId}
              onRequestNewTask={() => setNewTaskModalOpen(true)}
              onNavigateSettings={() => {
                setSettingsTab("gitlab");
                setActiveNav("settings");
              }}
            />
          )}

          {activeNav === "roles" && (
            <div className="page">
              <div className="page-in">
                <RoleWorkspace
                  activeProject={activeAuthorizedProject}
                  localProject={activeProj}
                  busy={busy}
                  setBusy={setBusy}
                  setErrorMsg={setErrorMsg}
                  onNavigateMarket={() => setActiveNav("market")}
                />
              </div>
            </div>
          )}

          {activeNav === "knowledge" && (
            <div className="page">
              <div className="page-in">
                <KnowledgeWorkspace
                  activeProject={activeAuthorizedProject}
                  localProject={activeProj}
                  busy={busy}
                  setBusy={setBusy}
                  setErrorMsg={setErrorMsg}
                />
              </div>
            </div>
          )}

          {activeNav === "market" && (
            <div className="page">
              <div className="page-in">
                <MarketWorkspace
                  activeProject={activeAuthorizedProject}
                  localProject={activeProj}
                  busy={busy}
                  setBusy={setBusy}
                  setErrorMsg={setErrorMsg}
                />
              </div>
            </div>
          )}

          {activeNav === "settings" && (
            <SettingsView
              activeTab={settingsTab}
              onTabChange={setSettingsTab}
              status={status}
              bound={bound}
              activeProj={activeProj}
              projects={projects}
              selectedProjectId={selectedProjectId}
              onSelectProjectId={setSelectedProjectId}
              workspaceInput={workspaceInput}
              onWorkspaceInputChange={setWorkspaceInput}
              createIfMissing={createIfMissing}
              onCreateIfMissingChange={setCreateIfMissing}
              onBindWorkspace={() => handleBindWorkspace()}
              onOpenProject={() => handleOpenProject()}
              onLogout={() => void handleLogout()}
              gitlabStatuses={gitlabStatuses}
              selectedGitLabInstanceId={selectedGitLabInstanceId}
              onSelectGitLabInstanceId={setSelectedGitLabInstanceId}
              gitlabTokenInput={gitlabTokenInput}
              onGitlabTokenInputChange={setGitlabTokenInput}
              onSaveGitLabToken={handleSaveGitLabToken}
              onDeleteGitLabToken={handleDeleteGitLabToken}
              artifactStatuses={artifactStatuses}
              selectedRegistryId={selectedRegistryId}
              onSelectRegistryId={setSelectedRegistryId}
              artifactSecretInput={artifactSecretInput}
              onArtifactSecretInputChange={setArtifactSecretInput}
              onSaveArtifactSecret={handleSaveArtifactSecret}
              onDeleteArtifactSecret={handleDeleteArtifactSecret}
              settingsNotice={settingsNotice}
              platformCaps={platformCaps}
              selfCheck={selfCheck}
              selfCheckBusy={selfCheckBusy}
              onRunSelfCheck={() => void handleRunRuntimeSelfCheck()}
              themeMode={themeMode}
              onThemeChange={setThemeMode}
              releases={releases}
              releaseCheckBusy={releaseCheckBusy}
              releaseCheckedOnce={releaseCheckedOnce}
              downloadOutcome={downloadOutcome}
              downloadBusy={downloadBusy}
              onCheckReleases={() => void handleCheckReleases()}
              onDownloadRelease={(v) => void handleDownloadRelease(v)}
              busy={busy}
            />
          )}
        </main>
      </div>

      {/* New Task Modal */}
      <Modal
        open={newTaskModalOpen}
        onClose={() => setNewTaskModalOpen(false)}
        title={`新建任务 · ${activeProj.name}`}
        size="lg"
        footer={
          <>
            <span className="faint small grow">
              只创建一个空会话。你在对话框里描述任务并发送后，角色才开始工作。
            </span>
            <Button onClick={() => setNewTaskModalOpen(false)}>取消</Button>
            <Button
              variant="primary"
              loading={busy}
              disabled={busy}
              onClick={() => void handleCreateNewTask()}
            >
              创建会话
            </Button>
          </>
        }
      >
        <div className="col" style={{ gap: 14 }}>
          <div className="mode-cards">
            {NEW_TASK_MODES.map((m) => (
              <button
                key={m.id}
                type="button"
                className={`mode-card ${newTaskMode === m.id ? "on" : ""}`}
                onClick={() => setNewTaskMode(m.id)}
              >
                <b>{m.title}</b>
                <span>{m.desc}</span>
              </button>
            ))}
          </div>

          {newTaskMode !== "custom" ? (
            <div>
              <div className="small faint" style={{ marginBottom: 6 }}>
                参与角色（管理员配置）
              </div>
              <div className="crew">
                {(modeConfigPreview?.config.modes[newTaskMode] ?? [])
                  .filter((c) => !c.optional)
                  .map((c) => (
                    <CrewChip
                      key={`${c.role_id}-${c.cli}`}
                      roleName={c.role_name || c.role_id}
                      cli={c.cli}
                      modelId={c.model_id}
                      available={c.available}
                      unavailableReason={c.unavailable_reason}
                    />
                  ))}
                {(modeConfigPreview?.config.modes[newTaskMode] ?? []).filter((c) => !c.optional)
                  .length === 0 && (
                  <span className="faint small">
                    {NEW_TASK_MODES.find((x) => x.id === newTaskMode)?.desc}
                  </span>
                )}
              </div>
            </div>
          ) : (
            <div>
              <div className="small faint" style={{ marginBottom: 6 }}>
                从哪里开始
              </div>
              <button
                type="button"
                className={`choice ${newTaskTemplateId === "" ? "on" : ""}`}
                onClick={() => setNewTaskTemplateId("")}
              >
                <span className="radio" />
                <div>
                  <b>空白</b>
                  <div className="faint small">在会话里自己添加参与者和流程</div>
                </div>
              </button>
              {workflowTemplates.map((wf) => (
                <button
                  key={wf.template_id}
                  type="button"
                  className={`choice ${newTaskTemplateId === wf.template_id ? "on" : ""}`}
                  onClick={() => setNewTaskTemplateId(wf.template_id)}
                >
                  <span className="radio" />
                  <div>
                    <b>{wf.name}</b>{" "}
                    <span className="mono faint small">v{wf.version}</span>
                    <div className="faint small">{wf.description}</div>
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      </Modal>
    </div>
  );
}
