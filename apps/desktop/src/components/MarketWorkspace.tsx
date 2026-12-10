import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useMemo, useState } from "react";
import { PluginPanelHost } from "./PluginPanelHost";
import {
  Button,
  Drawer,
  Field,
  Icon,
  Input,
  Modal,
  Notice,
  Pill,
  Section,
  SegmentedControl,
  Select,
  Stepper,
  Tag,
} from "./ui";

interface AuthorizedProjectInfo {
  project_id: string;
  name: string;
  capabilities: string[];
  approval_mode_ceiling: string;
  external_network_enabled: boolean;
}

interface LocalProjectInfo {
  project_id: string;
  name: string;
  project_dir: string;
}

interface MarketCredentialSlotSpec {
  name: string;
  purpose: string;
}

interface MarketPermissionSummary {
  network: string;
  file_write: string;
  shell: string;
  browser: boolean;
  computer_use: boolean;
  requires_os_sandbox: boolean;
  requested_capabilities: string[];
  tools: string[];
  credential_slots: MarketCredentialSlotSpec[];
  permissions_hash: string;
}

interface CompatibilityReport {
  compatible: boolean;
  platform_ok: boolean;
  cli_ok: boolean;
  model_ok: boolean;
  current_platform: string;
  reasons: string[];
}

interface MarketDependencyRef {
  extension_id: string;
  extension_version_id: string;
  version: string;
  content_sha256: string;
  category: string;
}

interface PreviousAuthorizedVersion {
  version: string;
  extension_version_id: string;
  package_hash: string;
  permissions_hash: string;
  tool_list_hash: string | null;
  granted_permissions: string[];
}

interface ProjectExtensionBinding {
  extension_id: string;
  category: string;
  active_version: string;
  active_version_id: string;
  package_hash: string;
  permissions_hash: string;
  tool_list_hash: string | null;
  granted_permissions: string[];
  authorized_by_account_id: string;
  authorized_at: string;
  enabled: boolean;
  previous_version: PreviousAuthorizedVersion | null;
}

interface MarketCatalogVersionView {
  extension_version_id: string;
  version: string;
  package_hash: string;
  permissions_hash: string;
  tool_list_hash: string | null;
  visibility_revision: number;
  dependencies: MarketDependencyRef[];
  compatibility_check: CompatibilityReport;
  installed: boolean;
  local_status: string | null;
}

interface MarketCatalogItemView {
  extension_id: string;
  category: string;
  name: string;
  description: string;
  latest_version: string;
  latest_version_id: string;
  origin: string;
  tags: string[];
  versions: MarketCatalogVersionView[];
  project_binding: ProjectExtensionBinding | null;
}

interface InstalledExtensionVersion {
  extension_id: string;
  extension_version_id: string;
  category: string;
  name: string;
  description: string;
  version: string;
  origin: string;
  package_hash: string;
  permissions_hash: string;
  tool_list_hash: string | null;
  permissions: MarketPermissionSummary;
  status: string;
  install_dir: string;
}

interface AuthorizedDependencyGrant {
  extension_id: string;
  version: string;
  grant_permissions: boolean;
  ack_permission_increase: boolean;
}

interface PendingDependencyAuth {
  extension_id: string;
  extension_version_id: string;
  version: string;
  name: string;
  requires_reauthorization: boolean;
  permissions: MarketPermissionSummary;
  added_permissions: string[];
}

interface EnableMarketExtensionOutcome {
  status:
    | "enabled"
    | "requires_authorization"
    | "requires_reauthorization"
    | "rolled_back"
    | "blocked";
  message: string;
  boundary_note: string;
  permissions: MarketPermissionSummary;
  added_permissions: string[];
  pending_dependencies: PendingDependencyAuth[];
  binding: ProjectExtensionBinding | null;
}

interface LocalExtensionPreview {
  extension_id: string;
  category: string;
  name: string;
  description: string;
  version: string;
  origin: string;
  license_spdx: string;
  tags: string[];
  files: string[];
  total_bytes: number;
  content_sha256: string;
  permissions_hash: string;
  tool_list_hash: string | null;
  permissions: MarketPermissionSummary;
  target_scope: Record<string, unknown>;
  dependencies: MarketDependencyRef[];
  manifest: Record<string, unknown>;
  package_base64: string;
  sanitized_warnings: string[];
  blocking_issues: string[];
}

interface SubmitMarketExtensionResult {
  submission_id: string;
  extension_id: string;
  status: string;
  passed: boolean | null;
  findings: Record<string, unknown>[];
  alerts: Record<string, unknown>[];
}

interface MarketMcpCredentialStatus {
  extension_id: string;
  slot_name: string;
  purpose: string;
  configured: boolean;
  storage_backend: string;
}

interface MarketRevocationSyncOutcome {
  cursor: string;
  full_resync_required: boolean;
  events_processed: number;
  revoked_version_ids: string[];
  scope_revoked_version_ids: string[];
  stop_run_ids: string[];
}

interface MarketWorkspaceProps {
  activeProject: AuthorizedProjectInfo | null;
  localProject: LocalProjectInfo;
  busy: boolean;
  setBusy: (b: boolean) => void;
  setErrorMsg: (msg: string | null) => void;
}

const CATEGORY_OPTIONS: { value: string; label: string }[] = [
  { value: "", label: "全部" },
  { value: "role", label: "角色" },
  { value: "workflow_template", label: "工作流模板" },
  { value: "skill", label: "Skill" },
  { value: "mcp", label: "MCP" },
  { value: "plugin", label: "插件" },
];

const CATEGORY_LABELS: Record<string, string> = {
  skill: "Skill",
  mcp: "MCP",
  plugin: "插件",
  role: "角色",
  workflow_template: "工作流模板",
};

const CATEGORY_TONES: Record<string, "accent" | "info" | "ok" | "warn" | "neutral"> = {
  skill: "accent",
  mcp: "info",
  plugin: "neutral",
  role: "ok",
  workflow_template: "warn",
};

const ORIGIN_LABELS: Record<string, string> = {
  enterprise_preset: "企业预置",
  builtin: "企业预置",
  user_submitted: "成员分享",
  ai_generated_local: "AI 本地生成",
};

const PIPELINE_STEPS = [
  "submitted",
  "checking",
  "pending_review",
  "approved_publish_pending",
  "published",
];

export function MarketWorkspace({
  activeProject,
  localProject,
  busy,
  setBusy,
  setErrorMsg,
}: MarketWorkspaceProps) {
  const [subTab, setSubTab] = useState<"discover" | "installed" | "mine" | "panels">("discover");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [catalog, setCatalog] = useState<MarketCatalogItemView[]>([]);
  const [installedList, setInstalledList] = useState<InstalledExtensionVersion[]>([]);
  const [bindingsList, setBindingsList] = useState<ProjectExtensionBinding[]>([]);
  const [notice, setNotice] = useState<string | null>(null);

  const [drawerExtId, setDrawerExtId] = useState<string | null>(null);
  const [pendingAuth, setPendingAuth] = useState<{
    extensionId: string;
    version: string;
    outcome: EnableMarketExtensionOutcome;
    approvedDeps: Record<string, boolean>;
  } | null>(null);

  const [mcpCredStatuses, setMcpCredStatuses] = useState<MarketMcpCredentialStatus[]>([]);
  const [mcpSecretDrafts, setMcpSecretDrafts] = useState<Record<string, string>>({});

  // Share & submission modal state
  const [shareModalOpen, setShareModalOpen] = useState(false);
  const [sharePath, setSharePath] = useState("");
  const [shareCategory, setShareCategory] = useState("skill");
  const [shareExtId, setShareExtId] = useState("");
  const [shareName, setShareName] = useState("");
  const [shareDesc, setShareDesc] = useState("");
  const [shareVersion, setShareVersion] = useState("1.0.0");
  const [shareOrigin, setShareOrigin] = useState("user_submitted");
  const [shareScopeType, setShareScopeType] = useState<"org" | "restricted">("org");
  const [shareScopeProjects, setShareScopeProjects] = useState("");
  const [preview, setPreview] = useState<LocalExtensionPreview | null>(null);
  const [mySubmissions, setMySubmissions] = useState<Record<string, unknown>[]>([]);
  const [selectedReport, setSelectedReport] = useState<Record<string, unknown> | null>(null);

  const refreshMarket = useCallback(async () => {
    const [catRes, instRes] = await Promise.all([
      invoke<MarketCatalogItemView[]>("list_market_catalog", {
        category: categoryFilter || null,
        query: searchQuery.trim() || null,
      }),
      invoke<[InstalledExtensionVersion[], ProjectExtensionBinding[]]>(
        "list_installed_market_extensions",
      ),
    ]);
    setCatalog(catRes);
    setInstalledList(instRes[0]);
    setBindingsList(instRes[1]);
  }, [categoryFilter, searchQuery]);

  const refreshSubmissions = useCallback(async () => {
    const subs = await invoke<Record<string, unknown>[]>("list_my_market_submissions");
    setMySubmissions(subs);
  }, []);

  useEffect(() => {
    void refreshMarket().catch((err: unknown) => setErrorMsg(String(err)));
  }, [refreshMarket, localProject.project_id, setErrorMsg]);

  const drawerItem = useMemo(
    () => catalog.find((item) => item.extension_id === drawerExtId) ?? null,
    [catalog, drawerExtId],
  );

  const loadMcpCredentials = useCallback(
    async (extId: string) => {
      try {
        const list = await invoke<MarketMcpCredentialStatus[]>(
          "list_market_mcp_credential_statuses",
          { extensionId: extId },
        );
        setMcpCredStatuses(list);
      } catch (err) {
        setErrorMsg(String(err));
      }
    },
    [setErrorMsg],
  );

  useEffect(() => {
    if (drawerItem && drawerItem.category === "mcp" && drawerItem.versions[0]?.installed) {
      void loadMcpCredentials(drawerItem.extension_id);
    } else {
      setMcpCredStatuses([]);
    }
  }, [drawerItem, loadMcpCredentials]);

  async function handleSyncRevocations() {
    setErrorMsg(null);
    setBusy(true);
    try {
      const res = await invoke<MarketRevocationSyncOutcome>("sync_market_revocations");
      setNotice(
        `已同步撤销事件（处理 ${res.events_processed} 条，撤销版本 ${res.revoked_version_ids.length} 个，缩权 ${res.scope_revoked_version_ids.length} 个）`,
      );
      await refreshMarket();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleInstall(extId: string, version: string) {
    setErrorMsg(null);
    setBusy(true);
    try {
      const inst = await invoke<InstalledExtensionVersion>("install_market_extension", {
        request: {
          extension_id: extId,
          version,
          install_dependencies: true,
        },
      });
      setNotice(`已校验并安装 ${inst.name} v${inst.version}`);
      await refreshMarket();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleEnable(
    extId: string,
    version: string,
    grantPermissions: boolean,
    ackIncrease: boolean,
    authorizedDeps: AuthorizedDependencyGrant[] = [],
  ) {
    setErrorMsg(null);
    setBusy(true);
    try {
      const res = await invoke<EnableMarketExtensionOutcome>("enable_market_extension", {
        request: {
          extension_id: extId,
          version,
          grant_permissions: grantPermissions,
          ack_permission_increase: ackIncrease,
          enable_dependencies: true,
          authorized_dependencies: authorizedDeps,
        },
      });
      if (res.status === "requires_authorization" || res.status === "requires_reauthorization") {
        const initApproved: Record<string, boolean> = {};
        for (const dep of res.pending_dependencies ?? []) {
          initApproved[`${dep.extension_id}@${dep.version}`] = false;
        }
        setPendingAuth({
          extensionId: extId,
          version,
          outcome: res,
          approvedDeps: initApproved,
        });
      } else if (res.status === "blocked") {
        setErrorMsg(res.message);
      } else {
        setPendingAuth(null);
        setNotice(`${res.message} ${res.boundary_note}`);
      }
      await refreshMarket();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRollback(extId: string) {
    setErrorMsg(null);
    setBusy(true);
    try {
      const restored = await invoke<ProjectExtensionBinding>("rollback_market_extension", {
        extensionId: extId,
      });
      setNotice(`已回退至版本 v${restored.active_version}`);
      await refreshMarket();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleDisable(extId: string) {
    setErrorMsg(null);
    setBusy(true);
    try {
      const updated = await invoke<ProjectExtensionBinding>("disable_market_extension", {
        extensionId: extId,
      });
      setNotice(`已在本项目禁用扩展（v${updated.active_version}）`);
      await refreshMarket();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleUninstall(extId: string) {
    setErrorMsg(null);
    setBusy(true);
    try {
      const msg = await invoke<string>("uninstall_market_extension", { extensionId: extId });
      setNotice(msg);
      setPendingAuth(null);
      await refreshMarket();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveMcpCred(extId: string, slotName: string) {
    const secret = (mcpSecretDrafts[slotName] ?? "").trim();
    if (!secret) return;
    setErrorMsg(null);
    setBusy(true);
    setMcpSecretDrafts((prev) => ({ ...prev, [slotName]: "" }));
    try {
      const st = await invoke<MarketMcpCredentialStatus>("set_market_mcp_credential", {
        extensionId: extId,
        slotName,
        secret,
      });
      setNotice(`已保存个人凭据 ${slotName} 至系统凭据库（${st.storage_backend}）`);
      await loadMcpCredentials(extId);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteMcpCred(extId: string, slotName: string) {
    setErrorMsg(null);
    setBusy(true);
    try {
      await invoke<boolean>("delete_market_mcp_credential", {
        extensionId: extId,
        slotName,
      });
      setNotice(`已从系统凭据库移除 ${slotName}`);
      await loadMcpCredentials(extId);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handlePreviewUpload() {
    setErrorMsg(null);
    setBusy(true);
    try {
      const targetScope =
        shareScopeType === "org"
          ? { scope_type: "org", project_ids: [], account_ids: [] }
          : {
              scope_type: "restricted",
              project_ids: shareScopeProjects
                .split(",")
                .map((s) => s.trim())
                .filter(Boolean),
              account_ids: [],
            };
      const prev = await invoke<LocalExtensionPreview>("inspect_local_extension_for_upload", {
        request: {
          source_path: sharePath.trim(),
          category: shareCategory,
          extension_id: shareExtId.trim() || null,
          name: shareName.trim() || shareCategory,
          description: shareDesc.trim(),
          version: shareVersion.trim() || "1.0.0",
          origin: shareOrigin,
          target_scope: targetScope,
          sanitize_secrets_and_memory: true,
        },
      });
      setPreview(prev);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSubmitUpload() {
    if (!preview) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const res = await invoke<SubmitMarketExtensionResult>("submit_market_extension", {
        request: {
          preview,
          existing_extension_id: shareExtId.trim() || null,
          finalize_immediately: true,
        },
      });
      setNotice(`已提交审核（状态：${res.status}），可在「我的分享」查看进度。`);
      setPreview(null);
      setShareModalOpen(false);
      await refreshSubmissions();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  const displayedCatalog = useMemo(() => {
    if (subTab === "installed") {
      return catalog.filter(
        (item) => item.versions.some((v) => v.installed) || item.project_binding !== null,
      );
    }
    return catalog;
  }, [catalog, subTab]);

  function renderExtensionDrawer(item: MarketCatalogItemView) {
    const ver = item.versions[0];
    const binding = item.project_binding;
    const isRevoked =
      ver?.local_status === "revoked" || ver?.local_status === "scope_revoked";
    const stepIndex = !ver?.installed
      ? 0
      : !binding?.enabled
        ? 1
        : binding.active_version !== ver.version
          ? 2
          : 3;
    const installedRecord = installedList.find(
      (i) => i.extension_id === item.extension_id && i.version === ver?.version,
    );

    return (
      <Drawer
        open
        onClose={() => {
          setDrawerExtId(null);
          setPendingAuth(null);
        }}
        title={item.name}
        footer={
          <>
            {(ver?.installed || binding) && (
              <Button
                variant="ghost"
                size="sm"
                disabled={busy}
                onClick={() => void handleUninstall(item.extension_id)}
              >
                卸载
              </Button>
            )}
            {binding?.enabled && (
              <Button size="sm" disabled={busy} onClick={() => void handleDisable(item.extension_id)}>
                禁用
              </Button>
            )}
            {binding?.previous_version && (
              <Button
                size="sm"
                disabled={busy}
                onClick={() => void handleRollback(item.extension_id)}
              >
                回退至 v{binding.previous_version.version}
              </Button>
            )}
            <span className="grow" />
            {ver && !ver.installed ? (
              <Button
                variant="primary"
                disabled={busy || !ver.compatibility_check.compatible || isRevoked}
                onClick={() => void handleInstall(item.extension_id, ver.version)}
              >
                {ver.dependencies.length > 0
                  ? `安装（含 ${ver.dependencies.length} 个依赖）`
                  : `安装 v${ver.version}`}
              </Button>
            ) : ver && (!binding || !binding.enabled || binding.active_version !== ver.version) ? (
              <Button
                variant="primary"
                disabled={busy || !ver.compatibility_check.compatible || isRevoked}
                onClick={() => void handleEnable(item.extension_id, ver.version, false, false)}
              >
                {binding
                  ? `更新并授权至 ${activeProject?.name ?? localProject.name}`
                  : `启用并授权到 ${activeProject?.name ?? localProject.name}`}
              </Button>
            ) : (
              <Pill tone="ok">
                <Icon name="check" size="sm" />
                本项目可用
              </Pill>
            )}
          </>
        }
      >
        <div className="col" style={{ gap: 14 }}>
          <div className="row" style={{ flexWrap: "wrap" }}>
            <Pill tone={CATEGORY_TONES[item.category] ?? "neutral"}>
              {CATEGORY_LABELS[item.category] ?? item.category}
            </Pill>
            <span className="mono faint">v{ver?.version ?? item.latest_version}</span>
            <span className="faint">· {ORIGIN_LABELS[item.origin] ?? item.origin}</span>
          </div>

          <p style={{ margin: 0 }}>{item.description}</p>

          {isRevoked && (
            <Notice tone="bad">
              该扩展版本已被安全撤销或下架，不能新安装或继续启用。
            </Notice>
          )}

          {ver && !ver.compatibility_check.compatible && (
            <Notice tone="warn">
              <b>当前环境不兼容：</b>
              {ver.compatibility_check.reasons.join("；")}
            </Notice>
          )}

          {installedRecord && installedRecord.permissions.requested_capabilities.length > 0 && (
            <div>
              <div className="small faint" style={{ marginBottom: 4 }}>
                {item.category === "role"
                  ? "申请的能力（安装不授予，以项目授权为准）"
                  : "需要的权限"}
              </div>
              <div className="row" style={{ flexWrap: "wrap", gap: 5 }}>
                {installedRecord.permissions.requested_capabilities.map((p) => (
                  <Tag key={p}>{p}</Tag>
                ))}
              </div>
            </div>
          )}

          {ver && ver.dependencies.length > 0 && (
            <div>
              <div className="small faint" style={{ marginBottom: 4 }}>
                依赖（锁定版本）
              </div>
              <ul className="list-plain small mono" style={{ margin: 0 }}>
                {ver.dependencies.map((d) => (
                  <li key={`${d.extension_id}@${d.version}`}>
                    {d.extension_id}@{d.version}
                  </li>
                ))}
              </ul>
            </div>
          )}

          <Stepper steps={["安装", "启用", `授权到 ${activeProject?.name ?? localProject.name}`]} currentIndex={stepIndex} />

          {pendingAuth && pendingAuth.extensionId === item.extension_id && (
            <div className="card attn">
              <div className="card-h">
                <Icon name="shield" size="sm" />
                <span>
                  {pendingAuth.outcome.status === "requires_reauthorization"
                    ? "权限增加，请重新授权"
                    : "首次启用权限确认"}
                </span>
              </div>
              <div className="card-b col" style={{ gap: 8 }}>
                <div className="small">{pendingAuth.outcome.message}</div>
                <div className="faint small">
                  网络：{pendingAuth.outcome.permissions.network} · 写文件：
                  {pendingAuth.outcome.permissions.file_write} · Shell：
                  {pendingAuth.outcome.permissions.shell}
                </div>
                {pendingAuth.outcome.added_permissions.length > 0 && (
                  <div className="row" style={{ flexWrap: "wrap", gap: 4 }}>
                    {pendingAuth.outcome.added_permissions.map((p) => (
                      <Tag key={p}>{p}</Tag>
                    ))}
                  </div>
                )}
                {(pendingAuth.outcome.pending_dependencies ?? []).map((dep) => {
                  const depKey = `${dep.extension_id}@${dep.version}`;
                  return (
                    <label key={depKey} className="checkbox-row small">
                      <input
                        type="checkbox"
                        checked={Boolean(pendingAuth.approvedDeps[depKey])}
                        onChange={(e) => {
                          const checked = e.target.checked;
                          setPendingAuth((prev) =>
                            prev
                              ? {
                                  ...prev,
                                  approvedDeps: { ...prev.approvedDeps, [depKey]: checked },
                                }
                              : prev,
                          );
                        }}
                      />
                      <span>
                        授权依赖 {dep.name}（v{dep.version}）
                      </span>
                    </label>
                  );
                })}
                <div className="faint small">{pendingAuth.outcome.boundary_note}</div>
              </div>
              <div className="card-f">
                <span className="grow" />
                <Button size="sm" onClick={() => setPendingAuth(null)}>
                  取消
                </Button>
                <Button
                  size="sm"
                  variant="primary"
                  disabled={
                    busy ||
                    (pendingAuth.outcome.pending_dependencies ?? []).some(
                      (dep) => !pendingAuth.approvedDeps[`${dep.extension_id}@${dep.version}`],
                    )
                  }
                  onClick={() => {
                    const grants: AuthorizedDependencyGrant[] = (
                      pendingAuth.outcome.pending_dependencies ?? []
                    )
                      .filter((dep) => pendingAuth.approvedDeps[`${dep.extension_id}@${dep.version}`])
                      .map((dep) => ({
                        extension_id: dep.extension_id,
                        version: dep.version,
                        grant_permissions: !dep.requires_reauthorization,
                        ack_permission_increase: dep.requires_reauthorization,
                      }));
                    void handleEnable(
                      pendingAuth.extensionId,
                      pendingAuth.version,
                      true,
                      true,
                      grants,
                    );
                  }}
                >
                  确认授权并启用
                </Button>
              </div>
            </div>
          )}

          {item.category === "mcp" && ver?.installed && (
            <Section
              title="个人远程凭据"
              description="保存在系统凭据库，不写入工作区与配置文件。"
            >
              {mcpCredStatuses.length === 0 ? (
                <div className="faint small">该 MCP 扩展无需额外个人凭据。</div>
              ) : (
                <div className="col" style={{ gap: 8 }}>
                  {mcpCredStatuses.map((s) => (
                    <div key={s.slot_name} className="col" style={{ gap: 6 }}>
                      <div className="row small">
                        <b className="mono grow">{s.slot_name}</b>
                        <Pill tone={s.configured ? "ok" : "neutral"}>
                          {s.configured ? "已配置" : "未配置"}
                        </Pill>
                      </div>
                      <div className="row">
                        <Input
                          type="password"
                          autoComplete="off"
                          placeholder={s.purpose || "输入个人凭据（保存即清）"}
                          value={mcpSecretDrafts[s.slot_name] ?? ""}
                          onChange={(e) =>
                            setMcpSecretDrafts((p) => ({ ...p, [s.slot_name]: e.target.value }))
                          }
                        />
                        <Button
                          size="sm"
                          variant="primary"
                          disabled={busy || !(mcpSecretDrafts[s.slot_name] ?? "").trim()}
                          onClick={() => void handleSaveMcpCred(item.extension_id, s.slot_name)}
                        >
                          保存
                        </Button>
                        {s.configured && (
                          <Button
                            size="sm"
                            variant="danger"
                            disabled={busy}
                            onClick={() => void handleDeleteMcpCred(item.extension_id, s.slot_name)}
                          >
                            删除
                          </Button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </Section>
          )}

          <div className="faint small">
            已校验内容哈希与依赖锁；依赖被安全撤销时，引用它的角色与模板同步停用。
          </div>
        </div>
      </Drawer>
    );
  }

  return (
    <div className="col" style={{ gap: 0 }}>
      <div className="page-h">
        <div className="grow">
          <h1>扩展市场</h1>
          <p>
            企业内部的角色、工作流模板、Skill、MCP 与插件。安装不授予权限，实际能力始终以项目授权为准。
          </p>
        </div>
        <Button size="sm" disabled={busy} onClick={() => void handleSyncRevocations()}>
          <Icon name="refresh" size="sm" />
          同步撤销事件
        </Button>
      </div>

      {notice && (
        <div style={{ marginBottom: 12 }}>
          <Notice tone="ok">
            <div className="row">
              <span className="grow">{notice}</span>
              <Button size="sm" variant="ghost" onClick={() => setNotice(null)}>
                关闭
              </Button>
            </div>
          </Notice>
        </div>
      )}

      <div style={{ marginBottom: 14 }}>
        <SegmentedControl
          value={subTab}
          onChange={(v) => {
            setSubTab(v);
            if (v === "mine") void refreshSubmissions();
          }}
          options={[
            { value: "discover", label: "发现" },
            {
              value: "installed",
              label: `已安装 (${installedList.length || bindingsList.length})`,
            },
            { value: "mine", label: "我的分享" },
            { value: "panels", label: "插件面板" },
          ]}
        />
      </div>

      {(subTab === "discover" || subTab === "installed") && (
        <>
          <div className="row" style={{ flexWrap: "wrap", marginBottom: 14, gap: 10 }}>
            <SegmentedControl
              value={categoryFilter}
              onChange={setCategoryFilter}
              options={CATEGORY_OPTIONS}
            />
            <div className="grow" />
            <Input
              style={{ width: 220, height: 28 }}
              placeholder="搜索扩展名称或说明"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            <Button size="sm" disabled={busy} onClick={() => void refreshMarket()}>
              刷新
            </Button>
          </div>

          {displayedCatalog.length === 0 ? (
            <Notice>
              {subTab === "installed"
                ? "当前项目还没有已安装的扩展，可在「发现」中浏览并安装。"
                : "没有匹配的扩展。"}
            </Notice>
          ) : (
            <div className="grid3">
              {displayedCatalog.map((item) => {
                const ver = item.versions[0];
                const binding = item.project_binding;
                const isRevoked =
                  ver?.local_status === "revoked" || ver?.local_status === "scope_revoked";
                return (
                  <button
                    key={item.extension_id}
                    type="button"
                    className="tile"
                    onClick={() => setDrawerExtId(item.extension_id)}
                  >
                    <div className="row" style={{ width: "100%" }}>
                      <Pill tone={CATEGORY_TONES[item.category] ?? "neutral"}>
                        {CATEGORY_LABELS[item.category] ?? item.category}
                      </Pill>
                      <span className="grow" />
                      {isRevoked ? (
                        <Pill tone="bad">已撤销</Pill>
                      ) : binding?.enabled ? (
                        <Pill tone="ok">可用</Pill>
                      ) : ver?.installed ? (
                        <Pill>已安装</Pill>
                      ) : null}
                    </div>
                    <h3>{item.name}</h3>
                    <div className="muted small" style={{ flex: 1 }}>
                      {item.description}
                    </div>
                    <div className="row faint small" style={{ width: "100%" }}>
                      <span>{ORIGIN_LABELS[item.origin] ?? item.origin}</span>
                      <span>·</span>
                      <span className="mono">v{item.latest_version}</span>
                      <span className="grow" />
                      {ver && !ver.compatibility_check.compatible && (
                        <Pill tone="warn">不兼容</Pill>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </>
      )}

      {subTab === "mine" && (
        <div className="col" style={{ gap: 12 }}>
          <div className="row">
            <span className="muted grow">
              你上传的角色和扩展需要独立审核员批准后才会进入市场。上传不会自动公开或执行。
            </span>
            <Button variant="primary" onClick={() => setShareModalOpen(true)}>
              <Icon name="share" size="sm" />
              分享
            </Button>
          </div>

          {mySubmissions.length === 0 ? (
            <div className="faint">你还没有分享过扩展或角色。</div>
          ) : (
            mySubmissions.map((s) => {
              const sid = String(s.submission_id ?? "");
              const state = String(s.status ?? "submitted");
              const curIdx = PIPELINE_STEPS.indexOf(state);
              return (
                <Section
                  key={sid}
                  title={
                    <div className="row">
                      <span>{String(s.name ?? s.extension_id ?? sid)}</span>
                      <span className="mono faint small">v{String(s.version ?? "1.0.0")}</span>
                    </div>
                  }
                  actions={
                    <div className="row">
                      <Button
                        size="sm"
                        onClick={async () => {
                          const rep = await invoke<Record<string, unknown>>(
                            "get_my_submission_check_report",
                            { submissionId: sid },
                          );
                          setSelectedReport(rep);
                        }}
                      >
                        静态报告
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={async () => {
                          await invoke("withdraw_my_market_submission", {
                            submissionId: sid,
                            concurrencyVersion: null,
                          });
                          await refreshSubmissions();
                        }}
                      >
                        撤回
                      </Button>
                    </div>
                  }
                >
                  <div className="pipeline">
                    {state === "check_failed" ? (
                      <>
                        <span className="done">submitted</span>
                        <i>›</i>
                        <span className="bad">check_failed</span>
                      </>
                    ) : state === "request_changes" ? (
                      <>
                        <span className="done">pending_review</span>
                        <i>›</i>
                        <span className="warn">request_changes</span>
                      </>
                    ) : (
                      PIPELINE_STEPS.map((step, i) => (
                        <span key={step} style={{ display: "contents" }}>
                          {i > 0 && <i>›</i>}
                          <span
                            className={
                              curIdx > i ? "done" : curIdx === i ? "cur" : undefined
                            }
                          >
                            {step}
                          </span>
                        </span>
                      ))
                    )}
                  </div>
                </Section>
              );
            })
          )}
        </div>
      )}

      {subTab === "panels" && (
        <PluginPanelHost busy={busy} setBusy={setBusy} setErrorMsg={setErrorMsg} />
      )}

      {drawerItem && renderExtensionDrawer(drawerItem)}

      {/* Share Modal */}
      <Modal
        open={shareModalOpen}
        onClose={() => {
          setShareModalOpen(false);
          setPreview(null);
        }}
        title="分享到市场"
        footer={
          <>
            <span className="grow" />
            <Button
              onClick={() => {
                setShareModalOpen(false);
                setPreview(null);
              }}
            >
              取消
            </Button>
            {!preview ? (
              <Button
                variant="primary"
                loading={busy}
                disabled={busy || !sharePath.trim()}
                onClick={() => void handlePreviewUpload()}
              >
                下一步：脱敏预览
              </Button>
            ) : (
              <Button
                variant="primary"
                loading={busy}
                disabled={busy || preview.blocking_issues.length > 0}
                onClick={() => void handleSubmitUpload()}
              >
                提交审核
              </Button>
            )}
          </>
        }
      >
        {!preview ? (
          <div className="col" style={{ gap: 12 }}>
            <div className="faint small">
              选择要分享的本地扩展或角色目录，不会扫描或上传你的其他配置。
            </div>
            <Field label="本地扩展文件或目录路径">
              <Input
                placeholder="例如 ~/RJWork/my-skill"
                value={sharePath}
                onChange={(e) => setSharePath(e.target.value)}
              />
            </Field>
            <div className="grid2">
              <Field label="类别">
                <Select value={shareCategory} onChange={(e) => setShareCategory(e.target.value)}>
                  <option value="skill">Skill</option>
                  <option value="mcp">MCP</option>
                  <option value="plugin">插件</option>
                  <option value="role">角色</option>
                  <option value="workflow_template">工作流模板</option>
                </Select>
              </Field>
              <Field label="来源">
                <Select value={shareOrigin} onChange={(e) => setShareOrigin(e.target.value)}>
                  <option value="user_submitted">成员编写</option>
                  <option value="ai_generated_local">AI 本地生成</option>
                </Select>
              </Field>
            </div>
            <div className="grid2">
              <Field label="显示名称">
                <Input
                  placeholder="显示名称"
                  value={shareName}
                  onChange={(e) => setShareName(e.target.value)}
                />
              </Field>
              <Field label="版本号">
                <Input
                  placeholder="1.0.0"
                  value={shareVersion}
                  onChange={(e) => setShareVersion(e.target.value)}
                />
              </Field>
            </div>
            <Field label="说明">
              <Input
                placeholder="简要说明用途与适用范围"
                value={shareDesc}
                onChange={(e) => setShareDesc(e.target.value)}
              />
            </Field>
            <div className="grid2">
              <Field label="可见范围">
                <Select
                  value={shareScopeType}
                  onChange={(e) => setShareScopeType(e.target.value as "org" | "restricted")}
                >
                  <option value="org">全企业可见</option>
                  <option value="restricted">仅指定项目</option>
                </Select>
              </Field>
              <Field label="已有扩展标识（续发新版本时填写，可选）">
                <Input
                  placeholder="留空表示新建"
                  value={shareExtId}
                  onChange={(e) => setShareExtId(e.target.value)}
                />
              </Field>
            </div>
            {shareScopeType === "restricted" && (
              <Field label="指定项目（逗号分隔）">
                <Input
                  value={shareScopeProjects}
                  onChange={(e) => setShareScopeProjects(e.target.value)}
                />
              </Field>
            )}
          </div>
        ) : (
          <div className="col" style={{ gap: 12 }}>
            <div className="small faint">将要上传的内容</div>
            <pre className="tooldetail" style={{ margin: 0 }}>
              {preview.files.join("\n")}
            </pre>
            <div className="col small" style={{ gap: 4 }}>
              <div className="row">
                <Icon name="check" size="sm" />
                <span>凭据字段只保留名称，不含值</span>
              </div>
              <div className="row">
                <Icon name="check" size="sm" />
                <span>不含机器绝对路径与任务材料</span>
              </div>
            </div>
            {preview.sanitized_warnings.length > 0 && (
              <Notice tone="warn">{preview.sanitized_warnings.join("；")}</Notice>
            )}
            {preview.blocking_issues.length > 0 && (
              <Notice tone="bad">{preview.blocking_issues.join("；")}</Notice>
            )}
          </div>
        )}
      </Modal>

      {/* Static Check Report Modal */}
      <Modal
        open={Boolean(selectedReport)}
        onClose={() => setSelectedReport(null)}
        title="静态检查报告"
        footer={
          <>
            <span className="grow" />
            <Button onClick={() => setSelectedReport(null)}>关闭</Button>
          </>
        }
      >
        {selectedReport && (
          <pre className="tooldetail" style={{ margin: 0 }}>
            {JSON.stringify(selectedReport, null, 2)}
          </pre>
        )}
      </Modal>
    </div>
  );
}
