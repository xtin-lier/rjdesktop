import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useState } from "react";
import { PluginPanelHost } from "./PluginPanelHost";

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

const CATEGORY_OPTIONS: { id: string; label: string }[] = [
  { id: "", label: "全部类别" },
  { id: "skill", label: "Skill" },
  { id: "mcp", label: "MCP" },
  { id: "plugin", label: "插件" },
  { id: "role", label: "角色" },
  { id: "workflow_template", label: "工作流模板" },
];

export function MarketWorkspace({
  activeProject,
  localProject,
  busy,
  setBusy,
  setErrorMsg,
}: MarketWorkspaceProps) {
  const [subTab, setSubTab] = useState<"catalog" | "share" | "panels">("catalog");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [catalog, setCatalog] = useState<MarketCatalogItemView[]>([]);
  const [installedList, setInstalledList] = useState<InstalledExtensionVersion[]>([]);
  const [bindingsList, setBindingsList] = useState<ProjectExtensionBinding[]>([]);
  const [notice, setNotice] = useState<string | null>(null);

  const [pendingAuth, setPendingAuth] = useState<{
    extensionId: string;
    version: string;
    outcome: EnableMarketExtensionOutcome;
    approvedDeps: Record<string, boolean>;
  } | null>(null);

  const [selectedMcpCredExt, setSelectedMcpCredExt] = useState<string | null>(null);
  const [mcpCredStatuses, setMcpCredStatuses] = useState<MarketMcpCredentialStatus[]>([]);
  const [mcpSecretDrafts, setMcpSecretDrafts] = useState<Record<string, string>>({});

  // Share & submission state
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

  async function handleSyncRevocations() {
    setErrorMsg(null);
    setBusy(true);
    try {
      const res = await invoke<MarketRevocationSyncOutcome>("sync_market_revocations");
      setNotice(
        `已同步撤销事件流（游标 ${res.cursor}，全量重对：${res.full_resync_required ? "是" : "否"}，撤销版本 ${res.revoked_version_ids.length}，缩权版本 ${res.scope_revoked_version_ids.length}，停止 Run ${res.stop_run_ids.length}）。`,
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
      setNotice(`已校验并安装 ${inst.extension_id}@${inst.version} 至 ${inst.install_dir}`);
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
      setNotice(`已将 ${extId} 回退至先前仍获准版本 ${restored.active_version}`);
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
      setNotice(`已在本项目禁用扩展 ${updated.extension_id}@${updated.active_version}`);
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
      await refreshMarket();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function openMcpCredentials(extId: string) {
    setErrorMsg(null);
    try {
      const list = await invoke<MarketMcpCredentialStatus[]>(
        "list_market_mcp_credential_statuses",
        { extensionId: extId },
      );
      setSelectedMcpCredExt(extId);
      setMcpCredStatuses(list);
    } catch (err) {
      setErrorMsg(String(err));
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
      setNotice(
        `已保存个人 MCP 凭据 ${slotName} 至 OS 凭据库（${st.storage_backend}），仅由 ToolBroker 注入。`,
      );
      await openMcpCredentials(extId);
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
      setNotice(`已从 OS 凭据库删除 ${slotName}`);
      await openMcpCredentials(extId);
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
      setNotice(`本地预检完成：${prev.files.length} 个文件，SHA-256 ${prev.content_sha256.slice(0, 16)}...`);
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
      setNotice(`已提交至市场审核队列：${res.submission_id}（状态：${res.status}）`);
      setPreview(null);
      await refreshSubmissions();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="content-card">
      <div className="market-header">
        <div>
          <h2>扩展市场与我的分享</h2>
          <p className="muted">
            当前项目：<code>{localProject.project_id}</code> · 外网访问：
            <code>{activeProject?.external_network_enabled ? "已开启" : "已关闭"}</code> ·
            全局安装不等于项目自动启用；批准不自动授予运行能力。
          </p>
        </div>
        <div className="inline-row" style={{ marginTop: 0 }}>
          <button
            type="button"
            className={`tab-btn ${subTab === "catalog" ? "active" : ""}`}
            onClick={() => setSubTab("catalog")}
          >
            扩展市场 ({catalog.length})
          </button>
          <button
            type="button"
            className={`tab-btn ${subTab === "share" ? "active" : ""}`}
            onClick={() => {
              setSubTab("share");
              void refreshSubmissions();
            }}
          >
            我的扩展 / 上传分享
          </button>
          <button
            type="button"
            className={`tab-btn ${subTab === "panels" ? "active" : ""}`}
            onClick={() => setSubTab("panels")}
          >
            插件面板
          </button>
          <button
            type="button"
            className="btn-inline"
            onClick={() => void handleSyncRevocations()}
            disabled={busy}
          >
            同步撤销与租约事件
          </button>
        </div>
      </div>

      {notice && <div className="info-box">{notice}</div>}

      {pendingAuth && (
        <div className="warn-banner" style={{ marginTop: 10 }}>
          <div>
            <strong>
              {pendingAuth.outcome.status === "requires_reauthorization"
                ? "扩展权限增加，请重新授权"
                : "首次启用权限确认"}
              ：{pendingAuth.extensionId}@{pendingAuth.version}
            </strong>
          </div>
          <div>{pendingAuth.outcome.message}</div>
          <div className="muted">
            主扩展权限 — 网络：{pendingAuth.outcome.permissions.network} · 写文件：
            {pendingAuth.outcome.permissions.file_write} · Shell：
            {pendingAuth.outcome.permissions.shell} · 浏览器：
            {pendingAuth.outcome.permissions.browser ? "是" : "否"} · Computer Use：
            {pendingAuth.outcome.permissions.computer_use ? "是" : "否"}
          </div>
          {pendingAuth.outcome.added_permissions.length > 0 && (
            <div>
              主扩展新增/申请权限：<code>{pendingAuth.outcome.added_permissions.join(", ")}</code>
            </div>
          )}
          {(pendingAuth.outcome.pending_dependencies ?? []).length > 0 && (
            <div style={{ marginTop: 8, paddingTop: 6, borderTop: "1px dashed #d1d5db" }}>
              <div>
                <strong>待同步启用/升级的依赖扩展（须逐项核对并单独勾选授权）：</strong>
              </div>
              {pendingAuth.outcome.pending_dependencies.map((dep) => {
                const depKey = `${dep.extension_id}@${dep.version}`;
                const checked = Boolean(pendingAuth.approvedDeps[depKey]);
                return (
                  <label
                    key={depKey}
                    style={{ display: "block", marginTop: 6, cursor: "pointer" }}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={(e) => {
                        const isChecked = e.target.checked;
                        setPendingAuth((prev) =>
                          prev
                            ? {
                                ...prev,
                                approvedDeps: {
                                  ...prev.approvedDeps,
                                  [depKey]: isChecked,
                                },
                              }
                            : prev,
                        );
                      }}
                    />{" "}
                    <strong>
                      {dep.name} (<code>{depKey}</code>)
                    </strong>{" "}
                    [{dep.requires_reauthorization ? "升级权限重授权" : "首次依赖授权"}] — 网络：
                    {dep.permissions.network} · 写文件：{dep.permissions.file_write} · Shell：
                    {dep.permissions.shell} · 浏览器：{dep.permissions.browser ? "是" : "否"} ·
                    Computer Use：{dep.permissions.computer_use ? "是" : "否"}
                    {dep.added_permissions.length > 0 && (
                      <span>
                        {" "}
                        · 申请/新增权限：<code>{dep.added_permissions.join(", ")}</code>
                      </span>
                    )}
                  </label>
                );
              })}
            </div>
          )}
          <div className="warn-text">{pendingAuth.outcome.boundary_note}</div>
          <div className="inline-row">
            <button
              type="button"
              className="primary-btn"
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
              disabled={
                busy ||
                (pendingAuth.outcome.pending_dependencies ?? []).some(
                  (dep) => !pendingAuth.approvedDeps[`${dep.extension_id}@${dep.version}`],
                )
              }
            >
              确认授权并启用
            </button>
            <button
              type="button"
              className="btn-inline"
              onClick={() => setPendingAuth(null)}
            >
              取消
            </button>
          </div>
        </div>
      )}

      {selectedMcpCredExt && (
        <div className="info-box" style={{ marginTop: 10 }}>
          <div className="market-header">
            <strong>
              个人远程 MCP 凭据（OS 凭据库）：<code>{selectedMcpCredExt}</code>
            </strong>
            <button
              type="button"
              className="btn-inline"
              onClick={() => setSelectedMcpCredExt(null)}
            >
              关闭
            </button>
          </div>
          <p className="muted">
            凭据仅写入 OS Keychain / Credential Manager 并由 ToolBroker 注入后端，不写入 CLI 配置、不暴露模型。
          </p>
          {mcpCredStatuses.length === 0 ? (
            <div className="muted">该 MCP 扩展未声明凭据槽位。</div>
          ) : (
            mcpCredStatuses.map((s) => (
              <div key={s.slot_name} className="inline-row">
                <span>
                  <code>{s.slot_name}</code> ({s.purpose || "凭据"}) ·{" "}
                  {s.configured ? `已配置 (${s.storage_backend})` : "未配置"}
                </span>
                <input
                  type="password"
                  autoComplete="off"
                  placeholder="输入个人凭据（保存即清）"
                  value={mcpSecretDrafts[s.slot_name] ?? ""}
                  onChange={(e) =>
                    setMcpSecretDrafts((p) => ({ ...p, [s.slot_name]: e.target.value }))
                  }
                />
                <button
                  type="button"
                  className="primary-btn"
                  onClick={() => void handleSaveMcpCred(selectedMcpCredExt, s.slot_name)}
                  disabled={busy || !(mcpSecretDrafts[s.slot_name] ?? "").trim()}
                >
                  保存凭据
                </button>
                {s.configured && (
                  <button
                    type="button"
                    className="logout-btn"
                    onClick={() => void handleDeleteMcpCred(selectedMcpCredExt, s.slot_name)}
                    disabled={busy}
                  >
                    删除
                  </button>
                )}
              </div>
            ))
          )}
        </div>
      )}

      {subTab === "catalog" && (
        <>
          <div className="inline-row">
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
            >
              {CATEGORY_OPTIONS.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.label}
                </option>
              ))}
            </select>
            <input
              type="text"
              placeholder="搜索扩展名称、标签或 ID"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            <button
              type="button"
              className="primary-btn"
              onClick={() => void refreshMarket()}
              disabled={busy}
            >
              刷新目录
            </button>
          </div>

          <div className="market-grid">
            {catalog.map((item) => {
              const ver = item.versions[0];
              const binding = item.project_binding;
              const isRevoked = ver?.local_status === "revoked" || ver?.local_status === "scope_revoked";
              return (
                <div key={item.extension_id} className="market-card">
                  <div className="market-card-head">
                    <strong>{item.name}</strong>
                    <span className="pill-tag">{item.category}</span>
                  </div>
                  <div className="muted" style={{ fontSize: 12 }}>
                    <code>{item.extension_id}</code> · 最新 {item.latest_version} · 来源：{item.origin}
                  </div>
                  <p style={{ fontSize: 13 }}>{item.description}</p>
                  {ver && (
                    <div className="muted" style={{ fontSize: 12 }}>
                      平台：{ver.compatibility_check.platform_ok ? "✓" : "✗"} · CLI：
                      {ver.compatibility_check.cli_ok ? "✓" : "✗"} · 模型：
                      {ver.compatibility_check.model_ok ? "✓" : "✗"}
                      {!ver.compatibility_check.compatible && (
                        <div className="warn-text">
                          {ver.compatibility_check.reasons.join("；")}
                        </div>
                      )}
                      {ver.dependencies.length > 0 && (
                        <div>
                          依赖：
                          {ver.dependencies.map((d) => `${d.extension_id}@${d.version}`).join(", ")}
                        </div>
                      )}
                    </div>
                  )}

                  <div className="inline-row">
                    {ver && !ver.installed && (
                      <button
                        type="button"
                        className="primary-btn"
                        disabled={busy || !ver.compatibility_check.compatible || isRevoked}
                        onClick={() => void handleInstall(item.extension_id, ver.version)}
                      >
                        安装 {ver.version}
                      </button>
                    )}
                    {ver && ver.installed && (!binding || !binding.enabled || binding.active_version !== ver.version) && (
                      <button
                        type="button"
                        className="primary-btn"
                        disabled={busy || !ver.compatibility_check.compatible || isRevoked}
                        onClick={() => void handleEnable(item.extension_id, ver.version, false, false)}
                      >
                        {binding ? `更新至 ${ver.version}` : "启用并授权"}
                      </button>
                    )}
                    {binding?.enabled && (
                      <span className="pill-ok">已启用 {binding.active_version}</span>
                    )}
                    {binding?.previous_version && (
                      <button
                        type="button"
                        className="btn-inline"
                        disabled={busy}
                        onClick={() => void handleRollback(item.extension_id)}
                      >
                        回退至 {binding.previous_version.version}
                      </button>
                    )}
                    {item.category === "mcp" && ver?.installed && (
                      <button
                        type="button"
                        className="btn-inline"
                        onClick={() => void openMcpCredentials(item.extension_id)}
                      >
                        凭据配置
                      </button>
                    )}
                    {binding?.enabled && (
                      <button
                        type="button"
                        className="btn-inline"
                        disabled={busy}
                        onClick={() => void handleDisable(item.extension_id)}
                      >
                        禁用
                      </button>
                    )}
                    {binding && (
                      <button
                        type="button"
                        className="logout-btn"
                        disabled={busy}
                        onClick={() => void handleUninstall(item.extension_id)}
                      >
                        卸载
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>

          <div className="info-box" style={{ marginTop: 12 }}>
            <strong>本地已安装与项目绑定摘要</strong>
            <div>
              本地内容寻址包：{installedList.length} 个 · 当前项目启用绑定：
              {bindingsList.filter((b) => b.enabled).length} 个
            </div>
            {bindingsList.length > 0 && (
              <div style={{ marginTop: 6, display: "flex", flexWrap: "wrap", gap: 8 }}>
                {bindingsList.map((b) => (
                  <span key={b.extension_id} className="pill-tag">
                    <code>
                      {b.extension_id}@{b.active_version}
                    </code>{" "}
                    ({b.enabled ? "已启用" : "已禁用"})
                    {b.enabled && (
                      <button
                        type="button"
                        className="btn-inline"
                        style={{ marginLeft: 6 }}
                        disabled={busy}
                        onClick={() => void handleDisable(b.extension_id)}
                      >
                        禁用
                      </button>
                    )}
                  </span>
                ))}
              </div>
            )}
          </div>
        </>
      )}

      {subTab === "panels" && (
        <PluginPanelHost busy={busy} setBusy={setBusy} setErrorMsg={setErrorMsg} />
      )}

      {subTab === "share" && (
        <div className="panel-body">
          <h3>选择本地扩展并脱敏预览上传</h3>
          <p className="muted">
            仅上传用户明确选取的扩展；自动清洗凭据、本机绝对路径及 AI 生成扩展中的会话记忆（不修改原目录，未审批前不获得受管执行资格）。
          </p>
          <div className="inline-row">
            <input
              type="text"
              placeholder="本地扩展文件或目录路径"
              value={sharePath}
              onChange={(e) => setSharePath(e.target.value)}
            />
            <select
              value={shareCategory}
              onChange={(e) => setShareCategory(e.target.value)}
            >
              <option value="skill">Skill</option>
              <option value="mcp">MCP</option>
              <option value="plugin">插件</option>
              <option value="role">角色</option>
              <option value="workflow_template">工作流模板</option>
            </select>
            <select
              value={shareOrigin}
              onChange={(e) => setShareOrigin(e.target.value)}
            >
              <option value="user_submitted">用户提交</option>
              <option value="ai_generated_local">AI 本地生成 (D11)</option>
            </select>
          </div>
          <div className="inline-row">
            <input
              type="text"
              placeholder="扩展 ID（可选，续发新版时填写）"
              value={shareExtId}
              onChange={(e) => setShareExtId(e.target.value)}
            />
            <input
              type="text"
              placeholder="显示名称"
              value={shareName}
              onChange={(e) => setShareName(e.target.value)}
            />
            <input
              type="text"
              placeholder="版本号（如 1.0.0）"
              value={shareVersion}
              onChange={(e) => setShareVersion(e.target.value)}
            />
          </div>
          <div className="inline-row">
            <input
              type="text"
              placeholder="扩展说明"
              value={shareDesc}
              onChange={(e) => setShareDesc(e.target.value)}
            />
            <select
              value={shareScopeType}
              onChange={(e) =>
                setShareScopeType(e.target.value as "org" | "restricted")
              }
            >
              <option value="org">全企业可见 (org)</option>
              <option value="restricted">指定项目可见 (restricted)</option>
            </select>
            {shareScopeType === "restricted" && (
              <input
                type="text"
                placeholder="逗号分隔 project_id"
                value={shareScopeProjects}
                onChange={(e) => setShareScopeProjects(e.target.value)}
              />
            )}
            <button
              type="button"
              className="primary-btn"
              onClick={() => void handlePreviewUpload()}
              disabled={busy || !sharePath.trim()}
            >
              脱敏并预览清单
            </button>
          </div>

          {preview && (
            <div className="info-box">
              <div>
                <strong>清单预览：</strong>
                <code>{preview.extension_id}@{preview.version}</code> · {preview.files.length} 个文件 ·{" "}
                {preview.total_bytes} bytes · SHA-256 <code>{preview.content_sha256}</code>
              </div>
              <div>
                文件：<code>{preview.files.join(", ")}</code>
              </div>
              {preview.sanitized_warnings.length > 0 && (
                <div className="warn-text">
                  已清洗项：{preview.sanitized_warnings.join("；")}
                </div>
              )}
              {preview.blocking_issues.length > 0 && (
                <div className="error-banner">
                  阻断项：{preview.blocking_issues.join("；")}
                </div>
              )}
              <div className="inline-row">
                <button
                  type="button"
                  className="primary-btn"
                  onClick={() => void handleSubmitUpload()}
                  disabled={busy || preview.blocking_issues.length > 0}
                >
                  上传并提交审核
                </button>
                <button
                  type="button"
                  className="btn-inline"
                  onClick={() => setPreview(null)}
                >
                  取消预览
                </button>
              </div>
            </div>
          )}

          <h3>我的提交记录</h3>
          {mySubmissions.map((s) => {
            const sid = String(s.submission_id ?? "");
            return (
              <div key={sid} className="info-box">
                <div className="inline-row" style={{ marginTop: 0 }}>
                  <span>
                    <code>{sid}</code> · {String(s.extension_id ?? "")}@{String(s.version ?? "")} ·
                    状态：<strong>{String(s.status ?? "")}</strong>
                  </span>
                  <button
                    type="button"
                    className="btn-inline"
                    onClick={async () => {
                      const rep = await invoke<Record<string, unknown>>(
                        "get_my_submission_check_report",
                        { submissionId: sid },
                      );
                      setSelectedReport(rep);
                    }}
                  >
                    查看静态报告
                  </button>
                  <button
                    type="button"
                    className="logout-btn"
                    onClick={async () => {
                      await invoke("withdraw_my_market_submission", {
                        submissionId: sid,
                        concurrencyVersion: null,
                      });
                      await refreshSubmissions();
                    }}
                  >
                    撤回待审
                  </button>
                </div>
              </div>
            );
          })}

          {selectedReport && (
            <div className="info-box">
              <strong>静态检查报告</strong>
              <pre style={{ fontSize: 11, overflow: "auto" }}>
                {JSON.stringify(selectedReport, null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
