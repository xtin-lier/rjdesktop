import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useState } from "react";

export interface AuthorizedProjectSummary {
  project_id: string;
  name: string;
  capabilities: string[];
  approval_mode_ceiling: string;
  external_network_enabled: boolean;
}

export interface LocalProjectSummary {
  project_id: string;
  name: string;
  project_dir: string;
  materials_dir: string;
  artifacts_dir: string;
  tasks_dir: string;
  knowledge_cache_dir: string;
}

type CliEngine = "codex" | "opencode" | "hermes";
type TaskMode = "research" | "design" | "dev" | "test" | "ops" | "custom";
type RoleShellPolicy = "off" | "os_sandbox_read_only" | "os_sandbox_workspace_write" | "unsandboxed_shell";
type FileWriteScope = "none" | "artifacts_only" | "tests_only" | "assigned_worktree";

interface SkillRef {
  skill_id: string;
  name: string;
  version: string;
  content_sha256: string;
  instruction_body: string;
}

interface RoleWorkStep {
  title: string;
  instruction: string;
  materials: string[];
}

interface RoleReviewChecklistItem {
  item: string;
  severity: string;
}

interface RoleGuidanceLayer {
  name: string;
  icon: string;
  category_tags: string[];
  summary: string;
  applicable_scenarios: string[];
  author: string;
  origin: string;
  identity_and_system_prompt: string;
  work_principles: string[];
  must_do: string[];
  must_not_do: string[];
  output_style: string;
  work_steps: RoleWorkStep[];
  review_checklist: RoleReviewChecklistItem[];
  skills: SkillRef[];
  default_knowledge_sources: string[];
}

interface RoleWorkflowLayer {
  required_inputs: string[];
  output_definition: {
    artifact_type: string;
    section_skeleton: string[];
    export_formats: string[];
  };
  completion_criteria: { code: string; description: string }[];
  confirmation_points: string[];
  collaboration: {
    allowed_positions: string[];
    handoff_format: string;
    max_auto_rework: number;
    blind_review: boolean;
  };
}

interface McpToolWhitelistEntry {
  service_name: string;
  version: string;
  allowed_tools: string[];
  approved_tool_list_hash: string;
}

interface RolePermissionLayer {
  requested_capabilities: string[];
  shell: RoleShellPolicy;
  file_write_scope: FileWriteScope;
  network: { kind: string; domains?: string[] };
  mcp_whitelist: McpToolWhitelistEntry[];
  declared_always_confirm_actions: string[];
}

interface RoleMetadataLayer {
  model_requirements: {
    requires_tool_calling: boolean;
    min_context_tokens: number | null;
    requires_vision: boolean;
    requires_reasoning: boolean;
  };
  test_cases: { title: string; input_prompt: string; expected_outcome: string }[];
  compatible_clis: CliEngine[];
  requires_os_sandbox: boolean;
  cross_task_memory: "off" | "same_project_only";
  is_research_class: boolean;
  inherited_research_class: boolean;
}

interface RoleVersionContent {
  guidance: RoleGuidanceLayer;
  workflow: RoleWorkflowLayer;
  permissions: RolePermissionLayer;
  meta: RoleMetadataLayer;
}

interface RoleBundle {
  definition: {
    role_id: string;
    category: string;
    author: string;
    source: "builtin" | "market" | "local_personal";
    builtin_mode: TaskMode | null;
    forked_from_role_id: string | null;
    forked_from_version_id: string | null;
    latest_version_id: string;
  };
  version: {
    role_version_id: string;
    role_id: string;
    version: string;
    content_hash: string;
    dependency_lock_hash: string;
    capability_request_hash: string;
    local_role_hash: string | null;
    approval_status: string;
    content: RoleVersionContent;
  };
}

interface CapabilityDecision {
  capability: string;
  requested: boolean;
  granted: boolean;
  blocked_reason: string | null;
}

interface EffectiveRoleCapabilities {
  role_id: string;
  role_version_id: string;
  cli: CliEngine;
  mode: TaskMode;
  compatible: boolean;
  incompatibility_reasons: string[];
  capability_decisions: CapabilityDecision[];
  granted_capabilities: string[];
  effective_shell: RoleShellPolicy;
  shell_blocked_reason: string | null;
  unsandboxed_shell_notice: string | null;
  has_verified_os_sandbox: boolean;
  effective_file_write_scope: FileWriteScope;
  write_scope_blocked_reason: string | null;
  effective_network: { kind: string; domains?: string[] };
  network_blocked_reason: string | null;
  effective_memory: string;
  is_research_class: boolean;
}

interface CliConversionPreview {
  cli: CliEngine;
  compatible: boolean;
  incompatibility_reasons: string[];
  config_format: string;
  config_preview: string;
  instructions_preview: string;
  hermes_skill_write_constraints: string[];
}

interface RoleEffectiveView {
  effective: EffectiveRoleCapabilities;
  previews: CliConversionPreview[];
}

interface ModeRoleAssignment {
  role_id: string;
  role_version_id: string;
  role_name: string;
  cli: CliEngine;
  model_id: string;
  available: boolean;
  unavailable_reason: string | null;
  position: string;
  optional: boolean;
}

interface ModeConfigView {
  config: {
    project_id: string;
    mode_config_revision: string;
    modes: Record<string, ModeRoleAssignment[]>;
    custom_cli_defaults: Record<string, string>;
    diversity_warnings: string[];
  };
  diversity_warnings: string[];
  from_cloud: boolean;
  cloud_error: string | null;
}

const CAPABILITY_LABELS: { id: string; label: string }[] = [
  { id: "knowledge.read", label: "读取企业知识摘要" },
  { id: "knowledge.source_snippet.read", label: "读取源码原始片段（配额）" },
  { id: "web.search", label: "受控互联网检索" },
  { id: "browser", label: "受控浏览器浏览" },
  { id: "computer_use", label: "Computer Use" },
  { id: "repository.checkout", label: "按需取码（Checkout）" },
  { id: "repository.write", label: "代码推送（逐次真人确认）" },
  { id: "environment.deploy", label: "环境部署（逐次真人审批）" },
  { id: "external.send", label: "对外发送（逐次真人确认）" },
];

const SHELL_LABELS: Record<RoleShellPolicy, string> = {
  off: "关闭",
  os_sandbox_read_only: "OS 沙箱只读",
  os_sandbox_workspace_write: "OS 沙箱内可写 workspace",
  unsandboxed_shell: "非沙箱 Shell（无文件系统与网络隔离）",
};

const WRITE_LABELS: Record<FileWriteScope, string> = {
  none: "不写文件",
  artifacts_only: "仅成果目录",
  tests_only: "仅测试目录",
  assigned_worktree: "分配的 worktree",
};

const MODE_LABELS: Record<TaskMode, string> = {
  research: "调研模式",
  design: "设计模式",
  dev: "开发模式",
  test: "测试模式",
  ops: "运维模式",
  custom: "自定义编排",
};

export function RoleWorkspace({
  activeProject,
  localProject,
  busy,
  setBusy,
  setErrorMsg,
}: {
  activeProject: AuthorizedProjectSummary | null;
  localProject: LocalProjectSummary | null;
  busy: boolean;
  setBusy: (b: boolean) => void;
  setErrorMsg: (m: string | null) => void;
}) {
  const [roles, setRoles] = useState<RoleBundle[]>([]);
  const [catalogTab, setCatalogTab] = useState<"local_personal" | "market" | "builtin">("builtin");
  const [selectedRoleId, setSelectedRoleId] = useState<string | null>(null);
  const [editorTab, setEditorTab] = useState<
    "overview" | "layer1" | "layer2" | "layer3" | "tests" | "preview"
  >("overview");
  const [draftContent, setDraftContent] = useState<RoleVersionContent | null>(null);
  const [saveNotice, setSaveNotice] = useState<string | null>(null);

  const [previewCli, setPreviewCli] = useState<CliEngine>("hermes");
  const [previewMode, setPreviewMode] = useState<TaskMode>("research");
  const [hasLocalCode, setHasLocalCode] = useState<boolean>(false);
  const [effectiveView, setEffectiveView] = useState<RoleEffectiveView | null>(null);
  const [modeConfigView, setModeConfigView] = useState<ModeConfigView | null>(null);

  const loadCatalogAndModeConfig = useCallback(async () => {
    try {
      const list = await invoke<RoleBundle[]>("list_roles");
      setRoles(list);
      if (activeProject) {
        const mc = await invoke<ModeConfigView>("fetch_project_mode_config", {
          projectId: activeProject.project_id,
        });
        setModeConfigView(mc);
      }
    } catch (err) {
      setErrorMsg(String(err));
    }
  }, [activeProject, setErrorMsg]);

  useEffect(() => {
    void loadCatalogAndModeConfig();
  }, [loadCatalogAndModeConfig]);

  const selectedRole = roles.find((r) => r.definition.role_id === selectedRoleId) ?? null;

  useEffect(() => {
    if (!selectedRole) {
      setDraftContent(null);
      setEffectiveView(null);
      return;
    }
    setDraftContent(structuredClone(selectedRole.version.content));
    const defaultCli = selectedRole.version.content.meta.compatible_clis[0] ?? "codex";
    const defaultMode = selectedRole.definition.builtin_mode ?? "custom";
    setPreviewCli(defaultCli);
    setPreviewMode(defaultMode);
    setHasLocalCode(defaultMode === "dev" || defaultMode === "test" || defaultMode === "ops");
  }, [selectedRole]);

  useEffect(() => {
    if (!selectedRole) return;
    void invoke<RoleEffectiveView>("compute_role_effective_view", {
      roleId: selectedRole.definition.role_id,
      cli: previewCli,
      mode: previewMode,
      hasLocalCode,
    })
      .then(setEffectiveView)
      .catch((err: unknown) => setErrorMsg(String(err)));
  }, [selectedRole, previewCli, previewMode, hasLocalCode, setErrorMsg]);

  async function handleForkRole(roleId: string) {
    setErrorMsg(null);
    setSaveNotice(null);
    setBusy(true);
    try {
      const forked = await invoke<RoleBundle>("fork_role_as_personal", {
        roleId,
        newName: null,
      });
      await loadCatalogAndModeConfig();
      setCatalogTab("local_personal");
      setSelectedRoleId(forked.definition.role_id);
      setSaveNotice(
        `已复制为个人角色 ${forked.version.content.guidance.name}（${
          forked.version.content.meta.is_research_class ? "已继承“调研类”锁定标记" : "非调研类"
        }）。`,
      );
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSavePersonal() {
    if (!selectedRole || !draftContent) return;
    setErrorMsg(null);
    setSaveNotice(null);
    setBusy(true);
    try {
      const parts = selectedRole.version.version.split(".");
      const patch = Number(parts[2] ?? "0") + 1;
      const nextVersion = `${parts[0] ?? "0"}.${parts[1] ?? "1"}.${patch}`;
      const saved = await invoke<RoleBundle>("save_personal_role", {
        roleId: selectedRole.definition.role_id,
        content: draftContent,
        nextVersion,
      });
      await loadCatalogAndModeConfig();
      setSaveNotice(
        `已保存本地版本 v${saved.version.version}（local_role_hash=${saved.version.local_role_hash?.slice(0, 12)}…）。`,
      );
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  if (!localProject || !activeProject) {
    return (
      <section className="content-card">
        <h2>角色与模式配置</h2>
        <p className="muted">请先绑定本地 Workspace 并打开一个已授权项目。</p>
      </section>
    );
  }

  const filteredRoles = roles.filter((r) => r.definition.source === catalogTab);

  return (
    <div className="role-workspace">
      {modeConfigView && (
        <section className="content-card">
          <div className="role-header-row">
            <div>
              <h2>管理员下发配置（只读展示 · 06 §5）</h2>
              <p className="muted">
                当前配置版本：<code>{modeConfigView.config.mode_config_revision}</code> ·{" "}
                {modeConfigView.from_cloud ? "来自云端实时配置" : "离线本地默认基线（未连云端）"}
                。模型与 CLI 由管理员按“模式 × 角色”统一配置，任务首个 Run 启动时冻结，用户不自选模型。
              </p>
            </div>
            <button
              type="button"
              className="tab-btn"
              onClick={() => void loadCatalogAndModeConfig()}
              disabled={busy}
            >
              刷新配置
            </button>
          </div>
          {modeConfigView.cloud_error && (
            <div className="muted" style={{ fontSize: 12, marginTop: 6 }}>
              云端提示：{modeConfigView.cloud_error}
            </div>
          )}
          {modeConfigView.diversity_warnings.length > 0 && (
            <div className="warn-banner" style={{ marginTop: 10 }}>
              {modeConfigView.diversity_warnings.map((w, idx) => (
                <div key={idx}>同模型多样性提示：{w}</div>
              ))}
            </div>
          )}
          <div className="mode-grid">
            {Object.entries(modeConfigView.config.modes).map(([modeKey, list]) => (
              <div key={modeKey} className="mode-card">
                <div className="mode-title">{MODE_LABELS[modeKey as TaskMode] ?? modeKey}</div>
                {list.map((a) => (
                  <div key={`${modeKey}-${a.role_id}`} className="mode-row">
                    <span>{a.role_name || a.role_id}</span>
                    <span className="badge-soft">{a.cli}</span>
                    <code>{a.model_id}</code>
                  </div>
                ))}
              </div>
            ))}
          </div>
        </section>
      )}

      {!selectedRole || !draftContent ? (
        <section className="content-card">
          <div className="role-header-row">
            <div>
              <h2>角色目录（三层定义 · 06 §6）</h2>
              <p className="muted">
                角色决定“谁、负责什么、边界在哪”。内置与市场角色只读，可复制为个人角色在自定义编排中使用。
              </p>
            </div>
          </div>

          <div className="tab-row" style={{ marginTop: 12 }}>
            <button
              type="button"
              className={`tab-btn ${catalogTab === "local_personal" ? "active" : ""}`}
              onClick={() => setCatalogTab("local_personal")}
            >
              我的角色 ({roles.filter((r) => r.definition.source === "local_personal").length})
            </button>
            <button
              type="button"
              className={`tab-btn ${catalogTab === "market" ? "active" : ""}`}
              onClick={() => setCatalogTab("market")}
            >
              已安装（市场） ({roles.filter((r) => r.definition.source === "market").length})
            </button>
            <button
              type="button"
              className={`tab-btn ${catalogTab === "builtin" ? "active" : ""}`}
              onClick={() => setCatalogTab("builtin")}
            >
              内置角色 ({roles.filter((r) => r.definition.source === "builtin").length})
            </button>
          </div>

          {filteredRoles.length === 0 ? (
            <p className="muted" style={{ marginTop: 14 }}>
              当前分组暂无角色。可从“内置角色”或“已安装（市场）”复制一份作为你的个人角色。
            </p>
          ) : (
            <div className="role-grid">
              {filteredRoles.map((r) => (
                <div
                  key={r.definition.role_id}
                  className="role-tile"
                  onClick={() => {
                    setSelectedRoleId(r.definition.role_id);
                    setEditorTab("overview");
                    setSaveNotice(null);
                  }}
                >
                  <div className="role-tile-head">
                    <strong>{r.version.content.guidance.name}</strong>
                    <span className="badge-soft">v{r.version.version}</span>
                  </div>
                  <div className="role-pills">
                    <span className="pill-tag">
                      {r.definition.source === "builtin"
                        ? "内置 · 只读"
                        : r.definition.source === "market"
                          ? "市场 · 只读"
                          : "个人 · 可编辑"}
                    </span>
                    {r.version.content.meta.is_research_class && (
                      <span className="pill-warn" title="06 §8：不能获得部署或推送能力">
                        调研类
                      </span>
                    )}
                    {r.version.content.meta.compatible_clis.map((c) => (
                      <span key={c} className="badge-soft">
                        {c}
                      </span>
                    ))}
                  </div>
                  <p className="muted" style={{ fontSize: 13 }}>
                    {r.version.content.guidance.summary}
                  </p>
                </div>
              ))}
            </div>
          )}
        </section>
      ) : (
        <section className="content-card">
          <div className="role-header-row">
            <div>
              <button
                type="button"
                className="tab-btn"
                onClick={() => {
                  setSelectedRoleId(null);
                  setSaveNotice(null);
                }}
              >
                ← 返回角色列表
              </button>
              <h2 style={{ marginTop: 8 }}>
                {draftContent.guidance.name}{" "}
                <span className="badge-soft">v{selectedRole.version.version}</span>{" "}
                {draftContent.meta.is_research_class && (
                  <span className="pill-warn">调研类（不可获得部署/推送）</span>
                )}
              </h2>
              <p className="muted">
                来源：
                {selectedRole.definition.source === "builtin"
                  ? "内置（只读）"
                  : selectedRole.definition.source === "market"
                    ? "市场（只读）"
                    : "个人角色（可编辑）"}
                {selectedRole.definition.forked_from_role_id &&
                  ` · 复制自 ${selectedRole.definition.forked_from_role_id}`}
              </p>
            </div>
            <div className="inline-row" style={{ marginTop: 0 }}>
              {selectedRole.definition.source !== "local_personal" ? (
                <button
                  type="button"
                  className="primary-btn"
                  onClick={() => void handleForkRole(selectedRole.definition.role_id)}
                  disabled={busy}
                >
                  复制为我的角色
                </button>
              ) : (
                <button
                  type="button"
                  className="primary-btn"
                  onClick={() => void handleSavePersonal()}
                  disabled={busy}
                >
                  保存本地版本
                </button>
              )}
            </div>
          </div>

          {saveNotice && <div className="info-box">{saveNotice}</div>}

          <div className="editor-layout">
            <div className="editor-main">
              <div className="tab-row">
                {(
                  [
                    ["overview", "概览"],
                    ["layer1", "第 1 层 · 指导"],
                    ["layer2", "第 2 层 · 流程"],
                    ["layer3", "第 3 层 · 权限"],
                    ["tests", "测试样例"],
                    ["preview", "CLI 预览"],
                  ] as const
                ).map(([k, label]) => (
                  <button
                    key={k}
                    type="button"
                    className={`tab-btn ${editorTab === k ? "active" : ""}`}
                    onClick={() => setEditorTab(k)}
                  >
                    {label}
                  </button>
                ))}
              </div>

              {(() => {
                const readOnly = selectedRole.definition.source !== "local_personal";
                const lockedResearch =
                  draftContent.meta.inherited_research_class ||
                  draftContent.meta.is_research_class;

                if (editorTab === "overview") {
                  return (
                    <div className="panel-body" style={{ marginTop: 12 }}>
                      <label className="field">
                        <span>角色名称</span>
                        <input
                          type="text"
                          value={draftContent.guidance.name}
                          disabled={readOnly}
                          onChange={(e) =>
                            setDraftContent({
                              ...draftContent,
                              guidance: { ...draftContent.guidance, name: e.target.value },
                            })
                          }
                        />
                      </label>
                      <label className="field">
                        <span>简介</span>
                        <textarea
                          rows={2}
                          value={draftContent.guidance.summary}
                          disabled={readOnly}
                          onChange={(e) =>
                            setDraftContent({
                              ...draftContent,
                              guidance: { ...draftContent.guidance, summary: e.target.value },
                            })
                          }
                        />
                      </label>
                      <div className="field">
                        <span>兼容 CLI</span>
                        <div className="inline-row" style={{ marginTop: 0 }}>
                          {(["hermes", "opencode", "codex"] as CliEngine[]).map((cli) => {
                            const checked = draftContent.meta.compatible_clis.includes(cli);
                            return (
                              <label key={cli} className="checkbox-label">
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  disabled={readOnly}
                                  onChange={(e) => {
                                    const next = e.target.checked
                                      ? [...draftContent.meta.compatible_clis, cli]
                                      : draftContent.meta.compatible_clis.filter((x) => x !== cli);
                                    setDraftContent({
                                      ...draftContent,
                                      meta: { ...draftContent.meta, compatible_clis: next },
                                    });
                                  }}
                                />
                                {cli}
                              </label>
                            );
                          })}
                        </div>
                      </div>
                      <div className="info-box">
                        <div>
                          <strong>调研类标记（06 §8）：</strong>
                          {draftContent.meta.is_research_class
                            ? draftContent.meta.inherited_research_class
                              ? "已继承（个人副本不可取消；仅管理员新版本审批可调整）"
                              : "已标记（不可获得部署、推送能力）"
                            : "否"}
                        </div>
                        <div>
                          <strong>跨任务记忆（D18）：</strong>
                          {draftContent.meta.cross_task_memory === "off"
                            ? "关闭（默认）"
                            : "仅同项目内"}
                        </div>
                        <div>
                          <strong>需要 OS 沙箱：</strong>
                          {draftContent.meta.requires_os_sandbox ? "是（仅已验证 OS 沙箱 CLI 可用）" : "否"}
                        </div>
                      </div>
                    </div>
                  );
                }

                if (editorTab === "layer1") {
                  return (
                    <div className="panel-body" style={{ marginTop: 12 }}>
                      <div className="layer-banner layer-1">
                        第 1 层 · 指导（交给模型，软约束）— 提示词文本不参与能力计算，写“不要部署”不构成防护
                      </div>
                      <label className="field">
                        <span>身份与系统提示词（支持 {"{{项目名}}"}、{"{{输入成果}}"}、{"{{知识快照}}"}）</span>
                        <textarea
                          rows={7}
                          value={draftContent.guidance.identity_and_system_prompt}
                          disabled={readOnly}
                          onChange={(e) =>
                            setDraftContent({
                              ...draftContent,
                              guidance: {
                                ...draftContent.guidance,
                                identity_and_system_prompt: e.target.value,
                              },
                            })
                          }
                        />
                      </label>
                      <div className="field">
                        <span>引用技能（Skill 依赖锁）</span>
                        {draftContent.guidance.skills.length === 0 ? (
                          <span className="muted">无引用技能</span>
                        ) : (
                          draftContent.guidance.skills.map((s) => (
                            <div key={s.skill_id} className="info-box">
                              <code>
                                {s.name}@{s.version}
                              </code>{" "}
                              (sha256: <code>{s.content_sha256}</code>)
                            </div>
                          ))
                        )}
                      </div>
                    </div>
                  );
                }

                if (editorTab === "layer2") {
                  return (
                    <div className="panel-body" style={{ marginTop: 12 }}>
                      <div className="layer-banner layer-2">
                        第 2 层 · 流程（协调器执行，硬约束）
                      </div>
                      <div className="info-box">
                        <div>
                          <strong>输入要求：</strong>
                          {draftContent.workflow.required_inputs.join("、") || "无"}
                        </div>
                        <div>
                          <strong>产出类型：</strong>
                          {draftContent.workflow.output_definition.artifact_type}
                        </div>
                        <div>
                          <strong>导出格式（D07）：</strong>
                          {draftContent.workflow.output_definition.export_formats.join(" / ")}
                        </div>
                        <div>
                          <strong>自动返工上限：</strong>
                          {draftContent.workflow.collaboration.max_auto_rework} 次（盲审：
                          {draftContent.workflow.collaboration.blind_review ? "是" : "否"}）
                        </div>
                      </div>
                    </div>
                  );
                }

                if (editorTab === "layer3") {
                  return (
                    <div className="panel-body" style={{ marginTop: 12 }}>
                      <div className="layer-banner layer-3">
                        第 3 层 · 权限（ToolBroker 与沙箱执行，硬约束）
                      </div>
                      <div className="field">
                        <span>能力申请</span>
                        {CAPABILITY_LABELS.map((cap) => {
                          const checked = draftContent.permissions.requested_capabilities.includes(
                            cap.id,
                          );
                          const blockedByResearch =
                            lockedResearch &&
                            (cap.id === "environment.deploy" || cap.id === "repository.write");
                          return (
                            <label key={cap.id} className="checkbox-label">
                              <input
                                type="checkbox"
                                checked={checked}
                                disabled={readOnly || blockedByResearch}
                                onChange={(e) => {
                                  const next = e.target.checked
                                    ? [...draftContent.permissions.requested_capabilities, cap.id]
                                    : draftContent.permissions.requested_capabilities.filter(
                                        (x) => x !== cap.id,
                                      );
                                  setDraftContent({
                                    ...draftContent,
                                    permissions: {
                                      ...draftContent.permissions,
                                      requested_capabilities: next,
                                    },
                                  });
                                }}
                              />
                              <code>{cap.id}</code>
                              <span>{cap.label}</span>
                              {blockedByResearch && (
                                <span className="muted" style={{ fontSize: 12 }}>
                                  （调研类不可勾选）
                                </span>
                              )}
                            </label>
                          );
                        })}
                      </div>

                      <div className="inline-row">
                        <label className="field" style={{ flex: 1 }}>
                          <span>Shell 策略</span>
                          <select
                            value={draftContent.permissions.shell}
                            disabled={readOnly}
                            onChange={(e) =>
                              setDraftContent({
                                ...draftContent,
                                permissions: {
                                  ...draftContent.permissions,
                                  shell: e.target.value as RoleShellPolicy,
                                },
                              })
                            }
                          >
                            {Object.entries(SHELL_LABELS).map(([k, v]) => (
                              <option key={k} value={k}>
                                {v}
                              </option>
                            ))}
                          </select>
                        </label>
                        <label className="field" style={{ flex: 1 }}>
                          <span>文件写入范围</span>
                          <select
                            value={draftContent.permissions.file_write_scope}
                            disabled={readOnly}
                            onChange={(e) =>
                              setDraftContent({
                                ...draftContent,
                                permissions: {
                                  ...draftContent.permissions,
                                  file_write_scope: e.target.value as FileWriteScope,
                                },
                              })
                            }
                          >
                            {Object.entries(WRITE_LABELS).map(([k, v]) => (
                              <option key={k} value={k}>
                                {v}
                              </option>
                            ))}
                          </select>
                        </label>
                      </div>
                      {draftContent.permissions.shell === "unsandboxed_shell" && (
                        <div className="warn-banner">
                          非沙箱 Shell 明示：无文件系统与网络隔离，仅可用于满足 03 §2 硬准入的可写开发/运维。
                        </div>
                      )}
                    </div>
                  );
                }

                if (editorTab === "tests") {
                  return (
                    <div className="panel-body" style={{ marginTop: 12 }}>
                      {draftContent.meta.test_cases.length === 0 ? (
                        <p className="muted">当前角色未附测试样例。</p>
                      ) : (
                        draftContent.meta.test_cases.map((tc, i) => (
                          <div key={i} className="info-box">
                            <strong>{tc.title}</strong>
                            <div>输入：{tc.input_prompt}</div>
                            <div>期望：{tc.expected_outcome}</div>
                          </div>
                        ))
                      )}
                    </div>
                  );
                }

                // CLI conversion preview
                return (
                  <div className="panel-body" style={{ marginTop: 12 }}>
                    <p className="muted">
                      按 C1 评估 §3 基线转换到各 CLI 隔离配置预览（不写入项目仓库与真实 Home）。
                    </p>
                    {effectiveView?.previews.map((p) => (
                      <div key={p.cli} className="preview-block">
                        <div className="role-header-row">
                          <strong>
                            {p.cli.toUpperCase()} ({p.config_format})
                          </strong>
                          <span className={p.compatible ? "pill-ok" : "pill-warn"}>
                            {p.compatible ? "兼容" : "不兼容"}
                          </span>
                        </div>
                        {!p.compatible ? (
                          <div className="error-banner" style={{ marginTop: 6 }}>
                            {p.incompatibility_reasons.join("；")}
                          </div>
                        ) : (
                          <>
                            {p.hermes_skill_write_constraints.length > 0 && (
                              <div className="info-box">
                                <strong>Hermes Skill 目录写入约束：</strong>
                                {p.hermes_skill_write_constraints.map((line, i) => (
                                  <div key={i}>· {line}</div>
                                ))}
                              </div>
                            )}
                            <pre className="code-pre">{p.config_preview}</pre>
                          </>
                        )}
                      </div>
                    ))}
                  </div>
                );
              })()}
            </div>

            <aside className="effective-panel">
              <h3>实际生效权限（06 §6.3）</h3>
              <p className="muted" style={{ fontSize: 12 }}>
                实际能力 = 角色申请 ∩ 项目授权 ∩ 系统规则（§8）∩ CLI 能力
              </p>

              <div className="panel-body" style={{ marginTop: 8 }}>
                <label className="field">
                  <span>试算 CLI</span>
                  <select
                    value={previewCli}
                    onChange={(e) => setPreviewCli(e.target.value as CliEngine)}
                  >
                    <option value="hermes">hermes</option>
                    <option value="opencode">opencode</option>
                    <option value="codex">codex</option>
                  </select>
                </label>
                <label className="field">
                  <span>试算模式</span>
                  <select
                    value={previewMode}
                    onChange={(e) => setPreviewMode(e.target.value as TaskMode)}
                  >
                    {Object.entries(MODE_LABELS).map(([k, v]) => (
                      <option key={k} value={k}>
                        {v}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="checkbox-label">
                  <input
                    type="checkbox"
                    checked={hasLocalCode}
                    onChange={(e) => setHasLocalCode(e.target.checked)}
                  />
                  存在本地工作树代码
                </label>
              </div>

              {effectiveView && (
                <div className="panel-body" style={{ marginTop: 10 }}>
                  {!effectiveView.effective.compatible && (
                    <div className="error-banner">
                      {effectiveView.effective.incompatibility_reasons.map((r, i) => (
                        <div key={i}>× {r}</div>
                      ))}
                    </div>
                  )}
                  {effectiveView.effective.capability_decisions.map((d) => (
                    <div key={d.capability} className="cap-item">
                      <span className={d.granted ? "cap-ok" : "cap-blocked"}>
                        {d.granted ? "✓" : "✕"} <code>{d.capability}</code>
                      </span>
                      {d.blocked_reason && (
                        <div className="muted" style={{ fontSize: 11.5 }}>
                          {d.blocked_reason}
                        </div>
                      )}
                    </div>
                  ))}
                  <div className="info-box">
                    <div>
                      Shell：{SHELL_LABELS[effectiveView.effective.effective_shell]}
                    </div>
                    {effectiveView.effective.shell_blocked_reason && (
                      <div className="muted" style={{ fontSize: 11.5 }}>
                        {effectiveView.effective.shell_blocked_reason}
                      </div>
                    )}
                    {effectiveView.effective.unsandboxed_shell_notice && (
                      <div style={{ color: "#b45309", fontSize: 12 }}>
                        提示：{effectiveView.effective.unsandboxed_shell_notice}
                      </div>
                    )}
                    <div>
                      写入：{WRITE_LABELS[effectiveView.effective.effective_file_write_scope]}
                    </div>
                    <div>网络：{effectiveView.effective.effective_network.kind}</div>
                  </div>
                </div>
              )}
            </aside>
          </div>
        </section>
      )}
    </div>
  );
}
