import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useState } from "react";
import {
  AgentAvatar,
  Button,
  EmptyState,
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
  Tag,
  Textarea,
} from "./ui";
import { cliDisplayName, MODE_DISPLAY_LABELS } from "../utils/formatters";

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
type RoleShellPolicy =
  | "off"
  | "os_sandbox_read_only"
  | "os_sandbox_workspace_write"
  | "unsandboxed_shell";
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

type RoleEditorTab =
  | "overview"
  | "prompt"
  | "io"
  | "steps"
  | "check"
  | "tools"
  | "perm"
  | "tests"
  | "preview";

const EDITOR_TABS: [RoleEditorTab, string][] = [
  ["overview", "概览"],
  ["prompt", "指令"],
  ["io", "输入与产出"],
  ["steps", "步骤与确认点"],
  ["check", "审查清单"],
  ["tools", "技能与工具"],
  ["perm", "权限"],
  ["tests", "测试样例"],
  ["preview", "CLI 预览"],
];

const CAPABILITY_LABELS: { id: string; label: string }[] = [
  { id: "knowledge.read", label: "读知识库治理摘要" },
  { id: "knowledge.source_snippet.read", label: "读源码片段（限额）" },
  { id: "web.search", label: "受控互联网检索" },
  { id: "browser", label: "浏览器只读浏览" },
  { id: "computer_use", label: "桌面操作辅助" },
  { id: "repository.checkout", label: "拉取代码" },
  { id: "repository.write", label: "推送代码（每次确认）" },
  { id: "environment.deploy", label: "部署（每次审批）" },
  { id: "external.send", label: "对外发送（每次确认）" },
];

const SHELL_LABELS: Record<RoleShellPolicy, string> = {
  off: "关闭",
  os_sandbox_read_only: "只读沙箱",
  os_sandbox_workspace_write: "沙箱内可执行",
  unsandboxed_shell: "工作树 / 非沙箱可执行",
};

const WRITE_LABELS: Record<FileWriteScope, string> = {
  none: "不写文件",
  artifacts_only: "仅成果目录",
  tests_only: "仅测试目录",
  assigned_worktree: "分配的工作树",
};

export function RoleWorkspace({
  activeProject,
  localProject,
  busy,
  setBusy,
  setErrorMsg,
  onNavigateMarket,
}: {
  activeProject: AuthorizedProjectSummary | null;
  localProject: LocalProjectSummary | null;
  busy: boolean;
  setBusy: (b: boolean) => void;
  setErrorMsg: (m: string | null) => void;
  onNavigateMarket?: () => void;
}) {
  const [roles, setRoles] = useState<RoleBundle[]>([]);
  const [catalogTab, setCatalogTab] = useState<"local_personal" | "market" | "builtin">("builtin");
  const [selectedRoleId, setSelectedRoleId] = useState<string | null>(null);
  const [editorTab, setEditorTab] = useState<RoleEditorTab>("overview");
  const [draftContent, setDraftContent] = useState<RoleVersionContent | null>(null);
  const [saveNotice, setSaveNotice] = useState<string | null>(null);
  const [modeConfigModalOpen, setModeConfigModalOpen] = useState(false);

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
        `已复制为我的角色「${forked.version.content.guidance.name}」${
          forked.version.content.meta.is_research_class ? "（已继承调研类标记）" : ""
        }。`,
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
      setSaveNotice(`已保存为 v${saved.version.version}（本地）`);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  if (!localProject || !activeProject) {
    return (
      <EmptyState
        icon="badge"
        title="暂无当前项目"
        description="请先在左栏选择一个已授权项目。"
      />
    );
  }

  if (selectedRole && draftContent) {
    const readOnly = selectedRole.definition.source !== "local_personal";
    const lockedResearch =
      draftContent.meta.inherited_research_class || draftContent.meta.is_research_class;

    const modelNeeds: string[] = [];
    if (draftContent.meta.model_requirements.requires_tool_calling) modelNeeds.push("工具调用");
    if (draftContent.meta.model_requirements.min_context_tokens) {
      modelNeeds.push(
        `长上下文 ≥ ${Math.round(draftContent.meta.model_requirements.min_context_tokens / 1024)}K`,
      );
    }
    if (draftContent.meta.model_requirements.requires_vision) modelNeeds.push("视觉");
    if (draftContent.meta.model_requirements.requires_reasoning) modelNeeds.push("推理");

    return (
      <div className="col" style={{ gap: 16 }}>
        <div className="row">
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setSelectedRoleId(null);
              setSaveNotice(null);
            }}
          >
            <Icon name="back" size="sm" />
            角色
          </Button>
        </div>

        <div className="page-h" style={{ marginBottom: 4 }}>
          <div className="grow">
            <div className="row" style={{ flexWrap: "wrap" }}>
              <h1>{draftContent.guidance.name}</h1>
              <span className="mono faint">v{selectedRole.version.version}</span>
              <Pill
                tone={
                  selectedRole.definition.source === "local_personal"
                    ? "accent"
                    : selectedRole.definition.source === "market"
                      ? "info"
                      : "neutral"
                }
              >
                {selectedRole.definition.source === "builtin"
                  ? "内置 · 只读"
                  : selectedRole.definition.source === "market"
                    ? "市场 · 只读"
                    : "我的 · 可编辑"}
              </Pill>
              {draftContent.meta.is_research_class && (
                <Pill title="调研类角色任何模式下都不能获得部署、推送能力">调研类</Pill>
              )}
            </div>
            <p>{draftContent.guidance.summary}</p>
          </div>
          <div className="row">
            {selectedRole.definition.source !== "local_personal" ? (
              <Button
                disabled={busy}
                onClick={() => void handleForkRole(selectedRole.definition.role_id)}
              >
                <Icon name="copy" size="sm" />
                复制为我的角色
              </Button>
            ) : (
              <Button
                variant="primary"
                loading={busy}
                disabled={busy}
                onClick={() => void handleSavePersonal()}
              >
                保存
              </Button>
            )}
          </div>
        </div>

        {saveNotice && <Notice tone="ok">{saveNotice}</Notice>}

        <div className="role-ed-layout">
          <div className="section role-ed" style={{ marginBottom: 0 }}>
            <nav className="vtabs" aria-label="角色定义分区">
              {EDITOR_TABS.map(([k, label]) => (
                <button
                  key={k}
                  type="button"
                  className={editorTab === k ? "on" : ""}
                  onClick={() => setEditorTab(k)}
                >
                  {label}
                </button>
              ))}
            </nav>

            <div className="section-b">
              {editorTab === "overview" && (
                <div className="col" style={{ gap: 12 }}>
                  <div className="grid2">
                    <Field label="名称">
                      <Input
                        value={draftContent.guidance.name}
                        disabled={readOnly}
                        onChange={(e) =>
                          setDraftContent({
                            ...draftContent,
                            guidance: { ...draftContent.guidance, name: e.target.value },
                          })
                        }
                      />
                    </Field>
                    <Field label="版本">
                      <Input className="mono" value={selectedRole.version.version} disabled />
                    </Field>
                  </div>

                  <Field label="简介">
                    <Textarea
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
                  </Field>

                  <Field
                    label="兼容的 CLI"
                    hint="自定义模式中，你从这里选一个 CLI；模型由管理员按 CLI 配置。"
                  >
                    <div className="row" style={{ flexWrap: "wrap", gap: 12 }}>
                      {(["hermes", "opencode", "codex"] as CliEngine[]).map((cli) => {
                        const checked = draftContent.meta.compatible_clis.includes(cli);
                        return (
                          <label key={cli} className="checkbox-row">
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
                            <AgentAvatar cli={cli} />
                            <span>{cliDisplayName(cli)}</span>
                          </label>
                        );
                      })}
                    </div>
                  </Field>

                  <Field label="模型需求（不选模型，只声明需要的能力）">
                    <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                      {modelNeeds.length > 0 ? (
                        modelNeeds.map((n) => <Tag key={n}>{n}</Tag>)
                      ) : (
                        <span className="faint small">无特殊能力要求</span>
                      )}
                    </div>
                  </Field>

                  <div className="grid2">
                    <Field label="跨任务记忆">
                      <Select
                        value={draftContent.meta.cross_task_memory}
                        disabled={readOnly}
                        onChange={(e) =>
                          setDraftContent({
                            ...draftContent,
                            meta: {
                              ...draftContent.meta,
                              cross_task_memory: e.target.value as "off" | "same_project_only",
                            },
                          })
                        }
                      >
                        <option value="off">关闭（默认）</option>
                        <option value="same_project_only">仅在同一项目内</option>
                      </Select>
                    </Field>
                    <Field label="类型标记">
                      <div className="row" style={{ height: 30 }}>
                        {draftContent.meta.is_research_class ? (
                          <Pill>调研类：任何模式下都不能获得部署、推送能力</Pill>
                        ) : (
                          <span className="faint small">无</span>
                        )}
                      </div>
                    </Field>
                  </div>

                  <div className="faint small">
                    来源：
                    {selectedRole.definition.source === "builtin"
                      ? "内置（管理员维护）"
                      : selectedRole.definition.author || "本地创建"}
                    {selectedRole.definition.forked_from_role_id
                      ? ` · 复制自 ${selectedRole.definition.forked_from_role_id}`
                      : ""}
                  </div>
                </div>
              )}

              {editorTab === "prompt" && (
                <div className="col" style={{ gap: 12 }}>
                  <div>
                    <Pill>第 1 层 · 指导 · 交给模型的软约束</Pill>
                  </div>
                  <Field
                    label="身份与系统提示词"
                    hint="可用变量：{{项目名}}、{{输入成果}}、{{知识快照}}。提示词不影响权限：写“不要部署”不是防护，防护在「权限」页。"
                  >
                    <Textarea
                      className="mono"
                      rows={9}
                      style={{ fontSize: 12.5, lineHeight: 1.6 }}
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
                  </Field>
                  <Field label="默认知识来源">
                    <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                      {(draftContent.guidance.default_knowledge_sources.length > 0
                        ? draftContent.guidance.default_knowledge_sources
                        : ["无"]
                      ).map((k) => (
                        <Tag key={k}>{k}</Tag>
                      ))}
                    </div>
                  </Field>
                </div>
              )}

              {editorTab === "io" && (
                <div className="col" style={{ gap: 12 }}>
                  <div>
                    <Pill tone="info">第 2 层 · 流程 · 由协调器强制执行</Pill>
                  </div>
                  <KeyValueList
                    items={[
                      {
                        label: "输入要求",
                        value: draftContent.workflow.required_inputs.join("、") || "任务描述与资料",
                      },
                      {
                        label: "产出",
                        value: draftContent.workflow.output_definition.artifact_type || "结构化成果",
                      },
                      {
                        label: "导出格式",
                        value:
                          draftContent.workflow.output_definition.export_formats
                            .map((x) => x.toUpperCase())
                            .join(" / ") || "MD / DOCX / PDF / XLSX",
                      },
                      {
                        label: "自动返工上限",
                        value: `${draftContent.workflow.collaboration.max_auto_rework} 次（盲审：${
                          draftContent.workflow.collaboration.blind_review ? "是" : "否"
                        }）`,
                      },
                    ]}
                  />
                  <div className="col" style={{ gap: 4, marginTop: 4 }}>
                    <div className="small muted" style={{ fontWeight: 500 }}>
                      完成标准（不满足时不能提交给你接受）
                    </div>
                    {draftContent.workflow.completion_criteria.length === 0 ? (
                      <div className="faint small">—</div>
                    ) : (
                      draftContent.workflow.completion_criteria.map((c) => (
                        <div key={c.code} className="row small" style={{ padding: "3px 0" }}>
                          <Icon name="check" size="sm" />
                          <span>{c.description}</span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}

              {editorTab === "steps" && (
                <div className="col" style={{ gap: 8 }}>
                  <div>
                    <Pill>第 1 层 · 指导（步骤） + 第 2 层 · 流程（确认点）</Pill>
                  </div>
                  {draftContent.guidance.work_steps.length === 0 ? (
                    <div className="faint small">未配置固定步骤。</div>
                  ) : (
                    draftContent.guidance.work_steps.map((s, i) => (
                      <div
                        key={i}
                        className="row"
                        style={{
                          padding: "8px 10px",
                          border: "1px solid var(--line)",
                          borderRadius: "var(--r)",
                        }}
                      >
                        <Tag>{i + 1}</Tag>
                        <div className="grow">
                          <div style={{ fontWeight: 500 }}>{s.title}</div>
                          {s.instruction && <div className="faint small">{s.instruction}</div>}
                        </div>
                      </div>
                    ))
                  )}
                  <div className="faint small" style={{ marginTop: 4 }}>
                    确认点：
                    {draftContent.workflow.confirmation_points.length > 0
                      ? draftContent.workflow.confirmation_points.join("、")
                      : "无"}
                  </div>
                </div>
              )}

              {editorTab === "check" && (
                <div className="col" style={{ gap: 8 }}>
                  <div>
                    <Pill>第 1 层 · 指导 · 担任审查者时使用</Pill>
                  </div>
                  {draftContent.guidance.review_checklist.length === 0 ? (
                    <div className="faint small">这个角色不担任审查者。</div>
                  ) : (
                    draftContent.guidance.review_checklist.map((c, idx) => (
                      <div
                        key={idx}
                        className="row small"
                        style={{
                          padding: "6px 10px",
                          border: "1px solid var(--line)",
                          borderRadius: "var(--r)",
                        }}
                      >
                        <span className={`sev ${c.severity === "major" || c.severity === "blocking" ? "major" : "minor"}`}>
                          {c.severity === "major" || c.severity === "blocking" ? "必查" : "建议"}
                        </span>
                        <span>{c.item}</span>
                      </div>
                    ))
                  )}
                </div>
              )}

              {editorTab === "tools" && (
                <div className="col" style={{ gap: 14 }}>
                  <div className="col" style={{ gap: 6 }}>
                    <div className="small muted" style={{ fontWeight: 500 }}>
                      技能（Skill，引用市场版本）
                    </div>
                    {draftContent.guidance.skills.length === 0 ? (
                      <div className="faint small">—</div>
                    ) : (
                      draftContent.guidance.skills.map((s) => (
                        <div key={s.skill_id} className="row small" style={{ padding: "4px 0" }}>
                          <Pill tone="accent">Skill</Pill>
                          <span className="mono">
                            {s.name}@{s.version}
                          </span>
                        </div>
                      ))
                    )}
                  </div>
                  <div className="col" style={{ gap: 6 }}>
                    <div className="row">
                      <span className="small muted" style={{ fontWeight: 500 }}>
                        MCP 工具白名单
                      </span>
                      <Pill tone="ok">第 3 层 · 受控权限通道执行</Pill>
                    </div>
                    {draftContent.permissions.mcp_whitelist.length === 0 ? (
                      <div className="faint small">—</div>
                    ) : (
                      draftContent.permissions.mcp_whitelist.map((m) => (
                        <div
                          key={`${m.service_name}@${m.version}`}
                          className="row small"
                          style={{ padding: "4px 0" }}
                        >
                          <Pill tone="info">MCP</Pill>
                          <span className="mono">
                            {m.service_name}@{m.version}
                          </span>
                          <span className="faint">{m.allowed_tools.join(", ")}</span>
                        </div>
                      ))
                    )}
                    <div className="hint">
                      精确到服务版本与工具名；工具描述变化会被拦截并上报。
                    </div>
                  </div>
                </div>
              )}

              {editorTab === "perm" && (
                <div className="col" style={{ gap: 12 }}>
                  <div>
                    <Pill tone="ok">第 3 层 · 权限 · 由安全网关与沙箱强制执行</Pill>
                  </div>
                  <Field label="能力申请">
                    <div className="col" style={{ gap: 5 }}>
                      {CAPABILITY_LABELS.map((cap) => {
                        const checked = draftContent.permissions.requested_capabilities.includes(
                          cap.id,
                        );
                        const blockedByResearch =
                          lockedResearch &&
                          (cap.id === "environment.deploy" || cap.id === "repository.write");
                        return (
                          <label key={cap.id} className="checkbox-row">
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
                            <span className="mono">{cap.id}</span>
                            <span className="faint">{cap.label}</span>
                            {blockedByResearch && (
                              <span className="faint small">（调研类不可勾选）</span>
                            )}
                          </label>
                        );
                      })}
                    </div>
                  </Field>

                  <div className="grid2">
                    <Field label="Shell">
                      <Select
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
                      </Select>
                    </Field>
                    <Field label="文件写入范围">
                      <Select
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
                      </Select>
                    </Field>
                  </div>

                  <Field label="网络">
                    <Input value={draftContent.permissions.network.kind} disabled />
                  </Field>

                  <Notice icon="shield">
                    申请不等于获得。实际能力 = 角色申请 ∩ 项目授权 ∩ 系统规则 ∩ CLI
                    能力，右侧实时显示。
                  </Notice>
                </div>
              )}

              {editorTab === "tests" && (
                <div className="col" style={{ gap: 8 }}>
                  <div className="faint small">
                    审核员据此判断质量；管理员更换模型时用它做回归。
                  </div>
                  {draftContent.meta.test_cases.length === 0 ? (
                    <div className="review-col">
                      <div className="faint small">（还没有测试样例）</div>
                    </div>
                  ) : (
                    draftContent.meta.test_cases.map((tc, i) => (
                      <div key={i} className="review-col">
                        <div style={{ fontWeight: 600 }}>{tc.title}</div>
                        <div className="small muted" style={{ marginTop: 4 }}>
                          输入：{tc.input_prompt}
                        </div>
                        <div className="small muted">期望：{tc.expected_outcome}</div>
                      </div>
                    ))
                  )}
                </div>
              )}

              {editorTab === "preview" && (
                <div className="col" style={{ gap: 12 }}>
                  <div className="faint small">
                    运行时自动转换，只写入本次运行的隔离配置目录，不写入项目仓库、不覆盖你的个人
                    CLI 配置。
                  </div>
                  {effectiveView?.previews.map((p) => (
                    <div key={p.cli} className="col" style={{ gap: 6 }}>
                      <div className="row">
                        <AgentAvatar cli={p.cli} />
                        <b className="small">
                          {cliDisplayName(p.cli)} · {p.config_format}
                        </b>
                        <span className="grow" />
                        <Pill tone={p.compatible ? "ok" : "warn"}>
                          {p.compatible ? "兼容" : "不兼容"}
                        </Pill>
                      </div>
                      {!p.compatible ? (
                        <Notice tone="bad">{p.incompatibility_reasons.join("；")}</Notice>
                      ) : (
                        <>
                          {p.hermes_skill_write_constraints.length > 0 && (
                            <Notice>
                              <div className="col" style={{ gap: 2 }}>
                                <b>技能目录写入限制</b>
                                {p.hermes_skill_write_constraints.map((line, i) => (
                                  <div key={i}>{line}</div>
                                ))}
                              </div>
                            </Notice>
                          )}
                          <pre className="tooldetail" style={{ margin: 0 }}>
                            {p.config_preview}
                          </pre>
                        </>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          <Section
            title="实际生效权限"
            description={`当前项目：${activeProject.name}`}
            className="effective-sticky"
          >
            <div className="col" style={{ gap: 8 }}>
              <Field label="试算 CLI">
                <Select
                  style={{ height: 28 }}
                  value={previewCli}
                  onChange={(e) => setPreviewCli(e.target.value as CliEngine)}
                >
                  <option value="hermes">Hermes</option>
                  <option value="opencode">OpenCode</option>
                  <option value="codex">Codex</option>
                </Select>
              </Field>
              <Field label="试算模式">
                <Select
                  style={{ height: 28 }}
                  value={previewMode}
                  onChange={(e) => setPreviewMode(e.target.value as TaskMode)}
                >
                  {Object.entries(MODE_DISPLAY_LABELS)
                    .filter(([k]) => k !== "all")
                    .map(([k, v]) => (
                      <option key={k} value={k}>
                        {v}模式
                      </option>
                    ))}
                </Select>
              </Field>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={hasLocalCode}
                  onChange={(e) => setHasLocalCode(e.target.checked)}
                />
                <span>存在本地工作树代码</span>
              </label>

              {effectiveView && (
                <>
                  <div className="sep" style={{ margin: "4px 0" }} />
                  {!effectiveView.effective.compatible && (
                    <Notice tone="bad">
                      {effectiveView.effective.incompatibility_reasons.join("；")}
                    </Notice>
                  )}
                  <div className="col" style={{ gap: 4 }}>
                    {effectiveView.effective.capability_decisions.map((d) => (
                      <div
                        key={d.capability}
                        className="row small"
                        style={{ padding: "3px 0", alignItems: "flex-start" }}
                      >
                        <span
                          style={{
                            color: d.granted ? "var(--ok)" : "var(--bad)",
                            marginTop: 2,
                          }}
                        >
                          <Icon name={d.granted ? "check" : "x"} size="sm" />
                        </span>
                        <div className="grow">
                          <div
                            className="mono"
                            style={
                              d.granted
                                ? undefined
                                : { textDecoration: "line-through", color: "var(--text-3)" }
                            }
                          >
                            {d.capability}
                          </div>
                          {d.blocked_reason && (
                            <div className="faint" style={{ fontSize: 11.5 }}>
                              {d.blocked_reason}
                            </div>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                  <div className="sep" style={{ margin: "4px 0" }} />
                  <div className="small col" style={{ gap: 3 }}>
                    <div>Shell：{SHELL_LABELS[effectiveView.effective.effective_shell]}</div>
                    <div>写入：{WRITE_LABELS[effectiveView.effective.effective_file_write_scope]}</div>
                    <div>网络：{effectiveView.effective.effective_network.kind}</div>
                    <div>
                      记忆：
                      {effectiveView.effective.effective_memory === "off" ? "关闭" : "同项目内"}
                    </div>
                  </div>
                </>
              )}
            </div>
          </Section>
        </div>
      </div>
    );
  }

  const filteredRoles = roles.filter((r) => r.definition.source === catalogTab);

  return (
    <div className="col" style={{ gap: 0 }}>
      <div className="page-h">
        <div className="grow">
          <h1>角色</h1>
          <p>
            角色决定“谁、负责什么、边界在哪”。固定模式的角色由管理员维护；你可以复制一份改成自己的，用在自定义模式里，也可以上传到市场。
          </p>
        </div>
        <div className="row">
          {modeConfigView && (
            <Button onClick={() => setModeConfigModalOpen(true)}>
              <Icon name="sliders" size="sm" />
              模式默认配置
            </Button>
          )}
          {onNavigateMarket && (
            <Button onClick={onNavigateMarket}>
              <Icon name="store" size="sm" />
              去市场找角色
            </Button>
          )}
        </div>
      </div>

      <div style={{ marginBottom: 16 }}>
        <SegmentedControl
          value={catalogTab}
          onChange={setCatalogTab}
          options={[
            { value: "local_personal", label: "我的角色" },
            { value: "market", label: "已安装（市场）" },
            { value: "builtin", label: "内置角色" },
          ]}
        />
      </div>

      {filteredRoles.length === 0 ? (
        <div className="faint" style={{ padding: "16px 0" }}>
          这里还没有角色。你可以从「内置角色」或「已安装（市场）」复制一份作为我的角色。
        </div>
      ) : (
        <div className="grid3">
          {filteredRoles.map((r) => {
            const sourcePill =
              r.definition.source === "builtin" ? (
                <Pill>内置 · 管理员维护</Pill>
              ) : r.definition.source === "local_personal" ? (
                <Pill tone="accent">我的</Pill>
              ) : (
                <Pill tone="info">市场</Pill>
              );
            return (
              <button
                key={r.definition.role_id}
                type="button"
                className="tile"
                onClick={() => {
                  setSelectedRoleId(r.definition.role_id);
                  setEditorTab("overview");
                  setSaveNotice(null);
                }}
              >
                <div className="row" style={{ width: "100%" }}>
                  <span className="stack">
                    {r.version.content.meta.compatible_clis.map((c) => (
                      <AgentAvatar key={c} cli={c} />
                    ))}
                  </span>
                  <span className="grow" />
                  {sourcePill}
                  {r.version.content.meta.is_research_class && (
                    <Pill title="不能获得部署、推送能力">调研类</Pill>
                  )}
                </div>
                <h3>
                  {r.version.content.guidance.name}{" "}
                  <span className="mono faint" style={{ fontWeight: 400, fontSize: 12 }}>
                    v{r.version.version}
                  </span>
                </h3>
                <div className="muted small" style={{ flex: 1 }}>
                  {r.version.content.guidance.summary}
                </div>
                <div className="faint small">
                  {r.definition.source === "builtin" && r.definition.builtin_mode
                    ? `用于${MODE_DISPLAY_LABELS[r.definition.builtin_mode] ?? r.definition.builtin_mode}模式`
                    : r.definition.author || "企业预置"}
                  {r.definition.forked_from_role_id
                    ? ` · 复制自 ${r.definition.forked_from_role_id}`
                    : ""}
                </div>
              </button>
            );
          })}
        </div>
      )}

      {/* Mode Config Read-only Modal */}
      <Modal
        open={modeConfigModalOpen}
        onClose={() => setModeConfigModalOpen(false)}
        title={`模式与角色默认配置 · ${activeProject.name}`}
        size="lg"
        footer={
          <>
            <span className="faint small grow">
              {modeConfigView?.from_cloud ? "来自云端实时配置" : "离线本地基线"} · 版本{" "}
              {modeConfigView?.config.mode_config_revision ?? "—"}
            </span>
            <Button
              size="sm"
              disabled={busy}
              onClick={() => void loadCatalogAndModeConfig()}
            >
              <Icon name="refresh" size="sm" />
              刷新
            </Button>
            <Button onClick={() => setModeConfigModalOpen(false)}>关闭</Button>
          </>
        }
      >
        {modeConfigView && (
          <div className="col" style={{ gap: 12 }}>
            {modeConfigView.diversity_warnings.length > 0 && (
              <Notice tone="warn">{modeConfigView.diversity_warnings.join("；")}</Notice>
            )}
            {modeConfigView.cloud_error && (
              <Notice tone="info">云端提示：{modeConfigView.cloud_error}</Notice>
            )}
            <div className="grid2">
              {Object.entries(modeConfigView.config.modes).map(([modeKey, list]) => (
                <div key={modeKey} className="section" style={{ marginBottom: 0 }}>
                  <div className="section-h">
                    <h3>{MODE_DISPLAY_LABELS[modeKey] ?? modeKey}模式</h3>
                  </div>
                  <div className="section-b col" style={{ gap: 6 }}>
                    {list.map((a) => (
                      <div key={`${modeKey}-${a.role_id}`} className="row small">
                        <AgentAvatar cli={a.cli} size="sm" off={!a.available} />
                        <b className="grow">{a.role_name || a.role_id}</b>
                        <span className="faint">{cliDisplayName(a.cli)}</span>
                        <span className="mono faint">{a.model_id}</span>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
