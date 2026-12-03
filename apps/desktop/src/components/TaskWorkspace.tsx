import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ArtifactPanel, type ArtifactBundleView, type ArtifactTab } from "./ArtifactPanel";
import type { AuthorizedProjectSummary, LocalProjectSummary } from "./RoleWorkspace";

export type TaskMode = "research" | "design" | "dev" | "test" | "ops" | "custom";
export type ApprovalMode = "manual" | "auto" | "full_access";
export type CliEngine = "codex" | "opencode" | "hermes";

export interface StagedAttachment {
  attachment_id: string;
  kind: "doc" | "img" | "link";
  name: string;
  stored_path: string | null;
  url: string | null;
  size_bytes: number;
  mime_type: string | null;
  sha256: string | null;
  fetch_status: string | null;
}

export interface TaskReferenceChip {
  kind: "role" | "file" | "artifact" | "knowledge" | "task";
  id: string;
  label: string;
}

export interface VisionRoleDelivery {
  role_id: string;
  role_name: string;
  model_id: string;
  supports_vision: boolean;
  delivered_as: string;
  placeholder_text: string | null;
}

export interface TimelineEvent {
  event_id: string;
  kind: string;
  timestamp: string;
  actor_role_id: string | null;
  actor_role_name: string | null;
  actor_cli: CliEngine | null;
  text: string;
  attachments: StagedAttachment[];
  references: TaskReferenceChip[];
  vision_deliveries: VisionRoleDelivery[];
  approval_mode: ApprovalMode | null;
}

export interface TaskParticipantView {
  role_id: string;
  role_version_id: string;
  role_name: string;
  cli: CliEngine;
  model_id: string;
  position: string;
  optional: boolean;
  available: boolean;
  unavailable_reason: string | null;
  model_supports_vision: boolean;
  role_requires_vision: boolean;
  effective_capabilities: {
    compatible: boolean;
    unsandboxed_shell_notice: string | null;
  };
}

export interface ApprovalModeOption {
  mode: ApprovalMode;
  selectable: boolean;
  disabled_reason: string | null;
}

export interface PermissionPromptItem {
  code: string;
  severity: "blocking" | "warning" | "info";
  message: string;
  action_hint: string | null;
  read_only_allowed: boolean;
}

export interface MentionOptionView {
  group: "角色" | "资料" | "成果" | "知识" | "任务";
  id: string;
  label: string;
  subtitle: string;
  insert_text: string;
  cli: CliEngine | null;
  role_id: string | null;
  artifact_id: string | null;
  artifact_version: number | null;
  evidence_id: string | null;
  knowledge_snapshot_id: string | null;
  referenced_task_id: string | null;
}

export interface SlashCommandOptionView {
  group: string;
  id: string;
  label: string;
  subtitle: string;
  action: "perm" | "send" | "compare" | "export" | "pause" | "stop";
  insert_text: string;
}

export interface TaskModeConfigSession {
  task_id: string;
  project_id: string;
  mode: TaskMode;
  latest_revision: string;
  frozen_revision: string | null;
}

export interface TaskSessionView {
  task_id: string;
  project_id: string;
  mode: TaskMode;
  title: string;
  title_auto: boolean;
  title_edited: boolean;
  state: string;
  created_at: string;
  updated_at: string;
  active_run_id: string | null;
  mode_config_session: TaskModeConfigSession;
  participants: TaskParticipantView[];
  diversity_warnings: string[];
  approval_mode: ApprovalMode;
  approval_options: ApprovalModeOption[];
  approval_warning: string | null;
  always_confirm_actions: string[];
  permission_prompts: PermissionPromptItem[];
  staged_attachments: StagedAttachment[];
  timeline: TimelineEvent[];
  project_materials: string[];
  project_artifacts: ArtifactBundleView[];
  pinned_knowledge_snapshot_id: string | null;
  mention_items: MentionOptionView[];
  slash_commands: SlashCommandOptionView[];
  process_spawned: boolean;
  model_quota_consumed: boolean;
}

interface ModeConfigChangeNotice {
  old_revision: string;
  new_revision: string;
  summary: string;
}

interface SendTaskMessageOutcome {
  status: "sent" | "requires_mode_config_confirmation" | "requires_no_vision_confirmation" | "blocked";
  mode_config_notice: ModeConfigChangeNotice | null;
  warning_message: string | null;
  blocking_reasons: string[];
  session: TaskSessionView;
  registered_run_id: string | null;
}

interface DraftModeCheckView {
  changed: boolean;
  notice: ModeConfigChangeNotice | null;
  session: TaskSessionView;
}

interface TaskWorkspaceProps {
  activeProject: AuthorizedProjectSummary | null;
  localProject: LocalProjectSummary;
  busy: boolean;
  setBusy: (v: boolean) => void;
  setErrorMsg: (v: string | null) => void;
}

const MODE_LABELS: Record<TaskMode, string> = {
  research: "调研",
  design: "设计",
  dev: "开发",
  test: "测试",
  ops: "运维",
  custom: "自定义",
};

const MODE_DESCRIPTIONS: Record<TaskMode, string> = {
  research: "由研究员（Hermes）检索知识与受控资料，输出有引用的报告、问卷或计划",
  design: "业务分析师与架构分析师协作并互审，无源码时保持只读契约",
  dev: "按需取码与独立工作树，代码实现、测试与审查（需 repository.checkout 与 GitLab PAT）",
  test: "由测试工程师对黑盒接口或已有源码执行测试",
  ops: "故障定位与受管部署审批（严禁 Hermes，需 environment.deploy）",
  custom: "自定义工作流与角色组合（完整编排将于第 25 步接入）",
};

const APPROVAL_LABELS: Record<ApprovalMode, { title: string; desc: string }> = {
  manual: {
    title: "手动审批",
    desc: "每次写文件、调用工具、联网与命令均询问",
  },
  auto: {
    title: "自动审批",
    desc: "受管范围内写入与非联网工具自动执行；联网、越界与无沙箱 Shell 仍询问",
  },
  full_access: {
    title: "完全权限",
    desc: "实际生效能力内免逐次询问（始终确认清单仍逐次确认）",
  },
};

const STATE_LABELS: Record<string, string> = {
  draft: "草稿 · 空会话",
  ready: "已就绪",
  running: "进行中",
  waiting_user: "已暂停",
  waiting_dependency: "等待依赖",
  reviewing: "审查中",
  succeeded: "已完成",
  failed: "失败",
  cancelled: "已停止",
  outcome_unknown: "停止待核实",
};

const STARTER_PROMPTS: Record<TaskMode, string[]> = {
  research: [
    "梳理本项目现有需求材料，输出包含引用来源与证据缺口的调研报告",
    "分析行业对账与异常核销流程，给出可行落地方案",
  ],
  design: [
    "基于已确认的调研范围，编写功能设计文档与接口契约",
    "评估新模块对既有业务口径的影响并梳理边界条件",
  ],
  dev: [
    "按设计文档实现差异原因码接口，并补充单元测试",
    "排查金额校验边界问题并准备独立检查点",
  ],
  test: [
    "对关键接口设计黑盒测试用例并执行验证",
    "针对近期改动执行回归测试并输出测试结论",
  ],
  ops: [
    "排查服务 5xx 升高原因（只读日志诊断）",
    "检查环境版本、配置一致性并拟定发布验证标准",
  ],
  custom: ["根据附件材料明确执行目标与协作要求"],
};

type PopupState = {
  type: "@" | "/";
  query: string;
  start: number;
  caretEnd: number;
  index: number;
  groupFilter: "" | "角色" | "资料" | "成果" | "知识" | "任务";
} | null;

function cliLabel(cli: CliEngine): string {
  if (cli === "hermes") return "Hermes";
  if (cli === "opencode") return "OpenCode";
  return "Codex";
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function TaskWorkspace({
  activeProject,
  localProject,
  busy,
  setBusy,
  setErrorMsg,
}: TaskWorkspaceProps) {
  const [sessions, setSessions] = useState<TaskSessionView[]>([]);
  const [selectedTaskId, setSelectedTaskId] = useState<string | null>(null);
  const [modeFilter, setModeFilter] = useState<"all" | TaskMode>("all");
  const [showNewModal, setShowNewModal] = useState(false);
  const [newTaskMode, setNewTaskMode] = useState<TaskMode>("research");

  const [draftText, setDraftText] = useState("");
  const [selectedRefs, setSelectedRefs] = useState<TaskReferenceChip[]>([]);
  const [targetRoleId, setTargetRoleId] = useState<string | null>(null);
  const [readOnlyDiagnosis, setReadOnlyDiagnosis] = useState(false);

  const [plusMenuOpen, setPlusMenuOpen] = useState(false);
  const [permMenuOpen, setPermMenuOpen] = useState(false);
  const [linkInputOpen, setLinkInputOpen] = useState(false);
  const [linkUrlInput, setLinkUrlInput] = useState("");
  const [popup, setPopup] = useState<PopupState>(null);

  const [renaming, setRenaming] = useState(false);
  const [titleInput, setTitleInput] = useState("");

  const [sessionNotice, setSessionNotice] = useState<string | null>(null);
  const [pendingModeConfigConfirm, setPendingModeConfigConfirm] = useState<ModeConfigChangeNotice | null>(
    null,
  );
  const [pendingNoVisionConfirm, setPendingNoVisionConfirm] = useState<string | null>(null);

  const [artifactPanelOpen, setArtifactPanelOpen] = useState(false);
  const [artifactTab, setArtifactTab] = useState<ArtifactTab>("content");
  const [selectedArtifactId, setSelectedArtifactId] = useState<string | null>(null);

  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const docInputRef = useRef<HTMLInputElement | null>(null);
  const imgInputRef = useRef<HTMLInputElement | null>(null);
  const isComposingRef = useRef(false);

  const activeSession = useMemo(
    () => sessions.find((s) => s.task_id === selectedTaskId) ?? null,
    [sessions, selectedTaskId],
  );

  const upsertSessionInList = useCallback((updated: TaskSessionView) => {
    setSessions((prev) => {
      const idx = prev.findIndex((x) => x.task_id === updated.task_id);
      if (idx === -1) return [updated, ...prev];
      const next = [...prev];
      next[idx] = updated;
      return next;
    });
  }, []);

  const loadSessions = useCallback(async () => {
    try {
      const list = await invoke<TaskSessionView[]>("list_task_sessions", {
        projectId: localProject.project_id,
      });
      setSessions(list);
      setSelectedTaskId((cur) => {
        if (cur && list.some((s) => s.task_id === cur)) return cur;
        return list[0]?.task_id ?? null;
      });
    } catch (err) {
      setErrorMsg(String(err));
    }
  }, [localProject.project_id, setErrorMsg]);

  useEffect(() => {
    setSelectedRefs([]);
    setTargetRoleId(null);
    setDraftText("");
    setPendingModeConfigConfirm(null);
    setPendingNoVisionConfirm(null);
    setSessionNotice(null);
    void loadSessions();
  }, [loadSessions]);

  const activeSessionState = activeSession?.state;

  // Check draft mode_config updates when selecting a draft task.
  useEffect(() => {
    if (!selectedTaskId || activeSessionState !== "draft") return;
    let cancelled = false;
    void invoke<DraftModeCheckView>("check_draft_mode_config", {
      taskId: selectedTaskId,
    })
      .then((res) => {
        if (cancelled) return;
        upsertSessionInList(res.session);
        if (res.changed && res.notice) {
          setPendingModeConfigConfirm(res.notice);
          setSessionNotice(res.notice.summary);
        }
      })
      .catch(() => {
        // Offline or local-only fallback already cached in session.
      });
    return () => {
      cancelled = true;
    };
  }, [selectedTaskId, activeSessionState, upsertSessionInList]);

  const filteredSessions = useMemo(() => {
    if (modeFilter === "all") return sessions;
    return sessions.filter((s) => s.mode === modeFilter);
  }, [sessions, modeFilter]);

  const popupItems = useMemo(() => {
    if (!popup || !activeSession) return [];
    const q = popup.query.toLowerCase();
    if (popup.type === "@") {
      return activeSession.mention_items.filter(
        (m) =>
          (!popup.groupFilter || m.group === popup.groupFilter) &&
          m.label.toLowerCase().includes(q),
      );
    }
    return activeSession.slash_commands.filter((c) => c.label.toLowerCase().includes(q));
  }, [popup, activeSession]);

  function detectTrigger(value: string, caret: number) {
    const before = value.slice(0, caret);
    const match = before.match(/(^|\s)([@/])([^\s@/]*)$/);
    if (match) {
      const triggerChar = match[2] as "@" | "/";
      const query = match[3];
      const start = caret - query.length - 1;
      setPopup((prev) => {
        const same = prev && prev.start === start && prev.type === triggerChar;
        return {
          type: triggerChar,
          query,
          start,
          caretEnd: caret,
          index: same ? prev.index : 0,
          groupFilter: same ? prev.groupFilter : "",
        };
      });
    } else {
      setPopup(null);
    }
  }

  function focusTextarea(caretPos?: number) {
    requestAnimationFrame(() => {
      const ta = textareaRef.current;
      if (!ta) return;
      ta.focus();
      const pos = caretPos ?? ta.value.length;
      ta.setSelectionRange(pos, pos);
    });
  }

  async function handleCreateTask() {
    setErrorMsg(null);
    setSessionNotice(null);
    setBusy(true);
    try {
      const created = await invoke<TaskSessionView>("create_task_session", {
        mode: newTaskMode,
      });
      upsertSessionInList(created);
      setSelectedTaskId(created.task_id);
      setShowNewModal(false);
      setDraftText("");
      setSelectedRefs([]);
      setTargetRoleId(null);
      setPendingModeConfigConfirm(null);
      setPendingNoVisionConfirm(null);
      setReadOnlyDiagnosis(false);
      focusTextarea(0);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveRename() {
    if (!activeSession) return;
    const trimmed = titleInput.trim();
    setRenaming(false);
    if (!trimmed || trimmed === activeSession.title) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const updated = await invoke<TaskSessionView>("rename_task_session", {
        taskId: activeSession.task_id,
        title: trimmed,
      });
      upsertSessionInList(updated);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSwitchApprovalMode(mode: ApprovalMode) {
    if (!activeSession) return;
    setErrorMsg(null);
    setPermMenuOpen(false);
    setBusy(true);
    try {
      const updated = await invoke<TaskSessionView>("switch_task_approval_mode", {
        taskId: activeSession.task_id,
        mode,
      });
      upsertSessionInList(updated);
      setSessionNotice(`审批模式已切换为「${APPROVAL_LABELS[mode].title}」（已记录任务日志）`);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleFileSelected(kind: "doc" | "img", file: File | null) {
    if (!file || !activeSession) return;
    setErrorMsg(null);
    setPlusMenuOpen(false);
    setBusy(true);
    try {
      const buf = await file.arrayBuffer();
      const bytes = Array.from(new Uint8Array(buf));
      const updated = await invoke<TaskSessionView>("stage_task_attachment", {
        taskId: activeSession.task_id,
        kind,
        filename: file.name,
        bytes,
        mimeType: file.type || null,
      });
      upsertSessionInList(updated);
      setPendingNoVisionConfirm(null);
      if (kind === "doc") {
        setSessionNotice(`文档「${file.name}」已复制到项目 materials/ 目录`);
      }
      focusTextarea();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleAttachLink() {
    if (!activeSession || !linkUrlInput.trim()) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const updated = await invoke<TaskSessionView>("attach_task_link", {
        taskId: activeSession.task_id,
        url: linkUrlInput.trim(),
      });
      upsertSessionInList(updated);
      setLinkUrlInput("");
      setLinkInputOpen(false);
      setSessionNotice("链接已通过 ToolBroker 受控抓取并附带至本条消息");
      focusTextarea();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRemoveAttachment(attachmentId: string) {
    if (!activeSession) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const updated = await invoke<TaskSessionView>("remove_task_attachment", {
        taskId: activeSession.task_id,
        attachmentId,
      });
      upsertSessionInList(updated);
      setPendingNoVisionConfirm(null);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handlePauseTask() {
    if (!activeSession) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const updated = await invoke<TaskSessionView>("pause_task_session", {
        taskId: activeSession.task_id,
      });
      upsertSessionInList(updated);
      setSessionNotice("已请求暂停：当前步骤结束后暂停");
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleStopTask(confirmedStopped: boolean) {
    if (!activeSession) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const updated = await invoke<TaskSessionView>("stop_task_session", {
        taskId: activeSession.task_id,
        confirmedStopped,
      });
      upsertSessionInList(updated);
      setSessionNotice(
        confirmedStopped
          ? "任务已停止并释放写锁"
          : "停止未确认退出：任务处于 outcome_unknown（停止待核实），写锁保持中",
      );
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSendMessage(opts?: {
    confirmModeConfigUpdate?: boolean;
    acknowledgeNoVision?: boolean;
    overrideText?: string;
    slashCommand?: string;
  }) {
    if (!activeSession) return;
    const textToSend = opts?.overrideText ?? draftText;
    setErrorMsg(null);
    setBusy(true);
    try {
      const res = await invoke<SendTaskMessageOutcome>("send_task_message", {
        request: {
          task_id: activeSession.task_id,
          text: textToSend,
          target_role_id: targetRoleId,
          references: selectedRefs,
          slash_command: opts?.slashCommand ?? null,
          confirm_mode_config_update: opts?.confirmModeConfigUpdate ?? false,
          acknowledge_no_vision: opts?.acknowledgeNoVision ?? false,
          read_only_diagnosis: readOnlyDiagnosis,
        },
      });
      upsertSessionInList(res.session);

      if (res.status === "requires_mode_config_confirmation") {
        setPendingModeConfigConfirm(res.mode_config_notice);
        setSessionNotice(res.warning_message ?? "管理员配置已更新，请确认后再发送");
      } else if (res.status === "requires_no_vision_confirmation") {
        setPendingNoVisionConfirm(
          res.warning_message ?? "当前任务没有支持视觉的角色/模型，确认仅传占位文字？",
        );
      } else if (res.status === "blocked") {
        setErrorMsg(res.blocking_reasons.join("；") || res.warning_message || "发送被权限规则拦截");
      } else if (res.status === "sent") {
        setDraftText("");
        setSelectedRefs([]);
        setTargetRoleId(null);
        setPendingModeConfigConfirm(null);
        setPendingNoVisionConfirm(null);
        setPopup(null);
        setSessionNotice(
          res.registered_run_id
            ? `消息已发送，Run ${res.registered_run_id} 已注册至 ApprovalService 与 ToolBroker`
            : "消息已发送",
        );
      }
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  function handlePickPopupItem(idx: number) {
    if (!popup || !activeSession) return;
    const items = popupItems;
    const item = items[idx];
    if (!item) return;

    if (popup.type === "@") {
      const m = item as MentionOptionView;
      const ins = `${m.insert_text} `;
      const next =
        draftText.slice(0, popup.start) + ins + draftText.slice(popup.caretEnd);
      setDraftText(next);
      const nextCaret = popup.start + ins.length;
      if (m.group === "角色" && m.role_id) {
        setTargetRoleId(m.role_id);
        setSelectedRefs((prev) =>
          prev.some((r) => r.kind === "role" && r.id === m.role_id)
            ? prev
            : [...prev, { kind: "role", id: m.role_id!, label: m.label }],
        );
      } else if (m.group === "资料") {
        setSelectedRefs((prev) =>
          prev.some((r) => r.kind === "file" && r.id === m.id)
            ? prev
            : [...prev, { kind: "file", id: m.id, label: m.label }],
        );
      } else if (m.group === "成果") {
        setSelectedRefs((prev) =>
          prev.some((r) => r.kind === "artifact" && r.id === m.id)
            ? prev
            : [...prev, { kind: "artifact", id: m.id, label: m.label }],
        );
      } else if (m.group === "知识") {
        setSelectedRefs((prev) =>
          prev.some((r) => r.kind === "knowledge" && r.id === m.id)
            ? prev
            : [...prev, { kind: "knowledge", id: m.id, label: m.label }],
        );
      } else if (m.group === "任务") {
        setSelectedRefs((prev) =>
          prev.some((r) => r.kind === "task" && r.id === m.id)
            ? prev
            : [...prev, { kind: "task", id: m.id, label: m.label }],
        );
      }
      setPopup(null);
      focusTextarea(nextCaret);
      return;
    }

    const cmd = item as SlashCommandOptionView;
    const stripped =
      draftText.slice(0, popup.start) + draftText.slice(popup.caretEnd);
    setPopup(null);

    if (cmd.action === "perm") {
      setDraftText(stripped);
      setPermMenuOpen(true);
      return;
    }
    if (cmd.action === "pause") {
      setDraftText(stripped);
      void handlePauseTask();
      return;
    }
    if (cmd.action === "stop") {
      setDraftText(stripped);
      void handleStopTask(true);
      return;
    }
    if (cmd.action === "compare") {
      setDraftText(stripped);
      setArtifactTab("diff");
      setArtifactPanelOpen(true);
      return;
    }
    if (cmd.action === "export") {
      setDraftText(stripped);
      setArtifactTab("export");
      setArtifactPanelOpen(true);
      return;
    }
    if (cmd.action === "send") {
      const nextText =
        draftText.slice(0, popup.start) + `${cmd.insert_text} ` + draftText.slice(popup.caretEnd);
      setDraftText(nextText);
      focusTextarea(popup.start + cmd.insert_text.length + 1);
    }
  }

  function startMentionFromMenu(groupFilter: "角色" | "资料" | "成果" | "知识" | "任务") {
    setPlusMenuOpen(false);
    const sep = draftText && !/\s$/.test(draftText) ? " " : "";
    const next = `${draftText}${sep}@`;
    const start = next.length - 1;
    setDraftText(next);
    setPopup({
      type: "@",
      query: "",
      start,
      caretEnd: next.length,
      index: 0,
      groupFilter,
    });
    focusTextarea(next.length);
  }

  function startSlashFromMenu() {
    setPlusMenuOpen(false);
    const sep = draftText && !/\s$/.test(draftText) ? " " : "";
    const next = `${draftText}${sep}/`;
    const start = next.length - 1;
    setDraftText(next);
    setPopup({
      type: "/",
      query: "",
      start,
      caretEnd: next.length,
      index: 0,
      groupFilter: "",
    });
    focusTextarea(next.length);
  }

  return (
    <section className="task-workspace">
      <aside className="task-list-pane">
        <div className="task-list-head">
          <button
            type="button"
            className="primary-btn"
            style={{ width: "100%" }}
            onClick={() => setShowNewModal(true)}
            disabled={busy}
          >
            + 新建任务
          </button>
          <div className="mode-filter-row">
            {(["all", "research", "design", "dev", "test", "ops", "custom"] as const).map((m) => (
              <button
                key={m}
                type="button"
                className={`filter-chip ${modeFilter === m ? "active" : ""}`}
                onClick={() => setModeFilter(m)}
              >
                {m === "all" ? "全部" : MODE_LABELS[m]}
              </button>
            ))}
          </div>
        </div>

        <div className="task-list-scroll">
          {filteredSessions.length === 0 ? (
            <div className="muted" style={{ fontSize: 13, padding: "12px 4px" }}>
              当前项目下暂无{modeFilter === "all" ? "" : MODE_LABELS[modeFilter]}任务。点击「新建任务」创建空会话。
            </div>
          ) : (
            filteredSessions.map((s) => (
              <button
                key={s.task_id}
                type="button"
                className={`task-item-card ${s.task_id === selectedTaskId ? "active" : ""}`}
                onClick={() => {
                  setSelectedTaskId(s.task_id);
                  setRenaming(false);
                  setPendingModeConfigConfirm(null);
                  setPendingNoVisionConfirm(null);
                  setSessionNotice(null);
                }}
              >
                <div className="task-item-title">{s.title}</div>
                <div className="task-item-meta">
                  <span className="badge-soft">{MODE_LABELS[s.mode]}</span>
                  <span>{STATE_LABELS[s.state] ?? s.state}</span>
                </div>
              </button>
            ))
          )}
        </div>
      </aside>

      <div className="task-session-pane">
        {!activeSession ? (
          <div className="content-card" style={{ textAlign: "center", padding: "48px 24px" }}>
            <h2>选择或新建一个任务会话</h2>
            <p className="muted" style={{ margin: "10px 0 18px" }}>
              新建任务只创建一个空会话，不启动任何角色进程、不消耗模型额度；输入目标并发送第一条消息后角色才开始工作。
            </p>
            <button
              type="button"
              className="primary-btn"
              onClick={() => setShowNewModal(true)}
              disabled={busy}
            >
              + 新建任务
            </button>
          </div>
        ) : (
          <div className="session-container">
            <header className="session-header">
              <div className="session-title-row">
                <span className="badge">{MODE_LABELS[activeSession.mode]}</span>
                {renaming ? (
                  <input
                    type="text"
                    className="title-edit-input"
                    value={titleInput}
                    placeholder="输入任务标题，Enter 保存，Esc 取消"
                    autoFocus
                    onChange={(e) => setTitleInput(e.target.value)}
                    onCompositionStart={() => {
                      isComposingRef.current = true;
                    }}
                    onCompositionEnd={() => {
                      isComposingRef.current = false;
                    }}
                    onBlur={() => void handleSaveRename()}
                    onKeyDown={(e) => {
                      if (e.nativeEvent.isComposing || isComposingRef.current) return;
                      if (e.key === "Enter") {
                        e.preventDefault();
                        void handleSaveRename();
                      } else if (e.key === "Escape") {
                        e.preventDefault();
                        setRenaming(false);
                      }
                    }}
                  />
                ) : (
                  <div className="session-title-wrap">
                    <h2>{activeSession.title}</h2>
                    {activeSession.state === "draft" && !activeSession.title_edited && (
                      <span className="pill-tag">发送第一条消息后自动命名</span>
                    )}
                    {activeSession.title_auto && <span className="pill-tag">自动命名</span>}
                    <button
                      type="button"
                      className="btn-inline"
                      onClick={() => {
                        setTitleInput(activeSession.title === "新任务" ? "" : activeSession.title);
                        setRenaming(true);
                      }}
                    >
                      重命名
                    </button>
                  </div>
                )}
                <span className="pill-ok">{STATE_LABELS[activeSession.state] ?? activeSession.state}</span>
                <span className="pill-tag">
                  配置版本：
                  {activeSession.mode_config_session.frozen_revision
                    ? `${activeSession.mode_config_session.frozen_revision}（已冻结）`
                    : `${activeSession.mode_config_session.latest_revision}（首轮发送冻结）`}
                </span>
                {activeSession.pinned_knowledge_snapshot_id && (
                  <span className="pill-tag" title="本任务固定的知识库快照（不混合多个 commit）">
                    知识快照：<code>{activeSession.pinned_knowledge_snapshot_id}</code>
                  </span>
                )}
                <button
                  type="button"
                  className={`btn-inline ${artifactPanelOpen ? "active" : ""}`}
                  onClick={() => setArtifactPanelOpen((v) => !v)}
                >
                  成果与审查 ({activeSession.project_artifacts.length})
                </button>
              </div>

              <div className="participant-strip">
                {activeSession.participants.length === 0 ? (
                  <span className="muted" style={{ fontSize: 12 }}>
                    当前模式尚未配置参与者
                  </span>
                ) : (
                  activeSession.participants.map((p) => (
                    <span
                      key={p.role_id}
                      className="crew-pill"
                      title="角色、CLI 与模型由管理员配置下发（只读）"
                    >
                      <strong>{p.role_name}</strong>
                      <span className="pill-tag">{cliLabel(p.cli)}</span>
                      <code>{p.model_id}</code>
                      {p.role_requires_vision && p.model_supports_vision ? (
                        <span className="pill-ok">支持视觉</span>
                      ) : (
                        <span className="pill-tag">无视觉</span>
                      )}
                      {!p.available && <span className="pill-warn">模型不可用</span>}
                    </span>
                  ))
                )}
              </div>

              {activeSession.diversity_warnings.map((w) => (
                <div key={w} className="warn-banner" style={{ marginTop: 8 }}>
                  同模型提示：{w}
                </div>
              ))}

              {activeSession.permission_prompts.length > 0 && (
                <div className="permission-stack">
                  {activeSession.permission_prompts.map((p) => (
                    <div
                      key={p.code + p.message}
                      className={
                        p.severity === "blocking"
                          ? "error-banner"
                          : p.severity === "warning"
                            ? "warn-banner"
                            : "info-box"
                      }
                    >
                      <div>
                        <strong>{p.severity === "blocking" ? "权限/凭据提示：" : "提示："}</strong>
                        {p.message}
                      </div>
                      {p.action_hint && <div style={{ fontSize: 12 }}>{p.action_hint}</div>}
                    </div>
                  ))}
                  {activeSession.permission_prompts.some(
                    (p) => p.severity === "blocking" && p.read_only_allowed,
                  ) && (
                    <label className="checkbox-label" style={{ marginTop: 4 }}>
                      <input
                        type="checkbox"
                        checked={readOnlyDiagnosis}
                        onChange={(e) => setReadOnlyDiagnosis(e.target.checked)}
                      />
                      仅执行只读诊断（不触发源码取码或环境部署）
                    </label>
                  )}
                </div>
              )}

              {sessionNotice && <div className="info-box">{sessionNotice}</div>}
            </header>

            <div className="timeline-scroll">
              {activeSession.state === "draft" && activeSession.timeline.length === 0 ? (
                <div className="draft-empty-guide">
                  <div className="info-box">
                    <div>
                      <strong>空会话已就绪</strong> · 尚未启动任何 CLI 进程（<code>process_spawned: false</code>），未消耗模型额度（<code>model_quota_consumed: false</code>）。
                    </div>
                    <div>
                      项目审批上限：<code>{activeProject?.approval_mode_ceiling ?? "manual"}</code> · 外网访问：
                      <code>{activeProject?.external_network_enabled ? "已开启" : "已关闭"}</code>
                    </div>
                  </div>
                  <div className="starter-row">
                    {STARTER_PROMPTS[activeSession.mode].map((tip) => (
                      <button
                        key={tip}
                        type="button"
                        className="starter-chip"
                        onClick={() => {
                          setDraftText(tip);
                          focusTextarea(tip.length);
                        }}
                      >
                        示例：{tip}
                      </button>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="timeline-list">
                  {activeSession.timeline.map((ev) => (
                    <div key={ev.event_id} className={`timeline-event kind-${ev.kind}`}>
                      <div className="event-meta">
                        <strong>
                          {ev.kind === "user"
                            ? ev.actor_role_name ?? "我"
                            : ev.kind === "perm"
                              ? "审批模式"
                              : ev.actor_role_name
                                ? `${ev.actor_role_name} (${ev.actor_cli ? cliLabel(ev.actor_cli) : ""})`
                                : "系统"}
                        </strong>
                        <span className="muted" style={{ fontSize: 11 }}>
                          {ev.timestamp}
                        </span>
                      </div>
                      <div className="event-body">{ev.text}</div>
                      {ev.attachments.length > 0 && (
                        <div className="chip-wrap">
                          {ev.attachments.map((att) => (
                            <span key={att.attachment_id} className="att-chip">
                              [{att.kind === "doc" ? "文档→materials/" : att.kind === "img" ? "图片" : "链接"}]{" "}
                              {att.name} ({formatBytes(att.size_bytes)})
                            </span>
                          ))}
                        </div>
                      )}
                      {ev.references.length > 0 && (
                        <div className="chip-wrap">
                          {ev.references.map((r) => (
                            <span key={`${r.kind}:${r.id}`} className="att-chip">
                              @{r.label}
                            </span>
                          ))}
                        </div>
                      )}
                      {ev.kind === "user" && ev.vision_deliveries.length > 0 && (
                        <div className="vision-note">
                          图片投递策略：
                          {ev.vision_deliveries
                            .map((v) =>
                              v.delivered_as === "image"
                                ? `${v.role_name}（已传图片）`
                                : `${v.role_name}（仅占位文字：${v.placeholder_text}）`,
                            )
                            .join("；")}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {pendingModeConfigConfirm && (
              <div className="warn-banner" style={{ marginBottom: 8 }}>
                <div>
                  <strong>空会话期间管理员配置已更新：</strong>
                  {pendingModeConfigConfirm.summary}
                </div>
                <div className="inline-row">
                  <button
                    type="button"
                    className="primary-btn"
                    onClick={() => void handleSendMessage({ confirmModeConfigUpdate: true })}
                    disabled={busy}
                  >
                    确认新配置并发送
                  </button>
                  <button
                    type="button"
                    className="btn-inline"
                    onClick={() => setPendingModeConfigConfirm(null)}
                  >
                    暂不发送
                  </button>
                </div>
              </div>
            )}

            {pendingNoVisionConfirm && (
              <div className="warn-banner" style={{ marginBottom: 8 }}>
                <div>{pendingNoVisionConfirm}</div>
                <div className="inline-row">
                  <button
                    type="button"
                    className="primary-btn"
                    onClick={() => void handleSendMessage({ acknowledgeNoVision: true })}
                    disabled={busy}
                  >
                    确认仅传占位文字并发送
                  </button>
                  <button
                    type="button"
                    className="btn-inline"
                    onClick={() => setPendingNoVisionConfirm(null)}
                  >
                    取消
                  </button>
                </div>
              </div>
            )}

            <div className="composer-box">
              {(activeSession.staged_attachments.length > 0 ||
                selectedRefs.length > 0 ||
                targetRoleId) && (
                <div className="chip-wrap" style={{ marginBottom: 8 }}>
                  {targetRoleId && (
                    <span className="pill-ok">
                      优先处理：@
                      {activeSession.participants.find((p) => p.role_id === targetRoleId)?.role_name ??
                        targetRoleId}
                      <button
                        type="button"
                        className="chip-x"
                        onClick={() => setTargetRoleId(null)}
                      >
                        ×
                      </button>
                    </span>
                  )}
                  {activeSession.staged_attachments.map((att) => (
                    <span key={att.attachment_id} className="att-chip">
                      {att.kind === "doc" ? "文档" : att.kind === "img" ? "图片" : "链接"}：{att.name}
                      <button
                        type="button"
                        className="chip-x"
                        onClick={() => void handleRemoveAttachment(att.attachment_id)}
                      >
                        ×
                      </button>
                    </span>
                  ))}
                  {selectedRefs.map((r) => (
                    <span key={`${r.kind}:${r.id}`} className="att-chip">
                      @{r.label}
                      <button
                        type="button"
                        className="chip-x"
                        onClick={() =>
                          setSelectedRefs((prev) =>
                            prev.filter((x) => !(x.kind === r.kind && x.id === r.id)),
                          )
                        }
                      >
                        ×
                      </button>
                    </span>
                  ))}
                </div>
              )}

              {linkInputOpen && (
                <div className="inline-row" style={{ marginBottom: 8 }}>
                  <input
                    type="url"
                    placeholder="输入需要受控抓取的 https:// 链接"
                    value={linkUrlInput}
                    onChange={(e) => setLinkUrlInput(e.target.value)}
                    disabled={busy}
                  />
                  <button
                    type="button"
                    className="primary-btn"
                    onClick={() => void handleAttachLink()}
                    disabled={busy || !linkUrlInput.trim()}
                  >
                    受控抓取并附带
                  </button>
                  <button
                    type="button"
                    className="btn-inline"
                    onClick={() => setLinkInputOpen(false)}
                  >
                    取消
                  </button>
                </div>
              )}

              {popup && (
                <div className="composer-popover">
                  <div className="popover-header">
                    <span>
                      {popup.type === "@"
                        ? popup.groupFilter
                          ? `引用${popup.groupFilter}`
                          : "引用 @角色、@资料、@成果、@知识 或 @任务"
                        : "内置 / 命令（不含市场技能）"}
                    </span>
                    <span className="muted" style={{ fontSize: 11 }}>
                      ↑↓ 选择 · Enter/Tab 确认 · Esc 关闭
                    </span>
                  </div>
                  {popupItems.length === 0 ? (
                    <div className="muted" style={{ padding: 10, fontSize: 12 }}>
                      没有匹配项
                    </div>
                  ) : (
                    popupItems.map((item, idx) => (
                      <button
                        key={item.id}
                        type="button"
                        className={`popover-item ${idx === popup.index ? "active" : ""}`}
                        onMouseDown={(e) => {
                          e.preventDefault();
                          handlePickPopupItem(idx);
                        }}
                      >
                        <span className="pill-tag">{item.group}</span>
                        <div className="popover-item-text">
                          <div>
                            {popup.type}
                            {item.label}
                          </div>
                          <div className="muted" style={{ fontSize: 11 }}>
                            {item.subtitle}
                          </div>
                        </div>
                      </button>
                    ))
                  )}
                </div>
              )}

              <textarea
                ref={textareaRef}
                rows={activeSession.state === "draft" ? 4 : 2}
                value={draftText}
                disabled={busy}
                placeholder={
                  activeSession.state === "draft"
                    ? "描述要做什么、目标与要求；输入 @ 引用角色或资料，输入 / 使用命令"
                    : "补充说明、追问或要求修改；输入 @ 引用，输入 / 使用命令"
                }
                onCompositionStart={() => {
                  isComposingRef.current = true;
                }}
                onCompositionEnd={(e) => {
                  isComposingRef.current = false;
                  const target = e.currentTarget;
                  detectTrigger(target.value, target.selectionStart ?? target.value.length);
                }}
                onChange={(e) => {
                  const val = e.target.value;
                  setDraftText(val);
                  if (!e.nativeEvent || !(e.nativeEvent as InputEvent).isComposing) {
                    detectTrigger(val, e.target.selectionStart ?? val.length);
                  }
                }}
                onClick={(e) => {
                  const target = e.currentTarget;
                  detectTrigger(target.value, target.selectionStart ?? target.value.length);
                }}
                onKeyDown={(e) => {
                  if (e.nativeEvent.isComposing || isComposingRef.current) return;
                  if (popup) {
                    const n = popupItems.length;
                    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                      e.preventDefault();
                      if (n > 0) {
                        setPopup((prev) =>
                          prev
                            ? {
                                ...prev,
                                index:
                                  (prev.index + (e.key === "ArrowDown" ? 1 : n - 1)) % n,
                              }
                            : null,
                        );
                      }
                      return;
                    }
                    if ((e.key === "Enter" || e.key === "Tab") && n > 0) {
                      e.preventDefault();
                      handlePickPopupItem(popup.index);
                      return;
                    }
                    if (e.key === "Escape") {
                      e.preventDefault();
                      setPopup(null);
                      return;
                    }
                  }
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    void handleSendMessage();
                  }
                }}
              />

              <input
                ref={docInputRef}
                type="file"
                style={{ display: "none" }}
                onChange={(e) => {
                  const f = e.target.files?.[0] ?? null;
                  e.target.value = "";
                  void handleFileSelected("doc", f);
                }}
              />
              <input
                ref={imgInputRef}
                type="file"
                accept=".png,.jpg,.jpeg,.webp,.gif,image/*"
                style={{ display: "none" }}
                onChange={(e) => {
                  const f = e.target.files?.[0] ?? null;
                  e.target.value = "";
                  void handleFileSelected("img", f);
                }}
              />

              <div className="composer-toolbar">
                <div className="toolbar-anchor">
                  <button
                    type="button"
                    className={`btn-inline ${plusMenuOpen ? "active" : ""}`}
                    onClick={() => {
                      setPlusMenuOpen((v) => !v);
                      setPermMenuOpen(false);
                    }}
                    disabled={busy}
                  >
                    + 添加/引用
                  </button>
                  {plusMenuOpen && (
                    <div className="floating-menu">
                      <button
                        type="button"
                        className="menu-item"
                        onClick={() => docInputRef.current?.click()}
                      >
                        <strong>上传文档</strong>
                        <span className="muted">复制到项目 materials/ 再交给角色</span>
                      </button>
                      <button
                        type="button"
                        className="menu-item"
                        onClick={() => imgInputRef.current?.click()}
                      >
                        <strong>上传图片</strong>
                        <span className="muted">仅投递给支持视觉的角色与模型</span>
                      </button>
                      <button
                        type="button"
                        className="menu-item"
                        onClick={() => {
                          setPlusMenuOpen(false);
                          setLinkInputOpen(true);
                        }}
                      >
                        <strong>添加链接</strong>
                        <span className="muted">经 ToolBroker 受控抓取，遵守外网开关</span>
                      </button>
                      <hr className="menu-sep" />
                      <button
                        type="button"
                        className="menu-item"
                        onClick={() => startMentionFromMenu("角色")}
                      >
                        <strong>引用 @角色</strong>
                        <span className="muted">指定由哪位参与者先处理本条消息</span>
                      </button>
                      <button
                        type="button"
                        className="menu-item"
                        onClick={() => startMentionFromMenu("资料")}
                      >
                        <strong>引用 @资料</strong>
                        <span className="muted">引用 materials/ 中已有项目资料</span>
                      </button>
                      <button
                        type="button"
                        className="menu-item"
                        onClick={() => startMentionFromMenu("成果")}
                      >
                        <strong>引用 @成果</strong>
                        <span className="muted">引用本项目不可变成果及版本</span>
                      </button>
                      <button
                        type="button"
                        className="menu-item"
                        onClick={() => startMentionFromMenu("知识")}
                      >
                        <strong>引用 @知识</strong>
                        <span className="muted">引用云端文档、代码画像、表结构与缓存链接</span>
                      </button>
                      <button
                        type="button"
                        className="menu-item"
                        onClick={() => startMentionFromMenu("任务")}
                      >
                        <strong>引用 @任务</strong>
                        <span className="muted">引用同项目其他任务记录（按当前 ACL 复核）</span>
                      </button>
                      <button
                        type="button"
                        className="menu-item"
                        onClick={startSlashFromMenu}
                      >
                        <strong>使用 / 命令</strong>
                        <span className="muted">审批模式、暂停、停止、总结等</span>
                      </button>
                    </div>
                  )}
                </div>

                <div className="toolbar-anchor">
                  <button
                    type="button"
                    className={`btn-inline ${permMenuOpen ? "active" : ""}`}
                    onClick={() => {
                      setPermMenuOpen((v) => !v);
                      setPlusMenuOpen(false);
                    }}
                    disabled={busy}
                  >
                    审批：{APPROVAL_LABELS[activeSession.approval_mode].title} ▾
                  </button>
                  {permMenuOpen && (
                    <div className="floating-menu approval-menu">
                      {activeSession.approval_options.map((opt) => (
                        <button
                          key={opt.mode}
                          type="button"
                          className={`menu-item ${
                            activeSession.approval_mode === opt.mode ? "selected" : ""
                          }`}
                          disabled={!opt.selectable}
                          onClick={() => void handleSwitchApprovalMode(opt.mode)}
                        >
                          <div className="menu-item-head">
                            <strong>{APPROVAL_LABELS[opt.mode].title}</strong>
                            {activeSession.approval_mode === opt.mode && (
                              <span className="pill-ok">当前</span>
                            )}
                          </div>
                          <span className="muted">{APPROVAL_LABELS[opt.mode].desc}</span>
                          {!opt.selectable && opt.disabled_reason && (
                            <span className="warn-text">{opt.disabled_reason}</span>
                          )}
                        </button>
                      ))}
                      <hr className="menu-sep" />
                      <div className="muted" style={{ fontSize: 11, padding: "4px 8px" }}>
                        始终需逐次确认：{activeSession.always_confirm_actions.join("、")}。审批模式不会增加角色能力。
                      </div>
                    </div>
                  )}
                </div>

                <span className="grow" />

                {activeSession.state === "running" && (
                  <>
                    <button
                      type="button"
                      className="btn-inline"
                      onClick={() => void handlePauseTask()}
                      disabled={busy}
                    >
                      暂停
                    </button>
                    <button
                      type="button"
                      className="btn-inline danger-btn"
                      onClick={() => void handleStopTask(true)}
                      disabled={busy}
                    >
                      停止
                    </button>
                  </>
                )}

                <button
                  type="button"
                  className="primary-btn"
                  disabled={
                    busy ||
                    (!draftText.trim() && activeSession.staged_attachments.length === 0)
                  }
                  onClick={() => void handleSendMessage()}
                >
                  {activeSession.state === "draft" ? "发送并开始" : "发送"}
                </button>
              </div>
            </div>
          </div>
        )}
      </div>

      {activeSession && artifactPanelOpen && (
        <ArtifactPanel
          session={activeSession}
          bundles={activeSession.project_artifacts}
          activeTab={artifactTab}
          setActiveTab={setArtifactTab}
          selectedArtifactId={selectedArtifactId}
          setSelectedArtifactId={setSelectedArtifactId}
          busy={busy}
          setBusy={setBusy}
          setErrorMsg={setErrorMsg}
          onArtifactMutated={loadSessions}
          onClose={() => setArtifactPanelOpen(false)}
        />
      )}

      {showNewModal && (
        <div className="modal-scrim" onClick={() => setShowNewModal(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-head">
              <h3>新建任务 · {localProject.name}</h3>
              <button
                type="button"
                className="btn-inline"
                onClick={() => setShowNewModal(false)}
              >
                关闭
              </button>
            </div>
            <p className="muted" style={{ fontSize: 13 }}>
              只创建一个空会话，不启动角色进程、不消耗模型额度。发送第一条消息后才开始工作。
            </p>
            <div className="mode-picker-grid">
              {(["research", "design", "dev", "test", "ops", "custom"] as TaskMode[]).map((m) => (
                <button
                  key={m}
                  type="button"
                  className={`mode-pick-card ${newTaskMode === m ? "active" : ""}`}
                  onClick={() => setNewTaskMode(m)}
                >
                  <strong>{MODE_LABELS[m]}模式</strong>
                  <span className="muted" style={{ fontSize: 12 }}>
                    {MODE_DESCRIPTIONS[m]}
                  </span>
                </button>
              ))}
            </div>
            <div className="modal-foot">
              <button
                type="button"
                className="btn-inline"
                onClick={() => setShowNewModal(false)}
              >
                取消
              </button>
              <button
                type="button"
                className="primary-btn"
                onClick={() => void handleCreateTask()}
                disabled={busy}
              >
                创建空会话
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
