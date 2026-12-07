import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ArtifactPanel, type ArtifactBundleView, type ArtifactTab } from "./ArtifactPanel";
import { CustomOrchestrationPanel, type CustomWorkflowState } from "./CustomOrchestrationPanel";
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

export interface WorkflowRunTrace {
  run_id: string;
  role_id: string;
  role_name: string;
  cli: CliEngine;
  model_id: string;
  upstream_resolved_model: string | null;
  catalog_revision: string;
  policy_revision: string;
  execution_mode: string;
  hermes_home: string | null;
  opencode_cwd: string | null;
  codex_home: string | null;
  worktree_path: string | null;
  protected_roots_enforced: number;
}

export interface ResearchWorkflowState {
  stage: string;
  artifact_id: string | null;
  latest_version: number;
  citations_count: number;
  evidence_gaps_count: number;
  controlled_egress_enabled: boolean;
  controlled_browser_enabled: boolean;
  runs: WorkflowRunTrace[];
}

export interface DesignNoSourceContract {
  has_local_code: boolean;
  opencode_cwd: string;
  shell_disabled: boolean;
  repos_read_only: boolean;
  pinned_knowledge_snapshot_id: string | null;
  read_only_summary_only: boolean;
  needs_source_markers: string[];
}

export interface DesignDivergenceItem {
  divergence_id: string;
  topic: string;
  section: string;
  business_role_name: string;
  business_position: string;
  business_evidence: string;
  architect_role_name: string;
  architect_position: string;
  architect_evidence: string;
  resolution: string | null;
  resolution_note: string | null;
  resolved_by_account_id: string | null;
  resolved_at: string | null;
}

export interface DesignWorkflowState {
  stage: string;
  rework_round: number;
  max_auto_rework: number;
  business_artifact_id: string | null;
  business_latest_version: number;
  architect_artifact_id: string | null;
  architect_latest_version: number;
  no_source_contract: DesignNoSourceContract;
  same_model_notice: string | null;
  divergences: DesignDivergenceItem[];
  runs: WorkflowRunTrace[];
}

export interface DevCheckpointRecord {
  checkpoint_id: string;
  version: number;
  artifact_id: string;
  artifact_version: number;
  base_commit_sha: string;
  base_tree_hash: string;
  head_commit_sha: string;
  tree_hash: string;
  diff_sha256: string;
  changed_files: string[];
  dev_run_id: string;
  created_at: string;
  pre_integrate_recheck_passed: boolean;
  pre_integrate_recheck_error: string | null;
  integrated_branch_ref: string | null;
}

export interface DevTestResult {
  test_run_id: string;
  checkpoint_id: string;
  checkpoint_commit_sha: string;
  checkpoint_tree_hash: string;
  test_worktree_path: string;
  verified_worktree_commit_sha: string;
  verified_worktree_tree_hash: string;
  command: string;
  exit_code: number | null;
  passed: boolean;
  output_excerpt: string;
  artifact_id: string;
  artifact_version: number;
  recorded_at: string;
}

export interface DevBlindReviewRecord {
  reviewer_role_id: string;
  reviewer_role_name: string;
  cli: CliEngine;
  model_id: string;
  upstream_resolved_model: string | null;
  run_id: string;
  checkpoint_id: string;
  checkpoint_commit_sha: string;
  checkpoint_tree_hash: string;
  blind_round: number;
  peer_reviews_excluded: boolean;
  status: string;
  summary: string;
  artifact_id: string;
  artifact_version: number;
  review_id: string;
  stale: boolean;
}

export interface DevDivergenceItem {
  divergence_id: string;
  topic: string;
  section: string;
  side_a_label: string;
  side_a_position: string;
  side_a_evidence: string;
  side_b_label: string;
  side_b_position: string;
  side_b_evidence: string;
  resolution: string | null;
  resolution_note: string | null;
  resolved_by_account_id: string | null;
  resolved_at: string | null;
}

export interface DevPushConfirmationState {
  confirmation_id: string;
  action_fingerprint: string;
  run_id: string;
  grant_id: string;
  remote_https_url: string;
  target_ref: string;
  commit_sha: string;
  requested_at: string;
  status: string;
  pushed_at: string | null;
}

export interface DevWorkflowState {
  stage: string;
  repo_id: string;
  repo_dir: string;
  canonical_repo_https_url: string;
  base_ref: string;
  base_commit_sha: string;
  dev_worktree_dir: string;
  integration_branch: string;
  pre_integrate_recheck_passed: boolean;
  pre_integrate_recheck_error: string | null;
  same_model_notice: string | null;
  checkpoints: DevCheckpointRecord[];
  test_results: DevTestResult[];
  blind_reviews: DevBlindReviewRecord[];
  divergences: DevDivergenceItem[];
  push_state: DevPushConfirmationState | null;
  runs: WorkflowRunTrace[];
}

export interface TestExecutionRecord {
  execution_id: string;
  run_id: string;
  test_kind: string;
  target: string | null;
  worktree_path: string | null;
  verified_commit_sha: string | null;
  verified_tree_hash: string | null;
  command: string;
  exit_code: number | null;
  passed: boolean;
  output_excerpt: string;
  executed_scope: string;
  uncovered_items: string[];
  artifact_id: string;
  artifact_version: number;
  recorded_at: string;
}

export interface TestWorkflowState {
  stage: string;
  test_kind: string;
  selected_role_id: string;
  selected_cli: string;
  selected_model_id: string;
  target_env_or_url: string | null;
  has_local_code: boolean;
  d05_switched_to_dev: boolean;
  d05_dev_run_id: string | null;
  d05_checkout_grant_id: string | null;
  d05_returned_to_test: boolean;
  d05_switch_history: string[];
  uncovered_items: string[];
  test_results: TestExecutionRecord[];
  runs: WorkflowRunTrace[];
}

export interface OpsApprovalTicket {
  ticket_id: string;
  run_id: string;
  environment: string;
  release_version: string;
  idempotency_key: string;
  rollback_plan: string;
  verification_criteria: string;
  confirmation_id: string;
  action_fingerprint: string;
  status: string;
  created_at: string;
  decided_at: string | null;
}

export interface OpsDeployExecutionRecord {
  deployment_id: string;
  ticket_id: string;
  run_id: string;
  environment: string;
  release_version: string;
  idempotency_key: string;
  status: string;
  detail: string;
  artifact_id: string | null;
  artifact_version: number | null;
  executed_at: string;
}

export interface OpsDeployStatusCheck {
  check_id: string;
  environment: string;
  release_version: string;
  idempotency_key: string;
  remote_state: string;
  detail: string;
  checked_at: string;
}

export interface OpsWorkflowState {
  stage: string;
  connector_name: string;
  d10_boundary_notice: string;
  write_lock_held: boolean;
  stop_outcome_note: string | null;
  diagnostic_logs: string[];
  diagnostic_artifact_id: string | null;
  diagnostic_artifact_version: number | null;
  approval_tickets: OpsApprovalTicket[];
  executions: OpsDeployExecutionRecord[];
  last_status_check: OpsDeployStatusCheck | null;
  runs: WorkflowRunTrace[];
}

export interface TaskWorkflowState {
  research: ResearchWorkflowState | null;
  design: DesignWorkflowState | null;
  dev: DevWorkflowState | null;
  test: TestWorkflowState | null;
  ops: OpsWorkflowState | null;
  custom: CustomWorkflowState | null;
}

interface DevWorkflowOutcome {
  session: TaskSessionView;
  artifacts: ArtifactBundleView[];
  dev: DevWorkflowState;
}

interface ResearchWorkflowOutcome {
  session: TaskSessionView;
  artifact: ArtifactBundleView;
  trace: WorkflowRunTrace;
}

interface DesignWorkflowOutcome {
  session: TaskSessionView;
  artifacts: ArtifactBundleView[];
  design: DesignWorkflowState;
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
  has_local_code: boolean;
  write_lock_held: boolean;
  workflow?: TaskWorkflowState | null;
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
  custom: "从已安装角色或工作流模板组建参与者与表单节点，支持并行、盲审、返工上限与人类裁决",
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
  const [blockedLeaseExtensions, setBlockedLeaseExtensions] = useState<string[]>([]);
  const [pendingModeConfigConfirm, setPendingModeConfigConfirm] = useState<ModeConfigChangeNotice | null>(
    null,
  );
  const [pendingNoVisionConfirm, setPendingNoVisionConfirm] = useState<string | null>(null);

  const [artifactPanelOpen, setArtifactPanelOpen] = useState(false);
  const [artifactTab, setArtifactTab] = useState<ArtifactTab>("content");
  const [selectedArtifactId, setSelectedArtifactId] = useState<string | null>(null);
  const [adjudicationNotes, setAdjudicationNotes] = useState<Record<string, string>>({});
  const [adjudicationResolutions, setAdjudicationResolutions] = useState<
    Record<string, "adopt_business" | "adopt_architect" | "custom_decision" | "accepted_exception">
  >({});
  const [devDivNotes, setDevDivNotes] = useState<Record<string, string>>({});
  const [devDivResolutions, setDevDivResolutions] = useState<
    Record<
      string,
      "adopt_reviewer_1" | "adopt_reviewer_2" | "adopt_developer" | "custom_decision" | "accepted_exception"
    >
  >({});
  const [devPushBranch, setDevPushBranch] = useState("");
  const [testKind, setTestKind] = useState<"blackbox" | "whitebox">("blackbox");
  const [testTargetUrl, setTestTargetUrl] = useState("");
  const [testWhitelist, setTestWhitelist] = useState("");
  const [testCommandText, setTestCommandText] = useState("");
  const [opsEnvironment, setOpsEnvironment] = useState("staging");
  const [opsService, setOpsService] = useState("api-service");
  const [opsReleaseVersion, setOpsReleaseVersion] = useState("v1.0.1");
  const [opsRollbackPlan, setOpsRollbackPlan] = useState(
    "回滚至上一稳定镜像版本并执行健康检查",
  );
  const [opsVerificationCriteria, setOpsVerificationCriteria] = useState(
    "HTTP /health 返回 200 且 5 分钟错误率 < 0.1%",
  );
  const [opsResolutionReason, setOpsResolutionReason] = useState("");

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

  async function handleRunResearchWorkflow() {
    if (!activeSession) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const res = await invoke<ResearchWorkflowOutcome>("run_research_workflow", {
        request: {
          task_id: activeSession.task_id,
          prompt: draftText.trim() || null,
          search_query: null,
        },
      });
      upsertSessionInList(res.session);
      setDraftText("");
      setSelectedArtifactId(res.artifact.artifact_id);
      setArtifactTab("content");
      setArtifactPanelOpen(true);
      const latest = res.artifact.versions[res.artifact.versions.length - 1];
      setSessionNotice(
        `调研闭环已生成「${res.artifact.title} v${res.artifact.latest_version}」（Run ${res.trace.run_id}，${latest?.citations.length ?? 0} 条引用 / ${latest?.evidence_gaps.length ?? 0} 个证据缺口）`,
      );
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRunDesignWorkflow() {
    if (!activeSession) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const res = await invoke<DesignWorkflowOutcome>("run_design_workflow", {
        request: {
          task_id: activeSession.task_id,
          prompt: draftText.trim() || null,
          rework_rounds: null,
        },
      });
      upsertSessionInList(res.session);
      setDraftText("");
      if (res.artifacts.length > 0) {
        setSelectedArtifactId(res.artifacts[0].artifact_id);
        setArtifactTab("review");
        setArtifactPanelOpen(true);
      }
      const pendingDiv = res.design.divergences.filter((d) => !d.resolution).length;
      setSessionNotice(
        pendingDiv > 0
          ? `设计互审已完成 ${res.design.rework_round}/${res.design.max_auto_rework} 轮自动返工，发现 ${pendingDiv} 项分歧待真人裁决`
          : `设计互审已完成 ${res.design.rework_round}/${res.design.max_auto_rework} 轮自动返工，可进入成果验收`,
      );
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleAdjudicateDivergence(divergenceId: string) {
    if (!activeSession) return;
    const note = (adjudicationNotes[divergenceId] ?? "").trim();
    if (!note) {
      setErrorMsg("请先填写分歧裁决说明");
      return;
    }
    const resolution = adjudicationResolutions[divergenceId] ?? "adopt_architect";
    setErrorMsg(null);
    setBusy(true);
    try {
      const updated = await invoke<TaskSessionView>("adjudicate_design_divergence_cmd", {
        request: {
          task_id: activeSession.task_id,
          divergence_id: divergenceId,
          resolution,
          note,
        },
      });
      upsertSessionInList(updated);
      setSessionNotice(`已完成分歧裁决（${resolution}），已写入时间线与本地审计日志`);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRunDevWorkflow() {
    if (!activeSession) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const res = await invoke<DevWorkflowOutcome>("run_dev_workflow", {
        request: {
          task_id: activeSession.task_id,
          prompt: draftText.trim() || null,
        },
      });
      upsertSessionInList(res.session);
      setDraftText("");
      if (res.artifacts.length > 0) {
        setSelectedArtifactId(res.artifacts[0].artifact_id);
        setArtifactTab("review");
        setArtifactPanelOpen(true);
      }
      const latest = res.dev.checkpoints[res.dev.checkpoints.length - 1];
      setSessionNotice(
        `开发闭环已完成检查点 ${latest?.checkpoint_id ?? ""}（整合前受控点复检通过，盲审 ${res.dev.blind_reviews.filter((r) => !r.stale).length} 份），当前阶段：${res.dev.stage}`,
      );
    } catch (err) {
      setErrorMsg(String(err));
      void loadSessions();
    } finally {
      setBusy(false);
    }
  }

  async function handleAdjudicateDevDivergence(divergenceId: string) {
    if (!activeSession) return;
    const note = (devDivNotes[divergenceId] ?? "").trim();
    if (!note) {
      setErrorMsg("请先填写开发审查分歧裁决说明");
      return;
    }
    const resolution = devDivResolutions[divergenceId] ?? "adopt_reviewer_1";
    setErrorMsg(null);
    setBusy(true);
    try {
      const updated = await invoke<TaskSessionView>("adjudicate_dev_divergence_cmd", {
        request: {
          task_id: activeSession.task_id,
          divergence_id: divergenceId,
          resolution,
          note,
        },
      });
      upsertSessionInList(updated);
      setSessionNotice(`已完成开发分歧真人裁决（${resolution}），现可发起代码推送确认`);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRequestDevPushConfirmation() {
    if (!activeSession) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const updated = await invoke<TaskSessionView>("request_dev_push_confirmation_cmd", {
        request: {
          task_id: activeSession.task_id,
          target_branch: devPushBranch.trim() || null,
        },
      });
      upsertSessionInList(updated);
      setSessionNotice("已生成受管代码推送真人确认单，请核对目标分支与 Commit SHA 后确认");
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleConfirmDevPush(confirmationId: string, approved: boolean) {
    if (!activeSession) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const updated = await invoke<TaskSessionView>("confirm_and_push_dev_checkpoint_cmd", {
        request: {
          task_id: activeSession.task_id,
          confirmation_id: confirmationId,
          approved,
        },
      });
      upsertSessionInList(updated);
      setSessionNotice(
        approved ? "已完成受管代码推送（单次真人确认已消费）" : "已取消推送，检查点仅保留在本地",
      );
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRunTestWorkflow(confirmD05Switch = false) {
    if (!activeSession) return;
    setBusy(true);
    setErrorMsg(null);
    setSessionNotice(null);
    try {
      const whitelist = testWhitelist
        .split(",")
        .map((item) => item.trim())
        .filter((item) => item.length > 0);
      const commandParts = testCommandText.trim()
        ? testCommandText.trim().split(/\s+/)
        : null;
      const result = await invoke<{
        session: TaskSessionView;
        artifacts: ArtifactBundleView[];
        test: TestWorkflowState;
      }>("run_test_workflow", {
        request: {
          task_id: activeSession.task_id,
          test_kind: testKind,
          prompt: draftText.trim() || null,
          target_env_or_url: testTargetUrl.trim() || null,
          authorized_internal_targets: whitelist.length > 0 ? whitelist : null,
          confirm_d05_checkout_switch: confirmD05Switch,
          test_program_and_args: commandParts,
        },
      });
      upsertSessionInList(result.session);
      if (result.artifacts.length > 0) {
        setSelectedArtifactId(result.artifacts[0].artifact_id);
        setArtifactTab("content");
        setArtifactPanelOpen(true);
      }
      if (result.test.stage === "awaiting_d05_checkout_switch") {
        setSessionNotice(
          "当前未获取本地源码；可执行“确认 D05 临时切至开发模式取码并切回测试”后再跑白盒测试。",
        );
      } else {
        setSessionNotice(
          `测试执行完成（stage=${result.test.stage}，未覆盖项 ${result.test.uncovered_items.length} 项）`,
        );
      }
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRunOpsDiagnostics(checkoutSource = false) {
    if (!activeSession) return;
    setBusy(true);
    setErrorMsg(null);
    setSessionNotice(null);
    try {
      const result = await invoke<{
        session: TaskSessionView;
        artifacts: ArtifactBundleView[];
        ops: OpsWorkflowState;
      }>("run_ops_workflow", {
        request: {
          task_id: activeSession.task_id,
          prompt: draftText.trim() || null,
          environment: opsEnvironment.trim() || "staging",
          service: opsService.trim() || "api-service",
          checkout_source: checkoutSource,
        },
      });
      upsertSessionInList(result.session);
      if (result.artifacts.length > 0) {
        setSelectedArtifactId(result.artifacts[0].artifact_id);
        setArtifactTab("content");
        setArtifactPanelOpen(true);
      }
      setSessionNotice(
        `运维只读诊断完成（连接器 ${result.ops.connector_name}，日志 ${result.ops.diagnostic_logs.length} 条）`,
      );
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRequestOpsDeployApproval() {
    if (!activeSession) return;
    setBusy(true);
    setErrorMsg(null);
    setSessionNotice(null);
    try {
      const updated = await invoke<TaskSessionView>(
        "request_ops_deploy_approval_cmd",
        {
          request: {
            task_id: activeSession.task_id,
            environment: opsEnvironment.trim(),
            release_version: opsReleaseVersion.trim(),
            rollback_plan: opsRollbackPlan.trim(),
            verification_criteria: opsVerificationCriteria.trim(),
          },
        },
      );
      upsertSessionInList(updated);
      setSessionNotice(
        "已生成结构化部署审批单与一次性人类确认门（请人工核对后批准或拒绝）。",
      );
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleConfirmOpsDeploy(
    ticket: OpsApprovalTicket,
    approved: boolean,
  ) {
    if (!activeSession) return;
    setBusy(true);
    setErrorMsg(null);
    setSessionNotice(null);
    try {
      const updated = await invoke<TaskSessionView>(
        "confirm_and_execute_ops_deploy_cmd",
        {
          request: {
            task_id: activeSession.task_id,
            ticket_id: ticket.ticket_id,
            confirmation_id: ticket.confirmation_id,
            approved,
          },
        },
      );
      upsertSessionInList(updated);
      if (updated.state === "outcome_unknown") {
        setSessionNotice(
          "部署执行结果未知（outcome_unknown），已锁定写入；请先查询部署状态确认后才能解除阻塞或继续。",
        );
      } else {
        setSessionNotice(
          approved ? "已通过一次性部署审批并完成发布。" : "已拒绝本次部署审批单。",
        );
      }
    } catch (err) {
      setErrorMsg(String(err));
      void loadSessions();
    } finally {
      setBusy(false);
    }
  }

  async function handleCheckOpsDeployStatus(ticketId?: string) {
    if (!activeSession) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await invoke<TaskSessionView>("check_ops_deploy_status_cmd", {
        request: {
          task_id: activeSession.task_id,
          ticket_id: ticketId ?? null,
        },
      });
      upsertSessionInList(updated);
      setSessionNotice(
        `远端状态查询：${updated.workflow?.ops?.last_status_check?.remote_state ?? "checked"}`,
      );
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleResolveOpsOutcomeUnknown(
    resolution: "confirm_deployed" | "confirm_not_deployed_or_rolled_back",
  ) {
    if (!activeSession) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await invoke<TaskSessionView>(
        "resolve_ops_outcome_unknown_cmd",
        {
          request: {
            task_id: activeSession.task_id,
            resolution,
            reason:
              opsResolutionReason.trim() ||
              `用户基于查询状态确认：${resolution}`,
          },
        },
      );
      upsertSessionInList(updated);
      setSessionNotice(`outcome_unknown 已收敛为 ${updated.state}`);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleManualReleaseOpsWriteLock() {
    if (!activeSession) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await invoke<TaskSessionView>(
        "manual_release_ops_write_lock_cmd",
        {
          request: {
            task_id: activeSession.task_id,
            reason:
              opsResolutionReason.trim() || "人工手动释放写锁（保留停止未确认审计）",
          },
        },
      );
      upsertSessionInList(updated);
      setSessionNotice(
        updated.workflow?.ops?.stop_outcome_note ?? "已手动释放写锁（停止未确认）",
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
        setBlockedLeaseExtensions([]);
        setPopup(null);
        setSessionNotice(
          res.registered_run_id
            ? `消息已发送，Run ${res.registered_run_id} 已注册至 ApprovalService 与 ToolBroker`
            : "消息已发送",
        );
      }
    } catch (err) {
      const msg = String(err);
      setErrorMsg(msg);
      if (msg.includes("工具租约")) {
        const matches = Array.from(msg.matchAll(/([a-zA-Z0-9._-]+)@[a-zA-Z0-9._-]+/g)).map(
          (m) => m[1],
        );
        setBlockedLeaseExtensions(Array.from(new Set(matches)));
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleDisableBlockedExtension(extId: string) {
    setErrorMsg(null);
    setBusy(true);
    try {
      await invoke("disable_market_extension", { extensionId: extId });
      setBlockedLeaseExtensions((prev) => prev.filter((id) => id !== extId));
      setSessionNotice(`已在本项目禁用受限/已下架扩展 ${extId}，可重新发送任务消息。`);
      await loadSessions();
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

              {activeSession.mode === "research" && (
                <div className="workflow-contract-bar">
                  <div className="workflow-contract-head">
                    <div>
                      <strong>调研模式闭环（Hermes 受控隔离）</strong> · Shell 关闭 · 受保护目录（<code>skills/</code> / <code>config.yaml</code> / <code>plugins/</code> / <code>hooks/</code> / <code>memories/</code> / <code>SOUL.md</code>）写入禁用
                    </div>
                    <button
                      type="button"
                      className="primary-btn"
                      onClick={() => void handleRunResearchWorkflow()}
                      disabled={busy}
                    >
                      {activeSession.workflow?.research ? "继续迭代调研" : "执行调研闭环"}
                    </button>
                  </div>
                  {activeSession.workflow?.research && (
                    <div className="chip-wrap">
                      <span className="pill-ok">阶段：{activeSession.workflow.research.stage}</span>
                      <span className="pill-tag">版本：v{activeSession.workflow.research.latest_version}</span>
                      <span className="pill-tag">引用：{activeSession.workflow.research.citations_count}</span>
                      <span className="pill-tag">证据缺口：{activeSession.workflow.research.evidence_gaps_count}</span>
                      {activeSession.workflow.research.runs[0] && (
                        <span className="pill-tag">
                          Run：<code>{activeSession.workflow.research.runs[0].run_id}</code>（{activeSession.workflow.research.runs[0].execution_mode}）
                        </span>
                      )}
                    </div>
                  )}
                </div>
              )}

              {activeSession.mode === "design" && (
                <div className="workflow-contract-bar">
                  <div className="workflow-contract-head">
                    <div>
                      <strong>设计模式互审 · 无源码只读契约</strong> · OpenCode CWD：
                      <code>
                        {activeSession.workflow?.design?.no_source_contract.opencode_cwd ??
                          `tasks/${activeSession.task_id}/design/opencode/`}
                      </code>{" "}
                      · Shell 关闭 · <code>repos/</code> 只读 · 自动返工上限 2 轮
                    </div>
                    <button
                      type="button"
                      className="primary-btn"
                      onClick={() => void handleRunDesignWorkflow()}
                      disabled={busy}
                    >
                      {activeSession.workflow?.design ? "重跑设计互审" : "执行设计互审闭环"}
                    </button>
                  </div>
                  {activeSession.workflow?.design && (
                    <>
                      <div className="chip-wrap">
                        <span className="pill-ok">阶段：{activeSession.workflow.design.stage}</span>
                        <span className="pill-tag">
                          互审返工：{activeSession.workflow.design.rework_round}/{activeSession.workflow.design.max_auto_rework} 轮
                        </span>
                        <span className="pill-tag">
                          功能设计：v{activeSession.workflow.design.business_latest_version}
                        </span>
                        <span className="pill-tag">
                          开发文档：v{activeSession.workflow.design.architect_latest_version}
                        </span>
                        {activeSession.workflow.design.no_source_contract.needs_source_markers.length > 0 && (
                          <span className="pill-warn">
                            需源码核实：{activeSession.workflow.design.no_source_contract.needs_source_markers.length} 处
                          </span>
                        )}
                      </div>
                      {activeSession.workflow.design.same_model_notice && (
                        <div className="warn-banner">
                          {activeSession.workflow.design.same_model_notice}
                        </div>
                      )}
                    </>
                  )}
                </div>
              )}

              {activeSession.workflow?.design && activeSession.workflow.design.divergences.length > 0 && (
                <div className="divergence-panel">
                  <strong>设计互审分歧 · 真人裁决面板</strong>
                  {activeSession.workflow.design.divergences.map((div) => (
                    <div key={div.divergence_id} className="divergence-card">
                      <div className="workflow-contract-head">
                        <div>
                          <strong>{div.topic}</strong>{" "}
                          <span className="pill-tag">章节：{div.section}</span>
                        </div>
                        {div.resolution ? (
                          <span className="pill-ok">已裁决：{div.resolution}</span>
                        ) : (
                          <span className="pill-warn">待真人裁决</span>
                        )}
                      </div>
                      <div className="divergence-sides">
                        <div className="divergence-side">
                          <div><strong>{div.business_role_name} 立场：</strong>{div.business_position}</div>
                          <div className="muted" style={{ fontSize: 11, marginTop: 4 }}>依据：{div.business_evidence}</div>
                        </div>
                        <div className="divergence-side">
                          <div><strong>{div.architect_role_name} 立场：</strong>{div.architect_position}</div>
                          <div className="muted" style={{ fontSize: 11, marginTop: 4 }}>依据：{div.architect_evidence}</div>
                        </div>
                      </div>
                      {div.resolution ? (
                        <div className="info-box">
                          裁决结论：{div.resolution} · 说明：{div.resolution_note}（{div.resolved_by_account_id}）
                        </div>
                      ) : (
                        <div className="inline-row" style={{ flexWrap: "wrap" }}>
                          <select
                            value={adjudicationResolutions[div.divergence_id] ?? "adopt_architect"}
                            onChange={(e) =>
                              setAdjudicationResolutions((prev) => ({
                                ...prev,
                                [div.divergence_id]: e.target.value as
                                  | "adopt_business"
                                  | "adopt_architect"
                                  | "custom_decision"
                                  | "accepted_exception",
                              }))
                            }
                            disabled={busy}
                          >
                            <option value="adopt_architect">采纳架构分析师方案</option>
                            <option value="adopt_business">采纳业务分析师方案</option>
                            <option value="custom_decision">自定义折中裁决</option>
                            <option value="accepted_exception">记录为已接受例外</option>
                          </select>
                          <input
                            type="text"
                            style={{ flex: 1, minWidth: 220 }}
                            placeholder="填写裁决理由/最终结论（必填）"
                            value={adjudicationNotes[div.divergence_id] ?? ""}
                            onChange={(e) =>
                              setAdjudicationNotes((prev) => ({
                                ...prev,
                                [div.divergence_id]: e.target.value,
                              }))
                            }
                            disabled={busy}
                          />
                          <button
                            type="button"
                            className="primary-btn"
                            onClick={() => void handleAdjudicateDivergence(div.divergence_id)}
                            disabled={busy}
                          >
                            提交真人裁决
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {activeSession.mode === "dev" && (
                <div className="workflow-contract-bar">
                  <div className="workflow-contract-head">
                    <div>
                      <strong>开发模式闭环 · 按需取码 / 独立工作树 / 整合前复检 / 盲审 / 推送确认</strong>
                      {" · "}
                      {activeSession.workflow?.dev
                        ? `工作树：${activeSession.workflow.dev.dev_worktree_dir}`
                        : "未开始取码（仅进入开发且有 PAT 时拉取）"}
                    </div>
                    <button
                      type="button"
                      className="primary-btn"
                      onClick={() => void handleRunDevWorkflow()}
                      disabled={busy}
                    >
                      {activeSession.workflow?.dev ? "生成新检查点并复检" : "执行开发闭环"}
                    </button>
                  </div>
                  {activeSession.workflow?.dev && (
                    <>
                      <div className="chip-wrap">
                        <span
                          className={
                            activeSession.workflow.dev.pre_integrate_recheck_passed
                              ? "pill-ok"
                              : "pill-warn"
                          }
                        >
                          阶段：{activeSession.workflow.dev.stage}
                        </span>
                        <span
                          className={
                            activeSession.workflow.dev.pre_integrate_recheck_passed
                              ? "pill-ok"
                              : "pill-warn"
                          }
                        >
                          整合前受控点复检：
                          {activeSession.workflow.dev.pre_integrate_recheck_passed
                            ? "通过"
                            : "失败（已拒绝合入）"}
                        </span>
                        <span className="pill-tag">
                          检查点：{activeSession.workflow.dev.checkpoints.length}
                        </span>
                        <span className="pill-tag">
                          独立测试：{activeSession.workflow.dev.test_results.length}
                        </span>
                        <span className="pill-tag">
                          盲审：{activeSession.workflow.dev.blind_reviews.filter((r) => !r.stale).length} 有效
                        </span>
                      </div>
                      {activeSession.workflow.dev.pre_integrate_recheck_error && (
                        <div className="error-box">
                          整合前复检拦截：{activeSession.workflow.dev.pre_integrate_recheck_error}
                        </div>
                      )}
                      {activeSession.workflow.dev.same_model_notice && (
                        <div className="warn-banner">
                          {activeSession.workflow.dev.same_model_notice}
                        </div>
                      )}
                      {activeSession.workflow.dev.checkpoints.length > 0 && (() => {
                        const latestCkpt =
                          activeSession.workflow!.dev!.checkpoints[
                            activeSession.workflow!.dev!.checkpoints.length - 1
                          ];
                        return (
                          <div className="info-box">
                            最新检查点：<code>{latestCkpt.checkpoint_id}</code> · Commit{" "}
                            <code>{latestCkpt.head_commit_sha.slice(0, 10)}</code> · Tree{" "}
                            <code>{latestCkpt.tree_hash.slice(0, 10)}</code> · 整合分支{" "}
                            <code>{latestCkpt.integrated_branch_ref ?? "未整合"}</code>
                          </div>
                        );
                      })()}
                      {activeSession.workflow.dev.test_results.length > 0 && (() => {
                        const latestTest =
                          activeSession.workflow!.dev!.test_results[
                            activeSession.workflow!.dev!.test_results.length - 1
                          ];
                        return (
                          <div className="info-box">
                            Codex 独立测试工作树：<code>{latestTest.test_worktree_path}</code> ·{" "}
                            命令 <code>{latestTest.command}</code> · 退出码{" "}
                            <code>{String(latestTest.exit_code)}</code>（
                            {latestTest.passed ? "通过" : "失败"}）
                          </div>
                        );
                      })()}
                      {activeSession.workflow.dev.blind_reviews.length > 0 && (
                        <div className="chip-wrap">
                          {activeSession.workflow.dev.blind_reviews.map((rev) => (
                            <span
                              key={rev.review_id}
                              className={rev.stale ? "pill-warn" : "pill-tag"}
                            >
                              {rev.reviewer_role_name}（{cliLabel(rev.cli)} / {rev.model_id}）：
                              {rev.status}
                              {rev.peer_reviews_excluded ? " · 盲审隔离" : ""}
                              {rev.stale ? " · 已过期" : ""}
                            </span>
                          ))}
                        </div>
                      )}
                    </>
                  )}
                </div>
              )}

              {activeSession.workflow?.dev && activeSession.workflow.dev.divergences.length > 0 && (
                <div className="divergence-panel">
                  <strong>开发审查分歧 · 真人裁决面板</strong>
                  {activeSession.workflow.dev.divergences.map((div) => (
                    <div key={div.divergence_id} className="divergence-card">
                      <div className="workflow-contract-head">
                        <div>
                          <strong>{div.topic}</strong>{" "}
                          <span className="pill-tag">章节：{div.section}</span>
                        </div>
                        {div.resolution ? (
                          <span className="pill-ok">已裁决：{div.resolution}</span>
                        ) : (
                          <span className="pill-warn">待真人裁决</span>
                        )}
                      </div>
                      <div className="divergence-sides">
                        <div className="divergence-side">
                          <div><strong>{div.side_a_label}：</strong>{div.side_a_position}</div>
                          <div className="muted" style={{ fontSize: 11, marginTop: 4 }}>依据：{div.side_a_evidence}</div>
                        </div>
                        <div className="divergence-side">
                          <div><strong>{div.side_b_label}：</strong>{div.side_b_position}</div>
                          <div className="muted" style={{ fontSize: 11, marginTop: 4 }}>依据：{div.side_b_evidence}</div>
                        </div>
                      </div>
                      {div.resolution ? (
                        <div className="info-box">
                          裁决结论：{div.resolution} · 说明：{div.resolution_note}（{div.resolved_by_account_id}）
                        </div>
                      ) : (
                        <div className="inline-row" style={{ flexWrap: "wrap" }}>
                          <select
                            value={devDivResolutions[div.divergence_id] ?? "adopt_reviewer_1"}
                            onChange={(e) =>
                              setDevDivResolutions((prev) => ({
                                ...prev,
                                [div.divergence_id]: e.target.value as
                                  | "adopt_reviewer_1"
                                  | "adopt_reviewer_2"
                                  | "adopt_developer"
                                  | "custom_decision"
                                  | "accepted_exception",
                              }))
                            }
                            disabled={busy}
                          >
                            <option value="adopt_reviewer_1">采纳第一审查员意见</option>
                            <option value="adopt_reviewer_2">采纳第二审查员/开发者意见</option>
                            <option value="adopt_developer">保留开发者方案</option>
                            <option value="custom_decision">自定义折中裁决</option>
                            <option value="accepted_exception">记录为已接受例外</option>
                          </select>
                          <input
                            type="text"
                            style={{ flex: 1, minWidth: 220 }}
                            placeholder="填写开发分歧裁决理由（必填）"
                            value={devDivNotes[div.divergence_id] ?? ""}
                            onChange={(e) =>
                              setDevDivNotes((prev) => ({
                                ...prev,
                                [div.divergence_id]: e.target.value,
                              }))
                            }
                            disabled={busy}
                          />
                          <button
                            type="button"
                            className="primary-btn"
                            onClick={() => void handleAdjudicateDevDivergence(div.divergence_id)}
                            disabled={busy}
                          >
                            提交真人裁决
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {activeSession.workflow?.dev &&
                activeSession.workflow.dev.pre_integrate_recheck_passed &&
                activeSession.workflow.dev.divergences.every((d) => d.resolution) && (
                  <div className="workflow-contract-bar">
                    <div className="workflow-contract-head">
                      <div>
                        <strong>受管代码推送 · 逐次真人确认（始终确认清单，任何模式不可免除）</strong>
                      </div>
                      {activeSession.workflow.dev.push_state?.status !== "pending" &&
                        activeSession.workflow.dev.push_state?.status !== "pushed" && (
                          <div className="inline-row">
                            <input
                              type="text"
                              placeholder={activeSession.workflow.dev.integration_branch}
                              value={devPushBranch}
                              onChange={(e) => setDevPushBranch(e.target.value)}
                              disabled={busy}
                            />
                            <button
                              type="button"
                              className="primary-btn"
                              onClick={() => void handleRequestDevPushConfirmation()}
                              disabled={busy}
                            >
                              发起推送确认
                            </button>
                          </div>
                        )}
                    </div>
                    {activeSession.workflow.dev.push_state?.status === "pending" && (
                      <div className="divergence-card">
                        <div>
                          <strong>待确认推送：</strong>
                          <code>{activeSession.workflow.dev.push_state.remote_https_url}</code> →{" "}
                          <code>{activeSession.workflow.dev.push_state.target_ref}</code> @{" "}
                          <code>{activeSession.workflow.dev.push_state.commit_sha}</code>
                        </div>
                        <div className="inline-row" style={{ marginTop: 6 }}>
                          <button
                            type="button"
                            className="primary-btn"
                            onClick={() =>
                              void handleConfirmDevPush(
                                activeSession.workflow!.dev!.push_state!.confirmation_id,
                                true,
                              )
                            }
                            disabled={busy}
                          >
                            确认推送至远端
                          </button>
                          <button
                            type="button"
                            className="secondary-btn"
                            onClick={() =>
                              void handleConfirmDevPush(
                                activeSession.workflow!.dev!.push_state!.confirmation_id,
                                false,
                              )
                            }
                            disabled={busy}
                          >
                            取消推送
                          </button>
                        </div>
                      </div>
                    )}
                    {activeSession.workflow.dev.push_state?.status === "pushed" && (
                      <div className="info-box">
                        已推送至 <code>{activeSession.workflow.dev.push_state.target_ref}</code> @{" "}
                        <code>{activeSession.workflow.dev.push_state.commit_sha}</code>（
                        {activeSession.workflow.dev.push_state.pushed_at}）
                      </div>
                    )}
                  </div>
                )}

              {activeSession.mode === "test" && (
                <div className="session-config-grid">
                  <div>
                    <div className="muted small">测试工作流（A07 / D05）</div>
                    <div className="small">
                      本地源码：
                      {activeSession.has_local_code ? "已就绪（按需隔离只读/worktree）" : "未获取（默认不拉代码，可直接黑盒测试）"}
                    </div>
                  </div>
                  <label>
                    <span>测试类型</span>
                    <select
                      value={testKind}
                      disabled={busy}
                      onChange={(e) =>
                        setTestKind(e.target.value as "blackbox" | "whitebox")
                      }
                    >
                      <option value="blackbox">黑盒 / API / UI（免取码）</option>
                      <option value="whitebox">白盒 / 单测 / 集成</option>
                    </select>
                  </label>
                  <label>
                    <span>目标环境 / URL</span>
                    <input
                      value={testTargetUrl}
                      disabled={busy}
                      placeholder="http://127.0.0.1:8080/health"
                      onChange={(e) => setTestTargetUrl(e.target.value)}
                    />
                  </label>
                  <label>
                    <span>允许测试目标白名单（逗号分隔）</span>
                    <input
                      value={testWhitelist}
                      disabled={busy}
                      placeholder="127.0.0.1:8080, localhost:3000"
                      onChange={(e) => setTestWhitelist(e.target.value)}
                    />
                  </label>
                  <label>
                    <span>测试命令（可选）</span>
                    <input
                      value={testCommandText}
                      disabled={busy}
                      placeholder="例如：cargo test -p my-crate"
                      onChange={(e) => setTestCommandText(e.target.value)}
                    />
                  </label>
                  <div className="row gap-sm">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleRunTestWorkflow(false)}
                    >
                      运行测试
                    </button>
                    {(testKind === "whitebox" ||
                      activeSession.workflow?.test?.stage === "awaiting_d05_checkout_switch") &&
                      !activeSession.has_local_code && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => handleRunTestWorkflow(true)}
                        >
                          确认 D05 临时切至开发取码并切回测试
                        </button>
                      )}
                  </div>
                  {activeSession.workflow?.test && (
                    <div className="small muted">
                      阶段：{activeSession.workflow.test.stage}
                      {activeSession.workflow.test.d05_switched_to_dev &&
                        " ｜ D05 已临时取码并回归测试模式（未扩权）"}
                      {activeSession.workflow.test.uncovered_items.length > 0 &&
                        ` ｜ 未覆盖项：${activeSession.workflow.test.uncovered_items.join("；")}`}
                    </div>
                  )}
                </div>
              )}

              {activeSession.mode === "ops" && (
                <div className="session-config-grid">
                  <div>
                    <div className="muted small">运维工作流（A08 / D10）</div>
                    <div className="small">
                      {activeSession.workflow?.ops?.d10_boundary_notice ??
                        "D10 边界：首版运维仅限受管部署/CI MCP 连接器（rj-ci-deploy），不开放本机 Shell 排障例外。"}
                    </div>
                  </div>
                  <label>
                    <span>目标环境</span>
                    <input
                      value={opsEnvironment}
                      disabled={busy}
                      onChange={(e) => setOpsEnvironment(e.target.value)}
                    />
                  </label>
                  <label>
                    <span>服务名</span>
                    <input
                      value={opsService}
                      disabled={busy}
                      onChange={(e) => setOpsService(e.target.value)}
                    />
                  </label>
                  <div className="row gap-sm">
                    <button
                      type="button"
                      disabled={busy || activeSession.write_lock_held}
                      onClick={() => handleRunOpsDiagnostics(false)}
                    >
                      只读日志诊断（rj-ci-deploy）
                    </button>
                    <button
                      type="button"
                      disabled={busy || activeSession.write_lock_held}
                      onClick={() => handleRunOpsDiagnostics(true)}
                    >
                      按需取码并诊断
                    </button>
                  </div>
                  <label>
                    <span>发布版本</span>
                    <input
                      value={opsReleaseVersion}
                      disabled={busy}
                      onChange={(e) => setOpsReleaseVersion(e.target.value)}
                    />
                  </label>
                  <label>
                    <span>回滚方案</span>
                    <input
                      value={opsRollbackPlan}
                      disabled={busy}
                      onChange={(e) => setOpsRollbackPlan(e.target.value)}
                    />
                  </label>
                  <label>
                    <span>验收标准</span>
                    <input
                      value={opsVerificationCriteria}
                      disabled={busy}
                      onChange={(e) => setOpsVerificationCriteria(e.target.value)}
                    />
                  </label>
                  <button
                    type="button"
                    disabled={busy || activeSession.write_lock_held}
                    onClick={handleRequestOpsDeployApproval}
                  >
                    创建部署审批单
                  </button>
                  {activeSession.workflow?.ops?.approval_tickets.map((ticket) => (
                    <div key={ticket.ticket_id} className="info-box">
                      <div className="small">
                        审批单 <code>{ticket.ticket_id}</code> · {ticket.environment} @{" "}
                        {ticket.release_version} · 状态：{ticket.status}
                      </div>
                      <div className="muted small">
                        幂等键：<code>{ticket.idempotency_key}</code> ｜ 回滚：{ticket.rollback_plan}
                      </div>
                      {ticket.status === "pending" && (
                        <div className="row gap-sm">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleConfirmOpsDeploy(ticket, true)}
                          >
                            人工确认并执行部署
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleConfirmOpsDeploy(ticket, false)}
                          >
                            拒绝部署
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                  {(activeSession.state === "outcome_unknown" || activeSession.write_lock_held) && (
                    <div className="info-box">
                      <div className="small">
                        结果未知（outcome_unknown）/ 写锁持有中：禁止盲目重试，需先查询远端部署状态。
                      </div>
                      <label>
                        <span>处置备注</span>
                        <input
                          value={opsResolutionReason}
                          disabled={busy}
                          placeholder="记录核对依据或释放原因"
                          onChange={(e) => setOpsResolutionReason(e.target.value)}
                        />
                      </label>
                      <div className="row gap-sm">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => handleCheckOpsDeployStatus()}
                        >
                          查询部署状态（query_deploy_status）
                        </button>
                        <button
                          type="button"
                          disabled={busy || !activeSession.workflow?.ops?.last_status_check}
                          onClick={() =>
                            handleResolveOpsOutcomeUnknown("confirm_deployed")
                          }
                        >
                          确认已成功发布
                        </button>
                        <button
                          type="button"
                          disabled={busy || !activeSession.workflow?.ops?.last_status_check}
                          onClick={() =>
                            handleResolveOpsOutcomeUnknown(
                              "confirm_not_deployed_or_rolled_back",
                            )
                          }
                        >
                          确认未发布 / 已回滚
                        </button>
                        <button
                          type="button"
                          disabled={busy || !activeSession.write_lock_held}
                          onClick={handleManualReleaseOpsWriteLock}
                        >
                          人工确认停止未确认并释放写锁
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {activeSession.mode === "custom" && (
                <CustomOrchestrationPanel
                  session={activeSession}
                  draftText={draftText}
                  busy={busy}
                  setBusy={setBusy}
                  setErrorMsg={setErrorMsg}
                  setSessionNotice={setSessionNotice}
                  onSessionUpdated={upsertSessionInList}
                  onArtifactsProduced={(arts) => {
                    if (arts.length > 0) {
                      setSelectedArtifactId(arts[arts.length - 1].artifact_id);
                      setArtifactTab("content");
                      setArtifactPanelOpen(true);
                    }
                  }}
                />
              )}

              {blockedLeaseExtensions.length > 0 && (
                <div className="warn-banner" style={{ marginTop: 6 }}>
                  <div>
                    <strong>检测到已撤销/受限市场扩展阻断了 Run 启动：</strong>
                    可单扩展禁用以恢复项目继续使用（其余项目扩展不受影响）。
                  </div>
                  <div className="inline-row" style={{ marginTop: 6 }}>
                    {blockedLeaseExtensions.map((extId) => (
                      <button
                        key={extId}
                        type="button"
                        className="btn-inline"
                        disabled={busy}
                        onClick={() => void handleDisableBlockedExtension(extId)}
                      >
                        禁用 {extId}
                      </button>
                    ))}
                  </div>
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
