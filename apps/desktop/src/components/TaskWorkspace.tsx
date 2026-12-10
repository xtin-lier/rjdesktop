import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type Dispatch,
  type SetStateAction,
} from "react";
import {
  ArtifactPanel,
  type ArtifactBundleView,
  type ArtifactTab,
  type SourceCitation,
} from "./ArtifactPanel";
import { BrowserApprovalCard, BrowserPanel, hostOfUrl } from "./BrowserPanel";
import { CustomOrchestrationPanel, type CustomWorkflowState } from "./CustomOrchestrationPanel";
import type { BrowserSessionView } from "../types/shell";
import type { AuthorizedProjectSummary, LocalProjectSummary } from "./RoleWorkspace";
import {
  AgentAvatar,
  Button,
  CrewChip,
  EmptyState,
  Field,
  Icon,
  IconButton,
  Input,
  Modal,
  Notice,
  Pill,
  Section,
  Select,
  Tag,
  Textarea,
} from "./ui";
import {
  abbreviatePath,
  APPROVAL_MODE_DISPLAY,
  cliDisplayName,
  formatFileSize,
  formatRelativeTime,
  getTaskStateMeta,
  getTerminalTaskComposerHint,
  isTerminalTaskState,
  MODE_DISPLAY_LABELS,
} from "../utils/formatters";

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
  kind: "role" | "file" | "artifact" | "knowledge" | "task" | "browser_run" | "browser_approval";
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
  error_detail?: string | null;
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
  run_traces?: WorkflowRunTrace[];
  browser_sessions?: BrowserSessionView[];
  last_error_message?: string | null;
}

interface TaskSessionUpdatedEvent {
  task_id: string;
  session: TaskSessionView;
  error_message?: string | null;
}

interface ModeConfigChangeNotice {
  old_revision: string;
  new_revision: string;
  summary: string;
}

interface SendTaskMessageOutcome {
  status:
    | "sent"
    | "requires_mode_config_confirmation"
    | "requires_no_vision_confirmation"
    | "blocked"
    | "cancelled";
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
  userDisplayName?: string;
  busy: boolean;
  setBusy: (v: boolean) => void;
  setErrorMsg: (v: string | null) => void;
  shellSidebarManaged?: boolean;
  externalSessions?: TaskSessionView[];
  setExternalSessions?: Dispatch<SetStateAction<TaskSessionView[]>>;
  externalSelectedTaskId?: string | null;
  setExternalSelectedTaskId?: Dispatch<SetStateAction<string | null>>;
  onRequestNewTask?: () => void;
  onNavigateSettings?: () => void;
}

const MODE_DESCRIPTIONS: Record<TaskMode, string> = {
  research: "资料检索、访谈纪要、报告与计划",
  design: "业务＋技术现状，两份文档互审",
  dev: "编码、独立审查与可选测试",
  test: "黑盒或已有源码测试",
  ops: "定位、修复、受管部署",
  custom: "自己组合角色与流程",
};

const STARTER_PROMPTS: Record<TaskMode, string[]> = {
  research: [
    "整理项目资料中的访谈纪要，输出包含引用来源与证据缺口的调研报告",
    "调研同行业的对账与异常处理做法，给出一期可落地范围",
  ],
  design: [
    "基于已接受的调研报告，输出功能设计与开发文档",
    "评估新规则引擎对现有业务口径与边界条件的影响",
  ],
  dev: [
    "按开发文档实现差异原因码接口，并补充单元测试",
    "排查金额校验边界问题并生成独立检查点",
  ],
  test: [
    "对关键接口设计黑盒测试用例并执行验证",
    "针对近期改动执行回归测试并输出测试报告",
  ],
  ops: [
    "排查服务 5xx 升高原因（只读日志诊断）",
    "准备新版本的发布计划、验收标准与回滚方案",
  ],
  custom: [
    "根据附件材料编写结构化分析与交付文档",
    "对比多个候选方案的优劣并输出结论报告",
  ],
};

type PopupState = {
  type: "@" | "/";
  query: string;
  start: number;
  caretEnd: number;
  index: number;
  groupFilter: "" | "角色" | "资料" | "成果" | "知识" | "任务";
} | null;

type RightPanelTab = "artifact" | "sources" | "browser" | "run";

export function TaskWorkspace({
  activeProject,
  localProject,
  userDisplayName,
  busy,
  setBusy,
  setErrorMsg,
  shellSidebarManaged = false,
  externalSessions,
  setExternalSessions,
  externalSelectedTaskId,
  setExternalSelectedTaskId,
  onRequestNewTask,
  onNavigateSettings,
}: TaskWorkspaceProps) {
  const [internalSessions, setInternalSessions] = useState<TaskSessionView[]>([]);
  const [internalSelectedTaskId, setInternalSelectedTaskId] = useState<string | null>(null);
  const sessions = shellSidebarManaged && externalSessions ? externalSessions : internalSessions;
  const setSessions =
    shellSidebarManaged && setExternalSessions ? setExternalSessions : setInternalSessions;
  const selectedTaskId =
    shellSidebarManaged && externalSelectedTaskId !== undefined
      ? externalSelectedTaskId
      : internalSelectedTaskId;
  const setSelectedTaskId =
    shellSidebarManaged && setExternalSelectedTaskId
      ? setExternalSelectedTaskId
      : setInternalSelectedTaskId;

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
  const [pendingModeConfigConfirm, setPendingModeConfigConfirm] =
    useState<ModeConfigChangeNotice | null>(null);
  const [pendingNoVisionConfirm, setPendingNoVisionConfirm] = useState<string | null>(null);

  const [rightPanelOpen, setRightPanelOpen] = useState(false);
  const [rightPanelTab, setRightPanelTab] = useState<RightPanelTab>("artifact");
  const [browserWide, setBrowserWide] = useState(false);
  const [selectedBrowserRunId, setSelectedBrowserRunId] = useState<string | null>(null);
  const [liveBrowserSessions, setLiveBrowserSessions] = useState<BrowserSessionView[]>([]);
  const [artifactTab, setArtifactTab] = useState<ArtifactTab>("content");
  const [selectedArtifactId, setSelectedArtifactId] = useState<string | null>(null);
  const [evidenceModal, setEvidenceModal] = useState<SourceCitation | null>(null);
  const [expandedTools, setExpandedTools] = useState<Record<string, boolean>>({});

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
  const [opsRollbackPlan, setOpsRollbackPlan] = useState("回滚至上一稳定镜像版本并执行健康检查");
  const [opsVerificationCriteria, setOpsVerificationCriteria] = useState(
    "HTTP /health 返回 200 且 5 分钟错误率 < 0.1%",
  );
  const [opsResolutionReason, setOpsResolutionReason] = useState("");
  const [opsDeployModalOpen, setOpsDeployModalOpen] = useState(false);

  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const timelineRef = useRef<HTMLDivElement | null>(null);
  const docInputRef = useRef<HTMLInputElement | null>(null);
  const imgInputRef = useRef<HTMLInputElement | null>(null);
  const isComposingRef = useRef(false);
  const [sendingTaskId, setSendingTaskId] = useState<string | null>(null);
  const pendingSendTasksRef = useRef<Set<string>>(new Set());
  const sendNonceByTaskRef = useRef<Record<string, number>>({});

  const activeSession = useMemo(
    () => sessions.find((s) => s.task_id === selectedTaskId) ?? null,
    [sessions, selectedTaskId],
  );

  const upsertSessionInList = useCallback(
    (updated: TaskSessionView) => {
      setSessions((prev) => {
        const idx = prev.findIndex((x) => x.task_id === updated.task_id);
        if (idx === -1) return [updated, ...prev];
        const next = [...prev];
        next[idx] = updated;
        return next;
      });
    },
    [setSessions],
  );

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
  }, [localProject.project_id, setErrorMsg, setSelectedTaskId, setSessions]);

  useEffect(() => {
    setSelectedRefs([]);
    setTargetRoleId(null);
    setDraftText("");
    setPendingModeConfigConfirm(null);
    setPendingNoVisionConfirm(null);
    setSessionNotice(null);
    void loadSessions();
  }, [loadSessions]);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void listen<TaskSessionUpdatedEvent>("task-session-updated", (event) => {
      const payload = event.payload;
      if (!payload?.session) return;
      if (payload.session.project_id !== localProject.project_id) return;
      if (pendingSendTasksRef.current.has(payload.session.task_id)) return;
      upsertSessionInList(payload.session);
      if (payload.task_id === selectedTaskId && payload.error_message) {
        setErrorMsg(payload.error_message);
      }
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {
        // Ignore in non-Tauri environments.
      });
    return () => {
      if (unlisten) unlisten();
    };
  }, [localProject.project_id, selectedTaskId, setErrorMsg, upsertSessionInList]);

  const hasAnyRunningSession = useMemo(
    () => sessions.some((s) => s.state === "running"),
    [sessions],
  );

  useEffect(() => {
    if (!hasAnyRunningSession) return;
    let cancelled = false;
    const poll = async () => {
      try {
        const list = await invoke<TaskSessionView[]>("list_task_sessions", {
          projectId: localProject.project_id,
        });
        if (cancelled || !Array.isArray(list)) return;
        setSessions((prev) => {
          if (pendingSendTasksRef.current.size === 0) return list;
          return list.map((item) => {
            if (!pendingSendTasksRef.current.has(item.task_id)) return item;
            return prev.find((p) => p.task_id === item.task_id) ?? item;
          });
        });
        if (!pendingSendTasksRef.current.has(selectedTaskId ?? "")) {
          const cur = list.find((s) => s.task_id === selectedTaskId);
          if (cur && cur.state !== "running" && cur.last_error_message) {
            setErrorMsg(cur.last_error_message);
          }
        }
      } catch {
        // Ignore transient polling failures outside active Tauri session.
      }
    };
    const timer = window.setInterval(() => void poll(), 1200);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [hasAnyRunningSession, localProject.project_id, selectedTaskId, setErrorMsg, setSessions]);

  useEffect(() => {
    const el = timelineRef.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight;
  }, [activeSession?.task_id, activeSession?.timeline.length]);

  const activeSessionState = activeSession?.state;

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
        // Offline or fallback already cached in session.
      });
    return () => {
      cancelled = true;
    };
  }, [selectedTaskId, activeSessionState, upsertSessionInList]);

  useEffect(() => {
    const onDocDown = () => {
      setPlusMenuOpen(false);
      setPermMenuOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setPlusMenuOpen(false);
        setPermMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocDown);
    window.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDocDown);
      window.removeEventListener("keydown", onKey);
    };
  }, []);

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

  function openRightPanel(tab: RightPanelTab, artTab?: ArtifactTab, artifactId?: string) {
    setRightPanelTab(tab);
    if (artTab) setArtifactTab(artTab);
    if (artifactId) setSelectedArtifactId(artifactId);
    setRightPanelOpen(true);
  }

  function openBrowserPanel(runId?: string) {
    if (runId) setSelectedBrowserRunId(runId);
    openRightPanel("browser");
  }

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
      setSessionNotice(
        `审批模式已切换为「${APPROVAL_MODE_DISPLAY[mode]?.title ?? mode}」，从下一个动作开始生效`,
      );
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
      setSessionNotice("链接已通过受控代理抓取并附带到当前消息");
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
      setSessionNotice("已暂停，当前回合已中止");
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleStopTask(confirmedStopped: boolean) {
    if (!activeSession) return;
    const targetTaskId = activeSession.task_id;
    sendNonceByTaskRef.current[targetTaskId] = (sendNonceByTaskRef.current[targetTaskId] ?? 0) + 1;
    pendingSendTasksRef.current.delete(targetTaskId);
    setSendingTaskId((cur) => (cur === targetTaskId ? null : cur));
    setErrorMsg(null);
    setBusy(true);
    try {
      const updated = await invoke<TaskSessionView>("stop_task_session", {
        taskId: targetTaskId,
        confirmedStopped,
      });
      upsertSessionInList(updated);
      setSessionNotice(
        confirmedStopped
          ? "任务已停止并确认全部子进程退出"
          : "进程确认退出前处于「停止待核实」，操作锁保持中",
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
      openRightPanel("artifact", "content", res.artifact.artifact_id);
      const latest = res.artifact.versions[res.artifact.versions.length - 1];
      setSessionNotice(
        `调研报告「${res.artifact.title}」v${res.artifact.latest_version} 已生成（${latest?.citations.length ?? 0} 条引用 / ${latest?.evidence_gaps.length ?? 0} 个证据缺口）`,
      );
    } catch (err) {
      setErrorMsg(String(err));
      void loadSessions();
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
        openRightPanel("artifact", "review", res.artifacts[0].artifact_id);
      }
      const pendingDiv = res.design.divergences.filter((d) => !d.resolution).length;
      setSessionNotice(
        pendingDiv > 0
          ? `设计互审已完成 ${res.design.rework_round}/${res.design.max_auto_rework} 轮，有 ${pendingDiv} 项分歧需要你裁决`
          : `设计互审已完成 ${res.design.rework_round}/${res.design.max_auto_rework} 轮，可审阅成果`,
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
    const resolution = adjudicationResolutions[divergenceId] ?? "adopt_architect";
    if (!note && resolution === "custom_decision") {
      setErrorMsg("选择自定义裁决时请填写理由");
      return;
    }
    setErrorMsg(null);
    setBusy(true);
    try {
      const updated = await invoke<TaskSessionView>("adjudicate_design_divergence_cmd", {
        request: {
          task_id: activeSession.task_id,
          divergence_id: divergenceId,
          resolution,
          note: note || `采纳方案：${resolution}`,
        },
      });
      upsertSessionInList(updated);
      setSessionNotice("已记录你的决定并写入任务时间线");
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
        openRightPanel("artifact", "review", res.artifacts[0].artifact_id);
      }
      const latest = res.dev.checkpoints[res.dev.checkpoints.length - 1];
      setSessionNotice(
        `已完成检查点 ${latest?.checkpoint_id ?? ""}，独立盲审 ${res.dev.blind_reviews.filter((r) => !r.stale).length} 份`,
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
    const resolution = devDivResolutions[divergenceId] ?? "adopt_reviewer_1";
    if (!note && resolution === "custom_decision") {
      setErrorMsg("请填写裁决说明");
      return;
    }
    setErrorMsg(null);
    setBusy(true);
    try {
      const updated = await invoke<TaskSessionView>("adjudicate_dev_divergence_cmd", {
        request: {
          task_id: activeSession.task_id,
          divergence_id: divergenceId,
          resolution,
          note: note || `采纳意见：${resolution}`,
        },
      });
      upsertSessionInList(updated);
      setSessionNotice("已完成开发审查分歧裁决，现可按需发起推送申请");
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
      setSessionNotice("已生成推送确认单，请核对目标分支与检查点后确认");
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
      setSessionNotice(approved ? "已推送到远端分支，不会自动合并到 main" : "已取消推送，检查点仅保留在本地");
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRunTestWorkflow(confirmSwitch = false) {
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
          confirm_d05_checkout_switch: confirmSwitch,
          test_program_and_args: commandParts,
        },
      });
      upsertSessionInList(result.session);
      if (result.artifacts.length > 0) {
        openRightPanel("artifact", "content", result.artifacts[0].artifact_id);
      }
      if (result.test.stage === "awaiting_d05_checkout_switch") {
        setSessionNotice("白盒测试需要本地源码，请先确认临时切换至开发模式完成授权取码。");
      } else {
        setSessionNotice(`测试执行完成（未覆盖项 ${result.test.uncovered_items.length} 项）`);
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
        openRightPanel("artifact", "content", result.artifacts[0].artifact_id);
      }
      setSessionNotice(
        `已完成只读日志诊断（连接器 ${result.ops.connector_name}，采集 ${result.ops.diagnostic_logs.length} 条日志）`,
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
      const updated = await invoke<TaskSessionView>("request_ops_deploy_approval_cmd", {
        request: {
          task_id: activeSession.task_id,
          environment: opsEnvironment.trim(),
          release_version: opsReleaseVersion.trim(),
          rollback_plan: opsRollbackPlan.trim(),
          verification_criteria: opsVerificationCriteria.trim(),
        },
      });
      upsertSessionInList(updated);
      setOpsDeployModalOpen(false);
      setSessionNotice("已生成部署审批单，请在下方面板核对后批准或拒绝");
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleConfirmOpsDeploy(ticket: OpsApprovalTicket, approved: boolean) {
    if (!activeSession) return;
    setBusy(true);
    setErrorMsg(null);
    setSessionNotice(null);
    try {
      const updated = await invoke<TaskSessionView>("confirm_and_execute_ops_deploy_cmd", {
        request: {
          task_id: activeSession.task_id,
          ticket_id: ticket.ticket_id,
          confirmation_id: ticket.confirmation_id,
          approved,
        },
      });
      upsertSessionInList(updated);
      if (updated.state === "outcome_unknown") {
        setSessionNotice("部署结果待确认，已锁定写入；请先查询实际状态，不要自动重试。");
      } else {
        setSessionNotice(approved ? "已批准并完成部署。" : "你拒绝了这次部署，不会自动再次发起。");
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
        `远端实际状态：${updated.workflow?.ops?.last_status_check?.remote_state ?? "已查询"}`,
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
      const updated = await invoke<TaskSessionView>("resolve_ops_outcome_unknown_cmd", {
        request: {
          task_id: activeSession.task_id,
          resolution,
          reason: opsResolutionReason.trim() || `基于远端状态核查确认：${resolution}`,
        },
      });
      upsertSessionInList(updated);
      setSessionNotice("已核实实际状态，操作锁已解除");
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
      const updated = await invoke<TaskSessionView>("manual_release_ops_write_lock_cmd", {
        request: {
          task_id: activeSession.task_id,
          reason: opsResolutionReason.trim() || "人工核对后手动解除操作锁",
        },
      });
      upsertSessionInList(updated);
      setSessionNotice(updated.workflow?.ops?.stop_outcome_note ?? "操作锁已手动解除");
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
    const terminalHint = getTerminalTaskComposerHint(activeSession.state);
    if (terminalHint) {
      setErrorMsg(terminalHint);
      return;
    }
    const taskId = activeSession.task_id;
    if (pendingSendTasksRef.current.has(taskId)) return;
    const textToSend = opts?.overrideText ?? draftText;
    const cleanText = textToSend.trim();
    if (!cleanText && activeSession.staged_attachments.length === 0 && !opts?.slashCommand) {
      setErrorMsg("请输入任务内容或添加附件后再发送");
      return;
    }

    const prevSession = activeSession;
    const prevDraft = draftText;
    const prevRefs = selectedRefs;
    const prevTargetRoleId = targetRoleId;
    const targetParticipant =
      (prevTargetRoleId
        ? prevSession.participants.find((p) => p.role_id === prevTargetRoleId)
        : undefined) ?? prevSession.participants[0];
    const nowIso = new Date().toISOString();
    const displayText = cleanText || opts?.slashCommand || "（见附件）";
    const actorDisplayName = userDisplayName?.trim() || "我";
    const optimisticUserEvent: TimelineEvent = {
      event_id: `optimistic-user-${Date.now()}`,
      kind: "user",
      timestamp: nowIso,
      actor_role_id: null,
      actor_role_name: actorDisplayName,
      actor_cli: null,
      text: displayText,
      attachments: prevSession.staged_attachments,
      references: prevRefs,
      vision_deliveries: [],
      approval_mode: null,
    };
    const optimisticRunningEvent: TimelineEvent = {
      event_id: `optimistic-run-${Date.now()}`,
      kind: "running",
      timestamp: nowIso,
      actor_role_id: targetParticipant?.role_id ?? null,
      actor_role_name: targetParticipant?.role_name ?? "角色",
      actor_cli: targetParticipant?.cli ?? null,
      text: `${targetParticipant?.role_name ?? "角色"}正在准备…`,
      attachments: [],
      references: [],
      vision_deliveries: [],
      approval_mode: null,
    };
    const optimisticSession: TaskSessionView = {
      ...prevSession,
      state: "running",
      last_error_message: null,
      staged_attachments: [],
      timeline: [...prevSession.timeline, optimisticUserEvent, optimisticRunningEvent],
    };

    const myNonce = (sendNonceByTaskRef.current[taskId] ?? 0) + 1;
    sendNonceByTaskRef.current[taskId] = myNonce;
    pendingSendTasksRef.current.add(taskId);
    setSendingTaskId(taskId);
    setErrorMsg(null);
    setSessionNotice(null);
    setPopup(null);
    if (!opts?.overrideText) {
      setDraftText("");
    }
    setSelectedRefs([]);
    setTargetRoleId(null);
    upsertSessionInList(optimisticSession);

    try {
      const res = await invoke<SendTaskMessageOutcome>("send_task_message", {
        request: {
          task_id: taskId,
          text: textToSend,
          target_role_id: prevTargetRoleId,
          references: prevRefs,
          slash_command: opts?.slashCommand ?? null,
          confirm_mode_config_update: opts?.confirmModeConfigUpdate ?? false,
          acknowledge_no_vision: opts?.acknowledgeNoVision ?? false,
          read_only_diagnosis: readOnlyDiagnosis,
        },
      });
      pendingSendTasksRef.current.delete(taskId);
      setSendingTaskId((cur) => (cur === taskId ? null : cur));
      if (sendNonceByTaskRef.current[taskId] !== myNonce) {
        return;
      }
      upsertSessionInList(res.session);

      if (res.status === "requires_mode_config_confirmation") {
        if (!opts?.overrideText) setDraftText(prevDraft);
        setSelectedRefs(prevRefs);
        setTargetRoleId(prevTargetRoleId);
        setPendingModeConfigConfirm(res.mode_config_notice);
        setSessionNotice(res.warning_message ?? "管理员配置已更新，请确认后再发送");
      } else if (res.status === "requires_no_vision_confirmation") {
        if (!opts?.overrideText) setDraftText(prevDraft);
        setSelectedRefs(prevRefs);
        setTargetRoleId(prevTargetRoleId);
        setPendingNoVisionConfirm(
          res.warning_message ?? "当前任务没有支持视觉的角色/模型，确认仅传占位文字？",
        );
      } else if (res.status === "blocked") {
        if (!opts?.overrideText) setDraftText(prevDraft);
        setSelectedRefs(prevRefs);
        setTargetRoleId(prevTargetRoleId);
        setErrorMsg(res.blocking_reasons.join("；") || res.warning_message || "发送被权限规则拦截");
      } else if (res.status === "cancelled") {
        setPendingModeConfigConfirm(null);
        setPendingNoVisionConfirm(null);
      } else if (res.status === "sent") {
        setPendingModeConfigConfirm(null);
        setPendingNoVisionConfirm(null);
        setBlockedLeaseExtensions([]);
        setPopup(null);
        setSessionNotice(null);
      }
    } catch (err) {
      pendingSendTasksRef.current.delete(taskId);
      setSendingTaskId((cur) => (cur === taskId ? null : cur));
      if (sendNonceByTaskRef.current[taskId] !== myNonce) {
        return;
      }
      upsertSessionInList(prevSession);
      if (!opts?.overrideText) setDraftText(prevDraft);
      setSelectedRefs(prevRefs);
      setTargetRoleId(prevTargetRoleId);
      const msg = String(err);
      setErrorMsg(msg);
      void loadSessions();
      if (msg.includes("工具租约")) {
        const matches = Array.from(msg.matchAll(/([a-zA-Z0-9._-]+)@[a-zA-Z0-9._-]+/g)).map(
          (m) => m[1],
        );
        setBlockedLeaseExtensions(Array.from(new Set(matches)));
      }
    }
  }

  async function handleDisableBlockedExtension(extId: string) {
    setErrorMsg(null);
    setBusy(true);
    try {
      await invoke("disable_market_extension", { extensionId: extId });
      setBlockedLeaseExtensions((prev) => prev.filter((id) => id !== extId));
      setSessionNotice(`已在本项目禁用扩展 ${extId}，可重新发送任务消息。`);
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
      const next = draftText.slice(0, popup.start) + ins + draftText.slice(popup.caretEnd);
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
    const stripped = draftText.slice(0, popup.start) + draftText.slice(popup.caretEnd);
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
      openRightPanel("artifact", "diff");
      return;
    }
    if (cmd.action === "export") {
      setDraftText(stripped);
      openRightPanel("artifact", "export");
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

  const activeArtifactBundle = useMemo(() => {
    if (!activeSession) return null;
    return (
      activeSession.project_artifacts.find((b) => b.artifact_id === selectedArtifactId) ??
      activeSession.project_artifacts[0] ??
      null
    );
  }, [activeSession, selectedArtifactId]);

  const activeArtifactVersion = useMemo(() => {
    if (!activeArtifactBundle) return null;
    return activeArtifactBundle.versions[activeArtifactBundle.versions.length - 1] ?? null;
  }, [activeArtifactBundle]);

  const allCitations = activeArtifactVersion?.citations ?? [];
  const allGaps = activeArtifactVersion?.evidence_gaps ?? [];

  const browserSessions = useMemo(() => {
    if (!activeSession) return [];
    const merged = new Map<string, BrowserSessionView>();
    for (const b of activeSession.browser_sessions ?? []) {
      merged.set(b.run_id, b);
    }
    for (const b of liveBrowserSessions) {
      if (b.task_id === activeSession.task_id || !b.task_id) {
        merged.set(b.run_id, b);
      }
    }
    return Array.from(merged.values()).sort((a, b) =>
      a.started_at.localeCompare(b.started_at),
    );
  }, [activeSession, liveBrowserSessions]);

  const hasLiveBrowser = browserSessions.some(
    (b) => b.control_mode === "role_browsing" || b.control_mode === "user_takeover",
  );
  const hasUserTakeoverBrowser = browserSessions.some(
    (b) => b.control_mode === "user_takeover",
  );
  const hasPendingBrowserSubmit = browserSessions.some(
    (b) =>
      b.control_mode !== "user_stopped" &&
      b.submit_requests.some((r) => r.status === "pending"),
  );

  useEffect(() => {
    setLiveBrowserSessions([]);
    setSelectedBrowserRunId(null);
  }, [activeSession?.task_id]);

  useEffect(() => {
    if (!activeSession) return;
    if (!hasLiveBrowser && !(rightPanelOpen && rightPanelTab === "browser")) return;
    let cancelled = false;
    const poll = async () => {
      try {
        const list = await invoke<BrowserSessionView[]>("get_task_browser_sessions", {
          taskId: activeSession.task_id,
        });
        if (!cancelled && Array.isArray(list)) {
          setLiveBrowserSessions(list);
          const targetRun =
            list.find((s) => s.run_id === selectedBrowserRunId) ?? list[list.length - 1];
          if (
            targetRun &&
            targetRun.cdp_attached &&
            (targetRun.control_mode === "role_browsing" ||
              targetRun.control_mode === "user_takeover") &&
            rightPanelOpen &&
            rightPanelTab === "browser"
          ) {
            const refreshed = await invoke<BrowserSessionView>("browser_refresh_live_view", {
              taskId: activeSession.task_id,
              runId: targetRun.run_id,
            });
            if (!cancelled && refreshed) {
              setLiveBrowserSessions((prev) =>
                prev.map((x) => (x.run_id === refreshed.run_id ? refreshed : x)),
              );
            }
          }
        }
      } catch {
        // Ignore transient polling failures outside active Tauri session.
      }
    };
    const timer = window.setInterval(() => void poll(), 2000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeSession, hasLiveBrowser, rightPanelOpen, rightPanelTab, selectedBrowserRunId]);

  async function handleBrowserTakeover(runId: string) {
    if (!activeSession) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await invoke<TaskSessionView>("browser_takeover_run", {
        taskId: activeSession.task_id,
        runId,
      });
      upsertSessionInList(updated);
      setLiveBrowserSessions(updated.browser_sessions ?? []);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleBrowserHandback(runId: string) {
    if (!activeSession) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await invoke<TaskSessionView>("browser_handback_run", {
        taskId: activeSession.task_id,
        runId,
      });
      upsertSessionInList(updated);
      setLiveBrowserSessions(updated.browser_sessions ?? []);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleBrowserStop(runId: string) {
    if (!activeSession) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await invoke<TaskSessionView>("browser_stop_run", {
        taskId: activeSession.task_id,
        runId,
      });
      upsertSessionInList(updated);
      setLiveBrowserSessions(updated.browser_sessions ?? []);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleBrowserNavigate(
    runId: string,
    action: "back" | "forward" | "reload" | "go",
    index?: number,
  ) {
    if (!activeSession) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const view = await invoke<BrowserSessionView>("browser_navigate_user", {
        taskId: activeSession.task_id,
        runId,
        action,
        index: index ?? null,
        url: null,
      });
      setLiveBrowserSessions((prev) => {
        const idx = prev.findIndex((s) => s.run_id === view.run_id);
        if (idx >= 0) {
          const copy = [...prev];
          copy[idx] = view;
          return copy;
        }
        return [...prev, view];
      });
      setSessions((prev) =>
        prev.map((s) =>
          s.task_id === activeSession.task_id
            ? {
                ...s,
                browser_sessions: (s.browser_sessions ?? []).map((b) =>
                  b.run_id === view.run_id ? view : b,
                ),
              }
            : s,
        ),
      );
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleBrowserInteract(
    runId: string,
    kind: "click" | "scroll",
    x: number,
    y: number,
    deltaY?: number,
  ) {
    if (!activeSession) return;
    setErrorMsg(null);
    try {
      const view = await invoke<BrowserSessionView>("browser_interact_user", {
        taskId: activeSession.task_id,
        runId,
        kind,
        x,
        y,
        deltaY: deltaY ?? null,
        text: null,
      });
      setLiveBrowserSessions((prev) => {
        const idx = prev.findIndex((s) => s.run_id === view.run_id);
        if (idx >= 0) {
          const copy = [...prev];
          copy[idx] = view;
          return copy;
        }
        return [...prev, view];
      });
    } catch (err) {
      setErrorMsg(String(err));
    }
  }

  async function handleBrowserDecideApproval(
    runId: string,
    approvalId: string,
    allowOnce: boolean,
  ) {
    if (!activeSession) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await invoke<TaskSessionView>("browser_decide_submit_approval", {
        taskId: activeSession.task_id,
        runId,
        approvalId,
        allowOnce,
      });
      upsertSessionInList(updated);
      setLiveBrowserSessions(updated.browser_sessions ?? []);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  const attachmentWarnings = useMemo(() => {
    if (!activeSession) return [];
    const warns: string[] = [];
    if (activeSession.staged_attachments.some((a) => a.kind === "img")) {
      const noVision = activeSession.participants
        .filter((p) => !p.model_supports_vision)
        .map((p) => p.role_name);
      if (noVision.length > 0) {
        warns.push(
          `${noVision.join("、")}当前配置的模型不支持图片，图片不会传给${noVision.length > 1 ? "它们" : "它"}`,
        );
      }
    }
    if (
      activeSession.staged_attachments.some((a) => a.kind === "link") &&
      !activeProject?.external_network_enabled
    ) {
      warns.push("本项目已关闭外网，链接不会被抓取");
    }
    if (activeSession.staged_attachments.some((a) => a.kind === "doc")) {
      warns.push("文档会先复制到 materials/ 再交给角色");
    }
    return warns;
  }, [activeSession, activeProject]);

  function renderTitleBlock(session: TaskSessionView) {
    if (renaming) {
      return (
        <Input
          className="grow"
          style={{ height: 30, fontSize: 15, fontWeight: 600 }}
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
      );
    }

    if (session.state === "draft" && !session.title_edited) {
      return (
        <h1 className="grow ellipsis row" style={{ gap: 6 }}>
          <span className="faint">新任务</span>
          <span className="faint small" style={{ fontWeight: 400 }}>
            · 发送第一条消息后自动命名
          </span>
          <IconButton
            icon="pencil"
            iconSize="sm"
            label="重命名"
            style={{ width: 24, height: 24 }}
            onClick={() => {
              setTitleInput("");
              setRenaming(true);
            }}
          />
        </h1>
      );
    }

    return (
      <h1 className="grow ellipsis row" style={{ gap: 6 }}>
        <span className="ellipsis">{session.title}</span>
        {session.title_auto && <Pill>自动命名</Pill>}
        <IconButton
          icon="pencil"
          iconSize="sm"
          label="重命名"
          style={{ width: 24, height: 24 }}
          onClick={() => {
            setTitleInput(session.title === "新任务" ? "" : session.title);
            setRenaming(true);
          }}
        />
      </h1>
    );
  }

  function renderComposer(session: TaskSessionView) {
    const isDraft = session.state === "draft";
    const isRunning = session.state === "running";
    const isTerminal = isTerminalTaskState(session.state);
    const terminalHint = getTerminalTaskComposerHint(session.state);
    const isSending = sendingTaskId === session.task_id;
    const canSend =
      !busy &&
      !isSending &&
      !isRunning &&
      !isTerminal &&
      (Boolean(draftText.trim()) || session.staged_attachments.length > 0);
    const curPerm = APPROVAL_MODE_DISPLAY[session.approval_mode] ?? {
      title: session.approval_mode,
      desc: "",
    };

    return (
      <div className="composer">
        {terminalHint && (
          <div style={{ marginBottom: 8 }}>
            <Notice tone="neutral">{terminalHint}</Notice>
          </div>
        )}
        {pendingModeConfigConfirm && (
          <div style={{ marginBottom: 8 }}>
            <Notice tone="warn">
              <div className="col" style={{ gap: 8 }}>
                <div>
                  <b>空会话期间管理员配置已更新：</b>
                  {pendingModeConfigConfirm.summary}
                </div>
                <div className="row">
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={busy}
                    onClick={() => void handleSendMessage({ confirmModeConfigUpdate: true })}
                  >
                    确认新配置并发送
                  </Button>
                  <Button size="sm" onClick={() => setPendingModeConfigConfirm(null)}>
                    暂不发送
                  </Button>
                </div>
              </div>
            </Notice>
          </div>
        )}

        {pendingNoVisionConfirm && (
          <div style={{ marginBottom: 8 }}>
            <Notice tone="warn">
              <div className="col" style={{ gap: 8 }}>
                <div>{pendingNoVisionConfirm}</div>
                <div className="row">
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={busy}
                    onClick={() => void handleSendMessage({ acknowledgeNoVision: true })}
                  >
                    确认仅传占位文字并发送
                  </Button>
                  <Button size="sm" onClick={() => setPendingNoVisionConfirm(null)}>
                    取消
                  </Button>
                </div>
              </div>
            </Notice>
          </div>
        )}

        {attachmentWarnings.length > 0 && (
          <div className="faint small col" style={{ gap: 4, marginBottom: 6 }}>
            {attachmentWarnings.map((w) => (
              <div key={w} className="row">
                <Icon name="info" size="sm" />
                <span>{w}</span>
              </div>
            ))}
          </div>
        )}

        <div className="composer-box">
          {(session.staged_attachments.length > 0 ||
            selectedRefs.length > 0 ||
            targetRoleId) && (
            <div className="row" style={{ flexWrap: "wrap", gap: 6, marginBottom: 6 }}>
              {targetRoleId && (
                <Pill tone="accent">
                  <span>
                    @
                    {session.participants.find((p) => p.role_id === targetRoleId)?.role_name ??
                      targetRoleId}
                  </span>
                  <button
                    type="button"
                    className="icon-btn"
                    style={{ width: 16, height: 16 }}
                    onClick={() => setTargetRoleId(null)}
                    aria-label="移除角色引用"
                  >
                    <Icon name="x" size="sm" />
                  </button>
                </Pill>
              )}
              {session.staged_attachments.map((att) => (
                <span
                  key={att.attachment_id}
                  className="pill"
                  style={{
                    height: 26,
                    background: "var(--surface)",
                    borderColor: "var(--line)",
                    color: "var(--text)",
                  }}
                >
                  <Icon
                    name={att.kind === "doc" ? "clip" : att.kind === "img" ? "file" : "globe"}
                    size="sm"
                  />
                  <span className="faint" style={{ fontWeight: 400 }}>
                    {att.kind === "doc" ? "文档" : att.kind === "img" ? "图片" : "链接"}
                  </span>
                  <span>{att.name}</span>
                  <button
                    type="button"
                    className="icon-btn"
                    style={{ width: 18, height: 18 }}
                    onClick={() => void handleRemoveAttachment(att.attachment_id)}
                    aria-label={`移除 ${att.name}`}
                  >
                    <Icon name="x" size="sm" />
                  </button>
                </span>
              ))}
              {selectedRefs.map((r) => (
                <span
                  key={`${r.kind}:${r.id}`}
                  className="pill"
                  style={{
                    height: 26,
                    background: "var(--surface)",
                    borderColor: "var(--line)",
                    color: "var(--text)",
                  }}
                >
                  <Icon
                    name={
                      r.kind === "knowledge"
                        ? "book"
                        : r.kind === "task"
                          ? "tasks"
                          : "file"
                    }
                    size="sm"
                  />
                  <span>@{r.label}</span>
                  <button
                    type="button"
                    className="icon-btn"
                    style={{ width: 18, height: 18 }}
                    onClick={() =>
                      setSelectedRefs((prev) =>
                        prev.filter((x) => !(x.kind === r.kind && x.id === r.id)),
                      )
                    }
                    aria-label={`移除 ${r.label}`}
                  >
                    <Icon name="x" size="sm" />
                  </button>
                </span>
              ))}
            </div>
          )}

          {linkInputOpen && (
            <div className="row" style={{ marginBottom: 8 }}>
              <Input
                type="url"
                placeholder="输入需要受控抓取的 https:// 链接"
                value={linkUrlInput}
                onChange={(e) => setLinkUrlInput(e.target.value)}
                disabled={busy}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    void handleAttachLink();
                  }
                }}
              />
              <Button
                size="sm"
                variant="primary"
                onClick={() => void handleAttachLink()}
                disabled={busy || !linkUrlInput.trim()}
              >
                抓取并附带
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setLinkInputOpen(false)}>
                取消
              </Button>
            </div>
          )}

          {popup && (
            <div
              className="card pop"
              style={{ bottom: "calc(100% + 6px)", left: 0, width: 440, maxWidth: "100%" }}
              onMouseDown={(e) => e.stopPropagation()}
            >
              <div className="pop-head">
                <span>
                  {popup.type === "@"
                    ? popup.groupFilter
                      ? `引用${popup.groupFilter}`
                      : "引用角色、资料、成果、知识或任务"
                    : "命令与技能"}
                </span>
                <span className="faint">↑↓ 选择 · Enter 确认 · Esc 关闭</span>
              </div>
              {popupItems.length === 0 ? (
                <div className="faint small" style={{ padding: "10px 12px" }}>
                  没有匹配项
                </div>
              ) : (
                popupItems.map((item, idx) => {
                  const prevGroup = idx > 0 ? popupItems[idx - 1].group : "";
                  const showGroup = item.group !== prevGroup;
                  const isMention = popup.type === "@";
                  const mentionItem = isMention ? (item as MentionOptionView) : null;
                  const iconName =
                    item.group === "资料" || item.group === "成果"
                      ? "file"
                      : item.group === "知识"
                        ? "book"
                        : item.group === "任务"
                          ? "tasks"
                          : item.group === "技能"
                            ? "badge"
                            : "chev";
                  return (
                    <div key={item.id}>
                      {showGroup && <div className="pop-group">{item.group}</div>}
                      <button
                        type="button"
                        className={`pop-item ${idx === popup.index ? "on" : ""}`}
                        onMouseDown={(e) => {
                          e.preventDefault();
                          handlePickPopupItem(idx);
                        }}
                      >
                        {mentionItem?.group === "角色" ? (
                          <AgentAvatar cli={mentionItem.cli} />
                        ) : (
                          <span className="pop-ic">
                            <Icon name={iconName} size="sm" />
                          </span>
                        )}
                        <div className="grow" style={{ minWidth: 0 }}>
                          <div className="ellipsis">
                            {popup.type}
                            {item.label}
                          </div>
                          <div className="faint small ellipsis">{item.subtitle}</div>
                        </div>
                      </button>
                    </div>
                  );
                })
              )}
            </div>
          )}

          <textarea
            ref={textareaRef}
            rows={isDraft ? 4 : 2}
            value={draftText}
            disabled={busy || isSending || isTerminal}
            placeholder={
              terminalHint ??
              (isDraft
                ? "描述要做什么、要达成的目标和具体要求。输入 @ 引用角色、资料、成果，输入 / 使用命令或技能"
                : "补充说明、追问或要求修改。输入 @ 引用角色、资料、成果，输入 / 使用命令或技能")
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
                            index: (prev.index + (e.key === "ArrowDown" ? 1 : n - 1)) % n,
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
                if (canSend) void handleSendMessage();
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

          <div className="composer-tools" onMouseDown={(e) => e.stopPropagation()}>
            <button
              type="button"
              className={`icon-btn plus-btn ${plusMenuOpen ? "on" : ""}`}
              title="添加文档、图片、链接或引用"
              aria-label="添加文档、图片、链接或引用"
              onClick={() => {
                setPlusMenuOpen((v) => !v);
                setPermMenuOpen(false);
              }}
              disabled={busy || isSending || isTerminal}
            >
              <Icon name="plus" />
            </button>

            {plusMenuOpen && (
              <div
                className="card pop"
                style={{ bottom: 40, left: 0, width: 300, maxHeight: "none" }}
              >
                <button
                  type="button"
                  className="pop-item"
                  onClick={() => docInputRef.current?.click()}
                >
                  <span className="pop-ic">
                    <Icon name="clip" size="sm" />
                  </span>
                  <div className="grow">
                    <div>上传文档</div>
                    <div className="faint small">先复制到 materials/，再交给角色</div>
                  </div>
                </button>
                <button
                  type="button"
                  className="pop-item"
                  onClick={() => imgInputRef.current?.click()}
                >
                  <span className="pop-ic">
                    <Icon name="file" size="sm" />
                  </span>
                  <div className="grow">
                    <div>上传图片</div>
                    <div className="faint small">只传给支持视觉的模型</div>
                  </div>
                </button>
                <button
                  type="button"
                  className="pop-item"
                  onClick={() => {
                    setPlusMenuOpen(false);
                    setLinkInputOpen(true);
                  }}
                >
                  <span className="pop-ic">
                    <Icon name="globe" size="sm" />
                  </span>
                  <div className="grow">
                    <div>添加链接</div>
                    <div className="faint small">经受控代理抓取，遵守外网开关</div>
                  </div>
                </button>
                <div className="sep" style={{ margin: "4px 0" }} />
                <button
                  type="button"
                  className="pop-item"
                  onClick={() => startMentionFromMenu("资料")}
                >
                  <span className="pop-ic">
                    <Icon name="file" size="sm" />
                  </span>
                  <div className="grow">
                    <div>引用项目资料</div>
                    <div className="faint small">materials/ 中已有的文件</div>
                  </div>
                </button>
                <button
                  type="button"
                  className="pop-item"
                  onClick={() => startMentionFromMenu("成果")}
                >
                  <span className="pop-ic">
                    <Icon name="file" size="sm" />
                  </span>
                  <div className="grow">
                    <div>引用成果</div>
                    <div className="faint small">项目内的成果及其版本</div>
                  </div>
                </button>
                <button
                  type="button"
                  className="pop-item"
                  onClick={() => startMentionFromMenu("知识")}
                >
                  <span className="pop-ic">
                    <Icon name="book" size="sm" />
                  </span>
                  <div className="grow">
                    <div>引用知识库</div>
                    <div className="faint small">文档、代码画像、表结构</div>
                  </div>
                </button>
                <button
                  type="button"
                  className="pop-item"
                  onClick={() => startMentionFromMenu("任务")}
                >
                  <span className="pop-ic">
                    <Icon name="tasks" size="sm" />
                  </span>
                  <div className="grow">
                    <div>引用其他任务</div>
                    <div className="faint small">把另一个任务的记录作为背景</div>
                  </div>
                </button>
                <div className="sep" style={{ margin: "4px 0" }} />
                <button type="button" className="pop-item" onClick={startSlashFromMenu}>
                  <span className="pop-ic">
                    <Icon name="badge" size="sm" />
                  </span>
                  <div className="grow">
                    <div>使用技能或命令</div>
                    <div className="faint small">等同于输入 /</div>
                  </div>
                </button>
              </div>
            )}

            <Button
              size="sm"
              variant="ghost"
              title="审批模式"
              onClick={() => {
                setPermMenuOpen((v) => !v);
                setPlusMenuOpen(false);
              }}
              disabled={busy || isSending || isTerminal}
            >
              <Icon name="shield" size="sm" />
              <span>{curPerm.title}</span>
              <Icon name="down" size="sm" />
            </Button>

            {permMenuOpen && (
              <div
                className="card"
                style={{
                  position: "absolute",
                  bottom: 40,
                  left: 36,
                  width: 340,
                  maxWidth: "calc(100vw - 60px)",
                  zIndex: 35,
                  boxShadow: "var(--shadow-lg)",
                }}
              >
                <div className="card-b" style={{ padding: 6 }}>
                  {session.approval_options.map((opt) => {
                    const meta = APPROVAL_MODE_DISPLAY[opt.mode] ?? {
                      title: opt.mode,
                      desc: "",
                    };
                    const active = session.approval_mode === opt.mode;
                    return (
                      <button
                        key={opt.mode}
                        type="button"
                        className={`option ${active ? "on" : ""}`}
                        style={{ marginBottom: 4 }}
                        disabled={!opt.selectable}
                        onClick={() => void handleSwitchApprovalMode(opt.mode)}
                      >
                        <span className="radio" />
                        <div className="grow">
                          <div style={{ fontWeight: 600 }}>{meta.title}</div>
                          <div className="faint small">{meta.desc}</div>
                          {!opt.selectable && opt.disabled_reason && (
                            <div className="small" style={{ color: "var(--warn)" }}>
                              {opt.disabled_reason}
                            </div>
                          )}
                        </div>
                      </button>
                    );
                  })}
                </div>
                <div className="card-f small faint" style={{ display: "block" }}>
                  任何模式下都需要你逐次确认：{session.always_confirm_actions.join("、")}
                  。审批模式不会增加角色的能力。
                </div>
              </div>
            )}

            <span className="grow" />
            <span className="faint small keyhint">
              <kbd>@</kbd> 引用 <kbd>/</kbd> 命令
            </span>

            {isRunning && (
              <>
                <IconButton
                  icon="pause"
                  label="暂停"
                  disabled={busy || isSending}
                  onClick={() => void handlePauseTask()}
                />
                <IconButton
                  icon="stop"
                  label="停止"
                  style={{ color: "var(--bad)" }}
                  disabled={busy}
                  onClick={() => void handleStopTask(true)}
                />
              </>
            )}

            <button
              type="button"
              className="send-btn"
              disabled={!canSend}
              title={isDraft ? "发送并开始（Enter）" : "发送（Enter）"}
              aria-label={isDraft ? "发送并开始" : "发送"}
              onClick={() => void handleSendMessage()}
            >
              <Icon name="send" />
            </button>
          </div>
        </div>
      </div>
    );
  }

  function renderTimelineEvent(ev: TimelineEvent) {
    const relTime = formatRelativeTime(ev.timestamp);

    if (ev.kind === "user") {
      return (
        <div key={ev.event_id} className="ev me">
          <div className="gut">
            <span className="avatar" style={{ width: 26, height: 26, fontSize: 11 }}>
              {Array.from(ev.actor_role_name ?? "我")[0]}
            </span>
          </div>
          <div className="content">
            <div className="who">
              <span>{ev.actor_role_name ?? "我"}</span>
              {relTime && <span className="time">{relTime}</span>}
            </div>
            <div className="text">{ev.text}</div>
            {(ev.attachments.length > 0 || ev.references.length > 0) && (
              <div className="row" style={{ flexWrap: "wrap", gap: 6, marginTop: 6 }}>
                {ev.attachments.map((att) => (
                  <Pill key={att.attachment_id}>
                    <Icon
                      name={att.kind === "doc" ? "clip" : att.kind === "img" ? "file" : "globe"}
                      size="sm"
                    />
                    <span>
                      {att.name} ({formatFileSize(att.size_bytes)})
                    </span>
                  </Pill>
                ))}
                {ev.references.map((r) => (
                  <Pill key={`${r.kind}:${r.id}`}>@{r.label}</Pill>
                ))}
              </div>
            )}
            {ev.vision_deliveries.length > 0 && (
              <div className="faint small" style={{ marginTop: 4 }}>
                图片投递：
                {ev.vision_deliveries
                  .map((v) =>
                    v.delivered_as === "image"
                      ? `${v.role_name}（已传图片）`
                      : `${v.role_name}（${v.placeholder_text ?? "仅占位文字"}）`,
                  )
                  .join("；")}
              </div>
            )}
          </div>
        </div>
      );
    }

    if (ev.kind === "running") {
      return (
        <div key={ev.event_id} className="ev">
          <div className="gut">
            <AgentAvatar cli={ev.actor_cli} size="lg" />
          </div>
          <div className="content">
            <div className="who">
              <span className={ev.actor_cli ? `c-${ev.actor_cli}` : ""}>
                {ev.actor_role_name ?? "角色"}
              </span>
              {ev.actor_cli && (
                <span className="faint" style={{ fontWeight: 400 }}>
                  {cliDisplayName(ev.actor_cli)}
                </span>
              )}
            </div>
            <div className="row muted">
              <span className="spinner" aria-hidden="true" />
              <span>{ev.text}</span>
            </div>
          </div>
        </div>
      );
    }

    if (ev.kind === "perm") {
      return (
        <div key={ev.event_id} className="ev compact">
          <div className="gut">
            <Icon name="shield" size="sm" />
          </div>
          <div className="content small muted" style={{ paddingTop: 2 }}>
            {ev.text}
            {relTime && <span className="faint"> · {relTime}</span>}
          </div>
        </div>
      );
    }

    if (ev.kind === "blocked" || ev.kind === "error") {
      return (
        <div key={ev.event_id} className="ev compact">
          <div className="gut">
            <Icon name="lock" size="sm" />
          </div>
          <div className="content">
            <Notice tone="bad">{ev.text}</Notice>
          </div>
        </div>
      );
    }

    if (ev.kind === "tool" || ev.kind === "search") {
      const open = Boolean(expandedTools[ev.event_id]);
      const lines = ev.text.split("\n");
      const summary = lines[0] ?? ev.text;
      const detail = lines.slice(1).join("\n");
      return (
        <div key={ev.event_id} className="ev compact">
          <div className="gut">
            {ev.actor_cli ? (
              <AgentAvatar cli={ev.actor_cli} />
            ) : (
              <Icon name={ev.kind === "search" ? "globe" : "tool"} size="sm" />
            )}
          </div>
          <div className="content">
            <button
              type="button"
              className={`toolrow ${open ? "open" : ""}`}
              onClick={() =>
                setExpandedTools((prev) => ({ ...prev, [ev.event_id]: !prev[ev.event_id] }))
              }
            >
              <Icon name={ev.kind === "search" ? "globe" : "tool"} size="sm" />
              <span className="ellipsis grow">{summary}</span>
              {relTime && <span className="faint small">{relTime}</span>}
              {detail && <Icon name="chev" size="sm" className="chev" />}
            </button>
            {open && detail && <div className="tooldetail">{detail}</div>}
          </div>
        </div>
      );
    }

    if (ev.kind === "browse") {
      const runRef = ev.references.find((r) => r.kind === "browser_run")?.id;
      const br =
        browserSessions.find((b) => b.run_id === runRef) ??
        browserSessions[browserSessions.length - 1] ??
        null;
      const open = Boolean(expandedTools[ev.event_id]);
      const liveTxt =
        br?.control_mode === "role_browsing"
          ? " · 进行中"
          : br?.control_mode === "user_takeover"
            ? " · 你在操作"
            : "";
      const summaryLabel = br
        ? `浏览网页 ${br.pages.length} 个 · 拦截 ${br.blocked_events.length} 次${liveTxt}`
        : ev.text;
      return (
        <div key={ev.event_id} className="ev compact">
          <div className="gut">
            {ev.actor_cli ? <AgentAvatar cli={ev.actor_cli} /> : <Icon name="globe" size="sm" />}
          </div>
          <div className="content">
            <button
              type="button"
              className={`toolrow ${open ? "open" : ""}`}
              onClick={() =>
                setExpandedTools((prev) => ({ ...prev, [ev.event_id]: !prev[ev.event_id] }))
              }
            >
              <Icon name="globe" size="sm" />
              <span className="ellipsis grow">{summaryLabel}</span>
              {relTime && <span className="faint small">{relTime}</span>}
              <Icon name="chev" size="sm" className="chev" />
            </button>
            {open && br && (
              <div className="tooldetail" style={{ fontFamily: "var(--font)", fontSize: 12.5 }}>
                {br.pages.map((p) => (
                  <div key={p.page_id} className="row">
                    <Icon name="check" size="sm" />
                    <span className="ellipsis">{p.title}</span>
                    <span className="faint mono small">{hostOfUrl(p.url)}</span>
                  </div>
                ))}
                {br.blocked_events.map((blk) => (
                  <div key={blk.event_id} className="row" style={{ color: "var(--bad)" }}>
                    <Icon name="x" size="sm" />
                    <span>{blk.kind}</span>
                    <span className="faint">· {blk.reason}</span>
                  </div>
                ))}
              </div>
            )}
            <Button
              size="sm"
              variant="ghost"
              style={{ marginTop: 4 }}
              onClick={() => openBrowserPanel(br?.run_id)}
            >
              <Icon name="panel" size="sm" />
              在浏览器面板中查看
            </Button>
          </div>
        </div>
      );
    }

    if (ev.kind === "browse_approval") {
      const runRef = ev.references.find((r) => r.kind === "browser_run")?.id;
      const appRef = ev.references.find((r) => r.kind === "browser_approval")?.id;
      const br =
        browserSessions.find((b) => b.run_id === runRef) ??
        browserSessions.find((b) => b.submit_requests.some((r) => r.approval_id === appRef)) ??
        null;
      const req =
        br?.submit_requests.find((r) => r.approval_id === appRef) ??
        br?.submit_requests[0] ??
        null;
      if (!br || !req) return null;
      return (
        <div key={ev.event_id} className="ev">
          <div className="gut">
            <AgentAvatar cli={ev.actor_cli ?? br.cli} size="lg" />
          </div>
          <div className="content">
            <div className="who">
              <span className={ev.actor_cli ? `c-${ev.actor_cli}` : `c-${br.cli}`}>
                {ev.actor_role_name ?? br.role_name}
              </span>
              <span className="faint" style={{ fontWeight: 400 }}>
                {cliDisplayName(ev.actor_cli ?? br.cli)} · 浏览器
              </span>
              {relTime && <span className="time">{relTime}</span>}
            </div>
            <BrowserApprovalCard
              request={req}
              sessionStopped={br.control_mode === "user_stopped"}
              busy={busy}
              onDecide={(aid, allow) => void handleBrowserDecideApproval(br.run_id, aid, allow)}
            />
          </div>
        </div>
      );
    }

    if (ev.kind === "status" || ev.kind === "system" || !ev.actor_role_name) {
      return (
        <div key={ev.event_id} className="ev compact">
          <div className="gut" style={{ color: "var(--text-3)" }}>
            <Icon name="check" size="sm" />
          </div>
          <div className="content small muted" style={{ paddingTop: 2 }}>
            {ev.text}
            {relTime && <span className="faint"> · {relTime}</span>}
          </div>
        </div>
      );
    }

    return (
      <div key={ev.event_id} className="ev">
        <div className="gut">
          <AgentAvatar cli={ev.actor_cli} size="lg" />
        </div>
        <div className="content">
          <div className="who">
            <span className={ev.actor_cli ? `c-${ev.actor_cli}` : ""}>{ev.actor_role_name}</span>
            {ev.actor_cli && (
              <span className="faint" style={{ fontWeight: 400 }}>
                {cliDisplayName(ev.actor_cli)}
              </span>
            )}
            {relTime && <span className="time">{relTime}</span>}
          </div>
          <div className="text">{ev.text}</div>
        </div>
      </div>
    );
  }

  function renderSourcesPanel(session: TaskSessionView) {
    if (!activeArtifactBundle || !activeArtifactVersion) {
      return (
        <div className="faint small">
          这个任务的来源记录在时间线的工具调用中，或等待成果生成后查看引用明细。
        </div>
      );
    }

    return (
      <div className="col" style={{ gap: 8 }}>
        <div className="faint small" style={{ marginBottom: 4 }}>
          成果中的每条引用都能追溯到这里。缺少证据的结论会明确标注，不会编造来源。
        </div>
        {allCitations.length === 0 ? (
          <div className="faint small">当前版本暂未附带外部引用。</div>
        ) : (
          allCitations.map((c, idx) => (
            <button
              key={c.citation_id}
              type="button"
              className="src-item"
              onClick={() => setEvidenceModal(c)}
            >
              <span className="src-num">{idx + 1}</span>
              <div className="grow">
                <div style={{ fontWeight: 500 }}>{c.title}</div>
                <div className="faint small">
                  {c.source_type} · {c.location ?? c.source_id}
                  {c.retrieved_at ? ` · ${formatRelativeTime(c.retrieved_at)}` : ""}
                </div>
              </div>
            </button>
          ))
        )}
        {allGaps
          .filter((g) => !g.resolved)
          .map((g) => (
            <div
              key={g.gap_id}
              className="src-item"
              style={{ cursor: "default", borderStyle: "dashed" }}
            >
              <span
                className="src-num"
                style={{ background: "var(--warn-soft)", color: "var(--warn)" }}
              >
                ?
              </span>
              <div className="grow">
                <div style={{ fontWeight: 500 }}>{g.claim_or_section}</div>
                <div className="small" style={{ color: "var(--warn)" }}>
                  证据缺失 · {g.reason}
                </div>
              </div>
            </div>
          ))}
        {session.project_materials.length > 0 && (
          <div className="faint small" style={{ marginTop: 6 }}>
            项目资料目录（materials/）：{session.project_materials.join("、")}
          </div>
        )}
      </div>
    );
  }

  function renderRunDetailsPanel(session: TaskSessionView) {
    const workflowRuns: WorkflowRunTrace[] =
      session.workflow?.research?.runs ??
      session.workflow?.design?.runs ??
      session.workflow?.dev?.runs ??
      session.workflow?.test?.runs ??
      session.workflow?.ops?.runs ??
      session.workflow?.custom?.runs ??
      [];
    const tracesMap = new Map<string, WorkflowRunTrace>();
    for (const tr of session.run_traces ?? []) {
      tracesMap.set(tr.run_id, tr);
    }
    for (const tr of workflowRuns) {
      tracesMap.set(tr.run_id, tr);
    }
    const traces = Array.from(tracesMap.values());

    const traceByRole = new Map<string, WorkflowRunTrace>();
    for (const tr of traces) {
      traceByRole.set(tr.role_id, tr);
    }

    const latestRunId = session.active_run_id ?? traces[traces.length - 1]?.run_id ?? "尚未启动";

    return (
      <div className="col" style={{ gap: 16 }}>
        <div>
          <div className="small faint" style={{ marginBottom: 6 }}>
            参与角色与模型（管理员配置 ·{" "}
            {session.mode_config_session.frozen_revision ??
              session.mode_config_session.latest_revision}
            ）
          </div>
          <table className="tbl">
            <thead>
              <tr>
                <th />
                <th>角色</th>
                <th>模型</th>
                <th>上游实际模型</th>
              </tr>
            </thead>
            <tbody>
              {session.participants.map((p) => {
                const tr = traceByRole.get(p.role_id);
                return (
                  <tr key={p.role_id}>
                    <td>
                      <AgentAvatar cli={p.cli} off={!p.available} />
                    </td>
                    <td>
                      <b>{p.role_name}</b>
                      <div className="faint small">{cliDisplayName(p.cli)}</div>
                    </td>
                    <td className="mono">{p.model_id}</td>
                    <td className="small">
                      {tr?.upstream_resolved_model ? (
                        <span className="mono">{tr.upstream_resolved_model}</span>
                      ) : (
                        <span className="faint">上游未披露</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          <div className="faint small" style={{ marginTop: 6 }}>
            运行中模型固定不变；管理员紧急停用模型时任务会暂停，而不是换模型。
          </div>
        </div>

        <div>
          <div className="small faint" style={{ marginBottom: 6 }}>
            运行记录
          </div>
          <dl className="kv mono" style={{ fontSize: 11.5 }}>
            <div className="kv-row">
              <dt>运行编号</dt>
              <dd>{latestRunId}</dd>
            </div>
            <div className="kv-row">
              <dt>知识快照</dt>
              <dd>{session.pinned_knowledge_snapshot_id ?? "未固定"}</dd>
            </div>
            <div className="kv-row">
              <dt>审批模式</dt>
              <dd>
                {APPROVAL_MODE_DISPLAY[session.approval_mode]?.title ?? session.approval_mode}
              </dd>
            </div>
            <div className="kv-row">
              <dt>本地源码</dt>
              <dd>{session.has_local_code ? "已获取" : "无本地源码（只读模式）"}</dd>
            </div>
            <div className="kv-row">
              <dt>工具租约</dt>
              <dd>单次 ≤ 5 分钟</dd>
            </div>
            <div className="kv-row">
              <dt>角色配置</dt>
              <dd>仅写入本次运行的隔离目录</dd>
            </div>
          </dl>
        </div>

        {traces.length > 0 && (
          <div>
            <div className="small faint" style={{ marginBottom: 6 }}>
              隔离执行轨迹
            </div>
            <div className="col" style={{ gap: 6 }}>
              {traces.map((tr) => (
                <div
                  key={tr.run_id}
                  className="small"
                  style={{
                    padding: "8px 10px",
                    border: "1px solid var(--line)",
                    borderRadius: "var(--r)",
                    background: "var(--surface)",
                  }}
                >
                  <div className="row">
                    <AgentAvatar cli={tr.cli} size="sm" />
                    <b className="grow">{tr.role_name}</b>
                    <Tag>{tr.execution_mode}</Tag>
                  </div>
                  {(tr.worktree_path || tr.opencode_cwd || tr.hermes_home || tr.codex_home) && (
                    <div className="faint mono" style={{ marginTop: 4, fontSize: 11 }}>
                      {abbreviatePath(
                        tr.worktree_path ?? tr.opencode_cwd ?? tr.hermes_home ?? tr.codex_home,
                      )}
                    </div>
                  )}
                  {tr.error_detail && (
                    <div
                      className="mono"
                      style={{
                        marginTop: 4,
                        fontSize: 11,
                        color: "var(--bad)",
                        overflowWrap: "anywhere",
                      }}
                    >
                      {tr.error_detail}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    );
  }

  function renderWorkflowTimelineCards(session: TaskSessionView) {
    const dev = session.workflow?.dev;
    const design = session.workflow?.design;
    const ops = session.workflow?.ops;
    const test = session.workflow?.test;

    return (
      <>
        {/* Workflow Control Strip */}
        <div className="ev">
          <div className="gut">
            <Icon name="sliders" size="sm" />
          </div>
          <div className="content">
            <div className="workflow-bar">
              {session.mode === "research" && (
                <>
                  <div className="row grow">
                    <b>调研闭环</b>
                    <span className="faint">
                      {session.workflow?.research
                        ? `v${session.workflow.research.latest_version} · ${session.workflow.research.citations_count} 条引用`
                        : "按需检索资料并生成有引用的报告"}
                    </span>
                  </div>
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={busy}
                    onClick={() => void handleRunResearchWorkflow()}
                  >
                    {session.workflow?.research ? "继续迭代调研" : "执行调研闭环"}
                  </Button>
                </>
              )}

              {session.mode === "design" && (
                <>
                  <div className="row grow">
                    <b>设计互审</b>
                    <span className="faint">
                      {design
                        ? `第 ${design.rework_round}/${design.max_auto_rework} 轮 · 功能设计 v${design.business_latest_version} · 开发文档 v${design.architect_latest_version}`
                        : "业务分析师与架构分析师协作并互审"}
                    </span>
                  </div>
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={busy}
                    onClick={() => void handleRunDesignWorkflow()}
                  >
                    {design ? "重跑设计互审" : "执行设计互审"}
                  </Button>
                </>
              )}

              {session.mode === "dev" && (
                <>
                  <div className="row grow">
                    <b>开发闭环</b>
                    <span className="faint">
                      {dev
                        ? `检查点 ${dev.checkpoints.length} · 测试 ${dev.test_results.length} · 盲审 ${dev.blind_reviews.filter((r) => !r.stale).length}`
                        : "按需取码、独立工作树实现、测试与盲审"}
                    </span>
                  </div>
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={busy}
                    onClick={() => void handleRunDevWorkflow()}
                  >
                    {dev ? "生成新检查点" : "执行开发闭环"}
                  </Button>
                </>
              )}

              {session.mode === "test" && (
                <div className="col grow" style={{ gap: 8 }}>
                  <div className="row">
                    <b className="grow">测试执行</b>
                    <select
                      className="select"
                      style={{ height: 26, width: 170 }}
                      value={testKind}
                      disabled={busy}
                      onChange={(e) => setTestKind(e.target.value as "blackbox" | "whitebox")}
                    >
                      <option value="blackbox">黑盒 / 接口测试</option>
                      <option value="whitebox">白盒 / 源码测试</option>
                    </select>
                    <Button
                      size="sm"
                      variant="primary"
                      disabled={busy}
                      onClick={() => void handleRunTestWorkflow(false)}
                    >
                      运行测试
                    </Button>
                    {(testKind === "whitebox" ||
                      test?.stage === "awaiting_d05_checkout_switch") &&
                      !session.has_local_code && (
                        <Button
                          size="sm"
                          disabled={busy}
                          onClick={() => void handleRunTestWorkflow(true)}
                        >
                          取码后白盒测试
                        </Button>
                      )}
                  </div>
                  <div className="grid2" style={{ gap: 8 }}>
                    <Input
                      style={{ height: 28 }}
                      value={testTargetUrl}
                      disabled={busy}
                      placeholder="目标 URL（可选）"
                      onChange={(e) => setTestTargetUrl(e.target.value)}
                    />
                    <Input
                      style={{ height: 28 }}
                      value={testCommandText}
                      disabled={busy}
                      placeholder="测试命令（可选）"
                      onChange={(e) => setTestCommandText(e.target.value)}
                    />
                  </div>
                  {testWhitelist && (
                    <Input
                      style={{ height: 28 }}
                      value={testWhitelist}
                      disabled={busy}
                      placeholder="目标白名单（逗号分隔）"
                      onChange={(e) => setTestWhitelist(e.target.value)}
                    />
                  )}
                </div>
              )}

              {session.mode === "ops" && (
                <div className="row grow" style={{ flexWrap: "wrap" }}>
                  <b className="grow">运维工作流</b>
                  <Input
                    style={{ height: 26, width: 110 }}
                    value={opsEnvironment}
                    disabled={busy}
                    placeholder="环境"
                    onChange={(e) => setOpsEnvironment(e.target.value)}
                  />
                  <Input
                    style={{ height: 26, width: 120 }}
                    value={opsService}
                    disabled={busy}
                    placeholder="服务名"
                    onChange={(e) => setOpsService(e.target.value)}
                  />
                  <Button
                    size="sm"
                    disabled={busy || session.write_lock_held}
                    onClick={() => void handleRunOpsDiagnostics(false)}
                  >
                    只读日志诊断
                  </Button>
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={busy || session.write_lock_held}
                    onClick={() => setOpsDeployModalOpen(true)}
                  >
                    申请部署审批
                  </Button>
                </div>
              )}

              {session.mode === "custom" && (
                <div className="grow">
                  <CustomOrchestrationPanel
                    session={session}
                    draftText={draftText}
                    busy={busy}
                    setBusy={setBusy}
                    setErrorMsg={setErrorMsg}
                    setSessionNotice={setSessionNotice}
                    onSessionUpdated={upsertSessionInList}
                    onArtifactsProduced={(arts) => {
                      if (arts.length > 0) {
                        openRightPanel("artifact", "content", arts[arts.length - 1].artifact_id);
                      }
                    }}
                  />
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Produced Artifacts Chips */}
        {session.project_artifacts.map((art) => {
          const accepted = art.acceptances.some(
            (a) => a.artifact_version === art.latest_version && a.decision === "accepted",
          );
          const latest = art.versions[art.versions.length - 1];
          return (
            <div key={art.artifact_id} className="ev">
              <div className="gut">
                <AgentAvatar cli={latest?.producer.cli} size="lg" />
              </div>
              <div className="content">
                <div className="who">
                  <span>{latest?.producer.role_name ?? "成果"}</span>
                  {latest?.created_at && (
                    <span className="time">{formatRelativeTime(latest.created_at)}</span>
                  )}
                </div>
                <button
                  type="button"
                  className="artifact-chip"
                  onClick={() => openRightPanel("artifact", "content", art.artifact_id)}
                >
                  <span className="fi">
                    <Icon name="file" />
                  </span>
                  <div className="grow">
                    <div style={{ fontWeight: 600 }}>{art.title}</div>
                    <div className="faint small">
                      {art.kind} · v{art.latest_version}
                    </div>
                  </div>
                  {accepted ? (
                    <Pill tone="ok">已接受</Pill>
                  ) : (
                    <span className="faint small row" style={{ gap: 2 }}>
                      查看 <Icon name="chev" size="sm" />
                    </span>
                  )}
                </button>
              </div>
            </div>
          );
        })}

        {/* Dev Checkpoints, Test Results, Blind Reviews, Divergences & Push */}
        {dev?.checkpoints.map((cp) => (
          <div key={cp.checkpoint_id} className="ev">
            <div className="gut">
              <Icon name="git" />
            </div>
            <div className="content">
              <div className="who">
                <span>检查点</span>
                <span className="time">{formatRelativeTime(cp.created_at)}</span>
              </div>
              <button
                type="button"
                className="artifact-chip"
                onClick={() => openRightPanel("artifact", "review", cp.artifact_id)}
              >
                <span className="fi">
                  <Icon name="git" />
                </span>
                <div className="grow">
                  <div style={{ fontWeight: 600 }}>
                    检查点 {cp.checkpoint_id}{" "}
                    <span className="mono faint">
                      {cp.base_commit_sha.slice(0, 7)} → {cp.head_commit_sha.slice(0, 7)}
                    </span>
                  </div>
                  <div className="faint small">
                    {cp.changed_files.length} 个文件 · 不可变，审查与测试绑定该版本
                  </div>
                </div>
                <span className="faint small row" style={{ gap: 2 }}>
                  查看 <Icon name="chev" size="sm" />
                </span>
              </button>
            </div>
          </div>
        ))}

        {dev?.test_results.map((tr) => (
          <div key={tr.test_run_id} className="ev">
            <div className="gut">
              <Icon name="cpu" />
            </div>
            <div className="content">
              <div className="who">
                <span>测试工程师 · 运行测试</span>
                <span className="time">{formatRelativeTime(tr.recorded_at)}</span>
              </div>
              <div className="card">
                <div className="card-b" style={{ padding: "10px 12px" }}>
                  <div className="row">
                    <span className="mono grow ellipsis">$ {tr.command}</span>
                    <Pill tone={tr.passed ? "ok" : "bad"}>
                      退出码 {tr.exit_code ?? "—"}
                    </Pill>
                  </div>
                  {tr.output_excerpt && (
                    <div className="small" style={{ marginTop: 6 }}>
                      {tr.output_excerpt}
                    </div>
                  )}
                  <div className="faint small" style={{ marginTop: 4 }}>
                    结果取自真实命令输出，不采信角色自述。
                  </div>
                </div>
              </div>
            </div>
          </div>
        ))}

        {dev && dev.blind_reviews.length > 0 && (
          <div className="ev">
            <div className="gut">
              <Icon name="shield" />
            </div>
            <div className="content">
              <div className="who">首轮独立审查</div>
              <div className="faint small" style={{ margin: "-2px 0 8px" }}>
                两位审查员在不同引擎上独立读取同一检查点，提交前互相看不到对方意见。
              </div>
              <div className="cols2">
                {dev.blind_reviews.map((rv) => (
                  <div key={rv.review_id} className="review-col">
                    <h4>
                      <AgentAvatar cli={rv.cli} />
                      <span>
                        {rv.reviewer_role_name}
                        <div className="faint mono" style={{ fontWeight: 400, fontSize: 11 }}>
                          {rv.model_id}
                        </div>
                      </span>
                      <span className="grow" />
                      <Pill tone={rv.stale ? "warn" : rv.status === "approved" ? "ok" : "warn"}>
                        {rv.stale ? "已过期" : rv.status === "approved" ? "通过" : "需修改"}
                      </Pill>
                    </h4>
                    <div className="small">{rv.summary}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Design Divergences */}
        {design?.divergences.map((div) => (
          <div key={div.divergence_id} className="ev">
            <div className="gut">
              <span
                className="avatar"
                style={{
                  width: 26,
                  height: 26,
                  fontSize: 11,
                  background: div.resolution ? "var(--ok-soft)" : "var(--accent)",
                  color: div.resolution ? "var(--ok)" : "var(--accent-text)",
                }}
              >
                {div.resolution ? "✓" : "!"}
              </span>
            </div>
            <div className="content">
              <div className={`card ${div.resolution ? "" : "attn"}`}>
                <div
                  className="card-h"
                  style={
                    div.resolution
                      ? { background: "var(--ok-soft)", color: "var(--ok)" }
                      : undefined
                  }
                >
                  {div.resolution ? (
                    <>
                      <Icon name="check" size="sm" />
                      <span>你已决定 · {div.topic}</span>
                    </>
                  ) : (
                    <>
                      <span>需要你决定 · {div.topic}</span>
                      <span className="grow" />
                      <Tag>{div.section}</Tag>
                    </>
                  )}
                </div>
                <div className="card-b col" style={{ gap: 10 }}>
                  <div className="cols2">
                    <div className="review-col">
                      <h4>{div.business_role_name}</h4>
                      <div className="small">{div.business_position}</div>
                      <div className="faint small" style={{ marginTop: 4 }}>
                        依据：{div.business_evidence}
                      </div>
                    </div>
                    <div className="review-col">
                      <h4>{div.architect_role_name}</h4>
                      <div className="small">{div.architect_position}</div>
                      <div className="faint small" style={{ marginTop: 4 }}>
                        依据：{div.architect_evidence}
                      </div>
                    </div>
                  </div>
                  {div.resolution ? (
                    <div className="small">
                      <b>裁决结果：</b>
                      {div.resolution}
                      {div.resolution_note ? ` — ${div.resolution_note}` : ""}
                    </div>
                  ) : (
                    <div className="col" style={{ gap: 6 }}>
                      <Select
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
                      >
                        <option value="adopt_architect">采纳架构分析师方案</option>
                        <option value="adopt_business">采纳业务分析师方案</option>
                        <option value="custom_decision">自定义折中裁决</option>
                        <option value="accepted_exception">记录为已接受例外</option>
                      </Select>
                      <Textarea
                        rows={2}
                        placeholder="填写裁决理由或最终结论"
                        value={adjudicationNotes[div.divergence_id] ?? ""}
                        onChange={(e) =>
                          setAdjudicationNotes((prev) => ({
                            ...prev,
                            [div.divergence_id]: e.target.value,
                          }))
                        }
                      />
                    </div>
                  )}
                </div>
                {!div.resolution && (
                  <div className="card-f">
                    <span className="faint small grow">
                      由你做出并记录，不会无限自动互审。
                    </span>
                    <Button
                      size="sm"
                      variant="primary"
                      disabled={busy}
                      onClick={() => void handleAdjudicateDivergence(div.divergence_id)}
                    >
                      确认决定
                    </Button>
                  </div>
                )}
              </div>
            </div>
          </div>
        ))}

        {/* Dev Divergences */}
        {dev?.divergences.map((div) => (
          <div key={div.divergence_id} className="ev">
            <div className="gut">
              <span
                className="avatar"
                style={{
                  width: 26,
                  height: 26,
                  fontSize: 11,
                  background: div.resolution ? "var(--ok-soft)" : "var(--accent)",
                  color: div.resolution ? "var(--ok)" : "var(--accent-text)",
                }}
              >
                {div.resolution ? "✓" : "!"}
              </span>
            </div>
            <div className="content">
              <div className={`card ${div.resolution ? "" : "attn"}`}>
                <div
                  className="card-h"
                  style={
                    div.resolution
                      ? { background: "var(--ok-soft)", color: "var(--ok)" }
                      : undefined
                  }
                >
                  <span>{div.resolution ? `你已决定 · ${div.topic}` : `需要你决定 · ${div.topic}`}</span>
                  <span className="grow" />
                  <Tag>{div.section}</Tag>
                </div>
                <div className="card-b col" style={{ gap: 10 }}>
                  <div className="cols2">
                    <div className="review-col">
                      <h4>{div.side_a_label}</h4>
                      <div className="small">{div.side_a_position}</div>
                      <div className="faint small" style={{ marginTop: 4 }}>
                        依据：{div.side_a_evidence}
                      </div>
                    </div>
                    <div className="review-col">
                      <h4>{div.side_b_label}</h4>
                      <div className="small">{div.side_b_position}</div>
                      <div className="faint small" style={{ marginTop: 4 }}>
                        依据：{div.side_b_evidence}
                      </div>
                    </div>
                  </div>
                  {!div.resolution && (
                    <div className="col" style={{ gap: 6 }}>
                      <Select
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
                      >
                        <option value="adopt_reviewer_1">采纳第一审查员意见</option>
                        <option value="adopt_reviewer_2">采纳第二审查员意见</option>
                        <option value="adopt_developer">保留开发者方案</option>
                        <option value="custom_decision">自定义折中裁决</option>
                        <option value="accepted_exception">记录为已接受例外</option>
                      </Select>
                      <Textarea
                        rows={2}
                        placeholder="填写裁决理由"
                        value={devDivNotes[div.divergence_id] ?? ""}
                        onChange={(e) =>
                          setDevDivNotes((prev) => ({
                            ...prev,
                            [div.divergence_id]: e.target.value,
                          }))
                        }
                      />
                    </div>
                  )}
                </div>
                {!div.resolution && (
                  <div className="card-f">
                    <span className="faint small grow">
                      由你做出并记录，角色的确认不能替代你的决定。
                    </span>
                    <Button
                      size="sm"
                      variant="primary"
                      disabled={busy}
                      onClick={() => void handleAdjudicateDevDivergence(div.divergence_id)}
                    >
                      确认决定
                    </Button>
                  </div>
                )}
              </div>
            </div>
          </div>
        ))}

        {/* Dev Push Confirmation */}
        {dev &&
          dev.pre_integrate_recheck_passed &&
          dev.divergences.every((d) => d.resolution) && (
            <div className="ev">
              <div className="gut">
                <Icon name="git" />
              </div>
              <div className="content">
                <div className={`card ${dev.push_state?.status === "pending" ? "attn" : ""}`}>
                  <div className="card-h">
                    <Icon name="lock" size="sm" />
                    <span className="grow">代码推送 · 逐次确认</span>
                    {dev.push_state?.status === "pushed" && <Pill tone="ok">已推送</Pill>}
                  </div>
                  <div className="card-b col" style={{ gap: 8 }}>
                    {!dev.push_state && (
                      <div className="row">
                        <Input
                          placeholder={dev.integration_branch}
                          value={devPushBranch}
                          disabled={busy}
                          onChange={(e) => setDevPushBranch(e.target.value)}
                        />
                        <Button
                          size="sm"
                          variant="primary"
                          disabled={busy}
                          onClick={() => void handleRequestDevPushConfirmation()}
                        >
                          申请推送
                        </Button>
                      </div>
                    )}
                    {dev.push_state?.status === "pending" && (
                      <dl className="kv">
                        <div className="kv-row">
                          <dt>仓库</dt>
                          <dd className="mono">{dev.push_state.remote_https_url}</dd>
                        </div>
                        <div className="kv-row">
                          <dt>分支</dt>
                          <dd className="mono">{dev.push_state.target_ref}</dd>
                        </div>
                        <div className="kv-row">
                          <dt>检查点</dt>
                          <dd className="mono">{dev.push_state.commit_sha.slice(0, 10)}</dd>
                        </div>
                      </dl>
                    )}
                    {dev.push_state?.status === "pushed" && (
                      <div className="small">
                        已推送到 <code className="mono">{dev.push_state.target_ref}</code>（
                        {formatRelativeTime(dev.push_state.pushed_at)}）。不会自动合并到 main。
                      </div>
                    )}
                  </div>
                  {dev.push_state?.status === "pending" && (
                    <div className="card-f">
                      <span className="faint small grow">
                        只推送到这个分支，不会合并到 main，也不会触发发布。
                      </span>
                      <Button
                        size="sm"
                        disabled={busy}
                        onClick={() =>
                          void handleConfirmDevPush(dev.push_state!.confirmation_id, false)
                        }
                      >
                        取消
                      </Button>
                      <Button
                        size="sm"
                        variant="primary"
                        disabled={busy}
                        onClick={() =>
                          void handleConfirmDevPush(dev.push_state!.confirmation_id, true)
                        }
                      >
                        确认推送
                      </Button>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

        {/* Ops Approval Tickets & outcome_unknown */}
        {ops?.approval_tickets.map((ticket) => (
          <div key={ticket.ticket_id} className="ev">
            <div className="gut">
              <AgentAvatar cli="codex" size="lg" />
            </div>
            <div className="content">
              <div className={`card ${ticket.status === "pending" ? "attn" : ""}`}>
                <div
                  className="card-h"
                  style={
                    ticket.status === "succeeded"
                      ? { background: "var(--ok-soft)", color: "var(--ok)" }
                      : undefined
                  }
                >
                  <Icon name="shield" size="sm" />
                  <span className="grow">
                    {ticket.status === "succeeded"
                      ? `已核实：${ticket.release_version} 正在 ${ticket.environment} 运行`
                      : `运维工程师请求审批：部署 ${ticket.release_version} → ${ticket.environment}`}
                  </span>
                  <span className="faint small" style={{ fontWeight: 400 }}>
                    {formatRelativeTime(ticket.created_at)}
                  </span>
                </div>
                <div className="card-b">
                  <dl className="kv">
                    <div className="kv-row">
                      <dt>目标环境</dt>
                      <dd>
                        <b>{ticket.environment}</b>
                      </dd>
                    </div>
                    <div className="kv-row">
                      <dt>版本</dt>
                      <dd className="mono">{ticket.release_version}</dd>
                    </div>
                    <div className="kv-row">
                      <dt>幂等键</dt>
                      <dd className="mono">{ticket.idempotency_key}</dd>
                    </div>
                    <div className="kv-row">
                      <dt>验证标准</dt>
                      <dd>{ticket.verification_criteria}</dd>
                    </div>
                    <div className="kv-row">
                      <dt>回滚方案</dt>
                      <dd>{ticket.rollback_plan}</dd>
                    </div>
                  </dl>
                </div>
                {ticket.status === "pending" && (
                  <div className="card-f">
                    <span className="faint small grow">
                      只批准这一次、这个版本、这个环境。部署经受管连接器执行，不走本机 Shell。
                    </span>
                    <Button
                      size="sm"
                      variant="danger"
                      disabled={busy}
                      onClick={() => void handleConfirmOpsDeploy(ticket, false)}
                    >
                      拒绝
                    </Button>
                    <Button
                      size="sm"
                      variant="primary"
                      disabled={busy}
                      onClick={() => void handleConfirmOpsDeploy(ticket, true)}
                    >
                      批准并部署
                    </Button>
                  </div>
                )}
              </div>
            </div>
          </div>
        ))}

        {(session.state === "outcome_unknown" || session.write_lock_held) && (
          <div className="ev">
            <div className="gut" style={{ color: "var(--bad)" }}>
              <Icon name="alert" />
            </div>
            <div className="content">
              <div className="card danger">
                <div
                  className="card-h"
                  style={{ background: "var(--bad-soft)", color: "var(--bad)" }}
                >
                  <Icon name="alert" size="sm" />
                  <span>部署或停止结果待确认</span>
                </div>
                <div className="card-b col" style={{ gap: 8 }}>
                  <p style={{ margin: 0 }}>
                    操作结果尚未确认，操作锁保持中。不会自动重试，也不会显示“已成功”或“已停止”，直到查到实际状态。
                  </p>
                  <Input
                    value={opsResolutionReason}
                    disabled={busy}
                    placeholder="填写核实依据或处置备注"
                    onChange={(e) => setOpsResolutionReason(e.target.value)}
                  />
                </div>
                <div className="card-f" style={{ flexWrap: "wrap" }}>
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={busy}
                    onClick={() => void handleCheckOpsDeployStatus()}
                  >
                    查询实际状态
                  </Button>
                  <Button
                    size="sm"
                    disabled={busy || !ops?.last_status_check}
                    onClick={() => void handleResolveOpsOutcomeUnknown("confirm_deployed")}
                  >
                    确认已部署
                  </Button>
                  <Button
                    size="sm"
                    disabled={busy || !ops?.last_status_check}
                    onClick={() =>
                      void handleResolveOpsOutcomeUnknown("confirm_not_deployed_or_rolled_back")
                    }
                  >
                    确认未发布 / 已回滚
                  </Button>
                  <Button
                    size="sm"
                    variant="danger"
                    disabled={busy || !session.write_lock_held}
                    onClick={() => void handleManualReleaseOpsWriteLock()}
                  >
                    人工解除操作锁
                  </Button>
                </div>
              </div>
            </div>
          </div>
        )}
      </>
    );
  }

  function renderRightPanel(session: TaskSessionView, hiddenWhenClosed: boolean) {
    if (hiddenWhenClosed && !rightPanelOpen) return null;
    const isBrowserWide = rightPanelTab === "browser" && browserWide;
    const panelCls = [
      "panel",
      !hiddenWhenClosed && !rightPanelOpen ? "closed" : "",
      isBrowserWide ? "wide" : "",
    ]
      .filter(Boolean)
      .join(" ");

    return (
      <aside className={panelCls}>
        <div className="tabs">
          <button
            type="button"
            className={rightPanelTab === "artifact" ? "on" : ""}
            onClick={() => setRightPanelTab("artifact")}
          >
            成果
            {session.project_artifacts.length > 0 && (
              <span className="n">{session.project_artifacts.length}</span>
            )}
          </button>
          <button
            type="button"
            className={rightPanelTab === "sources" ? "on" : ""}
            onClick={() => setRightPanelTab("sources")}
          >
            来源
            {allCitations.length > 0 && <span className="n">{allCitations.length}</span>}
          </button>
          <button
            type="button"
            className={rightPanelTab === "browser" ? "on" : ""}
            onClick={() => setRightPanelTab("browser")}
          >
            浏览器
            {hasLiveBrowser ? (
              <span className="n">
                <span className="dot pulse" style={{ color: "var(--info)" }} />
              </span>
            ) : (
              browserSessions.length > 0 && <span className="n">{browserSessions.length}</span>
            )}
          </button>
          <button
            type="button"
            className={rightPanelTab === "run" ? "on" : ""}
            onClick={() => setRightPanelTab("run")}
          >
            运行详情
          </button>
          <span className="grow" />
          {rightPanelTab === "browser" && browserSessions.length > 0 && (
            <IconButton
              icon={browserWide ? "shrink" : "expand"}
              iconSize="sm"
              label={browserWide ? "收窄面板" : "加宽面板"}
              onClick={() => setBrowserWide((v) => !v)}
            />
          )}
          <IconButton
            icon="x"
            iconSize="sm"
            label="收起面板"
            onClick={() => setRightPanelOpen(false)}
          />
        </div>
        <div className="panel-body">
          {rightPanelTab === "artifact" && (
            <ArtifactPanel
              embedded
              session={session}
              bundles={session.project_artifacts}
              activeTab={artifactTab}
              setActiveTab={setArtifactTab}
              selectedArtifactId={selectedArtifactId}
              setSelectedArtifactId={setSelectedArtifactId}
              busy={busy}
              setBusy={setBusy}
              setErrorMsg={setErrorMsg}
              onArtifactMutated={loadSessions}
              onClose={() => setRightPanelOpen(false)}
            />
          )}
          {rightPanelTab === "sources" && renderSourcesPanel(session)}
          {rightPanelTab === "browser" && (
            <BrowserPanel
              sessions={browserSessions}
              selectedRunId={selectedBrowserRunId}
              onSelectRunId={setSelectedBrowserRunId}
              busy={busy}
              onTakeover={handleBrowserTakeover}
              onHandback={handleBrowserHandback}
              onStop={handleBrowserStop}
              onNavigate={handleBrowserNavigate}
              onInteract={handleBrowserInteract}
              onDecideApproval={handleBrowserDecideApproval}
            />
          )}
          {rightPanelTab === "run" && renderRunDetailsPanel(session)}
        </div>
      </aside>
    );
  }

  return (
    <div className="task-shell">
      {!activeSession ? (
        <div className="page">
          <div className="page-in">
            <EmptyState
              icon="tasks"
              title="选择或新建一个任务"
              description="任务按调研、设计、开发、测试、运维五种固定模式，或你自己编排的自定义模式组织。"
              action={
                <Button
                  variant="primary"
                  disabled={busy}
                  onClick={() => (onRequestNewTask ? onRequestNewTask() : setShowNewModal(true))}
                >
                  <Icon name="plus" size="sm" />
                  新建任务
                </Button>
              }
            />
          </div>
        </div>
      ) : activeSession.state === "draft" && activeSession.timeline.length === 0 ? (
        <>
          <div className="main-head">
            <div className="row">
              <Pill tone={activeSession.mode === "custom" ? "accent" : "neutral"}>
                {MODE_DISPLAY_LABELS[activeSession.mode] ?? activeSession.mode}
              </Pill>
              {renderTitleBlock(activeSession)}
              <Pill>{getTaskStateMeta(activeSession.state).label}</Pill>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => openRightPanel("run")}
              >
                <Icon name="cpu" size="sm" />
                运行详情
              </Button>
              <Button
                size="sm"
                variant={rightPanelOpen ? "default" : "ghost"}
                onClick={() => setRightPanelOpen((v) => !v)}
              >
                <Icon name="panel" size="sm" />
                成果面板
              </Button>
            </div>
            {sessionNotice && <Notice tone="info">{sessionNotice}</Notice>}
          </div>

          <div className="split">
            <div className="timeline-wrap">
              <div className="timeline">
                <div className="col" style={{ maxWidth: 720, margin: "0 auto", gap: 12 }}>
                  <div style={{ textAlign: "center", padding: "14px 0 8px" }}>
                    <div style={{ fontSize: 16, fontWeight: 650 }}>要做什么？</div>
                    <div className="muted small" style={{ marginTop: 4 }}>
                      在下方描述任务、目标和要求，可以附上文档、图片或链接。发送后角色才开始工作，在此之前不会消耗模型额度。
                    </div>
                  </div>

                  <Section
                    title={activeSession.mode === "custom" ? "参与者与流程" : "参与角色"}
                    description={
                      activeSession.mode === "custom"
                        ? "自定义模式：选模板或自己组合。模型由管理员按 CLI 配置。"
                        : undefined
                    }
                  >
                    {activeSession.mode === "custom" ? (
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
                            openRightPanel(
                              "artifact",
                              "content",
                              arts[arts.length - 1].artifact_id,
                            );
                          }
                        }}
                      />
                    ) : (
                      <>
                        <table className="ptable">
                          <tbody>
                            {activeSession.participants.map((p) => (
                              <tr key={p.role_id}>
                                <td style={{ width: "36%" }}>
                                  <div className="row">
                                    <AgentAvatar cli={p.cli} off={!p.available} />
                                    <b>{p.role_name}</b>
                                    {!p.available && <Pill tone="bad">已停用</Pill>}
                                  </div>
                                </td>
                                <td className="small">{cliDisplayName(p.cli)}</td>
                                <td className="mono small faint">{p.model_id}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                        <div className="hint" style={{ marginTop: 8 }}>
                          角色、CLI 和模型由管理员配置。
                        </div>
                      </>
                    )}
                  </Section>

                  {activeSession.mode === "ops" && (
                    <Notice icon="lock">
                      部署只经受管连接器，每次需要你审批；本机 Shell 排障未开放。
                    </Notice>
                  )}
                  {activeSession.mode === "research" && !activeProject?.external_network_enabled && (
                    <Notice icon="globe">
                      管理员已关闭本项目的外网访问，调研只使用企业内网资料。
                    </Notice>
                  )}
                  {activeSession.mode === "test" && (
                    <Notice icon="info">
                      黑盒、接口、界面测试不需要源码。白盒测试需要先在开发模式完成授权取码。
                    </Notice>
                  )}

                  {activeSession.permission_prompts.map((p) => (
                    <Notice
                      key={p.code + p.message}
                      tone={p.severity === "blocking" ? "bad" : p.severity === "warning" ? "warn" : "info"}
                    >
                      <div className="row" style={{ flexWrap: "wrap" }}>
                        <div className="grow">
                          {p.message}
                          {p.action_hint && <div className="faint small">{p.action_hint}</div>}
                        </div>
                        {onNavigateSettings && p.severity === "blocking" && (
                          <Button size="sm" onClick={onNavigateSettings}>
                            前往设置
                          </Button>
                        )}
                      </div>
                    </Notice>
                  ))}

                  {activeSession.permission_prompts.some(
                    (p) => p.severity === "blocking" && p.read_only_allowed,
                  ) && (
                    <label className="checkbox-row">
                      <input
                        type="checkbox"
                        checked={readOnlyDiagnosis}
                        onChange={(e) => setReadOnlyDiagnosis(e.target.checked)}
                      />
                      <span>仅执行只读诊断（不触发源码取码或环境部署）</span>
                    </label>
                  )}

                  <div className="small faint" style={{ marginTop: 4 }}>
                    可以这样开始
                  </div>
                  <div className="col" style={{ gap: 6 }}>
                    {STARTER_PROMPTS[activeSession.mode].map((tip) => (
                      <button
                        key={tip}
                        type="button"
                        className="toolrow"
                        onClick={() => {
                          setDraftText(tip);
                          focusTextarea(tip.length);
                        }}
                      >
                        <Icon name="send" size="sm" />
                        <span className="grow">{tip}</span>
                      </button>
                    ))}
                  </div>
                </div>
              </div>
              {renderComposer(activeSession)}
            </div>

            {renderRightPanel(activeSession, true)}
          </div>
        </>
      ) : (
        <>
          <div className="main-head">
            <div className="row">
              <Pill tone={activeSession.mode === "custom" ? "accent" : "neutral"}>
                {MODE_DISPLAY_LABELS[activeSession.mode] ?? activeSession.mode}
              </Pill>
              {renderTitleBlock(activeSession)}
              <Pill
                tone={getTaskStateMeta(activeSession.state).tone}
                dot
                pulse={getTaskStateMeta(activeSession.state).pulse}
              >
                {getTaskStateMeta(activeSession.state).label}
              </Pill>
              {hasPendingBrowserSubmit ? (
                <Button size="sm" variant="ghost" onClick={() => openBrowserPanel()}>
                  <Pill tone="warn" dot>
                    浏览请求待你批准
                  </Pill>
                </Button>
              ) : hasUserTakeoverBrowser ? (
                <Button size="sm" variant="ghost" onClick={() => openBrowserPanel()}>
                  <Pill tone="accent" dot>
                    你在接手浏览器
                  </Pill>
                </Button>
              ) : (
                hasLiveBrowser && (
                  <Button size="sm" variant="ghost" onClick={() => openBrowserPanel()}>
                    <Pill tone="info" dot pulse>
                      角色在浏览网页
                    </Pill>
                  </Button>
                )
              )}
              <Button
                size="sm"
                variant="ghost"
                onClick={() => openRightPanel("run")}
              >
                <Icon name="cpu" size="sm" />
                运行详情
              </Button>
              <Button
                size="sm"
                variant={rightPanelOpen ? "default" : "ghost"}
                onClick={() => setRightPanelOpen((v) => !v)}
              >
                <Icon name="panel" size="sm" />
                成果 ({activeSession.project_artifacts.length})
              </Button>
            </div>

            <div className="crew">
              {activeSession.participants.map((p) => (
                <CrewChip
                  key={p.role_id}
                  roleName={p.role_name}
                  cli={p.cli}
                  modelId={p.model_id}
                  available={p.available}
                  unavailableReason={p.unavailable_reason}
                />
              ))}
            </div>

            {activeSession.diversity_warnings.map((w) => (
              <Notice key={w} tone="warn">
                <b>参与者使用同一个模型。</b>
                {w}
              </Notice>
            ))}

            {activeSession.mode === "design" && !activeSession.has_local_code && (
              <Notice tone="info">
                <b>本地没有源码。</b>
                架构分析师在只读模式工作：Shell 已关闭，代码信息来自云端画像
                {activeSession.pinned_knowledge_snapshot_id
                  ? `（快照 ${activeSession.pinned_knowledge_snapshot_id}）`
                  : ""}
                ，拿不到的实现细节标注“需源码核实”。
              </Notice>
            )}

            {blockedLeaseExtensions.length > 0 && (
              <Notice tone="warn">
                <div className="col" style={{ gap: 6 }}>
                  <span>检测到已撤销或受限扩展阻断了启动，可禁用对应扩展后重试：</span>
                  <div className="row">
                    {blockedLeaseExtensions.map((extId) => (
                      <Button
                        key={extId}
                        size="sm"
                        disabled={busy}
                        onClick={() => void handleDisableBlockedExtension(extId)}
                      >
                        禁用 {extId}
                      </Button>
                    ))}
                  </div>
                </div>
              </Notice>
            )}

            {sessionNotice && <Notice tone="info">{sessionNotice}</Notice>}
          </div>

          <div className="split">
            <div className="timeline-wrap">
              <div className="timeline" ref={timelineRef}>
                {activeSession.timeline.map(renderTimelineEvent)}
                {activeSession.state === "running" &&
                  !activeSession.timeline.some((e) => e.kind === "running") && (
                    <div className="ev">
                      <div className="gut">
                        <AgentAvatar cli={activeSession.participants[0]?.cli} size="lg" />
                      </div>
                      <div className="content">
                        <div className="who">
                          <span
                            className={
                              activeSession.participants[0]?.cli
                                ? `c-${activeSession.participants[0].cli}`
                                : ""
                            }
                          >
                            {activeSession.participants[0]?.role_name ?? "角色"}
                          </span>
                          {activeSession.participants[0]?.cli && (
                            <span className="faint" style={{ fontWeight: 400 }}>
                              {cliDisplayName(activeSession.participants[0].cli)}
                            </span>
                          )}
                        </div>
                        <div className="row muted">
                          <span className="spinner" aria-hidden="true" />
                          <span>
                            {activeSession.participants[0]?.role_name ?? "角色"}正在处理…
                          </span>
                        </div>
                      </div>
                    </div>
                  )}
                {browserSessions.flatMap((br) =>
                  br.submit_requests
                    .filter(
                      (req) =>
                        !activeSession.timeline.some(
                          (ev) =>
                            ev.kind === "browse_approval" &&
                            ev.references.some(
                              (r) => r.kind === "browser_approval" && r.id === req.approval_id,
                            ),
                        ),
                    )
                    .map((req) => (
                      <div key={`live-app-${req.approval_id}`} className="ev">
                        <div className="gut">
                          <AgentAvatar cli={br.cli} size="lg" />
                        </div>
                        <div className="content">
                          <div className="who">
                            <span className={`c-${br.cli}`}>{br.role_name}</span>
                            <span className="faint" style={{ fontWeight: 400 }}>
                              {cliDisplayName(br.cli)} · 浏览器
                            </span>
                            <span className="time">{formatRelativeTime(req.timestamp)}</span>
                          </div>
                          <BrowserApprovalCard
                            request={req}
                            sessionStopped={br.control_mode === "user_stopped"}
                            busy={busy}
                            onDecide={(aid, allow) =>
                              void handleBrowserDecideApproval(br.run_id, aid, allow)
                            }
                          />
                        </div>
                      </div>
                    )),
                )}
                {renderWorkflowTimelineCards(activeSession)}
              </div>
              {renderComposer(activeSession)}
            </div>

            {renderRightPanel(activeSession, false)}
          </div>
        </>
      )}

      {/* Ops Deploy Ticket Modal */}
      <Modal
        open={opsDeployModalOpen}
        onClose={() => setOpsDeployModalOpen(false)}
        title="申请部署审批"
        size="sm"
        footer={
          <>
            <span className="grow" />
            <Button onClick={() => setOpsDeployModalOpen(false)}>取消</Button>
            <Button
              variant="primary"
              loading={busy}
              disabled={busy || !opsEnvironment.trim() || !opsReleaseVersion.trim()}
              onClick={() => void handleRequestOpsDeployApproval()}
            >
              生成审批单
            </Button>
          </>
        }
      >
        <div className="col" style={{ gap: 10 }}>
          <Field label="目标环境">
            <Input value={opsEnvironment} onChange={(e) => setOpsEnvironment(e.target.value)} />
          </Field>
          <Field label="发布版本">
            <Input
              value={opsReleaseVersion}
              onChange={(e) => setOpsReleaseVersion(e.target.value)}
            />
          </Field>
          <Field label="验证标准">
            <Input
              value={opsVerificationCriteria}
              onChange={(e) => setOpsVerificationCriteria(e.target.value)}
            />
          </Field>
          <Field label="回滚方案">
            <Input value={opsRollbackPlan} onChange={(e) => setOpsRollbackPlan(e.target.value)} />
          </Field>
        </div>
      </Modal>

      {/* Source Evidence Modal */}
      <Modal
        open={Boolean(evidenceModal)}
        onClose={() => setEvidenceModal(null)}
        title={evidenceModal?.title ?? "来源详情"}
        size="sm"
        footer={
          <>
            <span className="grow" />
            <Button onClick={() => setEvidenceModal(null)}>关闭</Button>
          </>
        }
      >
        {evidenceModal && (
          <div className="col" style={{ gap: 10 }}>
            <dl className="kv">
              <div className="kv-row">
                <dt>类型</dt>
                <dd>{evidenceModal.source_type}</dd>
              </div>
              <div className="kv-row">
                <dt>位置</dt>
                <dd>{evidenceModal.location ?? evidenceModal.source_id}</dd>
              </div>
              {evidenceModal.retrieved_at && (
                <div className="kv-row">
                  <dt>时间</dt>
                  <dd>{formatRelativeTime(evidenceModal.retrieved_at)}</dd>
                </div>
              )}
            </dl>
            {evidenceModal.excerpt && (
              <div className="tooldetail" style={{ fontFamily: "var(--font)", fontSize: 12.5 }}>
                {evidenceModal.excerpt}
              </div>
            )}
          </div>
        )}
      </Modal>

      {/* Fallback New Task Modal (when not shellSidebarManaged) */}
      <Modal
        open={showNewModal}
        onClose={() => setShowNewModal(false)}
        title={`新建任务 · ${localProject.name}`}
        size="lg"
        footer={
          <>
            <span className="faint small grow">
              只创建一个空会话。你在对话框里描述任务并发送后，角色才开始工作。
            </span>
            <Button onClick={() => setShowNewModal(false)}>取消</Button>
            <Button
              variant="primary"
              loading={busy}
              disabled={busy}
              onClick={() => void handleCreateTask()}
            >
              创建会话
            </Button>
          </>
        }
      >
        <div className="mode-cards">
          {(["research", "design", "dev", "test", "ops", "custom"] as TaskMode[]).map((m) => (
            <button
              key={m}
              type="button"
              className={`mode-card ${newTaskMode === m ? "on" : ""}`}
              onClick={() => setNewTaskMode(m)}
            >
              <b>{MODE_DISPLAY_LABELS[m]}</b>
              <span>{MODE_DESCRIPTIONS[m]}</span>
            </button>
          ))}
        </div>
      </Modal>
    </div>
  );
}
