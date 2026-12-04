import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useMemo, useState } from "react";
import type { ArtifactBundleView } from "./ArtifactPanel";
import type { CliEngine, TaskSessionView, WorkflowRunTrace } from "./TaskWorkspace";

export interface CustomParticipantSpec {
  participant_id: string;
  role_id: string;
  role_version_id: string;
  role_name: string;
  role_source: "builtin" | "market" | "local_personal";
  cli: CliEngine;
  model_id: string;
  position: "author" | "reviewer" | "tester";
  is_research_class: boolean;
}

export interface CustomParallelBranch {
  branch_id: string;
  participant_id: string;
  instruction: string;
}

export type CustomWorkflowNode =
  | {
      kind: "role_step";
      node_id: string;
      title: string;
      participant_id: string;
      instruction: string;
    }
  | {
      kind: "parallel_group";
      node_id: string;
      title: string;
      branches: CustomParallelBranch[];
    }
  | {
      kind: "review";
      node_id: string;
      title: string;
      author_node_id: string;
      reviewer_participant_id: string;
      blind_review: boolean;
      checklist: string[];
    }
  | {
      kind: "user_confirm";
      node_id: string;
      title: string;
      prompt: string;
      required_decision: boolean;
    };

export interface CustomOrchestrationPlan {
  workflow_template_id: string | null;
  workflow_template_version_id: string | null;
  participants: CustomParticipantSpec[];
  nodes: CustomWorkflowNode[];
  orchestration_max_auto_rework: number;
  role_min_auto_rework: number;
  effective_max_auto_rework: number;
  system_hard_max_rework: number;
}

export interface CustomPlanValidationResult {
  valid: boolean;
  blocking_errors: string[];
  warnings: string[];
  same_model_notices: string[];
  role_min_auto_rework: number;
  orchestration_max_auto_rework: number;
  system_hard_max_rework: number;
  effective_max_auto_rework: number;
  no_source_enforced: boolean;
}

export interface CustomWorkflowNodeTrace {
  node_id: string;
  node_kind: string;
  title: string;
  status: string;
  run_ids: string[];
  artifact_ids: string[];
  parallel_results: {
    branch_id: string;
    participant_id: string;
    role_name: string;
    cli: CliEngine;
    model_id: string;
    run_id: string;
    artifact_id: string;
    artifact_version: number;
    summary: string;
  }[];
  summary: string;
}

export interface CustomReviewRecord {
  node_id: string;
  author_node_id: string;
  reviewer_participant_id: string;
  reviewer_role_name: string;
  cli: CliEngine;
  model_id: string;
  upstream_resolved_model: string | null;
  blind_review: boolean;
  peer_reviews_excluded: boolean;
  rework_round: number;
  status: string;
  summary: string;
  artifact_id: string;
  artifact_version: number;
  review_id: string;
  stale: boolean;
}

export interface CustomWorkflowState {
  stage: string;
  plan: CustomOrchestrationPlan;
  validation: CustomPlanValidationResult;
  current_node_index: number;
  current_rework_round: number;
  pending_user_confirm_node_id: string | null;
  pending_user_confirm_prompt: string | null;
  no_source_enforced: boolean;
  pinned_knowledge_snapshot_id: string | null;
  same_model_notices: string[];
  node_traces: CustomWorkflowNodeTrace[];
  reviews: CustomReviewRecord[];
  runs: WorkflowRunTrace[];
}

interface WorkflowTemplateVersion {
  template_id: string;
  template_version_id: string;
  version: string;
  name: string;
  description: string;
  default_max_auto_rework: number;
  role_refs: {
    participant_id: string;
    role_id: string;
    role_version_id: string;
    preferred_cli: CliEngine;
    position: string;
  }[];
}

interface RoleBundleSummary {
  definition: {
    role_id: string;
    source: "builtin" | "market" | "local_personal";
  };
  version: {
    role_version_id: string;
    content: {
      guidance: { name: string; summary: string };
      workflow: { collaboration: { max_auto_rework: number } };
      meta: {
        compatible_clis: CliEngine[];
        is_research_class: boolean;
        inherited_research_class: boolean;
      };
    };
  };
}

interface ModeConfigView {
  config: {
    custom_cli_defaults: Record<string, string>;
  };
}

interface Props {
  session: TaskSessionView;
  draftText: string;
  busy: boolean;
  setBusy: (v: boolean) => void;
  setErrorMsg: (v: string | null) => void;
  setSessionNotice: (v: string | null) => void;
  onSessionUpdated: (session: TaskSessionView) => void;
  onArtifactsProduced: (artifacts: ArtifactBundleView[]) => void;
}

export function CustomOrchestrationPanel({
  session,
  draftText,
  busy,
  setBusy,
  setErrorMsg,
  setSessionNotice,
  onSessionUpdated,
  onArtifactsProduced,
}: Props) {
  const [templates, setTemplates] = useState<WorkflowTemplateVersion[]>([]);
  const [roles, setRoles] = useState<RoleBundleSummary[]>([]);
  const [cliDefaults, setCliDefaults] = useState<Record<string, string>>({
    hermes: "ark-code-latest",
    opencode: "ark-code-latest",
    codex: "ark-code-latest",
  });
  const [selectedTemplateId, setSelectedTemplateId] = useState("wt-bid-mutual-review");
  const [selectedAddRoleId, setSelectedAddRoleId] = useState("");
  const [planDraft, setPlanDraft] = useState<CustomOrchestrationPlan>(() => {
    return (
      session.workflow?.custom?.plan ?? {
        workflow_template_id: null,
        workflow_template_version_id: null,
        participants: [],
        nodes: [],
        orchestration_max_auto_rework: 2,
        role_min_auto_rework: 2,
        effective_max_auto_rework: 2,
        system_hard_max_rework: 2,
      }
    );
  });
  const [adjudicateNote, setAdjudicateNote] = useState("");

  const customState = session.workflow?.custom ?? null;

  useEffect(() => {
    if (customState?.plan) {
      setPlanDraft(customState.plan);
    } else {
      setPlanDraft({
        workflow_template_id: null,
        workflow_template_version_id: null,
        participants: [],
        nodes: [],
        orchestration_max_auto_rework: 2,
        role_min_auto_rework: 2,
        effective_max_auto_rework: 2,
        system_hard_max_rework: 2,
      });
    }
  }, [session.task_id, customState]);

  const loadMetadata = useCallback(async () => {
    try {
      const [tpls, roleList, mc] = await Promise.all([
        invoke<WorkflowTemplateVersion[]>("list_workflow_templates"),
        invoke<RoleBundleSummary[]>("list_roles"),
        invoke<ModeConfigView>("fetch_project_mode_config", {
          projectId: session.project_id,
        }).catch(() => null),
      ]);
      setTemplates(tpls);
      setRoles(roleList);
      if (mc?.config?.custom_cli_defaults) {
        setCliDefaults(mc.config.custom_cli_defaults);
      }
      const eligible = roleList.filter((r) => r.definition.source !== "builtin");
      if (eligible.length > 0 && !selectedAddRoleId) {
        setSelectedAddRoleId(eligible[0].definition.role_id);
      }
    } catch (err) {
      setErrorMsg(String(err));
    }
  }, [session.project_id, selectedAddRoleId, setErrorMsg]);

  useEffect(() => {
    void loadMetadata();
  }, [loadMetadata]);

  const eligibleRoles = useMemo(
    () => roles.filter((r) => r.definition.source !== "builtin"),
    [roles],
  );
  const builtinRoles = useMemo(
    () => roles.filter((r) => r.definition.source === "builtin"),
    [roles],
  );
  const rolesById = useMemo(() => {
    const m = new Map<string, RoleBundleSummary>();
    for (const r of roles) m.set(r.definition.role_id, r);
    return m;
  }, [roles]);

  const roleMinReworkPreview = useMemo(() => {
    if (planDraft.participants.length === 0) return 2;
    let minVal = 2;
    for (const p of planDraft.participants) {
      const r = rolesById.get(p.role_id);
      if (r) {
        minVal = Math.min(minVal, r.version.content.workflow.collaboration.max_auto_rework);
      }
    }
    return minVal;
  }, [planDraft.participants, rolesById]);

  const effectiveReworkPreview = Math.min(
    roleMinReworkPreview,
    Math.max(0, planDraft.orchestration_max_auto_rework),
    2,
  );

  async function handleApplyTemplate() {
    if (!selectedTemplateId) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await invoke<TaskSessionView>("apply_workflow_template_cmd", {
        request: {
          task_id: session.task_id,
          template_id: selectedTemplateId,
        },
      });
      onSessionUpdated(updated);
      setSessionNotice(`已应用工作流模板 ${selectedTemplateId}（仅引用角色版本，不内嵌正文）`);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  function handleAddParticipant(roleId: string) {
    const role = rolesById.get(roleId);
    if (!role) return;
    if (role.definition.source === "builtin") {
      setErrorMsg("固定模式内置角色不可直接加入自定义编排，请先复制为个人副本");
      return;
    }
    const defaultCli = role.version.content.meta.compatible_clis[0] ?? "opencode";
    const pid = `p-${planDraft.participants.length + 1}-${Date.now().toString().slice(-4)}`;
    const nextSpec: CustomParticipantSpec = {
      participant_id: pid,
      role_id: role.definition.role_id,
      role_version_id: role.version.role_version_id,
      role_name: role.version.content.guidance.name,
      role_source: role.definition.source,
      cli: defaultCli,
      model_id: cliDefaults[defaultCli] ?? "ark-code-latest",
      position: "author",
      is_research_class:
        role.version.content.meta.is_research_class ||
        role.version.content.meta.inherited_research_class,
    };
    setPlanDraft((prev) => ({
      ...prev,
      workflow_template_id: null,
      workflow_template_version_id: null,
      participants: [...prev.participants, nextSpec],
    }));
  }

  async function handleForkBuiltinAndAdd(builtinRoleId: string) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const forked = await invoke<RoleBundleSummary>("fork_role_as_personal", {
        roleId: builtinRoleId,
        newName: null,
      });
      await loadMetadata();
      const defaultCli = forked.version.content.meta.compatible_clis[0] ?? "opencode";
      const pid = `p-${planDraft.participants.length + 1}-${Date.now().toString().slice(-4)}`;
      setPlanDraft((prev) => ({
        ...prev,
        workflow_template_id: null,
        workflow_template_version_id: null,
        participants: [
          ...prev.participants,
          {
            participant_id: pid,
            role_id: forked.definition.role_id,
            role_version_id: forked.version.role_version_id,
            role_name: forked.version.content.guidance.name,
            role_source: forked.definition.source,
            cli: defaultCli,
            model_id: cliDefaults[defaultCli] ?? "ark-code-latest",
            position: "author",
            is_research_class:
              forked.version.content.meta.is_research_class ||
              forked.version.content.meta.inherited_research_class,
          },
        ],
      }));
      setSessionNotice(`已复制内置角色为个人副本「${forked.version.content.guidance.name}」并加入编排`);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  function handleAddNode(kind: CustomWorkflowNode["kind"]) {
    const firstPid = planDraft.participants[0]?.participant_id ?? "";
    const secondPid =
      planDraft.participants[1]?.participant_id ?? planDraft.participants[0]?.participant_id ?? "";
    const nid = `node-${planDraft.nodes.length + 1}-${Date.now().toString().slice(-3)}`;

    let newNode: CustomWorkflowNode;
    if (kind === "role_step") {
      newNode = {
        kind: "role_step",
        node_id: nid,
        title: `步骤 ${planDraft.nodes.length + 1}`,
        participant_id: firstPid,
        instruction: "根据项目资料完成结构化分析与交付。",
      };
    } else if (kind === "parallel_group") {
      newNode = {
        kind: "parallel_group",
        node_id: nid,
        title: `并行组 ${planDraft.nodes.length + 1}`,
        branches: [
          { branch_id: "branch-a", participant_id: firstPid, instruction: "并行分支 A" },
          { branch_id: "branch-b", participant_id: secondPid, instruction: "并行分支 B" },
        ],
      };
    } else if (kind === "review") {
      const priorAuthorNode = planDraft.nodes.find(
        (n) => n.kind === "role_step" || n.kind === "parallel_group",
      );
      newNode = {
        kind: "review",
        node_id: nid,
        title: `独立审查 ${planDraft.nodes.length + 1}`,
        author_node_id: priorAuthorNode?.node_id ?? "",
        reviewer_participant_id: secondPid,
        blind_review: true,
        checklist: ["引用证据完整性", "风险与约束核查"],
      };
    } else {
      newNode = {
        kind: "user_confirm",
        node_id: nid,
        title: `用户裁决确认 ${planDraft.nodes.length + 1}`,
        prompt: "请审阅前序步骤产出并确认是否继续。",
        required_decision: true,
      };
    }
    setPlanDraft((prev) => ({
      ...prev,
      nodes: [...prev.nodes, newNode],
    }));
  }

  async function handleSavePlan() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await invoke<TaskSessionView>("save_custom_orchestration_cmd", {
        request: {
          task_id: session.task_id,
          plan: planDraft,
        },
      });
      onSessionUpdated(updated);
      setSessionNotice("自定义编排表单校验通过并已保存");
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRunCustomWorkflow() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await invoke<{
        session: TaskSessionView;
        artifacts: ArtifactBundleView[];
        custom: CustomWorkflowState;
      }>("run_custom_workflow", {
        request: {
          task_id: session.task_id,
          prompt: draftText.trim() || null,
          simulate_review_reject_rounds: null,
          cli_binary_overrides: {},
        },
      });
      onSessionUpdated(res.session);
      if (res.artifacts.length > 0) {
        onArtifactsProduced(res.artifacts);
      }
      setSessionNotice(`自定义编排当前阶段：${res.custom.stage}（运行记录 ${res.custom.runs.length} 条）`);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleAdjudicateNode(
    decision: "approve_continue" | "request_rework" | "custom_decision",
  ) {
    if (!customState?.pending_user_confirm_node_id) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await invoke<{
        session: TaskSessionView;
        artifacts: ArtifactBundleView[];
        custom: CustomWorkflowState;
      }>("adjudicate_custom_node_cmd", {
        request: {
          task_id: session.task_id,
          node_id: customState.pending_user_confirm_node_id,
          decision,
          note: adjudicateNote.trim() || `用户裁决：${decision}`,
        },
      });
      onSessionUpdated(res.session);
      if (res.artifacts.length > 0) {
        onArtifactsProduced(res.artifacts);
      }
      setAdjudicateNote("");
      setSessionNotice(`已完成节点裁决（${decision}），当前阶段：${res.custom.stage}`);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  const locked = Boolean(session.mode_config_session.frozen_revision && session.state !== "draft");

  return (
    <div className="custom-orch-panel">
      <div className="info-box">
        <div>
          <strong>自定义编排表单（06 §7 / D15 / D17 / A16）</strong> · 首版禁用{" "}
          <code>environment.deploy</code>，Hermes 与调研类角色禁止 <code>repository.write</code>
          {!session.has_local_code && " · 当前无源码：全员强制关闭 Shell 并按只读契约执行"}
        </div>
        <div className="small muted">
          返工上限生效值：<strong>{effectiveReworkPreview}</strong> 次 = min(角色上限{" "}
          {roleMinReworkPreview}, 编排上限 {planDraft.orchestration_max_auto_rework}, 系统硬上限 2)
        </div>
      </div>

      {/* Workflow Template Picker */}
      <div className="custom-section">
        <div className="inline-row">
          <strong className="small">工作流模板（06 §7.3）：</strong>
          <select
            value={selectedTemplateId}
            disabled={busy || locked}
            onChange={(e) => setSelectedTemplateId(e.target.value)}
          >
            {templates.map((t) => (
              <option key={t.template_version_id} value={t.template_id}>
                {t.name} ({t.version})
              </option>
            ))}
          </select>
          <button
            type="button"
            className="btn-inline"
            disabled={busy || locked}
            onClick={() => void handleApplyTemplate()}
          >
            应用模板
          </button>
          {planDraft.workflow_template_version_id && (
            <span className="pill-tag">模板版本：{planDraft.workflow_template_version_id}</span>
          )}
        </div>
      </div>

      {/* Participants Builder */}
      <div className="custom-section">
        <div className="inline-row" style={{ justifyContent: "space-between" }}>
          <strong className="small">参与者与兼容 CLI（D17 模型由管理员配置自动带出）</strong>
          <div className="inline-row">
            <select
              value={selectedAddRoleId}
              disabled={busy || locked || eligibleRoles.length === 0}
              onChange={(e) => setSelectedAddRoleId(e.target.value)}
            >
              {eligibleRoles.map((r) => (
                <option key={r.definition.role_id} value={r.definition.role_id}>
                  {r.version.content.guidance.name} (
                  {r.definition.source === "market" ? "市场" : "个人"}
                  {r.version.content.meta.is_research_class ? " · 调研类" : ""})
                </option>
              ))}
            </select>
            <button
              type="button"
              className="btn-inline"
              disabled={busy || locked || !selectedAddRoleId}
              onClick={() => handleAddParticipant(selectedAddRoleId)}
            >
              + 添加参与者
            </button>
          </div>
        </div>

        {builtinRoles.length > 0 && !locked && (
          <div className="inline-row small muted" style={{ marginTop: 4 }}>
            <span>固定模式内置角色需先复制为个人副本：</span>
            {builtinRoles.slice(0, 3).map((br) => (
              <button
                key={br.definition.role_id}
                type="button"
                className="btn-inline"
                disabled={busy}
                onClick={() => void handleForkBuiltinAndAdd(br.definition.role_id)}
              >
                复制「{br.version.content.guidance.name}」并加入
              </button>
            ))}
          </div>
        )}

        <div className="custom-list">
          {planDraft.participants.map((p, idx) => {
            const roleMeta = rolesById.get(p.role_id);
            const compatClis = roleMeta?.version.content.meta.compatible_clis ?? [
              "hermes",
              "opencode",
              "codex",
            ];
            return (
              <div key={p.participant_id} className="custom-row-card">
                <span>
                  <strong>{p.role_name}</strong> <code>{p.participant_id}</code>{" "}
                  {p.is_research_class && <span className="pill-tag">调研类</span>}
                </span>
                <div className="inline-row">
                  <select
                    value={p.cli}
                    disabled={busy || locked}
                    onChange={(e) => {
                      const nextCli = e.target.value as CliEngine;
                      setPlanDraft((prev) => {
                        const next = [...prev.participants];
                        next[idx] = {
                          ...next[idx],
                          cli: nextCli,
                          model_id: cliDefaults[nextCli] ?? "ark-code-latest",
                        };
                        return { ...prev, participants: next };
                      });
                    }}
                  >
                    {compatClis.map((c) => (
                      <option key={c} value={c}>
                        CLI: {c}
                      </option>
                    ))}
                  </select>
                  <span className="muted small">模型（只读）：{p.model_id}</span>
                  {!locked && (
                    <button
                      type="button"
                      className="btn-inline"
                      onClick={() =>
                        setPlanDraft((prev) => ({
                          ...prev,
                          participants: prev.participants.filter((_, i) => i !== idx),
                        }))
                      }
                    >
                      移除
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Nodes Builder */}
      <div className="custom-section">
        <div className="inline-row" style={{ justifyContent: "space-between" }}>
          <strong className="small">流程节点表单（RoleStep / ParallelGroup / Review / UserConfirm）</strong>
          {!locked && (
            <div className="inline-row">
              <button
                type="button"
                className="btn-inline"
                disabled={busy || planDraft.participants.length === 0}
                onClick={() => handleAddNode("role_step")}
              >
                + 角色步骤
              </button>
              <button
                type="button"
                className="btn-inline"
                disabled={busy || planDraft.participants.length === 0}
                onClick={() => handleAddNode("parallel_group")}
              >
                + 并行组
              </button>
              <button
                type="button"
                className="btn-inline"
                disabled={busy || planDraft.participants.length < 2}
                onClick={() => handleAddNode("review")}
              >
                + 审查节点
              </button>
              <button
                type="button"
                className="btn-inline"
                disabled={busy}
                onClick={() => handleAddNode("user_confirm")}
              >
                + 用户确认
              </button>
            </div>
          )}
        </div>

        <div className="custom-list">
          {planDraft.nodes.map((n, idx) => (
            <div key={n.node_id} className="custom-row-card">
              <div className="inline-row" style={{ width: "100%", justifyContent: "space-between" }}>
                <span>
                  <span className="pill-tag">{n.kind}</span> <strong>{n.title}</strong>{" "}
                  <code>{n.node_id}</code>
                </span>
                {!locked && (
                  <button
                    type="button"
                    className="btn-inline"
                    onClick={() =>
                      setPlanDraft((prev) => ({
                        ...prev,
                        nodes: prev.nodes.filter((_, i) => i !== idx),
                      }))
                    }
                  >
                    删除
                  </button>
                )}
              </div>
              {n.kind === "review" && (
                <div className="inline-row small">
                  <label className="inline-row">
                    <input
                      type="checkbox"
                      checked={n.blind_review}
                      disabled={busy || locked}
                      onChange={(e) => {
                        const checked = e.target.checked;
                        setPlanDraft((prev) => {
                          const next = [...prev.nodes];
                          const cur = next[idx];
                          if (cur.kind === "review") {
                            next[idx] = { ...cur, blind_review: checked };
                          }
                          return { ...prev, nodes: next };
                        });
                      }}
                    />
                    <span>开启盲审（隔离同伴评语）</span>
                  </label>
                  <span className="muted">
                    被审节点：{n.author_node_id} → 审查者：{n.reviewer_participant_id}
                  </span>
                </div>
              )}
            </div>
          ))}
        </div>

        <div className="inline-row" style={{ marginTop: 8 }}>
          <label className="inline-row small">
            <span>编排返工上限：</span>
            <input
              type="number"
              min={0}
              max={10}
              style={{ width: 64 }}
              value={planDraft.orchestration_max_auto_rework}
              disabled={busy || locked}
              onChange={(e) =>
                setPlanDraft((prev) => ({
                  ...prev,
                  orchestration_max_auto_rework: Number(e.target.value) || 0,
                }))
              }
            />
          </label>
          {!locked && (
            <button
              type="button"
              className="btn-inline"
              disabled={busy}
              onClick={() => void handleSavePlan()}
            >
              保存编排表单
            </button>
          )}
          <button
            type="button"
            className="primary-btn"
            disabled={busy || !customState?.validation.valid}
            onClick={() => void handleRunCustomWorkflow()}
          >
            执行自定义编排
          </button>
        </div>
      </div>

      {customState?.same_model_notices.map((msg) => (
        <div key={msg} className="warn-banner">
          {msg}
        </div>
      ))}

      {customState?.pending_user_confirm_node_id && (
        <div className="divergence-card">
          <div>
            <strong>待用户确认 / 裁决（{customState.pending_user_confirm_node_id}）：</strong>
            {customState.pending_user_confirm_prompt}
          </div>
          <div className="inline-row" style={{ marginTop: 6 }}>
            <input
              type="text"
              placeholder="输入裁决说明或修订意见"
              value={adjudicateNote}
              disabled={busy}
              onChange={(e) => setAdjudicateNote(e.target.value)}
            />
            <button
              type="button"
              className="primary-btn"
              disabled={busy}
              onClick={() => void handleAdjudicateNode("approve_continue")}
            >
              批准并继续
            </button>
            <button
              type="button"
              className="btn-inline"
              disabled={busy}
              onClick={() => void handleAdjudicateNode("request_rework")}
            >
              退回修订
            </button>
            <button
              type="button"
              className="btn-inline"
              disabled={busy}
              onClick={() => void handleAdjudicateNode("custom_decision")}
            >
              自定义裁决继续
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
