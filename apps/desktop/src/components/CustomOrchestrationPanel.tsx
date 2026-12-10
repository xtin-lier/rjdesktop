import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useMemo, useState } from "react";
import type { ArtifactBundleView } from "./ArtifactPanel";
import type { CliEngine, TaskSessionView, WorkflowRunTrace } from "./TaskWorkspace";
import {
  AgentAvatar,
  Button,
  Icon,
  IconButton,
  Input,
  Notice,
  Pill,
  SegmentedControl,
  Select,
  Tag,
} from "./ui";
import { cliDisplayName } from "../utils/formatters";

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

const NODE_KIND_LABELS: Record<CustomWorkflowNode["kind"], string> = {
  role_step: "角色步骤",
  parallel_group: "并行组",
  review: "审查",
  user_confirm: "等我确认",
};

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
  const [sourceMode, setSourceMode] = useState<"template" | "free">(() =>
    session.workflow?.custom?.plan.workflow_template_id ? "template" : "free",
  );
  const [selectedTemplateId, setSelectedTemplateId] = useState(
    () => session.workflow?.custom?.plan.workflow_template_id ?? "",
  );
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
      if (customState.plan.workflow_template_id) {
        setSourceMode("template");
        setSelectedTemplateId(customState.plan.workflow_template_id);
      }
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

  async function handleApplyTemplate(tplId: string) {
    if (!tplId) return;
    setSelectedTemplateId(tplId);
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await invoke<TaskSessionView>("apply_workflow_template_cmd", {
        request: {
          task_id: session.task_id,
          template_id: tplId,
        },
      });
      onSessionUpdated(updated);
      const tpl = templates.find((t) => t.template_id === tplId);
      setSessionNotice(`已应用工作流模板「${tpl?.name ?? tplId}」`);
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
      setSessionNotice(`已复制为个人角色「${forked.version.content.guidance.name}」并加入编排`);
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
        title: `由我裁决 ${planDraft.nodes.length + 1}`,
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
      setSessionNotice("编排配置校验通过并已保存");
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
        },
      });
      onSessionUpdated(res.session);
      if (res.artifacts.length > 0) {
        onArtifactsProduced(res.artifacts);
      }
      setSessionNotice(`自定义编排已执行（当前阶段：${res.custom.stage}）`);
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
      setSessionNotice(`已完成裁决，当前阶段：${res.custom.stage}`);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  const locked = Boolean(session.mode_config_session.frozen_revision && session.state !== "draft");

  return (
    <div className="col" style={{ gap: 12 }}>
      {!locked && (
        <SegmentedControl
          value={sourceMode}
          onChange={setSourceMode}
          options={[
            { value: "template", label: "工作流模板" },
            { value: "free", label: "自己组合" },
          ]}
        />
      )}

      {sourceMode === "template" && !locked && (
        <div className="col" style={{ gap: 6 }}>
          {templates.length === 0 ? (
            <div className="faint small">当前暂无可用工作流模板，可切换到「自己组合」。</div>
          ) : (
            templates.map((w) => {
              const active =
                planDraft.workflow_template_id === w.template_id ||
                selectedTemplateId === w.template_id;
              return (
                <button
                  key={w.template_version_id}
                  type="button"
                  className={`choice ${active ? "on" : ""}`}
                  style={{ marginBottom: 0 }}
                  disabled={busy}
                  onClick={() => void handleApplyTemplate(w.template_id)}
                >
                  <span className="radio" />
                  <div className="grow">
                    <div>
                      <b>{w.name}</b>{" "}
                      <span className="mono faint small">v{w.version}</span>
                    </div>
                    <div className="faint small">{w.description}</div>
                  </div>
                </button>
              );
            })
          )}
        </div>
      )}

      {/* Participants */}
      <div>
        <div className="small" style={{ fontWeight: 600, marginBottom: 4 }}>
          参与者
        </div>
        <table className="ptable">
          <tbody>
            {planDraft.participants.length === 0 ? (
              <tr>
                <td className="faint small">还没有参与者，请从下方添加或应用工作流模板。</td>
              </tr>
            ) : (
              planDraft.participants.map((p, idx) => {
                const roleMeta = rolesById.get(p.role_id);
                const compatClis = roleMeta?.version.content.meta.compatible_clis ?? [
                  "hermes",
                  "opencode",
                  "codex",
                ];
                return (
                  <tr key={p.participant_id}>
                    <td style={{ width: "38%" }}>
                      <div className="row">
                        <AgentAvatar cli={p.cli} />
                        <span className="grow ellipsis" style={{ fontWeight: 500 }}>
                          {p.role_name}
                        </span>
                        {p.is_research_class && <Pill>调研类</Pill>}
                      </div>
                    </td>
                    <td style={{ width: "26%" }}>
                      <Select
                        style={{ height: 28 }}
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
                            {cliDisplayName(c)}
                          </option>
                        ))}
                      </Select>
                    </td>
                    <td className="mono small faint" title={`管理员为自定义模式 × ${cliDisplayName(p.cli)} 配置的模型`}>
                      {p.model_id}
                    </td>
                    <td style={{ width: 34 }}>
                      {!locked && (
                        <IconButton
                          icon="x"
                          iconSize="sm"
                          label="移除参与者"
                          onClick={() =>
                            setPlanDraft((prev) => ({
                              ...prev,
                              participants: prev.participants.filter((_, i) => i !== idx),
                            }))
                          }
                        />
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>

        {!locked && (
          <div className="col" style={{ gap: 6, marginTop: 8 }}>
            <div className="row" style={{ flexWrap: "wrap" }}>
              <Select
                style={{ height: 28, width: 220 }}
                value={selectedAddRoleId}
                disabled={busy || eligibleRoles.length === 0}
                onChange={(e) => setSelectedAddRoleId(e.target.value)}
              >
                {eligibleRoles.length === 0 ? (
                  <option value="">暂无我的/市场角色</option>
                ) : (
                  eligibleRoles.map((r) => (
                    <option key={r.definition.role_id} value={r.definition.role_id}>
                      {r.version.content.guidance.name}（
                      {r.definition.source === "market" ? "市场" : "我的"}）
                    </option>
                  ))
                )}
              </Select>
              <Button
                size="sm"
                variant="ghost"
                disabled={busy || !selectedAddRoleId}
                onClick={() => handleAddParticipant(selectedAddRoleId)}
              >
                <Icon name="plus" size="sm" />
                添加参与者
              </Button>
            </div>

            {builtinRoles.length > 0 && (
              <div className="row" style={{ flexWrap: "wrap" }}>
                <span className="faint small">或复制内置角色加入：</span>
                {builtinRoles.slice(0, 3).map((br) => (
                  <Button
                    key={br.definition.role_id}
                    size="sm"
                    variant="ghost"
                    disabled={busy}
                    onClick={() => void handleForkBuiltinAndAdd(br.definition.role_id)}
                  >
                    复制「{br.version.content.guidance.name}」
                  </Button>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Flow Steps */}
      <div>
        <div className="small" style={{ fontWeight: 600, marginBottom: 4 }}>
          流程
        </div>
        <div className="col" style={{ gap: 6 }}>
          {planDraft.nodes.map((n, idx) => (
            <div
              key={n.node_id}
              className="row"
              style={{
                padding: "6px 10px",
                border: "1px solid var(--line)",
                borderRadius: "var(--r)",
                flexWrap: "wrap",
              }}
            >
              <Tag>{idx + 1}</Tag>
              <Pill>{NODE_KIND_LABELS[n.kind]}</Pill>
              <span className="small" style={{ fontWeight: 500 }}>
                {n.title}
              </span>
              {n.kind === "review" && (
                <label className="checkbox-row small" style={{ marginLeft: 4 }}>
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
                  <span>盲审</span>
                </label>
              )}
              <span className="grow" />
              {!locked && (
                <IconButton
                  icon="x"
                  iconSize="sm"
                  label="删除步骤"
                  onClick={() =>
                    setPlanDraft((prev) => ({
                      ...prev,
                      nodes: prev.nodes.filter((_, i) => i !== idx),
                    }))
                  }
                />
              )}
            </div>
          ))}
        </div>

        <div className="row" style={{ flexWrap: "wrap", marginTop: 8 }}>
          {!locked && (
            <>
              <Button
                size="sm"
                variant="ghost"
                disabled={busy || planDraft.participants.length === 0}
                onClick={() => handleAddNode("role_step")}
              >
                <Icon name="plus" size="sm" />
                角色步骤
              </Button>
              <Button
                size="sm"
                variant="ghost"
                disabled={busy || planDraft.participants.length === 0}
                onClick={() => handleAddNode("parallel_group")}
              >
                <Icon name="plus" size="sm" />
                并行组
              </Button>
              <Button
                size="sm"
                variant="ghost"
                disabled={busy || planDraft.participants.length < 2}
                onClick={() => handleAddNode("review")}
              >
                <Icon name="plus" size="sm" />
                审查
              </Button>
              <Button
                size="sm"
                variant="ghost"
                disabled={busy}
                onClick={() => handleAddNode("user_confirm")}
              >
                <Icon name="plus" size="sm" />
                由我确认
              </Button>
            </>
          )}
          <span className="grow" />
          <span className="small muted">自动返工上限</span>
          <Input
            type="number"
            min={0}
            max={3}
            style={{ width: 56, height: 26 }}
            value={planDraft.orchestration_max_auto_rework}
            disabled={busy || locked}
            onChange={(e) =>
              setPlanDraft((prev) => ({
                ...prev,
                orchestration_max_auto_rework: Number(e.target.value) || 0,
              }))
            }
          />
          {!locked && (
            <Button size="sm" disabled={busy} onClick={() => void handleSavePlan()}>
              保存编排
            </Button>
          )}
          <Button
            size="sm"
            variant="primary"
            disabled={busy || !customState?.validation.valid}
            onClick={() => void handleRunCustomWorkflow()}
          >
            执行编排
          </Button>
        </div>
        <div className="faint small" style={{ marginTop: 6 }}>
          生效返工上限 {effectiveReworkPreview} 次（受角色上限与系统上限共同约束）。
          {!session.has_local_code && " 当前无本地源码，Shell 已关闭并按只读契约执行。"}
        </div>
      </div>

      {customState?.same_model_notices.map((msg) => (
        <Notice key={msg} tone="warn">
          {msg}
        </Notice>
      ))}

      {customState?.pending_user_confirm_node_id && (
        <div className="card attn">
          <div className="card-h">
            <span>需要你决定</span>
            <span className="grow" />
            <Pill tone="warn">等待裁决</Pill>
          </div>
          <div className="card-b col" style={{ gap: 8 }}>
            <div style={{ fontWeight: 600 }}>{customState.pending_user_confirm_prompt}</div>
            <Input
              placeholder="输入裁决说明或修订意见"
              value={adjudicateNote}
              disabled={busy}
              onChange={(e) => setAdjudicateNote(e.target.value)}
            />
          </div>
          <div className="card-f">
            <span className="faint small grow">由你做出并记录，不会无限自动互审。</span>
            <Button
              size="sm"
              disabled={busy}
              onClick={() => void handleAdjudicateNode("request_rework")}
            >
              退回修订
            </Button>
            <Button
              size="sm"
              disabled={busy}
              onClick={() => void handleAdjudicateNode("custom_decision")}
            >
              补充裁决继续
            </Button>
            <Button
              size="sm"
              variant="primary"
              disabled={busy}
              onClick={() => void handleAdjudicateNode("approve_continue")}
            >
              批准并继续
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
