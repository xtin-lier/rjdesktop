import { useMemo, useState } from "react";
import type {
  ApiFetcher,
  ProjectItem,
  ProjectMember,
  ProjectRoleTemplate,
  UserItem,
} from "../types";
import {
  APPROVAL_CEILING_LABELS,
  formatCapabilityLabel,
  formatRelativeTime,
  indexStatusDisplay,
  PROJECT_ROLE_LABELS,
  userStatusDisplay,
} from "../utils/formatters";
import {
  Button,
  Field,
  Icon,
  Input,
  KeyValueList,
  Modal,
  Notice,
  Pill,
  Section,
  Select,
  Switch,
  Tag,
} from "./ui";

interface ProjectsTabProps {
  apiFetch: ApiFetcher;
  projects: ProjectItem[];
  users: UserItem[];
  projectRoles: ProjectRoleTemplate[];
  activeProjectId: string;
  setActiveProjectId: (id: string) => void;
  busy: boolean;
  setBusy: (b: boolean) => void;
  setErrorMsg: (msg: string | null) => void;
  setNoticeMsg: (msg: string | null) => void;
  onRefresh: () => Promise<void>;
}

export function ProjectsTab({
  apiFetch,
  projects,
  users,
  projectRoles,
  activeProjectId,
  setActiveProjectId,
  busy,
  setBusy,
  setErrorMsg,
  setNoticeMsg,
  onRefresh,
}: ProjectsTabProps) {
  const [projAddOpen, setProjAddOpen] = useState(false);
  const [fName, setFName] = useState("");
  const [fGroupUrl, setFGroupUrl] = useState("");
  const [fBranch, setFBranch] = useState("main");

  const [memAddOpen, setMemAddOpen] = useState(false);
  const [fMemAcct, setFMemAcct] = useState("");
  const [fMemRole, setFMemRole] = useState<"pm" | "tm" | "tc" | "bc">("pm");

  const [detailProject, setDetailProject] = useState<ProjectItem | null>(null);
  const [detailMember, setDetailMember] = useState<{
    projectName: string;
    member: ProjectMember;
  } | null>(null);

  const selectedProject = useMemo(
    () => projects.find((p) => p.project_id === activeProjectId) || projects[0] || null,
    [projects, activeProjectId]
  );

  const roleCapsByKey = useMemo(() => {
    const map: Record<string, string[]> = {};
    for (const r of projectRoles) {
      map[r.role_key] = r.capabilities;
    }
    return map;
  }, [projectRoles]);

  const memberCandidates = useMemo(() => {
    if (!selectedProject) return [];
    const existing = new Set(selectedProject.members.map((m) => m.account_id));
    return users.filter((u) => u.status !== "disabled" && !existing.has(u.account_id));
  }, [selectedProject, users]);

  async function handleCreateProject() {
    const name = fName.trim();
    const groupUrl = fGroupUrl.trim();
    const branch = fBranch.trim() || "main";
    if (!name || !groupUrl) {
      setErrorMsg("请填写项目名称和 GitLab group 地址");
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const created = await apiFetch<ProjectItem>("/admin/v1/projects", {
        method: "POST",
        body: JSON.stringify({
          name,
          gitlab_group_url: groupUrl,
          default_branch: branch,
        }),
      });
      setProjAddOpen(false);
      setFName("");
      setFGroupUrl("");
      setFBranch("main");
      setActiveProjectId(created.project_id);
      setNoticeMsg(
        `已创建项目「${created.name}」，已枚举登记 ${created.registered_repos.length} 个仓库；请添加成员`
      );
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleExternalNet(proj: ProjectItem) {
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await apiFetch(`/admin/v1/projects/${encodeURIComponent(proj.project_id)}`, {
        method: "PUT",
        body: JSON.stringify({ external_network_enabled: !proj.external_network_enabled }),
      });
      setNoticeMsg(
        `项目「${proj.name}」外网检索已${!proj.external_network_enabled ? "开启" : "关闭"}，立即对桌面端生效`
      );
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleChangeCeiling(proj: ProjectItem, ceiling: string) {
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await apiFetch(`/admin/v1/projects/${encodeURIComponent(proj.project_id)}`, {
        method: "PUT",
        body: JSON.stringify({ approval_mode_ceiling: ceiling }),
      });
      setNoticeMsg(
        `已更新项目「${proj.name}」的审批模式上限为「${APPROVAL_CEILING_LABELS[ceiling] || ceiling}」`
      );
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleAddMember() {
    if (!selectedProject || !fMemAcct) return;
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await apiFetch(
        `/admin/v1/projects/${encodeURIComponent(selectedProject.project_id)}/members/${encodeURIComponent(fMemAcct)}`,
        {
          method: "PUT",
          body: JSON.stringify({ project_role: fMemRole }),
        }
      );
      setMemAddOpen(false);
      setNoticeMsg("已添加成员，成员下次同步后即可在桌面端看到该项目");
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleChangeMemberRole(
    proj: ProjectItem,
    mem: ProjectMember,
    roleKey: "pm" | "tm" | "tc" | "bc"
  ) {
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const res = await apiFetch<{ revoked_run_ids: string[] }>(
        `/admin/v1/projects/${encodeURIComponent(proj.project_id)}/members/${encodeURIComponent(mem.account_id)}`,
        {
          method: "PUT",
          body: JSON.stringify({ project_role: roleKey }),
        }
      );
      setNoticeMsg(
        res.revoked_run_ids.length > 0
          ? `已修改「${mem.display_name}」项目角色，并停止 ${res.revoked_run_ids.length} 个失去能力的运行`
          : `已修改「${mem.display_name}」项目角色，能力按新角色模板生效`
      );
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRemoveMember(proj: ProjectItem, mem: ProjectMember) {
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await apiFetch(
        `/admin/v1/projects/${encodeURIComponent(proj.project_id)}/members/${encodeURIComponent(mem.account_id)}`,
        { method: "DELETE" }
      );
      setNoticeMsg(`已将「${mem.display_name}」移出项目，相关进行中任务已停止`);
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleTriggerCodeIndex(proj: ProjectItem) {
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const res = await apiFetch<{
        snapshot_id: string;
        commit_sha: string;
        overrides_count: number;
        metrics?: { parsed_files?: number; total_files?: number };
      }>(`/admin/v1/projects/${encodeURIComponent(proj.project_id)}/code-index/trigger`, {
        method: "POST",
      });
      setNoticeMsg(
        `项目「${proj.name}」建图完成：解析 ${res.metrics?.parsed_files ?? 0}/${res.metrics?.total_files ?? 0} 个文件，识别产品覆盖 ${res.overrides_count} 项`
      );
      setDetailProject(null);
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <div className="page-h">
        <div className="grow">
          <h1>项目与成员</h1>
          <p>项目由管理员在这里建立；桌面端只能为已授权的项目建立本地工作区。</p>
        </div>
        <Button
          variant="primary"
          disabled={busy}
          onClick={() => {
            setFName("");
            setFGroupUrl("");
            setFBranch("main");
            setProjAddOpen(true);
          }}
        >
          <Icon name="plus" size="sm" />
          新增项目
        </Button>
      </div>

      <Section title="项目列表">
        <div style={{ overflowX: "auto" }}>
          <table className="tbl">
            <thead>
              <tr>
                <th>项目</th>
                <th>GitLab group</th>
                <th>默认分支</th>
                <th>代码索引</th>
                <th>成员</th>
                <th>允许外网</th>
                <th>审批模式上限</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {projects.map((proj) => {
                const selected = selectedProject?.project_id === proj.project_id;
                const idx = indexStatusDisplay(proj.code_index_status);
                const groupDisp = (proj.gitlab_group_url || proj.canonical_repo_https_url || "未绑定").replace(
                  /^https:\/\//,
                  ""
                );
                return (
                  <tr
                    key={proj.project_id}
                    className={selected ? "sel" : ""}
                    style={{ cursor: "pointer" }}
                    onClick={(e) => {
                      if ((e.target as HTMLElement).closest("button,select")) return;
                      setActiveProjectId(proj.project_id);
                    }}
                  >
                    <td>
                      <strong>{proj.name}</strong>
                    </td>
                    <td className="mono small">{groupDisp}</td>
                    <td className="mono small">{proj.default_branch || "main"}</td>
                    <td>
                      <Pill tone={idx.tone}>{idx.label}</Pill>
                    </td>
                    <td>{proj.members.length}</td>
                    <td>
                      <Switch
                        checked={proj.external_network_enabled}
                        disabled={busy}
                        label={`切换 ${proj.name} 允许外网`}
                        onToggle={() => void handleToggleExternalNet(proj)}
                      />
                    </td>
                    <td>
                      <Select
                        style={{ height: 28, width: 120 }}
                        aria-label={`${proj.name} 审批模式上限`}
                        value={proj.approval_mode_ceiling}
                        disabled={busy}
                        onChange={(e) => void handleChangeCeiling(proj, e.target.value)}
                      >
                        <option value="manual">手动审批</option>
                        <option value="auto">自动审批</option>
                        <option value="full_access">完全权限</option>
                      </Select>
                    </td>
                    <td style={{ textAlign: "right" }}>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => setDetailProject(proj)}
                      >
                        详情
                      </Button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <div className="faint small" style={{ marginTop: 8 }}>
          点击一行查看和维护该项目的成员。审批模式由用户在任务中自行选择；“审批模式上限”默认完全权限，只在生产相关等敏感项目调低。推送、部署、提交表单在任何模式下都要真人确认。
        </div>
      </Section>

      {selectedProject && (
        <Section
          title={`成员 · ${selectedProject.name}`}
          description="每位成员在项目中有一个角色，能力按角色的默认模板授予。"
          actions={
            <Button
              size="sm"
              disabled={busy}
              onClick={() => {
                setFMemAcct(memberCandidates[0]?.account_id || "");
                setFMemRole("pm");
                setMemAddOpen(true);
              }}
            >
              <Icon name="plus" size="sm" />
              添加成员
            </Button>
          }
        >
          {selectedProject.members.length === 0 ? (
            <div className="faint small" style={{ padding: "8px 0" }}>
              还没有成员。
            </div>
          ) : (
            <div style={{ overflowX: "auto" }}>
              <table className="tbl">
                <thead>
                  <tr>
                    <th>成员</th>
                    <th>项目角色</th>
                    <th>授予的能力</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {selectedProject.members.map((mem) => {
                    const userSt = mem.status !== "active" ? userStatusDisplay(mem.status) : null;
                    const displayCaps = mem.project_role
                      ? roleCapsByKey[mem.project_role] || mem.capabilities
                      : mem.effective_capabilities;
                    return (
                      <tr key={mem.account_id}>
                        <td>
                          <strong>{mem.display_name}</strong>
                          {userSt && (
                            <>
                              {" "}
                              <Pill tone={userSt.tone}>{userSt.label}</Pill>
                            </>
                          )}
                          <div className="faint mono small">{mem.employee_no}</div>
                        </td>
                        <td>
                          <Select
                            style={{ height: 28, width: 124 }}
                            aria-label={`${mem.display_name} 项目角色`}
                            value={mem.project_role || ""}
                            disabled={busy}
                            onChange={(e) =>
                              void handleChangeMemberRole(
                                selectedProject,
                                mem,
                                e.target.value as "pm" | "tm" | "tc" | "bc"
                              )
                            }
                          >
                            {!mem.project_role && (
                              <option value="" disabled>
                                未指定角色
                              </option>
                            )}
                            <option value="pm">项目经理</option>
                            <option value="tm">技术经理</option>
                            <option value="tc">技术顾问</option>
                            <option value="bc">业务顾问</option>
                          </Select>
                        </td>
                        <td>
                          <div className="row" style={{ flexWrap: "wrap", gap: 4 }}>
                            {displayCaps.map((c) => (
                              <Tag key={c} title={c}>
                                {formatCapabilityLabel(c)}
                              </Tag>
                            ))}
                          </div>
                        </td>
                        <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                          <span className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() =>
                                setDetailMember({
                                  projectName: selectedProject.name,
                                  member: mem,
                                })
                              }
                            >
                              详情
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              disabled={busy}
                              onClick={() => void handleRemoveMember(selectedProject, mem)}
                            >
                              移出项目
                            </Button>
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <div className="faint small" style={{ marginTop: 8 }}>
            修改角色或移出项目立即生效：失去的能力会让该成员进行中的相关任务停止。个人 GitLab
            token 不在 Web 维护，由成员在桌面端设置中添加。
          </div>
        </Section>
      )}

      <Modal
        open={projAddOpen}
        onClose={() => setProjAddOpen(false)}
        title="新增项目"
        size="sm"
        footer={
          <>
            <span className="grow" />
            <Button onClick={() => setProjAddOpen(false)}>取消</Button>
            <Button variant="primary" disabled={busy} onClick={() => void handleCreateProject()}>
              创建项目
            </Button>
          </>
        }
      >
        <div className="col" style={{ gap: 12 }}>
          <Field label="项目名称">
            <Input value={fName} onChange={(e) => setFName(e.target.value)} />
          </Field>
          <Field
            label="GitLab group 地址"
            hint="云端用服务令牌读取这个 group 下的全部仓库，与产品源码一起建代码图、表结构图和项目画像。保存时校验服务令牌能否读到它。"
          >
            <Input
              className="mono"
              placeholder="https://git.rj.example/supply"
              value={fGroupUrl}
              onChange={(e) => setFGroupUrl(e.target.value)}
            />
          </Field>
          <Field label="默认分支">
            <Input
              className="mono"
              value={fBranch}
              onChange={(e) => setFBranch(e.target.value)}
            />
          </Field>
          <Notice tone="info">
            新项目默认关闭外网、审批模式上限为“完全权限”（用户在任务中自行选择），创建后可在列表中调整。
          </Notice>
        </div>
      </Modal>

      <Modal
        open={memAddOpen}
        onClose={() => setMemAddOpen(false)}
        title="添加成员"
        size="sm"
        footer={
          <>
            <span className="grow" />
            <Button onClick={() => setMemAddOpen(false)}>取消</Button>
            <Button
              variant="primary"
              disabled={busy || memberCandidates.length === 0 || !fMemAcct}
              onClick={() => void handleAddMember()}
            >
              添加
            </Button>
          </>
        }
      >
        <div className="col" style={{ gap: 12 }}>
          <Field label="用户">
            <Select value={fMemAcct} onChange={(e) => setFMemAcct(e.target.value)}>
              {memberCandidates.length === 0 && <option value="">暂无可添加用户</option>}
              {memberCandidates.map((u) => (
                <option key={u.account_id} value={u.account_id}>
                  {u.display_name} · {u.employee_no}
                  {u.status !== "active" ? `（${userStatusDisplay(u.status).label}）` : ""}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="项目角色" hint="能力按角色的默认模板授予，不可单独微调。">
            <Select
              value={fMemRole}
              onChange={(e) => setFMemRole(e.target.value as "pm" | "tm" | "tc" | "bc")}
            >
              <option value="pm">项目经理</option>
              <option value="tm">技术经理</option>
              <option value="tc">技术顾问</option>
              <option value="bc">业务顾问</option>
            </Select>
          </Field>
        </div>
      </Modal>

      <Modal
        open={Boolean(detailProject)}
        onClose={() => setDetailProject(null)}
        title={detailProject ? `项目详情 · ${detailProject.name}` : ""}
        size="sm"
        footer={
          detailProject ? (
            <>
              <span className="grow" />
              <Button onClick={() => setDetailProject(null)}>关闭</Button>
              {detailProject.gitlab_group_path && (
                <Button
                  variant="primary"
                  disabled={busy}
                  onClick={() => void handleTriggerCodeIndex(detailProject)}
                >
                  立即建图
                </Button>
              )}
            </>
          ) : undefined
        }
      >
        {detailProject && (
          <div className="col" style={{ gap: 12 }}>
            <KeyValueList
              items={[
                { label: "项目 ID", value: <span className="mono">{detailProject.project_id}</span> },
                {
                  label: "GitLab group",
                  value: (
                    <span className="mono">{detailProject.gitlab_group_url || "未绑定"}</span>
                  ),
                },
                {
                  label: "默认分支",
                  value: <span className="mono">{detailProject.default_branch || "main"}</span>,
                },
                {
                  label: "代码索引",
                  value: (
                    <span>
                      {indexStatusDisplay(detailProject.code_index_status).label}
                      {detailProject.code_index_commit ? (
                        <span className="mono faint small"> · {detailProject.code_index_commit}</span>
                      ) : null}
                      {detailProject.code_indexed_at ? (
                        <span className="faint small">
                          {" "}
                          · {formatRelativeTime(detailProject.code_indexed_at)}
                        </span>
                      ) : null}
                    </span>
                  ),
                },
                {
                  label: "审批模式上限",
                  value:
                    APPROVAL_CEILING_LABELS[detailProject.approval_mode_ceiling] ||
                    detailProject.approval_mode_ceiling,
                },
                {
                  label: "外网检索",
                  value: detailProject.external_network_enabled ? "已开启" : "已关闭",
                },
              ]}
            />
            <div className="subcard">
              <h4>已登记仓库 ({detailProject.registered_repos.length})</h4>
              {detailProject.registered_repos.length === 0 ? (
                <div className="faint small">暂无已登记仓库</div>
              ) : (
                <div className="col" style={{ gap: 4 }}>
                  {detailProject.registered_repos.map((r) => (
                    <div key={r.repo_id} className="mono small">
                      #{r.repo_id} · {r.path_with_namespace}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </Modal>

      <Modal
        open={Boolean(detailMember)}
        onClose={() => setDetailMember(null)}
        title={
          detailMember ? `${detailMember.member.display_name} · ${detailMember.projectName}` : ""
        }
        size="sm"
      >
        {detailMember && (
          <div className="col" style={{ gap: 12 }}>
            <KeyValueList
              items={[
                {
                  label: "工号",
                  value: <span className="mono">{detailMember.member.employee_no}</span>,
                },
                {
                  label: "账号 ID",
                  value: <span className="mono">{detailMember.member.account_id}</span>,
                },
                {
                  label: "项目角色",
                  value: detailMember.member.project_role
                    ? PROJECT_ROLE_LABELS[detailMember.member.project_role] ||
                      detailMember.member.project_role
                    : "未指定",
                },
                {
                  label: "审批上限",
                  value:
                    APPROVAL_CEILING_LABELS[detailMember.member.approval_mode_ceiling] ||
                    detailMember.member.approval_mode_ceiling,
                },
              ]}
            />
            <div className="subcard">
              <h4>当前生效能力</h4>
              <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                {detailMember.member.effective_capabilities.length === 0 ? (
                  <span className="faint small">无</span>
                ) : (
                  detailMember.member.effective_capabilities.map((c) => (
                    <Tag key={c} title={c}>
                      {formatCapabilityLabel(c)}
                    </Tag>
                  ))
                )}
              </div>
            </div>
          </div>
        )}
      </Modal>
    </>
  );
}
