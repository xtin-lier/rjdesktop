import { useMemo, useState } from "react";
import type { ApiFetcher, UserItem } from "../types";
import { formatRelativeTime, userStatusDisplay } from "../utils/formatters";
import { Button, Field, Icon, Input, Modal, Pill, Section } from "./ui";

interface UsersTabProps {
  apiFetch: ApiFetcher;
  users: UserItem[];
  busy: boolean;
  setBusy: (b: boolean) => void;
  setErrorMsg: (msg: string | null) => void;
  setNoticeMsg: (msg: string | null) => void;
  onRefresh: () => Promise<void>;
}

type ConfirmAction = "enable" | "resend" | "reset" | "disable";

export function UsersTab({
  apiFetch,
  users,
  busy,
  setBusy,
  setErrorMsg,
  setNoticeMsg,
  onRefresh,
}: UsersTabProps) {
  const [query, setQuery] = useState("");
  const [addOpen, setAddOpen] = useState(false);
  const [fNo, setFNo] = useState("");
  const [fName, setFName] = useState("");
  const [fEmail, setFEmail] = useState("");
  const [fSend, setFSend] = useState(true);

  const [confirmState, setConfirmState] = useState<{
    user: UserItem;
    action: ConfirmAction;
  } | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return users;
    return users.filter(
      (u) =>
        u.employee_no.toLowerCase().includes(q) ||
        u.display_name.toLowerCase().includes(q) ||
        u.email.toLowerCase().includes(q)
    );
  }, [query, users]);

  const statusCounts = useMemo(() => {
    const counts = { pending: 0, invited: 0, active: 0, disabled: 0 };
    for (const u of users) {
      if (u.status in counts) counts[u.status] += 1;
    }
    return counts;
  }, [users]);

  async function handleCreateUser() {
    const no = fNo.trim();
    const name = fName.trim();
    const email = fEmail.trim();
    if (!no || !name || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
      setErrorMsg("请填写工号、姓名和有效邮箱");
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await apiFetch("/admin/v1/users", {
        method: "POST",
        body: JSON.stringify({
          employee_no: no,
          display_name: name,
          email,
          send_enable_email: fSend,
        }),
      });
      setAddOpen(false);
      setFNo("");
      setFName("");
      setFEmail("");
      setNoticeMsg(
        fSend ? `已创建用户，并向 ${email} 发送启用邮件` : "已创建用户，尚未启用"
      );
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRestore(u: UserItem) {
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await apiFetch(`/admin/v1/users/${encodeURIComponent(u.account_id)}/restore`, {
        method: "POST",
      });
      setNoticeMsg(`已恢复 ${u.display_name}，用户可以再次登录`);
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleConfirmAction() {
    if (!confirmState) return;
    const { user, action } = confirmState;
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    const endpointMap: Record<ConfirmAction, string> = {
      enable: `/admin/v1/users/${encodeURIComponent(user.account_id)}/enable`,
      resend: `/admin/v1/users/${encodeURIComponent(user.account_id)}/resend-invite`,
      reset: `/admin/v1/users/${encodeURIComponent(user.account_id)}/reset-password`,
      disable: `/admin/v1/users/${encodeURIComponent(user.account_id)}/disable`,
    };
    const msgMap: Record<ConfirmAction, string> = {
      enable: `已发送启用邮件到 ${user.email}`,
      resend: "已重新发送启用邮件，旧链接已作废",
      reset: `已发送重置密码邮件到 ${user.email}`,
      disable: `${user.display_name} 的账号已失效，会话与进行中任务已停止`,
    };
    try {
      await apiFetch(endpointMap[action], { method: "POST" });
      setConfirmState(null);
      setNoticeMsg(msgMap[action]);
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const confirmText = confirmState
    ? {
        enable: {
          title: "启用账号并发送邮件？",
          body: `将向 ${confirmState.user.email} 发送启用邮件，邮件中附带设置密码的链接（72 小时内有效、一次性）。用户设置密码后即可登录。`,
          btn: "发送启用邮件",
          danger: false,
        },
        resend: {
          title: "重新发送启用邮件？",
          body: `之前发送的链接会作废，新链接发到 ${confirmState.user.email}。`,
          btn: "重新发送",
          danger: false,
        },
        reset: {
          title: "发送重置密码邮件？",
          body: `将向 ${confirmState.user.email} 发送重置密码链接（72 小时内有效）。用户设置新密码前，原密码仍可使用。`,
          btn: "发送重置邮件",
          danger: false,
        },
        disable: {
          title: "使账号失效？",
          body: `${confirmState.user.display_name} 将立即退出所有设备，进行中的任务停止，不能再登录。审计记录保留，用户本机的文件不会被删除。可以随时恢复。`,
          btn: "使失效",
          danger: true,
        },
      }[confirmState.action]
    : null;

  return (
    <>
      <div className="page-h">
        <div className="grow">
          <h1>用户</h1>
          <p>
            新增用户后点“启用”，系统会给用户发邮件，附带设置密码的链接。管理员看不到、也不能代设密码。
          </p>
        </div>
        <Button
          variant="primary"
          disabled={busy}
          onClick={() => {
            setFNo("");
            setFName("");
            setFEmail("");
            setFSend(true);
            setAddOpen(true);
          }}
        >
          <Icon name="plus" size="sm" />
          新增用户
        </Button>
      </div>

      <div className="row" style={{ marginBottom: 12, flexWrap: "wrap" }}>
        <Input
          style={{ maxWidth: 280 }}
          placeholder="按工号、姓名或邮箱搜索"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <span className="grow" />
        <span className="faint small">
          未启用 {statusCounts.pending} · 待设置密码 {statusCounts.invited} · 已启用{" "}
          {statusCounts.active} · 已失效 {statusCounts.disabled}
        </span>
      </div>

      <Section title="用户列表">
        <div style={{ overflowX: "auto" }}>
          <table className="tbl">
            <thead>
              <tr>
                <th>工号</th>
                <th>姓名</th>
                <th>邮箱</th>
                <th>状态</th>
                <th>项目</th>
                <th>最近登录</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={7} className="faint" style={{ textAlign: "center", padding: 20 }}>
                    没有匹配的用户
                  </td>
                </tr>
              )}
              {filtered.map((u) => {
                const st = userStatusDisplay(u.status);
                return (
                  <tr key={u.account_id}>
                    <td className="mono">{u.employee_no}</td>
                    <td>
                      <strong>{u.display_name}</strong>
                      {u.is_admin && (
                        <>
                          {" "}
                          <Pill>管理员</Pill>
                        </>
                      )}
                    </td>
                    <td className="small">{u.email || "—"}</td>
                    <td>
                      <Pill tone={st.tone}>{st.label}</Pill>
                      {u.status === "invited" && u.invite_sent_at && (
                        <div className="faint small">
                          邮件已发送 {formatRelativeTime(u.invite_sent_at)}
                        </div>
                      )}
                    </td>
                    <td>{u.project_count}</td>
                    <td className="small faint">
                      {u.last_login_at ? formatRelativeTime(u.last_login_at) : "—"}
                    </td>
                    <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                      <span className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                        {u.status === "pending" && (
                          <Button
                            size="sm"
                            variant="primary"
                            disabled={busy}
                            onClick={() => setConfirmState({ user: u, action: "enable" })}
                          >
                            <Icon name="mail" size="sm" />
                            启用
                          </Button>
                        )}
                        {u.status === "invited" && (
                          <>
                            <Button
                              size="sm"
                              disabled={busy}
                              onClick={() => setConfirmState({ user: u, action: "resend" })}
                            >
                              <Icon name="mail" size="sm" />
                              重新发送
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              disabled={busy}
                              onClick={() => setConfirmState({ user: u, action: "disable" })}
                            >
                              失效
                            </Button>
                          </>
                        )}
                        {u.status === "active" && (
                          <>
                            <Button
                              size="sm"
                              disabled={busy}
                              onClick={() => setConfirmState({ user: u, action: "reset" })}
                            >
                              <Icon name="mail" size="sm" />
                              重置密码
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              disabled={busy}
                              onClick={() => setConfirmState({ user: u, action: "disable" })}
                            >
                              失效
                            </Button>
                          </>
                        )}
                        {u.status === "disabled" && (
                          <Button
                            size="sm"
                            disabled={busy}
                            onClick={() => void handleRestore(u)}
                          >
                            恢复
                          </Button>
                        )}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <div className="faint small" style={{ marginTop: 10 }}>
          设置密码和重置密码的链接 72
          小时内有效，只能使用一次。失效后用户立即退出所有设备，进行中的任务停止；审计记录保留，用户本机的文件不会被删除。
        </div>
      </Section>

      <Modal
        open={addOpen}
        onClose={() => setAddOpen(false)}
        title="新增用户"
        size="sm"
        footer={
          <>
            <span className="grow" />
            <Button onClick={() => setAddOpen(false)}>取消</Button>
            <Button variant="primary" disabled={busy} onClick={() => void handleCreateUser()}>
              创建
            </Button>
          </>
        }
      >
        <div className="col" style={{ gap: 12 }}>
          <Field label="工号">
            <Input
              placeholder="例如 RJ01234"
              value={fNo}
              onChange={(e) => setFNo(e.target.value)}
            />
          </Field>
          <Field label="姓名">
            <Input value={fName} onChange={(e) => setFName(e.target.value)} />
          </Field>
          <Field
            label="邮箱"
            hint="启用邮件和重置密码邮件都发到这个地址。工号和邮箱不能与已有用户重复。"
          >
            <Input
              placeholder="name@rj.example"
              value={fEmail}
              onChange={(e) => setFEmail(e.target.value)}
            />
          </Field>
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={fSend}
              onChange={(e) => setFSend(e.target.checked)}
            />
            <span>创建后立即发送启用邮件</span>
          </label>
        </div>
      </Modal>

      <Modal
        open={Boolean(confirmState)}
        onClose={() => setConfirmState(null)}
        title={confirmText?.title || ""}
        size="sm"
        footer={
          <>
            <span className="grow" />
            <Button onClick={() => setConfirmState(null)}>取消</Button>
            <Button
              variant={confirmText?.danger ? "danger" : "primary"}
              disabled={busy}
              onClick={() => void handleConfirmAction()}
            >
              {confirmText?.btn || "确认"}
            </Button>
          </>
        }
      >
        <p style={{ margin: 0 }}>{confirmText?.body}</p>
      </Modal>
    </>
  );
}
