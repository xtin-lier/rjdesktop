import { useState } from "react";
import type {
  ApiFetcher,
  ArchivedChatDetail,
  ArchivedChatSummary,
  RetentionPolicy,
} from "../types";
import { formatRelativeTime, RESOURCE_CATEGORY_LABELS } from "../utils/formatters";
import { Button, KeyValueList, Modal, Pill, Section } from "./ui";

interface ArchiveTabProps {
  apiFetch: ApiFetcher;
  chats: ArchivedChatSummary[];
  policies: RetentionPolicy[];
  accessToken: string;
  busy: boolean;
  setBusy: (b: boolean) => void;
  setErrorMsg: (msg: string | null) => void;
  setNoticeMsg: (msg: string | null) => void;
  onRefresh: () => Promise<void>;
}

export function ArchiveTab({
  apiFetch,
  chats,
  policies,
  accessToken,
  busy,
  setBusy,
  setErrorMsg,
  setNoticeMsg,
  onRefresh,
}: ArchiveTabProps) {
  const [detailChat, setDetailChat] = useState<ArchivedChatDetail | null>(null);
  const [detailPolicy, setDetailPolicy] = useState<RetentionPolicy | null>(null);

  async function handleViewChat(chatId: string) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const detail = await apiFetch<ArchivedChatDetail>(
        `/desktop/v1/archives/chats/${encodeURIComponent(chatId)}`
      );
      setDetailChat(detail);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleExportChat(chatId: string) {
    try {
      const resp = await fetch(
        `/desktop/v1/archives/chats/${encodeURIComponent(chatId)}/export`,
        { headers: { Authorization: `Bearer ${accessToken}` } }
      );
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${chatId}.md`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setNoticeMsg("已导出归档会话");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleUpdateRetention(pol: RetentionPolicy, rawDays: string) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const days = rawDays.trim() === "" ? null : Number.parseInt(rawDays, 10);
      await apiFetch(
        `/admin/v1/archives/retention-policies/${encodeURIComponent(pol.resource_category)}`,
        {
          method: "PUT",
          body: JSON.stringify({ retention_days: days }),
        }
      );
      setNoticeMsg(
        `「${RESOURCE_CATEGORY_LABELS[pol.resource_category] || pol.resource_category}」保留期限已更新`
      );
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
          <h1>旧聊天归档</h1>
          <p>原 rj-agents Web 聊天记录与产物，只读。</p>
        </div>
      </div>

      <Section title="归档会话">
        <div style={{ overflowX: "auto" }}>
          <table className="tbl">
            <thead>
              <tr>
                <th>会话</th>
                <th>作者</th>
                <th>时间</th>
                <th>附件</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {chats.length === 0 && (
                <tr>
                  <td colSpan={5} className="faint">
                    暂无旧聊天归档记录
                  </td>
                </tr>
              )}
              {chats.map((c) => (
                <tr key={c.archive_chat_id}>
                  <td>{c.title}</td>
                  <td>{c.author_display_name}</td>
                  <td className="mono">{formatRelativeTime(c.created_at_original)}</td>
                  <td>{c.attachment_count}</td>
                  <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                    <span className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                      <Button
                        size="sm"
                        disabled={busy}
                        onClick={() => void handleViewChat(c.archive_chat_id)}
                      >
                        查看
                      </Button>
                      <Button
                        size="sm"
                        disabled={busy}
                        onClick={() => void handleExportChat(c.archive_chat_id)}
                      >
                        导出
                      </Button>
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="faint small" style={{ marginTop: 10 }}>
          归档不能恢复为可执行任务；按 ACL 控制查看与导出。
        </div>
      </Section>

      <Section
        title="归档保留期限策略"
        description="按类目配置企业归档与日志数据的保留天数。"
      >
        <div style={{ overflowX: "auto" }}>
          <table className="tbl">
            <thead>
              <tr>
                <th>资源类目</th>
                <th>保留期限</th>
                <th>状态</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {policies.map((pol) => (
                <tr key={pol.resource_category}>
                  <td>
                    <strong>
                      {RESOURCE_CATEGORY_LABELS[pol.resource_category] || pol.resource_category}
                    </strong>
                    <div className="small muted">{pol.retention_note}</div>
                  </td>
                  <td>{pol.retention_days === null ? "待配置" : `${pol.retention_days} 天`}</td>
                  <td>
                    {pol.retention_days === null ? (
                      <Pill tone="warn">未配置</Pill>
                    ) : (
                      <Pill tone="ok">已生效</Pill>
                    )}
                  </td>
                  <td style={{ textAlign: "right" }}>
                    <span className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                      <Button
                        size="sm"
                        disabled={busy}
                        onClick={() => void handleUpdateRetention(pol, "180")}
                      >
                        设为 180 天
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={busy}
                        onClick={() => void handleUpdateRetention(pol, "")}
                      >
                        重置
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => setDetailPolicy(pol)}
                      >
                        详情
                      </Button>
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Section>

      <Modal
        open={Boolean(detailChat)}
        onClose={() => setDetailChat(null)}
        title={detailChat ? `归档会话 · ${detailChat.title}` : ""}
      >
        {detailChat && (
          <div className="col" style={{ gap: 12 }}>
            <KeyValueList
              items={[
                { label: "归档 ID", value: <span className="mono">{detailChat.archive_chat_id}</span> },
                { label: "作者", value: detailChat.author_display_name },
                { label: "原始时间", value: formatRelativeTime(detailChat.created_at_original) },
              ]}
            />
            <div className="subcard">
              <h4>消息记录 ({detailChat.messages?.length || 0})</h4>
              <div className="col" style={{ gap: 8 }}>
                {(detailChat.messages || []).map((m, i) => (
                  <div key={i} className="small">
                    <strong>{m.author || m.role || "消息"}</strong>：
                    <span>{m.text || m.content || ""}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </Modal>

      <Modal
        open={Boolean(detailPolicy)}
        onClose={() => setDetailPolicy(null)}
        title="归档策略详情"
        size="sm"
      >
        {detailPolicy && (
          <KeyValueList
            items={[
              { label: "类目键", value: <span className="mono">{detailPolicy.resource_category}</span> },
              {
                label: "保留天数",
                value: detailPolicy.retention_days === null ? "未配置" : `${detailPolicy.retention_days} 天`,
              },
              { label: "说明", value: detailPolicy.retention_note },
            ]}
          />
        )}
      </Modal>
    </>
  );
}
