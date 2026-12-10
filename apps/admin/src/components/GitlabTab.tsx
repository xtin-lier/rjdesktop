import { useState } from "react";
import type { ApiFetcher, GitLabConnectionData } from "../types";
import { formatRelativeTime, indexStatusDisplay } from "../utils/formatters";
import { Button, Field, Icon, Input, KeyValueList, Modal, Notice, Pill, Section, Tag } from "./ui";

interface GitlabTabProps {
  apiFetch: ApiFetcher;
  gitlab: GitLabConnectionData | null;
  busy: boolean;
  setBusy: (b: boolean) => void;
  setErrorMsg: (msg: string | null) => void;
  setNoticeMsg: (msg: string | null) => void;
  onRefresh: () => Promise<void>;
}

export function GitlabTab({
  apiFetch,
  gitlab,
  busy,
  setBusy,
  setErrorMsg,
  setNoticeMsg,
  onRefresh,
}: GitlabTabProps) {
  const [tokenOpen, setTokenOpen] = useState(false);
  const [fInstanceUrl, setFInstanceUrl] = useState("");
  const [fToken, setFToken] = useState("");

  const [instOpen, setInstOpen] = useState(false);
  const [fOnlyInstUrl, setFOnlyInstUrl] = useState("");

  const [prodOpen, setProdOpen] = useState(false);
  const [fProdName, setFProdName] = useState("");
  const [fProdPath, setFProdPath] = useState("");

  async function handleTestConnection() {
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const res = await apiFetch<{
        project_groups_checked: number;
        product_groups_checked: number;
      }>("/admin/v1/gitlab/test", { method: "POST" });
      setNoticeMsg(
        `连接正常：能读取 ${res.project_groups_checked} 个项目 group、${res.product_groups_checked} 个产品 group`
      );
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveToken() {
    const tok = fToken.trim();
    if (!tok) {
      setErrorMsg("请填写令牌");
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await apiFetch("/admin/v1/gitlab/token", {
        method: "PUT",
        body: JSON.stringify({
          instance_url: fInstanceUrl.trim() || gitlab?.instance_url,
          token: tok,
        }),
      });
      setFToken("");
      setTokenOpen(false);
      setNoticeMsg("校验通过，已加密保存，旧令牌已停用");
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveInstance() {
    const url = fOnlyInstUrl.trim();
    if (!url) {
      setErrorMsg("请填写 GitLab 实例地址");
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await apiFetch("/admin/v1/gitlab/connection", {
        method: "PUT",
        body: JSON.stringify({ instance_url: url }),
      });
      setInstOpen(false);
      setNoticeMsg("GitLab 实例地址已更新");
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleAddProductGroup() {
    const name = fProdName.trim();
    const groupPath = fProdPath.trim().replace(/^\/+|\/+$/g, "");
    if (!name || !groupPath) {
      setErrorMsg("请填写名称和 group 路径");
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await apiFetch("/admin/v1/gitlab/product-groups", {
        method: "POST",
        body: JSON.stringify({ name, group_path: groupPath }),
      });
      setFProdName("");
      setFProdPath("");
      setProdOpen(false);
      setNoticeMsg("已添加产品源码 group，云端可开始镜像与建图");
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRemoveProductGroup(groupId: string, name: string) {
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await apiFetch(`/admin/v1/gitlab/product-groups/${encodeURIComponent(groupId)}`, {
        method: "DELETE",
      });
      setNoticeMsg(`已移除「${name}」，相关图谱会在下次发布时去掉`);
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const tk = gitlab?.token || null;

  return (
    <>
      <div className="page-h">
        <div className="grow">
          <h1>GitLab 连接</h1>
          <p>
            云端用一个只读服务令牌读取各项目的 GitLab group 和产品源码 group，建立代码图、表结构图和项目画像，作为知识供用户在本地工作时检索。用户个人的取码与推送仍用各自在桌面端设置的
            token。
          </p>
        </div>
      </div>

      <Section
        title="服务令牌"
        actions={
          <div className="row" style={{ gap: 6 }}>
            <Button
              size="sm"
              disabled={busy || !tk}
              onClick={() => void handleTestConnection()}
            >
              <Icon name="refresh" size="sm" />
              测试连接
            </Button>
            <Button
              size="sm"
              disabled={busy}
              onClick={() => {
                setFOnlyInstUrl(gitlab?.instance_url || "");
                setInstOpen(true);
              }}
            >
              修改实例地址
            </Button>
            <Button
              size="sm"
              disabled={busy}
              onClick={() => {
                setFInstanceUrl(gitlab?.instance_url || "");
                setFToken("");
                setTokenOpen(true);
              }}
            >
              {tk ? "替换令牌" : "配置令牌"}
            </Button>
          </div>
        }
      >
        <KeyValueList
          items={[
            {
              label: "GitLab 实例",
              value: <span className="mono">{gitlab?.instance_url || "—"}</span>,
            },
            {
              label: "令牌",
              value: tk ? (
                <span className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                  <span className="mono">•••• {tk.last4}</span>
                  <Pill tone={tk.status === "ok" ? "ok" : "bad"}>
                    {tk.status === "ok" ? "可用" : "校验失败"}
                  </Pill>
                  {tk.last_checked_at && (
                    <span className="faint small">
                      上次校验 {formatRelativeTime(tk.last_checked_at)}
                    </span>
                  )}
                </span>
              ) : (
                <Pill tone="warn">未配置</Pill>
              ),
            },
            { label: "账号", value: tk ? tk.username : "—" },
            {
              label: "权限范围",
              value: tk ? (
                <span className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                  {tk.scopes.map((sc) => (
                    <Tag key={sc}>{sc}</Tag>
                  ))}
                  <span className="faint small">只读；含写权限的令牌会被拒绝</span>
                </span>
              ) : (
                "—"
              ),
            },
            {
              label: "同步方式",
              value: gitlab?.sync_description || "webhook + 每日 02:00 定时校对",
            },
          ]}
        />
        <div style={{ marginTop: 12 }}>
          <Notice tone="info" icon="lock">
            令牌加密保存在云端，只显示末 4
            位，不会下发到桌面端，也不会出现在日志和审计中。解析在隔离环境中进行，不执行仓库里的构建脚本。
          </Notice>
        </div>
      </Section>

      <Section
        title="产品源码 group"
        description="项目以 jar 包引入产品并做覆盖式二次开发。产品源码与项目代码一起建图，才能看出项目覆盖了哪些产品类与配置。所有项目共用这些产品 group。"
        actions={
          <Button
            size="sm"
            disabled={busy || !tk}
            onClick={() => {
              setFProdName("");
              setFProdPath("");
              setProdOpen(true);
            }}
          >
            <Icon name="plus" size="sm" />
            添加 group
          </Button>
        }
      >
        <div style={{ overflowX: "auto" }}>
          <table className="tbl">
            <thead>
              <tr>
                <th>group</th>
                <th>仓库</th>
                <th>索引</th>
                <th>最近建图</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {(!gitlab || gitlab.product_groups.length === 0) && (
                <tr>
                  <td colSpan={5} className="faint">
                    暂无产品源码 group
                  </td>
                </tr>
              )}
              {gitlab?.product_groups.map((pg) => {
                const idx = indexStatusDisplay(pg.index_status);
                return (
                  <tr key={pg.group_id}>
                    <td>
                      <strong>{pg.name}</strong>
                      <div className="mono faint small">{pg.group_path}</div>
                    </td>
                    <td>{pg.repo_count}</td>
                    <td>
                      <Pill tone={idx.tone}>{idx.label}</Pill>
                    </td>
                    <td className="small faint">
                      {pg.last_indexed_at ? (
                        <>
                          {formatRelativeTime(pg.last_indexed_at)} ·{" "}
                          <span className="mono">{pg.last_commit || "—"}</span>
                        </>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td style={{ textAlign: "right" }}>
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={busy}
                        onClick={() => void handleRemoveProductGroup(pg.group_id, pg.name)}
                      >
                        移除
                      </Button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Section>

      <Modal
        open={tokenOpen}
        onClose={() => {
          setFToken("");
          setTokenOpen(false);
        }}
        title={tk ? "替换 GitLab 服务令牌" : "配置 GitLab 服务令牌"}
        size="sm"
        footer={
          <>
            <span className="grow" />
            <Button
              onClick={() => {
                setFToken("");
                setTokenOpen(false);
              }}
            >
              取消
            </Button>
            <Button variant="primary" disabled={busy} onClick={() => void handleSaveToken()}>
              校验并保存
            </Button>
          </>
        }
      >
        <div className="col" style={{ gap: 12 }}>
          <Field label="GitLab 实例地址">
            <Input
              className="mono"
              placeholder="https://git.rj.example"
              value={fInstanceUrl}
              onChange={(e) => setFInstanceUrl(e.target.value)}
            />
          </Field>
          <Field
            label="令牌"
            hint="只接受只读权限（read_api、read_repository）。保存前会校验能否读到全部项目 group 与产品 group；保存后只显示末 4 位。"
          >
            <Input
              type="password"
              autoComplete="off"
              placeholder="输入 GitLab 只读服务令牌"
              value={fToken}
              onChange={(e) => setFToken(e.target.value)}
            />
          </Field>
          {tk && (
            <Notice tone="warn">
              替换后旧令牌立即停用。正在进行的建图会用新令牌重试。
            </Notice>
          )}
        </div>
      </Modal>

      <Modal
        open={instOpen}
        onClose={() => setInstOpen(false)}
        title="修改 GitLab 实例地址"
        size="sm"
        footer={
          <>
            <span className="grow" />
            <Button onClick={() => setInstOpen(false)}>取消</Button>
            <Button variant="primary" disabled={busy} onClick={() => void handleSaveInstance()}>
              保存
            </Button>
          </>
        }
      >
        <Field label="GitLab 实例地址" hint="只允许 https:// 地址。">
          <Input
            className="mono"
            placeholder="https://git.rj.example"
            value={fOnlyInstUrl}
            onChange={(e) => setFOnlyInstUrl(e.target.value)}
          />
        </Field>
      </Modal>

      <Modal
        open={prodOpen}
        onClose={() => setProdOpen(false)}
        title="添加产品源码 group"
        size="sm"
        footer={
          <>
            <span className="grow" />
            <Button onClick={() => setProdOpen(false)}>取消</Button>
            <Button variant="primary" disabled={busy} onClick={() => void handleAddProductGroup()}>
              添加
            </Button>
          </>
        }
      >
        <div className="col" style={{ gap: 12 }}>
          <Field label="名称">
            <Input
              placeholder="例如 产品核心平台"
              value={fProdName}
              onChange={(e) => setFProdName(e.target.value)}
            />
          </Field>
          <Field
            label="group 路径"
            hint="保存时校验服务令牌能否读到；添加后可供建图流水线使用。"
          >
            <Input
              className="mono"
              placeholder="product/core"
              value={fProdPath}
              onChange={(e) => setFProdPath(e.target.value)}
            />
          </Field>
        </div>
      </Modal>
    </>
  );
}
