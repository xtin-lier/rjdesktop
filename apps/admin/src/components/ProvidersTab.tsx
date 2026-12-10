import { useState } from "react";
import type { ApiFetcher, ModelItem, ProviderItem } from "../types";
import {
  formatRelativeTime,
  keyStatusDisplay,
  PROTOCOL_MODE_LABELS,
} from "../utils/formatters";
import {
  Button,
  Field,
  Icon,
  Input,
  Modal,
  Notice,
  Pill,
  Section,
  SegmentedControl,
  Select,
  Switch,
  Tag,
} from "./ui";

interface ProvidersTabProps {
  apiFetch: ApiFetcher;
  providers: ProviderItem[];
  models: ModelItem[];
  busy: boolean;
  setBusy: (b: boolean) => void;
  setErrorMsg: (msg: string | null) => void;
  setNoticeMsg: (msg: string | null) => void;
  onRefresh: () => Promise<void>;
}

export function ProvidersTab({
  apiFetch,
  providers,
  models,
  busy,
  setBusy,
  setErrorMsg,
  setNoticeMsg,
  onRefresh,
}: ProvidersTabProps) {
  const [provModalOpen, setProvModalOpen] = useState(false);
  const [editingProv, setEditingProv] = useState<ProviderItem | null>(null);
  const [fName, setFName] = useState("");
  const [fProto, setFProto] = useState<"openai" | "anthropic" | "both">("openai");
  const [fOaiBase, setFOaiBase] = useState("");
  const [fAnthBase, setFAnthBase] = useState("");
  const [fValModel, setFValModel] = useState("");

  const [keyModalProv, setKeyModalProv] = useState<ProviderItem | null>(null);
  const [fKeyLabel, setFKeyLabel] = useState("");
  const [fKeySecret, setFKeySecret] = useState("");

  const [addingModelProvId, setAddingModelProvId] = useState<string | null>(null);
  const [manualModelDrafts, setManualModelDrafts] = useState<Record<string, string>>({});

  function openAddProvider() {
    setEditingProv(null);
    setFName("");
    setFProto("openai");
    setFOaiBase("");
    setFAnthBase("");
    setFValModel("");
    setProvModalOpen(true);
  }

  function openEditProvider(p: ProviderItem) {
    setEditingProv(p);
    setFName(p.name);
    setFProto(p.protocol_mode || "both");
    setFOaiBase(p.openai_base_url);
    setFAnthBase(p.anthropic_base_url);
    setFValModel(p.validation_model || "");
    setProvModalOpen(true);
  }

  async function handleSaveProvider() {
    const name = fName.trim();
    const oai = fOaiBase.trim();
    const anth = fAnthBase.trim();
    const valModel = fValModel.trim();
    if (!name || (!oai && !anth)) {
      setErrorMsg("请填写供应商名称和 https API 地址");
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      if (editingProv) {
        const res = await apiFetch<{ notice?: string | null }>(
          `/admin/v1/providers/${encodeURIComponent(editingProv.provider_id)}`,
          {
            method: "PUT",
            body: JSON.stringify({
              name,
              protocol_mode: fProto,
              openai_base_url: oai || anth,
              anthropic_base_url: anth || oai,
              validation_model: valModel || null,
            }),
          }
        );
        setNoticeMsg(res.notice || "已保存，之后的调用使用新地址");
      } else {
        await apiFetch("/admin/v1/providers", {
          method: "POST",
          body: JSON.stringify({
            name,
            protocol_mode: fProto,
            openai_base_url: oai || anth,
            anthropic_base_url: anth || oai,
            validation_model: valModel || null,
            key_strategy: "rr",
          }),
        });
        setNoticeMsg("已新增供应商，请添加 API Key");
      }
      setProvModalOpen(false);
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleAddKey() {
    if (!keyModalProv) return;
    const rawKey = fKeySecret.trim();
    if (!rawKey) {
      setErrorMsg("请填写 API Key");
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const res = await apiFetch<{ notice?: string | null }>(
        `/admin/v1/providers/${encodeURIComponent(keyModalProv.provider_id)}/keys`,
        {
          method: "POST",
          body: JSON.stringify({
            label: fKeyLabel.trim() || undefined,
            api_key: rawKey,
          }),
        }
      );
      setFKeyLabel("");
      setFKeySecret("");
      setKeyModalProv(null);
      setNoticeMsg(res.notice || "校验通过，API Key 已加密保存（仅显示末 4 位）");
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleKey(p: ProviderItem, keyId: string, currentEnabled: boolean) {
    setBusy(true);
    setErrorMsg(null);
    try {
      await apiFetch(
        `/admin/v1/providers/${encodeURIComponent(p.provider_id)}/keys/${encodeURIComponent(keyId)}`,
        {
          method: "PUT",
          body: JSON.stringify({ enabled: !currentEnabled }),
        }
      );
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteKey(p: ProviderItem, keyId: string) {
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await apiFetch(
        `/admin/v1/providers/${encodeURIComponent(p.provider_id)}/keys/${encodeURIComponent(keyId)}`,
        { method: "DELETE" }
      );
      setNoticeMsg("已删除，这个 Key 不会再被使用");
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleChangeStrategy(p: ProviderItem, strategy: "rr" | "primary") {
    if (p.key_strategy === strategy) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      await apiFetch(`/admin/v1/providers/${encodeURIComponent(p.provider_id)}`, {
        method: "PUT",
        body: JSON.stringify({ key_strategy: strategy }),
      });
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSyncModels(p: ProviderItem) {
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const res = await apiFetch<{
        skipped?: boolean;
        message?: string;
        discovered_count: number;
        added_models: string[];
      }>(
        `/admin/v1/providers/${encodeURIComponent(p.provider_id)}/sync-models`,
        { method: "POST" }
      );
      if (res.skipped) {
        setNoticeMsg(res.message || "该供应商不提供模型列表接口，请手动维护");
      } else {
        setNoticeMsg(
          res.added_models.length > 0
            ? `发现 ${res.added_models.length} 个新模型，已加入模型目录，可在“模式与角色配置”中选择`
            : `已同步 ${res.discovered_count} 个模型，模型列表没有新增变化`
        );
      }
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleAddManualModel(p: ProviderItem) {
    const mid = (manualModelDrafts[p.provider_id] || "").trim();
    if (!mid) {
      setErrorMsg("请填写模型 ID");
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await apiFetch(`/admin/v1/providers/${encodeURIComponent(p.provider_id)}/models`, {
        method: "POST",
        body: JSON.stringify({ model_id: mid, upstream_model: mid }),
      });
      setManualModelDrafts((prev) => ({ ...prev, [p.provider_id]: "" }));
      setAddingModelProvId(null);
      setNoticeMsg(`已手动添加模型「${mid}」（来源：手动维护，Codex 标为“协议待实测”）`);
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteManualModel(p: ProviderItem, modelId: string) {
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await apiFetch(
        `/admin/v1/providers/${encodeURIComponent(p.provider_id)}/models/${encodeURIComponent(modelId)}`,
        { method: "DELETE" }
      );
      setNoticeMsg(`已移除模型「${modelId}」`);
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
          <h1>供应商与密钥</h1>
          <p>
            维护模型供应商的 API 地址和 API Key。一家供应商可以有多个 Key；模型列表按 Key
            从供应商接口自动同步。
          </p>
        </div>
        <Button variant="primary" disabled={busy} onClick={openAddProvider}>
          <Icon name="plus" size="sm" />
          新增供应商
        </Button>
      </div>

      <Notice tone="info" icon="lock">
        API Key 加密保存在云端，保存后只显示末 4
        位，任何页面和接口都不会再返回原文，也不会下发到桌面端。修改地址或 Key
        只影响之后的调用；运行中的任务在下一次调用时按新配置执行或暂停。
      </Notice>

      {providers.map((p) => {
        const provModels = models.filter((m) => m.provider_id === p.provider_id);
        const canSync = p.api_key_configured || p.models_endpoint_supported === false;
        const manualMode = p.models_endpoint_supported === false;
        const showAddModelInput = manualMode || addingModelProvId === p.provider_id;
        return (
          <Section
            key={p.provider_id}
            title={
              <>
                {p.name}{" "}
                <span className="faint" style={{ fontWeight: 400 }}>
                  · {PROTOCOL_MODE_LABELS[p.protocol_mode] || p.protocol_mode}
                </span>
              </>
            }
            description={
              <span className="mono small">
                {p.openai_base_url}
                {p.validation_model ? ` · 校验模型：${p.validation_model}` : ""}
              </span>
            }
            actions={
              <div className="row" style={{ gap: 6 }}>
                <Button size="sm" disabled={busy} onClick={() => openEditProvider(p)}>
                  编辑
                </Button>
                <Button
                  size="sm"
                  disabled={busy}
                  onClick={() => {
                    setFKeyLabel("");
                    setFKeySecret("");
                    setKeyModalProv(p);
                  }}
                >
                  <Icon name="plus" size="sm" />
                  添加 API Key
                </Button>
              </div>
            }
          >
            {p.keys.length > 0 ? (
              <div style={{ overflowX: "auto" }}>
                <table className="tbl">
                  <thead>
                    <tr>
                      <th>名称</th>
                      <th>API Key</th>
                      <th>状态</th>
                      <th>最近使用</th>
                      <th>启用</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {p.keys.map((k) => {
                      const ks = keyStatusDisplay(k.status);
                      return (
                        <tr key={k.key_id}>
                          <td>{k.label}</td>
                          <td className="mono">•••• {k.last4}</td>
                          <td>
                            <Pill tone={ks.tone}>{ks.label}</Pill>
                          </td>
                          <td className="small faint">
                            {k.last_used_at ? formatRelativeTime(k.last_used_at) : "—"}
                          </td>
                          <td>
                            <Switch
                              checked={k.enabled}
                              disabled={busy}
                              label={`启用或停用 ${k.label}`}
                              onToggle={() => void handleToggleKey(p, k.key_id, k.enabled)}
                            />
                          </td>
                          <td style={{ textAlign: "right" }}>
                            <Button
                              size="sm"
                              variant="ghost"
                              disabled={busy}
                              onClick={() => void handleDeleteKey(p, k.key_id)}
                            >
                              删除
                            </Button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <Notice tone={p.api_key_configured ? "info" : "warn"}>
                {p.api_key_configured
                  ? "当前通过服务端环境变量配置了密钥；也可在此添加多个界面托管 API Key。"
                  : "还没有 API Key，无法调用，也无法同步模型列表。"}
              </Notice>
            )}

            {p.keys.length > 1 && (
              <div className="row" style={{ marginTop: 10, flexWrap: "wrap" }}>
                <span className="small faint">多个 Key 的使用方式</span>
                <SegmentedControl
                  value={p.key_strategy}
                  onChange={(val) => void handleChangeStrategy(p, val)}
                  options={[
                    { value: "rr", label: "轮流使用" },
                    { value: "primary", label: "主备切换" },
                  ]}
                />
                <span className="faint small">额度用尽或校验失败的 Key 自动跳过</span>
              </div>
            )}

            <div className="sep" />

            <div className="row" style={{ marginBottom: 8, flexWrap: "wrap", gap: 8 }}>
              <span className="small" style={{ fontWeight: 600 }}>
                模型列表
              </span>
              {manualMode && <Pill tone="warn">需手动维护</Pill>}
              <span className="faint small grow">
                {manualMode
                  ? "该供应商不提供模型列表接口，请手动维护（每日同步跳过）"
                  : p.last_synced_at
                    ? `从供应商接口同步 · 上次 ${formatRelativeTime(p.last_synced_at)} · 每天自动同步`
                    : "尚未同步（每天自动同步）"}
              </span>
              {!manualMode && addingModelProvId !== p.provider_id && (
                <Button
                  size="sm"
                  disabled={busy}
                  onClick={() => setAddingModelProvId(p.provider_id)}
                >
                  <Icon name="plus" size="sm" />
                  手动添加
                </Button>
              )}
              <Button
                size="sm"
                disabled={busy || !canSync}
                onClick={() => void handleSyncModels(p)}
              >
                <Icon name="refresh" size="sm" />
                立即同步
              </Button>
            </div>
            <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
              {provModels.length > 0 ? (
                provModels.map((m) => (
                  <Tag key={m.model_id}>
                    <span>{m.model_id}</span>
                    {m.is_new && (
                      <b style={{ color: "var(--accent)", marginLeft: 4 }}>新</b>
                    )}
                    <button
                      type="button"
                      className="btn ghost sm"
                      disabled={busy}
                      title={`移除模型 ${m.model_id}`}
                      aria-label={`移除模型 ${m.model_id}`}
                      style={{
                        padding: "0 4px",
                        minHeight: 0,
                        height: 18,
                        lineHeight: 1,
                        marginLeft: 4,
                      }}
                      onClick={() => void handleDeleteManualModel(p, m.model_id)}
                    >
                      ×
                    </button>
                  </Tag>
                ))
              ) : (
                <span className="faint small">暂无</span>
              )}
            </div>
            {showAddModelInput && (
              <div className="row" style={{ marginTop: 10, gap: 8, flexWrap: "wrap" }}>
                <Input
                  style={{ maxWidth: 260 }}
                  placeholder="输入模型 ID，如 ark-code-latest"
                  value={manualModelDrafts[p.provider_id] || ""}
                  onChange={(e) =>
                    setManualModelDrafts((prev) => ({
                      ...prev,
                      [p.provider_id]: e.target.value,
                    }))
                  }
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      void handleAddManualModel(p);
                    }
                  }}
                />
                <Button
                  size="sm"
                  variant="primary"
                  disabled={busy}
                  onClick={() => void handleAddManualModel(p)}
                >
                  添加模型
                </Button>
                {!manualMode && (
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={busy}
                    onClick={() => setAddingModelProvId(null)}
                  >
                    收起
                  </Button>
                )}
              </div>
            )}
          </Section>
        );
      })}

      <Modal
        open={provModalOpen}
        onClose={() => setProvModalOpen(false)}
        title={editingProv ? `编辑供应商 · ${editingProv.name}` : "新增供应商"}
        size="sm"
        footer={
          <>
            <span className="grow" />
            <Button onClick={() => setProvModalOpen(false)}>取消</Button>
            <Button variant="primary" disabled={busy} onClick={() => void handleSaveProvider()}>
              保存
            </Button>
          </>
        }
      >
        <div className="col" style={{ gap: 12 }}>
          <Field label="名称">
            <Input
              placeholder="例如 智谱开放平台"
              value={fName}
              onChange={(e) => setFName(e.target.value)}
            />
          </Field>
          <Field label="接口协议">
            <Select
              value={fProto}
              onChange={(e) => setFProto(e.target.value as "openai" | "anthropic" | "both")}
            >
              <option value="openai">OpenAI 兼容</option>
              <option value="anthropic">Anthropic 兼容</option>
              <option value="both">两者都支持</option>
            </Select>
          </Field>
          <Field
            label="API 地址（OpenAI 兼容）"
            hint="只允许 https，地址会经过云端的出网校验；模型列表从该地址的模型列表接口读取。"
          >
            <Input
              className="mono"
              placeholder="https://.../v1"
              value={fOaiBase}
              onChange={(e) => setFOaiBase(e.target.value)}
            />
          </Field>
          {(fProto === "anthropic" || fProto === "both") && (
            <Field label="Anthropic 兼容地址（可选）">
              <Input
                className="mono"
                placeholder="留空则复用上方地址"
                value={fAnthBase}
                onChange={(e) => setFAnthBase(e.target.value)}
              />
            </Field>
          )}
          <Field
            label="校验模型（可选）"
            hint="当供应商不提供 /models 接口时，用于发一次 max_tokens=1 的最小对话请求校验 Key。"
          >
            <Input
              className="mono"
              placeholder="例如 ark-code-latest"
              value={fValModel}
              onChange={(e) => setFValModel(e.target.value)}
            />
          </Field>
          {!editingProv && (
            <div className="faint small">创建后在供应商卡片中添加 API Key，再同步模型列表。</div>
          )}
        </div>
      </Modal>

      <Modal
        open={Boolean(keyModalProv)}
        onClose={() => {
          setFKeySecret("");
          setKeyModalProv(null);
        }}
        title={keyModalProv ? `添加 API Key · ${keyModalProv.name}` : "添加 API Key"}
        size="sm"
        footer={
          <>
            <span className="grow" />
            <Button
              onClick={() => {
                setFKeySecret("");
                setKeyModalProv(null);
              }}
            >
              取消
            </Button>
            <Button variant="primary" disabled={busy} onClick={() => void handleAddKey()}>
              校验并保存
            </Button>
          </>
        }
      >
        <div className="col" style={{ gap: 12 }}>
          <Field label="名称">
            <Input
              placeholder="例如 生产-主"
              value={fKeyLabel}
              onChange={(e) => setFKeyLabel(e.target.value)}
            />
          </Field>
          <Field
            label="API Key"
            hint="保存前会先调用 /models 接口校验；若供应商不支持该接口，则改用校验模型发一次对话请求。保存后只显示末 4 位，无法再查看原文。"
          >
            <Input
              type="password"
              autoComplete="off"
              placeholder="输入上游供应商 API Key"
              value={fKeySecret}
              onChange={(e) => setFKeySecret(e.target.value)}
            />
          </Field>
        </div>
      </Modal>
    </>
  );
}
