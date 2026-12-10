import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useState, type CSSProperties } from "react";
import {
  Button,
  Icon,
  Input,
  Notice,
  Pill,
  Section,
  Tag,
} from "./ui";

export interface PluginThemeTokens {
  accent_color: string | null;
  badge_color: string | null;
  surface_tone: string | null;
  density: string | null;
}

export interface PluginKeyValueItem {
  label: string;
  value: string;
}

export interface PluginDataViewTable {
  view_id: string;
  columns: string[];
  rows: string[][];
  notice: string | null;
}

export interface PluginStaticImageAsset {
  asset_id: string;
  media_type: string;
  data_url: string;
}

export interface PluginRenderSection {
  id: string;
  component_type: string;
  title: string | null;
  text: string | null;
  level: number | null;
  badge_label: string | null;
  badge_tone: string | null;
  items: PluginKeyValueItem[];
  columns: string[];
  data_view: PluginDataViewTable | null;
  image: PluginStaticImageAsset | null;
  alt: string | null;
  max_width_px: number | null;
}

export interface PluginMarkdownDocView {
  id: string;
  title: string;
  content: string;
}

export interface PluginCompatibilityView {
  compatible: boolean;
  host_version: string;
  declaration_format_version: string;
  platform_ok: boolean;
  cli_ok: boolean;
  cli_applicability: string;
  model_ok: boolean;
  model_applicability: string;
  component_ok: boolean;
  reasons: string[];
}

export interface DeclarativePluginPanelView {
  extension_id: string;
  extension_version_id: string;
  name: string;
  version: string;
  origin: string;
  title: string;
  placement: string;
  active: boolean;
  paused_reason: string | null;
  last_verified_at: string | null;
  expires_in_seconds: number | null;
  isolation_note: string;
  compatibility: PluginCompatibilityView;
  theme: PluginThemeTokens | null;
  sections: PluginRenderSection[];
  markdown_docs: PluginMarkdownDocView[];
}

const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;
const URL_SPLIT_RE = /(https?:\/\/[^\s"'<>`)\]]+)/gi;
const SAFE_DATA_IMG_RE = /^data:image\/(?:png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/;

function renderNonInteractiveText(raw: string) {
  // Render URL-like text strictly as non-interactive code text, never <a> or clickable link.
  const parts = raw.split(URL_SPLIT_RE);
  return parts.map((part, idx) =>
    /^https?:\/\//i.test(part) ? (
      <code key={idx} className="mono" title="非交互纯文本链接">
        {part}
      </code>
    ) : (
      <span key={idx}>{part}</span>
    ),
  );
}

function buildSafeThemeVars(theme: PluginThemeTokens | null): CSSProperties {
  const vars: Record<string, string> = {};
  if (theme?.accent_color && HEX_COLOR_RE.test(theme.accent_color)) {
    vars["--rj-plugin-accent"] = theme.accent_color;
    vars.borderLeft = `4px solid ${theme.accent_color}`;
  }
  if (theme?.badge_color && HEX_COLOR_RE.test(theme.badge_color)) {
    vars["--rj-plugin-badge"] = theme.badge_color;
  }
  return vars as CSSProperties;
}

export function PluginPanelHost({
  busy,
  setBusy,
  setErrorMsg,
}: {
  busy: boolean;
  setBusy: (b: boolean) => void;
  setErrorMsg: (msg: string | null) => void;
}) {
  const [panels, setPanels] = useState<DeclarativePluginPanelView[]>([]);
  const [localDir, setLocalDir] = useState("");
  const [localPreview, setLocalPreview] = useState<DeclarativePluginPanelView | null>(null);
  const [statusNote, setStatusNote] = useState<string | null>(null);

  const loadPanels = useCallback(async () => {
    try {
      const list = await invoke<DeclarativePluginPanelView[]>("list_active_plugin_panels");
      setPanels(list);
    } catch (err) {
      setErrorMsg(String(err));
    }
  }, [setErrorMsg]);

  useEffect(() => {
    void loadPanels();
  }, [loadPanels]);

  async function handleVerifyOnline() {
    setErrorMsg(null);
    setBusy(true);
    try {
      const updated = await invoke<DeclarativePluginPanelView[]>("verify_active_plugins_online");
      setPanels(updated);
      setStatusNote("已完成声明式插件在线核验。");
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleLoadLocalPlugin() {
    if (!localDir.trim()) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const view = await invoke<DeclarativePluginPanelView>("load_local_declarative_plugin", {
        sourceDir: localDir.trim(),
      });
      setLocalPreview(view);
      setStatusNote(`已加载声明式插件预览：${view.name} v${view.version}`);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  function renderPanelCard(panel: DeclarativePluginPanelView, isLocal: boolean) {
    return (
      <div
        key={`${panel.extension_id}-${isLocal ? "local" : "market"}`}
        className="section"
        style={buildSafeThemeVars(panel.theme)}
      >
        <div className="section-h">
          <div className="row" style={{ flexWrap: "wrap" }}>
            <h3 className="grow">{panel.title}</h3>
            <span className="mono faint small">v{panel.version}</span>
            <Tag>{panel.placement}</Tag>
            {!isLocal && panel.expires_in_seconds !== null && (
              <span className="faint small">有效剩余 {panel.expires_in_seconds}s</span>
            )}
          </div>
          <p>{panel.isolation_note}</p>
        </div>

        <div className="section-b col" style={{ gap: 10 }}>
          {!panel.active && (
            <Notice tone="bad">
              <div className="col" style={{ gap: 8 }}>
                <div>
                  <b>已停止展示与数据供应：</b>
                  {panel.paused_reason ?? "未完成有效在线核验"}
                </div>
                {!isLocal && (
                  <div>
                    <Button size="sm" disabled={busy} onClick={() => void handleVerifyOnline()}>
                      立即联网核验恢复
                    </Button>
                  </div>
                )}
              </div>
            </Notice>
          )}

          {panel.active && (
            <>
              {panel.sections.map((sec) => (
                <div
                  key={sec.id}
                  style={{
                    padding: "10px 12px",
                    border: "1px solid var(--line)",
                    borderRadius: "var(--r)",
                    background: "var(--surface-2)",
                  }}
                >
                  {sec.title && (
                    <div style={{ fontWeight: 600, marginBottom: 4 }}>{sec.title}</div>
                  )}
                  {sec.component_type === "heading" && sec.text && (
                    <div style={{ fontSize: sec.level === 1 ? 18 : 15, fontWeight: 600 }}>
                      {renderNonInteractiveText(sec.text)}
                    </div>
                  )}
                  {sec.component_type === "markdown_card" && sec.text && (
                    <div style={{ whiteSpace: "pre-wrap" }}>
                      {renderNonInteractiveText(sec.text)}
                    </div>
                  )}
                  {sec.component_type === "status_badge" && sec.badge_label && (
                    <Pill>{sec.badge_label}</Pill>
                  )}
                  {sec.component_type === "key_value_list" && sec.items.length > 0 && (
                    <ul className="list-plain">
                      {sec.items.map((it, idx) => (
                        <li key={idx}>
                          <b>{it.label}：</b>
                          {renderNonInteractiveText(it.value)}
                        </li>
                      ))}
                    </ul>
                  )}
                  {sec.component_type === "data_table" && sec.data_view && (
                    <div>
                      {sec.data_view.notice && (
                        <div className="faint small" style={{ marginBottom: 6 }}>
                          {sec.data_view.notice}
                        </div>
                      )}
                      <div style={{ overflowX: "auto" }}>
                        <table className="tbl">
                          <thead>
                            <tr>
                              {sec.data_view.columns.map((col, idx) => (
                                <th key={idx}>{col}</th>
                              ))}
                            </tr>
                          </thead>
                          <tbody>
                            {sec.data_view.rows.map((row, rIdx) => (
                              <tr key={rIdx}>
                                {row.map((cell, cIdx) => (
                                  <td key={cIdx}>{renderNonInteractiveText(cell)}</td>
                                ))}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                  {sec.component_type === "static_image" &&
                    sec.image &&
                    SAFE_DATA_IMG_RE.test(sec.image.data_url) && (
                      <img
                        src={sec.image.data_url}
                        alt={sec.alt ?? sec.image.asset_id}
                        style={{
                          maxWidth: sec.max_width_px ? `${sec.max_width_px}px` : "320px",
                          height: "auto",
                          borderRadius: 6,
                        }}
                      />
                    )}
                </div>
              ))}

              {panel.markdown_docs.map((doc) => (
                <div
                  key={doc.id}
                  style={{
                    padding: "10px 12px",
                    border: "1px solid var(--line)",
                    borderRadius: "var(--r)",
                    background: "var(--surface-2)",
                  }}
                >
                  <div style={{ fontWeight: 600 }}>{doc.title}（仅供阅读说明）</div>
                  <div style={{ whiteSpace: "pre-wrap", marginTop: 4 }}>
                    {renderNonInteractiveText(doc.content)}
                  </div>
                </div>
              ))}
            </>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="col" style={{ gap: 14 }}>
      <div className="row" style={{ flexWrap: "wrap" }}>
        <div className="grow">
          <div style={{ fontWeight: 600 }}>已启用声明式插件面板</div>
          <div className="faint small">
            纯声明式只读展示，不执行宿主机脚本或外部链接跳转。
          </div>
        </div>
        <Button size="sm" disabled={busy} onClick={() => void loadPanels()}>
          <Icon name="refresh" size="sm" />
          刷新
        </Button>
        <Button size="sm" variant="primary" disabled={busy} onClick={() => void handleVerifyOnline()}>
          联网核验授权
        </Button>
      </div>

      {statusNote && <Notice tone="ok">{statusNote}</Notice>}

      {panels.length === 0 ? (
        <Notice>
          当前项目暂无已启用的声明式插件；可先在「发现」中安装并启用插件，或在下方加载本地插件目录预览。
        </Notice>
      ) : (
        panels.map((p) => renderPanelCard(p, false))
      )}

      <Section
        title="本地声明式插件安全预览"
        description="按白名单 Schema 只读渲染，不启动子进程，也不进入引擎或模型上下文。"
      >
        <div className="col" style={{ gap: 10 }}>
          <div className="row">
            <Input
              placeholder="输入包含 manifest.json 的本地插件目录路径"
              value={localDir}
              disabled={busy}
              onChange={(e) => setLocalDir(e.target.value)}
            />
            <Button
              disabled={busy || !localDir.trim()}
              onClick={() => void handleLoadLocalPlugin()}
            >
              加载预览
            </Button>
          </div>
          {localPreview && renderPanelCard(localPreview, true)}
        </div>
      </Section>
    </div>
  );
}
