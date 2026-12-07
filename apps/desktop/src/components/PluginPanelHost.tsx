import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useState, type CSSProperties } from "react";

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
  // P2: Render any URL-like text strictly as non-interactive code text, never <a> or clickable link.
  const parts = raw.split(URL_SPLIT_RE);
  return parts.map((part, idx) =>
    /^https?:\/\//i.test(part) ? (
      <code key={idx} className="url-code" title="非交互纯文本 URL（P2 禁止外跳）">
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
      setStatusNote("已完成声明式插件在线核验（P6）。");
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
      setStatusNote(`已以纯声明式只读沙箱加载本地插件：${view.name}@${view.version}`);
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
        className="info-box"
        style={buildSafeThemeVars(panel.theme)}
      >
        <div className="inline-row" style={{ marginTop: 0, justifyContent: "space-between" }}>
          <div>
            <strong>{panel.title}</strong>{" "}
            <code>
              {panel.extension_id}@{panel.version}
            </code>{" "}
            <span className="badge">{panel.placement}</span>
          </div>
          <div className="muted" style={{ fontSize: 12 }}>
            宿主 v{panel.compatibility.host_version} · 声明 v
            {panel.compatibility.declaration_format_version} · CLI：
            {panel.compatibility.cli_applicability} · 模型：
            {panel.compatibility.model_applicability}
            {!isLocal && panel.expires_in_seconds !== null
              ? ` · 失联剩余 ${panel.expires_in_seconds}s`
              : ""}
          </div>
        </div>
        <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
          {panel.isolation_note}
        </div>

        {!panel.active && (
          <div className="error-banner" style={{ marginTop: 8 }}>
            <div>
              <strong>已停止展示与数据供应：</strong>
              {panel.paused_reason ?? "未完成有效在线核验"}
            </div>
            {!isLocal && (
              <button
                type="button"
                className="btn-inline"
                style={{ marginTop: 6 }}
                disabled={busy}
                onClick={() => void handleVerifyOnline()}
              >
                立即联网核验恢复
              </button>
            )}
          </div>
        )}

        {panel.active && (
          <div style={{ marginTop: 8, display: "flex", flexDirection: "column", gap: 8 }}>
            {panel.sections.map((sec) => (
              <div key={sec.id} className="info-box" style={{ margin: 0 }}>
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
                  <span className="pill-tag">{sec.badge_label}</span>
                )}
                {sec.component_type === "key_value_list" && sec.items.length > 0 && (
                  <ul style={{ margin: "4px 0 0 18px" }}>
                    {sec.items.map((it, idx) => (
                      <li key={idx}>
                        <strong>{it.label}：</strong>
                        {renderNonInteractiveText(it.value)}
                      </li>
                    ))}
                  </ul>
                )}
                {sec.component_type === "data_table" && sec.data_view && (
                  <div>
                    {sec.data_view.notice && (
                      <div className="muted" style={{ fontSize: 12, marginBottom: 4 }}>
                        {sec.data_view.notice}
                      </div>
                    )}
                    <div style={{ overflowX: "auto" }}>
                      <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
                        <thead>
                          <tr>
                            {sec.data_view.columns.map((col, idx) => (
                              <th
                                key={idx}
                                style={{ textAlign: "left", padding: "4px 6px", borderBottom: "1px solid #cbd5e1" }}
                              >
                                {col}
                              </th>
                            ))}
                          </tr>
                        </thead>
                        <tbody>
                          {sec.data_view.rows.map((row, rIdx) => (
                            <tr key={rIdx}>
                              {row.map((cell, cIdx) => (
                                <td
                                  key={cIdx}
                                  style={{ padding: "4px 6px", borderBottom: "1px solid #e2e8f0" }}
                                >
                                  {renderNonInteractiveText(cell)}
                                </td>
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
                        borderRadius: 4,
                      }}
                    />
                  )}
              </div>
            ))}

            {panel.markdown_docs.map((doc) => (
              <div key={doc.id} className="info-box" style={{ margin: 0 }}>
                <div style={{ fontWeight: 600 }}>{doc.title}（仅供阅读说明）</div>
                <div style={{ whiteSpace: "pre-wrap", marginTop: 4 }}>
                  {renderNonInteractiveText(doc.content)}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="panel-body">
      <div className="inline-row" style={{ marginTop: 0, justifyContent: "space-between" }}>
        <h3>已启用纯声明式插件面板（05 §2 P1–P8）</h3>
        <div className="inline-row" style={{ marginTop: 0 }}>
          <button
            type="button"
            className="btn-inline"
            disabled={busy}
            onClick={() => void loadPanels()}
          >
            刷新面板
          </button>
          <button
            type="button"
            className="primary-btn"
            disabled={busy}
            onClick={() => void handleVerifyOnline()}
          >
            联网核验插件授权
          </button>
        </div>
      </div>

      {statusNote && <div className="info-box">{statusNote}</div>}

      {panels.length === 0 ? (
        <p className="muted">
          当前项目暂无已启用的声明式插件；请先在扩展市场安装并启用声明式插件，或在下方加载本地声明式插件目录。
        </p>
      ) : (
        panels.map((p) => renderPanelCard(p, false))
      )}

      <div className="info-box" style={{ marginTop: 12 }}>
        <strong>本地声明式插件安全预览（P1 / P7，无子进程、不进入 CLI 或模型）</strong>
        <div className="inline-row">
          <input
            type="text"
            placeholder="输入包含 manifest.json 的本地声明式插件目录"
            value={localDir}
            onChange={(e) => setLocalDir(e.target.value)}
            disabled={busy}
          />
          <button
            type="button"
            className="btn-inline"
            disabled={busy || !localDir.trim()}
            onClick={() => void handleLoadLocalPlugin()}
          >
            按白名单 Schema 加载预览
          </button>
        </div>
        {localPreview && (
          <div style={{ marginTop: 8 }}>{renderPanelCard(localPreview, true)}</div>
        )}
      </div>
    </div>
  );
}
