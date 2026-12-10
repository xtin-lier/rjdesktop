import { useState } from "react";
import type { RuntimeSelfCheckReport } from "../types/shell";
import { abbreviatePath, formatComponentName } from "../utils/formatters";
import { Button, Icon, Notice, Pill, Spinner } from "./ui";

export function RuntimeDiagnostics({
  report,
  busy,
  selfCheckBusy,
  onRunSelfCheck,
  defaultExpanded = false,
}: {
  report: RuntimeSelfCheckReport | null;
  busy: boolean;
  selfCheckBusy: boolean;
  onRunSelfCheck: () => void;
  defaultExpanded?: boolean;
}) {
  const [expanded, setExpanded] = useState(defaultExpanded);
  const [copied, setCopied] = useState(false);

  if (!report) return null;

  const isChecking = report.check_state === "checking";
  const gitComp = report.components.find((c) => c.component_id === "git");
  const chromiumComp = report.components.find((c) => c.component_id === "chromium");

  const statusTone = isChecking ? "info" : report.overall_ok ? "ok" : "bad";
  const statusLabel = isChecking ? "检查中" : report.overall_ok ? "全部通过" : "存在异常";

  function handleCopyRoot() {
    if (!report?.runtime_root) return;
    void navigator.clipboard?.writeText(report.runtime_root).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    });
  }

  return (
    <div className="col" style={{ gap: 10 }}>
      <div className="row" style={{ flexWrap: "wrap", gap: 8 }}>
        <Pill tone={statusTone} dot pulse={isChecking}>
          {statusLabel}
        </Pill>
        <span className="small muted grow">{report.summary}</span>
        <Button
          size="sm"
          onClick={onRunSelfCheck}
          disabled={busy || selfCheckBusy || isChecking}
          loading={selfCheckBusy || isChecking}
        >
          {!selfCheckBusy && !isChecking && <Icon name="refresh" size="sm" />}
          {selfCheckBusy || isChecking ? "检查中…" : "重新自检"}
        </Button>
      </div>

      {isChecking && (
        <Notice tone="info">
          <div className="row" style={{ gap: 8 }}>
            <Spinner />
            <span>正在后台校验随包运行时组件完整性，您可以先继续登录或使用应用。</span>
          </div>
        </Notice>
      )}

      {!isChecking && gitComp && (!gitComp.exists || !gitComp.sha256_verified) && (
        <Notice tone="bad">
          <div>
            <b>随包 Git 工具未通过校验</b>：{gitComp.detail}。受管代码检出与推送暂不可用。
          </div>
        </Notice>
      )}

      {!isChecking && chromiumComp && (!chromiumComp.exists || !chromiumComp.sha256_verified) && (
        <Notice tone="bad">
          <div>
            <b>内置受控浏览器未通过校验</b>：{chromiumComp.detail}。受控网页操作暂不可用。
          </div>
        </Notice>
      )}

      <button
        type="button"
        className={`diag-toggle ${expanded ? "open" : ""}`}
        onClick={() => setExpanded((v) => !v)}
        aria-expanded={expanded}
      >
        <Icon name="chev" size="sm" className="chev" />
        <span className="small" style={{ fontWeight: 500 }}>
          {expanded ? "收起诊断详情" : "展开诊断详情"}
        </span>
        <span className="grow" />
        <span className="micro faint">
          {report.components.length} 项随包组件 · {report.target}
        </span>
      </button>

      {expanded && (
        <div className="card">
          <div className="card-b col" style={{ gap: 10 }}>
            <div className="row" style={{ flexWrap: "wrap" }}>
              <span className="small muted">清单版本</span>
              <span className="mono small">{report.manifest_version}</span>
              <span className="grow" />
              <span className="small muted">运行目录</span>
              <span
                className="mono small"
                title={report.runtime_root ?? "未随包配置"}
              >
                {abbreviatePath(report.runtime_root)}
              </span>
              {report.runtime_root && (
                <Button size="sm" variant="ghost" onClick={handleCopyRoot}>
                  <Icon name="copy" size="sm" />
                  {copied ? "已复制" : "复制路径"}
                </Button>
              )}
            </div>

            <table className="tbl">
              <thead>
                <tr>
                  <th>组件</th>
                  <th>版本</th>
                  <th>许可证</th>
                  <th style={{ textAlign: "right" }}>状态</th>
                </tr>
              </thead>
              <tbody>
                {report.components.map((c) => {
                  const ok = c.exists && c.sha256_verified;
                  return (
                    <tr key={c.component_id}>
                      <td>{formatComponentName(c.component_id, c.display_name)}</td>
                      <td className="mono faint">{c.version}</td>
                      <td className="faint">{c.license}</td>
                      <td style={{ textAlign: "right" }}>
                        <Pill tone={ok ? "ok" : "bad"}>
                          {ok ? "已校验" : c.detail || "未通过"}
                        </Pill>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
