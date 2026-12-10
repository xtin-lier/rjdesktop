import { Fragment, useMemo, useState } from "react";
import type { UsageSummaryData } from "../types";
import { formatAdminError, formatTokenCount } from "../utils/formatters";
import { Button, Icon, Pill, Section, Select } from "./ui";

interface UsageTabProps {
  usage: UsageSummaryData | null;
  projects: Array<{ project_id: string; name: string }>;
  selectedProjectFilter: string;
  onChangeProjectFilter: (pid: string) => void;
  accessToken: string;
  isAdmin: boolean;
  onError: (msg: string) => void;
  onNotice: (msg: string) => void;
}

type SortKey = "today_tokens" | "week_tokens" | "month_tokens" | "total_tokens";

export function UsageTab({
  usage,
  projects,
  selectedProjectFilter,
  onChangeProjectFilter,
  accessToken,
  isAdmin,
  onError,
  onNotice,
}: UsageTabProps) {
  const [sortBy, setSortBy] = useState<SortKey>("month_tokens");
  const [openAccountId, setOpenAccountId] = useState<string | null>(null);

  const sortedRows = useMemo(() => {
    const rows = [...(usage?.users || [])];
    rows.sort((a, b) => b[sortBy] - a[sortBy]);
    return rows;
  }, [usage, sortBy]);

  const maxMonth = useMemo(
    () => Math.max(1, ...sortedRows.map((r) => r.month_tokens)),
    [sortedRows]
  );

  async function handleExportCsv() {
    try {
      const qs =
        selectedProjectFilter && selectedProjectFilter !== "all"
          ? `?project_id=${encodeURIComponent(selectedProjectFilter)}`
          : "";
      const basePath = isAdmin
        ? "/admin/v1/usage/export.csv"
        : "/desktop/v1/usage/me/export.csv";
      const resp = await fetch(`${basePath}${qs}`, {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      if (!resp.ok) {
        let detail = `HTTP ${resp.status}`;
        try {
          const j = (await resp.json()) as { detail?: string };
          if (j.detail) detail = j.detail;
        } catch {
          // ignore
        }
        throw new Error(formatAdminError(detail));
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = isAdmin ? "rjdesktop-usage.csv" : "rjdesktop-usage-me.csv";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      onNotice("已导出 CSV");
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }

  const statCols: Array<[SortKey, string]> = [
    ["today_tokens", "今日"],
    ["week_tokens", "本周"],
    ["month_tokens", "本月"],
    ["total_tokens", "合计"],
  ];

  const totals = usage?.totals || {
    today_tokens: 0,
    week_tokens: 0,
    month_tokens: 0,
    total_tokens: 0,
  };

  return (
    <>
      <div className="page-h">
        <div className="grow">
          <h1>用量统计</h1>
          <p>
            按用户统计模型调用的 token 数（输入 +
            输出）。数据来自云端网关的调用记录，只有数量，不含提示词和回复内容。
          </p>
        </div>
        <Button onClick={() => void handleExportCsv()}>
          <Icon name="download" size="sm" />
          导出 CSV
        </Button>
      </div>

      <div className="row" style={{ marginBottom: 12, flexWrap: "wrap" }}>
        <span className="small faint">项目</span>
        <Select
          style={{ width: 220, height: 28 }}
          aria-label="按项目筛选用量"
          value={selectedProjectFilter}
          onChange={(e) => {
            setOpenAccountId(null);
            onChangeProjectFilter(e.target.value);
          }}
        >
          <option value="all">全部项目</option>
          {projects.map((p) => (
            <option key={p.project_id} value={p.project_id}>
              {p.name}
            </option>
          ))}
        </Select>
        <span className="grow" />
        <span className="faint small">按北京时间统计；周从周一开始</span>
      </div>

      <div className="stat-row">
        {statCols.map(([key, label]) => (
          <div key={key} className="stat">
            <div className="faint small">{label}</div>
            <div className="stat-n">{formatTokenCount(totals[key])}</div>
            <div className="faint small">tokens</div>
          </div>
        ))}
      </div>

      <Section title="按用户汇总">
        <div style={{ overflowX: "auto" }}>
          <table className="tbl">
            <thead>
              <tr>
                <th>用户</th>
                {statCols.map(([key, label]) => (
                  <th
                    key={key}
                    style={{ textAlign: "right", cursor: "pointer" }}
                    onClick={() => setSortBy(key)}
                  >
                    {label}
                    {sortBy === key ? " ↓" : ""}
                  </th>
                ))}
                <th style={{ width: 140 }}>本月占比</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {sortedRows.length === 0 && (
                <tr>
                  <td colSpan={7} className="faint">
                    暂无调用统计记录
                  </td>
                </tr>
              )}
              {sortedRows.map((r) => {
                const isOpen = openAccountId === r.account_id;
                return (
                  <Fragment key={r.account_id}>
                    <tr
                      className={isOpen ? "sel" : ""}
                      style={{ cursor: "pointer" }}
                      onClick={() =>
                        setOpenAccountId(isOpen ? null : r.account_id)
                      }
                    >
                      <td>
                        <strong>{r.display_name}</strong>
                        {r.status === "disabled" && (
                          <>
                            {" "}
                            <Pill tone="bad">已失效</Pill>
                          </>
                        )}
                        <div className="faint mono small">{r.employee_no}</div>
                      </td>
                      <td className="mono" style={{ textAlign: "right" }}>
                        {formatTokenCount(r.today_tokens)}
                      </td>
                      <td className="mono" style={{ textAlign: "right" }}>
                        {formatTokenCount(r.week_tokens)}
                      </td>
                      <td className="mono" style={{ textAlign: "right" }}>
                        {formatTokenCount(r.month_tokens)}
                      </td>
                      <td className="mono" style={{ textAlign: "right" }}>
                        {formatTokenCount(r.total_tokens)}
                      </td>
                      <td>
                        <div
                          style={{
                            height: 6,
                            borderRadius: 3,
                            background: "var(--hover)",
                            overflow: "hidden",
                          }}
                        >
                          <div
                            style={{
                              width: `${(r.month_tokens / maxMonth) * 100}%`,
                              height: "100%",
                              background: "var(--accent)",
                            }}
                          />
                        </div>
                      </td>
                      <td style={{ textAlign: "right" }}>
                        <Icon name="chev" size="sm" />
                      </td>
                    </tr>
                    {isOpen && (
                      <tr>
                        <td colSpan={7} style={{ background: "var(--surface-2)" }}>
                          {r.month_by_model.length === 0 &&
                          r.month_by_project.length === 0 ? (
                            <div className="faint small">本月没有调用记录。</div>
                          ) : (
                            <div className="cols2">
                              <div>
                                <div className="small faint" style={{ marginBottom: 6 }}>
                                  本月 · 按模型
                                </div>
                                <table className="tbl">
                                  <thead>
                                    <tr>
                                      <th>模型</th>
                                      <th style={{ textAlign: "right" }}>输入</th>
                                      <th style={{ textAlign: "right" }}>输出</th>
                                    </tr>
                                  </thead>
                                  <tbody>
                                    {r.month_by_model.map((bm) => (
                                      <tr key={`${bm.model_id}-${bm.provider_name}`}>
                                        <td className="mono small">
                                          {bm.model_id}
                                          <div
                                            className="faint"
                                            style={{ fontFamily: "var(--font)" }}
                                          >
                                            {bm.provider_name}
                                          </div>
                                        </td>
                                        <td className="mono" style={{ textAlign: "right" }}>
                                          {formatTokenCount(bm.input_tokens)}
                                        </td>
                                        <td className="mono" style={{ textAlign: "right" }}>
                                          {formatTokenCount(bm.output_tokens)}
                                        </td>
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                              </div>
                              <div>
                                <div className="small faint" style={{ marginBottom: 6 }}>
                                  本月 · 按项目
                                </div>
                                <table className="tbl">
                                  <tbody>
                                    {r.month_by_project.map((bp) => (
                                      <tr key={bp.project_id}>
                                        <td>{bp.project_name}</td>
                                        <td className="mono" style={{ textAlign: "right" }}>
                                          {formatTokenCount(bp.total_tokens)}
                                        </td>
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                                <div className="faint small" style={{ marginTop: 8 }}>
                                  本月运行 {r.month_runs} 次
                                </div>
                              </div>
                            </div>
                          )}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
        <div className="faint small" style={{ marginTop: 8 }}>
          点表头切换排序，点一行查看该用户本月按模型和项目的明细。已失效用户的历史用量保留。
        </div>
      </Section>
    </>
  );
}
