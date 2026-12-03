import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useMemo, useState } from "react";
import type { AuthorizedProjectSummary, LocalProjectSummary } from "./RoleWorkspace";

export type IndexStatus = "missing" | "building" | "ready" | "stale" | "failed";
export type EvidenceType =
  | "document"
  | "code_profile"
  | "table_schema"
  | "graph_relation"
  | "inferred_join"
  | "controlled_link";
export type GraphRelationKind =
  | "ddl_fk"
  | "orm_mapping"
  | "inferred_join"
  | "module_dep"
  | "code_call";

export interface KnowledgeSnapshotInfo {
  project_id: string;
  knowledge_snapshot_id: string;
  index_status: IndexStatus;
  stale_reason: string | null;
  commit: string | null;
  parser_version: string;
  indexed_at: string;
  coverage_note: string | null;
}

export interface KnowledgeSearchHit {
  evidence_id: string;
  project_id: string;
  knowledge_snapshot_id: string;
  evidence_type: EvidenceType;
  title: string;
  source: string;
  governance_summary: string;
  repo: string | null;
  commit: string | null;
  file_path: string | null;
  canonical_file_path: string | null;
  content_fingerprint: string | null;
  line_start: number | null;
  line_end: number | null;
  total_lines: number | null;
  parser_version: string;
  indexed_at: string;
  requires_snippet_capability: boolean;
}

export interface FileCoverageSummary {
  repo: string;
  canonical_file_path: string;
  content_fingerprint: string;
  covered_lines: number;
  total_lines: number;
  coverage_percent: number;
  inherited_from_path: string | null;
  suspended: boolean;
}

export interface SnippetQuotaSnapshot {
  single_max_lines: number;
  single_max_bytes: number;
  run_max_lines: number;
  run_max_bytes: number;
  daily_max_lines: number;
  daily_max_bytes: number;
  rolling_30d_max_percent: number;
  run_used_lines: number;
  run_used_bytes: number;
  daily_used_lines: number;
  daily_used_bytes: number;
  remaining_quota: number;
  suspended_reason: string | null;
  file_ledgers: FileCoverageSummary[];
}

export interface CachedControlledLink {
  attachment_id: string;
  project_id: string;
  task_id: string;
  run_id: string | null;
  original_url: string;
  final_url: string;
  status: number;
  content_type: string | null;
  body_sha256: string;
  byte_size: number;
  line_count: number;
  governance_summary: string;
  fetched_at: string;
}

export interface KnowledgeOverview {
  project_id: string;
  can_read_knowledge: boolean;
  can_read_snippets: boolean;
  snapshot: KnowledgeSnapshotInfo;
  hits: KnowledgeSearchHit[];
  quota: SnippetQuotaSnapshot;
  cached_links: CachedControlledLink[];
}

interface KnowledgeSearchResponse {
  snapshot: KnowledgeSnapshotInfo;
  hits: KnowledgeSearchHit[];
  quota_summary: SnippetQuotaSnapshot;
}

interface GraphNode {
  node_id: string;
  label: string;
  subtitle: string;
  kind: string;
  evidence_id: string | null;
  knowledge_snapshot_id: string | null;
  commit: string | null;
}

interface GraphEdge {
  edge_id: string;
  from_id: string;
  to_id: string;
  label: string;
  relation_kind: GraphRelationKind;
  is_verified_constraint: boolean;
  evidence_id: string | null;
  commit: string | null;
  disclaimer: string | null;
}

interface GraphQueryResponse {
  snapshot: KnowledgeSnapshotInfo;
  template_id: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
}

interface KnowledgeSnippetResponse {
  evidence_id: string;
  project_id: string;
  knowledge_snapshot_id: string;
  canonical_file_path: string;
  line_start: number;
  line_end: number;
  line_count: number;
  byte_count: number;
  content: string;
  purpose: string;
  accessed_via: string;
  remaining_quota: number;
  quota: SnippetQuotaSnapshot;
}

interface KnowledgeWorkspaceProps {
  activeProject: AuthorizedProjectSummary | null;
  localProject: LocalProjectSummary;
  busy: boolean;
  setBusy: (v: boolean) => void;
  setErrorMsg: (v: string | null) => void;
}

const EVIDENCE_LABELS: Record<EvidenceType, string> = {
  document: "文档",
  code_profile: "代码画像",
  table_schema: "表结构",
  graph_relation: "图谱关系",
  inferred_join: "推测关联",
  controlled_link: "受控链接",
};

const INDEX_BADGES: Record<IndexStatus, { text: string; cls: string }> = {
  ready: { text: "索引就绪", cls: "pill-ok" },
  stale: { text: "索引过期 · 保留上一完整版本", cls: "pill-warn" },
  building: { text: "索引构建中", cls: "pill-tag" },
  failed: { text: "索引失败 · 保留旧快照", cls: "pill-warn" },
  missing: { text: "未同步云端索引", cls: "pill-tag" },
};

const GRAPH_TEMPLATES = [
  { id: "table_relations", label: "表结构与外键关系" },
  { id: "module_dependencies", label: "代码模块依赖" },
  { id: "api_endpoints", label: "API 与调用入口" },
  { id: "all_relations", label: "综合语义图谱" },
] as const;

function QuotaBar({
  label,
  used,
  max,
  unit,
}: {
  label: string;
  used: number;
  max: number;
  unit: string;
}) {
  const pct = max > 0 ? Math.min(100, Math.round((used / max) * 100)) : 0;
  return (
    <div className="quota-row">
      <span className="muted quota-label">{label}</span>
      <div className="quota-track">
        <div className="quota-fill" style={{ width: `${pct}%` }} />
      </div>
      <span className="quota-val">
        {used}/{max} {unit}
      </span>
    </div>
  );
}

export function KnowledgeWorkspace({
  activeProject,
  localProject,
  busy,
  setBusy,
  setErrorMsg,
}: KnowledgeWorkspaceProps) {
  const [tab, setTab] = useState<"search" | "graph" | "links">("search");
  const [overview, setOverview] = useState<KnowledgeOverview | null>(null);
  const [query, setQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState<"all" | EvidenceType>("all");
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string | null>(null);

  const [snippetPurpose, setSnippetPurpose] = useState("设计/接口影响核对");
  const [snippetResult, setSnippetResult] = useState<KnowledgeSnippetResponse | null>(null);
  const [snippetError, setSnippetError] = useState<string | null>(null);

  const [graphTemplate, setGraphTemplate] =
    useState<(typeof GRAPH_TEMPLATES)[number]["id"]>("table_relations");
  const [graphData, setGraphData] = useState<GraphQueryResponse | null>(null);

  const loadOverview = useCallback(async () => {
    try {
      const ov = await invoke<KnowledgeOverview>("get_knowledge_overview");
      setOverview(ov);
      setSelectedEvidenceId((cur) => {
        if (cur && ov.hits.some((h) => h.evidence_id === cur)) return cur;
        return ov.hits[0]?.evidence_id ?? null;
      });
    } catch (err) {
      setErrorMsg(String(err));
    }
  }, [setErrorMsg]);

  useEffect(() => {
    setSnippetResult(null);
    setSnippetError(null);
    setGraphData(null);
    void loadOverview();
  }, [loadOverview, localProject.project_id]);

  async function handleSearch() {
    setErrorMsg(null);
    setSnippetError(null);
    setBusy(true);
    try {
      const res = await invoke<KnowledgeSearchResponse>("search_project_knowledge", {
        query: query.trim(),
        evidenceTypes: typeFilter === "all" ? null : [typeFilter],
        knowledgeSnapshotId: null,
        limit: 30,
        taskId: null,
      });
      setOverview((prev) => ({
        project_id: localProject.project_id,
        can_read_knowledge: prev?.can_read_knowledge ?? true,
        can_read_snippets: prev?.can_read_snippets ?? false,
        snapshot: res.snapshot,
        hits: res.hits,
        quota: res.quota_summary,
        cached_links: prev?.cached_links ?? [],
      }));
      if (res.hits.length > 0) {
        setSelectedEvidenceId(res.hits[0].evidence_id);
      }
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleFetchSnippet(hit: KnowledgeSearchHit) {
    setSnippetError(null);
    setErrorMsg(null);
    setBusy(true);
    try {
      const res = await invoke<KnowledgeSnippetResponse>("fetch_knowledge_snippet", {
        evidenceId: hit.evidence_id,
        knowledgeSnapshotId: hit.knowledge_snapshot_id,
        purpose: snippetPurpose.trim(),
        accessedVia: "evidence_viewer",
        taskId: null,
        runId: null,
      });
      setSnippetResult(res);
      setOverview((prev) =>
        prev
          ? {
              ...prev,
              quota: res.quota,
            }
          : prev,
      );
    } catch (err) {
      setSnippetError(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleQueryGraph(tpl = graphTemplate) {
    setErrorMsg(null);
    setBusy(true);
    try {
      const res = await invoke<GraphQueryResponse>("query_project_graph", {
        templateId: tpl,
        knowledgeSnapshotId: null,
        maxDepth: 2,
        maxRows: 50,
        taskId: null,
      });
      setGraphData(res);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  const filteredHits = useMemo(() => {
    const hits = overview?.hits ?? [];
    if (typeFilter === "all") return hits;
    return hits.filter((h) => h.evidence_type === typeFilter);
  }, [overview, typeFilter]);

  const selectedHit = useMemo(
    () =>
      filteredHits.find((h) => h.evidence_id === selectedEvidenceId) ??
      filteredHits[0] ??
      null,
    [filteredHits, selectedEvidenceId],
  );

  const idxBadge =
    INDEX_BADGES[overview?.snapshot.index_status ?? "missing"] ?? INDEX_BADGES.missing;

  return (
    <section className="content-card knowledge-page">
      <div className="knowledge-head">
        <div>
          <h2>资料与知识库 · {activeProject?.name ?? localProject.name}</h2>
          <p className="muted" style={{ margin: "4px 0 0" }}>
            统一检索（WeKnora 文档 + 云端代码画像 + 表结构）、受限模板图谱与 30 天滚动覆盖账本。无需本地源码或 GitLab 登录。
          </p>
        </div>
        <div className="chip-wrap">
          <span className={idxBadge.cls}>{idxBadge.text}</span>
          <span className="pill-tag">
            快照：<code>{overview?.snapshot.knowledge_snapshot_id ?? "未同步"}</code>
          </span>
          <span className={overview?.can_read_snippets ? "pill-ok" : "pill-tag"}>
            {overview?.can_read_snippets
              ? "权限：knowledge.read + source_snippet.read"
              : "权限：仅 knowledge.read（治理摘要）"}
          </span>
        </div>
      </div>

      {overview?.snapshot.stale_reason && (
        <div className="warn-banner" style={{ marginTop: 10 }}>
          <strong>索引状态说明：</strong>
          {overview.snapshot.stale_reason}
        </div>
      )}

      {overview?.snapshot.coverage_note && (
        <div className="info-box" style={{ marginTop: 8 }}>
          <span>解析器：{overview.snapshot.parser_version}</span>
          {" · "}
          <span>{overview.snapshot.coverage_note}</span>
        </div>
      )}

      {overview?.quota.suspended_reason && (
        <div className="error-banner" style={{ marginTop: 8 }}>
          <strong>片段能力已暂停：</strong>
          {overview.quota.suspended_reason}
        </div>
      )}

      <div className="seg-tabs" style={{ marginTop: 12 }}>
        <button
          type="button"
          className={`filter-chip ${tab === "search" ? "active" : ""}`}
          onClick={() => setTab("search")}
        >
          统一检索与证据查看器
        </button>
        <button
          type="button"
          className={`filter-chip ${tab === "graph" ? "active" : ""}`}
          onClick={() => {
            setTab("graph");
            if (!graphData) void handleQueryGraph(graphTemplate);
          }}
        >
          图谱与数据模型
        </button>
        <button
          type="button"
          className={`filter-chip ${tab === "links" ? "active" : ""}`}
          onClick={() => setTab("links")}
        >
          受控链接缓存 ({overview?.cached_links.length ?? 0})
        </button>
      </div>

      {tab === "search" && (
        <div style={{ marginTop: 12 }}>
          <div className="inline-row" style={{ marginBottom: 10 }}>
            <input
              type="text"
              placeholder="输入关键词检索云端文档、代码画像或表结构（空查询拉取全部快照证据）"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void handleSearch();
              }}
              disabled={busy}
            />
            <button
              type="button"
              className="primary-btn"
              onClick={() => void handleSearch()}
              disabled={busy}
            >
              云端统一检索
            </button>
          </div>

          <div className="chip-wrap" style={{ marginBottom: 12 }}>
            {(
              [
                "all",
                "document",
                "code_profile",
                "table_schema",
                "inferred_join",
                "controlled_link",
              ] as const
            ).map((t) => (
              <button
                key={t}
                type="button"
                className={`filter-chip ${typeFilter === t ? "active" : ""}`}
                onClick={() => setTypeFilter(t)}
              >
                {t === "all" ? "全部类型" : EVIDENCE_LABELS[t]}
              </button>
            ))}
          </div>

          <div className="knowledge-split">
            <div className="knowledge-hit-list">
              {filteredHits.length === 0 ? (
                <div className="info-box">
                  暂无本地缓存结果。请点击「云端统一检索」从当前已授权项目拉取固定快照证据。
                </div>
              ) : (
                filteredHits.map((hit) => (
                  <button
                    key={hit.evidence_id}
                    type="button"
                    className={`knowledge-hit-card ${
                      selectedHit?.evidence_id === hit.evidence_id ? "active" : ""
                    }`}
                    onClick={() => {
                      setSelectedEvidenceId(hit.evidence_id);
                      setSnippetResult(null);
                      setSnippetError(null);
                    }}
                  >
                    <div className="chip-wrap">
                      <span
                        className={
                          hit.evidence_type === "inferred_join"
                            ? "pill-warn"
                            : hit.evidence_type === "table_schema"
                              ? "pill-ok"
                              : "pill-tag"
                        }
                      >
                        {EVIDENCE_LABELS[hit.evidence_type]}
                      </span>
                      <strong>{hit.title}</strong>
                    </div>
                    <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
                      {hit.source}
                      {hit.file_path ? ` · ${hit.file_path}` : ""}
                    </div>
                  </button>
                ))
              )}
            </div>

            <div className="knowledge-detail-pane">
              {!selectedHit ? (
                <div className="info-box">请选择一条检索证据查看治理摘要与配额详情。</div>
              ) : (
                <div className="info-box" style={{ display: "grid", gap: 10 }}>
                  <div className="chip-wrap">
                    <span className="badge">{EVIDENCE_LABELS[selectedHit.evidence_type]}</span>
                    <h3 style={{ margin: 0 }}>{selectedHit.title}</h3>
                  </div>
                  <div className="muted" style={{ fontSize: 12 }}>
                    来源：{selectedHit.source} · 快照：<code>{selectedHit.knowledge_snapshot_id}</code> ·
                    解析器：{selectedHit.parser_version}
                    {selectedHit.commit ? ` · commit ${selectedHit.commit}` : ""}
                    {selectedHit.file_path ? ` · ${selectedHit.file_path}` : ""}
                    {selectedHit.line_start && selectedHit.line_end
                      ? `:${selectedHit.line_start}-${selectedHit.line_end}`
                      : ""}
                  </div>
                  <div>
                    <strong>治理摘要（仅含受控语义，不含源码原文）：</strong>
                    <p style={{ margin: "4px 0 0" }}>{selectedHit.governance_summary}</p>
                  </div>

                  {selectedHit.requires_snippet_capability && (
                    <div className="snippet-box">
                      {!overview?.can_read_snippets ? (
                        <div className="warn-banner">
                          当前账号或项目仅有 <code>knowledge.read</code>，无{" "}
                          <code>knowledge.source_snippet.read</code> 权限；仅可查看治理摘要，片段接口返回 403。
                        </div>
                      ) : (
                        <>
                          <div className="inline-row">
                            <input
                              type="text"
                              placeholder="绑定片段读取目的（必填）"
                              value={snippetPurpose}
                              onChange={(e) => setSnippetPurpose(e.target.value)}
                              disabled={busy}
                            />
                            <button
                              type="button"
                              className="primary-btn"
                              onClick={() => void handleFetchSnippet(selectedHit)}
                              disabled={busy || !snippetPurpose.trim()}
                            >
                              在证据查看器中读取片段
                            </button>
                          </div>
                          {snippetError && <div className="error-banner">{snippetError}</div>}
                          {snippetResult && snippetResult.evidence_id === selectedHit.evidence_id && (
                            <div style={{ marginTop: 8 }}>
                              <div className="muted" style={{ fontSize: 12, marginBottom: 4 }}>
                                {snippetResult.canonical_file_path}:{snippetResult.line_start}-
                                {snippetResult.line_end}（{snippetResult.line_count} 行 /{" "}
                                {snippetResult.byte_count} bytes · 通道：{snippetResult.accessed_via}）
                              </div>
                              <pre className="code-preview">{snippetResult.content}</pre>
                            </div>
                          )}
                        </>
                      )}
                    </div>
                  )}

                  {overview && (
                    <div className="quota-panel">
                      <strong>片段配额与 30 天滚动覆盖账本（证据查看器与工具共享）</strong>
                      <QuotaBar
                        label="本次 Run 累计"
                        used={overview.quota.run_used_lines}
                        max={overview.quota.run_max_lines}
                        unit="行"
                      />
                      <QuotaBar
                        label="今日项目累计"
                        used={overview.quota.daily_used_lines}
                        max={overview.quota.daily_max_lines}
                        unit="行"
                      />
                      <div className="muted" style={{ fontSize: 11 }}>
                        单次上限：{overview.quota.single_max_lines} 行 /{" "}
                        {overview.quota.single_max_bytes} B · 单 Run：{overview.quota.run_max_lines} 行 /{" "}
                        {overview.quota.run_max_bytes} B · 日上限：{overview.quota.daily_max_lines} 行 /{" "}
                        {overview.quota.daily_max_bytes} B · 单文件 30 天上限：
                        {overview.quota.rolling_30d_max_percent}%（禁止顺序翻页与重叠拼接）
                      </div>
                      {overview.quota.file_ledgers.length > 0 && (
                        <div className="ledger-list">
                          {overview.quota.file_ledgers.map((fl) => (
                            <div key={`${fl.repo}:${fl.canonical_file_path}`} className="ledger-row">
                              <code>{fl.canonical_file_path}</code>
                              <span>
                                {fl.covered_lines}/{fl.total_lines} 行 ({fl.coverage_percent}%)
                                {fl.inherited_from_path
                                  ? ` · 继承自 ${fl.inherited_from_path}`
                                  : ""}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {tab === "graph" && (
        <div style={{ marginTop: 12, display: "grid", gap: 12 }}>
          <div className="inline-row">
            <select
              value={graphTemplate}
              onChange={(e) => {
                const next = e.target.value as (typeof GRAPH_TEMPLATES)[number]["id"];
                setGraphTemplate(next);
                void handleQueryGraph(next);
              }}
              disabled={busy}
            >
              {GRAPH_TEMPLATES.map((tpl) => (
                <option key={tpl.id} value={tpl.id}>
                  {tpl.label} ({tpl.id})
                </option>
              ))}
            </select>
            <button
              type="button"
              className="primary-btn"
              onClick={() => void handleQueryGraph(graphTemplate)}
              disabled={busy}
            >
              执行模板图谱查询
            </button>
          </div>

          <div className="chip-wrap muted" style={{ fontSize: 12 }}>
            <span className="pill-ok">实线：DDL 外键约束（数据库事实）</span>
            <span className="pill-tag">虚线：ORM 映射（无数据库约束）</span>
            <span className="pill-warn">点线：SQL JOIN 推测关联（不可视作真实约束）</span>
          </div>

          {graphData ? (
            <>
              <div className="graph-svg-wrap">
                <svg className="knowledge-graph-svg" viewBox="0 0 680 260" role="img">
                  <defs>
                    <marker
                      id="kg-arrow"
                      viewBox="0 0 10 10"
                      refX="9"
                      refY="5"
                      markerWidth="7"
                      markerHeight="7"
                      orient="auto"
                    >
                      <path d="M0 0 10 5 0 10z" fill="#475569" />
                    </marker>
                  </defs>
                  {graphData.nodes.map((node, idx) => {
                    const col = idx % 3;
                    const row = Math.floor(idx / 3);
                    const x = 30 + col * 220;
                    const y = 24 + row * 92;
                    return (
                      <g key={node.node_id}>
                        <rect
                          x={x}
                          y={y}
                          width={184}
                          height={56}
                          rx={8}
                          fill="#ffffff"
                          stroke="#94a3b8"
                        />
                        <text x={x + 12} y={y + 23} fontSize="13" fontWeight="600" fill="#0f172a">
                          {node.label}
                        </text>
                        <text x={x + 12} y={y + 42} fontSize="11" fill="#475569">
                          {node.subtitle || node.kind}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>
              <div className="ledger-list">
                {graphData.edges.map((edge) => (
                  <div key={edge.edge_id} className="info-box">
                    <div className="chip-wrap">
                      <span
                        className={
                          edge.relation_kind === "ddl_fk"
                            ? "pill-ok"
                            : edge.relation_kind === "inferred_join"
                              ? "pill-warn"
                              : "pill-tag"
                        }
                      >
                        {edge.relation_kind}
                      </span>
                      <strong>
                        {edge.from_id} → {edge.to_id}
                      </strong>
                      <span>{edge.label}</span>
                      {edge.is_verified_constraint && (
                        <span className="pill-ok">数据库约束事实</span>
                      )}
                    </div>
                    {edge.disclaimer && (
                      <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
                        {edge.disclaimer}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </>
          ) : (
            <div className="info-box">点击「执行模板图谱查询」获取结构化表关系与模块依赖。</div>
          )}
        </div>
      )}

      {tab === "links" && (
        <div style={{ marginTop: 12, display: "grid", gap: 8 }}>
          {(overview?.cached_links.length ?? 0) === 0 ? (
            <div className="info-box">
              当前项目暂无受控链接缓存。在任务对话框通过「+ 添加/引用 → 添加链接」抓取后，将自动存入{" "}
              <code>knowledge-cache/links/</code> 并可经 <code>@知识</code> 引用。
            </div>
          ) : (
            overview?.cached_links.map((lk) => (
              <div key={lk.attachment_id} className="info-box">
                <div className="chip-wrap">
                  <span className="pill-ok">HTTP {lk.status}</span>
                  <strong>{lk.final_url}</strong>
                  <span className="muted" style={{ fontSize: 12 }}>
                    {lk.byte_size} bytes · sha256:{lk.body_sha256.slice(0, 12)}
                  </span>
                </div>
                <div style={{ marginTop: 4 }}>{lk.governance_summary}</div>
                <div className="muted" style={{ fontSize: 11, marginTop: 4 }}>
                  任务：{lk.task_id} · 抓取时间：{lk.fetched_at}
                </div>
              </div>
            ))
          )}
        </div>
      )}
    </section>
  );
}
