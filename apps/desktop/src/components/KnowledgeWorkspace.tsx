import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { AuthorizedProjectSummary, LocalProjectSummary } from "./RoleWorkspace";
import {
  Button,
  Icon,
  Input,
  Notice,
  Pill,
  Section,
  SegmentedControl,
  Select,
  Tag,
} from "./ui";
import { abbreviatePath, formatFileSize, formatRelativeTime } from "../utils/formatters";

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
  knowledge_snapshot_id: string | null;
  product_index_id?: string | null;
  module_dir?: string | null;
  layer?: string | null;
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
  is_realtime?: boolean;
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
  next_cursor?: string | null;
  has_more?: boolean;
  total_hits?: number;
  total_is_approx?: boolean;
  type_counts?: Record<string, number>;
  overview_grouped?: boolean;
  quota_summary: SnippetQuotaSnapshot;
  document_search_warning?: string | null;
}

const SEARCH_PAGE_SIZE = 30;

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

export interface KnowledgeDocumentInfo {
  doc_id: string;
  project_id: string;
  filename: string;
  title: string;
  content_type: string;
  byte_size: number;
  sha256: string;
  parse_status: string;
  error_message: string | null;
  uploaded_by_account_id: string | null;
  can_delete?: boolean;
  created_at: string;
}

interface KnowledgeDocumentListResponse {
  project_id: string;
  documents: KnowledgeDocumentInfo[];
}

const DOC_PARSE_STATUS_META: Record<
  string,
  { text: string; tone: "ok" | "info" | "warn" | "bad" | "neutral" }
> = {
  pending: { text: "等待解析", tone: "neutral" },
  processing: { text: "解析中", tone: "info" },
  finalizing: { text: "整理中", tone: "info" },
  completed: { text: "已完成", tone: "ok" },
  failed: { text: "失败", tone: "bad" },
  cancelled: { text: "已取消", tone: "neutral" },
  deleting: { text: "删除中", tone: "neutral" },
};

function getDocParseStatusMeta(status: string): {
  text: string;
  tone: "ok" | "info" | "warn" | "bad" | "neutral";
} {
  return DOC_PARSE_STATUS_META[status.trim().toLowerCase()] ?? { text: "处理中", tone: "neutral" };
}

export function formatDocumentUploadError(err: unknown): string {
  const raw = String(err ?? "").toLowerCase();
  if (raw.includes("unsupported_document_type")) {
    return "不支持该文件类型：源码与 SQL/DDL 文件由代码索引同步，项目文档库仅支持业务与设计文档。";
  }
  if (raw.includes("empty_document")) {
    return "所选文档为空文件，请重新选择有效文档。";
  }
  if (raw.includes("document_too_large") || raw.includes("413")) {
    return "文档体积超出 50 MB 上限，请拆分后再上传。";
  }
  if (
    raw.includes("403") ||
    raw.includes("knowledge_acl_denied") ||
    raw.includes("capability") ||
    raw.includes("缺少 knowledge.read")
  ) {
    return "当前账号无权向该项目知识库上传文档。";
  }
  if (raw.includes("not_configured") || raw.includes("503")) {
    return "项目文档知识库服务尚未配置，请联系管理员。";
  }
  if (
    raw.includes("502") ||
    raw.includes("504") ||
    raw.includes("timeout") ||
    raw.includes("network") ||
    raw.includes("upload_failed") ||
    raw.includes("kb_create_failed")
  ) {
    return "文档上传服务暂时不可用，请稍后重试。";
  }
  return "文档上传失败，请检查文件格式或网络连接后重试。";
}

export function formatDocumentListError(err: unknown): string {
  const raw = String(err ?? "").toLowerCase();
  if (
    raw.includes("403") ||
    raw.includes("knowledge_acl_denied") ||
    raw.includes("capability") ||
    raw.includes("缺少 knowledge.read")
  ) {
    return "当前账号无权查看该项目文档列表。";
  }
  if (raw.includes("not_configured") || raw.includes("503")) {
    return "项目文档服务尚未配置，无法获取文档列表。";
  }
  if (
    raw.includes("502") ||
    raw.includes("504") ||
    raw.includes("timeout") ||
    raw.includes("network")
  ) {
    return "文档列表加载超时或服务暂时不可用，请点击重试。";
  }
  return "文档列表加载失败，请检查网络连接后点击重试。";
}

export function formatDocumentDeleteError(err: unknown): string {
  const raw = String(err ?? "").toLowerCase();
  if (
    raw.includes("403") ||
    raw.includes("document_delete_forbidden") ||
    raw.includes("knowledge_acl_denied") ||
    raw.includes("capability")
  ) {
    return "当前账号无权删除该文档，仅上传者本人或管理员可删除。";
  }
  if (raw.includes("404") || raw.includes("document_not_found")) {
    return "该文档不存在或已被删除，请刷新列表。";
  }
  if (
    raw.includes("502") ||
    raw.includes("503") ||
    raw.includes("504") ||
    raw.includes("retryable") ||
    raw.includes("timeout") ||
    raw.includes("network")
  ) {
    return "文档删除暂时失败，原文档仍保留，请稍后重试。";
  }
  return "文档删除失败，请稍后重试。";
}

export function formatDocumentParseFailure(): string {
  return "文档解析未完成，请检查文件内容是否损坏或受密码保护后重新上传。";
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

const EVIDENCE_TONES: Record<EvidenceType, "info" | "ok" | "warn" | "neutral"> = {
  document: "info",
  code_profile: "info",
  table_schema: "ok",
  graph_relation: "info",
  inferred_join: "warn",
  controlled_link: "neutral",
};

const INDEX_STATUS_META: Record<
  IndexStatus,
  { text: string; tone: "ok" | "warn" | "neutral" }
> = {
  ready: { text: "索引就绪", tone: "ok" },
  stale: { text: "索引过期 · 使用上一完整版本", tone: "warn" },
  building: { text: "索引构建中", tone: "neutral" },
  failed: { text: "索引失败 · 保留旧快照", tone: "warn" },
  missing: { text: "未同步云端索引", tone: "neutral" },
};

const RELATION_LABELS: Record<GraphRelationKind, string> = {
  ddl_fk: "数据库外键",
  orm_mapping: "ORM 映射",
  inferred_join: "推测关联",
  module_dep: "模块依赖",
  code_call: "调用关系",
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
    <div className="row small">
      <span className="faint ellipsis" style={{ width: 148, flex: "none" }} title={label}>
        {label}
      </span>
      <div className="quota-track">
        <div className="quota-fill" style={{ width: `${pct}%` }} />
      </div>
      <span className="mono" style={{ width: 84, flex: "none", textAlign: "right" }}>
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
  const [tab, setTab] = useState<"search" | "documents" | "graph" | "links">("search");
  const [overview, setOverview] = useState<KnowledgeOverview | null>(null);
  const [query, setQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState<"all" | EvidenceType>("all");
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string | null>(null);
  const [searching, setSearching] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [totalHits, setTotalHits] = useState<number | null>(null);
  const [totalIsApprox, setTotalIsApprox] = useState(false);
  const [typeCounts, setTypeCounts] = useState<Record<string, number>>({});
  const [overviewGrouped, setOverviewGrouped] = useState(false);
  const searchSeqRef = useRef(0);

  const [snippetPurpose, setSnippetPurpose] = useState("设计/接口影响核对");
  const [snippetResult, setSnippetResult] = useState<KnowledgeSnippetResponse | null>(null);
  const [snippetError, setSnippetError] = useState<string | null>(null);

  const [graphTemplate, setGraphTemplate] =
    useState<(typeof GRAPH_TEMPLATES)[number]["id"]>("table_relations");
  const [graphData, setGraphData] = useState<GraphQueryResponse | null>(null);
  const [uploadingDoc, setUploadingDoc] = useState(false);
  const [uploadNotice, setUploadNotice] = useState<string | null>(null);
  const [documents, setDocuments] = useState<KnowledgeDocumentInfo[]>([]);
  const [loadingDocs, setLoadingDocs] = useState(false);
  const [docsError, setDocsError] = useState<string | null>(null);
  const [confirmDeleteDocId, setConfirmDeleteDocId] = useState<string | null>(null);
  const [deletingDocId, setDeletingDocId] = useState<string | null>(null);
  const [docActionNotice, setDocActionNotice] = useState<string | null>(null);
  const [docActionError, setDocActionError] = useState<string | null>(null);
  const [documentSearchWarning, setDocumentSearchWarning] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const loadDocuments = useCallback(async () => {
    setLoadingDocs(true);
    setDocsError(null);
    try {
      const res = await invoke<KnowledgeDocumentListResponse>("list_knowledge_documents");
      setDocuments(res.documents ?? []);
    } catch (err) {
      setDocsError(formatDocumentListError(err));
    } finally {
      setLoadingDocs(false);
    }
  }, []);

  const handleDeleteDocument = useCallback(
    async (doc: KnowledgeDocumentInfo) => {
      setDeletingDocId(doc.doc_id);
      setDocActionError(null);
      setDocActionNotice(null);
      try {
        await invoke("delete_knowledge_document", { docId: doc.doc_id });
        setConfirmDeleteDocId(null);
        setDocuments((prev) => prev.filter((item) => item.doc_id !== doc.doc_id));
        setDocActionNotice(`已删除文档「${doc.title || doc.filename}」。`);
        void loadDocuments();
      } catch (err) {
        setDocActionError(formatDocumentDeleteError(err));
      } finally {
        setDeletingDocId(null);
      }
    },
    [loadDocuments],
  );

  const handleUploadDocument = useCallback(
    async (e: React.ChangeEvent<HTMLInputElement>) => {
      const file = e.target.files?.[0];
      e.target.value = "";
      if (!file) return;
      setUploadingDoc(true);
      setUploadNotice(null);
      setErrorMsg(null);
      try {
        const buf = await file.arrayBuffer();
        const bytes = new Uint8Array(buf);
        let binary = "";
        const chunkSize = 0x8000;
        for (let i = 0; i < bytes.length; i += chunkSize) {
          binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
        }
        const contentBase64 = btoa(binary);
        const res = await invoke<KnowledgeDocumentInfo>("upload_knowledge_document", {
          filename: file.name,
          contentBase64,
          contentType: file.type || "application/octet-stream",
          title: file.name,
        });
        const statusLabel = getDocParseStatusMeta(res.parse_status).text;
        setUploadNotice(
          `已上传「${res.filename}」至项目知识库（解析状态：${statusLabel}），解析完成后可在统一检索中命中。`,
        );
        void loadDocuments();
      } catch (err) {
        setErrorMsg(formatDocumentUploadError(err));
      } finally {
        setUploadingDoc(false);
      }
    },
    [loadDocuments, setErrorMsg],
  );

  const executeSearch = useCallback(
    async ({
      q,
      filter,
      cursor,
      append,
      silentOnError = false,
    }: {
      q: string;
      filter: "all" | EvidenceType;
      cursor: string | null;
      append: boolean;
      silentOnError?: boolean;
    }) => {
      const seq = ++searchSeqRef.current;
      if (!silentOnError) {
        setErrorMsg(null);
        setSnippetError(null);
      }
      if (append) {
        setLoadingMore(true);
      } else {
        setSearching(true);
      }
      try {
        const res = await invoke<KnowledgeSearchResponse>("search_project_knowledge", {
          query: q.trim(),
          evidenceTypes: filter === "all" ? null : [filter],
          knowledgeSnapshotId: null,
          limit: SEARCH_PAGE_SIZE,
          cursor,
          taskId: null,
        });
        if (searchSeqRef.current !== seq) return;
        setOverview((prev) => {
          const prevHits = prev?.hits ?? [];
          const nextHits = append
            ? [
                ...prevHits,
                ...res.hits.filter((h) => !prevHits.some((p) => p.evidence_id === h.evidence_id)),
              ]
            : res.hits;
          return {
            project_id: localProject.project_id,
            can_read_knowledge: prev?.can_read_knowledge ?? true,
            can_read_snippets: prev?.can_read_snippets ?? false,
            snapshot: res.snapshot,
            hits: nextHits,
            quota: res.quota_summary,
            cached_links: prev?.cached_links ?? [],
          };
        });
        setNextCursor(res.next_cursor ?? null);
        setHasMore(Boolean(res.has_more && res.next_cursor));
        setTotalHits(typeof res.total_hits === "number" ? res.total_hits : null);
        setTotalIsApprox(Boolean(res.total_is_approx));
        setTypeCounts(res.type_counts ?? {});
        setOverviewGrouped(Boolean(res.overview_grouped));
        if (!append) {
          setDocumentSearchWarning(res.document_search_warning ?? null);
        }
        if (!append && res.hits.length > 0) {
          setSelectedEvidenceId(res.hits[0].evidence_id);
        }
      } catch (err) {
        if (searchSeqRef.current !== seq) return;
        if (!silentOnError) {
          setErrorMsg(String(err));
        }
      } finally {
        if (searchSeqRef.current === seq) {
          setSearching(false);
          setLoadingMore(false);
        }
      }
    },
    [localProject.project_id, setErrorMsg],
  );

  const loadOverview = useCallback(async () => {
    try {
      const ov = await invoke<KnowledgeOverview>("get_knowledge_overview");
      setOverview(ov);
      setNextCursor(null);
      setHasMore(false);
      setTotalHits(null);
      setTotalIsApprox(false);
      setTypeCounts({});
      setOverviewGrouped(false);
      setSelectedEvidenceId((cur) => {
        if (cur && ov.hits.some((h) => h.evidence_id === cur)) return cur;
        return ov.hits[0]?.evidence_id ?? null;
      });
      if (ov.snapshot.knowledge_snapshot_id) {
        void executeSearch({
          q: "",
          filter: "all",
          cursor: null,
          append: false,
          silentOnError: ov.hits.length > 0,
        });
      }
    } catch (err) {
      setErrorMsg(String(err));
    }
  }, [executeSearch, setErrorMsg]);

  useEffect(() => {
    searchSeqRef.current += 1;
    setSearching(false);
    setLoadingMore(false);
    setSnippetResult(null);
    setSnippetError(null);
    setGraphData(null);
    setDocuments([]);
    setDocsError(null);
    setConfirmDeleteDocId(null);
    setDeletingDocId(null);
    setDocActionNotice(null);
    setDocActionError(null);
    setDocumentSearchWarning(null);
    void loadOverview();
    void loadDocuments();
  }, [loadDocuments, loadOverview, localProject.project_id]);

  function handleSearch() {
    void executeSearch({ q: query, filter: typeFilter, cursor: null, append: false });
  }

  function handleCancelSearch() {
    searchSeqRef.current += 1;
    setSearching(false);
    setLoadingMore(false);
  }

  function handleLoadMore() {
    if (!nextCursor || searching || loadingMore) return;
    void executeSearch({ q: query, filter: typeFilter, cursor: nextCursor, append: true });
  }

  async function handleFetchSnippet(hit: KnowledgeSearchHit) {
    setSnippetError(null);
    setErrorMsg(null);
    setBusy(true);
    try {
      const res = await invoke<KnowledgeSnippetResponse>("fetch_knowledge_snippet", {
        evidenceId: hit.evidence_id,
        knowledgeSnapshotId: hit.knowledge_snapshot_id ?? overview?.snapshot.knowledge_snapshot_id ?? "",
        purpose: snippetPurpose.trim(),
        accessedVia: "evidence_viewer",
        taskId: null,
        runId: null,
      });
      setSnippetResult(res);
      setOverview((prev) => (prev ? { ...prev, quota: res.quota } : prev));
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

  const idxMeta =
    INDEX_STATUS_META[overview?.snapshot.index_status ?? "missing"] ?? INDEX_STATUS_META.missing;

  const nodePositions = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    if (!graphData) return map;
    graphData.nodes.forEach((n, idx) => {
      const col = idx % 3;
      const row = Math.floor(idx / 3);
      map.set(n.node_id, { x: 40 + col * 210, y: 30 + row * 95 });
    });
    return map;
  }, [graphData]);

  return (
    <div className="col" style={{ gap: 0 }}>
      <div className="page-h">
        <div className="grow">
          <h1>资料与知识库</h1>
          <p>
            {activeProject?.name ?? localProject.name} 的文档、代码画像与表结构。无需本地源码，也无需 GitLab 账号。
          </p>
        </div>
        <Pill tone={idxMeta.tone}>{idxMeta.text}</Pill>
        {overview?.snapshot.knowledge_snapshot_id && (
          <Tag>{overview.snapshot.knowledge_snapshot_id}</Tag>
        )}
        <input
          ref={fileInputRef}
          type="file"
          accept=".md,.txt,.pdf,.doc,.docx,.xls,.xlsx,.ppt,.pptx,.html,.csv,.json"
          style={{ display: "none" }}
          onChange={handleUploadDocument}
        />
        <Button
          disabled={busy || uploadingDoc || !overview?.can_read_knowledge}
          onClick={() => fileInputRef.current?.click()}
        >
          {uploadingDoc ? "上传中..." : "上传文档"}
        </Button>
      </div>

      {uploadNotice && (
        <div style={{ marginBottom: 12 }}>
          <Notice tone="ok">{uploadNotice}</Notice>
        </div>
      )}

      {overview?.snapshot.stale_reason && (
        <div style={{ marginBottom: 12 }}>
          <Notice tone="warn">{overview.snapshot.stale_reason}</Notice>
        </div>
      )}

      {overview?.quota.suspended_reason && (
        <div style={{ marginBottom: 12 }}>
          <Notice tone="bad">
            <b>片段读取已暂停：</b>
            {overview.quota.suspended_reason}
          </Notice>
        </div>
      )}

      <div style={{ marginBottom: 14 }}>
        <SegmentedControl
          value={tab}
          onChange={(v) => {
            setTab(v);
            if (v === "graph" && !graphData) {
              void handleQueryGraph(graphTemplate);
            }
            if (v === "documents") {
              void loadDocuments();
            }
          }}
          options={[
            { value: "search", label: "统一检索" },
            { value: "documents", label: `项目文档 (${documents.length})` },
            { value: "graph", label: "数据模型" },
            {
              value: "links",
              label: `受控链接 (${overview?.cached_links.length ?? 0})`,
            },
          ]}
        />
      </div>

      {tab === "search" && (
        <div
          className="cols2"
          style={{ gridTemplateColumns: "minmax(0, 1fr) minmax(0, 1.15fr)", gap: 16, alignItems: "start" }}
        >
          {/* Left column: Search + Type filter + Hit list */}
          <div style={{ minWidth: 0 }}>
            <div className="row" style={{ marginBottom: 10 }}>
              <div className="grow" style={{ position: "relative" }}>
                <Input
                  style={{ paddingLeft: 32 }}
                  placeholder="检索文档、代码画像或表结构（支持中文与标识符）"
                  value={query}
                  disabled={busy}
                  onChange={(e) => setQuery(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") handleSearch();
                  }}
                />
                <span
                  className="faint"
                  style={{ position: "absolute", left: 10, top: 8, pointerEvents: "none" }}
                >
                  <Icon name="search" size="sm" />
                </span>
              </div>
              <Button variant="primary" disabled={busy || searching} onClick={handleSearch}>
                {searching ? "检索中..." : "检索"}
              </Button>
              {searching && (
                <Button onClick={handleCancelSearch}>
                  取消
                </Button>
              )}
            </div>

            <div style={{ marginBottom: 10, maxWidth: "100%", overflowX: "auto" }}>
              <SegmentedControl
                value={typeFilter}
                onChange={(nextType) => {
                  setTypeFilter(nextType);
                  void executeSearch({ q: query, filter: nextType, cursor: null, append: false });
                }}
                options={[
                  {
                    value: "all",
                    label:
                      totalHits !== null && typeFilter === "all"
                        ? `全部 (${totalHits})`
                        : Object.keys(typeCounts).length > 0
                          ? `全部 (${Object.values(typeCounts).reduce((a, b) => a + b, 0)})`
                          : "全部",
                  },
                  {
                    value: "document",
                    label: typeCounts.document != null ? `文档 (${typeCounts.document})` : "文档",
                  },
                  {
                    value: "code_profile",
                    label:
                      typeCounts.code_profile != null
                        ? `代码画像 (${typeCounts.code_profile})`
                        : "代码画像",
                  },
                  {
                    value: "table_schema",
                    label:
                      typeCounts.table_schema != null
                        ? `表结构 (${typeCounts.table_schema})`
                        : "表结构",
                  },
                  {
                    value: "graph_relation",
                    label:
                      typeCounts.graph_relation != null
                        ? `图谱关系 (${typeCounts.graph_relation})`
                        : "图谱关系",
                  },
                  {
                    value: "inferred_join",
                    label:
                      typeCounts.inferred_join != null
                        ? `推测关联 (${typeCounts.inferred_join})`
                        : "推测关联",
                  },
                ]}
              />
            </div>

            {documentSearchWarning && (
              <div style={{ marginBottom: 10 }}>
                <Notice tone="warn">{documentSearchWarning}</Notice>
              </div>
            )}

            {totalHits !== null && (
              <div className="row faint small" style={{ marginBottom: 8 }}>
                <span className="grow">
                  共命中 {totalIsApprox ? "约 " : ""}
                  {totalHits} 条
                  {overviewGrouped ? " · 按类型分组概览" : ""}
                </span>
                <span>已显示 {filteredHits.length} 条</span>
              </div>
            )}

            {filteredHits.length === 0 ? (
              <Notice>
                {searching
                  ? "正在数据库侧检索当前项目与引用产品快照..."
                  : "暂无匹配结果，输入关键词或点击「检索」从当前项目的固定知识快照中查询。"}
              </Notice>
            ) : (
              <div className="col" style={{ gap: 6 }}>
                {filteredHits.map((hit) => {
                  const selected = selectedHit?.evidence_id === hit.evidence_id;
                  return (
                    <button
                      key={hit.evidence_id}
                      type="button"
                      className={`src-item ${selected ? "on" : ""}`}
                      onClick={() => {
                        setSelectedEvidenceId(hit.evidence_id);
                        setSnippetResult(null);
                        setSnippetError(null);
                      }}
                    >
                      <div className="grow" style={{ minWidth: 0 }}>
                        <div className="row">
                          <Pill tone={EVIDENCE_TONES[hit.evidence_type]}>
                            {EVIDENCE_LABELS[hit.evidence_type]}
                          </Pill>
                          {hit.is_realtime && <Pill tone="warn">实时</Pill>}
                          <b className="ellipsis">{hit.title}</b>
                        </div>
                        <div className="faint small ellipsis" style={{ marginTop: 4 }}>
                          {hit.layer === "product" ? "产品层" : hit.layer === "project" ? "项目层" : null}
                          {hit.layer && hit.module_dir ? ` · ${hit.module_dir} · ` : hit.layer ? " · " : ""}
                          {hit.source}
                          {hit.file_path ? ` · ${abbreviatePath(hit.file_path)}` : ""}
                        </div>
                      </div>
                    </button>
                  );
                })}
                {hasMore && nextCursor && (
                  <Button
                    size="sm"
                    disabled={busy || searching || loadingMore}
                    onClick={handleLoadMore}
                  >
                    {loadingMore ? "加载更多中..." : "加载更多"}
                  </Button>
                )}
              </div>
            )}
          </div>

          {/* Right column: Selected evidence detail & quota */}
          <div style={{ minWidth: 0 }}>
            {!selectedHit ? (
              <Notice>选择左侧一条检索结果查看治理摘要与配额详情。</Notice>
            ) : (
              <Section
                title={
                  <div className="row" style={{ alignItems: "flex-start", flexWrap: "wrap", minWidth: 0 }}>
                    <Pill tone={EVIDENCE_TONES[selectedHit.evidence_type]}>
                      {EVIDENCE_LABELS[selectedHit.evidence_type]}
                    </Pill>
                    {selectedHit.is_realtime && <Pill tone="warn">实时</Pill>}
                    <span className="grow" style={{ overflowWrap: "anywhere" }}>
                      {selectedHit.title}
                    </span>
                  </div>
                }
                description={
                  [
                    selectedHit.is_realtime ? "实时文档 · 不随固定知识快照" : null,
                    selectedHit.layer === "product"
                      ? "产品层"
                      : selectedHit.layer === "project"
                        ? "项目层"
                        : null,
                    selectedHit.module_dir,
                    selectedHit.source,
                    selectedHit.commit ? `commit ${selectedHit.commit.slice(0, 7)}` : null,
                    selectedHit.file_path ? abbreviatePath(selectedHit.file_path) : null,
                  ]
                    .filter(Boolean)
                    .join(" · ")
                }
              >
                <div className="col" style={{ gap: 12, minWidth: 0 }}>
                  <div>
                    <div className="small faint" style={{ marginBottom: 4 }}>
                      治理摘要
                    </div>
                    <p style={{ margin: 0, overflowWrap: "anywhere" }}>
                      {selectedHit.governance_summary}
                    </p>
                  </div>

                  {selectedHit.requires_snippet_capability && (
                    <div>
                      {!overview?.can_read_snippets ? (
                        <Notice icon="lock">
                          <b>没有源码片段权限。</b>
                          你的权限只能看治理摘要，这足够完成调研和设计。如需原始片段，请向项目管理员申请授权。
                        </Notice>
                      ) : (
                        <div className="col" style={{ gap: 8 }}>
                          <div className="small faint">源码片段（已授权）</div>
                          <div className="row">
                            <Input
                              placeholder="填写读取用途"
                              value={snippetPurpose}
                              disabled={busy}
                              onChange={(e) => setSnippetPurpose(e.target.value)}
                            />
                            <Button
                              size="sm"
                              variant="primary"
                              disabled={busy || !snippetPurpose.trim()}
                              onClick={() => void handleFetchSnippet(selectedHit)}
                            >
                              读取片段
                            </Button>
                          </div>
                          {snippetError && <Notice tone="bad">{snippetError}</Notice>}
                          {snippetResult && snippetResult.evidence_id === selectedHit.evidence_id && (
                            <div>
                              <div className="faint small" style={{ marginBottom: 4 }}>
                                {abbreviatePath(snippetResult.canonical_file_path)}:
                                {snippetResult.line_start}-{snippetResult.line_end}（
                                {snippetResult.line_count} 行 · {formatFileSize(snippetResult.byte_count)}）
                              </div>
                              <pre className="tooldetail" style={{ margin: 0 }}>
                                {snippetResult.content}
                              </pre>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}

                  {overview && (
                    <div className="col" style={{ gap: 6, marginTop: 4 }}>
                      <QuotaBar
                        label="本次运行累计"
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
                      {overview.quota.file_ledgers.slice(0, 3).map((fl) => (
                        <QuotaBar
                          key={`${fl.repo}:${fl.canonical_file_path}`}
                          label={`${abbreviatePath(fl.canonical_file_path)} 30天`}
                          used={fl.coverage_percent}
                          max={overview.quota.rolling_30d_max_percent}
                          unit="%"
                        />
                      ))}
                      <div className="faint small" style={{ marginTop: 2 }}>
                        片段按用途记账，不能按行号顺序翻页拼出整份文件。
                      </div>
                    </div>
                  )}
                </div>
              </Section>
            )}
          </div>
        </div>
      )}

      {tab === "graph" && (
        <Section
          title="表关系与模块依赖"
          description={
            graphData?.snapshot.commit
              ? `来自版本化模型定义，commit ${graphData.snapshot.commit.slice(0, 7)}。线型区分证据强度。`
              : "来自版本化模型定义，线型区分证据强度。"
          }
          actions={
            <div className="row">
              <Select
                style={{ height: 28, width: 180 }}
                value={graphTemplate}
                disabled={busy}
                onChange={(e) => {
                  const next = e.target.value as (typeof GRAPH_TEMPLATES)[number]["id"];
                  setGraphTemplate(next);
                  void handleQueryGraph(next);
                }}
              >
                {GRAPH_TEMPLATES.map((tpl) => (
                  <option key={tpl.id} value={tpl.id}>
                    {tpl.label}
                  </option>
                ))}
              </Select>
              <Button
                size="sm"
                variant="primary"
                disabled={busy}
                onClick={() => void handleQueryGraph(graphTemplate)}
              >
                查询
              </Button>
            </div>
          }
        >
          {!graphData ? (
            <div className="faint small">点击「查询」获取结构化表关系与模块依赖图谱。</div>
          ) : (
            <div className="col" style={{ gap: 12 }}>
              <svg
                className="graph"
                viewBox={`0 0 660 ${Math.max(220, Math.ceil(graphData.nodes.length / 3) * 95 + 30)}`}
                role="img"
                aria-label="数据模型图谱"
              >
                <defs>
                  <marker
                    id="rj-graph-arr"
                    viewBox="0 0 10 10"
                    refX="9"
                    refY="5"
                    markerWidth="7"
                    markerHeight="7"
                    orient="auto"
                  >
                    <path d="M0 0 10 5 0 10z" fill="var(--text-3)" />
                  </marker>
                </defs>

                {graphData.edges.map((edge) => {
                  const from = nodePositions.get(edge.from_id);
                  const to = nodePositions.get(edge.to_id);
                  if (!from || !to) return null;
                  const stroke =
                    edge.relation_kind === "ddl_fk"
                      ? "var(--ok)"
                      : edge.relation_kind === "inferred_join"
                        ? "var(--warn)"
                        : "var(--info)";
                  const dash =
                    edge.relation_kind === "inferred_join"
                      ? "2 5"
                      : edge.relation_kind === "orm_mapping"
                        ? "7 5"
                        : undefined;
                  return (
                    <line
                      key={edge.edge_id}
                      x1={from.x + 80}
                      y1={from.y + 25}
                      x2={to.x + 80}
                      y2={to.y + 25}
                      stroke={stroke}
                      strokeWidth="2"
                      strokeDasharray={dash}
                      markerEnd="url(#rj-graph-arr)"
                    />
                  );
                })}

                {graphData.nodes.map((node) => {
                  const pos = nodePositions.get(node.node_id) ?? { x: 30, y: 30 };
                  return (
                    <g key={node.node_id}>
                      <rect
                        x={pos.x}
                        y={pos.y}
                        width={168}
                        height={50}
                        rx={9}
                        fill="var(--surface)"
                        stroke="var(--line-strong)"
                      />
                      <text
                        x={pos.x + 12}
                        y={pos.y + 22}
                        fontFamily="var(--mono)"
                        fontSize="12.5"
                        fill="var(--text)"
                      >
                        {node.label}
                      </text>
                      <text x={pos.x + 12} y={pos.y + 39} fontSize="11.5" fill="var(--text-3)">
                        {node.subtitle || node.kind}
                      </text>
                    </g>
                  );
                })}
              </svg>

              <div className="row small" style={{ gap: 16, flexWrap: "wrap" }}>
                <span>── 数据库外键（事实）</span>
                <span style={{ color: "var(--info)" }}>- - ORM 映射（无约束）</span>
                <span style={{ color: "var(--warn)" }}>··· 推测关联（需核实）</span>
              </div>

              {graphData.edges.length > 0 && (
                <div className="col" style={{ gap: 6 }}>
                  {graphData.edges.map((edge) => (
                    <div
                      key={edge.edge_id}
                      className="row small"
                      style={{
                        padding: "8px 10px",
                        border: "1px solid var(--line)",
                        borderRadius: "var(--r)",
                        flexWrap: "wrap",
                      }}
                    >
                      <Pill
                        tone={
                          edge.relation_kind === "ddl_fk"
                            ? "ok"
                            : edge.relation_kind === "inferred_join"
                              ? "warn"
                              : "info"
                        }
                      >
                        {RELATION_LABELS[edge.relation_kind] ?? edge.relation_kind}
                      </Pill>
                      <b className="mono">
                        {edge.from_id} → {edge.to_id}
                      </b>
                      <span>{edge.label}</span>
                      {edge.disclaimer && (
                        <span className="faint grow" style={{ textAlign: "right" }}>
                          {edge.disclaimer}
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </Section>
      )}

      {tab === "documents" && (
        <Section
          title="已上传项目文档"
          description="上传至本项目的业务与设计文档会自动进入解析，完成后可在统一检索中实时命中。"
          actions={
            <Button
              size="sm"
              disabled={busy || loadingDocs || !overview?.can_read_knowledge}
              onClick={() => void loadDocuments()}
            >
              {loadingDocs ? "刷新中..." : "刷新状态"}
            </Button>
          }
        >
          {docActionNotice && (
            <div style={{ marginBottom: 10 }}>
              <Notice tone="ok">{docActionNotice}</Notice>
            </div>
          )}
          {docActionError && (
            <div style={{ marginBottom: 10 }}>
              <Notice tone="bad">{docActionError}</Notice>
            </div>
          )}
          {docsError ? (
            <Notice tone="bad">
              <div className="row" style={{ gap: 10, alignItems: "center", flexWrap: "wrap" }}>
                <span className="grow">{docsError}</span>
                <Button
                  size="sm"
                  disabled={busy || loadingDocs}
                  onClick={() => void loadDocuments()}
                >
                  重试
                </Button>
              </div>
            </Notice>
          ) : documents.length === 0 ? (
            <Notice>
              {loadingDocs
                ? "正在加载本项目已上传文档..."
                : "当前项目暂无已上传文档，点击右上角「上传文档」添加业务规范、需求说明或设计资料。"}
            </Notice>
          ) : (
            <div className="col" style={{ gap: 8 }}>
              {documents.map((doc) => {
                const stMeta = getDocParseStatusMeta(doc.parse_status);
                const confirming = confirmDeleteDocId === doc.doc_id;
                const deleting = deletingDocId === doc.doc_id;
                return (
                  <div
                    key={doc.doc_id}
                    className="col"
                    style={{
                      gap: 6,
                      padding: "10px 12px",
                      border: "1px solid var(--line)",
                      borderRadius: "var(--r)",
                    }}
                  >
                    <div className="row" style={{ gap: 8, alignItems: "center" }}>
                      <Pill tone={stMeta.tone}>{stMeta.text}</Pill>
                      <b className="ellipsis grow" title={doc.title || doc.filename}>
                        {doc.title || doc.filename}
                      </b>
                      <span className="faint small" style={{ flex: "none" }}>
                        {formatFileSize(doc.byte_size)} · {formatRelativeTime(doc.created_at)}
                      </span>
                      {doc.can_delete && !confirming && (
                        <Button
                          size="sm"
                          disabled={busy || deleting}
                          onClick={() => {
                            setDocActionError(null);
                            setDocActionNotice(null);
                            setConfirmDeleteDocId(doc.doc_id);
                          }}
                        >
                          删除
                        </Button>
                      )}
                    </div>
                    {doc.filename && doc.filename !== doc.title && (
                      <div className="faint small ellipsis">{doc.filename}</div>
                    )}
                    {confirming && (
                      <Notice tone="warn">
                        <div className="row" style={{ gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                          <span className="grow">
                            确认删除文档「{doc.title || doc.filename}」？删除后将无法在统一检索中命中。
                          </span>
                          <Button
                            size="sm"
                            disabled={busy || deleting}
                            onClick={() => setConfirmDeleteDocId(null)}
                          >
                            取消
                          </Button>
                          <Button
                            size="sm"
                            variant="primary"
                            disabled={busy || deleting}
                            onClick={() => void handleDeleteDocument(doc)}
                          >
                            {deleting ? "删除中..." : "确认删除"}
                          </Button>
                        </div>
                      </Notice>
                    )}
                    {doc.parse_status === "failed" && (
                      <Notice tone="bad">解析失败：{formatDocumentParseFailure()}</Notice>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </Section>
      )}

      {tab === "links" && (
        <div className="col" style={{ gap: 10 }}>
          {(overview?.cached_links.length ?? 0) === 0 ? (
            <Notice>
              当前项目暂无受控链接缓存。在任务对话框中通过「+ → 添加链接」抓取后，会自动存入项目缓存并可在任务中引用。
            </Notice>
          ) : (
            overview?.cached_links.map((lk) => (
              <Section
                key={lk.attachment_id}
                title={
                  <div className="row">
                    <Pill tone="ok">HTTP {lk.status}</Pill>
                    <span className="ellipsis grow">{lk.final_url}</span>
                  </div>
                }
                description={`${formatFileSize(lk.byte_size)} · ${formatRelativeTime(lk.fetched_at)}`}
              >
                <div>{lk.governance_summary}</div>
              </Section>
            ))
          )}
        </div>
      )}
    </div>
  );
}
