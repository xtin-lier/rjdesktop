import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useMemo, useState } from "react";
import type { TaskSessionView } from "./TaskWorkspace";

export type ExportFormat = "markdown" | "docx" | "pdf" | "xlsx";

export interface SourceCitation {
  citation_id: string;
  source_type: string;
  source_id: string;
  title: string;
  location: string | null;
  excerpt: string | null;
  url: string | null;
  knowledge_snapshot_id: string | null;
  retrieved_at: string | null;
}

export interface EvidenceGap {
  gap_id: string;
  claim_or_section: string;
  reason: string;
  severity: string;
  resolved: boolean;
  resolution_note: string | null;
}

export interface ArtifactTable {
  title: string;
  headers: string[];
  rows: string[][];
}

export interface ArtifactProducer {
  actor_type: string;
  role_id: string;
  role_name: string;
  cli: string | null;
  model_id: string | null;
  upstream_resolved_model: string | null;
  run_id: string | null;
}

export interface InputArtifactRef {
  artifact_id: string;
  version: number;
  content_sha256: string;
}

export interface ArtifactVersion {
  artifact_id: string;
  version: number;
  project_id: string;
  task_id: string;
  account_id: string;
  kind: string;
  format: string;
  title: string;
  summary: string;
  body_markdown: string;
  tables: ArtifactTable[];
  citations: SourceCitation[];
  evidence_gaps: EvidenceGap[];
  input_versions: InputArtifactRef[];
  producer: ArtifactProducer;
  content_sha256: string;
  created_at: string;
}

export interface ReviewFinding {
  finding_id: string;
  severity: string;
  section: string;
  description: string;
  resolved: boolean;
}

export interface ArtifactReview {
  review_id: string;
  artifact_id: string;
  artifact_version: number;
  artifact_sha256: string;
  reviewer_type: string;
  reviewer_id: string;
  reviewer_name: string;
  cli: string | null;
  model_id: string | null;
  status: "approved" | "changes_requested" | "commented" | "stale";
  findings: ReviewFinding[];
  summary: string;
  created_at: string;
  stale_reason: string | null;
}

export interface AcceptanceRecord {
  acceptance_id: string;
  project_id: string;
  artifact_id: string;
  artifact_version: number;
  artifact_sha256: string;
  actor_account_id: string;
  actor_display_name: string;
  actor_type: "human" | "agent";
  decision: "accepted" | "rejected";
  comment: string | null;
  note_does_not_authorize_prod: boolean;
  accepted_at: string;
  cloud_synced: boolean;
}

export interface SharedArtifactReceipt {
  share_id: string;
  project_id: string;
  artifact_id: string;
  artifact_version: number;
  content_sha256: string;
  verified_sha256: string;
  idempotency_key: string;
  shared_by_account_id: string;
  shared_at: string;
  cloud_synced: boolean;
  status_message: string;
}

export interface ArtifactBundleView {
  artifact_id: string;
  project_id: string;
  task_id: string;
  title: string;
  kind: string;
  latest_version: number;
  versions: ArtifactVersion[];
  reviews: ArtifactReview[];
  acceptances: AcceptanceRecord[];
  shares: SharedArtifactReceipt[];
}

export interface DiffLine {
  kind: "context" | "added" | "removed";
  old_line: number | null;
  new_line: number | null;
  text: string;
}

export interface ArtifactDiff {
  artifact_id: string;
  from_version: number;
  to_version: number;
  from_sha256: string;
  to_sha256: string;
  added_lines: number;
  removed_lines: number;
  lines: DiffLine[];
  added_citations: SourceCitation[];
  removed_citations: SourceCitation[];
  resolved_gaps: EvidenceGap[];
  added_gaps: EvidenceGap[];
  summary: string;
}

export interface ExportResult {
  artifact_id: string;
  version: number;
  format: ExportFormat;
  file_path: string;
  file_name: string;
  size_bytes: number;
  sha256: string;
  pdf_font_mode: string | null;
  page_count: number | null;
  warnings: string[];
}

export type ArtifactTab = "content" | "diff" | "review" | "export";

interface ArtifactPanelProps {
  session: TaskSessionView;
  bundles: ArtifactBundleView[];
  activeTab: ArtifactTab;
  setActiveTab: (t: ArtifactTab) => void;
  selectedArtifactId: string | null;
  setSelectedArtifactId: (id: string | null) => void;
  busy: boolean;
  setBusy: (v: boolean) => void;
  setErrorMsg: (v: string | null) => void;
  onArtifactMutated: () => Promise<void>;
  onClose: () => void;
}

const EXPORT_OPTIONS: { format: ExportFormat; title: string; desc: string }[] = [
  { format: "markdown", title: "Markdown (.md)", desc: "纯文本结构化输出，含引用链接与缺口清单" },
  { format: "docx", title: "Word (.docx)", desc: "OOXML 标准文档，含标题防孤立与表格分页" },
  { format: "pdf", title: "PDF (.pdf)", desc: "A4 分页排版，嵌入 CJK 中文字体与目录映射" },
  { format: "xlsx", title: "Excel (.xlsx)", desc: "四工作表完整导出（概览、数据表、引用、缺口/审查）" },
];

export function ArtifactPanel({
  session,
  bundles,
  activeTab,
  setActiveTab,
  selectedArtifactId,
  setSelectedArtifactId,
  busy,
  setBusy,
  setErrorMsg,
  onArtifactMutated,
  onClose,
}: ArtifactPanelProps) {
  const activeBundle = useMemo(
    () => bundles.find((b) => b.artifact_id === selectedArtifactId) ?? bundles[0] ?? null,
    [bundles, selectedArtifactId],
  );

  const [selectedVersionNum, setSelectedVersionNum] = useState<number | null>(null);
  const [diffFromVer, setDiffFromVer] = useState<number>(1);
  const [diffToVer, setDiffToVer] = useState<number>(2);
  const [diffResult, setDiffResult] = useState<ArtifactDiff | null>(null);

  const [acceptComment, setAcceptComment] = useState("");
  const [reviewSummary, setReviewSummary] = useState("");
  const [reviewBlockingNote, setReviewBlockingNote] = useState("");

  const [exportFormat, setExportFormat] = useState<ExportFormat>("pdf");
  const [lastExport, setLastExport] = useState<ExportResult | null>(null);
  const [panelNotice, setPanelNotice] = useState<string | null>(null);

  const [showCreateForm, setShowCreateForm] = useState(false);
  const [draftArtifactTitle, setDraftArtifactTitle] = useState("");
  const [draftArtifactBody, setDraftArtifactBody] = useState("");
  const [draftGapReason, setDraftGapReason] = useState("");
  const [creatingNextVersionOf, setCreatingNextVersionOf] = useState<string | null>(null);

  useEffect(() => {
    if (!activeBundle) {
      setSelectedVersionNum(null);
      return;
    }
    setSelectedVersionNum(activeBundle.latest_version);
    if (activeBundle.versions.length >= 2) {
      setDiffFromVer(activeBundle.versions[activeBundle.versions.length - 2].version);
      setDiffToVer(activeBundle.latest_version);
    } else {
      setDiffFromVer(1);
      setDiffToVer(1);
    }
    setDiffResult(null);
  }, [activeBundle]);

  const activeVersion = useMemo(() => {
    if (!activeBundle) return null;
    return (
      activeBundle.versions.find((v) => v.version === selectedVersionNum) ??
      activeBundle.versions[activeBundle.versions.length - 1] ??
      null
    );
  }, [activeBundle, selectedVersionNum]);

  const runDiff = useCallback(async () => {
    if (!activeBundle || activeBundle.versions.length < 2) {
      setDiffResult(null);
      return;
    }
    setErrorMsg(null);
    setBusy(true);
    try {
      const diff = await invoke<ArtifactDiff>("diff_artifact_versions", {
        artifactId: activeBundle.artifact_id,
        fromVersion: diffFromVer,
        toVersion: diffToVer,
      });
      setDiffResult(diff);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }, [activeBundle, diffFromVer, diffToVer, setBusy, setErrorMsg]);

  useEffect(() => {
    if (activeTab === "diff" && activeBundle && activeBundle.versions.length >= 2) {
      void runDiff();
    }
  }, [activeTab, activeBundle, runDiff]);

  function openNewArtifactEditor(existing?: ArtifactBundleView) {
    if (existing) {
      const latest = existing.versions[existing.versions.length - 1];
      setCreatingNextVersionOf(existing.artifact_id);
      setDraftArtifactTitle(existing.title);
      setDraftArtifactBody(
        `${latest?.body_markdown ?? ""}\n\n## v${existing.latest_version + 1} 修订补充\n- 已补充核对口径与来源说明。`,
      );
      setDraftGapReason("");
    } else {
      setCreatingNextVersionOf(null);
      setDraftArtifactTitle(`${session.title === "新任务" ? "调研与分析" : session.title}报告`);
      setDraftArtifactBody(
        `# ${session.title} 成果摘要\n\n## 1. 核心结论\n已结合项目资料完成梳理，关键结论均标注来源引用 [cite-1]。\n\n## 2. 风险与待确认事项\n请结合下方证据缺口核查后决定是否接受本版本。`,
      );
      setDraftGapReason("待补齐最新季度原始台账样本与复核口径。");
    }
    setShowCreateForm(true);
  }

  async function handleSaveArtifactVersion() {
    if (!draftArtifactTitle.trim()) return;
    setErrorMsg(null);
    setPanelNotice(null);
    setBusy(true);
    try {
      const citations: SourceCitation[] = session.project_materials.slice(0, 3).map((m, idx) => ({
        citation_id: `cite-${idx + 1}`,
        source_type: "material",
        source_id: m,
        title: m,
        location: "materials/",
        excerpt: null,
        url: null,
        knowledge_snapshot_id: null,
        retrieved_at: new Date().toISOString(),
      }));
      if (citations.length === 0) {
        citations.push({
          citation_id: "cite-1",
          source_type: "knowledge",
          source_id: "ev-task-context",
          title: `${session.title} 会话输入`,
          location: `tasks/${session.task_id}`,
          excerpt: null,
          url: null,
          knowledge_snapshot_id: null,
          retrieved_at: new Date().toISOString(),
        });
      }
      const evidenceGaps: EvidenceGap[] = draftGapReason.trim()
        ? [
            {
              gap_id: "gap-1",
              claim_or_section: "证据缺口",
              reason: draftGapReason.trim(),
              severity: "warning",
              resolved: false,
              resolution_note: null,
            },
          ]
        : [];
      const created = await invoke<ArtifactBundleView>("create_task_artifact_version", {
        request: {
          task_id: session.task_id,
          artifact_id: creatingNextVersionOf,
          kind: `${session.mode}_artifact`,
          title: draftArtifactTitle.trim(),
          summary: `任务「${session.title}」产出的不可变成果版本`,
          body_markdown: draftArtifactBody,
          tables: [
            {
              title: "关键核查指标",
              headers: ["项目", "状态", "说明"],
              rows: [
                ["任务模式", session.mode, "按模式配置冻结版本执行"],
                ["引用来源数", String(citations.length), "均已校验项目内可见范围"],
                ["未补证据缺口", String(evidenceGaps.length), evidenceGaps[0]?.reason ?? "无"],
              ],
            },
          ],
          citations,
          evidence_gaps: evidenceGaps,
          input_versions: [],
          producer_role_id: session.participants[0]?.role_id ?? null,
        },
      });
      setShowCreateForm(false);
      setSelectedArtifactId(created.artifact_id);
      setSelectedVersionNum(created.latest_version);
      setPanelNotice(`已落盘不可变版本「${created.title} v${created.latest_version}」（旧版审查已自动标为过期）`);
      await onArtifactMutated();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSubmitReview() {
    if (!activeVersion || !reviewSummary.trim()) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const findings: ReviewFinding[] = reviewBlockingNote.trim()
        ? [
            {
              finding_id: `f-${Date.now()}`,
              severity: "blocking",
              section: "正文审查",
              description: reviewBlockingNote.trim(),
              resolved: false,
            },
          ]
        : [];
      await invoke<ArtifactBundleView>("submit_artifact_review", {
        request: {
          artifact_id: activeVersion.artifact_id,
          artifact_version: activeVersion.version,
          reviewer_type: "human",
          reviewer_id: null,
          reviewer_name: null,
          cli: null,
          model_id: null,
          status: findings.length > 0 ? "changes_requested" : "approved",
          findings,
          summary: reviewSummary.trim(),
        },
      });
      setReviewSummary("");
      setReviewBlockingNote("");
      setPanelNotice(`已记录对 v${activeVersion.version} 的审查结论`);
      await onArtifactMutated();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleResolveFinding(reviewId: string, findingId: string) {
    if (!activeBundle) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      await invoke<ArtifactBundleView>("resolve_artifact_finding", {
        artifactId: activeBundle.artifact_id,
        reviewId,
        findingId,
      });
      await onArtifactMutated();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleAccept(decision: "accepted" | "rejected") {
    if (!activeVersion) return;
    setErrorMsg(null);
    setPanelNotice(null);
    setBusy(true);
    try {
      await invoke<ArtifactBundleView>("accept_artifact_version", {
        request: {
          artifact_id: activeVersion.artifact_id,
          artifact_version: activeVersion.version,
          actor_type: "human",
          decision,
          comment: acceptComment.trim() || null,
        },
      });
      setAcceptComment("");
      setPanelNotice(
        decision === "accepted"
          ? `已接受「${activeVersion.title} v${activeVersion.version}」（绑定真人身份与 SHA-256，不等于生产发布许可）`
          : `已退回「${activeVersion.title} v${activeVersion.version}」`,
      );
      await onArtifactMutated();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleExport() {
    if (!activeVersion) return;
    setErrorMsg(null);
    setPanelNotice(null);
    setBusy(true);
    try {
      const res = await invoke<ExportResult>("export_artifact_version", {
        artifactId: activeVersion.artifact_id,
        version: activeVersion.version,
        format: exportFormat,
      });
      setLastExport(res);
      setPanelNotice(`已导出 ${res.file_name} 到项目 artifacts/exports/ 目录`);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleExplicitShare() {
    if (!activeVersion) return;
    setErrorMsg(null);
    setPanelNotice(null);
    setBusy(true);
    try {
      const updated = await invoke<ArtifactBundleView>("share_artifact_version", {
        artifactId: activeVersion.artifact_id,
        version: activeVersion.version,
      });
      const latestShare = updated.shares[updated.shares.length - 1];
      setPanelNotice(
        latestShare?.status_message ??
          `已显式共享 v${activeVersion.version} 到项目云端`,
      );
      await onArtifactMutated();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  const versionReviews = useMemo(
    () => activeBundle?.reviews.filter((r) => r.artifact_version === activeVersion?.version) ?? [],
    [activeBundle, activeVersion],
  );
  const olderReviews = useMemo(
    () => activeBundle?.reviews.filter((r) => r.artifact_version !== activeVersion?.version) ?? [],
    [activeBundle, activeVersion],
  );
  const versionAcceptance = useMemo(
    () =>
      activeBundle?.acceptances
        .slice()
        .reverse()
        .find((a) => a.artifact_version === activeVersion?.version) ?? null,
    [activeBundle, activeVersion],
  );
  const versionShare = useMemo(
    () =>
      activeBundle?.shares
        .slice()
        .reverse()
        .find((s) => s.artifact_version === activeVersion?.version) ?? null,
    [activeBundle, activeVersion],
  );

  return (
    <aside className="artifact-drawer">
      <div className="artifact-drawer-head">
        <div>
          <strong>成果与审查</strong>
          <div className="muted" style={{ fontSize: 11.5 }}>
            不可变 ArtifactVersion · 仅显式操作才共享至云端
          </div>
        </div>
        <div className="inline-row" style={{ marginTop: 0 }}>
          {session.state !== "draft" && (
            <button
              type="button"
              className="btn-inline"
              disabled={busy}
              onClick={() => openNewArtifactEditor(undefined)}
            >
              + 生成成果
            </button>
          )}
          <button type="button" className="btn-inline" onClick={onClose}>
            收起
          </button>
        </div>
      </div>

      {panelNotice && <div className="info-box">{panelNotice}</div>}

      {showCreateForm && (
        <div className="artifact-create-card">
          <div className="modal-head">
            <strong>{creatingNextVersionOf ? "基于当前成果生成新版本" : "生成任务成果版本"}</strong>
            <button type="button" className="btn-inline" onClick={() => setShowCreateForm(false)}>
              取消
            </button>
          </div>
          <label className="field">
            <span>成果标题</span>
            <input
              type="text"
              value={draftArtifactTitle}
              onChange={(e) => setDraftArtifactTitle(e.target.value)}
            />
          </label>
          <label className="field">
            <span>正文（Markdown）</span>
            <textarea
              rows={5}
              value={draftArtifactBody}
              onChange={(e) => setDraftArtifactBody(e.target.value)}
            />
          </label>
          <label className="field">
            <span>证据缺口说明（留空表示无缺口）</span>
            <input
              type="text"
              value={draftGapReason}
              onChange={(e) => setDraftGapReason(e.target.value)}
              placeholder="例如：2025 年全年差异率暂无原始凭证，待补"
            />
          </label>
          <div className="inline-row">
            <button
              type="button"
              className="primary-btn"
              disabled={busy || !draftArtifactTitle.trim()}
              onClick={() => void handleSaveArtifactVersion()}
            >
              保存不可变版本
            </button>
          </div>
        </div>
      )}

      {bundles.length === 0 ? (
        <div className="info-box">
          当前项目暂无已生成的成果。
          {session.state === "draft"
            ? "请先发送第一条任务消息启动会话，再生成成果版本。"
            : "可点击右上角「+ 生成成果」创建本任务的首个 ArtifactVersion。"}
        </div>
      ) : (
        <>
          <div className="artifact-selector-row">
            <select
              value={activeBundle?.artifact_id ?? ""}
              onChange={(e) => setSelectedArtifactId(e.target.value)}
            >
              {bundles.map((b) => (
                <option key={b.artifact_id} value={b.artifact_id}>
                  {b.title} (v{b.latest_version})
                </option>
              ))}
            </select>
            {activeBundle && (
              <select
                value={activeVersion?.version ?? activeBundle.latest_version}
                onChange={(e) => setSelectedVersionNum(Number(e.target.value))}
              >
                {activeBundle.versions.map((v) => (
                  <option key={v.version} value={v.version}>
                    v{v.version}
                  </option>
                ))}
              </select>
            )}
            {session.state !== "draft" && activeBundle && (
              <button
                type="button"
                className="btn-inline"
                disabled={busy}
                onClick={() => openNewArtifactEditor(activeBundle)}
              >
                + 新版本
              </button>
            )}
          </div>

          {activeVersion && (
            <div className="artifact-meta-strip">
              <span className="pill-tag">sha256: {activeVersion.content_sha256.slice(0, 12)}</span>
              <span className="pill-tag">{activeVersion.producer.role_name}</span>
              {versionAcceptance ? (
                <span
                  className={
                    versionAcceptance.decision === "accepted" ? "pill-ok" : "pill-warn"
                  }
                >
                  {versionAcceptance.decision === "accepted" ? "真人已接受" : "已退回"} ·{" "}
                  {versionAcceptance.actor_display_name}
                </span>
              ) : (
                <span className="pill-tag">待接受</span>
              )}
              <span className={versionShare ? "pill-ok" : "pill-tag"}>
                {versionShare ? "已显式共享" : "仅本地保存"}
              </span>
            </div>
          )}

          <div className="tab-row">
            {(
              [
                ["content", "正文与引用"],
                ["diff", "版本对比"],
                ["review", "审查与接受"],
                ["export", "导出与共享"],
              ] as [ArtifactTab, string][]
            ).map(([k, lbl]) => (
              <button
                key={k}
                type="button"
                className={`tab-btn ${activeTab === k ? "active" : ""}`}
                onClick={() => setActiveTab(k)}
              >
                {lbl}
              </button>
            ))}
          </div>

          {activeVersion && activeTab === "content" && (
            <div className="artifact-tab-body">
              <div className="artifact-section-box">
                <strong>摘要</strong>
                <p className="muted" style={{ fontSize: 12.5 }}>
                  {activeVersion.summary}
                </p>
              </div>
              <div className="artifact-section-box">
                <strong>正文（v{activeVersion.version}）</strong>
                <pre className="artifact-md-pre">{activeVersion.body_markdown}</pre>
              </div>
              {activeVersion.tables.length > 0 && (
                <div className="artifact-section-box">
                  <strong>结构化数据表</strong>
                  {activeVersion.tables.map((t) => (
                    <div key={t.title} style={{ marginTop: 6 }}>
                      <div style={{ fontSize: 12, fontWeight: 600 }}>{t.title}</div>
                      <table className="mini-table">
                        <thead>
                          <tr>
                            {t.headers.map((h) => (
                              <th key={h}>{h}</th>
                            ))}
                          </tr>
                        </thead>
                        <tbody>
                          {t.rows.map((r, idx) => (
                            <tr key={idx}>
                              {r.map((c, cIdx) => (
                                <td key={cIdx}>{c}</td>
                              ))}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ))}
                </div>
              )}
              <div className="artifact-section-box">
                <strong>来源引用（{activeVersion.citations.length}）</strong>
                {activeVersion.citations.length === 0 ? (
                  <div className="muted" style={{ fontSize: 12 }}>
                    无引用记录
                  </div>
                ) : (
                  activeVersion.citations.map((c) => (
                    <div key={c.citation_id} className="citation-item">
                      <span className="pill-tag">{c.citation_id}</span>{" "}
                      <strong>{c.title}</strong> ({c.source_type}: <code>{c.source_id}</code>
                      {c.location ? ` @ ${c.location}` : ""})
                    </div>
                  ))
                )}
              </div>
              <div className="artifact-section-box">
                <strong>证据缺口（{activeVersion.evidence_gaps.length}）</strong>
                {activeVersion.evidence_gaps.length === 0 ? (
                  <div className="muted" style={{ fontSize: 12 }}>
                    无待补证据缺口
                  </div>
                ) : (
                  activeVersion.evidence_gaps.map((g) => (
                    <div
                      key={g.gap_id}
                      className={g.resolved ? "info-box" : "warn-banner"}
                      style={{ marginTop: 6 }}
                    >
                      <strong>
                        [{g.gap_id}][{g.resolved ? "已解决" : "待补齐"}] {g.claim_or_section}：
                      </strong>
                      {g.reason}
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {activeBundle && activeTab === "diff" && (
            <div className="artifact-tab-body">
              {activeBundle.versions.length < 2 ? (
                <div className="info-box">
                  当前成果只有 1 个版本（v1），点击上方「+ 新版本」生成 v2 后即可进行版本对比。
                </div>
              ) : (
                <>
                  <div className="inline-row" style={{ marginTop: 0 }}>
                    <select
                      value={diffFromVer}
                      onChange={(e) => setDiffFromVer(Number(e.target.value))}
                    >
                      {activeBundle.versions.map((v) => (
                        <option key={v.version} value={v.version}>
                          基准 v{v.version}
                        </option>
                      ))}
                    </select>
                    <span>→</span>
                    <select
                      value={diffToVer}
                      onChange={(e) => setDiffToVer(Number(e.target.value))}
                    >
                      {activeBundle.versions.map((v) => (
                        <option key={v.version} value={v.version}>
                          目标 v{v.version}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      className="btn-inline"
                      disabled={busy}
                      onClick={() => void runDiff()}
                    >
                      对比
                    </button>
                  </div>
                  {diffResult && (
                    <div className="artifact-section-box">
                      <div className="muted" style={{ fontSize: 12, marginBottom: 8 }}>
                        {diffResult.summary}
                      </div>
                      <div className="diff-box">
                        {diffResult.lines.map((ln, idx) => (
                          <div key={idx} className={`diff-line diff-${ln.kind}`}>
                            <span className="diff-gutter">
                              {ln.kind === "added" ? "+" : ln.kind === "removed" ? "-" : " "}
                            </span>
                            <span>{ln.text}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>
          )}

          {activeVersion && activeTab === "review" && (
            <div className="artifact-tab-body">
              <div className="artifact-section-box">
                <strong>当前版本 v{activeVersion.version} 审查记录</strong>
                {versionReviews.length === 0 ? (
                  <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
                    暂无针对 v{activeVersion.version} 的审查记录。
                  </div>
                ) : (
                  versionReviews.map((r) => (
                    <div key={r.review_id} className="review-card">
                      <div>
                        <strong>{r.reviewer_name}</strong> · <span className="pill-tag">{r.status}</span>
                      </div>
                      <div style={{ fontSize: 12.5 }}>{r.summary}</div>
                      {r.findings.map((f) => (
                        <div key={f.finding_id} className="finding-row">
                          <span>
                            [{f.severity}][{f.resolved ? "已解决" : "未解决"}] {f.section}：{f.description}
                          </span>
                          {!f.resolved && (
                            <button
                              type="button"
                              className="btn-inline"
                              disabled={busy}
                              onClick={() => void handleResolveFinding(r.review_id, f.finding_id)}
                            >
                              标为已解决
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  ))
                )}

                {olderReviews.length > 0 && (
                  <div style={{ marginTop: 8 }}>
                    <div className="muted" style={{ fontSize: 11.5 }}>
                      历史版本审查（保留并已标为过期）：
                    </div>
                    {olderReviews.map((r) => (
                      <div key={r.review_id} className="review-card stale">
                        <span>
                          v{r.artifact_version} · {r.reviewer_name} ·{" "}
                          <span className="pill-warn">已过期</span>
                        </span>
                        <div className="muted" style={{ fontSize: 11.5 }}>
                          {r.stale_reason ?? r.summary}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="artifact-section-box">
                <strong>补充审查意见</strong>
                <input
                  type="text"
                  value={reviewSummary}
                  onChange={(e) => setReviewSummary(e.target.value)}
                  placeholder="输入审查结论"
                  style={{ marginTop: 6 }}
                />
                <input
                  type="text"
                  value={reviewBlockingNote}
                  onChange={(e) => setReviewBlockingNote(e.target.value)}
                  placeholder="可选：阻塞项描述（需解决或真人附理由才可接受）"
                  style={{ marginTop: 6 }}
                />
                <div className="inline-row">
                  <button
                    type="button"
                    className="btn-inline"
                    disabled={busy || !reviewSummary.trim()}
                    onClick={() => void handleSubmitReview()}
                  >
                    提交审查
                  </button>
                </div>
              </div>

              <div className="artifact-section-box">
                <strong>人类接受（绑定真人身份、版本 v{activeVersion.version}、项目与时间）</strong>
                <p className="muted" style={{ fontSize: 11.5, marginTop: 4 }}>
                  接受文档不等于许可发布生产环境；Agent 不能代为接受。
                </p>
                <input
                  type="text"
                  value={acceptComment}
                  onChange={(e) => setAcceptComment(e.target.value)}
                  placeholder="接受备注或例外说明（有未解决阻塞项时必填）"
                  style={{ marginTop: 6 }}
                />
                <div className="inline-row">
                  <button
                    type="button"
                    className="primary-btn"
                    disabled={busy}
                    onClick={() => void handleAccept("accepted")}
                  >
                    接受 v{activeVersion.version}
                  </button>
                  <button
                    type="button"
                    className="btn-inline danger-btn"
                    disabled={busy}
                    onClick={() => void handleAccept("rejected")}
                  >
                    退回 v{activeVersion.version}
                  </button>
                </div>
              </div>
            </div>
          )}

          {activeVersion && activeTab === "export" && (
            <div className="artifact-tab-body">
              <div className="artifact-section-box">
                <strong>四格式导出（D07 · 写入 artifacts/exports/）</strong>
                <div className="export-grid">
                  {EXPORT_OPTIONS.map((opt) => (
                    <button
                      key={opt.format}
                      type="button"
                      className={`mode-pick-card ${exportFormat === opt.format ? "active" : ""}`}
                      onClick={() => setExportFormat(opt.format)}
                    >
                      <strong>{opt.title}</strong>
                      <span className="muted" style={{ fontSize: 11.5 }}>
                        {opt.desc}
                      </span>
                    </button>
                  ))}
                </div>
                <div className="inline-row">
                  <button
                    type="button"
                    className="primary-btn"
                    disabled={busy}
                    onClick={() => void handleExport()}
                  >
                    导出 v{activeVersion.version} 为 {exportFormat.toUpperCase()}
                  </button>
                </div>
                {lastExport && (
                  <div className="info-box" style={{ marginTop: 8 }}>
                    <div>
                      <strong>导出成功：</strong>
                      <code>{lastExport.file_name}</code> ({lastExport.size_bytes} bytes)
                    </div>
                    <div style={{ fontSize: 11.5, wordBreak: "break-all" }}>
                      路径：<code>{lastExport.file_path}</code>
                    </div>
                    {lastExport.pdf_font_mode && (
                      <div style={{ fontSize: 11.5 }}>
                        PDF 字体：{lastExport.pdf_font_mode} · 页数：{lastExport.page_count}
                      </div>
                    )}
                    {lastExport.warnings.map((w) => (
                      <div key={w} className="warn-text">
                        提示：{w}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="artifact-section-box">
                <strong>显式共享至项目云端（01 §10 / D08）</strong>
                <p className="muted" style={{ fontSize: 12, marginTop: 4 }}>
                  成果默认只保存在本机 workspace；仅当你点击下方按钮时，才按幂等键上传当前版本并由服务端重算
                  SHA-256，不会自动上传其他材料或任务日志。
                </p>
                <div className="inline-row">
                  <button
                    type="button"
                    className="primary-btn"
                    disabled={busy}
                    onClick={() => void handleExplicitShare()}
                  >
                    显式共享 v{activeVersion.version} 到云端
                  </button>
                </div>
                {versionShare && (
                  <div className="info-box" style={{ marginTop: 8 }}>
                    <div>{versionShare.status_message}</div>
                    <div style={{ fontSize: 11.5 }}>
                      SHA-256 核对：<code>{versionShare.verified_sha256}</code>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </>
      )}
    </aside>
  );
}
