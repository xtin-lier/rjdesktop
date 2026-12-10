import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useMemo, useState } from "react";
import type { TaskSessionView } from "./TaskWorkspace";
import {
  Button,
  Field,
  Icon,
  IconButton,
  Input,
  Modal,
  Notice,
  Pill,
  SegmentedControl,
  Select,
  Tag,
  Textarea,
} from "./ui";
import { abbreviatePath, cliDisplayName, formatFileSize, formatRelativeTime } from "../utils/formatters";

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
  embedded?: boolean;
}

const EXPORT_OPTIONS: { format: ExportFormat; title: string; desc: string }[] = [
  { format: "markdown", title: "Markdown", desc: "纯文本结构化输出，含引用与来源列表" },
  { format: "docx", title: "Word（DOCX）", desc: "标准文档格式，含标题防孤立与表格分页" },
  { format: "pdf", title: "PDF", desc: "A4 分页排版，随包中文字体与目录映射" },
  { format: "xlsx", title: "Excel（XLSX）", desc: "多工作表完整导出（概览、数据表、引用与审查）" },
];

const REVIEW_STATUS_META: Record<string, { label: string; tone: "ok" | "warn" | "info" | "neutral" }> = {
  approved: { label: "通过", tone: "ok" },
  changes_requested: { label: "需修改", tone: "warn" },
  commented: { label: "有批注", tone: "info" },
  stale: { label: "已过期", tone: "warn" },
};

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
  embedded = false,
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
  const [exportModalOpen, setExportModalOpen] = useState(false);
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
        `# ${session.title} 成果摘要\n\n## 1. 核心结论\n已结合项目资料完成梳理，关键结论均标注来源引用。\n\n## 2. 风险与待确认事项\n请结合下方证据缺口核查后决定是否接受本版本。`,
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
          location: "本任务上下文",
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
          summary: `任务「${session.title}」产出的成果版本`,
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
      setPanelNotice(`已保存「${created.title}」v${created.latest_version}（旧版审查已自动标为过期）`);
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
          ? `已接受「${activeVersion.title}」v${activeVersion.version}。接受只代表认可这一版内容，不等于允许发布或提交。`
          : `已退回「${activeVersion.title}」v${activeVersion.version}`,
      );
      await onArtifactMutated();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleExport(): Promise<boolean> {
    if (!activeVersion) return false;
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
      return true;
    } catch (err) {
      setErrorMsg(String(err));
      return false;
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
      setPanelNotice(latestShare?.status_message ?? `已显式共享 v${activeVersion.version} 到项目云端`);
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

  const unresolvedBlocking = versionReviews.some((r) =>
    r.findings.some((f) => !f.resolved && f.severity === "blocking"),
  );

  const contentNode = (
    <div className="col" style={{ gap: 12 }}>
      {!embedded && (
        <div className="row">
          <strong className="grow">成果与审查</strong>
          {session.state !== "draft" && (
            <Button size="sm" disabled={busy} onClick={() => openNewArtifactEditor(undefined)}>
              <Icon name="plus" size="sm" />
              生成成果
            </Button>
          )}
          <IconButton icon="x" label="收起" onClick={onClose} />
        </div>
      )}

      {panelNotice && <Notice tone="ok">{panelNotice}</Notice>}

      {bundles.length === 0 ? (
        <div className="col" style={{ gap: 12, padding: "24px 8px", textAlign: "center", alignItems: "center" }}>
          <div className="faint">
            {session.state === "draft"
              ? "发送第一条任务消息后，角色产出的成果会出现在这里。"
              : "角色还在工作，成果生成后会出现在这里。"}
          </div>
          {session.state !== "draft" && (
            <Button size="sm" disabled={busy} onClick={() => openNewArtifactEditor(undefined)}>
              <Icon name="plus" size="sm" />
              生成成果
            </Button>
          )}
        </div>
      ) : (
        <>
          {/* Bundle selector (only shown when multiple artifacts exist) */}
          {bundles.length > 1 && (
            <Select
              value={activeBundle?.artifact_id ?? ""}
              onChange={(e) => setSelectedArtifactId(e.target.value)}
            >
              {bundles.map((b) => (
                <option key={b.artifact_id} value={b.artifact_id}>
                  {b.title} (v{b.latest_version})
                </option>
              ))}
            </Select>
          )}

          {/* Prototype v2.1 ver-bar */}
          {activeBundle && activeVersion && (
            <div className="ver-bar">
              <b className="grow ellipsis" title={activeBundle.title}>
                {activeBundle.title}
              </b>
              {activeBundle.versions.length > 1 ? (
                <div className="ver-sel">
                  {activeBundle.versions.map((v) => (
                    <button
                      key={v.version}
                      type="button"
                      className={v.version === activeVersion.version ? "on" : ""}
                      onClick={() => setSelectedVersionNum(v.version)}
                    >
                      v{v.version}
                    </button>
                  ))}
                </div>
              ) : (
                <Tag>v{activeVersion.version}</Tag>
              )}
              {session.state !== "draft" && (
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={busy}
                  onClick={() => openNewArtifactEditor(activeBundle)}
                  title="基于当前成果生成新版本"
                >
                  <Icon name="plus" size="sm" />
                  新版本
                </Button>
              )}
            </div>
          )}

          {/* Compact sub-tab switcher */}
          <div className="row">
            <SegmentedControl
              value={activeTab}
              onChange={setActiveTab}
              options={[
                { value: "content", label: "正文" },
                { value: "diff", label: "对比" },
                {
                  value: "review",
                  label: versionReviews.length > 0 ? `审查 (${versionReviews.length})` : "审查",
                },
                { value: "export", label: "导出" },
              ]}
            />
            {embedded && session.state !== "draft" && (
              <>
                <span className="grow" />
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={busy}
                  onClick={() => openNewArtifactEditor(undefined)}
                >
                  <Icon name="plus" size="sm" />
                  新成果
                </Button>
              </>
            )}
          </div>

          {activeVersion && activeTab === "content" && (
            <>
              <div className="doc">
                <h2>{activeVersion.title}</h2>
                <div className="faint small" style={{ marginBottom: 12 }}>
                  {activeVersion.producer.role_name}
                  {activeVersion.producer.cli ? ` · ${cliDisplayName(activeVersion.producer.cli)}` : ""}
                  {activeVersion.producer.model_id ? ` · ${activeVersion.producer.model_id}` : ""}
                  {` · v${activeVersion.version}`}
                  {activeVersion.created_at ? ` · ${formatRelativeTime(activeVersion.created_at)}` : ""}
                </div>

                {activeVersion.summary && (
                  <p className="muted" style={{ marginBottom: 10 }}>
                    {activeVersion.summary}
                  </p>
                )}

                <pre>{activeVersion.body_markdown}</pre>

                {activeVersion.tables.length > 0 && (
                  <div className="col" style={{ gap: 10, marginTop: 14 }}>
                    {activeVersion.tables.map((t) => (
                      <div key={t.title}>
                        <h3>{t.title}</h3>
                        <table className="tbl">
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

                {activeVersion.evidence_gaps.length > 0 && (
                  <div style={{ marginTop: 14 }}>
                    <h3>证据缺口</h3>
                    {activeVersion.evidence_gaps.map((g) => (
                      <p key={g.gap_id}>
                        <span className={g.resolved ? "pill ok" : "gap-note"}>
                          {g.claim_or_section}：{g.reason}
                          {g.resolved ? "（已解决）" : "（待补）"}
                        </span>
                      </p>
                    ))}
                  </div>
                )}
              </div>

              {/* Sticky Accept / Export / Share bar matching prototype v2.1 */}
              <div className="accept-bar">
                {versionAcceptance?.decision === "accepted" ? (
                  <>
                    <Notice tone="ok">
                      <b>你已接受 v{activeVersion.version}。</b>
                      接受只代表认可这一版内容，不等于允许发布或提交。
                    </Notice>
                    <div className="row">
                      <Button size="sm" onClick={() => setExportModalOpen(true)}>
                        <Icon name="download" size="sm" />
                        导出
                      </Button>
                      {versionShare ? (
                        <Pill tone="info">已共享到项目云端</Pill>
                      ) : (
                        <Button size="sm" disabled={busy} onClick={() => void handleExplicitShare()}>
                          <Icon name="share" size="sm" />
                          共享到项目云端
                        </Button>
                      )}
                    </div>
                  </>
                ) : (
                  <>
                    {unresolvedBlocking && (
                      <Notice tone="warn">
                        <b>审查中存在未解决阻断项。</b>请先到「审查」标签标为已解决，或在审查页附理由接受。
                      </Notice>
                    )}
                    {activeBundle && activeVersion.version < activeBundle.latest_version && (
                      <div className="faint small">你正在看旧版本 v{activeVersion.version}。</div>
                    )}
                    <div className="row">
                      <Button
                        variant="primary"
                        size="sm"
                        disabled={busy || unresolvedBlocking}
                        onClick={() => void handleAccept("accepted")}
                      >
                        <Icon name="check" size="sm" />
                        接受 v{activeVersion.version}
                      </Button>
                      <Button size="sm" onClick={() => setExportModalOpen(true)}>
                        <Icon name="download" size="sm" />
                        导出
                      </Button>
                      {versionShare ? (
                        <Pill tone="info">已共享</Pill>
                      ) : (
                        <Button size="sm" disabled={busy} onClick={() => void handleExplicitShare()}>
                          <Icon name="share" size="sm" />
                          共享到云端
                        </Button>
                      )}
                    </div>
                    <div className="faint small">
                      成果默认只保存在本机工作区；共享到云端需要你单独操作。
                    </div>
                  </>
                )}
              </div>
            </>
          )}

          {activeBundle && activeTab === "diff" && (
            <div className="col" style={{ gap: 10 }}>
              {activeBundle.versions.length < 2 ? (
                <Notice>
                  当前成果只有 1 个版本（v1），生成新版本后即可对比差异。
                </Notice>
              ) : (
                <>
                  <div className="row">
                    <Select
                      style={{ height: 28 }}
                      value={diffFromVer}
                      onChange={(e) => setDiffFromVer(Number(e.target.value))}
                    >
                      {activeBundle.versions.map((v) => (
                        <option key={v.version} value={v.version}>
                          基准 v{v.version}
                        </option>
                      ))}
                    </Select>
                    <span className="faint">→</span>
                    <Select
                      style={{ height: 28 }}
                      value={diffToVer}
                      onChange={(e) => setDiffToVer(Number(e.target.value))}
                    >
                      {activeBundle.versions.map((v) => (
                        <option key={v.version} value={v.version}>
                          目标 v{v.version}
                        </option>
                      ))}
                    </Select>
                    <Button size="sm" disabled={busy} onClick={() => void runDiff()}>
                      对比
                    </Button>
                  </div>
                  {diffResult && (
                    <>
                      <div className="faint small">{diffResult.summary}</div>
                      <div className="diff-box">
                        {diffResult.lines.map((ln, idx) => (
                          <div key={idx} className={`diff-line diff-${ln.kind}`}>
                            <span>{ln.kind === "added" ? "+" : ln.kind === "removed" ? "-" : " "}</span>
                            <span className="grow">{ln.text}</span>
                          </div>
                        ))}
                      </div>
                    </>
                  )}
                </>
              )}
            </div>
          )}

          {activeVersion && activeTab === "review" && (
            <div className="col" style={{ gap: 12 }}>
              <div className="review-col">
                <h4>
                  <span className="grow">v{activeVersion.version} 审查记录</span>
                  {versionAcceptance && (
                    <Pill tone={versionAcceptance.decision === "accepted" ? "ok" : "bad"}>
                      {versionAcceptance.decision === "accepted" ? "已接受" : "已退回"} ·{" "}
                      {versionAcceptance.actor_display_name}
                    </Pill>
                  )}
                </h4>
                {versionReviews.length === 0 ? (
                  <div className="faint small">暂无针对 v{activeVersion.version} 的审查记录。</div>
                ) : (
                  versionReviews.map((r) => {
                    const st = REVIEW_STATUS_META[r.status] ?? { label: r.status, tone: "neutral" as const };
                    return (
                      <div key={r.review_id} className="col" style={{ gap: 6, paddingTop: 6, borderTop: "1px solid var(--line)" }}>
                        <div className="row">
                          <b className="small grow">{r.reviewer_name}</b>
                          <Pill tone={st.tone}>{st.label}</Pill>
                        </div>
                        <div className="small">{r.summary}</div>
                        {r.findings.map((f) => (
                          <div key={f.finding_id} className="issue">
                            <span className={`sev ${f.resolved ? "note" : f.severity === "blocking" ? "major" : "minor"}`}>
                              {f.resolved ? "已解决" : f.severity === "blocking" ? "重要" : "一般"}
                            </span>
                            <span className="grow">
                              {f.section}：{f.description}
                            </span>
                            {!f.resolved && (
                              <Button
                                size="sm"
                                disabled={busy}
                                onClick={() => void handleResolveFinding(r.review_id, f.finding_id)}
                              >
                                标为已解决
                              </Button>
                            )}
                          </div>
                        ))}
                      </div>
                    );
                  })
                )}

                {olderReviews.length > 0 && (
                  <div className="col" style={{ gap: 4, marginTop: 10, paddingTop: 8, borderTop: "1px dashed var(--line)" }}>
                    <div className="faint micro">历史版本审查（已标为过期）</div>
                    {olderReviews.map((r) => (
                      <div key={r.review_id} className="row small muted">
                        <span>
                          v{r.artifact_version} · {r.reviewer_name}
                        </span>
                        <Pill tone="warn">已过期</Pill>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="card">
                <div className="card-h">补充审查意见</div>
                <div className="card-b col" style={{ gap: 8 }}>
                  <Input
                    value={reviewSummary}
                    onChange={(e) => setReviewSummary(e.target.value)}
                    placeholder="输入审查结论"
                  />
                  <Input
                    value={reviewBlockingNote}
                    onChange={(e) => setReviewBlockingNote(e.target.value)}
                    placeholder="可选：阻断项说明（需解决或附理由才能接受）"
                  />
                </div>
                <div className="card-f">
                  <span className="grow" />
                  <Button
                    size="sm"
                    disabled={busy || !reviewSummary.trim()}
                    onClick={() => void handleSubmitReview()}
                  >
                    提交审查
                  </Button>
                </div>
              </div>

              <div className="card">
                <div className="card-h">人类接受 · v{activeVersion.version}</div>
                <div className="card-b col" style={{ gap: 8 }}>
                  <div className="faint small">
                    接受只代表认可这一版内容，不等于允许发布或提交；角色不能代为接受。
                  </div>
                  <Input
                    value={acceptComment}
                    onChange={(e) => setAcceptComment(e.target.value)}
                    placeholder="接受备注或例外说明（有未解决阻断项时必填）"
                  />
                </div>
                <div className="card-f">
                  <span className="grow" />
                  <Button
                    size="sm"
                    variant="danger"
                    disabled={busy}
                    onClick={() => void handleAccept("rejected")}
                  >
                    退回
                  </Button>
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={busy}
                    onClick={() => void handleAccept("accepted")}
                  >
                    <Icon name="check" size="sm" />
                    接受 v{activeVersion.version}
                  </Button>
                </div>
              </div>
            </div>
          )}

          {activeVersion && activeTab === "export" && (
            <div className="col" style={{ gap: 12 }}>
              <div className="card">
                <div className="card-h">导出到本地</div>
                <div className="card-b col" style={{ gap: 8 }}>
                  {EXPORT_OPTIONS.map((opt) => (
                    <button
                      key={opt.format}
                      type="button"
                      className={`choice ${exportFormat === opt.format ? "on" : ""}`}
                      style={{ marginBottom: 0 }}
                      onClick={() => setExportFormat(opt.format)}
                    >
                      <span className="radio" />
                      <div>
                        <b>{opt.title}</b>
                        <div className="faint small">{opt.desc}</div>
                      </div>
                    </button>
                  ))}
                  {lastExport && (
                    <Notice tone="ok">
                      <div>
                        <b>已导出 {lastExport.file_name}</b>（{formatFileSize(lastExport.size_bytes)}）
                        <div className="mono small" title={lastExport.file_path}>
                          {abbreviatePath(lastExport.file_path)}
                        </div>
                        {lastExport.warnings.map((w) => (
                          <div key={w} className="small">
                            {w}
                          </div>
                        ))}
                      </div>
                    </Notice>
                  )}
                </div>
                <div className="card-f">
                  <span className="faint small grow">写入 workspace 的 artifacts/exports/ 目录</span>
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={busy}
                    onClick={() => void handleExport()}
                  >
                    <Icon name="download" size="sm" />
                    导出 {exportFormat.toUpperCase()}
                  </Button>
                </div>
              </div>

              <div className="card">
                <div className="card-h">共享到项目云端</div>
                <div className="card-b col" style={{ gap: 8 }}>
                  <div className="faint small">
                    成果默认只保存在本机工作区；只有你主动点击下方按钮时，才会将当前版本共享到项目云端。
                  </div>
                  {versionShare && (
                    <Notice tone="ok">
                      <div>{versionShare.status_message}</div>
                    </Notice>
                  )}
                </div>
                <div className="card-f">
                  <span className="grow" />
                  <Button
                    size="sm"
                    disabled={busy}
                    onClick={() => void handleExplicitShare()}
                  >
                    <Icon name="share" size="sm" />
                    共享 v{activeVersion.version} 到项目云端
                  </Button>
                </div>
              </div>
            </div>
          )}
        </>
      )}

      {/* Create / New Version Modal */}
      <Modal
        open={showCreateForm}
        onClose={() => setShowCreateForm(false)}
        title={creatingNextVersionOf ? "基于当前成果生成新版本" : "生成任务成果"}
        footer={
          <>
            <span className="grow" />
            <Button onClick={() => setShowCreateForm(false)}>取消</Button>
            <Button
              variant="primary"
              loading={busy}
              disabled={busy || !draftArtifactTitle.trim()}
              onClick={() => void handleSaveArtifactVersion()}
            >
              保存版本
            </Button>
          </>
        }
      >
        <div className="col" style={{ gap: 12 }}>
          <Field label="成果标题">
            <Input
              value={draftArtifactTitle}
              onChange={(e) => setDraftArtifactTitle(e.target.value)}
            />
          </Field>
          <Field label="正文（Markdown）">
            <Textarea
              rows={7}
              value={draftArtifactBody}
              onChange={(e) => setDraftArtifactBody(e.target.value)}
            />
          </Field>
          <Field label="证据缺口说明（留空表示无缺口）">
            <Input
              value={draftGapReason}
              onChange={(e) => setDraftGapReason(e.target.value)}
              placeholder="例如：2025 年全年差异率暂无原始凭证，待补"
            />
          </Field>
        </div>
      </Modal>

      {/* Quick Export Modal (triggered from sticky accept-bar) */}
      <Modal
        open={exportModalOpen}
        onClose={() => setExportModalOpen(false)}
        title="导出成果"
        size="sm"
        footer={
          <>
            <span className="grow" />
            <Button onClick={() => setExportModalOpen(false)}>取消</Button>
            <Button
              variant="primary"
              loading={busy}
              disabled={busy}
              onClick={async () => {
                const ok = await handleExport();
                if (ok) setExportModalOpen(false);
              }}
            >
              导出
            </Button>
          </>
        }
      >
        <div className="col" style={{ gap: 8 }}>
          {EXPORT_OPTIONS.map((opt) => (
            <button
              key={opt.format}
              type="button"
              className={`choice ${exportFormat === opt.format ? "on" : ""}`}
              style={{ marginBottom: 0 }}
              onClick={() => setExportFormat(opt.format)}
            >
              <span className="radio" />
              <div>
                <b>{opt.title}</b>
                <div className="faint small">{opt.desc}</div>
              </div>
            </button>
          ))}
          <div className="faint small" style={{ marginTop: 4 }}>
            导出到 workspace 的 artifacts/exports/ 目录，包含引用与来源列表。
          </div>
        </div>
      </Modal>
    </div>
  );

  if (embedded) return contentNode;

  return (
    <aside className="panel">
      <div className="panel-body">{contentNode}</div>
    </aside>
  );
}
