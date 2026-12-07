import { useCallback, useEffect, useMemo, useState } from "react";

export interface VisibilityScope {
  scope_type: "org" | "restricted" | string;
  project_ids: string[];
  account_ids: string[];
}

export interface MarketDependencyRef {
  extension_id: string;
  extension_version_id?: string;
  version: string;
  content_sha256?: string;
  category?: string;
}

export interface ManifestSummary {
  role_id?: string | null;
  role_version_id?: string | null;
  template_id?: string | null;
  template_version_id?: string | null;
  permissions: Record<string, unknown>;
  compatibility: Record<string, unknown>;
  external_dependencies: Array<Record<string, unknown>>;
  is_research_class: boolean;
  requires_os_sandbox: boolean;
  allowed_clis: string[];
  max_capabilities: string[];
  transport?: string | null;
  tools: Array<{
    name?: string;
    title?: string;
    description?: string;
    annotations?: Record<string, unknown>;
  }>;
  credential_slots: Array<{
    name?: string;
    purpose?: string;
  }>;
  role_refs: Array<Record<string, unknown>>;
  capability_grant_note?: string | null;
}

export interface MarketSubmissionItem {
  submission_id: string;
  extension_id: string | null;
  category: string;
  name: string;
  description: string;
  version: string;
  origin: string;
  license_spdx: string;
  tags: string[];
  author_account_id: string;
  content_sha256: string;
  permissions_hash: string;
  tool_list_hash: string | null;
  dependencies: MarketDependencyRef[];
  target_scope: VisibilityScope;
  manifest_summary?: ManifestSummary;
  check_summary?: {
    passed: boolean;
    findings_count: number;
    alerts_count: number;
    suspicious_urls_count: number;
  } | null;
  status: string;
  concurrency_version: number;
  publish_failure_reason: string | null;
  published_extension_version_id: string | null;
  flagged_for_reviewer: boolean;
  can_current_admin_approve: boolean;
  self_approval_blocked_reason: string | null;
  independent_reviewer_path: string | null;
  created_at: string | null;
  updated_at: string | null;
}

export interface CheckReport {
  submission_id: string;
  candidate_hash: string;
  permissions_hash?: string;
  tool_list_hash?: string | null;
  passed: boolean;
  static_only?: boolean;
  scripts_executed?: boolean;
  findings: Array<{ severity: string; code: string; message: string }>;
  alerts: Array<{
    severity: string;
    category?: string;
    code: string;
    excerpt?: string;
    url?: string;
    message: string;
  }>;
  suspicious_urls?: string[];
  flagged_for_reviewer?: boolean;
  checked_at?: string;
}

export interface VisibilityChangeItem {
  visibility_change_id: string;
  extension_id: string;
  extension_version_id: string;
  version_hash: string;
  initiator_account_id: string;
  change_kind: string;
  from_scope: VisibilityScope;
  to_scope: VisibilityScope;
  base_visibility_revision: number;
  status: string;
  conflict_reason: string | null;
  concurrency_version: number;
  reviewed_by_account_id: string | null;
  reviewed_at: string | null;
  can_current_admin_approve: boolean;
  self_approval_blocked_reason: string | null;
  created_at: string | null;
}

export interface MarketVersionItem {
  extension_version_id: string;
  extension_id: string;
  category: string;
  name: string;
  description: string;
  origin: string;
  author_account_id: string | null;
  license_spdx: string;
  version: string;
  package_hash: string;
  permissions_hash: string;
  tool_list_hash: string | null;
  dependencies: MarketDependencyRef[];
  compatibility: Record<string, unknown>;
  manifest_summary?: ManifestSummary;
  visibility_scope: VisibilityScope;
  visibility_revision: number;
  status: string;
  status_reason: string | null;
  status_changed_by?: string | null;
  status_changed_at?: string | null;
  withdrawal_requested_at?: string | null;
  withdrawal_request_reason?: string | null;
  pending_withdrawal_requests_count: number;
  published_at: string | null;
}

export interface WithdrawalRequestItem {
  request_id: string;
  extension_version_id: string;
  extension_id: string;
  version: string | null;
  version_status: string | null;
  requester_account_id: string;
  reason: string;
  status: string;
  admin_account_id: string | null;
  admin_note: string | null;
  created_at: string | null;
  resolved_at: string | null;
}

export interface ModerationDecisionItem {
  decision_id: string;
  target_type: string;
  target_id: string;
  extension_id: string | null;
  extension_version_id: string | null;
  candidate_or_version_hash: string;
  reviewer_account_id: string;
  reviewer_actor_type: string;
  decision: string;
  reason: string | null;
  scope_snapshot: Record<string, unknown>;
  created_at: string | null;
}

interface MarketAdminTabProps {
  apiFetch: <T>(path: string, init?: RequestInit) => Promise<T>;
  identity: {
    account_id: string;
    display_name: string;
    capabilities: string[];
  } | null;
  projects: Array<{ project_id: string; name: string }>;
  accounts: Array<{ account_id: string; display_name: string; actor_type: string }>;
  busy: boolean;
  setBusy: (b: boolean) => void;
  setErrorMsg: (msg: string | null) => void;
  setNoticeMsg: (msg: string | null) => void;
  refreshToken: number;
}

type MarketSubTab = "submissions" | "visibility_requests" | "versions" | "audit_history";

function formatScope(scope: VisibilityScope | undefined): string {
  if (!scope || scope.scope_type === "org") {
    return "org (全企业)";
  }
  const parts: string[] = [];
  if (scope.project_ids?.length) {
    parts.push(`项目: ${scope.project_ids.join(", ")}`);
  }
  if (scope.account_ids?.length) {
    parts.push(`账号: ${scope.account_ids.join(", ")}`);
  }
  return `restricted (${parts.join(" | ") || "空范围"})`;
}

function statusBadgeClass(status: string): string {
  switch (status) {
    case "published":
    case "approved":
    case "applied_immediately":
      return "badge ok";
    case "pending_review":
    case "pending":
    case "approved_publish_pending":
    case "request_changes":
    case "withdrawn":
      return "badge warn";
    case "check_failed":
    case "rejected":
    case "revoked":
      return "badge danger";
    default:
      return "badge";
  }
}

export function MarketAdminTab({
  apiFetch,
  identity,
  projects,
  accounts,
  busy,
  setBusy,
  setErrorMsg,
  setNoticeMsg,
  refreshToken,
}: MarketAdminTabProps) {
  const [subTab, setSubTab] = useState<MarketSubTab>("submissions");
  const [accessError, setAccessError] = useState<string | null>(null);

  const [submissions, setSubmissions] = useState<MarketSubmissionItem[]>([]);
  const [visibilityChanges, setVisibilityChanges] = useState<VisibilityChangeItem[]>([]);
  const [versions, setVersions] = useState<MarketVersionItem[]>([]);
  const [withdrawalRequests, setWithdrawalRequests] = useState<WithdrawalRequestItem[]>([]);
  const [decisions, setDecisions] = useState<ModerationDecisionItem[]>([]);

  // Filters
  const [subStatusFilter, setSubStatusFilter] = useState<string>("all");
  const [subCategoryFilter, setSubCategoryFilter] = useState<string>("all");
  const [vcStatusFilter, setVcStatusFilter] = useState<string>("all");
  const [verStatusFilter, setVerStatusFilter] = useState<string>("all");
  const [verCategoryFilter, setVerCategoryFilter] = useState<string>("all");
  const [verSearch, setVerSearch] = useState<string>("");

  // Selected submission & report
  const [selectedSubId, setSelectedSubId] = useState<string | null>(null);
  const [checkReport, setCheckReport] = useState<CheckReport | null>(null);
  const [decisionReason, setDecisionReason] = useState<string>("");

  // Visibility change decision reason
  const [vcReasonMap, setVcReasonMap] = useState<Record<string, string>>({});

  // Selected version lifecycle & visibility editor
  const [selectedVersionId, setSelectedVersionId] = useState<string | null>(null);
  const [lifecycleReason, setLifecycleReason] = useState<string>("");
  const [scopeType, setScopeType] = useState<"org" | "restricted">("org");
  const [scopeProjects, setScopeProjects] = useState<string[]>([]);
  const [scopeAccounts, setScopeAccounts] = useState<string[]>([]);
  const [extraScopeIds, setExtraScopeIds] = useState<string>("");
  const [lastLifecycleDetail, setLastLifecycleDetail] = useState<string | null>(null);

  const canRevoke = Boolean(identity?.capabilities.includes("market.revoke"));

  const loadMarketData = useCallback(async () => {
    setAccessError(null);
    try {
      const [subRes, vcRes, verRes, wreqRes, decRes] = await Promise.all([
        apiFetch<{ submissions: MarketSubmissionItem[] }>("/admin/v1/market/submissions"),
        apiFetch<{ visibility_changes: VisibilityChangeItem[] }>(
          "/admin/v1/market/visibility-changes"
        ),
        apiFetch<{ versions: MarketVersionItem[] }>("/admin/v1/market/versions"),
        apiFetch<{ withdrawal_requests: WithdrawalRequestItem[] }>(
          "/admin/v1/market/withdrawal-requests"
        ),
        apiFetch<{ decisions: ModerationDecisionItem[] }>("/admin/v1/market/decisions?limit=50"),
      ]);
      setSubmissions(subRes.submissions);
      setVisibilityChanges(vcRes.visibility_changes);
      setVersions(verRes.versions);
      setWithdrawalRequests(wreqRes.withdrawal_requests);
      setDecisions(decRes.decisions);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.includes("403") || msg.includes("missing_capability")) {
        setAccessError(`当前账号无权访问市场审核接口：${msg}`);
      } else {
        setErrorMsg(msg);
      }
    }
  }, [apiFetch, setErrorMsg]);

  useEffect(() => {
    void loadMarketData();
  }, [loadMarketData, refreshToken]);

  const loadCheckReport = useCallback(
    async (submissionId: string) => {
      try {
        const rep = await apiFetch<CheckReport>(
          `/admin/v1/market/submissions/${encodeURIComponent(submissionId)}/check-reports`
        );
        setCheckReport(rep);
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : String(err));
      }
    },
    [apiFetch, setErrorMsg]
  );

  function selectSubmission(sub: MarketSubmissionItem) {
    setSelectedSubId(sub.submission_id);
    setCheckReport(null);
    setDecisionReason("");
    void loadCheckReport(sub.submission_id);
  }

  function selectVersion(ver: MarketVersionItem) {
    setSelectedVersionId(ver.extension_version_id);
    setLifecycleReason("");
    setLastLifecycleDetail(null);
    const st = ver.visibility_scope?.scope_type === "restricted" ? "restricted" : "org";
    setScopeType(st);
    setScopeProjects([...(ver.visibility_scope?.project_ids || [])]);
    setScopeAccounts([...(ver.visibility_scope?.account_ids || [])]);
    setExtraScopeIds("");
  }

  async function handleSubmissionDecision(
    sub: MarketSubmissionItem,
    decision: "approved" | "request_changes" | "rejected"
  ) {
    if (!sub.can_current_admin_approve) {
      setErrorMsg(sub.self_approval_blocked_reason || "D11 禁止上传者自批");
      return;
    }
    if ((decision === "rejected" || decision === "request_changes") && !decisionReason.trim()) {
      setErrorMsg("拒绝或退回修改时必须填写具体原因（05 §3）");
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const res = await apiFetch<{
        status: string;
        extension_version_id?: string;
        publish_failure_reason?: string;
      }>(`/admin/v1/market/submissions/${encodeURIComponent(sub.submission_id)}/decision`, {
        method: "POST",
        body: JSON.stringify({
          decision,
          expected_candidate_hash: sub.content_sha256,
          concurrency_version: sub.concurrency_version,
          reason: decisionReason.trim() || `${decision} by admin reviewer`,
        }),
      });
      if (res.status === "approved_publish_pending") {
        setNoticeMsg(
          `审批已落盘（${res.status}），后台发布失败原因：${res.publish_failure_reason || "未知"}；可使用 publish-retry 幂等重试`
        );
      } else {
        setNoticeMsg(
          `提交 ${sub.submission_id} 已处理：${res.status}${
            res.extension_version_id ? `（版本 ${res.extension_version_id}）` : ""
          }`
        );
      }
      setDecisionReason("");
      await loadMarketData();
      await loadCheckReport(sub.submission_id);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handlePublishRetry(sub: MarketSubmissionItem) {
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const res = await apiFetch<{
        status: string;
        extension_version_id?: string;
        publish_failure_reason?: string;
        idempotent_replay?: boolean;
      }>(`/admin/v1/market/submissions/${encodeURIComponent(sub.submission_id)}/publish-retry`, {
        method: "POST",
      });
      if (res.status === "published") {
        setNoticeMsg(
          `发布重试成功：${res.extension_version_id || sub.extension_id}（幂等重放=${String(
            Boolean(res.idempotent_replay)
          )}）`
        );
      } else {
        setErrorMsg(`发布重试仍处于 ${res.status}：${res.publish_failure_reason || "存储不可用"}`);
      }
      await loadMarketData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleVisibilityDecision(
    vc: VisibilityChangeItem,
    decision: "approved" | "rejected"
  ) {
    if (!vc.can_current_admin_approve) {
      setErrorMsg(vc.self_approval_blocked_reason || "D11 禁止发起人自批");
      return;
    }
    const reason = (vcReasonMap[vc.visibility_change_id] || "").trim();
    if (decision === "rejected" && !reason) {
      setErrorMsg("拒绝范围扩大请求时请填写原因");
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const res = await apiFetch<{ status: string; visibility_revision?: number }>(
        `/admin/v1/market/visibility-changes/${encodeURIComponent(
          vc.visibility_change_id
        )}/decision`,
        {
          method: "POST",
          body: JSON.stringify({
            decision,
            expected_candidate_hash: vc.version_hash,
            concurrency_version: vc.concurrency_version,
            reason: reason || `${decision} visibility expansion`,
          }),
        }
      );
      setNoticeMsg(
        `范围变更单 ${vc.visibility_change_id} 已处理：${res.status}${
          res.visibility_revision ? `（新 revision=${res.visibility_revision}）` : ""
        }`
      );
      await loadMarketData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleWithdrawOrRevoke(
    versionId: string,
    mode: "withdraw" | "revoke",
    overrideReason?: string
  ) {
    const reason = (overrideReason ?? lifecycleReason).trim();
    if (!reason) {
      setErrorMsg(
        mode === "revoke" ? "安全撤销必须填写明确原因" : "普通下架请填写下架说明"
      );
      return;
    }
    const confirmText =
      mode === "revoke"
        ? `确认安全撤销版本 ${versionId}？\n将立即终止使用、级联停用下游依赖角色/模板、撤销受影响租约并请求停止在途 Run。`
        : `确认普通下架版本 ${versionId}？\n将停止新安装与新启用，已有获准绑定保留可续用。`;
    if (!window.confirm(confirmText)) return;

    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const res = await apiFetch<{
        version_id: string;
        status: string;
        cascaded_version_ids?: string[];
        revoked_lease_ids?: string[];
        affected_runs?: Array<{ run_id: string; stop_status: string }>;
      }>(`/admin/v1/market/versions/${encodeURIComponent(versionId)}/${mode}`, {
        method: "POST",
        body: JSON.stringify({ reason }),
      });
      if (mode === "revoke") {
        const detail = `安全撤销完成：级联停用版本 ${
          res.cascaded_version_ids?.length ? res.cascaded_version_ids.join(", ") : "无"
        }；撤销租约 ${res.revoked_lease_ids?.length || 0} 条；受影响 Run：${
          res.affected_runs?.length
            ? res.affected_runs.map((r) => `${r.run_id}(${r.stop_status})`).join(", ")
            : "无"
        }`;
        setLastLifecycleDetail(detail);
        setNoticeMsg(detail);
      } else {
        const detail = `普通下架完成：${res.version_id}（已有绑定保留）`;
        setLastLifecycleDetail(detail);
        setNoticeMsg(detail);
      }
      setLifecycleReason("");
      await loadMarketData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSubmitVisibilityChange(ver: MarketVersionItem) {
    const extraParts = extraScopeIds
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const mergedProjects = Array.from(
      new Set([...scopeProjects, ...extraParts.filter((x) => x.startsWith("proj-"))])
    );
    const mergedAccounts = Array.from(
      new Set([...scopeAccounts, ...extraParts.filter((x) => !x.startsWith("proj-"))])
    );
    const toScope: VisibilityScope =
      scopeType === "org"
        ? { scope_type: "org", project_ids: [], account_ids: [] }
        : {
            scope_type: "restricted",
            project_ids: mergedProjects,
            account_ids: mergedAccounts,
          };

    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    setLastLifecycleDetail(null);
    try {
      const res = await apiFetch<{
        visibility_change_id: string;
        change_kind: string;
        status: string;
        visibility_revision?: number;
        conflicted_pending_expands?: string[];
        revoked_lease_ids?: string[];
        affected_runs?: Array<{ run_id: string; stop_status: string }>;
      }>(
        `/admin/v1/market/versions/${encodeURIComponent(ver.extension_version_id)}/visibility-changes`,
        {
          method: "POST",
          body: JSON.stringify({
            base_visibility_revision: ver.visibility_revision,
            version_hash: ver.package_hash,
            to_scope: toScope,
          }),
        }
      );
      if (res.status === "applied_immediately") {
        const detail = `范围缩小已立即生效（单号 ${res.visibility_change_id}，新 revision=${res.visibility_revision}）；失效待审扩权单：${
          res.conflicted_pending_expands?.join(", ") || "无"
        }；撤销租约 ${res.revoked_lease_ids?.length || 0} 条；受影响 Run：${
          res.affected_runs?.map((r) => `${r.run_id}(${r.stop_status})`).join(", ") || "无"
        }`;
        setLastLifecycleDetail(detail);
        setNoticeMsg(detail);
      } else {
        const detail = `范围扩大请求已提交待审（单号 ${res.visibility_change_id}，状态 ${res.status}），需由另一位管理员在“范围扩大审批”中批准`;
        setLastLifecycleDetail(detail);
        setNoticeMsg(detail);
      }
      await loadMarketData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const pendingSubCount = useMemo(
    () =>
      submissions.filter(
        (s) => s.status === "pending_review" || s.status === "approved_publish_pending"
      ).length,
    [submissions]
  );
  const pendingVcCount = useMemo(
    () => visibilityChanges.filter((v) => v.status === "pending_review").length,
    [visibilityChanges]
  );
  const pendingWreqCount = useMemo(
    () => withdrawalRequests.filter((w) => w.status === "pending").length,
    [withdrawalRequests]
  );

  const filteredSubmissions = useMemo(
    () =>
      submissions.filter((s) => {
        if (subStatusFilter !== "all" && s.status !== subStatusFilter) return false;
        if (subCategoryFilter !== "all" && s.category !== subCategoryFilter) return false;
        return true;
      }),
    [submissions, subStatusFilter, subCategoryFilter]
  );

  const filteredVisibilityChanges = useMemo(
    () =>
      visibilityChanges.filter((v) => {
        if (vcStatusFilter !== "all" && v.status !== vcStatusFilter) return false;
        return true;
      }),
    [visibilityChanges, vcStatusFilter]
  );

  const filteredVersions = useMemo(() => {
    const q = verSearch.trim().toLowerCase();
    return versions.filter((v) => {
      if (verStatusFilter !== "all" && v.status !== verStatusFilter) return false;
      if (verCategoryFilter !== "all" && v.category !== verCategoryFilter) return false;
      if (q) {
        const hay =
          `${v.extension_id} ${v.extension_version_id} ${v.name} ${v.version}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [versions, verStatusFilter, verCategoryFilter, verSearch]);

  const selectedSub = useMemo(
    () => submissions.find((s) => s.submission_id === selectedSubId) || null,
    [submissions, selectedSubId]
  );

  const selectedVersion = useMemo(
    () => versions.find((v) => v.extension_version_id === selectedVersionId) || null,
    [versions, selectedVersionId]
  );

  if (accessError) {
    return (
      <div className="card">
        <h2>扩展市场审核与管理（05 §3 / 06 §9）</h2>
        <div className="alert error">{accessError}</div>
      </div>
    );
  }

  return (
    <>
      <div className="card">
        <div className="row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
          <div>
            <h2 style={{ marginBottom: 4 }}>扩展市场审核与版本治理（05 §3–§5 / 06 §9 / D11）</h2>
            <div className="muted">
              独立人工审核（严禁上传者自批）、纯静态安全扫描复核（绝不执行包内脚本）、版本不可变、可见范围变更与普通下架/安全撤销级联控制。
            </div>
          </div>
          <button className="btn" disabled={busy} onClick={() => void loadMarketData()}>
            刷新市场队列
          </button>
        </div>

        <div className="tabs" style={{ marginBottom: 0 }}>
          <button
            className={`tab-btn ${subTab === "submissions" ? "active" : ""}`}
            onClick={() => setSubTab("submissions")}
          >
            待审批队列 ({pendingSubCount})
          </button>
          <button
            className={`tab-btn ${subTab === "visibility_requests" ? "active" : ""}`}
            onClick={() => setSubTab("visibility_requests")}
          >
            范围扩大审批 ({pendingVcCount})
          </button>
          <button
            className={`tab-btn ${subTab === "versions" ? "active" : ""}`}
            onClick={() => setSubTab("versions")}
          >
            市场版本与范围管理 ({versions.length})
          </button>
          <button
            className={`tab-btn ${subTab === "audit_history" ? "active" : ""}`}
            onClick={() => setSubTab("audit_history")}
          >
            下架申请 ({pendingWreqCount}) 与审核历史
          </button>
        </div>
      </div>

      {subTab === "submissions" && (
        <>
          <div className="card">
            <div className="row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
              <h3 style={{ margin: 0 }}>提交审核队列</h3>
              <div className="row">
                <label>
                  状态：
                  <select
                    value={subStatusFilter}
                    onChange={(e) => setSubStatusFilter(e.target.value)}
                  >
                    <option value="all">全部状态</option>
                    <option value="pending_review">pending_review（待审）</option>
                    <option value="approved_publish_pending">
                      approved_publish_pending（批准待发布）
                    </option>
                    <option value="check_failed">check_failed（静态检查失败）</option>
                    <option value="request_changes">request_changes（退回修改）</option>
                    <option value="rejected">rejected（已拒绝）</option>
                    <option value="published">published（已发布）</option>
                    <option value="submission_withdrawn">submission_withdrawn（已撤回）</option>
                  </select>
                </label>
                <label>
                  类目：
                  <select
                    value={subCategoryFilter}
                    onChange={(e) => setSubCategoryFilter(e.target.value)}
                  >
                    <option value="all">全部类目</option>
                    <option value="skill">skill</option>
                    <option value="mcp">mcp</option>
                    <option value="plugin">plugin</option>
                    <option value="role">role</option>
                    <option value="workflow_template">workflow_template</option>
                  </select>
                </label>
              </div>
            </div>

            <table>
              <thead>
                <tr>
                  <th>提交 ID / 扩展</th>
                  <th>类目 / 来源</th>
                  <th>作者</th>
                  <th>目标范围</th>
                  <th>安全标记与能力</th>
                  <th>状态</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                {filteredSubmissions.length === 0 && (
                  <tr>
                    <td colSpan={7} className="muted">
                      暂无匹配的提交记录
                    </td>
                  </tr>
                )}
                {filteredSubmissions.map((s) => (
                  <tr key={s.submission_id}>
                    <td>
                      <div>
                        <strong>{s.name}</strong>{" "}
                        <span className="mono muted">
                          ({s.extension_id || "-"}@{s.version})
                        </span>
                      </div>
                      <div className="mono muted" style={{ fontSize: 12 }}>
                        {s.submission_id} · rev {s.concurrency_version}
                      </div>
                    </td>
                    <td>
                      <span className="badge">{s.category}</span>{" "}
                      {s.origin === "ai_generated_local" ? (
                        <span className="badge warn">ai_generated_local</span>
                      ) : (
                        <span className="badge">{s.origin}</span>
                      )}
                    </td>
                    <td className="mono">
                      {s.author_account_id}
                      {!s.can_current_admin_approve && (
                        <div>
                          <span className="badge danger">本人提交 · 禁自批</span>
                        </div>
                      )}
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {formatScope(s.target_scope)}
                    </td>
                    <td style={{ fontSize: 12 }}>
                      {s.flagged_for_reviewer && (
                        <div>
                          <span className="badge danger">静态标出可疑注入/URL</span>
                        </div>
                      )}
                      {s.category === "role" && s.manifest_summary && (
                        <div>
                          <div className="mono muted">
                            role_id: {s.manifest_summary.role_id || "-"} · role_version_id:{" "}
                            {s.manifest_summary.role_version_id || "-"}
                          </div>
                          {s.manifest_summary.is_research_class ? (
                            <span className="badge warn">调研类</span>
                          ) : (
                            <span className="badge">非调研类</span>
                          )}{" "}
                          <span className="mono muted">
                            [{s.manifest_summary.max_capabilities.join(", ") || "无"}]
                          </span>
                        </div>
                      )}
                      {s.category === "workflow_template" && s.manifest_summary && (
                        <div className="mono muted">
                          template_id: {s.manifest_summary.template_id || "-"} ·
                          template_version_id:{" "}
                          {s.manifest_summary.template_version_id || "-"}
                        </div>
                      )}
                      {s.dependencies.length > 0 && (
                        <div className="muted">依赖：{s.dependencies.length} 项</div>
                      )}
                    </td>
                    <td>
                      <span className={statusBadgeClass(s.status)}>{s.status}</span>
                    </td>
                    <td className="row">
                      <button className="btn" onClick={() => selectSubmission(s)}>
                        审查详情
                      </button>
                      {s.status === "approved_publish_pending" && (
                        <button
                          className="btn primary"
                          disabled={busy}
                          onClick={() => void handlePublishRetry(s)}
                        >
                          重试发布
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {selectedSub && (
            <div className="card">
              <div className="row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
                <h3 style={{ margin: 0 }}>
                  审查详情：{selectedSub.name} ({selectedSub.submission_id})
                </h3>
                <button className="btn" onClick={() => setSelectedSubId(null)}>
                  收起
                </button>
              </div>

              <div className="muted" style={{ marginBottom: 12 }}>
                静态检查通过仅代表进入人工审批，不自动上架，不宣称能发现全部恶意逻辑；上传与审核接口绝不执行包内脚本（05 §3）。
              </div>

              <div className="grid-2" style={{ marginBottom: 12 }}>
                <div className="subcard">
                  <h4>元数据与密码学哈希</h4>
                  <div className="mono" style={{ fontSize: 12, lineHeight: 1.7 }}>
                    <div>extension_id: {selectedSub.extension_id || "-"}</div>
                    <div>version: {selectedSub.version} · license: {selectedSub.license_spdx}</div>
                    <div>origin: {selectedSub.origin} · author: {selectedSub.author_account_id}</div>
                    <div>content_sha256: {selectedSub.content_sha256}</div>
                    <div>permissions_hash: {selectedSub.permissions_hash}</div>
                    <div>tool_list_hash: {selectedSub.tool_list_hash || "-"}</div>
                    <div>target_scope: {formatScope(selectedSub.target_scope)}</div>
                    <div>concurrency_version: {selectedSub.concurrency_version}</div>
                  </div>
                </div>

                <div className="subcard">
                  <h4>能力声明、依赖与清单摘要（06 §9）</h4>
                  {selectedSub.manifest_summary?.capability_grant_note && (
                    <div className="alert warn" style={{ padding: "6px 10px", fontSize: 12 }}>
                      {selectedSub.manifest_summary.capability_grant_note}
                    </div>
                  )}
                  <div style={{ fontSize: 12, lineHeight: 1.7 }}>
                    {selectedSub.category === "role" && selectedSub.manifest_summary && (
                      <>
                        <div className="mono">
                          role_id: <strong>{selectedSub.manifest_summary.role_id || "-"}</strong> ·{" "}
                          role_version_id:{" "}
                          <strong>{selectedSub.manifest_summary.role_version_id || "-"}</strong>
                        </div>
                        <div>
                          调研类标记：
                          <strong>
                            {selectedSub.manifest_summary.is_research_class ? "是（调研类）" : "否"}
                          </strong>{" "}
                          · OS 沙箱要求：
                          <strong>
                            {selectedSub.manifest_summary.requires_os_sandbox ? "是" : "否"}
                          </strong>
                        </div>
                        <div className="mono">
                          allowed_clis: {selectedSub.manifest_summary.allowed_clis.join(", ") || "-"}
                        </div>
                        <div className="mono">
                          申请能力上限:{" "}
                          {selectedSub.manifest_summary.max_capabilities.join(", ") || "无"}
                        </div>
                      </>
                    )}
                    {selectedSub.category === "workflow_template" &&
                      selectedSub.manifest_summary && (
                        <div className="mono">
                          template_id:{" "}
                          <strong>{selectedSub.manifest_summary.template_id || "-"}</strong> ·{" "}
                          template_version_id:{" "}
                          <strong>
                            {selectedSub.manifest_summary.template_version_id || "-"}
                          </strong>
                        </div>
                      )}
                    <div className="mono">
                      permissions:{" "}
                      {JSON.stringify(selectedSub.manifest_summary?.permissions || {})}
                    </div>
                    {selectedSub.manifest_summary?.tools &&
                      selectedSub.manifest_summary.tools.length > 0 && (
                        <div>
                          <strong>MCP 工具 ({selectedSub.manifest_summary.tools.length})：</strong>
                          <ul style={{ margin: "4px 0", paddingLeft: 18 }}>
                            {selectedSub.manifest_summary.tools.map((t, i) => (
                              <li key={i} className="mono">
                                {t.name} ({t.title || "-"}) — {t.description || ""}
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                    {selectedSub.manifest_summary?.credential_slots &&
                      selectedSub.manifest_summary.credential_slots.length > 0 && (
                        <div className="mono">
                          凭据槽位（仅名称/用途）：
                          {selectedSub.manifest_summary.credential_slots
                            .map((c) => `${c.name}(${c.purpose || ""})`)
                            .join(", ")}
                        </div>
                      )}
                    {selectedSub.dependencies.length > 0 && (
                      <div>
                        <strong>依赖锁 ({selectedSub.dependencies.length})：</strong>
                        <ul style={{ margin: "4px 0", paddingLeft: 18 }}>
                          {selectedSub.dependencies.map((d, i) => (
                            <li key={i} className="mono">
                              [{d.category || "ext"}] {d.extension_id}@{d.version} (
                              {d.extension_version_id || "-"}) ·{" "}
                              {d.content_sha256 ? `${d.content_sha256.slice(0, 12)}…` : "-"}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                </div>
              </div>

              <div className="subcard" style={{ marginBottom: 12 }}>
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <h4 style={{ margin: 0 }}>纯静态安全检查报告（提示词注入 / 越权 / 可疑外链）</h4>
                  <button
                    className="btn"
                    disabled={busy}
                    onClick={() => void loadCheckReport(selectedSub.submission_id)}
                  >
                    刷新检查报告
                  </button>
                </div>
                {checkReport ? (
                  <div style={{ marginTop: 8, fontSize: 13 }}>
                    <div className="row" style={{ marginBottom: 8 }}>
                      <span className={checkReport.passed ? "badge ok" : "badge danger"}>
                        {checkReport.passed ? "静态检查通过" : "静态检查阻断"}
                      </span>
                      <span className="badge">
                        scripts_executed: {String(Boolean(checkReport.scripts_executed))}
                      </span>
                      <span className="mono muted">hash: {checkReport.candidate_hash}</span>
                    </div>
                    {checkReport.findings.length > 0 && (
                      <div className="alert error">
                        <strong>阻断项 ({checkReport.findings.length})：</strong>
                        <ul style={{ margin: "4px 0", paddingLeft: 18 }}>
                          {checkReport.findings.map((f, idx) => (
                            <li key={idx} className="mono">
                              [{f.code}] {f.message}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {(checkReport.alerts.length > 0 ||
                      (checkReport.suspicious_urls && checkReport.suspicious_urls.length > 0)) && (
                      <div className="alert warn">
                        <strong>
                          安全审查警报 ({checkReport.alerts.length} 项 — 需人工重点复核)：
                        </strong>
                        <ul style={{ margin: "4px 0", paddingLeft: 18 }}>
                          {checkReport.alerts.map((a, idx) => (
                            <li key={idx}>
                              <span className="mono">
                                [{a.category || a.code}]
                              </span>{" "}
                              {a.message}
                            </li>
                          ))}
                        </ul>
                        {checkReport.suspicious_urls && checkReport.suspicious_urls.length > 0 && (
                          <div className="mono" style={{ marginTop: 4 }}>
                            可疑外部 URL：{checkReport.suspicious_urls.join(", ")}
                          </div>
                        )}
                      </div>
                    )}
                    {checkReport.findings.length === 0 && checkReport.alerts.length === 0 && (
                      <div className="muted">未检出阻断项或提示词注入/可疑外链警报。</div>
                    )}
                  </div>
                ) : (
                  <div className="muted" style={{ marginTop: 8 }}>
                    正在加载静态检查报告...
                  </div>
                )}
              </div>

              {selectedSub.status === "approved_publish_pending" && (
                <div className="alert warn">
                  <strong>批准待发布（approved_publish_pending）：</strong>
                  {selectedSub.publish_failure_reason || "上次后台原子发布未完成"}。
                  <div style={{ marginTop: 8 }}>
                    <button
                      className="btn primary"
                      disabled={busy}
                      onClick={() => void handlePublishRetry(selectedSub)}
                    >
                      幂等重试原子发布（publish-retry）
                    </button>
                  </div>
                </div>
              )}

              {selectedSub.status === "pending_review" && (
                <div className="subcard">
                  <h4>独立人工审核裁决（D11）</h4>
                  {!selectedSub.can_current_admin_approve && (
                    <div className="alert error" style={{ marginBottom: 10 }}>
                      <div>
                        <strong>D11 禁止自批：</strong>
                        {selectedSub.self_approval_blocked_reason}
                      </div>
                      {selectedSub.independent_reviewer_path && (
                        <div style={{ marginTop: 4 }}>
                          处理路径：{selectedSub.independent_reviewer_path}
                        </div>
                      )}
                    </div>
                  )}
                  <div className="row" style={{ alignItems: "stretch" }}>
                    <input
                      style={{ flex: 1, minWidth: 280 }}
                      placeholder="审核意见 / 退回或拒绝具体原因"
                      value={decisionReason}
                      disabled={!selectedSub.can_current_admin_approve || busy}
                      onChange={(e) => setDecisionReason(e.target.value)}
                    />
                    <button
                      className="btn primary"
                      disabled={!selectedSub.can_current_admin_approve || busy}
                      onClick={() => void handleSubmissionDecision(selectedSub, "approved")}
                    >
                      批准并发布 (approved)
                    </button>
                    <button
                      className="btn"
                      disabled={!selectedSub.can_current_admin_approve || busy}
                      onClick={() =>
                        void handleSubmissionDecision(selectedSub, "request_changes")
                      }
                    >
                      退回修改 (request_changes)
                    </button>
                    <button
                      className="btn danger"
                      disabled={!selectedSub.can_current_admin_approve || busy}
                      onClick={() => void handleSubmissionDecision(selectedSub, "rejected")}
                    >
                      拒绝 (rejected)
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}
        </>
      )}

      {subTab === "visibility_requests" && (
        <div className="card">
          <div className="row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
            <div>
              <h3 style={{ margin: 0 }}>可见范围扩大审批队列（05 §5 / M07）</h3>
              <div className="muted">
                范围扩大申请在异人管理员批准前不生效；若期间发生并发缩小、版本撤销或依赖失活，批准将被原子拒绝（409）。
              </div>
            </div>
            <select value={vcStatusFilter} onChange={(e) => setVcStatusFilter(e.target.value)}>
              <option value="all">全部状态</option>
              <option value="pending_review">pending_review（待审）</option>
              <option value="applied_immediately">applied_immediately（立即缩小）</option>
              <option value="approved">approved（已批准）</option>
              <option value="rejected">rejected（已拒绝/冲突作废）</option>
            </select>
          </div>

          <table>
            <thead>
              <tr>
                <th>变更单 / 版本</th>
                <th>类型 / 发起人</th>
                <th>原范围 → 目标范围</th>
                <th>Base Rev / 状态</th>
                <th>审核操作（D11 异人）</th>
              </tr>
            </thead>
            <tbody>
              {filteredVisibilityChanges.length === 0 && (
                <tr>
                  <td colSpan={5} className="muted">
                    暂无匹配的可见范围变更记录
                  </td>
                </tr>
              )}
              {filteredVisibilityChanges.map((vc) => (
                <tr key={vc.visibility_change_id}>
                  <td className="mono" style={{ fontSize: 12 }}>
                    <div>
                      <strong>{vc.visibility_change_id}</strong>
                    </div>
                    <div>{vc.extension_version_id}</div>
                    <div className="muted">hash: {vc.version_hash.slice(0, 12)}…</div>
                  </td>
                  <td>
                    <span className="badge">{vc.change_kind}</span>
                    <div className="mono" style={{ fontSize: 12, marginTop: 4 }}>
                      {vc.initiator_account_id}
                    </div>
                  </td>
                  <td className="mono" style={{ fontSize: 12 }}>
                    <div>从：{formatScope(vc.from_scope)}</div>
                    <div>到：{formatScope(vc.to_scope)}</div>
                  </td>
                  <td>
                    <div className="mono" style={{ fontSize: 12 }}>
                      base_rev={vc.base_visibility_revision} · conc={vc.concurrency_version}
                    </div>
                    <span className={statusBadgeClass(vc.status)}>{vc.status}</span>
                    {vc.conflict_reason && (
                      <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
                        冲突：{vc.conflict_reason}
                      </div>
                    )}
                  </td>
                  <td>
                    {vc.status === "pending_review" ? (
                      !vc.can_current_admin_approve ? (
                        <div className="alert error" style={{ margin: 0, padding: "6px 8px", fontSize: 12 }}>
                          {vc.self_approval_blocked_reason || "D11 禁止发起人自批"}
                        </div>
                      ) : (
                        <div className="row" style={{ gap: 6 }}>
                          <input
                            style={{ width: 160 }}
                            placeholder="审批/拒绝原因"
                            value={vcReasonMap[vc.visibility_change_id] || ""}
                            onChange={(e) =>
                              setVcReasonMap((prev) => ({
                                ...prev,
                                [vc.visibility_change_id]: e.target.value,
                              }))
                            }
                          />
                          <button
                            className="btn primary"
                            disabled={busy}
                            onClick={() => void handleVisibilityDecision(vc, "approved")}
                          >
                            批准扩大
                          </button>
                          <button
                            className="btn danger"
                            disabled={busy}
                            onClick={() => void handleVisibilityDecision(vc, "rejected")}
                          >
                            拒绝
                          </button>
                        </div>
                      )
                    ) : (
                      <span className="muted mono" style={{ fontSize: 12 }}>
                        {vc.reviewed_by_account_id ? `审核人：${vc.reviewed_by_account_id}` : "终态"}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {subTab === "versions" && (
        <>
          <div className="card">
            <div className="row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
              <h3 style={{ margin: 0 }}>已发布与生命周期版本（市场管理）</h3>
              <div className="row">
                <input
                  placeholder="搜索 ID / 名称 / 版本"
                  value={verSearch}
                  onChange={(e) => setVerSearch(e.target.value)}
                />
                <select
                  value={verCategoryFilter}
                  onChange={(e) => setVerCategoryFilter(e.target.value)}
                >
                  <option value="all">全部类目</option>
                  <option value="skill">skill</option>
                  <option value="mcp">mcp</option>
                  <option value="plugin">plugin</option>
                  <option value="role">role</option>
                  <option value="workflow_template">workflow_template</option>
                </select>
                <select
                  value={verStatusFilter}
                  onChange={(e) => setVerStatusFilter(e.target.value)}
                >
                  <option value="all">全部状态</option>
                  <option value="published">published</option>
                  <option value="withdrawn">withdrawn（普通下架）</option>
                  <option value="revoked">revoked（安全撤销）</option>
                </select>
              </div>
            </div>

            <table>
              <thead>
                <tr>
                  <th>扩展 / 版本</th>
                  <th>类目 / 能力</th>
                  <th>可见范围 & Revision</th>
                  <th>状态</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                {filteredVersions.length === 0 && (
                  <tr>
                    <td colSpan={5} className="muted">
                      暂无匹配的市场版本
                    </td>
                  </tr>
                )}
                {filteredVersions.map((v) => (
                  <tr key={v.extension_version_id}>
                    <td>
                      <div>
                        <strong>{v.name}</strong>{" "}
                        <span className="mono muted">
                          ({v.extension_id}@{v.version})
                        </span>
                      </div>
                      <div className="mono muted" style={{ fontSize: 12 }}>
                        {v.extension_version_id} · hash {v.package_hash.slice(0, 12)}…
                      </div>
                    </td>
                    <td style={{ fontSize: 12 }}>
                      <span className="badge">{v.category}</span>{" "}
                      {v.origin === "ai_generated_local" && (
                        <span className="badge warn">ai_generated_local</span>
                      )}
                      {v.category === "role" && v.manifest_summary && (
                        <div style={{ marginTop: 4 }}>
                          <div className="mono muted">
                            role_id: {v.manifest_summary.role_id || "-"} · role_version_id:{" "}
                            {v.manifest_summary.role_version_id || "-"}
                          </div>
                          {v.manifest_summary.is_research_class ? (
                            <span className="badge warn">调研类</span>
                          ) : (
                            <span className="badge">非调研类</span>
                          )}{" "}
                          <span className="mono muted">
                            {v.manifest_summary.max_capabilities.join(", ")}
                          </span>
                        </div>
                      )}
                      {v.category === "workflow_template" && v.manifest_summary && (
                        <div className="mono muted" style={{ marginTop: 4 }}>
                          template_id: {v.manifest_summary.template_id || "-"} ·
                          template_version_id:{" "}
                          {v.manifest_summary.template_version_id || "-"}
                        </div>
                      )}
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      <div>rev {v.visibility_revision}</div>
                      <div>{formatScope(v.visibility_scope)}</div>
                    </td>
                    <td>
                      <span className={statusBadgeClass(v.status)}>{v.status}</span>
                      {v.pending_withdrawal_requests_count > 0 && (
                        <div style={{ marginTop: 4 }}>
                          <span className="badge warn">
                            待处理下架申请 {v.pending_withdrawal_requests_count}
                          </span>
                        </div>
                      )}
                      {v.status_reason && (
                        <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>
                          {v.status_reason}
                        </div>
                      )}
                    </td>
                    <td>
                      <button className="btn" onClick={() => selectVersion(v)}>
                        管理 / 范围变更
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {selectedVersion && (
            <div className="card">
              <div className="row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
                <h3 style={{ margin: 0 }}>
                  版本管理：{selectedVersion.name} ({selectedVersion.extension_version_id})
                </h3>
                <button className="btn" onClick={() => setSelectedVersionId(null)}>
                  收起
                </button>
              </div>

              {lastLifecycleDetail && <div className="alert ok">{lastLifecycleDetail}</div>}

              <div className="grid-2" style={{ marginBottom: 12 }}>
                <div className="subcard">
                  <h4>版本指纹与依赖</h4>
                  <div className="mono" style={{ fontSize: 12, lineHeight: 1.7 }}>
                    <div>status: {selectedVersion.status}</div>
                    <div>package_hash: {selectedVersion.package_hash}</div>
                    <div>permissions_hash: {selectedVersion.permissions_hash}</div>
                    <div>tool_list_hash: {selectedVersion.tool_list_hash || "-"}</div>
                    <div>visibility_revision: {selectedVersion.visibility_revision}</div>
                    <div>当前范围: {formatScope(selectedVersion.visibility_scope)}</div>
                    <div>
                      依赖项:{" "}
                      {selectedVersion.dependencies.length
                        ? selectedVersion.dependencies
                            .map((d) => `${d.extension_id}@${d.version}`)
                            .join(", ")
                        : "无"}
                    </div>
                  </div>
                </div>

                <div className="subcard">
                  <h4>普通下架 vs 安全撤销（M07 / M09）</h4>
                  <div className="muted" style={{ fontSize: 12, marginBottom: 8 }}>
                    普通下架停止新分发/新启用，保留既有获准绑定；安全撤销立即撤销相关租约、级联停用下游依赖角色/模板并请求停止在途
                    Run（停止未知不报成功）。
                  </div>
                  <div className="row" style={{ marginBottom: 8 }}>
                    <input
                      style={{ flex: 1 }}
                      placeholder="下架或安全撤销原因"
                      value={lifecycleReason}
                      onChange={(e) => setLifecycleReason(e.target.value)}
                    />
                  </div>
                  <div className="row">
                    <button
                      className="btn"
                      disabled={busy || selectedVersion.status === "revoked"}
                      onClick={() =>
                        void handleWithdrawOrRevoke(
                          selectedVersion.extension_version_id,
                          "withdraw"
                        )
                      }
                    >
                      普通下架 (withdraw)
                    </button>
                    <button
                      className="btn danger"
                      disabled={busy || !canRevoke}
                      title={!canRevoke ? "需要 market.revoke 权限" : undefined}
                      onClick={() =>
                        void handleWithdrawOrRevoke(
                          selectedVersion.extension_version_id,
                          "revoke"
                        )
                      }
                    >
                      安全撤销与级联停用 (revoke)
                    </button>
                    {!canRevoke && (
                      <span className="muted" style={{ fontSize: 12 }}>
                        当前账号缺少 market.revoke 权限
                      </span>
                    )}
                  </div>
                </div>
              </div>

              {selectedVersion.status === "published" && (
                <div className="subcard">
                  <h4>版本级可见范围变更（05 §5 VisibilityChange）</h4>
                  <div className="muted" style={{ fontSize: 12, marginBottom: 8 }}>
                    仅针对当前版本独立生效；禁止同单混合缩扩（必须先缩后扩分单提交）；缩小需
                    market.revoke 权限并立即生效；扩大提交后进入“范围扩大审批”队列。
                  </div>
                  <div className="row" style={{ marginBottom: 10 }}>
                    <label>
                      目标范围类型：
                      <select
                        value={scopeType}
                        onChange={(e) =>
                          setScopeType(e.target.value === "restricted" ? "restricted" : "org")
                        }
                      >
                        <option value="org">org（全企业可用）</option>
                        <option value="restricted">restricted（限定项目/账号）</option>
                      </select>
                    </label>
                  </div>

                  {scopeType === "restricted" && (
                    <div className="grid-2" style={{ marginBottom: 10 }}>
                      <div>
                        <strong style={{ fontSize: 12 }}>授权项目 (project_ids)：</strong>
                        <div className="row" style={{ marginTop: 4 }}>
                          {projects.map((p) => {
                            const checked = scopeProjects.includes(p.project_id);
                            return (
                              <label key={p.project_id} style={{ fontSize: 12 }}>
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  onChange={(e) => {
                                    setScopeProjects((prev) =>
                                      e.target.checked
                                        ? [...prev, p.project_id]
                                        : prev.filter((id) => id !== p.project_id)
                                    );
                                  }}
                                />{" "}
                                {p.name} ({p.project_id})
                              </label>
                            );
                          })}
                        </div>
                      </div>
                      <div>
                        <strong style={{ fontSize: 12 }}>授权账号 (account_ids)：</strong>
                        <div className="row" style={{ marginTop: 4 }}>
                          {accounts.map((a) => {
                            const checked = scopeAccounts.includes(a.account_id);
                            return (
                              <label key={a.account_id} style={{ fontSize: 12 }}>
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  onChange={(e) => {
                                    setScopeAccounts((prev) =>
                                      e.target.checked
                                        ? [...prev, a.account_id]
                                        : prev.filter((id) => id !== a.account_id)
                                    );
                                  }}
                                />{" "}
                                {a.display_name} ({a.account_id})
                              </label>
                            );
                          })}
                        </div>
                      </div>
                      <div style={{ gridColumn: "1 / -1" }}>
                        <input
                          style={{ width: "100%" }}
                          placeholder="可选补充项目或账号 ID（逗号分隔，如 proj-other-9, acc-demo-2）"
                          value={extraScopeIds}
                          onChange={(e) => setExtraScopeIds(e.target.value)}
                        />
                      </div>
                    </div>
                  )}

                  <button
                    className="btn primary"
                    disabled={busy}
                    onClick={() => void handleSubmitVisibilityChange(selectedVersion)}
                  >
                    提交版本可见范围变更
                  </button>
                </div>
              )}
            </div>
          )}
        </>
      )}

      {subTab === "audit_history" && (
        <>
          <div className="card">
            <h3>作者下架申请列表（05 §3 / M07）</h3>
            <table>
              <thead>
                <tr>
                  <th>申请 ID</th>
                  <th>扩展 / 版本</th>
                  <th>申请人</th>
                  <th>理由</th>
                  <th>状态</th>
                  <th>快速处理</th>
                </tr>
              </thead>
              <tbody>
                {withdrawalRequests.length === 0 && (
                  <tr>
                    <td colSpan={6} className="muted">
                      暂无作者下架申请
                    </td>
                  </tr>
                )}
                {withdrawalRequests.map((w) => (
                  <tr key={w.request_id}>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {w.request_id}
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {w.extension_id}@{w.version || "-"} ({w.extension_version_id})
                      <div>当前版本状态：{w.version_status || "-"}</div>
                    </td>
                    <td className="mono">{w.requester_account_id}</td>
                    <td>{w.reason}</td>
                    <td>
                      <span className={statusBadgeClass(w.status)}>{w.status}</span>
                      {w.admin_account_id && (
                        <div className="muted mono" style={{ fontSize: 12 }}>
                          处理人：{w.admin_account_id}
                        </div>
                      )}
                    </td>
                    <td className="row">
                      {w.status === "pending" ? (
                        <>
                          <button
                            className="btn"
                            disabled={busy}
                            onClick={() =>
                              void handleWithdrawOrRevoke(
                                w.extension_version_id,
                                "withdraw",
                                `author_request:${w.reason}`
                              )
                            }
                          >
                            普通下架
                          </button>
                          <button
                            className="btn danger"
                            disabled={busy || !canRevoke}
                            onClick={() =>
                              void handleWithdrawOrRevoke(
                                w.extension_version_id,
                                "revoke",
                                `author_request_security_revoke:${w.reason}`
                              )
                            }
                          >
                            安全撤销
                          </button>
                        </>
                      ) : (
                        <span className="muted">{w.admin_note || "已处理"}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="card">
            <h3>不可变审核裁决台账（MarketModerationDecision）</h3>
            <table>
              <thead>
                <tr>
                  <th>裁决 ID</th>
                  <th>目标类型 / ID</th>
                  <th>扩展 / 版本</th>
                  <th>绑定 Hash</th>
                  <th>独立审核员</th>
                  <th>决定 / 理由</th>
                </tr>
              </thead>
              <tbody>
                {decisions.length === 0 && (
                  <tr>
                    <td colSpan={6} className="muted">
                      暂无审核裁决记录
                    </td>
                  </tr>
                )}
                {decisions.map((d) => (
                  <tr key={d.decision_id}>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {d.decision_id}
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {d.target_type}: {d.target_id}
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {d.extension_id || "-"} / {d.extension_version_id || "-"}
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {d.candidate_or_version_hash.slice(0, 14)}…
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {d.reviewer_account_id} ({d.reviewer_actor_type})
                    </td>
                    <td>
                      <span className={statusBadgeClass(d.decision)}>{d.decision}</span>
                      {d.reason && (
                        <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>
                          {d.reason}
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </>
  );
}
