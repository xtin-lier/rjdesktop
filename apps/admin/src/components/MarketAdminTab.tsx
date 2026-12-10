import { useCallback, useEffect, useMemo, useState } from "react";
import {
  CATEGORY_LABELS,
  formatCapabilityLabel,
  formatRelativeTime,
  statusDisplay,
} from "../utils/formatters";
import {
  Button,
  Drawer,
  Field,
  Icon,
  Input,
  KeyValueList,
  Modal,
  Notice,
  Pill,
  Section,
  SegmentedControl,
  Select,
  Tag,
} from "./ui";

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
  onPendingCountChange?: (count: number) => void;
}

type MarketSubTab = "submissions" | "visibility_requests" | "versions" | "audit_history";

function formatScopeSummary(scope: VisibilityScope | undefined): string {
  if (!scope || scope.scope_type === "org") {
    return "全企业";
  }
  const count = (scope.project_ids?.length || 0) + (scope.account_ids?.length || 0);
  return count > 0 ? `限定范围 (${count})` : "限定范围";
}

function formatScopeDetailed(scope: VisibilityScope | undefined): string {
  if (!scope || scope.scope_type === "org") {
    return "org（全企业）";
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
  onPendingCountChange,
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

  // Detail drawers / modals
  const [selectedSubId, setSelectedSubId] = useState<string | null>(null);
  const [checkReport, setCheckReport] = useState<CheckReport | null>(null);
  const [decisionReason, setDecisionReason] = useState<string>("");

  const [selectedVcId, setSelectedVcId] = useState<string | null>(null);
  const [vcReasonMap, setVcReasonMap] = useState<Record<string, string>>({});

  const [selectedVersionId, setSelectedVersionId] = useState<string | null>(null);
  const [lifecycleReason, setLifecycleReason] = useState<string>("");
  const [scopeType, setScopeType] = useState<"org" | "restricted">("org");
  const [scopeProjects, setScopeProjects] = useState<string[]>([]);
  const [scopeAccounts, setScopeAccounts] = useState<string[]>([]);
  const [extraScopeIds, setExtraScopeIds] = useState<string>("");
  const [lastLifecycleDetail, setLastLifecycleDetail] = useState<string | null>(null);

  const [detailWithdrawal, setDetailWithdrawal] = useState<WithdrawalRequestItem | null>(null);
  const [detailDecision, setDetailDecision] = useState<ModerationDecisionItem | null>(null);

  const canRevoke = Boolean(identity?.capabilities.includes("market.revoke"));

  const accountNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const a of accounts) map.set(a.account_id, a.display_name);
    return map;
  }, [accounts]);

  const versionById = useMemo(() => {
    const map = new Map<string, MarketVersionItem>();
    for (const v of versions) map.set(v.extension_version_id, v);
    return map;
  }, [versions]);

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

  useEffect(() => {
    onPendingCountChange?.(pendingSubCount + pendingVcCount + pendingWreqCount);
  }, [pendingSubCount, pendingVcCount, pendingWreqCount, onPendingCountChange]);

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
      setErrorMsg(sub.self_approval_blocked_reason || "禁止提交者审批自己的扩展");
      return;
    }
    if ((decision === "rejected" || decision === "request_changes") && !decisionReason.trim()) {
      setErrorMsg("拒绝或退回修改时必须填写具体原因");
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
          `审批已落盘，后台发布暂未完成：${res.publish_failure_reason || "存储不可用"}；可点击重试发布。`
        );
      } else {
        setNoticeMsg(`「${sub.name}」审核已提交：${statusDisplay(res.status).label}`);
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
          `「${sub.name}」发布重试成功${res.idempotent_replay ? "（幂等重放）" : ""}`
        );
      } else {
        setErrorMsg(`发布重试仍处于待发布状态：${res.publish_failure_reason || "存储不可用"}`);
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
      setErrorMsg(vc.self_approval_blocked_reason || "禁止发起人审批自己的扩权申请");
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
      setNoticeMsg(`范围变更申请已处理：${statusDisplay(res.status).label}`);
      setSelectedVcId(null);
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
      setErrorMsg(mode === "revoke" ? "安全撤销必须填写明确原因" : "普通下架请填写下架说明");
      return;
    }
    const confirmText =
      mode === "revoke"
        ? "确认执行安全撤销？\n将立即终止使用、级联停用下游依赖角色/模板、撤销受影响租约并请求停止在途运行。"
        : "确认执行普通下架？\n将停止新安装与新启用，已有获准绑定保留可续用。";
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
        const detail = `安全撤销完成：级联停用 ${
          res.cascaded_version_ids?.length || 0
        } 个下游版本，撤销租约 ${res.revoked_lease_ids?.length || 0} 条，通知运行 ${
          res.affected_runs?.length || 0
        } 个。`;
        setLastLifecycleDetail(detail);
        setNoticeMsg(detail);
      } else {
        const detail = "普通下架完成（已有获准绑定保留可续用）。";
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
        const detail = `范围缩小已立即生效；撤销租约 ${
          res.revoked_lease_ids?.length || 0
        } 条，受影响运行 ${res.affected_runs?.length || 0} 个。`;
        setLastLifecycleDetail(detail);
        setNoticeMsg(detail);
      } else {
        const detail = "范围扩大请求已提交待审，需由另一位管理员在「范围扩大审批」中批准。";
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

  const selectedVc = useMemo(
    () => visibilityChanges.find((v) => v.visibility_change_id === selectedVcId) || null,
    [visibilityChanges, selectedVcId]
  );

  const selectedVersion = useMemo(
    () => versions.find((v) => v.extension_version_id === selectedVersionId) || null,
    [versions, selectedVersionId]
  );

  if (accessError) {
    return (
      <>
        <div className="page-h">
          <div className="grow">
            <h1>市场审核</h1>
            <p>用户上传的角色与扩展必须由独立审核员批准，提交者不能审批自己的提交。</p>
          </div>
        </div>
        <Notice tone="bad">{accessError}</Notice>
      </>
    );
  }

  return (
    <>
      <div className="page-h">
        <div className="grow">
          <h1>市场审核</h1>
          <p>用户上传的角色与扩展必须由独立审核员批准，提交者不能审批自己的提交。</p>
        </div>
        <Button disabled={busy} onClick={() => void loadMarketData()}>
          <Icon name="refresh" size="sm" />
          刷新队列
        </Button>
      </div>

      <div style={{ marginBottom: 16 }}>
        <SegmentedControl
          value={subTab}
          onChange={setSubTab}
          options={[
            { value: "submissions", label: "待审批队列", badge: pendingSubCount },
            { value: "visibility_requests", label: "范围扩大审批", badge: pendingVcCount },
            { value: "versions", label: "已发布版本", badge: versions.length },
            { value: "audit_history", label: "下架与审核台账", badge: pendingWreqCount },
          ]}
        />
      </div>

      {subTab === "submissions" && (
        <Section
          title="提交审核队列"
          actions={
            <div className="row">
              <Select
                style={{ width: 150, height: 28 }}
                aria-label="按状态筛选提交"
                value={subStatusFilter}
                onChange={(e) => setSubStatusFilter(e.target.value)}
              >
                <option value="all">全部状态</option>
                <option value="pending_review">待审核</option>
                <option value="approved_publish_pending">待完成发布</option>
                <option value="check_failed">静态检查未通过</option>
                <option value="request_changes">已退回修改</option>
                <option value="rejected">已拒绝</option>
                <option value="published">已发布</option>
                <option value="submission_withdrawn">已撤回</option>
              </Select>
              <Select
                style={{ width: 130, height: 28 }}
                aria-label="按类目筛选提交"
                value={subCategoryFilter}
                onChange={(e) => setSubCategoryFilter(e.target.value)}
              >
                <option value="all">全部类目</option>
                <option value="skill">Skill</option>
                <option value="mcp">MCP</option>
                <option value="plugin">插件</option>
                <option value="role">角色</option>
                <option value="workflow_template">工作流模板</option>
              </Select>
            </div>
          }
        >
          <div style={{ overflowX: "auto" }}>
            <table className="tbl">
              <thead>
                <tr>
                  <th>名称</th>
                  <th>类目</th>
                  <th>提交者</th>
                  <th>安全复核</th>
                  <th>状态</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {filteredSubmissions.length === 0 && (
                  <tr>
                    <td colSpan={6} className="faint">
                      暂无匹配的提交记录
                    </td>
                  </tr>
                )}
                {filteredSubmissions.map((s) => {
                  const st = statusDisplay(s.status);
                  const authorName =
                    accountNameById.get(s.author_account_id) || "企业成员";
                  return (
                    <tr key={s.submission_id}>
                      <td>
                        <div className="row" style={{ gap: 6 }}>
                          <strong>{s.name}</strong>
                          <span className="faint small">v{s.version}</span>
                          {s.origin === "ai_generated_local" && (
                            <Pill tone="warn">AI 本地生成</Pill>
                          )}
                        </div>
                      </td>
                      <td>
                        <Pill tone="info">
                          {CATEGORY_LABELS[s.category] || s.category}
                        </Pill>
                      </td>
                      <td>
                        <div className="row" style={{ gap: 6 }}>
                          <span>{authorName}</span>
                          {!s.can_current_admin_approve && (
                            <Pill tone="bad" title={s.self_approval_blocked_reason || undefined}>
                              本人提交
                            </Pill>
                          )}
                        </div>
                      </td>
                      <td>
                        {s.flagged_for_reviewer ? (
                          <Pill tone="warn">需人工复核</Pill>
                        ) : s.check_summary?.passed === false ? (
                          <Pill tone="bad">静态阻断</Pill>
                        ) : (
                          <Pill tone="ok">静态通过</Pill>
                        )}
                      </td>
                      <td>
                        <Pill tone={st.tone}>{st.label}</Pill>
                      </td>
                      <td style={{ textAlign: "right" }}>
                        <span className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                          {s.status === "approved_publish_pending" && (
                            <Button
                              size="sm"
                              variant="primary"
                              disabled={busy}
                              onClick={() => void handlePublishRetry(s)}
                            >
                              重试发布
                            </Button>
                          )}
                          <Button size="sm" onClick={() => selectSubmission(s)}>
                            审查详情
                          </Button>
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Section>
      )}

      {subTab === "visibility_requests" && (
        <Section
          title="可见范围扩大审批队列"
          description="范围扩大申请在另一位管理员批准前不生效；并发缩小或撤销时将自动冲突作废。"
          actions={
            <Select
              style={{ width: 150, height: 28 }}
              aria-label="筛选范围变更状态"
              value={vcStatusFilter}
              onChange={(e) => setVcStatusFilter(e.target.value)}
            >
              <option value="all">全部状态</option>
              <option value="pending_review">待审核</option>
              <option value="applied_immediately">已立即缩小</option>
              <option value="approved">已批准</option>
              <option value="rejected">已拒绝</option>
            </Select>
          }
        >
          <div style={{ overflowX: "auto" }}>
            <table className="tbl">
              <thead>
                <tr>
                  <th>扩展</th>
                  <th>变更方向</th>
                  <th>发起人</th>
                  <th>状态</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {filteredVisibilityChanges.length === 0 && (
                  <tr>
                    <td colSpan={5} className="faint">
                      暂无匹配的可见范围变更记录
                    </td>
                  </tr>
                )}
                {filteredVisibilityChanges.map((vc) => {
                  const st = statusDisplay(vc.status);
                  const ver = versionById.get(vc.extension_version_id);
                  const initiatorName =
                    accountNameById.get(vc.initiator_account_id) || "管理员";
                  return (
                    <tr key={vc.visibility_change_id}>
                      <td>
                        <strong>{ver ? `${ver.name} v${ver.version}` : vc.extension_id}</strong>
                      </td>
                      <td>
                        <span className="small muted">
                          {formatScopeSummary(vc.from_scope)} → {formatScopeSummary(vc.to_scope)}
                        </span>
                      </td>
                      <td>
                        <div className="row" style={{ gap: 6 }}>
                          <span>{initiatorName}</span>
                          {!vc.can_current_admin_approve && vc.status === "pending_review" && (
                            <Pill tone="bad">本人发起</Pill>
                          )}
                        </div>
                      </td>
                      <td>
                        <Pill tone={st.tone}>{st.label}</Pill>
                      </td>
                      <td style={{ textAlign: "right" }}>
                        <Button
                          size="sm"
                          onClick={() => setSelectedVcId(vc.visibility_change_id)}
                        >
                          详情与审批
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Section>
      )}

      {subTab === "versions" && (
        <Section
          title="已发布与生命周期版本"
          actions={
            <div className="row">
              <Input
                style={{ width: 180, height: 28 }}
                placeholder="搜索扩展名称或版本"
                value={verSearch}
                onChange={(e) => setVerSearch(e.target.value)}
              />
              <Select
                style={{ width: 130, height: 28 }}
                aria-label="按类目筛选版本"
                value={verCategoryFilter}
                onChange={(e) => setVerCategoryFilter(e.target.value)}
              >
                <option value="all">全部类目</option>
                <option value="skill">Skill</option>
                <option value="mcp">MCP</option>
                <option value="plugin">插件</option>
                <option value="role">角色</option>
                <option value="workflow_template">工作流模板</option>
              </Select>
              <Select
                style={{ width: 130, height: 28 }}
                aria-label="按状态筛选版本"
                value={verStatusFilter}
                onChange={(e) => setVerStatusFilter(e.target.value)}
              >
                <option value="all">全部状态</option>
                <option value="published">已发布</option>
                <option value="withdrawn">已下架</option>
                <option value="revoked">已安全撤销</option>
              </Select>
            </div>
          }
        >
          <div style={{ overflowX: "auto" }}>
            <table className="tbl">
              <thead>
                <tr>
                  <th>扩展</th>
                  <th>类目</th>
                  <th>可见范围</th>
                  <th>状态</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {filteredVersions.length === 0 && (
                  <tr>
                    <td colSpan={5} className="faint">
                      暂无匹配的市场版本
                    </td>
                  </tr>
                )}
                {filteredVersions.map((v) => {
                  const st = statusDisplay(v.status);
                  return (
                    <tr key={v.extension_version_id}>
                      <td>
                        <div className="row" style={{ gap: 6 }}>
                          <strong>{v.name}</strong>
                          <span className="faint small">v{v.version}</span>
                          {v.origin === "ai_generated_local" && (
                            <Pill tone="warn">AI 本地生成</Pill>
                          )}
                        </div>
                      </td>
                      <td>
                        <Pill tone="info">
                          {CATEGORY_LABELS[v.category] || v.category}
                        </Pill>
                      </td>
                      <td className="small muted">{formatScopeSummary(v.visibility_scope)}</td>
                      <td>
                        <div className="row" style={{ gap: 6 }}>
                          <Pill tone={st.tone}>{st.label}</Pill>
                          {v.pending_withdrawal_requests_count > 0 && (
                            <Pill tone="warn">
                              待处理下架 {v.pending_withdrawal_requests_count}
                            </Pill>
                          )}
                        </div>
                      </td>
                      <td style={{ textAlign: "right" }}>
                        <Button size="sm" onClick={() => selectVersion(v)}>
                          管理与详情
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Section>
      )}

      {subTab === "audit_history" && (
        <>
          <Section title="作者下架申请">
            <div style={{ overflowX: "auto" }}>
              <table className="tbl">
                <thead>
                  <tr>
                    <th>扩展</th>
                    <th>申请人</th>
                    <th>理由</th>
                    <th>状态</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {withdrawalRequests.length === 0 && (
                    <tr>
                      <td colSpan={5} className="faint">
                        暂无作者下架申请
                      </td>
                    </tr>
                  )}
                  {withdrawalRequests.map((w) => {
                    const st = statusDisplay(w.status);
                    const ver = versionById.get(w.extension_version_id);
                    const requesterName =
                      accountNameById.get(w.requester_account_id) || "作者";
                    return (
                      <tr key={w.request_id}>
                        <td>
                          <strong>
                            {ver ? `${ver.name} v${ver.version}` : w.extension_id}
                          </strong>
                        </td>
                        <td>{requesterName}</td>
                        <td className="small muted">{w.reason}</td>
                        <td>
                          <Pill tone={st.tone}>{st.label}</Pill>
                        </td>
                        <td style={{ textAlign: "right" }}>
                          <span className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                            {w.status === "pending" && (
                              <>
                                <Button
                                  size="sm"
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
                                </Button>
                                <Button
                                  size="sm"
                                  variant="danger"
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
                                </Button>
                              </>
                            )}
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => setDetailWithdrawal(w)}
                            >
                              详情
                            </Button>
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Section>

          <Section title="审核裁决台账">
            <div style={{ overflowX: "auto" }}>
              <table className="tbl">
                <thead>
                  <tr>
                    <th>扩展 / 目标</th>
                    <th>独立审核员</th>
                    <th>裁决</th>
                    <th>时间</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {decisions.length === 0 && (
                    <tr>
                      <td colSpan={5} className="faint">
                        暂无审核裁决记录
                      </td>
                    </tr>
                  )}
                  {decisions.map((d) => {
                    const st = statusDisplay(d.decision);
                    const ver = d.extension_version_id
                      ? versionById.get(d.extension_version_id)
                      : undefined;
                    const reviewerName =
                      accountNameById.get(d.reviewer_account_id) || "审核员";
                    return (
                      <tr key={d.decision_id}>
                        <td>
                          <strong>
                            {ver ? `${ver.name} v${ver.version}` : d.extension_id || d.target_type}
                          </strong>
                        </td>
                        <td>{reviewerName}</td>
                        <td>
                          <Pill tone={st.tone}>{st.label}</Pill>
                        </td>
                        <td className="small muted">{formatRelativeTime(d.created_at)}</td>
                        <td style={{ textAlign: "right" }}>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => setDetailDecision(d)}
                          >
                            详情
                          </Button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Section>
        </>
      )}

      {/* Submission Review Drawer */}
      <Drawer
        open={Boolean(selectedSub)}
        onClose={() => setSelectedSubId(null)}
        title={selectedSub ? `审查详情 · ${selectedSub.name}` : ""}
      >
        {selectedSub && (
          <div className="col" style={{ gap: 14 }}>
            <Notice tone="info">
              静态检查通过仅代表进入人工审批，不自动上架；上传与审核过程绝不执行包内脚本。
            </Notice>

            <div className="subcard">
              <h4>元数据与内容摘要</h4>
              <KeyValueList
                items={[
                  {
                    label: "提交 ID",
                    value: <span className="mono">{selectedSub.submission_id}</span>,
                  },
                  {
                    label: "扩展标识",
                    value: (
                      <span className="mono">
                        {selectedSub.extension_id || "—"}@{selectedSub.version}
                      </span>
                    ),
                  },
                  {
                    label: "许可证 / 来源",
                    value: `${selectedSub.license_spdx} · ${selectedSub.origin}`,
                  },
                  {
                    label: "提交者账号",
                    value: (
                      <span>
                        {accountNameById.get(selectedSub.author_account_id) || "成员"}{" "}
                        <span className="mono faint">({selectedSub.author_account_id})</span>
                      </span>
                    ),
                  },
                  {
                    label: "目标可见范围",
                    value: formatScopeDetailed(selectedSub.target_scope),
                  },
                  {
                    label: "内容哈希",
                    value: <span className="mono">{selectedSub.content_sha256}</span>,
                  },
                  {
                    label: "权限哈希",
                    value: <span className="mono">{selectedSub.permissions_hash}</span>,
                  },
                  {
                    label: "工具列表哈希",
                    value: <span className="mono">{selectedSub.tool_list_hash || "—"}</span>,
                  },
                ]}
              />
            </div>

            {selectedSub.manifest_summary &&
              (selectedSub.category === "role" ||
                selectedSub.category === "workflow_template" ||
                Boolean(selectedSub.manifest_summary.capability_grant_note) ||
                selectedSub.manifest_summary.tools.length > 0 ||
                selectedSub.manifest_summary.credential_slots.length > 0 ||
                selectedSub.dependencies.length > 0) && (
              <div className="subcard">
                <h4>能力声明与依赖</h4>
                {selectedSub.manifest_summary.capability_grant_note && (
                  <Notice tone="warn">
                    {selectedSub.manifest_summary.capability_grant_note}
                  </Notice>
                )}
                <div className="col" style={{ gap: 8 }}>
                  {selectedSub.category === "role" && (
                    <KeyValueList
                      items={[
                        {
                          label: "角色 ID",
                          value: (
                            <span className="mono">
                              {selectedSub.manifest_summary.role_id || "—"}
                            </span>
                          ),
                        },
                        {
                          label: "角色版本 ID",
                          value: (
                            <span className="mono">
                              {selectedSub.manifest_summary.role_version_id || "—"}
                            </span>
                          ),
                        },
                        {
                          label: "调研类 / 沙箱",
                          value: `${
                            selectedSub.manifest_summary.is_research_class ? "调研类" : "普通"
                          } · ${
                            selectedSub.manifest_summary.requires_os_sandbox
                              ? "需 OS 沙箱"
                              : "无需沙箱"
                          }`,
                        },
                        {
                          label: "兼容 CLI",
                          value: selectedSub.manifest_summary.allowed_clis.join(", ") || "—",
                        },
                        {
                          label: "申请能力上限",
                          value: (
                            <div className="row" style={{ flexWrap: "wrap", gap: 4 }}>
                              {selectedSub.manifest_summary.max_capabilities.length ? (
                                selectedSub.manifest_summary.max_capabilities.map((c) => (
                                  <Tag key={c} title={c}>
                                    {formatCapabilityLabel(c)}
                                  </Tag>
                                ))
                              ) : (
                                <span className="faint">无</span>
                              )}
                            </div>
                          ),
                        },
                      ]}
                    />
                  )}
                  {selectedSub.category === "workflow_template" && (
                    <KeyValueList
                      items={[
                        {
                          label: "模板 ID",
                          value: (
                            <span className="mono">
                              {selectedSub.manifest_summary.template_id || "—"}
                            </span>
                          ),
                        },
                        {
                          label: "模板版本 ID",
                          value: (
                            <span className="mono">
                              {selectedSub.manifest_summary.template_version_id || "—"}
                            </span>
                          ),
                        },
                      ]}
                    />
                  )}
                  {selectedSub.manifest_summary.tools.length > 0 && (
                    <div>
                      <div className="small" style={{ fontWeight: 600, marginBottom: 4 }}>
                        MCP 工具 ({selectedSub.manifest_summary.tools.length})
                      </div>
                      <ul className="list-plain small mono">
                        {selectedSub.manifest_summary.tools.map((t, i) => (
                          <li key={i}>
                            {t.name} ({t.title || "—"}) — {t.description || ""}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {selectedSub.dependencies.length > 0 && (
                    <div>
                      <div className="small" style={{ fontWeight: 600, marginBottom: 4 }}>
                        依赖锁 ({selectedSub.dependencies.length})
                      </div>
                      <ul className="list-plain small mono">
                        {selectedSub.dependencies.map((d, i) => (
                          <li key={i}>
                            [{d.category || "ext"}] {d.extension_id}@{d.version}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {selectedSub.manifest_summary.credential_slots.length > 0 && (
                    <div>
                      <div className="small" style={{ fontWeight: 600, marginBottom: 4 }}>
                        凭据槽位（仅名称与用途）
                      </div>
                      <ul className="list-plain small mono">
                        {selectedSub.manifest_summary.credential_slots.map((c, i) => (
                          <li key={i}>
                            {c.name} ({c.purpose || "—"})
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              </div>
            )}

            <div className="subcard">
              <div className="row" style={{ marginBottom: 8 }}>
                <h4 className="grow" style={{ margin: 0 }}>
                  纯静态安全检查报告
                </h4>
                <Button
                  size="sm"
                  disabled={busy}
                  onClick={() => void loadCheckReport(selectedSub.submission_id)}
                >
                  刷新
                </Button>
              </div>
              {checkReport ? (
                <div className="col" style={{ gap: 8 }}>
                  <div className="row">
                    <Pill tone={checkReport.passed ? "ok" : "bad"}>
                      {checkReport.passed ? "静态检查通过" : "静态检查阻断"}
                    </Pill>
                    <Tag>脚本未执行</Tag>
                  </div>
                  {checkReport.findings.length > 0 && (
                    <Notice tone="bad">
                      <div>
                        <strong>阻断项 ({checkReport.findings.length})</strong>
                        <ul className="list-plain mono">
                          {checkReport.findings.map((f, idx) => (
                            <li key={idx}>
                              [{f.code}] {f.message}
                            </li>
                          ))}
                        </ul>
                      </div>
                    </Notice>
                  )}
                  {(checkReport.alerts.length > 0 ||
                    (checkReport.suspicious_urls && checkReport.suspicious_urls.length > 0)) && (
                    <Notice tone="warn">
                      <div>
                        <strong>需要人工复核 ({checkReport.alerts.length})</strong>
                        <ul className="list-plain">
                          {checkReport.alerts.map((a, idx) => (
                            <li key={idx}>{a.message}</li>
                          ))}
                        </ul>
                        {checkReport.suspicious_urls && checkReport.suspicious_urls.length > 0 && (
                          <div className="mono" style={{ marginTop: 4 }}>
                            可疑外链：{checkReport.suspicious_urls.join(", ")}
                          </div>
                        )}
                      </div>
                    </Notice>
                  )}
                  {checkReport.findings.length === 0 && checkReport.alerts.length === 0 && (
                    <div className="faint small">未检出阻断项或提示词注入/可疑外链警报。</div>
                  )}
                </div>
              ) : (
                <div className="faint small">正在加载静态检查报告…</div>
              )}
            </div>

            {selectedSub.status === "approved_publish_pending" && (
              <Notice tone="warn">
                <div>
                  <strong>待完成发布：</strong>
                  {selectedSub.publish_failure_reason || "上次后台原子发布未完成"}
                  <div style={{ marginTop: 8 }}>
                    <Button
                      size="sm"
                      variant="primary"
                      disabled={busy}
                      onClick={() => void handlePublishRetry(selectedSub)}
                    >
                      重试发布
                    </Button>
                  </div>
                </div>
              </Notice>
            )}

            {selectedSub.status === "pending_review" && (
              <div className="subcard">
                <h4>独立人工审核裁决</h4>
                {!selectedSub.can_current_admin_approve && (
                  <Notice tone="bad">
                    <div>
                      <strong>禁止审批自己的提交：</strong>
                      {selectedSub.self_approval_blocked_reason}
                      {selectedSub.independent_reviewer_path && (
                        <div style={{ marginTop: 4 }}>
                          处理路径：{selectedSub.independent_reviewer_path}
                        </div>
                      )}
                    </div>
                  </Notice>
                )}
                <div className="col" style={{ gap: 10 }}>
                  <Input
                    placeholder="审核意见（退回或拒绝时必填）"
                    value={decisionReason}
                    disabled={!selectedSub.can_current_admin_approve || busy}
                    onChange={(e) => setDecisionReason(e.target.value)}
                  />
                  <div className="row" style={{ justifyContent: "flex-end" }}>
                    <Button
                      variant="danger"
                      disabled={!selectedSub.can_current_admin_approve || busy}
                      onClick={() => void handleSubmissionDecision(selectedSub, "rejected")}
                    >
                      拒绝
                    </Button>
                    <Button
                      disabled={!selectedSub.can_current_admin_approve || busy}
                      onClick={() =>
                        void handleSubmissionDecision(selectedSub, "request_changes")
                      }
                    >
                      退回修改
                    </Button>
                    <Button
                      variant="primary"
                      disabled={!selectedSub.can_current_admin_approve || busy}
                      onClick={() => void handleSubmissionDecision(selectedSub, "approved")}
                    >
                      批准上架
                    </Button>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}
      </Drawer>

      {/* Visibility Change Drawer */}
      <Drawer
        open={Boolean(selectedVc)}
        onClose={() => setSelectedVcId(null)}
        title="可见范围变更详情"
      >
        {selectedVc && (
          <div className="col" style={{ gap: 14 }}>
            <div className="subcard">
              <h4>变更单信息</h4>
              <KeyValueList
                items={[
                  {
                    label: "变更单 ID",
                    value: <span className="mono">{selectedVc.visibility_change_id}</span>,
                  },
                  {
                    label: "版本 ID",
                    value: <span className="mono">{selectedVc.extension_version_id}</span>,
                  },
                  {
                    label: "版本哈希",
                    value: <span className="mono">{selectedVc.version_hash}</span>,
                  },
                  {
                    label: "原范围",
                    value: formatScopeDetailed(selectedVc.from_scope),
                  },
                  {
                    label: "目标范围",
                    value: formatScopeDetailed(selectedVc.to_scope),
                  },
                  {
                    label: "冲突说明",
                    value: selectedVc.conflict_reason || "无",
                  },
                ]}
              />
            </div>

            {selectedVc.status === "pending_review" ? (
              <div className="subcard">
                <h4>独立管理员审批</h4>
                {!selectedVc.can_current_admin_approve ? (
                  <Notice tone="bad">
                    {selectedVc.self_approval_blocked_reason || "禁止发起人审批自己的扩权申请"}
                  </Notice>
                ) : (
                  <div className="col" style={{ gap: 10 }}>
                    <Input
                      placeholder="审批意见或拒绝原因"
                      value={vcReasonMap[selectedVc.visibility_change_id] || ""}
                      onChange={(e) =>
                        setVcReasonMap((prev) => ({
                          ...prev,
                          [selectedVc.visibility_change_id]: e.target.value,
                        }))
                      }
                    />
                    <div className="row" style={{ justifyContent: "flex-end" }}>
                      <Button
                        variant="danger"
                        disabled={busy}
                        onClick={() => void handleVisibilityDecision(selectedVc, "rejected")}
                      >
                        拒绝
                      </Button>
                      <Button
                        variant="primary"
                        disabled={busy}
                        onClick={() => void handleVisibilityDecision(selectedVc, "approved")}
                      >
                        批准扩大
                      </Button>
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <Notice tone="info">
                状态：{statusDisplay(selectedVc.status).label}
                {selectedVc.reviewed_by_account_id
                  ? ` · 审核人：${
                      accountNameById.get(selectedVc.reviewed_by_account_id) ||
                      selectedVc.reviewed_by_account_id
                    }`
                  : ""}
              </Notice>
            )}
          </div>
        )}
      </Drawer>

      {/* Version Lifecycle & Scope Drawer */}
      <Drawer
        open={Boolean(selectedVersion)}
        onClose={() => setSelectedVersionId(null)}
        title={selectedVersion ? `版本管理 · ${selectedVersion.name}` : ""}
      >
        {selectedVersion && (
          <div className="col" style={{ gap: 14 }}>
            {lastLifecycleDetail && <Notice tone="ok">{lastLifecycleDetail}</Notice>}

            <div className="subcard">
              <h4>版本指纹与依赖</h4>
              <KeyValueList
                items={[
                  {
                    label: "扩展 / 版本",
                    value: (
                      <span className="mono">
                        {selectedVersion.extension_id}@{selectedVersion.version}
                      </span>
                    ),
                  },
                  {
                    label: "版本 ID",
                    value: <span className="mono">{selectedVersion.extension_version_id}</span>,
                  },
                  {
                    label: "包哈希",
                    value: <span className="mono">{selectedVersion.package_hash}</span>,
                  },
                  {
                    label: "权限哈希",
                    value: <span className="mono">{selectedVersion.permissions_hash}</span>,
                  },
                  {
                    label: "工具列表哈希",
                    value: <span className="mono">{selectedVersion.tool_list_hash || "—"}</span>,
                  },
                  {
                    label: "当前范围",
                    value: `${formatScopeDetailed(selectedVersion.visibility_scope)} (r${
                      selectedVersion.visibility_revision
                    })`,
                  },
                  {
                    label: "依赖项",
                    value: selectedVersion.dependencies.length
                      ? selectedVersion.dependencies
                          .map((d) => `${d.extension_id}@${d.version}`)
                          .join(", ")
                      : "无",
                  },
                ]}
              />
            </div>

            <div className="subcard">
              <h4>普通下架与安全撤销</h4>
              <p className="hint" style={{ marginTop: 0 }}>
                普通下架停止新安装并保留既有绑定；安全撤销立即撤销租约、级联停用下游依赖并停止在途运行。
              </p>
              <div className="col" style={{ gap: 8 }}>
                <Input
                  placeholder="填写下架或安全撤销原因"
                  value={lifecycleReason}
                  onChange={(e) => setLifecycleReason(e.target.value)}
                />
                <div className="row" style={{ justifyContent: "flex-end" }}>
                  <Button
                    disabled={busy || selectedVersion.status === "revoked"}
                    onClick={() =>
                      void handleWithdrawOrRevoke(
                        selectedVersion.extension_version_id,
                        "withdraw"
                      )
                    }
                  >
                    普通下架
                  </Button>
                  <Button
                    variant="danger"
                    disabled={busy || !canRevoke}
                    title={!canRevoke ? "需要市场安全撤销权限" : undefined}
                    onClick={() =>
                      void handleWithdrawOrRevoke(
                        selectedVersion.extension_version_id,
                        "revoke"
                      )
                    }
                  >
                    安全撤销
                  </Button>
                </div>
              </div>
            </div>

            {selectedVersion.status === "published" && (
              <div className="subcard">
                <h4>版本级可见范围变更</h4>
                <p className="hint" style={{ marginTop: 0 }}>
                  缩小范围立即生效；扩大范围将提交「范围扩大审批」队列由另一位管理员批准。
                </p>
                <div className="col" style={{ gap: 10 }}>
                  <Field label="目标范围类型">
                    <Select
                      value={scopeType}
                      onChange={(e) =>
                        setScopeType(e.target.value === "restricted" ? "restricted" : "org")
                      }
                    >
                      <option value="org">全企业可用 (org)</option>
                      <option value="restricted">限定项目/账号 (restricted)</option>
                    </Select>
                  </Field>

                  {scopeType === "restricted" && (
                    <>
                      <div className="grid-2">
                        <div>
                          <div className="small" style={{ fontWeight: 600, marginBottom: 4 }}>
                            授权项目
                          </div>
                          <div className="col" style={{ gap: 4 }}>
                            {projects.map((p) => (
                              <label key={p.project_id} className="checkbox-row">
                                <input
                                  type="checkbox"
                                  checked={scopeProjects.includes(p.project_id)}
                                  onChange={(e) =>
                                    setScopeProjects((prev) =>
                                      e.target.checked
                                        ? [...prev, p.project_id]
                                        : prev.filter((id) => id !== p.project_id)
                                    )
                                  }
                                />
                                <span>{p.name}</span>
                              </label>
                            ))}
                          </div>
                        </div>
                        <div>
                          <div className="small" style={{ fontWeight: 600, marginBottom: 4 }}>
                            授权账号
                          </div>
                          <div className="col" style={{ gap: 4 }}>
                            {accounts.map((a) => (
                              <label key={a.account_id} className="checkbox-row">
                                <input
                                  type="checkbox"
                                  checked={scopeAccounts.includes(a.account_id)}
                                  onChange={(e) =>
                                    setScopeAccounts((prev) =>
                                      e.target.checked
                                        ? [...prev, a.account_id]
                                        : prev.filter((id) => id !== a.account_id)
                                    )
                                  }
                                />
                                <span>{a.display_name}</span>
                              </label>
                            ))}
                          </div>
                        </div>
                      </div>
                      <Input
                        placeholder="可选补充项目或账号 ID（逗号分隔）"
                        value={extraScopeIds}
                        onChange={(e) => setExtraScopeIds(e.target.value)}
                      />
                    </>
                  )}

                  <div className="row" style={{ justifyContent: "flex-end" }}>
                    <Button
                      variant="primary"
                      disabled={busy}
                      onClick={() => void handleSubmitVisibilityChange(selectedVersion)}
                    >
                      提交范围变更
                    </Button>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}
      </Drawer>

      {/* Withdrawal Request Detail Modal */}
      <Modal
        open={Boolean(detailWithdrawal)}
        onClose={() => setDetailWithdrawal(null)}
        title="下架申请详情"
        size="sm"
      >
        {detailWithdrawal && (
          <KeyValueList
            items={[
              {
                label: "申请 ID",
                value: <span className="mono">{detailWithdrawal.request_id}</span>,
              },
              {
                label: "扩展 / 版本",
                value: (
                  <span className="mono">
                    {detailWithdrawal.extension_id}@{detailWithdrawal.version || "—"} (
                    {detailWithdrawal.extension_version_id})
                  </span>
                ),
              },
              {
                label: "申请人 ID",
                value: <span className="mono">{detailWithdrawal.requester_account_id}</span>,
              },
              { label: "申请理由", value: detailWithdrawal.reason },
              { label: "状态", value: statusDisplay(detailWithdrawal.status).label },
              {
                label: "处理人备注",
                value: detailWithdrawal.admin_note || "—",
              },
            ]}
          />
        )}
      </Modal>

      {/* Moderation Decision Detail Modal */}
      <Modal
        open={Boolean(detailDecision)}
        onClose={() => setDetailDecision(null)}
        title="审核裁决详情"
        size="sm"
      >
        {detailDecision && (
          <KeyValueList
            items={[
              {
                label: "裁决 ID",
                value: <span className="mono">{detailDecision.decision_id}</span>,
              },
              {
                label: "目标",
                value: (
                  <span className="mono">
                    {detailDecision.target_type}:{detailDecision.target_id}
                  </span>
                ),
              },
              {
                label: "扩展 / 版本",
                value: (
                  <span className="mono">
                    {detailDecision.extension_id || "—"} /{" "}
                    {detailDecision.extension_version_id || "—"}
                  </span>
                ),
              },
              {
                label: "绑定哈希",
                value: <span className="mono">{detailDecision.candidate_or_version_hash}</span>,
              },
              {
                label: "审核员",
                value: `${
                  accountNameById.get(detailDecision.reviewer_account_id) ||
                  detailDecision.reviewer_account_id
                } (${detailDecision.reviewer_actor_type})`,
              },
              { label: "决定", value: statusDisplay(detailDecision.decision).label },
              { label: "理由", value: detailDecision.reason || "—" },
              { label: "时间", value: formatRelativeTime(detailDecision.created_at) },
            ]}
          />
        )}
      </Modal>
    </>
  );
}
