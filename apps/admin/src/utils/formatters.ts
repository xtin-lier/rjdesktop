export type UiThemeMode = "auto" | "light" | "dark";

const THEME_STORAGE_KEY = "rj-theme";

export function readStoredTheme(): UiThemeMode {
  try {
    const raw = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (raw === "light" || raw === "dark" || raw === "auto") {
      return raw;
    }
  } catch {
    // Ignore storage unavailability.
  }
  return "auto";
}

export function applyThemeMode(mode: UiThemeMode): void {
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, mode);
  } catch {
    // Ignore storage errors.
  }
  if (mode === "auto") {
    delete document.documentElement.dataset.theme;
  } else {
    document.documentElement.dataset.theme = mode;
  }
}

export function formatRelativeTime(isoString: string | null | undefined): string {
  if (!isoString) return "—";
  const dt = new Date(isoString);
  if (Number.isNaN(dt.getTime())) return "—";

  const now = new Date();
  const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const startOfDate = new Date(dt.getFullYear(), dt.getMonth(), dt.getDate()).getTime();
  const dayDiff = Math.round((startOfToday - startOfDate) / 86400000);
  const hh = String(dt.getHours()).padStart(2, "0");
  const mm = String(dt.getMinutes()).padStart(2, "0");

  if (dayDiff === 0) return `今天 ${hh}:${mm}`;
  if (dayDiff === 1) return `昨天 ${hh}:${mm}`;
  if (dt.getFullYear() === now.getFullYear()) {
    return `${dt.getMonth() + 1} 月 ${dt.getDate()} 日`;
  }
  return `${dt.getFullYear()} 年 ${dt.getMonth() + 1} 月 ${dt.getDate()} 日`;
}

export const MODE_LABELS: Record<string, string> = {
  research: "调研模式",
  design: "设计模式",
  dev: "开发模式",
  test: "测试模式",
  ops: "运维模式",
  custom: "自定义模式",
};

export const MODE_ORDER = ["research", "design", "dev", "test", "ops"] as const;

export const POSITION_LABELS: Record<string, string> = {
  author: "作者",
  reviewer: "审查",
  tester: "测试",
};

export const APPROVAL_CEILING_LABELS: Record<string, string> = {
  manual: "手动审批",
  auto: "自动审批",
  full_access: "完全权限",
};

export const CATEGORY_LABELS: Record<string, string> = {
  skill: "Skill",
  mcp: "MCP",
  plugin: "插件",
  role: "角色",
  workflow_template: "工作流模板",
};

export const RESOURCE_CATEGORY_LABELS: Record<string, string> = {
  legacy_chat_archive: "旧聊天记录与附件归档",
  run_audit_events: "运行与审计事件日志",
  task_artifacts: "任务成果与导出产物",
  knowledge_snapshots: "知识索引历史快照",
};

export function cliDisplayName(cli: string | null | undefined): string {
  switch (cli) {
    case "hermes":
      return "Hermes";
    case "opencode":
      return "OpenCode";
    case "codex":
      return "Codex";
    case "claude":
      return "Claude";
    case "agy":
      return "Antigravity";
    default:
      return cli || "—";
  }
}

export function cliShortCode(cli: string | null | undefined): string {
  switch (cli) {
    case "hermes":
      return "He";
    case "opencode":
      return "OC";
    case "codex":
      return "Cx";
    case "claude":
      return "Cl";
    case "agy":
      return "Ag";
    default:
      return "AI";
  }
}

export function formatCapabilityLabel(cap: string): string {
  const map: Record<string, string> = {
    "knowledge.read": "知识库摘要读取",
    "knowledge.search": "知识库检索",
    "knowledge.source_snippet.read": "受控源码片段读取",
    "repository.checkout": "代码库只读检出",
    "repository.write": "分支推送申请",
    "environment.deploy": "受管环境部署",
    "market.submit": "扩展提交",
    "market.review": "扩展审核",
    "market.revoke": "扩展安全撤销",
    "admin.mode_config": "模式与角色配置",
    "web.search": "受控互联网检索",
    "external.send": "受控外发",
    browser: "浏览器只读浏览",
    "browser.read": "浏览器只读浏览",
    computer_use: "桌面操作辅助",
  };
  return map[cap] ?? "其他能力";
}

export function statusDisplay(status: string): { label: string; tone: "neutral" | "ok" | "warn" | "bad" | "info" } {
  switch (status) {
    case "published":
    case "approved":
    case "ready":
      return { label: status === "ready" ? "就绪" : status === "approved" ? "已批准" : "已发布", tone: "ok" };
    case "applied_immediately":
      return { label: "已立即缩小", tone: "ok" };
    case "pending_review":
    case "pending":
      return { label: "待审核", tone: "warn" };
    case "approved_publish_pending":
      return { label: "待完成发布", tone: "warn" };
    case "request_changes":
      return { label: "已退回修改", tone: "warn" };
    case "withdrawn":
      return { label: "已下架", tone: "warn" };
    case "submission_withdrawn":
      return { label: "已撤回", tone: "neutral" };
    case "stale":
      return { label: "已过期", tone: "warn" };
    case "check_failed":
      return { label: "静态检查未通过", tone: "bad" };
    case "rejected":
      return { label: "已拒绝", tone: "bad" };
    case "revoked":
      return { label: "已安全撤销", tone: "bad" };
    case "failed":
    case "error":
      return { label: "失败", tone: "bad" };
    default:
      return { label: status, tone: "neutral" };
  }
}


export function formatTokenCount(n: number | null | undefined): string {
  const val = Number(n ?? 0);
  if (val >= 1e6) return `${(val / 1e6).toFixed(2)}M`;
  if (val >= 1e3) return `${(val / 1e3).toFixed(1)}K`;
  return String(val);
}

export const PROTOCOL_MODE_LABELS: Record<string, string> = {
  openai: "OpenAI 兼容",
  anthropic: "Anthropic 兼容",
  both: "OpenAI / Anthropic 兼容",
};

export const PROJECT_ROLE_LABELS: Record<string, string> = {
  pm: "项目经理",
  tm: "技术经理",
  tc: "技术顾问",
  bc: "业务顾问",
};

export function userStatusDisplay(status: string): {
  label: string;
  tone: "neutral" | "info" | "ok" | "bad";
} {
  switch (status) {
    case "pending":
      return { label: "未启用", tone: "neutral" };
    case "invited":
      return { label: "待设置密码", tone: "info" };
    case "active":
      return { label: "已启用", tone: "ok" };
    case "disabled":
      return { label: "已失效", tone: "bad" };
    default:
      return { label: status, tone: "neutral" };
  }
}

export function indexStatusDisplay(status: string): {
  label: string;
  tone: "neutral" | "info" | "ok" | "warn" | "bad";
} {
  switch (status) {
    case "ready":
      return { label: "已建图", tone: "ok" };
    case "building":
      return { label: "建图中", tone: "info" };
    case "stale":
      return { label: "待更新", tone: "warn" };
    case "failed":
      return { label: "失败", tone: "bad" };
    case "missing":
    default:
      return { label: "未建图", tone: "neutral" };
  }
}

export function keyStatusDisplay(status: string): {
  label: string;
  tone: "ok" | "warn" | "bad";
} {
  switch (status) {
    case "quota_exhausted":
      return { label: "额度用尽", tone: "warn" };
    case "invalid":
      return { label: "校验失败", tone: "bad" };
    case "ok":
    default:
      return { label: "可用", tone: "ok" };
  }
}

export function formatAdminError(detail: string): string {
  const msg = (detail || "").trim();
  if (!msg) return "操作失败，请重试";
  if (msg.startsWith("provider_key_unauthorized")) {
    return "Key 校验失败：供应商拒绝了该 Key";
  }
  if (msg.startsWith("provider_key_quota_exhausted")) {
    return "Key 校验失败：供应商限流或额度已用尽（429）";
  }
  if (msg.startsWith("provider_models_probe_failed")) {
    return "Key 校验失败：无法连接供应商模型列表接口";
  }
  if (msg.startsWith("provider_url_must_be_https")) {
    return "供应商地址必须使用 https://";
  }
  if (msg.startsWith("provider_url_host_not_allowed")) {
    return "供应商域名不在出网白名单中";
  }
  if (msg.startsWith("provider_url_internal_host_forbidden") || msg.startsWith("provider_url_ip_literal_forbidden")) {
    return "供应商地址不能指向内网主机或直接使用 IP";
  }
  if (msg === "no_available_api_key") {
    return "该供应商尚未配置可用的 API Key，无法同步模型";
  }
  if (msg === "admin_privilege_required") {
    return "需要管理员权限才能执行该操作";
  }
  if (msg.startsWith("project_not_authorized")) {
    return "无权访问所选项目";
  }
  if (msg === "missing_or_invalid_bearer_token" || msg.startsWith("invalid_oidc_token")) {
    return "登录状态无效或已过期，请重新登录";
  }
  if (msg === "account_not_found_or_inactive") {
    return "账号不存在或已停用";
  }
  return msg;
}
