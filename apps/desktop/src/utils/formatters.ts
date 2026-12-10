export type UiThemeMode = "auto" | "light" | "dark";

const THEME_STORAGE_KEY = "rj-theme";

export function readStoredTheme(): UiThemeMode {
  try {
    const raw = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (raw === "light" || raw === "dark" || raw === "auto") {
      return raw;
    }
  } catch {
    // Ignore storage unavailability in restricted contexts.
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

/** Abbreviates an OS file path to a compact `~` or basename representation for display. */
export function abbreviatePath(rawPath: string | null | undefined): string {
  if (!rawPath) return "未配置";
  const normalized = rawPath.replace(/\\/g, "/");
  const homeMatch = normalized.match(/^(?:\/Users\/[^/]+|\/home\/[^/]+|[A-Za-z]:\/Users\/[^/]+)(\/.*)?$/);
  if (homeMatch) {
    return `~${homeMatch[1] ?? ""}`;
  }
  const parts = normalized.split("/").filter(Boolean);
  if (parts.length <= 2) return normalized;
  return `…/${parts.slice(-2).join("/")}`;
}

export function pathBasename(rawPath: string | null | undefined): string {
  if (!rawPath) return "";
  const parts = rawPath.replace(/\\/g, "/").split("/").filter(Boolean);
  return parts[parts.length - 1] ?? rawPath;
}

/** Formats an ISO timestamp into local human-readable text without timezone suffixes. */
export function formatRelativeTime(isoString: string | null | undefined): string {
  if (!isoString) return "";
  const dt = new Date(isoString);
  if (Number.isNaN(dt.getTime())) return "";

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

export function formatClockTime(isoString: string | null | undefined): string {
  if (!isoString) return "";
  const dt = new Date(isoString);
  if (Number.isNaN(dt.getTime())) return "";
  const hh = String(dt.getHours()).padStart(2, "0");
  const mm = String(dt.getMinutes()).padStart(2, "0");
  return `${hh}:${mm}`;
}

export function formatFileSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

const CAPABILITY_LABELS: Record<string, string> = {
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

export function formatCapabilityLabel(cap: string): string {
  return CAPABILITY_LABELS[cap] ?? "其他能力";
}

const COMPONENT_LABELS: Record<string, string> = {
  codex: "Codex 执行引擎",
  opencode: "OpenCode 执行引擎",
  hermes_closure: "Hermes 运行时",
  opencode_plugin_deps: "OpenCode 插件运行时",
  chromium: "内置受控浏览器",
  git: "随包 Git 工具",
  node: "Node.js 运行时",
  python: "Python 运行时",
  uv: "Python 包管理器",
  pdf_font: "PDF 中文字体",
};

export function formatComponentName(componentId: string, fallbackName?: string): string {
  if (COMPONENT_LABELS[componentId]) return COMPONENT_LABELS[componentId];
  return fallbackName && fallbackName.trim() ? fallbackName : componentId;
}

export const MODE_DISPLAY_LABELS: Record<string, string> = {
  all: "全部",
  research: "调研",
  design: "设计",
  dev: "开发",
  test: "测试",
  ops: "运维",
  custom: "自定义",
};

export interface TaskStateMeta {
  label: string;
  tone: "neutral" | "info" | "ok" | "warn" | "bad";
  pulse?: boolean;
  needsAttention: boolean;
}

export function getTaskStateMeta(state: string): TaskStateMeta {
  switch (state) {
    case "draft":
      return { label: "待描述任务", tone: "neutral", needsAttention: true };
    case "ready":
      return { label: "已就绪", tone: "info", needsAttention: true };
    case "running":
      return { label: "进行中", tone: "info", pulse: true, needsAttention: true };
    case "waiting_user":
      return { label: "等你处理", tone: "warn", needsAttention: true };
    case "waiting_dependency":
      return { label: "等待依赖", tone: "warn", needsAttention: true };
    case "reviewing":
      return { label: "审查中", tone: "info", pulse: true, needsAttention: true };
    case "outcome_unknown":
      return { label: "结果待确认", tone: "bad", needsAttention: true };
    case "succeeded":
      return { label: "已完成", tone: "ok", needsAttention: false };
    case "failed":
      return { label: "失败", tone: "bad", needsAttention: false };
    case "cancelled":
      return { label: "已停止", tone: "neutral", needsAttention: false };
    default:
      return { label: state, tone: "neutral", needsAttention: false };
  }
}

export function isTerminalTaskState(state: string): boolean {
  return (
    state === "cancelled" ||
    state === "succeeded" ||
    state === "failed" ||
    state === "outcome_unknown"
  );
}

export function getTerminalTaskComposerHint(state: string): string | null {
  switch (state) {
    case "cancelled":
      return "任务已停止，无法继续发送消息；如需继续请新建任务。";
    case "succeeded":
      return "任务已完成，无法继续发送消息；如需继续请新建任务。";
    case "failed":
      return "任务已失败，无法继续发送消息；如需继续请新建任务。";
    case "outcome_unknown":
      return "任务结果待确认，请先完成结果核查；无法继续发送消息。";
    default:
      return null;
  }
}

export function projectInitials(name: string): string {
  const trimmed = name.trim();
  if (!trimmed) return "RJ";
  const chars = Array.from(trimmed);
  return chars.slice(0, 2).join("");
}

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
      return cli ?? "助手";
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

export const APPROVAL_MODE_DISPLAY: Record<string, { title: string; desc: string }> = {
  manual: {
    title: "手动审批",
    desc: "每次写文件、调用工具、联网与命令均询问",
  },
  auto: {
    title: "自动审批",
    desc: "受管范围内写入与非联网工具自动执行；联网、越界与无沙箱 Shell 仍询问",
  },
  full_access: {
    title: "完全权限",
    desc: "实际生效能力内免逐次询问（始终确认清单仍逐次确认）",
  },
};
