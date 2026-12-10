import type { MouseEvent } from "react";
import type {
  BrowserControlMode,
  BrowserSessionView,
  BrowserSubmitApprovalRecord,
} from "../types/shell";
import { cliDisplayName, formatClockTime } from "../utils/formatters";
import { AgentAvatar, Button, Icon, IconButton, Notice, Pill, Tag } from "./ui";

const CONTROL_MODE_META: Record<
  BrowserControlMode,
  { tone: "info" | "accent" | "neutral"; label: string; pulse?: boolean }
> = {
  role_browsing: { tone: "info", label: "角色在浏览", pulse: true },
  user_takeover: { tone: "accent", label: "你在操作" },
  ended: { tone: "neutral", label: "已结束" },
  user_stopped: { tone: "neutral", label: "你已停止" },
};

export function hostOfUrl(url: string): string {
  return url.replace(/^[a-z]+:\/\//i, "").split("/")[0] || url;
}

export function stripHttpsPrefix(url: string): string {
  return url.replace(/^https:\/\//i, "");
}

export function BrowserApprovalCard({
  request,
  sessionStopped,
  busy,
  onDecide,
}: {
  request: BrowserSubmitApprovalRecord;
  sessionStopped: boolean;
  busy: boolean;
  onDecide: (approvalId: string, allowOnce: boolean) => void;
}) {
  const isPending = request.status === "pending" && !sessionStopped;

  return (
    <div className={`card ${isPending ? "attn" : ""}`}>
      <div className="card-b" style={{ padding: "10px 12px" }}>
        <div className="row">
          <Icon name="globe" size="sm" />
          <span className="grow">请求{request.title}</span>
          {isPending ? (
            <Pill tone="warn">需要你批准</Pill>
          ) : request.status === "allowed_once" ? (
            <Pill tone="ok">已允许一次</Pill>
          ) : (
            <Pill tone="bad">已拒绝</Pill>
          )}
        </div>
        <div className="mono faint small" style={{ marginTop: 6, wordBreak: "break-all" }}>
          <b style={{ color: "var(--text)" }}>{request.method}</b> {request.url}
        </div>
        {request.fields.length > 0 && (
          <dl className="kv" style={{ marginTop: 8 }}>
            {request.fields.map(([k, v]) => (
              <div key={`${k}:${v}`} className="kv-row">
                <dt>{k}</dt>
                <dd>{v}</dd>
              </div>
            ))}
          </dl>
        )}
        {request.sensitive_blocked_reason && (
          <div style={{ marginTop: 8 }}>
            <Notice tone="bad">{request.sensitive_blocked_reason}</Notice>
          </div>
        )}
      </div>
      {isPending && (
        <div className="card-f">
          <span className="faint small grow">只放行这一次请求；下次提交还会再问你。</span>
          <Button
            size="sm"
            variant="danger"
            disabled={busy}
            onClick={() => onDecide(request.approval_id, false)}
          >
            拒绝
          </Button>
          <Button
            size="sm"
            variant="primary"
            disabled={busy || Boolean(request.sensitive_blocked_reason)}
            onClick={() => onDecide(request.approval_id, true)}
          >
            允许一次
          </Button>
        </div>
      )}
    </div>
  );
}

export function BrowserPanel({
  sessions,
  selectedRunId,
  onSelectRunId,
  busy,
  onTakeover,
  onHandback,
  onStop,
  onNavigate,
  onInteract,
  onDecideApproval,
}: {
  sessions: BrowserSessionView[];
  selectedRunId: string | null;
  onSelectRunId: (runId: string) => void;
  busy: boolean;
  onTakeover: (runId: string) => Promise<void>;
  onHandback: (runId: string) => Promise<void>;
  onStop: (runId: string) => Promise<void>;
  onNavigate: (
    runId: string,
    action: "back" | "forward" | "reload" | "go",
    index?: number,
  ) => Promise<void>;
  onInteract: (
    runId: string,
    kind: "click" | "scroll",
    x: number,
    y: number,
    deltaY?: number,
  ) => Promise<void>;
  onDecideApproval: (runId: string, approvalId: string, allowOnce: boolean) => Promise<void>;
}) {
  if (sessions.length === 0) {
    return (
      <div className="faint" style={{ padding: "40px 10px", textAlign: "center" }}>
        <Icon name="globe" />
        <div style={{ marginTop: 8 }}>这个任务的角色没有使用浏览器。</div>
        <div className="small" style={{ marginTop: 4 }}>
          角色需要“浏览器只读浏览”能力，且项目允许外网访问，才会打开浏览器。
        </div>
      </div>
    );
  }

  const activeSession =
    sessions.find((s) => s.run_id === selectedRunId) ?? sessions[sessions.length - 1];
  const modeMeta = CONTROL_MODE_META[activeSession.control_mode] ?? CONTROL_MODE_META.ended;
  const isLive =
    activeSession.control_mode === "role_browsing" ||
    activeSession.control_mode === "user_takeover";
  const canNav = activeSession.control_mode === "user_takeover";
  const curIdx = Math.min(
    activeSession.current_page_index,
    Math.max(0, activeSession.pages.length - 1),
  );
  const currentPage = activeSession.pages[curIdx] ?? null;
  const activeFocus = currentPage?.reading_focus ?? activeSession.reading_focus ?? null;
  const hasPendingSubmit = activeSession.submit_requests.some((r) => r.status === "pending");

  const roleNameCounts = new Map<string, number>();
  for (const s of sessions) {
    roleNameCounts.set(s.role_name, (roleNameCounts.get(s.role_name) ?? 0) + 1);
  }

  function handleLiveViewportClick(e: MouseEvent<HTMLDivElement>) {
    if (!canNav || !activeSession.cdp_attached) return;
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const relX = ((e.clientX - rect.left) / rect.width) * 1280;
    const relY = ((e.clientY - rect.top) / rect.height) * 880;
    void onInteract(activeSession.run_id, "click", relX, relY);
  }

  return (
    <div>
      {sessions.length > 1 && (
        <div className="seg" style={{ marginBottom: 10 }}>
          {sessions.map((s, idx) => {
            const dup = (roleNameCounts.get(s.role_name) ?? 0) > 1;
            const label = dup ? `${s.role_name} #${idx + 1}` : s.role_name;
            return (
              <button
                key={s.run_id}
                type="button"
                className={s.run_id === activeSession.run_id ? "on" : ""}
                onClick={() => onSelectRunId(s.run_id)}
              >
                {label}
              </button>
            );
          })}
        </div>
      )}

      <div className="br-head">
        <AgentAvatar cli={activeSession.cli} />
        <div className="grow" style={{ minWidth: 0 }}>
          <div style={{ fontWeight: 600 }}>
            {activeSession.role_name}
            <span className="faint" style={{ fontWeight: 400 }}>
              {" "}
              · {cliDisplayName(activeSession.cli)}
            </span>
          </div>
          <div className="faint small">
            {isLive
              ? `${formatClockTime(activeSession.started_at)} 开始`
              : `${formatClockTime(activeSession.started_at)}–${formatClockTime(activeSession.ended_at)}`}
            {" · "}
            {activeSession.pages.length} 个页面
          </div>
        </div>
        <Pill tone={modeMeta.tone} dot={isLive} pulse={Boolean(modeMeta.pulse)}>
          {modeMeta.label}
        </Pill>
      </div>

      <div className="br-bar">
        <IconButton
          icon="back"
          iconSize="sm"
          label="后退"
          disabled={busy || !canNav || curIdx <= 0}
          onClick={() => void onNavigate(activeSession.run_id, "back")}
        />
        <IconButton
          icon="fwd"
          iconSize="sm"
          label="前进"
          disabled={busy || !canNav || curIdx >= activeSession.pages.length - 1}
          onClick={() => void onNavigate(activeSession.run_id, "forward")}
        />
        <IconButton
          icon="reload"
          iconSize="sm"
          label="刷新"
          disabled={busy || !canNav}
          onClick={() => void onNavigate(activeSession.run_id, "reload")}
        />
        <div className="br-url" title={currentPage?.url ?? "about:blank"}>
          <Icon name="lock" size="sm" />
          <span className="ellipsis">
            {currentPage ? stripHttpsPrefix(currentPage.url) : "尚未打开页面"}
          </span>
        </div>
      </div>

      {activeSession.control_mode === "user_stopped" ? (
        <div className="br-view br-empty">
          <Icon name="stop" />
          <div>浏览已停止</div>
          <div className="small faint">浏览器已关闭，临时配置已清除。下面的记录仍可查看。</div>
        </div>
      ) : (
        <div className={`br-view ${canNav ? "user" : ""}`}>
          {canNav && (
            <div className="br-banner">
              <Icon name="hand" size="sm" />
              <span>
                你正在操作这个页面，{activeSession.role_name}已暂停。页面上的提交仍需你批准。
              </span>
            </div>
          )}

          {currentPage?.snapshot_png_base64 ? (
            <div
              className="br-live-wrap"
              style={{ cursor: canNav ? "pointer" : "default" }}
              onClick={handleLiveViewportClick}
            >
              <img
                className="br-live-img"
                src={`data:image/png;base64,${currentPage.snapshot_png_base64}`}
                alt={currentPage.title}
              />
              {activeSession.control_mode === "role_browsing" && activeFocus && (
                <div
                  className="br-focus-box"
                  style={{
                    left: `${activeFocus.x_pct || 8}%`,
                    top: `${activeFocus.y_pct || 34}%`,
                    width: `${activeFocus.width_pct || 84}%`,
                    height: `${activeFocus.height_pct || 24}%`,
                  }}
                >
                  <span className="br-cursor">
                    {activeFocus.label || `${activeSession.role_name}正在读取`}
                  </span>
                </div>
              )}
            </div>
          ) : currentPage ? (
            <div className="br-page">
              <div className="br-site">{hostOfUrl(currentPage.url)}</div>
              <div className="br-title">{currentPage.title}</div>
              <div className="br-line" style={{ width: "92%" }} />
              <div className="br-line" style={{ width: "86%" }} />
              <div className={`br-read ${activeSession.control_mode === "role_browsing" ? "" : "off"}`}>
                {activeFocus?.excerpt ? (
                  <div className="br-preview-text">{activeFocus.excerpt}</div>
                ) : currentPage.body_preview ? (
                  <div className="br-preview-text">{currentPage.body_preview}</div>
                ) : (
                  <>
                    <div className="br-line" style={{ width: "95%" }} />
                    <div className="br-line" style={{ width: "78%" }} />
                    <div className="br-line" style={{ width: "88%" }} />
                  </>
                )}
                {activeSession.control_mode === "role_browsing" && (
                  <span className="br-cursor">
                    {activeFocus?.label || `${activeSession.role_name}正在读取`}
                  </span>
                )}
              </div>
              <div className="br-line" style={{ width: "70%" }} />
              <div className="br-line" style={{ width: "82%" }} />
              {hasPendingSubmit && (
                <div className="br-form">
                  <div className="br-line" style={{ width: "40%", height: 7 }} />
                  <div className="br-input" />
                  <div className="br-input" />
                  <div className="br-btn">提交表单（需批准）</div>
                </div>
              )}
            </div>
          ) : (
            <div className="br-view br-empty" style={{ border: 0 }}>
              <Icon name="globe" />
              <div className="small faint">等待角色打开首个网页…</div>
            </div>
          )}

          {!isLive && currentPage && (
            <div className="br-replay">页面快照 · {formatClockTime(currentPage.timestamp)}</div>
          )}
        </div>
      )}

      {activeSession.control_mode === "role_browsing" && (
        <div className="row" style={{ marginTop: 10 }}>
          <Button size="sm" disabled={busy} onClick={() => void onTakeover(activeSession.run_id)}>
            <Icon name="hand" size="sm" />
            接手
          </Button>
          <Button
            size="sm"
            variant="danger"
            disabled={busy}
            onClick={() => void onStop(activeSession.run_id)}
          >
            <Icon name="stop" size="sm" />
            停止浏览
          </Button>
          <span className="grow" />
          <span className="faint small">接手后角色暂停</span>
        </div>
      )}

      {activeSession.control_mode === "user_takeover" && (
        <div className="row" style={{ marginTop: 10 }}>
          <Button
            size="sm"
            variant="primary"
            disabled={busy}
            onClick={() => void onHandback(activeSession.run_id)}
          >
            交还给{activeSession.role_name}
          </Button>
          <Button
            size="sm"
            variant="danger"
            disabled={busy}
            onClick={() => void onStop(activeSession.run_id)}
          >
            <Icon name="stop" size="sm" />
            停止浏览
          </Button>
        </div>
      )}

      {activeSession.submit_requests.length > 0 && (
        <div className="col" style={{ gap: 8, marginTop: 14 }}>
          <div className="small faint">待处理的请求</div>
          {activeSession.submit_requests.map((req) => (
            <BrowserApprovalCard
              key={req.approval_id}
              request={req}
              sessionStopped={activeSession.control_mode === "user_stopped"}
              busy={busy}
              onDecide={(aid, allow) => void onDecideApproval(activeSession.run_id, aid, allow)}
            />
          ))}
        </div>
      )}

      <div style={{ marginTop: 14 }}>
        <div className="small faint" style={{ marginBottom: 6 }}>
          浏览记录{isLive ? "" : "（点击查看页面快照）"}
        </div>
        {activeSession.pages.length === 0 && activeSession.blocked_events.length === 0 ? (
          <div className="faint small">暂无浏览或拦截记录。</div>
        ) : (
          <>
            {activeSession.pages.map((p, idx) => {
              const clickable = activeSession.control_mode !== "role_browsing";
              return (
                <button
                  key={p.page_id}
                  type="button"
                  className={`br-hist ${idx === curIdx ? "on" : ""}`}
                  disabled={busy || !clickable}
                  onClick={() => {
                    if (clickable) void onNavigate(activeSession.run_id, "go", idx);
                  }}
                >
                  <span className="mono faint small">{formatClockTime(p.timestamp)}</span>
                  <span className="grow" style={{ minWidth: 0 }}>
                    <div className="ellipsis">{p.title}</div>
                    <div className="faint mono small ellipsis">{hostOfUrl(p.url)}</div>
                  </span>
                  <Tag>
                    {p.method} {p.status}
                  </Tag>
                </button>
              );
            })}
            {activeSession.blocked_events.map((blk) => (
              <div key={blk.event_id} className="br-hist blocked">
                <span className="mono faint small">{formatClockTime(blk.timestamp)}</span>
                <span className="grow" style={{ minWidth: 0 }}>
                  <div>{blk.kind} · 已拦截</div>
                  <div className="faint small ellipsis" title={blk.target}>
                    {blk.reason}
                  </div>
                </span>
                <Icon name="lock" size="sm" />
              </div>
            ))}
          </>
        )}
      </div>

      <div style={{ marginTop: 14 }}>
        <Notice icon="shield">
          <div className="small">
            <b>这个浏览器和你自己的浏览器分开。</b>
            每次运行使用全新的临时配置，不带你的登录信息、密码和扩展；所有流量经企业出网代理；上传文件、打开本机文件和实时连接已禁用；提交表单等写操作每次都要你批准。运行结束后临时配置会清除。
            <div className="faint" style={{ marginTop: 4 }}>
              浏览引擎：{activeSession.engine_label}
            </div>
          </div>
        </Notice>
      </div>
    </div>
  );
}
