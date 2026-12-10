import { homeDir } from "@tauri-apps/api/path";
import { useEffect, useRef, useState } from "react";
import type {
  AuthorizedProject,
  NetworkDiagnostics,
  RuntimeSelfCheckReport,
  RuntimeStatus,
  WorkspaceBinding,
} from "../types/shell";
import { abbreviatePath } from "../utils/formatters";
import { RuntimeDiagnostics } from "./RuntimeDiagnostics";
import { Button, Field, Input, Modal, Notice, Select, Spinner, Stepper } from "./ui";

const ONBOARDING_STEPS = ["登录", "选择工作区", "建立项目工作区"];

export function sanitizeAccountSlug(accountId?: string | null): string {
  const raw = (accountId ?? "").trim();
  if (!raw) return "";
  return raw.replace(/[^a-zA-Z0-9._-]+/g, "_");
}

export function buildRecommendedWorkspaceDir(
  home: string,
  accountId?: string | null,
): string {
  const clean = home.replace(/[\\/]+$/, "");
  const sep = clean.includes("\\") ? "\\" : "/";
  const slug = sanitizeAccountSlug(accountId);
  return slug ? `${clean}${sep}RJWork${sep}${slug}` : `${clean}${sep}RJWork`;
}

export function suggestAlternateWorkspaceDir(
  currentPath: string,
  recommendedDir: string,
  accountId?: string | null,
): string {
  const clean = currentPath.trim().replace(/[\\/]+$/, "");
  const sep = clean.includes("\\") || recommendedDir.includes("\\") ? "\\" : "/";
  const slug = sanitizeAccountSlug(accountId) || "user";
  if (recommendedDir && recommendedDir !== clean) {
    return recommendedDir;
  }
  if (clean) {
    return `${clean}-2`;
  }
  return `~${sep}RJWork${sep}${slug}-2`;
}

export function formatWorkspaceError(
  raw: string | null,
  accountId?: string | null,
): string | null {
  if (!raw) return null;
  const mismatch = raw.match(
    /workspace owner mismatch:\s*expected account\s+([^,\s]+),\s*found\s+([^\s]+)/i,
  );
  if (mismatch) {
    const expected = mismatch[1];
    const actual = mismatch[2];
    const slug = sanitizeAccountSlug(accountId ?? expected) || expected;
    return `所选目录已被其他账号（${actual}）绑定为专属工作区，当前账号（${expected}）不能复用。请选择「指定其他本地目录」并输入新路径（如 ~/RJWork/${slug}），或切换回原账号登录。`;
  }
  return raw;
}

export function OnboardingGate({
  status,
  isReleaseBuild,
  bound,
  projects,
  selectedProjectId,
  onSelectProjectId,
  cloudUrlInput,
  onCloudUrlChange,
  caCertInput,
  onCaCertChange,
  workspaceInput,
  onWorkspaceInputChange,
  createIfMissing,
  onCreateIfMissingChange,
  loginPendingUrl,
  diagnostics,
  selfCheck,
  busy,
  selfCheckBusy,
  errorMsg,
  onStartLogin,
  onCancelLoginWait,
  onDiagnostics,
  onRunSelfCheck,
  onBindWorkspace,
  onOpenProject,
  onLogout,
  resolveHomeDir = homeDir,
}: {
  status: RuntimeStatus | null;
  isReleaseBuild: boolean;
  bound: WorkspaceBinding | null;
  projects: AuthorizedProject[];
  selectedProjectId: string;
  onSelectProjectId: (projectId: string) => void;
  cloudUrlInput: string;
  onCloudUrlChange: (value: string) => void;
  caCertInput: string;
  onCaCertChange: (value: string) => void;
  workspaceInput: string;
  onWorkspaceInputChange: (value: string) => void;
  createIfMissing: boolean;
  onCreateIfMissingChange: (value: boolean) => void;
  loginPendingUrl: string | null;
  diagnostics: NetworkDiagnostics | null;
  selfCheck: RuntimeSelfCheckReport | null;
  busy: boolean;
  selfCheckBusy: boolean;
  errorMsg: string | null;
  onStartLogin: () => void;
  onCancelLoginWait: () => void;
  onDiagnostics: () => void;
  onRunSelfCheck: () => void;
  onBindWorkspace: (overridePath?: string) => void;
  onOpenProject: () => void;
  onLogout: () => void;
  resolveHomeDir?: () => Promise<string>;
}) {
  const [modalKind, setModalKind] = useState<"diagnostics" | "about" | null>(null);
  const [recommendedDir, setRecommendedDir] = useState<string>("");
  const [wsChoice, setWsChoice] = useState<"recommended" | "custom">("custom");
  const userSelectedCustomRef = useRef(false);
  const latestOnWorkspaceChangeRef = useRef(onWorkspaceInputChange);
  latestOnWorkspaceChangeRef.current = onWorkspaceInputChange;
  const latestWorkspaceInputRef = useRef(workspaceInput);
  latestWorkspaceInputRef.current = workspaceInput;
  const accountId = status?.identity?.account_id ?? "";
  const prevAccountRef = useRef(accountId);
  if (prevAccountRef.current !== accountId) {
    prevAccountRef.current = accountId;
    userSelectedCustomRef.current = false;
  }

  useEffect(() => {
    let active = true;
    void resolveHomeDir()
      .then((dir) => {
        if (!active || !dir) return;
        const nextRec = buildRecommendedWorkspaceDir(dir, accountId);
        setRecommendedDir(nextRec);
        if (userSelectedCustomRef.current) {
          return;
        }
        const curInput = latestWorkspaceInputRef.current.trim();
        if (!curInput || curInput === nextRec) {
          setWsChoice("recommended");
          if (!curInput) {
            latestOnWorkspaceChangeRef.current(nextRec);
          }
        } else {
          setWsChoice("custom");
        }
      })
      .catch(() => {
        if (active) setWsChoice("custom");
      });
    return () => {
      active = false;
    };
  }, [accountId, resolveHomeDir]);

  const authenticated = Boolean(status?.authenticated);
  const stepIndex = !authenticated ? 0 : !bound ? 1 : 2;
  const deployCfgErr = status?.deployment_config_error ?? null;
  const displayName = status?.identity?.display_name ?? "当前用户";
  const selectedProj = projects.find((p) => p.project_id === selectedProjectId) ?? null;
  const formattedErrorMsg = formatWorkspaceError(errorMsg, accountId);
  const isOwnerMismatchErr = Boolean(
    formattedErrorMsg &&
      (formattedErrorMsg.includes("已被其他账号") ||
        /owner mismatch/i.test(formattedErrorMsg)),
  );
  const suggestedAltDir = isOwnerMismatchErr
    ? suggestAlternateWorkspaceDir(workspaceInput, recommendedDir, accountId)
    : "";

  const canSubmitWorkspace =
    wsChoice === "recommended" && recommendedDir
      ? true
      : Boolean(workspaceInput.trim());

  const devOnlyLoginConfig = import.meta.env.DEV && !isReleaseBuild;

  return (
    <div className="window">
      <div className="onb">
        <div className="onb-card">
          {stepIndex === 0 && (
            <div className="col" style={{ gap: 14 }}>
              <div>
                <div className="onb-logo">RJ</div>
                <h1>登录 RJDeskTop</h1>
                <p className="lead" style={{ marginBottom: 0 }}>
                  使用企业账号登录。登录在系统浏览器中完成，本应用不保存你的密码。
                </p>
              </div>

              {deployCfgErr && <Notice tone="bad">{deployCfgErr}</Notice>}
              {formattedErrorMsg && <Notice tone="bad">{formattedErrorMsg}</Notice>}

              {devOnlyLoginConfig && (
                <div className="col" style={{ gap: 10 }}>
                  <Field label="云端服务地址（开发环境）">
                    <Input
                      type="url"
                      value={cloudUrlInput}
                      onChange={(e) => onCloudUrlChange(e.target.value)}
                      disabled={busy}
                    />
                  </Field>
                  <Field label="测试 CA 证书路径（可选）">
                    <Input
                      type="text"
                      placeholder="例如 deploy/certs/ca.crt"
                      value={caCertInput}
                      onChange={(e) => onCaCertChange(e.target.value)}
                      disabled={busy}
                    />
                  </Field>
                </div>
              )}

              {busy || loginPendingUrl ? (
                <div className="col" style={{ gap: 10 }}>
                  <Notice tone="info">
                    <div className="row" style={{ gap: 8 }}>
                      <Spinner />
                      <span>已在系统浏览器打开企业登录页，请在浏览器中完成登录…</span>
                    </div>
                  </Notice>
                  {devOnlyLoginConfig && loginPendingUrl && (
                    <div className="tooldetail" style={{ wordBreak: "break-all" }}>
                      {loginPendingUrl}
                    </div>
                  )}
                  <Button size="lg" style={{ width: "100%" }} onClick={onCancelLoginWait}>
                    取消等待
                  </Button>
                </div>
              ) : (
                <Button
                  variant="primary"
                  size="lg"
                  style={{ width: "100%" }}
                  onClick={onStartLogin}
                  disabled={!status || Boolean(deployCfgErr)}
                >
                  使用企业账号登录
                </Button>
              )}

              <div className="onb-foot">
                <button type="button" onClick={() => setModalKind("diagnostics")}>
                  网络诊断
                </button>
                <button type="button" onClick={() => setModalKind("about")}>
                  关于与隐私
                </button>
                <span className="faint">v{status?.version ?? "0.1.0"}</span>
              </div>
            </div>
          )}

          {stepIndex === 1 && (
            <div className="col" style={{ gap: 14 }}>
              <Stepper steps={ONBOARDING_STEPS} currentIndex={1} />
              <div>
                <h1>选择本地工作区</h1>
                <p className="lead" style={{ marginBottom: 0 }}>
                  项目资料、成果、任务记录和代码都会保存在这个目录下。它只属于你的账号{" "}
                  <b>{displayName}</b>。
                </p>
              </div>

              {formattedErrorMsg && (
                <Notice tone="bad">
                  <div className="col" style={{ gap: 8 }}>
                    <span>{formattedErrorMsg}</span>
                    {suggestedAltDir && (
                      <div>
                        <Button
                          size="sm"
                          onClick={() => {
                            userSelectedCustomRef.current = true;
                            setWsChoice("custom");
                            onWorkspaceInputChange(suggestedAltDir);
                          }}
                        >
                          改用建议目录：{abbreviatePath(suggestedAltDir)}
                        </Button>
                      </div>
                    )}
                  </div>
                </Notice>
              )}

              <div className="col" style={{ gap: 6 }}>
                {recommendedDir && (
                  <button
                    type="button"
                    className={`choice ${wsChoice === "recommended" ? "on" : ""}`}
                    onClick={() => {
                      userSelectedCustomRef.current = false;
                      setWsChoice("recommended");
                      onWorkspaceInputChange(recommendedDir);
                    }}
                  >
                    <span className="radio" />
                    <div className="grow">
                      <div className="mono" style={{ fontSize: 12.5 }}>
                        {abbreviatePath(recommendedDir)}
                      </div>
                      <div className="small faint">推荐默认目录（当前账号专属）· 不存在时自动创建</div>
                    </div>
                  </button>
                )}

                <button
                  type="button"
                  className={`choice ${wsChoice === "custom" ? "on" : ""}`}
                  onClick={() => {
                    userSelectedCustomRef.current = true;
                    setWsChoice("custom");
                  }}
                >
                  <span className="radio" />
                  <div className="grow">
                    <div style={{ fontWeight: 500 }}>指定其他本地目录</div>
                    <div className="small faint">选择本机已有或新建空目录作为专属工作区</div>
                  </div>
                </button>
              </div>

              {wsChoice === "custom" && (
                <div className="col" style={{ gap: 8 }}>
                  <Field label="本地工作区路径">
                    <Input
                      type="text"
                      placeholder="输入本地目录路径"
                      value={workspaceInput}
                      onChange={(e) => {
                        userSelectedCustomRef.current = true;
                        setWsChoice("custom");
                        onWorkspaceInputChange(e.target.value);
                      }}
                      disabled={busy}
                    />
                  </Field>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={createIfMissing}
                      onChange={(e) => onCreateIfMissingChange(e.target.checked)}
                    />
                    <span>目录不存在时创建空目录</span>
                  </label>
                </div>
              )}

              <Button
                variant="primary"
                size="lg"
                style={{ width: "100%", marginTop: 4 }}
                loading={busy}
                disabled={busy || !canSubmitWorkspace}
                onClick={() =>
                  onBindWorkspace(
                    wsChoice === "recommended" && recommendedDir
                      ? recommendedDir
                      : workspaceInput.trim(),
                  )
                }
              >
                {busy ? "正在初始化工作区…" : "使用这个目录"}
              </Button>

              <div className="onb-foot">
                <button type="button" onClick={onLogout} disabled={busy}>
                  切换账号登录
                </button>
              </div>
            </div>
          )}

          {stepIndex === 2 && bound && (
            <div className="col" style={{ gap: 14 }}>
              <Stepper steps={ONBOARDING_STEPS} currentIndex={2} />
              <div>
                <h1>建立第一个项目工作区</h1>
                <p className="lead" style={{ marginBottom: 0 }}>
                  只能从你已获授权的云端项目中选择。建立工作区不会下载源码，调研和设计不需要 GitLab 账号。
                </p>
              </div>

              {formattedErrorMsg && <Notice tone="bad">{formattedErrorMsg}</Notice>}

              <Field
                label="云端已授权项目"
                hint="看不到需要的项目？请联系项目管理员在 Web 管理端为你授权。"
              >
                <Select
                  value={selectedProjectId}
                  onChange={(e) => onSelectProjectId(e.target.value)}
                  disabled={busy || projects.length === 0}
                >
                  {projects.length === 0 ? (
                    <option value="">暂无已授权项目</option>
                  ) : (
                    <>
                      <option value="">请选择项目…</option>
                      {projects.map((p) => (
                        <option key={p.project_id} value={p.project_id}>
                          {p.name}
                        </option>
                      ))}
                    </>
                  )}
                </Select>
              </Field>

              {selectedProj && (
                <div className="tooldetail">
                  {`${abbreviatePath(bound.root_path)}/projects/${selectedProj.name}/\n  materials/   资料\n  artifacts/   成果\n  tasks/       任务记录\n  （repos/ 在开发或运维需要时才建立）`}
                </div>
              )}

              <Button
                variant="primary"
                size="lg"
                style={{ width: "100%", marginTop: 4 }}
                loading={busy}
                disabled={busy || !selectedProjectId}
                onClick={onOpenProject}
              >
                {busy ? "正在打开项目…" : "进入工作台"}
              </Button>

              <div className="onb-foot">
                <button type="button" onClick={onLogout} disabled={busy}>
                  退出登录
                </button>
              </div>
            </div>
          )}
        </div>
      </div>

      <Modal
        open={modalKind === "diagnostics"}
        onClose={() => setModalKind(null)}
        title="网络诊断与运行检查"
        footer={
          <Button onClick={() => setModalKind(null)}>关闭</Button>
        }
      >
        <div className="col" style={{ gap: 14 }}>
          {devOnlyLoginConfig && (
            <div className="col" style={{ gap: 10 }}>
              <Field label="检测目标地址（开发环境）">
                <Input
                  type="url"
                  value={cloudUrlInput}
                  onChange={(e) => onCloudUrlChange(e.target.value)}
                  disabled={busy}
                />
              </Field>
              <Field label="测试 CA 证书路径（可选）">
                <Input
                  type="text"
                  placeholder="例如 deploy/certs/ca.crt"
                  value={caCertInput}
                  onChange={(e) => onCaCertChange(e.target.value)}
                  disabled={busy}
                />
              </Field>
            </div>
          )}

          <div className="row">
            <Button
              variant="primary"
              onClick={onDiagnostics}
              loading={busy}
              disabled={busy || !status || Boolean(deployCfgErr)}
            >
              检测企业云端连通性
            </Button>
            {diagnostics && (
              <span className="small muted">
                {diagnostics.ok ? "企业认证与网关服务可达" : "连通检查未通过"}
              </span>
            )}
          </div>

          {diagnostics && (
            <Notice tone={diagnostics.ok ? "ok" : "bad"}>
              <div>
                <div>
                  <b>连通状态：</b>
                  {diagnostics.ok ? "正常" : "不可达"}
                </div>
                {diagnostics.error && <div className="small">{diagnostics.error}</div>}
              </div>
            </Notice>
          )}

          <div className="sep" style={{ margin: "4px 0" }} />

          <RuntimeDiagnostics
            report={selfCheck ?? status?.runtime_self_check ?? null}
            busy={busy}
            selfCheckBusy={selfCheckBusy}
            onRunSelfCheck={onRunSelfCheck}
            defaultExpanded={false}
          />
        </div>
      </Modal>

      <Modal
        open={modalKind === "about"}
        onClose={() => setModalKind(null)}
        title="关于与隐私"
        footer={
          <Button onClick={() => setModalKind(null)}>关闭</Button>
        }
      >
        <div className="col" style={{ gap: 14 }}>
          <ul className="list-plain small muted" style={{ lineHeight: 1.7 }}>
            <li>
              RJDeskTop 通过系统浏览器完成企业账号登录，桌面端不保存密码，登录令牌仅保留在受保护存储中。
            </li>
            <li>
              本地工作区与单一企业账号绑定，用于应用层账号隔离；同一系统账户下的文件隔离需配合系统账户与磁盘加密策略。
            </li>
            <li>任务明细只保存在本机，成果需要你明确操作才会共享到项目云端。</li>
            <li>模型供应商凭据只保存在云端网关，不会下发到本机。</li>
          </ul>
          <div className="small faint">RJDeskTop v{status?.version ?? "0.1.0"} · 企业内部版</div>
          <div className="sep" style={{ margin: "2px 0" }} />
          <RuntimeDiagnostics
            report={selfCheck ?? status?.runtime_self_check ?? null}
            busy={busy}
            selfCheckBusy={selfCheckBusy}
            onRunSelfCheck={onRunSelfCheck}
            defaultExpanded={false}
          />
        </div>
      </Modal>
    </div>
  );
}
