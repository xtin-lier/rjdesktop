import { useState } from "react";
import type {
  ArtifactRegistryStatus,
  AuthorizedProject,
  CliPlatformCapabilities,
  GitLabTokenStatus,
  LocalProjectDir,
  ReleaseManifest,
  ReleaseVerificationOutcome,
  RuntimeSelfCheckReport,
  RuntimeStatus,
  SettingsTab,
  WorkspaceBinding,
} from "../types/shell";
import {
  abbreviatePath,
  formatCapabilityLabel,
  formatFileSize,
  formatRelativeTime,
  type UiThemeMode,
} from "../utils/formatters";
import { RuntimeDiagnostics } from "./RuntimeDiagnostics";
import {
  Button,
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

const SETTINGS_TABS: { id: SettingsTab; label: string }[] = [
  { id: "account", label: "账号与工作区" },
  { id: "gitlab", label: "GitLab 凭据" },
  { id: "runtime", label: "运行环境" },
  { id: "browser", label: "内置浏览器" },
  { id: "about", label: "关于与隐私" },
];

export function SettingsView({
  activeTab,
  onTabChange,
  status,
  bound,
  activeProj,
  projects,
  selectedProjectId,
  onSelectProjectId,
  workspaceInput,
  onWorkspaceInputChange,
  createIfMissing,
  onCreateIfMissingChange,
  onBindWorkspace,
  onOpenProject,
  onLogout,
  gitlabStatuses,
  selectedGitLabInstanceId,
  onSelectGitLabInstanceId,
  gitlabTokenInput,
  onGitlabTokenInputChange,
  onSaveGitLabToken,
  onDeleteGitLabToken,
  artifactStatuses,
  selectedRegistryId,
  onSelectRegistryId,
  artifactSecretInput,
  onArtifactSecretInputChange,
  onSaveArtifactSecret,
  onDeleteArtifactSecret,
  settingsNotice,
  platformCaps,
  selfCheck,
  selfCheckBusy,
  onRunSelfCheck,
  themeMode,
  onThemeChange,
  releases,
  releaseCheckBusy,
  releaseCheckedOnce,
  downloadOutcome,
  downloadBusy,
  onCheckReleases,
  onDownloadRelease,
  busy,
}: {
  activeTab: SettingsTab;
  onTabChange: (tab: SettingsTab) => void;
  status: RuntimeStatus;
  bound: WorkspaceBinding | null;
  activeProj: LocalProjectDir | null;
  projects: AuthorizedProject[];
  selectedProjectId: string;
  onSelectProjectId: (id: string) => void;
  workspaceInput: string;
  onWorkspaceInputChange: (v: string) => void;
  createIfMissing: boolean;
  onCreateIfMissingChange: (v: boolean) => void;
  onBindWorkspace: () => Promise<boolean>;
  onOpenProject: () => Promise<boolean>;
  onLogout: () => void;
  gitlabStatuses: GitLabTokenStatus[];
  selectedGitLabInstanceId: string;
  onSelectGitLabInstanceId: (id: string) => void;
  gitlabTokenInput: string;
  onGitlabTokenInputChange: (v: string) => void;
  onSaveGitLabToken: () => Promise<boolean>;
  onDeleteGitLabToken: (id: string) => Promise<boolean>;
  artifactStatuses: ArtifactRegistryStatus[];
  selectedRegistryId: string;
  onSelectRegistryId: (id: string) => void;
  artifactSecretInput: string;
  onArtifactSecretInputChange: (v: string) => void;
  onSaveArtifactSecret: () => Promise<boolean>;
  onDeleteArtifactSecret: (id: string) => Promise<boolean>;
  settingsNotice: string | null;
  platformCaps: CliPlatformCapabilities | null;
  selfCheck: RuntimeSelfCheckReport | null;
  selfCheckBusy: boolean;
  onRunSelfCheck: () => void;
  themeMode: UiThemeMode;
  onThemeChange: (mode: UiThemeMode) => void;
  releases: ReleaseManifest[];
  releaseCheckBusy: boolean;
  releaseCheckedOnce: boolean;
  downloadOutcome: ReleaseVerificationOutcome | null;
  downloadBusy: boolean;
  onCheckReleases: () => void;
  onDownloadRelease: (version: string) => void;
  busy: boolean;
}) {
  const [wsEditOpen, setWsEditOpen] = useState(false);
  const [copiedPath, setCopiedPath] = useState<string | null>(null);
  const [tokenModalOpen, setTokenModalOpen] = useState(false);
  const [deleteTargetId, setDeleteTargetId] = useState<string | null>(null);
  const [artifactModalOpen, setArtifactModalOpen] = useState(false);

  const identity = status.identity;
  const activeAuthProj = projects.find((p) => p.project_id === activeProj?.project_id) ?? null;
  const latestRelease = releases.find((r) => r.version !== status.version) ?? releases[0] ?? null;
  const hasNewerRelease = Boolean(latestRelease && latestRelease.version !== status.version);

  function copyText(key: string, text: string) {
    void navigator.clipboard?.writeText(text).then(() => {
      setCopiedPath(key);
      window.setTimeout(() => setCopiedPath(null), 1800);
    });
  }

  return (
    <div className="page">
      <div className="page-in">
        <div className="page-h">
          <div className="grow">
            <h1>设置</h1>
          </div>
        </div>

        <div className="settings">
          <nav className="settings-nav" aria-label="设置分类">
            {SETTINGS_TABS.map((t) => (
              <button
                key={t.id}
                type="button"
                className={activeTab === t.id ? "on" : ""}
                onClick={() => onTabChange(t.id)}
              >
                {t.label}
              </button>
            ))}
          </nav>

          <div className="grow" style={{ minWidth: 0 }}>
            {activeTab === "account" && (
              <>
                <Section title="账号">
                  <KeyValueList
                    items={[
                      {
                        label: "姓名",
                        value: identity?.display_name ?? "未登录",
                      },
                      {
                        label: "登录方式",
                        value: "企业统一身份（系统浏览器）",
                      },
                      {
                        label: "本项目能力",
                        value:
                          activeAuthProj && activeAuthProj.capabilities.length > 0 ? (
                            <div className="row" style={{ flexWrap: "wrap", gap: 5 }}>
                              {activeAuthProj.capabilities.map((c) => (
                                <Tag key={c} title={c}>
                                  {formatCapabilityLabel(c)}
                                </Tag>
                              ))}
                            </div>
                          ) : identity?.capabilities?.length ? (
                            <div className="row" style={{ flexWrap: "wrap", gap: 5 }}>
                              {identity.capabilities.map((c) => (
                                <Tag key={c} title={c}>
                                  {formatCapabilityLabel(c)}
                                </Tag>
                              ))}
                            </div>
                          ) : (
                            <span className="faint">只读基础权限</span>
                          ),
                      },
                    ]}
                  />
                </Section>

                <Section
                  title="工作区"
                  description="只属于当前账号。切换账号时不能复用他人的工作区。"
                  actions={
                    <Button size="sm" onClick={() => setWsEditOpen((v) => !v)}>
                      {wsEditOpen ? "收起调整" : "更换目录 / 项目"}
                    </Button>
                  }
                >
                  <KeyValueList
                    items={[
                      {
                        label: "路径",
                        value: bound ? (
                          <span className="row" style={{ gap: 6 }}>
                            <span className="mono" title={bound.root_path}>
                              {abbreviatePath(bound.root_path)}
                            </span>
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => copyText("ws", bound.root_path)}
                            >
                              <Icon name="copy" size="sm" />
                              {copiedPath === "ws" ? "已复制" : "复制路径"}
                            </Button>
                          </span>
                        ) : (
                          <span className="faint">尚未绑定工作区</span>
                        ),
                      },
                      {
                        label: "绑定状态",
                        value: bound
                          ? `已绑定至 ${identity?.display_name ?? "当前账号"}${
                              bound.owner.bound_at
                                ? ` · ${formatRelativeTime(bound.owner.bound_at)}`
                                : ""
                            }`
                          : "未绑定",
                      },
                      {
                        label: "当前项目",
                        value: activeProj ? activeProj.name : "尚未打开项目",
                      },
                    ]}
                  />

                  {wsEditOpen && (
                    <div className="card" style={{ marginTop: 14 }}>
                      <div className="card-b col" style={{ gap: 12 }}>
                        <Field label="更换本地工作区目录">
                          <div className="row">
                            <Input
                              type="text"
                              placeholder="输入本地工作区目录路径"
                              value={workspaceInput}
                              onChange={(e) => onWorkspaceInputChange(e.target.value)}
                              disabled={busy}
                            />
                            <Button
                              disabled={busy || !workspaceInput.trim()}
                              loading={busy}
                              onClick={() => {
                                void onBindWorkspace().then((ok) => {
                                  if (ok) setWsEditOpen(false);
                                });
                              }}
                            >
                              {bound ? "切换目录" : "绑定目录"}
                            </Button>
                          </div>
                        </Field>
                        <label className="checkbox-row">
                          <input
                            type="checkbox"
                            checked={createIfMissing}
                            onChange={(e) => onCreateIfMissingChange(e.target.checked)}
                          />
                          <span>目录不存在时自动创建空目录</span>
                        </label>

                        {bound && projects.length > 0 && (
                          <>
                            <div className="sep" style={{ margin: "4px 0" }} />
                            <Field label="打开其他已授权项目">
                              <div className="row">
                                <Select
                                  value={selectedProjectId}
                                  onChange={(e) => onSelectProjectId(e.target.value)}
                                  disabled={busy}
                                >
                                  {projects.map((p) => (
                                    <option key={p.project_id} value={p.project_id}>
                                      {p.name}
                                    </option>
                                  ))}
                                </Select>
                                <Button
                                  variant="primary"
                                  disabled={busy || !selectedProjectId}
                                  onClick={() => {
                                    void onOpenProject().then((ok) => {
                                      if (ok) setWsEditOpen(false);
                                    });
                                  }}
                                >
                                  打开项目
                                </Button>
                              </div>
                            </Field>
                          </>
                        )}
                      </div>
                    </div>
                  )}

                  <div style={{ marginTop: 12 }}>
                    <Notice tone="neutral">
                      应用登录只隔离应用内的访问。同一个电脑账号仍可通过文件系统看到这些文件；需要更强隔离请使用独立系统账号与磁盘加密。
                    </Notice>
                  </div>

                  <div className="row" style={{ marginTop: 12 }}>
                    <Button onClick={onLogout} disabled={busy}>
                      <Icon name="logout" size="sm" />
                      退出登录
                    </Button>
                  </div>
                </Section>

                <Section
                  title="版本与更新"
                  description="应用内检查云端发布版本与安装包校验，下载后由你手动安装。"
                  actions={
                    <Button
                      size="sm"
                      onClick={onCheckReleases}
                      loading={releaseCheckBusy}
                      disabled={busy || releaseCheckBusy}
                    >
                      <Icon name="refresh" size="sm" />
                      检查更新
                    </Button>
                  }
                >
                  <div className="col" style={{ gap: 10 }}>
                    <div className="row" style={{ flexWrap: "wrap" }}>
                      <span className="small muted">当前版本</span>
                      <span className="mono small">v{status.version}</span>
                      {releaseCheckedOnce && !hasNewerRelease && (
                        <Pill tone="ok">已是最新版本</Pill>
                      )}
                      {hasNewerRelease && latestRelease && (
                        <Pill tone="accent">发现新版本 v{latestRelease.version}</Pill>
                      )}
                    </div>

                    {hasNewerRelease && latestRelease && (
                      <Notice tone="info">
                        <div className="col" style={{ gap: 8 }}>
                          <div>
                            <b>新版本 v{latestRelease.version} 可用</b>
                            <div className="small muted">
                              下载过程将自动校验文件大小与 SHA-256 摘要，校验通过后保存至本机目录供你安装。
                            </div>
                          </div>
                          <div className="row">
                            <Button
                              variant="primary"
                              size="sm"
                              loading={downloadBusy}
                              disabled={busy || downloadBusy}
                              onClick={() => onDownloadRelease(latestRelease.version)}
                            >
                              <Icon name="download" size="sm" />
                              {downloadBusy ? "正在下载并校验…" : "下载并校验安装包"}
                            </Button>
                          </div>
                        </div>
                      </Notice>
                    )}

                    {downloadOutcome && (
                      <Notice tone="ok">
                        <div className="col" style={{ gap: 4 }}>
                          <div>
                            <b>安装包已校验通过（v{downloadOutcome.version}）</b> ·{" "}
                            {formatFileSize(downloadOutcome.size_bytes)}
                          </div>
                          <div className="row" style={{ flexWrap: "wrap" }}>
                            <span
                              className="mono small"
                              title={downloadOutcome.saved_path}
                            >
                              {abbreviatePath(downloadOutcome.saved_path)}
                            </span>
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => copyText("dl", downloadOutcome.saved_path)}
                            >
                              <Icon name="copy" size="sm" />
                              {copiedPath === "dl" ? "已复制" : "复制路径"}
                            </Button>
                          </div>
                          <div className="small muted">
                            请关闭应用后运行已校验的安装包完成覆盖安装；升级前会自动创建本地数据一致性快照。
                          </div>
                        </div>
                      </Notice>
                    )}
                  </div>
                </Section>

                <Section
                  title="模型"
                  description="各模式、各角色使用的 CLI 和模型由管理员统一配置并下发，无需也不能在这里选择。"
                />
              </>
            )}

            {activeTab === "gitlab" && (
              <>
                <Section
                  title="个人 GitLab 凭据"
                  description="只有开发、运维需要拉取或提交代码时才用到。调研、设计和大多数自定义任务不需要。"
                >
                  {settingsNotice && (
                    <div style={{ marginBottom: 12 }}>
                      <Notice tone="ok">{settingsNotice}</Notice>
                    </div>
                  )}

                  {gitlabStatuses.length === 0 ? (
                    <Notice tone="neutral">当前云端尚未登记企业 GitLab 实例。</Notice>
                  ) : (
                    <div className="col" style={{ gap: 10 }}>
                      {gitlabStatuses.map((g) => {
                        const statePill = !g.configured ? (
                          <Pill>未配置</Pill>
                        ) : g.invalidated ? (
                          <Pill tone="bad">已过期或认证失败</Pill>
                        ) : (
                          <Pill tone="ok">有效</Pill>
                        );
                        return (
                          <div key={g.gitlab_instance_id} className="col" style={{ gap: 8 }}>
                            <div
                              className="row"
                              style={{
                                padding: 12,
                                border: "1px solid var(--line)",
                                borderRadius: "var(--r)",
                                flexWrap: "wrap",
                              }}
                            >
                              <span
                                className="proj-mark"
                                style={{ background: "#e2492f", color: "#fff" }}
                              >
                                GL
                              </span>
                              <div className="grow" style={{ minWidth: 180 }}>
                                <div>
                                  <b>{g.canonical_https_host}</b>{" "}
                                  <span className="faint small">
                                    {g.port !== 443 ? `:${g.port} · ` : ""}企业登记实例
                                  </span>
                                </div>
                                <div className="faint small">
                                  {g.configured
                                    ? `已保存于系统凭据库${
                                        g.updated_at ? ` · ${formatRelativeTime(g.updated_at)}` : ""
                                      }`
                                    : "尚未添加个人访问令牌"}
                                </div>
                              </div>
                              {statePill}
                            </div>

                            {g.invalidated && (
                              <Notice tone="bad">
                                <div>
                                  GitLab 拒绝了这个凭据
                                  {g.invalidated_reason ? `（${g.invalidated_reason}）` : ""}
                                  。需要取码的操作已暂停，请替换为新的令牌；应用不会改用他人或服务账号的凭据。
                                </div>
                              </Notice>
                            )}

                            <div className="row">
                              <Button
                                variant={g.configured ? "default" : "primary"}
                                onClick={() => {
                                  onSelectGitLabInstanceId(g.gitlab_instance_id);
                                  onGitlabTokenInputChange("");
                                  setTokenModalOpen(true);
                                }}
                                disabled={busy}
                              >
                                {!g.configured && <Icon name="plus" size="sm" />}
                                {g.configured ? "替换" : "添加 GitLab 令牌"}
                              </Button>
                              {g.configured && (
                                <Button
                                  variant="danger"
                                  onClick={() => setDeleteTargetId(g.gitlab_instance_id)}
                                  disabled={busy}
                                >
                                  从本机删除
                                </Button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}

                  <div className="sep" />
                  <ul className="list-plain small muted">
                    <li>保存在 macOS 钥匙串 / Windows 凭据管理器，不写入工作区、配置文件或日志。</li>
                    <li>只在应用发起的 Git 拉取或推送时交给 Git，角色和它运行的命令都拿不到。</li>
                    <li>保存令牌不会增加你的项目权限。</li>
                    <li>这是同一系统账号下的保护措施，不是绝对隔离。</li>
                  </ul>
                </Section>

                {artifactStatuses.length > 0 && (
                  <Section
                    title="私有制品库凭据"
                    description="仅用于受管构建代理读取企业登记的私有依赖库。"
                  >
                    <div className="col" style={{ gap: 10 }}>
                      {artifactStatuses.map((r) => (
                        <div
                          key={r.registry_id}
                          className="row"
                          style={{
                            padding: 12,
                            border: "1px solid var(--line)",
                            borderRadius: "var(--r)",
                            flexWrap: "wrap",
                          }}
                        >
                          <div className="grow" style={{ minWidth: 180 }}>
                            <div>
                              <b>{r.canonical_base_url}</b>{" "}
                              <Tag>{r.kind.toUpperCase()}</Tag>
                            </div>
                            <div className="faint small">
                              {r.configured
                                ? `已保存${r.updated_at ? ` · ${formatRelativeTime(r.updated_at)}` : ""}`
                                : "未配置个人凭据"}
                            </div>
                          </div>
                          <Pill tone={r.configured ? "ok" : "neutral"}>
                            {r.configured ? "已配置" : "未配置"}
                          </Pill>
                          <Button
                            size="sm"
                            onClick={() => {
                              onSelectRegistryId(r.registry_id);
                              onArtifactSecretInputChange("");
                              setArtifactModalOpen(true);
                            }}
                            disabled={busy}
                          >
                            {r.configured ? "替换" : "配置"}
                          </Button>
                          {r.configured && (
                            <Button
                              size="sm"
                              variant="danger"
                              onClick={() => void onDeleteArtifactSecret(r.registry_id)}
                              disabled={busy}
                            >
                              删除
                            </Button>
                          )}
                        </div>
                      ))}
                    </div>
                  </Section>
                )}
              </>
            )}

            {activeTab === "runtime" && (
              <>
                <Section
                  title="外观主题"
                  description="支持浅色、深色以及跟随操作系统自动切换。"
                >
                  <SegmentedControl
                    value={themeMode}
                    onChange={onThemeChange}
                    options={[
                      { value: "auto", label: "跟随系统", icon: "monitor" },
                      { value: "light", label: "浅色", icon: "sun" },
                      { value: "dark", label: "深色", icon: "moon" },
                    ]}
                  />
                </Section>

                <Section
                  title="内置执行引擎"
                  description="随安装包提供，无需另装。未通过目标平台验证的能力组合会自动禁用。"
                >
                  <table className="tbl">
                    <thead>
                      <tr>
                        <th>引擎</th>
                        <th>沙箱与边界</th>
                        <th>读写开发/运维</th>
                        <th style={{ textAlign: "right" }}>当前平台状态</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr>
                        <td>
                          <b>Codex</b>
                        </td>
                        <td className="small muted">
                          {platformCaps?.codex_os_sandbox_verified
                            ? "系统沙箱已验证"
                            : "受管工作区边界"}
                        </td>
                        <td className="small muted">
                          {platformCaps?.codex_writable_dev_ops_admitted ? "已准入" : "受限"}
                        </td>
                        <td style={{ textAlign: "right" }}>
                          <Pill tone={platformCaps?.codex_stage_c_passed ?? true ? "ok" : "warn"}>
                            {platformCaps?.codex_stage_c_passed ?? true ? "可用" : "受限"}
                          </Pill>
                        </td>
                      </tr>
                      <tr>
                        <td>
                          <b>OpenCode</b>
                        </td>
                        <td className="small muted">应用托管边界</td>
                        <td className="small muted">
                          {platformCaps?.opencode_writable_dev_ops_admitted ? "已准入" : "受限"}
                        </td>
                        <td style={{ textAlign: "right" }}>
                          <Pill
                            tone={platformCaps?.opencode_stage_c_passed ?? true ? "ok" : "warn"}
                          >
                            {platformCaps?.opencode_stage_c_passed ?? true ? "可用" : "受限"}
                          </Pill>
                        </td>
                      </tr>
                      <tr>
                        <td>
                          <b>Hermes</b>
                        </td>
                        <td className="small muted">只读调研隔离（禁写代码库与部署）</td>
                        <td className="small muted">
                          {platformCaps?.hermes_writable_dev_ops_admitted ? "已准入" : "仅调研/设计"}
                        </td>
                        <td style={{ textAlign: "right" }}>
                          <Pill tone={platformCaps?.hermes_stage_c_passed ?? true ? "ok" : "warn"}>
                            {platformCaps?.hermes_stage_c_passed ?? true ? "可用" : "受限"}
                          </Pill>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </Section>

                <Section
                  title="随包运行时诊断"
                  description="默认折叠。需要核对随包组件完整性或重新触发自检时可展开查看。"
                >
                  <RuntimeDiagnostics
                    report={selfCheck ?? status.runtime_self_check}
                    busy={busy}
                    selfCheckBusy={selfCheckBusy}
                    onRunSelfCheck={onRunSelfCheck}
                    defaultExpanded={false}
                  />
                </Section>
              </>
            )}

            {activeTab === "browser" && (
              <Section
                title="内置浏览器"
                description="随安装包提供，角色浏览网页时使用。你可以在任务右侧的“浏览器”面板里实时查看、接手或停止。"
              >
                <KeyValueList
                  items={[
                    {
                      label: "浏览引擎",
                      value: "Chromium（随安装包，版本固定）",
                    },
                    {
                      label: "登录信息",
                      value:
                        "每次运行使用全新的临时配置，不读取你自己浏览器的登录、密码和扩展；运行结束后清除",
                    },
                    {
                      label: "网络",
                      value: "所有流量经企业出网代理；企业内网地址与本机地址一律阻断",
                    },
                    {
                      label: "写操作",
                      value: "提交表单等非只读请求每次都要你批准，完全权限下也一样",
                    },
                    {
                      label: "已禁用",
                      value:
                        "上传文件、打开本机文件、实时连接（WebSocket / WebRTC）、读取剪贴板",
                    },
                    {
                      label: "本项目外网",
                      value: activeAuthProj?.external_network_enabled ? (
                        <Pill tone="ok">管理员已允许</Pill>
                      ) : (
                        <Pill>管理员已关闭，角色不会打开浏览器</Pill>
                      ),
                    },
                  ]}
                />
              </Section>
            )}

            {activeTab === "about" && (
              <>
                <Section title="关于与隐私">
                  <ul className="list-plain small muted" style={{ lineHeight: 1.75 }}>
                    <li>任务明细只保存在本机；成果需要你明确操作才会共享到项目云端。</li>
                    <li>云端只记录最小审计：谁、何时、在哪个项目用了哪个角色、模型和工具。</li>
                    <li>模型供应商的密钥只在云端网关，不会下发到本机。</li>
                    <li>互联网检索只发送简短检索词，不发送文件和正文。</li>
                    <li>角色跨任务记忆默认关闭。</li>
                  </ul>
                  <div className="faint small" style={{ marginTop: 12 }}>
                    RJDeskTop v{status.version} · 企业内部专用
                  </div>
                </Section>

                <Section
                  title="诊断与组件详情"
                  description="默认折叠。包含随包运行时的校验摘要与组件版本清单。"
                >
                  <RuntimeDiagnostics
                    report={selfCheck ?? status.runtime_self_check}
                    busy={busy}
                    selfCheckBusy={selfCheckBusy}
                    onRunSelfCheck={onRunSelfCheck}
                    defaultExpanded={false}
                  />
                </Section>
              </>
            )}
          </div>
        </div>
      </div>

      {/* Add / Replace GitLab Token Modal */}
      <Modal
        open={tokenModalOpen}
        onClose={() => setTokenModalOpen(false)}
        title={
          gitlabStatuses.find((g) => g.gitlab_instance_id === selectedGitLabInstanceId)?.configured
            ? "替换 GitLab 令牌"
            : "添加 GitLab 令牌"
        }
        size="sm"
        footer={
          <>
            <span className="grow" />
            <Button onClick={() => setTokenModalOpen(false)}>取消</Button>
            <Button
              variant="primary"
              loading={busy}
              disabled={busy || !selectedGitLabInstanceId || !gitlabTokenInput.trim()}
              onClick={() => {
                void onSaveGitLabToken().then((ok) => {
                  if (ok) setTokenModalOpen(false);
                });
              }}
            >
              保存到系统凭据库
            </Button>
          </>
        }
      >
        <div className="col" style={{ gap: 12 }}>
          <Field
            label="GitLab 实例"
            hint="只能选择企业登记的实例，不能填写任意地址。"
          >
            <Select
              value={selectedGitLabInstanceId}
              onChange={(e) => onSelectGitLabInstanceId(e.target.value)}
              disabled={busy}
            >
              {gitlabStatuses.map((g) => (
                <option key={g.gitlab_instance_id} value={g.gitlab_instance_id}>
                  {g.canonical_https_host}（企业登记）
                </option>
              ))}
            </Select>
          </Field>
          <Field
            label="个人访问令牌（Personal Access Token）"
            hint="保存后输入框立即清空，之后不会再显示。"
          >
            <Input
              type="password"
              autoComplete="off"
              placeholder="输入个人 GitLab 令牌"
              value={gitlabTokenInput}
              onChange={(e) => onGitlabTokenInputChange(e.target.value)}
              disabled={busy}
            />
          </Field>
        </div>
      </Modal>

      {/* Delete GitLab Token Confirmation Modal */}
      <Modal
        open={Boolean(deleteTargetId)}
        onClose={() => setDeleteTargetId(null)}
        title="从本机删除 GitLab 令牌？"
        size="sm"
        footer={
          <>
            <span className="grow" />
            <Button onClick={() => setDeleteTargetId(null)}>取消</Button>
            <Button
              variant="danger"
              loading={busy}
              disabled={busy || !deleteTargetId}
              onClick={() => {
                if (!deleteTargetId) return;
                void onDeleteGitLabToken(deleteTargetId).then((ok) => {
                  if (ok) setDeleteTargetId(null);
                });
              }}
            >
              删除
            </Button>
          </>
        }
      >
        <div className="col" style={{ gap: 10 }}>
          <p style={{ margin: 0 }}>
            删除后，需要取码或推送的操作会暂停，直到你重新添加。
          </p>
          <Notice tone="warn">
            这只会删除本机保存的凭据，<b>不会在 GitLab 上撤销它</b>。如果担心泄露，请到 GitLab 个人设置中撤销。
          </Notice>
        </div>
      </Modal>

      {/* Artifact Registry Credential Modal */}
      <Modal
        open={artifactModalOpen}
        onClose={() => setArtifactModalOpen(false)}
        title="配置私有制品库凭据"
        size="sm"
        footer={
          <>
            <span className="grow" />
            <Button onClick={() => setArtifactModalOpen(false)}>取消</Button>
            <Button
              variant="primary"
              loading={busy}
              disabled={busy || !selectedRegistryId || !artifactSecretInput.trim()}
              onClick={() => {
                void onSaveArtifactSecret().then((ok) => {
                  if (ok) setArtifactModalOpen(false);
                });
              }}
            >
              保存到系统凭据库
            </Button>
          </>
        }
      >
        <div className="col" style={{ gap: 12 }}>
          <Field label="制品库地址">
            <Select
              value={selectedRegistryId}
              onChange={(e) => onSelectRegistryId(e.target.value)}
              disabled={busy}
            >
              {artifactStatuses.map((r) => (
                <option key={r.registry_id} value={r.registry_id}>
                  {r.canonical_base_url}（{r.kind.toUpperCase()}）
                </option>
              ))}
            </Select>
          </Field>
          <Field label="访问令牌或账号密码" hint="保存后立即清空，仅通过本地受控代理注入。">
            <Input
              type="password"
              autoComplete="off"
              placeholder="输入 token 或 user:password"
              value={artifactSecretInput}
              onChange={(e) => onArtifactSecretInputChange(e.target.value)}
              disabled={busy}
            />
          </Field>
        </div>
      </Modal>
    </div>
  );
}
