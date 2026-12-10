export interface AuthConfig {
  oidc_mode: "builtin" | "keycloak";
  client_id: string;
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  end_session_endpoint: string | null;
  scopes: string;
}

export interface AdminSession {
  access_token: string;
  id_token?: string;
  refresh_token?: string;
  expires_at: number;
}

const SESSION_KEY = "rj_admin_session_v1";
const PKCE_KEY = "rj_admin_pkce_v1";

function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomBase64Url(byteLen = 32): string {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return toBase64Url(buf);
}

async function s256Challenge(verifier: string): Promise<string> {
  const data = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return toBase64Url(new Uint8Array(digest));
}

export function getCallbackUri(): string {
  return `${window.location.origin}/admin/callback`;
}

export function getAdminHomeUri(): string {
  return `${window.location.origin}/admin/`;
}

export function buildOidcLogoutUrl(
  cfg: AuthConfig,
  session: AdminSession | null
): string | null {
  if (!cfg.end_session_endpoint) {
    return null;
  }
  const url = new URL(cfg.end_session_endpoint);
  url.searchParams.set("post_logout_redirect_uri", getAdminHomeUri());
  url.searchParams.set("client_id", cfg.client_id);
  if (session?.id_token) {
    url.searchParams.set("id_token_hint", session.id_token);
  }
  return url.toString();
}

export async function logoutAdminOidc(
  cfg: AuthConfig | null,
  session: AdminSession | null
): Promise<void> {
  clearStoredSession();
  let effectiveCfg = cfg;
  if (!effectiveCfg) {
    try {
      effectiveCfg = await fetchAdminAuthConfig();
    } catch {
      effectiveCfg = null;
    }
  }
  if (effectiveCfg) {
    const logoutUrl = buildOidcLogoutUrl(effectiveCfg, session);
    if (logoutUrl) {
      window.location.assign(logoutUrl);
    }
  }
}

export function loadStoredSession(): AdminSession | null {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as AdminSession;
    if (!parsed.access_token || parsed.expires_at <= Date.now()) {
      sessionStorage.removeItem(SESSION_KEY);
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function saveStoredSession(session: AdminSession): void {
  sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));
}

export function clearStoredSession(): void {
  sessionStorage.removeItem(SESSION_KEY);
  sessionStorage.removeItem(PKCE_KEY);
}

export async function fetchAdminAuthConfig(): Promise<AuthConfig> {
  const resp = await fetch("/admin/v1/auth-config");
  if (!resp.ok) {
    console.error("[admin-auth] 加载认证配置失败:", resp.status);
    throw new Error("暂时无法连接认证服务，请稍后重试");
  }
  return (await resp.json()) as AuthConfig;
}

export async function startAdminOidcLogin(cfg: AuthConfig): Promise<void> {
  const verifier = randomBase64Url(32);
  const state = randomBase64Url(16);
  const nonce = randomBase64Url(16);
  const challenge = await s256Challenge(verifier);
  const redirectUri = getCallbackUri();

  sessionStorage.setItem(
    PKCE_KEY,
    JSON.stringify({ verifier, state, nonce, redirectUri, clientId: cfg.client_id })
  );

  const url = new URL(cfg.authorization_endpoint);
  url.searchParams.set("client_id", cfg.client_id);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", cfg.scopes || "openid profile email");
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);

  window.location.assign(url.toString());
}

export async function completeAdminOidcCallback(cfg: AuthConfig): Promise<AdminSession> {
  const params = new URLSearchParams(window.location.search);
  const err = params.get("error");
  if (err) {
    console.error(
      "[admin-auth] 登录授权被拒绝:",
      err,
      params.get("error_description") || ""
    );
    throw new Error("登录被拒绝，请重新登录");
  }
  const code = params.get("code");
  const state = params.get("state");
  if (!code || !state) {
    console.error("[admin-auth] 登录回调参数缺失:", {
      hasCode: Boolean(code),
      hasState: Boolean(state),
    });
    throw new Error("登录回调参数不完整，请重新登录");
  }

  const rawPkce = sessionStorage.getItem(PKCE_KEY);
  if (!rawPkce) {
    console.error("[admin-auth] 未找到匹配的本地登录会话状态");
    throw new Error("登录状态已失效，请重新登录");
  }
  const pkce = JSON.parse(rawPkce) as {
    verifier: string;
    state: string;
    redirectUri: string;
    clientId: string;
  };
  sessionStorage.removeItem(PKCE_KEY);
  if (pkce.state !== state) {
    console.error("[admin-auth] 登录回调状态校验不匹配");
    throw new Error("登录状态已失效，请重新登录");
  }

  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: pkce.redirectUri,
    client_id: pkce.clientId || cfg.client_id,
    code_verifier: pkce.verifier,
  });
  const resp = await fetch(cfg.token_endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });
  if (!resp.ok) {
    const txt = await resp.text();
    console.error("[admin-auth] 令牌换取失败:", resp.status, txt);
    throw new Error("登录验证失败，请重新登录");
  }
  const tok = (await resp.json()) as {
    access_token: string;
    id_token?: string;
    refresh_token?: string;
    expires_in?: number;
  };
  const session: AdminSession = {
    access_token: tok.access_token,
    id_token: tok.id_token,
    refresh_token: tok.refresh_token,
    expires_at: Date.now() + ((tok.expires_in ?? 3600) - 30) * 1000,
  };
  saveStoredSession(session);
  window.history.replaceState({}, document.title, "/admin/");
  return session;
}
