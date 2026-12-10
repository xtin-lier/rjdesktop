"""Standard OIDC provider mock (Discovery, Authorization Code + PKCE, JWKS, Bearer tokens)."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import secrets
import time
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from fastapi import APIRouter, Form, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

router = APIRouter(tags=["oidc"])


@dataclass(frozen=True)
class MockAccount:
    user_id: str
    account_id: str
    display_name: str
    capabilities: tuple[str, ...]
    is_admin: bool = False


MOCK_ACCOUNTS: dict[str, MockAccount] = {
    "acc-demo-1": MockAccount(
        user_id="user-demo-1",
        account_id="acc-demo-1",
        display_name="Demo User",
        capabilities=("knowledge.read", "knowledge.source_snippet.read", "market.submit"),
        is_admin=True,
    ),
    "acc-demo-2": MockAccount(
        user_id="user-demo-2",
        account_id="acc-demo-2",
        display_name="Second User",
        capabilities=("knowledge.read", "knowledge.source_snippet.read"),
    ),
    "acc-readonly-3": MockAccount(
        user_id="user-readonly-3",
        account_id="acc-readonly-3",
        display_name="ReadOnly Researcher",
        capabilities=("knowledge.read",),
    ),
    "acc-admin-1": MockAccount(
        user_id="user-admin-1",
        account_id="acc-admin-1",
        display_name="Independent Market Reviewer",
        capabilities=("knowledge.read", "knowledge.source_snippet.read", "market.review", "market.revoke", "admin.mode_config"),
        is_admin=True,
    ),
}

# In-memory authorization code & token stores for local development only.
_AUTH_CODES: dict[str, dict] = {}
_ACCESS_TOKENS: dict[str, dict] = {}
_REFRESH_TOKENS: dict[str, dict] = {}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _s256_challenge(verifier: str) -> str:
    return _b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def _is_allowed_loopback_redirect(redirect_uri: str) -> bool:
    parsed = urlparse(redirect_uri)
    return parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost"} and parsed.port is not None


def _append_query(url: str, params: dict[str, str]) -> str:
    parsed = urlparse(url)
    existing = dict(parse_qsl(parsed.query))
    existing.update(params)
    return urlunparse(parsed._replace(query=urlencode(existing)))


def _mint_id_token(issuer: str, client_id: str, account: MockAccount, nonce: str) -> str:
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT", "kid": "rj-mock-key-1"}
    payload = {
        "iss": issuer,
        "sub": account.user_id,
        "account_id": account.account_id,
        "name": account.display_name,
        "aud": client_id,
        "nonce": nonce,
        "iat": now,
        "exp": now + 3600,
    }
    h = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p = _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = _b64url(hashlib.sha256(f"{h}.{p}".encode("ascii")).digest())
    return f"{h}.{p}.{sig}"


def _issue_tokens(issuer: str, client_id: str, account: MockAccount, nonce: str) -> dict:
    access_token = f"rj-mock-at-{secrets.token_urlsafe(24)}"
    refresh_token = f"rj-mock-rt-{secrets.token_urlsafe(24)}"
    now = int(time.time())
    _ACCESS_TOKENS[access_token] = {
        "account": account,
        "client_id": client_id,
        "expires_at": now + 3600,
    }
    _REFRESH_TOKENS[refresh_token] = {
        "account": account,
        "client_id": client_id,
        "issuer": issuer,
    }
    return {
        "token_type": "Bearer",
        "expires_in": 3600,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "id_token": _mint_id_token(issuer, client_id, account, nonce),
        "scope": "openid profile email",
    }


def resolve_bearer_account(authorization: str | None = Header(default=None)) -> MockAccount:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing_or_invalid_token")
    token = authorization.removeprefix("Bearer ").strip()
    entry = _ACCESS_TOKENS.get(token)
    if entry is None or entry["expires_at"] < int(time.time()):
        raise HTTPException(status_code=401, detail="invalid_or_expired_token")
    return entry["account"]


def revoke_access_token(token: str) -> None:
    _ACCESS_TOKENS.pop(token, None)


@router.get("/.well-known/openid-configuration")
def openid_configuration(request: Request) -> dict:
    base = str(request.base_url).rstrip("/")
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "jwks_uri": f"{base}/.well-known/jwks.json",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid", "profile", "email"],
    }


@router.get("/.well-known/jwks.json")
def jwks() -> dict:
    return {
        "keys": [
            {
                "kty": "RSA",
                "kid": "rj-mock-key-1",
                "use": "sig",
                "alg": "RS256",
                "n": "mock-modulus-placeholder",
                "e": "AQAB",
            }
        ]
    }


@router.get("/oauth/authorize")
def authorize(
    request: Request,
    client_id: str = Query(...),
    redirect_uri: str = Query(...),
    response_type: str = Query(...),
    code_challenge: str = Query(...),
    code_challenge_method: str = Query("S256"),
    state: str = Query(""),
    nonce: str = Query(""),
    login_hint: str | None = Query(None),
    auto_redirect: bool = Query(False),
):
    if response_type != "code":
        raise HTTPException(status_code=400, detail="unsupported_response_type")
    if code_challenge_method != "S256":
        raise HTTPException(status_code=400, detail="invalid_code_challenge_method")
    if not _is_allowed_loopback_redirect(redirect_uri):
        raise HTTPException(status_code=400, detail="invalid_redirect_uri")

    account_id = login_hint if login_hint in MOCK_ACCOUNTS else "acc-demo-1"
    accept = request.headers.get("accept", "")

    # Browser interactive login page when requested as HTML without auto_redirect.
    if "text/html" in accept and not auto_redirect:
        page = f"""<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>RJDeskTop OIDC Mock 登录</title></head>
<body style="font-family:system-ui,sans-serif;max-width:480px;margin:48px auto;padding:24px;border:1px solid #ddd;border-radius:12px;">
  <h2>RJDeskTop 身份认证（cloud-mock）</h2>
  <p>客户端 <code>{html.escape(client_id)}</code> 请求授权登录。</p>
  <form method="post" action="/oauth/authorize/confirm">
    <input type="hidden" name="client_id" value="{html.escape(client_id)}" />
    <input type="hidden" name="redirect_uri" value="{html.escape(redirect_uri)}" />
    <input type="hidden" name="code_challenge" value="{html.escape(code_challenge)}" />
    <input type="hidden" name="state" value="{html.escape(state)}" />
    <input type="hidden" name="nonce" value="{html.escape(nonce)}" />
    <label>选择测试账号：
      <select name="account_id">
        <option value="acc-demo-1">Demo User (acc-demo-1)</option>
        <option value="acc-demo-2">Second User (acc-demo-2)</option>
      </select>
    </label>
    <div style="margin-top:16px;">
      <button type="submit" style="padding:8px 16px;cursor:pointer;">确认授权并返回桌面端</button>
    </div>
  </form>
</body>
</html>"""
        return HTMLResponse(content=page)

    code = secrets.token_urlsafe(24)
    _AUTH_CODES[code] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "nonce": nonce,
        "account_id": account_id,
        "issuer": str(request.base_url).rstrip("/"),
    }

    if auto_redirect:
        target = _append_query(redirect_uri, {"code": code, "state": state})
        return RedirectResponse(url=target, status_code=302)

    return JSONResponse(
        {
            "code": code,
            "state": state,
            "redirect_uri": redirect_uri,
        }
    )


@router.post("/oauth/authorize/confirm")
def authorize_confirm(
    request: Request,
    client_id: str = Form(...),
    redirect_uri: str = Form(...),
    code_challenge: str = Form(...),
    state: str = Form(""),
    nonce: str = Form(""),
    account_id: str = Form("acc-demo-1"),
):
    if not _is_allowed_loopback_redirect(redirect_uri):
        raise HTTPException(status_code=400, detail="invalid_redirect_uri")
    if account_id not in MOCK_ACCOUNTS:
        raise HTTPException(status_code=400, detail="unknown_account")

    code = secrets.token_urlsafe(24)
    _AUTH_CODES[code] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "nonce": nonce,
        "account_id": account_id,
        "issuer": str(request.base_url).rstrip("/"),
    }
    target = _append_query(redirect_uri, {"code": code, "state": state})
    return RedirectResponse(url=target, status_code=302)


@router.post("/oauth/token")
def token(
    request: Request,
    grant_type: str = Form(...),
    client_id: str = Form(...),
    code: str | None = Form(None),
    redirect_uri: str | None = Form(None),
    code_verifier: str | None = Form(None),
    refresh_token: str | None = Form(None),
) -> dict:
    if grant_type == "authorization_code":
        if not code or not redirect_uri or not code_verifier:
            raise HTTPException(status_code=400, detail="invalid_request")
        entry = _AUTH_CODES.pop(code, None)
        if entry is None:
            raise HTTPException(status_code=400, detail="invalid_grant")
        if entry["client_id"] != client_id or entry["redirect_uri"] != redirect_uri:
            raise HTTPException(status_code=400, detail="invalid_grant")
        if _s256_challenge(code_verifier) != entry["code_challenge"]:
            raise HTTPException(status_code=400, detail="invalid_code_verifier")
        account = MOCK_ACCOUNTS[entry["account_id"]]
        issuer = entry.get("issuer") or str(request.base_url).rstrip("/")
        return _issue_tokens(issuer, client_id, account, entry.get("nonce", ""))

    if grant_type == "refresh_token":
        if not refresh_token:
            raise HTTPException(status_code=400, detail="invalid_request")
        entry = _REFRESH_TOKENS.pop(refresh_token, None)
        if entry is None or entry["client_id"] != client_id:
            raise HTTPException(status_code=400, detail="invalid_grant")
        return _issue_tokens(entry["issuer"], client_id, entry["account"], "")

    raise HTTPException(status_code=400, detail="unsupported_grant_type")
