"""Contract parity and OIDC framework tests for cloud-mock."""

import base64
import hashlib
import json
from pathlib import Path

import yaml
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from app.main import app

CONTRACT_PATH = Path(__file__).resolve().parents[2] / "contracts" / "desktop-api.yaml"
client = TestClient(app)


def _s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def test_contract_routes_match_openapi_spec() -> None:
    spec = yaml.safe_load(CONTRACT_PATH.read_text(encoding="utf-8"))
    assert spec["openapi"].startswith("3.")
    expected_ops = set()
    for path, methods in spec["paths"].items():
        for method in methods:
            if method.lower() in {"get", "post", "put", "patch", "delete"}:
                expected_ops.add((path, method.upper()))

    implemented_ops = set()
    for route in app.routes:
        if isinstance(route, APIRoute):
            for method in route.methods:
                if method in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                    implemented_ops.add((route.path, method))

    missing = expected_ops - implemented_ops
    assert not missing, f"Missing contract endpoints in cloud-mock: {sorted(missing)}"


def _decode_jwt_payload(token: str) -> dict:
    parts = token.split(".")
    assert len(parts) == 3
    padded = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
    return json.loads(base64.urlsafe_b64decode(padded))


def test_oidc_discovery_jwks_and_pkce_flow() -> None:
    disc = client.get("/.well-known/openid-configuration")
    assert disc.status_code == 200
    body = disc.json()
    assert "S256" in body["code_challenge_methods_supported"]

    jwks_resp = client.get("/.well-known/jwks.json")
    assert jwks_resp.status_code == 200
    assert len(jwks_resp.json()["keys"]) >= 1

    # Unauthenticated calls to protected endpoints must fail with 401 (A01).
    assert client.get("/desktop/v1/bootstrap").status_code == 401
    assert client.get("/desktop/v1/projects").status_code == 401

    verifier = "test-pkce-verifier-0123456789abcdef"
    auth_resp = client.get(
        "/oauth/authorize",
        params={
            "client_id": "rjdesktop",
            "redirect_uri": "http://127.0.0.1:43123/callback",
            "response_type": "code",
            "code_challenge": _s256(verifier),
            "code_challenge_method": "S256",
            "state": "state-1",
            "nonce": "nonce-xyz",
        },
        headers={"Accept": "application/json"},
    )
    assert auth_resp.status_code == 200
    code = auth_resp.json()["code"]

    tok_resp = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://127.0.0.1:43123/callback",
            "client_id": "rjdesktop",
            "code_verifier": verifier,
        },
    )
    assert tok_resp.status_code == 200
    tok_json = tok_resp.json()
    assert tok_json["token_type"] == "Bearer"
    claims = _decode_jwt_payload(tok_json["id_token"])
    assert claims["nonce"] == "nonce-xyz"
    assert claims["account_id"] == "acc-demo-1"

    headers = {"Authorization": f"Bearer {tok_json['access_token']}"}
    boot = client.get("/desktop/v1/bootstrap", headers=headers)
    assert boot.status_code == 200
    assert boot.json()["account_id"] == "acc-demo-1"

    projects = client.get("/desktop/v1/projects", headers=headers)
    assert projects.status_code == 200
    proj_ids = [p["project_id"] for p in projects.json()["projects"]]
    assert "proj-demo-1" in proj_ids
    assert "proj-other-9" not in proj_ids

    # Second account isolation + auto_redirect flow
    redir = client.get(
        "/oauth/authorize",
        params={
            "client_id": "rjdesktop",
            "redirect_uri": "http://127.0.0.1:43124/callback",
            "response_type": "code",
            "code_challenge": _s256(verifier),
            "code_challenge_method": "S256",
            "state": "state-2",
            "nonce": "nonce-2",
            "login_hint": "acc-demo-2",
            "auto_redirect": "true",
        },
        follow_redirects=False,
    )
    assert redir.status_code == 302
    assert redir.headers["location"].startswith("http://127.0.0.1:43124/callback?")


def test_core_contract_endpoints_smoke() -> None:
    assert client.get("/health").status_code == 200
    assert client.get("/desktop/v1/mode-config", params={"project_id": "proj-demo-1"}).status_code == 200
    assert client.get("/desktop/v1/market/extensions", params={"category": "role"}).status_code == 200
    auth_run = client.post(
        "/desktop/v1/runs/authorize",
        json={
            "project_id": "proj-demo-1",
            "task_id": "task-1",
            "mode": "research",
            "mode_config_revision": "mc-rev-1",
            "cli": "hermes",
            "model_id": "ark-code-latest",
            "approval_mode": "manual",
        },
    )
    assert auth_run.status_code == 200
    assert "run_inference_token" in auth_run.json()
