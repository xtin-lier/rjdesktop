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
            "role_version_id": "rv-researcher-1.3.0",
            "cli": "hermes",
            "model_id": "ark-code-latest",
            "approval_mode": "manual",
        },
    )
    assert auth_run.status_code == 200
    assert "run_inference_token" in auth_run.json()


def test_mode_config_and_run_authorize_enforce_dual_layer_rules() -> None:
    # 06 §8 CLI layer: admin cannot configure Hermes into ops mode.
    bad_put = client.put(
        "/admin/v1/mode-config",
        json={
            "project_id": "proj-demo-1",
            "base_revision": "mc-rev-1",
            "modes": {
                "ops": [
                    {
                        "role_id": "r-ops",
                        "role_version_id": "rv-ops-1.0.3",
                        "cli": "hermes",
                        "model_id": "ark-code-latest",
                        "available": True,
                    }
                ]
            },
        },
    )
    assert bad_put.status_code == 400
    assert "dual_layer_rule_violation" in bad_put.json()["detail"]

    # 06 §8 CLI layer: runs/authorize rejects Hermes in ops mode.
    bad_ops_run = client.post(
        "/desktop/v1/runs/authorize",
        json={
            "project_id": "proj-demo-1",
            "task_id": "task-ops",
            "mode": "ops",
            "mode_config_revision": "mc-rev-1",
            "role_version_id": "rv-ops-1.0.3",
            "cli": "hermes",
            "model_id": "ark-code-latest",
            "approval_mode": "manual",
        },
    )
    assert bad_ops_run.status_code == 403

    # 06 §8 Role layer: research-class role requesting environment.deploy is rejected.
    bad_research_run = client.post(
        "/desktop/v1/runs/authorize",
        json={
            "project_id": "proj-demo-1",
            "task_id": "task-res",
            "mode": "custom",
            "mode_config_revision": "mc-rev-1",
            "role_version_id": "rv-researcher-1.3.0",
            "cli": "opencode",
            "model_id": "ark-code-latest",
            "approval_mode": "manual",
            "is_research_class": True,
            "requested_capabilities": ["environment.deploy"],
        },
    )
    assert bad_research_run.status_code == 403

    # 06 §5.1 diversity warning when author & reviewer use same model.
    base_modes = client.get("/desktop/v1/mode-config", params={"project_id": "proj-demo-1"}).json()["modes"]
    base_modes["dev"] = [
        {
            "role_id": "r-dev",
            "role_version_id": "rv-dev-1.4.0",
            "cli": "opencode",
            "model_id": "ark-code-latest",
            "position": "author",
            "available": True,
        },
        {
            "role_id": "r-reviewer",
            "role_version_id": "rv-reviewer-1.2.0",
            "cli": "codex",
            "model_id": "ark-code-latest",
            "position": "reviewer",
            "available": True,
        },
    ]
    ok_put = client.put(
        "/admin/v1/mode-config",
        json={
            "project_id": "proj-demo-1",
            "base_revision": "mc-rev-1",
            "modes": base_modes,
        },
    )
    assert ok_put.status_code == 200
    assert ok_put.json()["mode_config_revision"] == "mc-rev-2"
    assert len(ok_put.json()["diversity_warnings"]) == 1


def test_artifacts_idempotency_and_human_acceptance_gate() -> None:
    # Idempotent artifact upload (01 §10, P2-74 content_base64 verification)
    raw_bytes = b'{"artifact_id":"art-1","version":1,"body_markdown":"# Report"}'
    raw_sha = hashlib.sha256(raw_bytes).hexdigest()
    raw_b64 = base64.b64encode(raw_bytes).decode("ascii")
    up_payload = {
        "project_id": "proj-demo-1",
        "task_id": "task-1",
        "artifact_id": "art-1",
        "version": 1,
        "content_sha256": raw_sha,
        "content_base64": raw_b64,
        "idempotency_key": "idem-art-1-v1",
    }
    r1 = client.post("/desktop/v1/artifacts", json=up_payload)
    assert r1.status_code == 200
    assert r1.json()["verified_sha256"] == raw_sha

    r2 = client.post("/desktop/v1/artifacts", json=up_payload)
    assert r2.status_code == 200

    tampered_bytes = base64.b64encode(b"tampered").decode("ascii")
    assert (
        client.post(
            "/desktop/v1/artifacts", json={**up_payload, "content_base64": tampered_bytes}
        ).status_code
        == 400
    )

    mismatch = {
        **up_payload,
        "content_sha256": hashlib.sha256(b"other").hexdigest(),
        "content_base64": base64.b64encode(b"other").decode("ascii"),
    }
    assert client.post("/desktop/v1/artifacts", json=mismatch).status_code == 409

    # Acceptance rejects agent actor (01 §4)
    bad_acc = client.post(
        "/desktop/v1/acceptances",
        json={
            "project_id": "proj-demo-1",
            "artifact_id": "art-1",
            "artifact_version": 1,
            "decision": "accepted",
            "actor_type": "agent",
        },
    )
    assert bad_acc.status_code == 403

    ok_acc = client.post(
        "/desktop/v1/acceptances",
        json={
            "project_id": "proj-demo-1",
            "artifact_id": "art-1",
            "artifact_version": 1,
            "decision": "accepted",
            "comment": "已确认",
        },
    )
    assert ok_acc.status_code == 200
    assert ok_acc.json()["acceptance_id"].startswith("acc-rec-")


def _login_as(login_hint: str) -> dict[str, str]:
    verifier = f"verifier-{login_hint}-0123456789abcdef"
    auth_resp = client.get(
        "/oauth/authorize",
        params={
            "client_id": "rjdesktop",
            "redirect_uri": "http://127.0.0.1:43129/callback",
            "response_type": "code",
            "code_challenge": _s256(verifier),
            "code_challenge_method": "S256",
            "state": "st-k",
            "nonce": "nn-k",
            "login_hint": login_hint,
        },
        headers={"Accept": "application/json"},
    )
    assert auth_resp.status_code == 200
    tok_resp = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": auth_resp.json()["code"],
            "redirect_uri": "http://127.0.0.1:43129/callback",
            "client_id": "rjdesktop",
            "code_verifier": verifier,
        },
    )
    assert tok_resp.status_code == 200
    return {"Authorization": f"Bearer {tok_resp.json()['access_token']}"}


def test_knowledge_acl_graph_quotas_and_30d_ledger() -> None:
    assert client.post("/admin/v1/knowledge/mock/reset").status_code == 200
    # Unauthenticated calls must return 401.
    assert client.post("/desktop/v1/knowledge/search", json={"project_id": "proj-demo-1", "query": "recon"}).status_code == 401
    assert client.post("/desktop/v1/graph/query", json={"project_id": "proj-demo-1", "template_id": "table_relations"}).status_code == 401

    h_demo = _login_as("acc-demo-1")
    h_ro = _login_as("acc-readonly-3")

    # 1. Search returns unified hits without raw snippet content (01 §7, A03).
    sr = client.post(
        "/desktop/v1/knowledge/search",
        headers=h_ro,
        json={"project_id": "proj-demo-1", "query": "DiffController"},
    )
    assert sr.status_code == 200
    sr_body = sr.json()
    assert sr_body["snapshot"]["index_status"] == "ready"
    assert len(sr_body["hits"]) >= 1
    for h in sr_body["hits"]:
        assert "snippet_content" not in h
        assert "@PostMapping" not in h["governance_summary"]

    # 2. Graph query enforces template constraint & distinguishes DDL FK / ORM / inferred JOIN.
    assert client.post(
        "/desktop/v1/graph/query",
        headers=h_ro,
        json={"project_id": "proj-demo-1", "template_id": "arbitrary_cypher"},
    ).status_code == 400
    gr = client.post(
        "/desktop/v1/graph/query",
        headers=h_ro,
        json={"project_id": "proj-demo-1", "template_id": "table_relations"},
    )
    assert gr.status_code == 200
    edges = {e["edge_id"]: e for e in gr.json()["edges"]}
    assert edges["edge-fk-po"]["relation_kind"] == "ddl_fk"
    assert edges["edge-fk-po"]["is_verified_constraint"] is True
    assert edges["edge-orm-grn"]["relation_kind"] == "orm_mapping"
    assert edges["edge-orm-grn"]["is_verified_constraint"] is False
    assert edges["edge-infer-vendor"]["relation_kind"] == "inferred_join"
    assert edges["edge-infer-vendor"]["is_verified_constraint"] is False

    # 3. knowledge.read-only account or project lacking snippet capability gets 403 on snippets.
    assert client.post(
        "/desktop/v1/knowledge/snippets",
        headers=h_ro,
        json={
            "project_id": "proj-demo-1",
            "knowledge_snapshot_id": "ks-proj-demo-1-a1c9e2f",
            "evidence_id": "ev-code-1",
            "purpose": "read diff endpoint",
        },
    ).status_code == 403
    assert client.post(
        "/desktop/v1/knowledge/snippets",
        headers=h_demo,
        json={
            "project_id": "proj-design-2",
            "knowledge_snapshot_id": "ks-proj-design-2-77a0e3c",
            "evidence_id": "ev-design-table-1",
            "purpose": "try bypass project without snippet permission",
        },
    ).status_code == 403

    # 4. Single-call 80-line / 8-KiB and small-file 20% limits.
    assert client.post(
        "/desktop/v1/knowledge/snippets",
        headers=h_demo,
        json={
            "project_id": "proj-demo-1",
            "knowledge_snapshot_id": "ks-proj-demo-1-a1c9e2f",
            "evidence_id": "ev-code-large",
            "purpose": "too many lines",
        },
    ).status_code == 403
    assert client.post(
        "/desktop/v1/knowledge/snippets",
        headers=h_demo,
        json={
            "project_id": "proj-demo-1",
            "knowledge_snapshot_id": "ks-proj-demo-1-a1c9e2f",
            "evidence_id": "ev-code-bigbytes",
            "purpose": "too many bytes",
        },
    ).status_code == 403
    assert client.post(
        "/desktop/v1/knowledge/snippets",
        headers=h_demo,
        json={
            "project_id": "proj-demo-1",
            "knowledge_snapshot_id": "ks-proj-demo-1-a1c9e2f",
            "evidence_id": "ev-code-tiny",
            "purpose": "small file >20%",
        },
    ).status_code == 403

    # 5. Authorized snippet fetch + minor commit & rename inheritance across 30-day ledger.
    ok1 = client.post(
        "/desktop/v1/knowledge/snippets",
        headers=h_demo,
        json={
            "project_id": "proj-demo-1",
            "knowledge_snapshot_id": "ks-proj-demo-1-a1c9e2f",
            "evidence_id": "ev-code-1",
            "purpose": "inspect diff controller",
            "run_id": "run-1",
            "accessed_via": "snippet_tool",
        },
    )
    assert ok1.status_code == 200
    assert ok1.json()["line_count"] == 8

    # Simulate minor commit + rename -> 30-day ledger inherits previous 8 lines (8%).
    client.post("/admin/v1/knowledge/mock/simulate", json={"project_id": "proj-demo-1", "action": "minor_commit", "commit": "b2d4f01"})
    client.post("/admin/v1/knowledge/mock/simulate", json={"project_id": "proj-demo-1", "action": "rename_file"})

    # Non-adjacent 10 lines -> 8 + 10 = 18% <= 20%, allowed via evidence_viewer sharing same ledger.
    ok2 = client.post(
        "/desktop/v1/knowledge/snippets",
        headers=h_demo,
        json={
            "project_id": "proj-demo-1",
            "knowledge_snapshot_id": "ks-proj-demo-1-b2d4f01",
            "evidence_id": "ev-code-1d",
            "purpose": "evidence viewer check tolerance",
            "run_id": "run-2",
            "accessed_via": "evidence_viewer",
        },
    )
    assert ok2.status_code == 200

    # Another 10 lines -> 28% > 20% across minor commit & rename -> 403!
    over_20 = client.post(
        "/desktop/v1/knowledge/snippets",
        headers=h_demo,
        json={
            "project_id": "proj-demo-1",
            "knowledge_snapshot_id": "ks-proj-demo-1-b2d4f01",
            "evidence_id": "ev-code-1e",
            "purpose": "attempt >20% after rename",
            "run_id": "run-3",
        },
    )
    assert over_20.status_code == 403
    assert "rolling_30d_coverage_cap_exceeded" in over_20.json()["detail"]

    # 6. Sequential adjacent traversal triggers 403 & anomaly suspension.
    seq_blk = client.post(
        "/desktop/v1/knowledge/snippets",
        headers=h_demo,
        json={
            "project_id": "proj-demo-1",
            "knowledge_snapshot_id": "ks-proj-demo-1-b2d4f01",
            "evidence_id": "ev-code-1b",
            "purpose": "adjacent line stitching",
            "run_id": "run-4",
        },
    )
    assert seq_blk.status_code == 403
    assert "sequential_or_overlapping_traversal_blocked" in seq_blk.json()["detail"]

    # 7. Immediate ACL revocation & failed index update preserves previous snapshot as stale.
    client.post(
        "/admin/v1/knowledge/mock/revoke-acl",
        json={"account_id": "acc-readonly-3", "project_id": "proj-demo-1", "revoked": ["knowledge.read"]},
    )
    assert client.post(
        "/desktop/v1/knowledge/search",
        headers=h_ro,
        json={"project_id": "proj-demo-1", "query": "recon"},
    ).status_code == 403

    client.post("/admin/v1/knowledge/mock/simulate", json={"project_id": "proj-demo-1", "action": "failed_update"})
    stale_sr = client.post(
        "/desktop/v1/knowledge/search",
        headers=h_demo,
        json={"project_id": "proj-demo-1", "query": "recon"},
    )
    assert stale_sr.status_code == 200
    assert stale_sr.json()["snapshot"]["index_status"] == "stale"
    assert stale_sr.json()["snapshot"]["knowledge_snapshot_id"] == "ks-proj-demo-1-b2d4f01"

    assert client.post("/admin/v1/knowledge/mock/reset").status_code == 200


def test_repository_checkout_grants_auth_and_capabilities() -> None:
    payload = {
        "project_id": "proj-demo-1",
        "run_id": "run-dev-1",
        "gitlab_instance_id": "gitlab-corp",
        "canonical_repo_https_url": "https://gitlab.example.internal/rj/demo.git",
        "ref": "main",
        "action": "checkout",
    }
    assert client.post("/desktop/v1/repositories/checkout-grants", json=payload).status_code == 401

    h_ro = _login_as("acc-readonly-3")
    assert (
        client.post("/desktop/v1/repositories/checkout-grants", headers=h_ro, json=payload).status_code
        == 403
    )

    h_demo = _login_as("acc-demo-1")
    ok_co = client.post("/desktop/v1/repositories/checkout-grants", headers=h_demo, json=payload)
    assert ok_co.status_code == 200
    assert ok_co.json()["action"] == "checkout"
    assert ok_co.json()["grant_id"].startswith("grant-")

    ok_wr = client.post(
        "/desktop/v1/repositories/checkout-grants",
        headers=h_demo,
        json={**payload, "action": "write", "ref": "refs/heads/rj-dev-1"},
    )
    assert ok_wr.status_code == 200
    assert ok_wr.json()["action"] == "write"


def test_test_and_ops_run_authorization_boundaries() -> None:
    current_rev = client.get("/desktop/v1/mode-config", params={"project_id": "proj-demo-1"}).json()[
        "mode_config_revision"
    ]
    # 06 §8: research-class role is forbidden in ops mode even on non-Hermes CLI.
    bad_ops_research = client.post(
        "/desktop/v1/runs/authorize",
        json={
            "project_id": "proj-demo-1",
            "task_id": "task-ops-res",
            "mode": "ops",
            "mode_config_revision": current_rev,
            "role_version_id": "rv-researcher-1.3.0",
            "cli": "codex",
            "model_id": "ark-code-latest",
            "approval_mode": "manual",
            "is_research_class": True,
        },
    )
    assert bad_ops_research.status_code == 403

    # A07: test mode never receives repository.write or environment.deploy from runs/authorize.
    test_grant = client.post(
        "/desktop/v1/runs/authorize",
        json={
            "project_id": "proj-demo-1",
            "task_id": "task-test-1",
            "mode": "test",
            "mode_config_revision": current_rev,
            "role_version_id": "rv-tester-1.1.0",
            "cli": "codex",
            "model_id": "ark-code-latest",
            "approval_mode": "auto",
            "requested_capabilities": ["knowledge.read", "repository.checkout"],
        },
    )
    assert test_grant.status_code == 200
    caps_test = set(test_grant.json()["granted_capabilities"])
    assert "repository.write" not in caps_test
    assert "environment.deploy" not in caps_test

    # A08: valid Codex ops role on proj-demo-1 receives environment.deploy.
    ops_grant = client.post(
        "/desktop/v1/runs/authorize",
        json={
            "project_id": "proj-demo-1",
            "task_id": "task-ops-1",
            "mode": "ops",
            "mode_config_revision": current_rev,
            "role_version_id": "rv-ops-1.0.3",
            "cli": "codex",
            "model_id": "ark-code-latest",
            "approval_mode": "manual",
            "requested_capabilities": ["knowledge.read", "environment.deploy"],
        },
    )
    assert ops_grant.status_code == 200
    assert "environment.deploy" in ops_grant.json()["granted_capabilities"]


def test_custom_orchestration_template_and_deploy_rejection() -> None:
    current_rev = client.get("/desktop/v1/mode-config", params={"project_id": "proj-demo-1"}).json()[
        "mode_config_revision"
    ]
    tpl_resp = client.get("/desktop/v1/market/extensions", params={"category": "workflow_template"})
    assert tpl_resp.status_code == 200
    tpl_ids = {x["extension_id"] for x in tpl_resp.json()["extensions"]}
    assert "wt-bid-mutual-review" in tpl_ids
    assert "wt-market-parallel-synth" in tpl_ids

    # A16: custom mode requesting environment.deploy must be rejected 403.
    bad_custom_deploy = client.post(
        "/desktop/v1/runs/authorize",
        json={
            "project_id": "proj-demo-1",
            "task_id": "task-cust-1",
            "mode": "custom",
            "mode_config_revision": current_rev,
            "role_version_id": "rv-bid-1.0.0",
            "cli": "opencode",
            "model_id": "ark-code-latest",
            "approval_mode": "manual",
            "requested_capabilities": ["knowledge.read", "environment.deploy"],
        },
    )
    assert bad_custom_deploy.status_code == 403
    assert "custom_mode_deploy_forbidden" in bad_custom_deploy.json()["detail"]

    # 06 §5.3: unknown or revoked workflow_template_version_id must be rejected 403.
    bad_tpl = client.post(
        "/desktop/v1/runs/authorize",
        json={
            "project_id": "proj-demo-1",
            "task_id": "task-cust-2",
            "mode": "custom",
            "mode_config_revision": current_rev,
            "role_version_id": "rv-bid-1.0.0",
            "workflow_template_version_id": "wtv-revoked-9.9.9",
            "cli": "hermes",
            "model_id": "ark-code-latest",
            "approval_mode": "manual",
            "requested_capabilities": ["knowledge.read"],
        },
    )
    assert bad_tpl.status_code == 403
    assert "workflow_template_invalid_or_revoked" in bad_tpl.json()["detail"]


def test_runs_authorize_p1_24_adversarial_probes() -> None:
    current_rev = client.get("/desktop/v1/mode-config", params={"project_id": "proj-demo-1"}).json()[
        "mode_config_revision"
    ]
    # 1. Swap model -> 403
    assert (
        client.post(
            "/desktop/v1/runs/authorize",
            json={
                "project_id": "proj-demo-1",
                "task_id": "mock-probe-1",
                "mode": "research",
                "mode_config_revision": current_rev,
                "role_version_id": "rv-researcher-1.3.0",
                "cli": "hermes",
                "model_id": "ark-reasoning-pro",
                "approval_mode": "manual",
            },
        ).status_code
        == 403
    )
    # 2. Swap CLI -> 403
    assert (
        client.post(
            "/desktop/v1/runs/authorize",
            json={
                "project_id": "proj-demo-1",
                "task_id": "mock-probe-2",
                "mode": "research",
                "mode_config_revision": current_rev,
                "role_version_id": "rv-researcher-1.3.0",
                "cli": "codex",
                "model_id": "ark-code-latest",
                "approval_mode": "manual",
            },
        ).status_code
        == 403
    )
    # 3. Cross-mode role -> 403
    assert (
        client.post(
            "/desktop/v1/runs/authorize",
            json={
                "project_id": "proj-demo-1",
                "task_id": "mock-probe-3",
                "mode": "research",
                "mode_config_revision": current_rev,
                "role_version_id": "rv-dev-1.4.0",
                "cli": "opencode",
                "model_id": "ark-code-latest",
                "approval_mode": "manual",
            },
        ).status_code
        == 403
    )
    # 4. Stale revision on new task (mc-rev-1 when current_rev is mc-rev-2) -> 403
    if current_rev != "mc-rev-1":
        assert (
            client.post(
                "/desktop/v1/runs/authorize",
                json={
                    "project_id": "proj-demo-1",
                    "task_id": "mock-probe-4",
                    "mode": "research",
                    "mode_config_revision": "mc-rev-1",
                    "role_version_id": "rv-researcher-1.3.0",
                    "cli": "hermes",
                    "model_id": "ark-code-latest",
                    "approval_mode": "manual",
                },
            ).status_code
            == 403
        )

    # Valid published template passes and never includes environment.deploy.
    ok_tpl = client.post(
        "/desktop/v1/runs/authorize",
        json={
            "project_id": "proj-demo-1",
            "task_id": "task-cust-3",
            "mode": "custom",
            "mode_config_revision": current_rev,
            "role_version_id": "rv-bid-1.0.0",
            "workflow_template_version_id": "wtv-bid-mutual-review-1.0.0",
            "cli": "hermes",
            "model_id": "ark-code-latest",
            "approval_mode": "auto",
            "requested_capabilities": ["knowledge.read"],
        },
    )
    assert ok_tpl.status_code == 200
    caps = set(ok_tpl.json()["granted_capabilities"])
    assert "environment.deploy" not in caps
    assert "repository.write" not in caps


def test_p1_28_revocation_event_type_enum_and_shrink_parity() -> None:
    from app.market import REVOCATION_EVENT_TYPES

    spec = yaml.safe_load(CONTRACT_PATH.read_text(encoding="utf-8"))
    contract_enum = set(spec["components"]["schemas"]["RevocationEventType"]["enum"])
    assert set(REVOCATION_EVENT_TYPES) == contract_enum
    assert "visibility_shrunk" in contract_enum
    assert "visibility_shrink" not in contract_enum

    shrink_resp = client.post(
        "/admin/v1/market/versions/extv-mcp-enterprise-docs-1.0.0/visibility-changes",
        json={
            "action": "shrink",
            "to_scope": {"scope_type": "restricted", "project_ids": ["proj-demo-1"], "account_ids": []},
        },
    )
    assert shrink_resp.status_code == 200
    revs = client.get("/desktop/v1/market/revocations?cursor=0").json()
    assert any(ev["event_type"] == "visibility_shrunk" for ev in revs["events"])
    for ev in revs["events"]:
        assert ev["event_type"] in contract_enum
