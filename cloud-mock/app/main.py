"""FastAPI mock server implementing contracts/desktop-api.yaml and OIDC."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Query

from app.oidc import MockAccount, resolve_bearer_account
from app.oidc import router as oidc_router

app = FastAPI(title="RJDeskTop Cloud Mock", version="0.1.0")
app.include_router(oidc_router)

_ACCOUNT_PROJECTS: dict[str, list[dict[str, Any]]] = {
    "acc-demo-1": [
        {
            "project_id": "proj-demo-1",
            "name": "Demo Project",
            "capabilities": ["knowledge.search", "repository.checkout"],
            "approval_mode_ceiling": "auto",
            "external_network_enabled": True,
            "gitlab_instance_id": "gitlab-corp",
            "canonical_repo_https_url": "https://gitlab.example.internal/rj/demo.git",
        },
        {
            "project_id": "proj-design-2",
            "name": "Design Research",
            "capabilities": ["knowledge.search"],
            "approval_mode_ceiling": "manual",
            "external_network_enabled": False,
            "gitlab_instance_id": None,
            "canonical_repo_https_url": None,
        },
    ],
    "acc-demo-2": [
        {
            "project_id": "proj-other-9",
            "name": "Other Account Project",
            "capabilities": ["knowledge.search"],
            "approval_mode_ceiling": "manual",
            "external_network_enabled": False,
            "gitlab_instance_id": None,
            "canonical_repo_https_url": None,
        }
    ],
}


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/desktop/v1/bootstrap")
def bootstrap(account: Annotated[MockAccount, Depends(resolve_bearer_account)]) -> dict:
    return {
        "user_id": account.user_id,
        "account_id": account.account_id,
        "display_name": account.display_name,
        "capabilities": list(account.capabilities),
        "server_time": datetime.now(timezone.utc).isoformat(),
        "min_client_version": "0.1.0",
        "gitlab_instances": [
            {
                "gitlab_instance_id": "gitlab-corp",
                "canonical_https_host": "gitlab.example.internal",
                "port": 443,
            }
        ],
    }


@app.get("/desktop/v1/projects")
def list_projects(account: Annotated[MockAccount, Depends(resolve_bearer_account)]) -> dict:
    return {"projects": _ACCOUNT_PROJECTS.get(account.account_id, [])}


@app.get("/desktop/v1/models")
def list_models(
    project_id: str | None = Query(None),
    agent_id: str | None = Query(None),
    mode: str | None = Query(None),
) -> dict:
    return {
        "catalog_revision": "cat-rev-1",
        "models": [
            {
                "model_id": "ark-code-latest",
                "provider_id": "volcengine",
                "available": True,
                "project_id": project_id,
                "agent_id": agent_id,
                "mode": mode,
            }
        ],
    }


@app.get("/desktop/v1/mode-config")
def get_mode_config(project_id: str = Query(...)) -> dict:
    return {
        "project_id": project_id,
        "mode_config_revision": "mc-rev-1",
        "modes": {
            "research": [
                {
                    "role_id": "researcher",
                    "role_version_id": "rv-researcher-1",
                    "role_name": "研究员",
                    "cli": "hermes",
                    "model_id": "ark-code-latest",
                    "available": True,
                    "unavailable_reason": None,
                }
            ]
        },
    }


@app.put("/admin/v1/mode-config")
def put_mode_config(payload: dict[str, Any]) -> dict:
    return {
        "project_id": payload.get("project_id", "proj-demo-1"),
        "mode_config_revision": "mc-rev-2",
        "modes": payload.get("modes", {}),
    }


@app.post("/desktop/v1/runs/authorize")
def authorize_run(payload: dict[str, Any]) -> dict:
    return {
        "run_id": f"run-{payload.get('task_id', '1')}",
        "run_inference_token": "mock-run-inference-token",
        "expires_at": datetime.now(timezone.utc).isoformat(),
        "catalog_revision": "cat-rev-1",
        "policy_revision": "pol-rev-1",
        "granted_capabilities": ["model.invoke"],
    }


@app.post("/desktop/v1/knowledge/search")
def knowledge_search(payload: dict[str, Any]) -> dict:
    return {"hits": [{"evidence_id": "ev-1", "query": payload.get("query", "")}]}


@app.post("/desktop/v1/knowledge/snippets")
def knowledge_snippets(payload: dict[str, Any]) -> dict:
    return {
        "evidence_id": payload.get("evidence_id", "ev-1"),
        "content": "Mock authorized snippet content.",
        "remaining_quota": 49,
    }


@app.post("/desktop/v1/graph/query")
def graph_query() -> dict:
    return {"nodes": [], "edges": []}


@app.post("/desktop/v1/repositories/checkout-grants")
def checkout_grants(payload: dict[str, Any]) -> dict:
    return {
        "grant_id": "grant-1",
        "action": payload.get("action", "checkout"),
        "expires_at": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/desktop/v1/artifacts")
def upload_artifact(payload: dict[str, Any]) -> dict:
    return {
        "artifact_id": payload.get("artifact_id", "art-1"),
        "version": payload.get("version", 1),
        "verified_sha256": payload.get("content_sha256", "mock-sha256"),
    }


@app.post("/desktop/v1/acceptances")
def record_acceptance() -> dict:
    return {
        "acceptance_id": "acc-rec-1",
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/desktop/v1/releases")
def list_releases() -> dict:
    return {
        "releases": [
            {
                "version": "0.1.0",
                "min_compatible_version": "0.1.0",
                "platforms": ["darwin-aarch64", "darwin-x86_64", "windows-x86_64"],
            }
        ]
    }


@app.get("/desktop/v1/market/extensions")
def market_extensions(
    category: str | None = Query(None),
    q: str | None = Query(None),
) -> dict:
    items = [
        {
            "extension_id": "ext-role-researcher",
            "category": "role",
            "name": "Market Researcher",
            "description": "Read-only research role",
            "latest_version": "1.0.0",
            "origin": "preset",
            "tags": ["research"],
        }
    ]
    if category:
        items = [i for i in items if i["category"] == category]
    if q:
        items = [i for i in items if q.lower() in i["name"].lower()]
    return {"extensions": items}


@app.post("/desktop/v1/market/submissions", status_code=201)
def create_submission() -> dict:
    return {"submission_id": "sub-1", "status": "draft"}


@app.post("/desktop/v1/market/submissions/{id}/finalize")
def finalize_submission(id: str) -> dict:
    return {"submission_id": id, "status": "pending_review"}


@app.post("/desktop/v1/market/submissions/{id}/withdraw")
def withdraw_submission(id: str) -> dict:
    return {"submission_id": id, "status": "submission_withdrawn"}


@app.get("/desktop/v1/market/submissions/mine")
def my_submissions() -> dict:
    return {"submissions": []}


@app.get("/desktop/v1/market/submissions/{id}/check-reports")
def author_check_reports(id: str) -> dict:
    return {"submission_id": id, "passed": True, "findings": []}


@app.post("/desktop/v1/market/extensions/{id}/versions", status_code=201)
def submit_new_version(id: str) -> dict:
    return {"extension_id": id, "submission_id": "sub-2", "status": "draft"}


@app.get("/desktop/v1/market/extensions/{id}/versions/{version}/download")
def download_extension_version(id: str, version: str) -> dict:
    return {"extension_id": id, "version": version, "sha256": "mock-sha256"}


@app.post("/desktop/v1/market/versions/{id}/withdrawal-requests")
def request_version_withdrawal(id: str) -> dict:
    return {"version_id": id, "status": "withdrawal_requested"}


@app.get("/desktop/v1/market/revocations")
def list_revocations(cursor: str | None = Query(None)) -> dict:
    return {"cursor": cursor or "0", "next_cursor": "1", "events": []}


@app.post("/desktop/v1/tool-leases/sync")
def sync_tool_leases(payload: dict[str, Any]) -> dict:
    return {"run_id": payload.get("run_id", "run-1"), "ttl_seconds": 300, "revoked": []}


@app.get("/admin/v1/market/submissions")
def admin_list_submissions(status: str | None = Query(None)) -> dict:
    return {"status_filter": status, "submissions": []}


@app.get("/admin/v1/market/submissions/{id}/check-reports")
def admin_check_reports(id: str) -> dict:
    return {"submission_id": id, "passed": True, "findings": []}


@app.post("/admin/v1/market/submissions/{id}/decision")
def admin_submission_decision(id: str) -> dict:
    return {"submission_id": id, "status": "published"}


@app.post("/admin/v1/market/submissions/{id}/publish-retry")
def admin_publish_retry(id: str) -> dict:
    return {"submission_id": id, "status": "published"}


@app.post("/admin/v1/market/versions/{id}/withdraw")
def admin_withdraw_version(id: str) -> dict:
    return {"version_id": id, "status": "withdrawn"}


@app.post("/admin/v1/market/versions/{id}/revoke")
def admin_revoke_version(id: str) -> dict:
    return {"version_id": id, "status": "revoked"}


@app.post("/admin/v1/market/versions/{id}/visibility-changes")
def admin_create_visibility_change(id: str, payload: dict[str, Any]) -> dict:
    if payload.get("mixed"):
        raise HTTPException(status_code=400, detail="mixed_shrink_and_expand_forbidden")
    return {"version_id": id, "status": "pending_review"}


@app.get("/admin/v1/market/visibility-changes")
def admin_list_visibility_changes(status: str | None = Query(None)) -> dict:
    return {"status_filter": status, "visibility_changes": []}


@app.post("/admin/v1/market/visibility-changes/{id}/decision")
def admin_visibility_decision(id: str) -> dict:
    return {"visibility_change_id": id, "status": "approved"}
