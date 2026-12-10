"""FastAPI mock server implementing contracts/desktop-api.yaml and OIDC."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Query, Response

from app.knowledge import KnowledgeMockStore
from app.market import register_market_mock_routes
from app.oidc import MockAccount, resolve_bearer_account
from app.oidc import router as oidc_router

app = FastAPI(title="RJDeskTop Cloud Mock", version="0.1.0")
app.include_router(oidc_router)
register_market_mock_routes(app)
_KNOWLEDGE = KnowledgeMockStore()

_ACCOUNT_PROJECTS: dict[str, list[dict[str, Any]]] = {
    "acc-demo-1": [
        {
            "project_id": "proj-demo-1",
            "name": "Demo Project",
            "capabilities": [
                "knowledge.read",
                "knowledge.search",
                "knowledge.source_snippet.read",
                "repository.checkout",
                "repository.write",
                "environment.deploy",
            ],
            "approval_mode_ceiling": "auto",
            "external_network_enabled": True,
            "gitlab_instance_id": "gitlab-corp",
            "canonical_repo_https_url": "https://gitlab.example.internal/rj/demo.git",
        },
        {
            "project_id": "proj-design-2",
            "name": "Design Research",
            "capabilities": ["knowledge.read", "knowledge.search"],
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
            "capabilities": ["knowledge.read", "knowledge.search"],
            "approval_mode_ceiling": "manual",
            "external_network_enabled": False,
            "gitlab_instance_id": None,
            "canonical_repo_https_url": None,
        }
    ],
    "acc-readonly-3": [
        {
            "project_id": "proj-demo-1",
            "name": "Demo Project",
            "capabilities": ["knowledge.read", "knowledge.search"],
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
        "is_admin": bool(account.is_admin),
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


def _mock_personal_usage(account: MockAccount, project_id: str | None) -> dict:
    proj_filter = None if not project_id or project_id == "all" else project_id
    if proj_filter is not None:
        allowed = {p["project_id"] for p in _ACCOUNT_PROJECTS.get(account.account_id, [])}
        if proj_filter not in allowed:
            raise HTTPException(status_code=403, detail=f"project_not_authorized: {proj_filter}")
    return {
        "timezone": "Asia/Shanghai",
        "week_starts_on": "monday",
        "project_id": proj_filter or "all",
        "totals": {"today_tokens": 0, "week_tokens": 0, "month_tokens": 0, "total_tokens": 0},
        "users": [
            {
                "account_id": account.account_id,
                "employee_no": account.user_id,
                "display_name": account.display_name,
                "status": "active",
                "today_tokens": 0,
                "week_tokens": 0,
                "month_tokens": 0,
                "total_tokens": 0,
                "month_runs": 0,
                "month_by_model": [],
                "month_by_project": [],
            }
        ],
    }


@app.get("/desktop/v1/usage/me")
def usage_me(
    account: Annotated[MockAccount, Depends(resolve_bearer_account)],
    project_id: str | None = Query(None),
) -> dict:
    return _mock_personal_usage(account, project_id)


@app.get("/desktop/v1/usage/me/export.csv")
def usage_me_export_csv(
    account: Annotated[MockAccount, Depends(resolve_bearer_account)],
    project_id: str | None = Query(None),
) -> Response:
    summary = _mock_personal_usage(account, project_id)
    row = summary["users"][0]
    csv_body = (
        "\ufeff工号,姓名,状态,今日 tokens,本周 tokens,本月 tokens,合计 tokens,本月运行次数\r\n"
        f"{row['employee_no']},{row['display_name']},已启用,0,0,0,0,0\r\n"
    )
    return Response(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="rjdesktop-usage-me.csv"'},
    )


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


_MODEL_CATALOG: dict[str, dict[str, Any]] = {
    "ark-code-latest": {
        "model_id": "ark-code-latest",
        "provider_id": "volcengine",
        "supports_tool_calling": True,
        "context_window": 131072,
        "supports_vision": False,
        "supports_reasoning": True,
        "supports_responses_api": True,
        "available": True,
        "emergency_disabled": False,
    },
    "ark-reasoning-pro": {
        "model_id": "ark-reasoning-pro",
        "provider_id": "volcengine",
        "supports_tool_calling": True,
        "context_window": 131072,
        "supports_vision": False,
        "supports_reasoning": True,
        "supports_responses_api": True,
        "available": True,
        "emergency_disabled": False,
    },
}

_APPROVAL_RANK = {"manual": 0, "auto": 1, "full_access": 2}
_RESEARCH_CLASS_ROLES = {"r-researcher", "r-biz", "r-bid", "r-market"}


def _default_mode_config(project_id: str) -> dict[str, Any]:
    return {
        "project_id": project_id,
        "mode_config_revision": "mc-rev-1",
        "modes": {
            "research": [
                {
                    "role_id": "r-researcher",
                    "role_version_id": "rv-researcher-1.3.0",
                    "role_name": "研究员",
                    "cli": "hermes",
                    "model_id": "ark-code-latest",
                    "available": True,
                    "unavailable_reason": None,
                    "position": "author",
                    "optional": False,
                }
            ],
            "design": [
                {
                    "role_id": "r-biz",
                    "role_version_id": "rv-biz-1.1.0",
                    "role_name": "业务分析师",
                    "cli": "hermes",
                    "model_id": "ark-code-latest",
                    "available": True,
                    "unavailable_reason": None,
                    "position": "author",
                    "optional": False,
                },
                {
                    "role_id": "r-arch",
                    "role_version_id": "rv-arch-1.2.0",
                    "role_name": "架构分析师",
                    "cli": "opencode",
                    "model_id": "ark-code-latest",
                    "available": True,
                    "unavailable_reason": None,
                    "position": "author",
                    "optional": False,
                },
            ],
            "dev": [
                {
                    "role_id": "r-dev",
                    "role_version_id": "rv-dev-1.4.0",
                    "role_name": "开发者",
                    "cli": "opencode",
                    "model_id": "ark-code-latest",
                    "available": True,
                    "unavailable_reason": None,
                    "position": "author",
                    "optional": False,
                },
                {
                    "role_id": "r-reviewer",
                    "role_version_id": "rv-reviewer-1.2.0",
                    "role_name": "代码审查员",
                    "cli": "codex",
                    "model_id": "ark-code-latest",
                    "available": True,
                    "unavailable_reason": None,
                    "position": "reviewer",
                    "optional": False,
                },
            ],
            "test": [
                {
                    "role_id": "r-tester",
                    "role_version_id": "rv-tester-1.1.0",
                    "role_name": "测试工程师",
                    "cli": "codex",
                    "model_id": "ark-code-latest",
                    "available": True,
                    "unavailable_reason": None,
                    "position": "tester",
                    "optional": False,
                }
            ],
            "ops": [
                {
                    "role_id": "r-ops",
                    "role_version_id": "rv-ops-1.0.3",
                    "role_name": "运维工程师",
                    "cli": "codex",
                    "model_id": "ark-code-latest",
                    "available": True,
                    "unavailable_reason": None,
                    "position": "author",
                    "optional": False,
                }
            ],
        },
        "custom_cli_defaults": {
            "hermes": "ark-code-latest",
            "opencode": "ark-code-latest",
            "codex": "ark-code-latest",
        },
        "diversity_warnings": [],
    }


_MODE_CONFIGS: dict[str, dict[str, Any]] = {}
_MODE_CONFIG_REVISIONS: dict[tuple[str, str], dict[str, Any]] = {}
_TASK_FROZEN_REVISIONS: dict[str, tuple[str, str]] = {}


def _ensure_mode_config_initialized(project_id: str) -> dict[str, Any]:
    if project_id not in _MODE_CONFIGS:
        cfg = _default_mode_config(project_id)
        _MODE_CONFIGS[project_id] = cfg
        _MODE_CONFIG_REVISIONS[(project_id, cfg["mode_config_revision"])] = cfg
    return _MODE_CONFIGS[project_id]


def _find_project(project_id: str) -> dict[str, Any] | None:
    for projs in _ACCOUNT_PROJECTS.values():
        for p in projs:
            if p["project_id"] == project_id:
                return p
    return None


def _find_project_for_account(account_id: str, project_id: str) -> dict[str, Any] | None:
    for p in _ACCOUNT_PROJECTS.get(account_id, []):
        if p["project_id"] == project_id:
            return p
    return None


@app.get("/desktop/v1/mode-config")
def get_mode_config(project_id: str = Query(...)) -> dict:
    return _ensure_mode_config_initialized(project_id)


@app.put("/admin/v1/mode-config")
def put_mode_config(payload: dict[str, Any]) -> dict:
    project_id = payload.get("project_id", "proj-demo-1")
    current = _ensure_mode_config_initialized(project_id)
    base_rev = payload.get("base_revision")
    if base_rev and base_rev != current["mode_config_revision"]:
        raise HTTPException(
            status_code=409,
            detail=f"revision_conflict: expected {current['mode_config_revision']}, got {base_rev}",
        )

    modes = payload.get("modes", {})
    diversity_warnings: list[str] = []
    for mode_name, entries in modes.items():
        author_models: set[str] = set()
        reviewer_models: set[str] = set()
        for entry in entries:
            cli = entry.get("cli")
            role_id = entry.get("role_id", "")
            model_id = entry.get("model_id", "")
            # 06 §8 CLI layer: Hermes forbidden in ops mode.
            if mode_name == "ops" and cli == "hermes":
                raise HTTPException(
                    status_code=400,
                    detail="dual_layer_rule_violation: Hermes is forbidden in ops mode (06 §8)",
                )
            # 06 §6.3: roles requiring OS sandbox cannot use opencode/hermes.
            if role_id in {"r-reviewer", "r-tester", "r-ops"} and cli in {"opencode", "hermes"}:
                raise HTTPException(
                    status_code=400,
                    detail=f"incompatible_cli: role {role_id} requires verified OS sandbox",
                )
            model_meta = _MODEL_CATALOG.get(model_id)
            if not model_meta or model_meta.get("emergency_disabled") or not model_meta.get("available"):
                raise HTTPException(
                    status_code=400,
                    detail=f"invalid_model: {model_id} is not available in catalog",
                )
            pos = entry.get("position", "author")
            if pos == "author":
                author_models.add(model_id)
            elif pos == "reviewer":
                reviewer_models.add(model_id)
        overlap = sorted(author_models & reviewer_models)
        if overlap:
            diversity_warnings.append(
                f"模式 '{mode_name}' 内作者与审查者配置了相同模型：{', '.join(overlap)}"
            )

    cur_num = int(current["mode_config_revision"].split("-")[-1])
    next_rev = f"mc-rev-{cur_num + 1}"
    updated = {
        "project_id": project_id,
        "mode_config_revision": next_rev,
        "modes": modes,
        "custom_cli_defaults": payload.get(
            "custom_cli_defaults", current.get("custom_cli_defaults", {})
        ),
        "diversity_warnings": diversity_warnings,
    }
    _MODE_CONFIGS[project_id] = updated
    _MODE_CONFIG_REVISIONS[(project_id, next_rev)] = updated
    return updated


_WORKFLOW_TEMPLATE_VERSIONS: dict[str, str] = {
    "wtv-bid-mutual-review-1.0.0": "published",
    "wtv-market-parallel-synth-1.0.0": "published",
}


@app.post("/desktop/v1/runs/authorize")
def authorize_run(payload: dict[str, Any]) -> dict:
    project_id = payload.get("project_id", "proj-demo-1")
    task_id = str(payload.get("task_id", "task-1"))
    mode = str(payload.get("mode", "")).lower()
    cli = str(payload.get("cli", "")).lower()
    model_id = str(payload.get("model_id", ""))
    mode_config_revision = str(payload.get("mode_config_revision", "")).strip()
    approval_mode = str(payload.get("approval_mode", "manual")).lower()
    role_version_id = payload.get("role_version_id")
    local_role_hash = payload.get("local_role_hash")
    workflow_template_version_id = payload.get("workflow_template_version_id")
    is_research_class = bool(payload.get("is_research_class", False))
    requested_caps = list(payload.get("requested_capabilities", []))

    if not mode_config_revision:
        raise HTTPException(status_code=400, detail="missing_mode_config_revision")
    if mode not in {"research", "design", "dev", "test", "ops", "custom"}:
        raise HTTPException(status_code=400, detail=f"unknown_mode: {mode}")

    current_cfg = _ensure_mode_config_initialized(project_id)
    frozen = _TASK_FROZEN_REVISIONS.get(task_id)
    if frozen is not None:
        frozen_proj, frozen_rev = frozen
        if frozen_proj != project_id:
            raise HTTPException(status_code=403, detail="task_project_mismatch")
        if mode_config_revision != frozen_rev:
            raise HTTPException(
                status_code=403,
                detail=f"mode_config_revision_frozen: task {task_id} is frozen at {frozen_rev}, got {mode_config_revision}",
            )
    else:
        current_rev = current_cfg["mode_config_revision"]
        if mode_config_revision != current_rev:
            raise HTTPException(
                status_code=403,
                detail=f"stale_mode_config_revision: new task must use current revision {current_rev}, got {mode_config_revision}",
            )

    rev_cfg = _MODE_CONFIG_REVISIONS.get((project_id, mode_config_revision))
    if rev_cfg is None:
        raise HTTPException(
            status_code=403, detail=f"invalid_mode_config_revision: {mode_config_revision}"
        )

    if workflow_template_version_id is not None:
        tpl_ver = str(workflow_template_version_id).strip()
        if not tpl_ver or _WORKFLOW_TEMPLATE_VERSIONS.get(tpl_ver) != "published":
            raise HTTPException(
                status_code=403,
                detail=f"workflow_template_invalid_or_revoked: {workflow_template_version_id}",
            )

    # 06 §7.2: custom orchestration never opens environment.deploy.
    if mode == "custom" and "environment.deploy" in requested_caps:
        raise HTTPException(
            status_code=403,
            detail="custom_mode_deploy_forbidden: environment.deploy is not allowed in custom mode (06 §7.2)",
        )

    # 06 §8 CLI layer: Hermes forbidden in ops mode or with deploy/repo_write.
    if cli == "hermes" and mode == "ops":
        raise HTTPException(
            status_code=403,
            detail="dual_layer_rule_violation: Hermes is forbidden in ops mode (06 §8)",
        )
    if cli == "hermes" and any(c in {"environment.deploy", "repository.write"} for c in requested_caps):
        raise HTTPException(
            status_code=403,
            detail="dual_layer_rule_violation: Hermes cannot obtain deploy or repository.write (06 §8)",
        )

    # 06 §8 Role layer: research-class cannot enter ops mode or obtain deploy or repository.write.
    role_is_research = is_research_class or (
        isinstance(role_version_id, str)
        and any(role_version_id.startswith(f"rv-{r.removeprefix('r-')}") for r in _RESEARCH_CLASS_ROLES)
    )
    if role_is_research and mode == "ops":
        raise HTTPException(
            status_code=403,
            detail="dual_layer_rule_violation: research-class role is forbidden in ops mode (06 §8)",
        )
    if role_is_research and any(c in {"environment.deploy", "repository.write"} for c in requested_caps):
        raise HTTPException(
            status_code=403,
            detail="dual_layer_rule_violation: research-class role cannot obtain deploy or repository.write (06 §8)",
        )

    # P1-24: Strictly validate (mode, role_version_id, cli, model_id) against rev_cfg.
    if mode != "custom":
        if not role_version_id or not str(role_version_id).strip():
            raise HTTPException(
                status_code=403,
                detail=f"mode_config_mismatch: fixed mode '{mode}' requires configured role_version_id",
            )
        rv_str = str(role_version_id).strip()
        mode_entries = rev_cfg.get("modes", {}).get(mode, [])
        matched = next(
            (
                e
                for e in mode_entries
                if str(e.get("role_version_id", "")).strip() == rv_str
                and str(e.get("cli", "")).lower() == cli
                and str(e.get("model_id", "")) == model_id
            ),
            None,
        )
        if matched is None:
            raise HTTPException(
                status_code=403,
                detail=f"mode_config_mismatch: ({mode}, {rv_str}, {cli}, {model_id}) is not configured in {mode_config_revision}",
            )
        if matched.get("available") is False:
            raise HTTPException(
                status_code=403,
                detail=f"mode_config_entry_unavailable: {matched.get('unavailable_reason') or model_id}",
            )
    else:
        custom_defaults = rev_cfg.get("custom_cli_defaults", {})
        expected_model = custom_defaults.get(cli)
        if not expected_model or model_id != expected_model:
            raise HTTPException(
                status_code=403,
                detail=f"custom_cli_default_model_mismatch: cli {cli} configured with {expected_model}, got {model_id}",
            )
        if not role_version_id and not local_role_hash:
            raise HTTPException(status_code=400, detail="missing_role_version_id_or_local_role_hash")
        if not role_version_id and bool(payload.get("requires_os_sandbox", False)) and cli in {"opencode", "hermes"}:
            raise HTTPException(
                status_code=403,
                detail="incompatible_cli: local personal role requires OS sandbox (06 §6.3)",
            )

    # 06 §5.3: validate model & approval ceiling.
    model_meta = _MODEL_CATALOG.get(model_id)
    if not model_meta or model_meta.get("emergency_disabled") or not model_meta.get("available"):
        raise HTTPException(status_code=403, detail=f"model_unavailable: {model_id}")

    proj = _find_project(project_id)
    if proj is not None:
        ceiling = str(proj.get("approval_mode_ceiling", "manual")).lower()
        if _APPROVAL_RANK.get(approval_mode, 99) > _APPROVAL_RANK.get(ceiling, 0):
            raise HTTPException(
                status_code=403,
                detail=f"approval_ceiling_exceeded: {approval_mode} > {ceiling}",
            )

    _TASK_FROZEN_REVISIONS.setdefault(task_id, (project_id, mode_config_revision))

    granted = list(proj["capabilities"]) if proj else ["knowledge.search"]
    if cli == "hermes" or role_is_research:
        granted = [c for c in granted if c not in {"environment.deploy", "repository.write"}]
    if mode != "ops":
        granted = [c for c in granted if c != "environment.deploy"]
    if mode == "test":
        granted = [c for c in granted if c != "repository.write"]
    if "model.invoke" not in granted:
        granted.append("model.invoke")

    return {
        "run_id": f"run-{task_id}-{uuid4().hex[:8]}",
        "run_inference_token": "mock-run-inference-token",
        "expires_at": datetime.now(timezone.utc).isoformat(),
        "catalog_revision": "cat-rev-1",
        "policy_revision": "pol-rev-1",
        "granted_capabilities": granted,
    }


@app.get("/desktop/v1/knowledge/status")
def knowledge_status(
    account: Annotated[MockAccount, Depends(resolve_bearer_account)],
    project_id: str = Query(...),
    knowledge_snapshot_id: str | None = Query(None),
) -> dict:
    project = _find_project_for_account(account.account_id, project_id)
    caps = _KNOWLEDGE._require_project_access(account, project, project_id)
    snap = _KNOWLEDGE._get_snapshot(project_id, knowledge_snapshot_id)
    return {
        "project_id": project_id,
        "can_read_knowledge": True,
        "can_read_snippets": "knowledge.source_snippet.read" in caps,
        "snapshot": {k: v for k, v in snap.items() if k != "evidence_items"},
        "quota_summary": _KNOWLEDGE._quota_snapshot(account.account_id, project_id, None),
    }


@app.post("/desktop/v1/knowledge/search")
def knowledge_search(
    payload: dict[str, Any],
    account: Annotated[MockAccount, Depends(resolve_bearer_account)],
) -> dict:
    project_id = str(payload.get("project_id", ""))
    project = _find_project_for_account(account.account_id, project_id)
    return _KNOWLEDGE.search(account, project, payload)


@app.post("/desktop/v1/knowledge/snippets")
def knowledge_snippets(
    payload: dict[str, Any],
    account: Annotated[MockAccount, Depends(resolve_bearer_account)],
) -> dict:
    project_id = str(payload.get("project_id", ""))
    project = _find_project_for_account(account.account_id, project_id)
    return _KNOWLEDGE.fetch_snippet(account, project, payload)


@app.get("/desktop/v1/knowledge/evidence/{evidence_id}")
def knowledge_evidence_viewer(
    evidence_id: str,
    account: Annotated[MockAccount, Depends(resolve_bearer_account)],
    project_id: str = Query(...),
    knowledge_snapshot_id: str | None = Query(None),
    include_snippet: bool = Query(False),
    purpose: str = Query(""),
    run_id: str | None = Query(None),
) -> dict:
    project = _find_project_for_account(account.account_id, project_id)
    _KNOWLEDGE._require_project_access(account, project, project_id)
    snap = _KNOWLEDGE._get_snapshot(project_id, knowledge_snapshot_id)
    item = next(
        (it for it in snap.get("evidence_items", []) if it["evidence_id"] == evidence_id), None
    )
    if item is None:
        raise HTTPException(status_code=404, detail=f"evidence_not_found: {evidence_id}")
    snippet_payload = None
    if include_snippet:
        snippet_payload = _KNOWLEDGE.fetch_snippet(
            account,
            project,
            {
                "project_id": project_id,
                "knowledge_snapshot_id": snap["knowledge_snapshot_id"],
                "evidence_id": evidence_id,
                "purpose": purpose or "evidence_viewer_reference_open",
                "run_id": run_id,
                "accessed_via": "evidence_viewer",
            },
        )
    return {
        "evidence": {k: v for k, v in item.items() if k != "snippet_content"},
        "snapshot": {k: v for k, v in snap.items() if k != "evidence_items"},
        "summary_only": not include_snippet,
        "snippet": snippet_payload,
        "quota_summary": (
            snippet_payload["quota"]
            if snippet_payload
            else _KNOWLEDGE._quota_snapshot(account.account_id, project_id, run_id)
        ),
    }


_MOCK_ARCHIVED_CHATS: list[dict[str, Any]] = [
    {
        "archive_chat_id": "arch-chat-demo-1",
        "source_system": "rj_agents_web",
        "project_id": "proj-demo-1",
        "title": "【历史归档】供应链对账容差方案讨论（Web v0.8）",
        "author_account_id": "acc-demo-1",
        "author_display_name": "Demo User",
        "created_at_original": "2026-10-15T09:20:00+00:00",
        "archived_at": "2026-11-26T00:00:00+00:00",
        "read_only": True,
        "restore_to_task_allowed": False,
        "execution_entrypoint_closed": True,
        "messages": [],
        "citations": [],
        "attachments": [],
        "retention_policy": {
            "resource_category": "legacy_chat",
            "retention_days": None,
            "retention_status": "pending_admin_configuration",
        },
    }
]

_MOCK_ARCHIVE_ATT_BYTES = b"# Legacy Recon Tolerance Archive\n"
_MOCK_ARCHIVED_ARTIFACTS: list[dict[str, Any]] = [
    {
        "archive_artifact_id": "arch-art-demo-1",
        "archive_chat_id": "arch-chat-demo-1",
        "source_system": "rj_agents_web",
        "project_id": "proj-demo-1",
        "title": "对账容差历史方案附件",
        "kind": "attachment",
        "filename": "legacy-recon-notes.md",
        "content_type": "text/markdown; charset=utf-8",
        "author_account_id": "acc-demo-1",
        "author_display_name": "Demo User",
        "created_at_original": "2026-10-15T09:22:00+00:00",
        "archived_at": "2026-11-26T00:00:00+00:00",
        "sha256": hashlib.sha256(_MOCK_ARCHIVE_ATT_BYTES).hexdigest(),
        "byte_size": len(_MOCK_ARCHIVE_ATT_BYTES),
        "read_only": True,
        "restore_to_task_allowed": False,
    }
]


@app.get("/desktop/v1/archives/chats")
def mock_list_archived_chats(
    account: Annotated[MockAccount, Depends(resolve_bearer_account)],
    project_id: str | None = Query(None),
) -> dict:
    if project_id and _find_project_for_account(account.account_id, project_id) is None:
        raise HTTPException(status_code=403, detail=f"archive_acl_denied: {project_id}")
    chats = [
        c
        for c in _MOCK_ARCHIVED_CHATS
        if _find_project_for_account(account.account_id, c["project_id"]) is not None
        and (not project_id or c["project_id"] == project_id)
    ]
    return {"chats": chats}


@app.get("/desktop/v1/archives/chats/{archive_chat_id}")
def mock_get_archived_chat(
    archive_chat_id: str,
    account: Annotated[MockAccount, Depends(resolve_bearer_account)],
) -> dict:
    chat = next((c for c in _MOCK_ARCHIVED_CHATS if c["archive_chat_id"] == archive_chat_id), None)
    if chat is None:
        raise HTTPException(status_code=404, detail=f"archive_chat_not_found: {archive_chat_id}")
    if _find_project_for_account(account.account_id, chat["project_id"]) is None:
        raise HTTPException(status_code=403, detail=f"archive_acl_denied: {archive_chat_id}")
    return chat


@app.get("/desktop/v1/archives/chats/{archive_chat_id}/export")
def mock_export_archived_chat(
    archive_chat_id: str,
    account: Annotated[MockAccount, Depends(resolve_bearer_account)],
) -> Response:
    chat = mock_get_archived_chat(archive_chat_id, account)
    return Response(content=json.dumps(chat, ensure_ascii=False), media_type="application/json")


@app.post("/desktop/v1/archives/chats/{archive_chat_id}/restore")
def mock_block_archive_restore(
    archive_chat_id: str,
    _account: Annotated[MockAccount, Depends(resolve_bearer_account)],
) -> dict:
    raise HTTPException(
        status_code=403,
        detail=f"archive_read_only_restore_forbidden: {archive_chat_id}",
    )


@app.get("/desktop/v1/archives/artifacts")
def mock_list_archived_artifacts(
    account: Annotated[MockAccount, Depends(resolve_bearer_account)],
    project_id: str | None = Query(None),
) -> dict:
    if project_id and _find_project_for_account(account.account_id, project_id) is None:
        raise HTTPException(status_code=403, detail=f"archive_acl_denied: {project_id}")
    arts = [
        a
        for a in _MOCK_ARCHIVED_ARTIFACTS
        if _find_project_for_account(account.account_id, a["project_id"]) is not None
        and (not project_id or a["project_id"] == project_id)
    ]
    return {"artifacts": arts}


@app.get("/desktop/v1/archives/artifacts/{archive_artifact_id}")
def mock_get_archived_artifact(
    archive_artifact_id: str,
    account: Annotated[MockAccount, Depends(resolve_bearer_account)],
) -> dict:
    art = next(
        (a for a in _MOCK_ARCHIVED_ARTIFACTS if a["archive_artifact_id"] == archive_artifact_id),
        None,
    )
    if art is None:
        raise HTTPException(
            status_code=404, detail=f"archive_artifact_not_found: {archive_artifact_id}"
        )
    if _find_project_for_account(account.account_id, art["project_id"]) is None:
        raise HTTPException(status_code=403, detail=f"archive_acl_denied: {archive_artifact_id}")
    return art


@app.get("/desktop/v1/archives/artifacts/{archive_artifact_id}/download")
def mock_download_archived_artifact(
    archive_artifact_id: str,
    account: Annotated[MockAccount, Depends(resolve_bearer_account)],
) -> Response:
    _ = mock_get_archived_artifact(archive_artifact_id, account)
    return Response(
        content=_MOCK_ARCHIVE_ATT_BYTES,
        media_type="text/markdown; charset=utf-8",
        headers={"X-Archive-Read-Only": "true"},
    )


@app.post("/desktop/v1/graph/query")
def graph_query(
    payload: dict[str, Any],
    account: Annotated[MockAccount, Depends(resolve_bearer_account)],
) -> dict:
    project_id = str(payload.get("project_id", ""))
    project = _find_project_for_account(account.account_id, project_id)
    return _KNOWLEDGE.graph_query(account, project, payload)


@app.post("/admin/v1/knowledge/mock/revoke-acl")
def admin_mock_revoke_acl(payload: dict[str, Any]) -> dict:
    return _KNOWLEDGE.set_revoked_acl(
        str(payload.get("account_id", "")),
        str(payload.get("project_id", "")),
        list(payload.get("revoked", [])),
    )


@app.post("/admin/v1/knowledge/mock/simulate")
def admin_mock_simulate_knowledge(payload: dict[str, Any]) -> dict:
    return _KNOWLEDGE.simulate_index_event(payload)


@app.post("/admin/v1/knowledge/mock/reset")
def admin_mock_reset_knowledge() -> dict:
    _KNOWLEDGE.reset()
    return {"status": "reset"}


@app.post("/desktop/v1/repositories/checkout-grants")
def checkout_grants(
    payload: dict[str, Any],
    account: Annotated[MockAccount, Depends(resolve_bearer_account)],
) -> dict:
    project_id = str(payload.get("project_id", ""))
    action = str(payload.get("action", "checkout")).lower()
    if action not in {"checkout", "write"}:
        raise HTTPException(status_code=400, detail=f"invalid_repository_action: {action}")
    proj = _find_project_for_account(account.account_id, project_id)
    if proj is None:
        raise HTTPException(status_code=403, detail=f"project_not_authorized: {project_id}")
    required_cap = "repository.checkout" if action == "checkout" else "repository.write"
    if required_cap not in proj.get("capabilities", []):
        raise HTTPException(status_code=403, detail=f"missing_capability: {required_cap}")
    if not proj.get("gitlab_instance_id") or not proj.get("canonical_repo_https_url"):
        raise HTTPException(status_code=400, detail="project_has_no_registered_repository")
    return {
        "grant_id": f"grant-{uuid4().hex[:10]}",
        "action": action,
        "gitlab_instance_id": proj["gitlab_instance_id"],
        "canonical_repo_https_url": proj["canonical_repo_https_url"],
        "expires_at": (datetime.now(timezone.utc) + timedelta(seconds=120)).isoformat(),
    }


_SHARED_ARTIFACTS: dict[str, dict[str, Any]] = {}
_ACCEPTANCES: list[dict[str, Any]] = []


@app.post("/desktop/v1/artifacts")
def upload_artifact(payload: dict[str, Any]) -> dict:
    project_id = payload.get("project_id")
    artifact_id = payload.get("artifact_id")
    version = payload.get("version")
    content_sha256 = payload.get("content_sha256")
    content_base64 = payload.get("content_base64")
    idempotency_key = payload.get("idempotency_key")
    if not all([project_id, artifact_id, version is not None, content_sha256, content_base64, idempotency_key]):
        raise HTTPException(status_code=400, detail="missing_required_artifact_fields")

    try:
        raw_bytes = base64.b64decode(str(content_base64), validate=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="invalid_content_base64") from exc
    computed_sha = hashlib.sha256(raw_bytes).hexdigest()
    if computed_sha != str(content_sha256):
        raise HTTPException(
            status_code=400,
            detail=f"artifact_sha256_mismatch: expected {content_sha256}, computed {computed_sha}",
        )

    existing = _SHARED_ARTIFACTS.get(str(idempotency_key))
    if existing is not None:
        if existing["verified_sha256"] != computed_sha or existing["artifact_id"] != artifact_id:
            raise HTTPException(status_code=409, detail="idempotency_key_payload_mismatch")
        return existing

    rec = {
        "project_id": str(project_id),
        "artifact_id": str(artifact_id),
        "version": int(version),
        "verified_sha256": computed_sha,
    }
    _SHARED_ARTIFACTS[str(idempotency_key)] = rec
    return {
        "artifact_id": rec["artifact_id"],
        "version": rec["version"],
        "verified_sha256": rec["verified_sha256"],
    }


@app.post("/desktop/v1/acceptances")
def record_acceptance(payload: dict[str, Any] | None = None) -> dict:
    body = payload or {}
    if body.get("actor_type") == "agent":
        raise HTTPException(
            status_code=403,
            detail="agent_acceptance_forbidden: acceptance must bind to a human user (01 §4)",
        )
    project_id = str(body.get("project_id", "")).strip()
    artifact_id = str(body.get("artifact_id", "")).strip()
    artifact_version = body.get("artifact_version")
    decision = body.get("decision", "accepted")
    if not project_id or not artifact_id or artifact_version is None:
        raise HTTPException(status_code=400, detail="missing_required_acceptance_fields")
    if decision not in {"accepted", "rejected"}:
        raise HTTPException(status_code=400, detail=f"invalid_decision: {decision}")
    art_ver = int(artifact_version)
    matched_art = next(
        (
            a
            for a in _SHARED_ARTIFACTS.values()
            if a.get("project_id", project_id) == project_id
            and a.get("artifact_id") == artifact_id
            and int(a.get("version", -1)) == art_ver
        ),
        None,
    )
    if matched_art is None:
        raise HTTPException(
            status_code=404,
            detail=f"artifact_version_not_found: {artifact_id}@v{art_ver}",
        )
    supplied_sha = (
        body.get("verified_sha256")
        or body.get("artifact_sha256")
        or body.get("content_sha256")
    )
    if (
        supplied_sha is not None
        and str(supplied_sha).strip().lower() != str(matched_art["verified_sha256"]).lower()
    ):
        raise HTTPException(status_code=409, detail="artifact_sha256_mismatch")
    rec = {
        "acceptance_id": f"acc-rec-{len(_ACCEPTANCES) + 1}",
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "verified_sha256": matched_art["verified_sha256"],
    }
    _ACCEPTANCES.append({**rec, **body})
    return rec


@app.get("/desktop/v1/releases")
def list_releases() -> dict:
    return {
        "releases": [
            {
                "version": "0.1.0",
                "min_compatible_version": "0.1.0",
                "target_schema_version": 1,
                "min_compatible_schema_version": 1,
                "rollback_compatible_schema_version": 1,
                "min_rollback_app_version": "0.1.0",
                "platforms": ["macos-arm64", "macos-x86_64", "windows-x64"],
                "artifacts": {
                    "macos-arm64": {
                        "platform": "macos-arm64",
                        "filename": "RJDeskTop-0.1.0-macos-arm64.dmg",
                        "sha256": "0" * 64,
                        "size_bytes": 1,
                        "signing_status": "scaffold_adhoc",
                        "download_url": "/desktop/v1/releases/0.1.0/artifacts/macos-arm64",
                    },
                    "macos-x86_64": {
                        "platform": "macos-x86_64",
                        "filename": "RJDeskTop-0.1.0-macos-x86_64.dmg",
                        "sha256": "0" * 64,
                        "size_bytes": 1,
                        "signing_status": "scaffold_adhoc",
                        "download_url": "/desktop/v1/releases/0.1.0/artifacts/macos-x86_64",
                    },
                    "windows-x64": {
                        "platform": "windows-x64",
                        "filename": "RJDeskTop-0.1.0-windows-x64-setup.exe",
                        "sha256": "0" * 64,
                        "size_bytes": 1,
                        "signing_status": "scaffold_unsigned",
                        "download_url": "/desktop/v1/releases/0.1.0/artifacts/windows-x64",
                    },
                },
            }
        ]
    }


@app.get("/desktop/v1/releases/{version}/artifacts/{platform}")
def download_release_artifact(version: str, platform: str) -> Response:
    if version != "0.1.0" or platform not in {"macos-arm64", "macos-x86_64", "windows-x64"}:
        raise HTTPException(status_code=404, detail="release_artifact_not_found")
    return Response(content=b"mock-release-artifact", media_type="application/octet-stream")
