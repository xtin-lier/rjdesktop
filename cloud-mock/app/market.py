"""Stateful in-memory marketplace mock matching contracts/desktop-api.yaml and Step 31 semantics."""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import re
import time
import zipfile
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, FastAPI, Header, HTTPException, Query, Response

from app.oidc import MOCK_ACCOUNTS, MockAccount, resolve_bearer_account
from app.plugin_schema import validate_declarative_plugin

_SECRET = "rj-cloud-mock-market-secret"
_MAX_LEASE_TTL = 300
_VALID_CATEGORIES = {"skill", "mcp", "plugin", "role", "workflow_template"}
_SECRET_PATTERNS = [
    re.compile(r"ghp_[A-Za-z0-9]{10,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{10,}"),
    re.compile(r"sk-[A-Za-z0-9\-_]{10,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"glpat-[A-Za-z0-9\-_]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]

# State dictionaries (resettable for tests)
_EXTENSIONS: dict[str, dict[str, Any]] = {}
_VERSIONS: dict[str, dict[str, Any]] = {}  # keyed by extension_version_id
_SUBMISSIONS: dict[str, dict[str, Any]] = {}
_REVOCATION_EVENTS: list[dict[str, Any]] = []
_VISIBILITY_CHANGES: dict[str, dict[str, Any]] = {}
_TOOL_LEASES: dict[tuple[str, str, str], dict[str, Any]] = {}  # (run_id, ext_id, version)
_INSTALL_BINDINGS: dict[tuple[str, str, str, str], dict[str, Any]] = {}  # (acct, proj, ext, ver)
_WITHDRAWAL_REQUESTS: list[dict[str, Any]] = []
_DECISIONS: list[dict[str, Any]] = []

_BUILTIN_ROLE_IDS = {
    "r-researcher",
    "r-biz",
    "r-arch",
    "r-dev",
    "r-reviewer",
    "r-reviewer2",
    "r-tester",
    "r-ops",
}
_BUILTIN_ROLE_VERSION_IDS = {
    "rv-researcher-1.3.0",
    "rv-biz-1.1.0",
    "rv-arch-1.2.0",
    "rv-dev-1.4.0",
    "rv-reviewer-1.2.0",
    "rv-reviewer2-1.0.0",
    "rv-tester-1.1.0",
    "rv-ops-1.0.3",
}
REVOCATION_EVENT_TYPES = (
    "version_revoked",
    "dependency_revoked_cascade",
    "visibility_shrunk",
    "version_withdrawn",
)

# Project membership matching cloud-mock/app/main.py
_ACCOUNT_PROJECTS: dict[str, set[str]] = {
    "acc-demo-1": {"proj-demo-1", "proj-design-2"},
    "acc-demo-2": {"proj-other-9"},
    "acc-readonly-3": {"proj-demo-1"},
    "acc-admin-1": {"proj-demo-1", "proj-design-2", "proj-other-9"},
}


def _canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _sha256_json(obj: Any) -> str:
    return hashlib.sha256(_canonical_bytes(obj)).hexdigest()


def compute_tool_list_hash(tools: list[dict[str, Any]]) -> str:
    ordered = sorted(tools, key=lambda t: str(t.get("name", "")))
    return _sha256_json(ordered)


def compute_permissions_hash(manifest: dict[str, Any]) -> str:
    perm_payload = {
        k: manifest[k]
        for k in (
            "permissions",
            "capabilities",
            "max_capabilities",
            "requested_capabilities",
            "shell",
            "file_write_scope",
            "network",
            "mcp_whitelist",
            "human_approval_actions",
            "tools",
            "credential_slots",
        )
        if k in manifest
    }
    return _sha256_json(perm_payload)


def _sign(payload: dict[str, Any]) -> str:
    return hmac.new(_SECRET.encode("utf-8"), _canonical_bytes(payload), hashlib.sha256).hexdigest()


def _sign_dl(ext_id: str, version: str, pkg_hash: str, account_id: str, expires: int) -> str:
    msg = f"{ext_id}:{version}:{pkg_hash}:{account_id}:{expires}".encode()
    return hmac.new(_SECRET.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _optional_account(authorization: str | None = Header(default=None)) -> MockAccount:
    if not authorization:
        return MOCK_ACCOUNTS["acc-demo-1"]
    return resolve_bearer_account(authorization)


def _make_zip_bytes(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content.encode("utf-8"))
    return buf.getvalue()


def _seed_defaults() -> None:
    _EXTENSIONS.clear()
    _VERSIONS.clear()
    _SUBMISSIONS.clear()
    _REVOCATION_EVENTS.clear()
    _VISIBILITY_CHANGES.clear()
    _TOOL_LEASES.clear()
    _INSTALL_BINDINGS.clear()
    _WITHDRAWAL_REQUESTS.clear()
    _DECISIONS.clear()

    org_scope = {"scope_type": "org", "project_ids": [], "account_ids": []}

    skill_manifest = {
        "extension_id": "skill-bid-compliance",
        "category": "skill",
        "version": "1.0.0",
        "license_spdx": "Apache-2.0",
        "skill_md": "# 投标合规核查 Skill\n逐条核对招标废标项、资质引用与报价一致性。",
        "permissions": {"shell": "disabled", "network": "none"},
    }
    skill_zip = _make_zip_bytes(
        {
            "SKILL.md": skill_manifest["skill_md"],
            "manifest.json": json.dumps(skill_manifest, ensure_ascii=False),
        }
    )
    skill_pkg_hash = hashlib.sha256(skill_zip).hexdigest()

    mcp_tools = [
        {
            "name": "search_enterprise_docs",
            "title": "Search Enterprise Docs",
            "description": "Read-only search over enterprise qualification documents",
            "inputSchema": {
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"],
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        }
    ]
    mcp_tl_hash = compute_tool_list_hash(mcp_tools)
    mcp_manifest = {
        "extension_id": "mcp-enterprise-docs",
        "category": "mcp",
        "version": "1.0.0",
        "license_spdx": "MIT",
        "transport": "stdio",
        "tools": mcp_tools,
        "tool_list_hash": mcp_tl_hash,
        "credential_slots": [{"name": "DOCS_READ_TOKEN", "purpose": "Read-only enterprise docs"}],
        "permissions": {"network": "none"},
    }
    mcp_zip = _make_zip_bytes({"manifest.json": json.dumps(mcp_manifest, ensure_ascii=False)})
    mcp_pkg_hash = hashlib.sha256(mcp_zip).hexdigest()

    bid_deps = [
        {
            "extension_id": "skill-bid-compliance",
            "extension_version_id": "extv-skill-bid-compliance-1.0.0",
            "version": "1.0.0",
            "content_sha256": skill_pkg_hash,
            "category": "skill",
        }
    ]
    bid_manifest = {
        "role_id": "r-bid",
        "role_version_id": "rv-bid-1.0.0",
        "role_name": "标书编写师",
        "is_research_class": True,
        "requires_os_sandbox": False,
        "allowed_clis": ["hermes", "opencode", "codex"],
        "max_capabilities": ["knowledge.read", "knowledge.search", "knowledge.source_snippet.read"],
        "license_spdx": "Apache-2.0",
        "skills": bid_deps,
    }
    bid_pkg_hash = _sha256_json(bid_manifest)

    bidrev_manifest = {
        "role_id": "r-bidrev",
        "role_version_id": "rv-bidrev-1.0.0",
        "role_name": "标书审查师",
        "is_research_class": False,
        "requires_os_sandbox": False,
        "allowed_clis": ["opencode", "codex"],
        "max_capabilities": ["knowledge.read", "knowledge.search"],
        "license_spdx": "Apache-2.0",
        "skills": bid_deps,
    }
    bidrev_pkg_hash = _sha256_json(bidrev_manifest)

    market_expert_manifest = {
        "role_id": "r-market",
        "role_version_id": "rv-market-0.8.0",
        "role_name": "市场调研专家",
        "is_research_class": True,
        "requires_os_sandbox": False,
        "allowed_clis": ["hermes"],
        "max_capabilities": ["knowledge.read", "knowledge.search", "web.search"],
        "license_spdx": "Apache-2.0",
        "skills": [],
    }
    market_expert_hash = _sha256_json(market_expert_manifest)

    wt1_manifest = {
        "template_id": "wt-bid-mutual-review",
        "template_version_id": "wtv-bid-mutual-review-1.0.0",
        "license_spdx": "Apache-2.0",
        "roles": [
            {"role_id": "r-bid", "role_version_id": "rv-bid-1.0.0", "cli": "hermes"},
            {"role_id": "r-bidrev", "role_version_id": "rv-bidrev-1.0.0", "cli": "codex"},
        ],
    }
    wt2_manifest = {
        "template_id": "wt-market-parallel-synth",
        "template_version_id": "wtv-market-parallel-synth-1.0.0",
        "license_spdx": "Apache-2.0",
        "roles": [
            {"role_id": "r-market", "role_version_id": "rv-market-0.8.0", "cli": "hermes"},
            {"role_id": "r-bid", "role_version_id": "rv-bid-1.0.0", "cli": "opencode"},
        ],
    }

    seed_items = [
        (
            "skill-bid-compliance",
            "extv-skill-bid-compliance-1.0.0",
            "skill",
            "投标合规核查 Skill",
            "逐条核对招标废标条款与报价一致性。",
            "1.0.0",
            skill_pkg_hash,
            None,
            skill_manifest,
            skill_zip,
            [],
            {"platforms": ["darwin-aarch64", "darwin-x86_64", "windows-x86_64", "linux-x86_64"], "clis": ["hermes", "opencode", "codex"]},
        ),
        (
            "mcp-enterprise-docs",
            "extv-mcp-enterprise-docs-1.0.0",
            "mcp",
            "企业资质文档 MCP",
            "只读检索企业资质与中标业绩库的受控 MCP。",
            "1.0.0",
            mcp_pkg_hash,
            mcp_tl_hash,
            mcp_manifest,
            mcp_zip,
            [],
            {"platforms": ["darwin-aarch64", "darwin-x86_64", "windows-x86_64", "linux-x86_64"], "clis": ["hermes", "opencode", "codex"]},
        ),
        (
            "r-bid",
            "rv-bid-1.0.0",
            "role",
            "标书编写师",
            "按招标文件编写技术标与商务标响应。",
            "1.0.0",
            bid_pkg_hash,
            None,
            bid_manifest,
            None,
            bid_deps,
            {"platforms": ["darwin-aarch64", "darwin-x86_64", "windows-x86_64", "linux-x86_64"], "clis": ["hermes", "opencode", "codex"]},
        ),
        (
            "r-bidrev",
            "rv-bidrev-1.0.0",
            "role",
            "标书审查师",
            "独立审查标书废标风险与评分项覆盖率。",
            "1.0.0",
            bidrev_pkg_hash,
            None,
            bidrev_manifest,
            None,
            bid_deps,
            {"platforms": ["darwin-aarch64", "darwin-x86_64", "windows-x86_64", "linux-x86_64"], "clis": ["opencode", "codex"]},
        ),
        (
            "r-market",
            "rv-market-0.8.0",
            "role",
            "市场调研专家",
            "行业规模、竞品与客户需求分析专家。",
            "0.8.0",
            market_expert_hash,
            None,
            market_expert_manifest,
            None,
            [],
            {"platforms": ["darwin-aarch64", "darwin-x86_64", "windows-x86_64", "linux-x86_64"], "clis": ["hermes"]},
        ),
        (
            "wt-bid-mutual-review",
            "wtv-bid-mutual-review-1.0.0",
            "workflow_template",
            "标书编写 + 独立审查互审交付",
            "标书编写师与标书审查师互审模板。",
            "1.0.0",
            _sha256_json(wt1_manifest),
            None,
            wt1_manifest,
            None,
            [],
            {"platforms": ["darwin-aarch64", "darwin-x86_64", "windows-x86_64", "linux-x86_64"], "clis": ["hermes", "codex", "opencode"]},
        ),
        (
            "wt-market-parallel-synth",
            "wtv-market-parallel-synth-1.0.0",
            "workflow_template",
            "市场调研 + 响应并行分析模板",
            "市场调研专家与技术响应并行分析模板。",
            "1.0.0",
            _sha256_json(wt2_manifest),
            None,
            wt2_manifest,
            None,
            [],
            {"platforms": ["darwin-aarch64", "darwin-x86_64", "windows-x86_64", "linux-x86_64"], "clis": ["hermes", "opencode"]},
        ),
    ]

    for ext_id, ver_id, cat, name, desc, ver, pkg_hash, tl_hash, manifest, raw_bytes, deps, compat in seed_items:
        _EXTENSIONS[ext_id] = {
            "extension_id": ext_id,
            "category": cat,
            "name": name,
            "description": desc,
            "author_account_id": "acc-admin-1",
            "origin": "preset",
            "tags": [cat, "preset"],
        }
        _VERSIONS[ver_id] = {
            "extension_version_id": ver_id,
            "extension_id": ext_id,
            "category": cat,
            "version": ver,
            "package_hash": pkg_hash,
            "permissions_hash": compute_permissions_hash(manifest),
            "tool_list_hash": tl_hash,
            "dependencies": deps,
            "compatibility": compat,
            "manifest": manifest,
            "raw_bytes": raw_bytes,
            "signature": _sign({"extension_id": ext_id, "version": ver, "package_hash": pkg_hash}),
            "status": "published",
            "visibility_scope": dict(org_scope),
            "visibility_revision": 1,
            "published_at": datetime.now(UTC).isoformat(),
        }


_seed_defaults()


def _scope_allows(scope: dict[str, Any], account_id: str, project_id: str | None) -> bool:
    if scope.get("scope_type", "org") == "org":
        return True
    allowed_accts = set(scope.get("account_ids") or [])
    allowed_projs = set(scope.get("project_ids") or [])
    member_projs = _ACCOUNT_PROJECTS.get(account_id, set())
    if project_id:
        return (project_id in allowed_projs) or (account_id in allowed_accts)
    return (account_id in allowed_accts) or bool(member_projs & allowed_projs)


def _find_version(ext_id: str, version: str) -> dict[str, Any] | None:
    for v in _VERSIONS.values():
        if v["extension_id"] == ext_id and v["version"] == version:
            return v
    return None


def _check_transitive_access(ver: dict[str, Any], account_id: str, project_id: str | None, allow_withdrawn_root: bool = False) -> tuple[bool, str | None]:
    if ver["status"] == "revoked":
        return False, f"version_revoked: {ver['extension_version_id']}"
    if ver["status"] == "withdrawn" and not allow_withdrawn_root:
        return False, f"version_withdrawn: {ver['extension_version_id']}"
    if ver["status"] not in {"published", "withdrawn"}:
        return False, f"version_not_published: {ver['status']}"
    if not _scope_allows(ver["visibility_scope"], account_id, project_id):
        return False, f"scope_denied: {ver['extension_version_id']}"
    for dep in ver.get("dependencies") or []:
        dep_ver = _VERSIONS.get(dep.get("extension_version_id", "")) or _find_version(
            str(dep.get("extension_id", "")), str(dep.get("version", ""))
        )
        if dep_ver is None:
            return False, f"dependency_missing: {dep.get('extension_id')}"
        ok, reason = _check_transitive_access(dep_ver, account_id, project_id, allow_withdrawn_root=allow_withdrawn_root)
        if not ok:
            return False, reason
    return True, None


def register_market_mock_routes(router: FastAPI | APIRouter) -> None:

    @router.post("/admin/v1/market/mock/reset")
    def mock_reset_market() -> dict[str, Any]:
        _seed_defaults()
        return {"ok": True}

    @router.get("/desktop/v1/market/extensions")
    def market_extensions(
        category: str | None = Query(None),
        q: str | None = Query(None),
        project_id: str | None = Query(None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        user = _optional_account(authorization)
        if category and category.lower() not in _VALID_CATEGORIES:
            raise HTTPException(status_code=400, detail=f"invalid_extension_category: {category}")
        items = []
        for ext_id, ext in sorted(_EXTENSIONS.items()):
            if category and ext["category"] != category.lower():
                continue
            if q:
                ql = q.strip().lower()
                hay = f"{ext['name']} {ext['description']} {' '.join(ext['tags'])} {ext_id}".lower()
                if ql not in hay:
                    continue
            vis_vers = []
            for v in _VERSIONS.values():
                if v["extension_id"] != ext_id or v["status"] != "published":
                    continue
                ok, _ = _check_transitive_access(v, user.account_id, project_id)
                if ok:
                    vis_vers.append(
                        {
                            "extension_version_id": v["extension_version_id"],
                            "version": v["version"],
                            "package_hash": v["package_hash"],
                            "permissions_hash": v["permissions_hash"],
                            "tool_list_hash": v["tool_list_hash"],
                            "visibility_revision": v["visibility_revision"],
                            "compatibility": v["compatibility"],
                            "dependencies": v["dependencies"],
                        }
                    )
            if not vis_vers:
                continue
            vis_vers.sort(key=lambda x: x["version"], reverse=True)
            latest = vis_vers[0]
            items.append(
                {
                    "extension_id": ext_id,
                    "category": ext["category"],
                    "name": ext["name"],
                    "description": ext["description"],
                    "latest_version": latest["version"],
                    "latest_version_id": latest["extension_version_id"],
                    "origin": ext["origin"],
                    "tags": ext["tags"],
                    "versions": vis_vers,
                }
            )
        return {"extensions": items}

    def _create_sub(payload: dict[str, Any], user: MockAccount, fixed_ext_id: str | None = None) -> dict[str, Any]:
        if "market.submit" not in user.capabilities and user.account_id != "acc-admin-1":
            raise HTTPException(status_code=403, detail="missing_capability: market.submit")
        cat = str(payload.get("category") or "").lower()
        if cat not in _VALID_CATEGORIES:
            raise HTTPException(status_code=400, detail=f"invalid_category: {cat}")
        ext_id = fixed_ext_id or str(payload.get("extension_id") or f"ext-{cat}-{uuid4().hex[:8]}")
        ver = str(payload.get("version") or "1.0.0")
        sub_id = f"sub-{uuid4().hex[:10]}"
        manifest = dict(payload.get("manifest") or {})
        pkg_b64 = payload.get("package_base64")
        raw_bytes = base64.b64decode(pkg_b64) if isinstance(pkg_b64, str) and pkg_b64 else None
        content_sha = str(payload.get("content_sha256") or "")
        if raw_bytes is not None:
            actual_sha = hashlib.sha256(raw_bytes).hexdigest()
            if content_sha and content_sha != actual_sha:
                raise HTTPException(status_code=400, detail="content_sha256_mismatch")
            content_sha = actual_sha
        else:
            manifest_sha = _sha256_json(manifest)
            if content_sha and content_sha != manifest_sha:
                raise HTTPException(status_code=400, detail="manifest_sha256_mismatch")
            content_sha = manifest_sha
        if cat == "role":
            nested = manifest.get("role") if isinstance(manifest.get("role"), dict) else {}
            rids = {
                str(x).strip()
                for x in [ext_id, manifest.get("role_id"), nested.get("role_id"), nested.get("id")]
                if str(x or "").strip()
            }
            rvids = {
                str(x).strip()
                for x in [
                    manifest.get("role_version_id"),
                    nested.get("role_version_id"),
                    nested.get("version_id"),
                ]
                if str(x or "").strip()
            }
            for rvid in rvids:
                if rvid in _BUILTIN_ROLE_VERSION_IDS or rvid in _VERSIONS:
                    raise HTTPException(status_code=400, detail=f"role_version_id_conflict: {rvid}")
            for rid in rids:
                if rid in _BUILTIN_ROLE_IDS:
                    raise HTTPException(status_code=400, detail=f"role_id_conflict: {rid}")
        if cat == "workflow_template":
            nested = (
                manifest.get("workflow_template")
                if isinstance(manifest.get("workflow_template"), dict)
                else {}
            )
            tids = {
                str(x).strip()
                for x in [
                    ext_id,
                    manifest.get("template_id"),
                    nested.get("template_id"),
                    nested.get("id"),
                ]
                if str(x or "").strip()
            }
            tvids = {
                str(x).strip()
                for x in [
                    manifest.get("template_version_id"),
                    nested.get("template_version_id"),
                    nested.get("version_id"),
                ]
                if str(x or "").strip()
            }
            for tvid in tvids:
                if tvid in _VERSIONS:
                    raise HTTPException(status_code=400, detail=f"template_version_id_conflict: {tvid}")
            for tid in tids:
                if any(
                    v["category"] == "workflow_template"
                    and v["extension_id"] != ext_id
                    and (
                        v["manifest"].get("template_id") == tid
                        or (v["manifest"].get("workflow_template") or {}).get("id") == tid
                        or v["extension_id"] == tid
                    )
                    for v in _VERSIONS.values()
                ):
                    raise HTTPException(status_code=400, detail=f"template_id_conflict: {tid}")
        tl_hash = payload.get("tool_list_hash") or manifest.get("tool_list_hash")
        if cat == "mcp" and isinstance(manifest.get("tools"), list) and len(manifest["tools"]) > 0:
            tl_hash = tl_hash or compute_tool_list_hash(manifest["tools"])
        sub = {
            "submission_id": sub_id,
            "extension_id": ext_id,
            "category": cat,
            "name": str(payload.get("name") or ext_id),
            "description": str(payload.get("description") or ""),
            "version": ver,
            "author_account_id": user.account_id,
            "origin": str(payload.get("origin") or "user_submitted"),
            "license_spdx": str(payload.get("license_spdx") or manifest.get("license_spdx") or "MIT"),
            "tags": list(payload.get("tags") or [cat]),
            "content_sha256": content_sha,
            "permissions_hash": compute_permissions_hash(manifest),
            "tool_list_hash": tl_hash,
            "target_scope": payload.get("target_scope") or {"scope_type": "org", "project_ids": [], "account_ids": []},
            "dependencies": list(payload.get("dependencies") or []),
            "compatibility": (
                {
                    "platforms": manifest.get("platforms")
                    or (manifest.get("compatibility") or {}).get("platforms")
                    or ["darwin-aarch64", "darwin-x86_64", "windows-x86_64"],
                    "clis": [],
                    "model_requirements": {},
                    "declaration_format_version": manifest.get("declaration_format_version"),
                    "min_host_version": (manifest.get("compatibility") or {}).get("min_host_version"),
                    "max_host_version": (manifest.get("compatibility") or {}).get("max_host_version"),
                    "supported_components": (manifest.get("compatibility") or {}).get("supported_components") or [],
                    "supported_views": (manifest.get("compatibility") or {}).get("supported_views") or [],
                    "supported_media_types": (manifest.get("compatibility") or {}).get("supported_media_types") or [],
                }
                if cat == "plugin"
                else (
                    payload.get("compatibility")
                    or {
                        "platforms": ["darwin-aarch64", "darwin-x86_64", "windows-x86_64", "linux-x86_64"],
                        "clis": ["hermes", "opencode", "codex"],
                    }
                )
            ),
            "manifest": manifest,
            "raw_bytes": raw_bytes,
            "status": "draft",
            "concurrency_version": 1,
            "check_report": None,
        }
        _SUBMISSIONS[sub_id] = sub
        return {"submission_id": sub_id, "extension_id": ext_id, "status": "draft", "concurrency_version": 1}

    @router.post("/desktop/v1/market/submissions", status_code=201)
    def create_submission(
        payload: dict[str, Any] | None = None,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        user = _optional_account(authorization)
        return _create_sub(payload or {}, user)

    @router.post("/desktop/v1/market/extensions/{id}/versions", status_code=201)
    def submit_new_version(
        id: str,
        payload: dict[str, Any] | None = None,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        user = _optional_account(authorization)
        return _create_sub(payload or {}, user, fixed_ext_id=id)

    @router.post("/desktop/v1/market/submissions/{id}/finalize")
    def finalize_submission(id: str, authorization: str | None = Header(default=None)) -> dict[str, Any]:
        user = _optional_account(authorization)
        sub = _SUBMISSIONS.get(id)
        if sub is None:
            return {"submission_id": id, "status": "pending_review", "passed": True, "findings": []}
        if sub["author_account_id"] != user.account_id:
            raise HTTPException(status_code=403, detail="forbidden_not_submission_author")
        findings: list[dict[str, Any]] = []
        blob = json.dumps(sub["manifest"], ensure_ascii=False)
        for pat in _SECRET_PATTERNS:
            if pat.search(blob):
                findings.append({"severity": "blocking", "code": "secret_detected", "message": "Secret pattern detected"})
        if sub.get("category") == "plugin":
            findings.extend(validate_declarative_plugin(sub["manifest"], sub.get("raw_bytes")))
        if sub.get("category") == "mcp":
            tools = sub["manifest"].get("tools")
            if not isinstance(tools, list) or len(tools) == 0:
                findings.append(
                    {
                        "severity": "blocking",
                        "code": "mcp_missing_non_empty_tools",
                        "message": "MCP submission must declare non-empty tools list",
                    }
                )
        if sub["raw_bytes"]:
            try:
                with zipfile.ZipFile(io.BytesIO(sub["raw_bytes"])) as zf:
                    for info in zf.infolist():
                        if ".." in info.filename or info.filename.startswith("/"):
                            findings.append({"severity": "blocking", "code": "path_traversal", "message": info.filename})
                        raw_txt = zf.read(info.filename).decode("utf-8", errors="ignore")
                        for pat in _SECRET_PATTERNS:
                            if pat.search(raw_txt):
                                findings.append({"severity": "blocking", "code": "secret_detected", "message": info.filename})
            except zipfile.BadZipFile:
                findings.append({"severity": "blocking", "code": "invalid_zip_archive", "message": "Invalid ZIP archive"})
        passed = len(findings) == 0
        sub["status"] = "pending_review" if passed else "check_failed"
        sub["concurrency_version"] += 1
        sub["check_report"] = {
            "submission_id": id,
            "candidate_hash": sub["content_sha256"],
            "passed": passed,
            "findings": findings,
            "alerts": [],
            "flagged_for_reviewer": False,
        }
        return {
            "submission_id": id,
            "status": sub["status"],
            "concurrency_version": sub["concurrency_version"],
            "passed": passed,
            "findings": findings,
        }

    @router.post("/desktop/v1/market/submissions/{id}/withdraw")
    def withdraw_submission(id: str, authorization: str | None = Header(default=None)) -> dict[str, Any]:
        user = _optional_account(authorization)
        sub = _SUBMISSIONS.get(id)
        if sub is not None:
            if sub["author_account_id"] != user.account_id:
                raise HTTPException(status_code=403, detail="forbidden_not_submission_author")
            sub["status"] = "submission_withdrawn"
            sub["concurrency_version"] += 1
        return {"submission_id": id, "status": "submission_withdrawn"}

    @router.get("/desktop/v1/market/submissions/mine")
    def my_submissions(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        user = _optional_account(authorization)
        mine = [
            {k: v for k, v in s.items() if k != "raw_bytes"}
            for s in _SUBMISSIONS.values()
            if s["author_account_id"] == user.account_id
        ]
        return {"submissions": mine}

    @router.get("/desktop/v1/market/submissions/{id}/check-reports")
    def author_check_reports(id: str, authorization: str | None = Header(default=None)) -> dict[str, Any]:
        user = _optional_account(authorization)
        sub = _SUBMISSIONS.get(id)
        if sub is None:
            return {"submission_id": id, "passed": True, "findings": []}
        if sub["author_account_id"] != user.account_id:
            raise HTTPException(status_code=403, detail="forbidden_check_report_not_author")
        return sub["check_report"] or {"submission_id": id, "passed": False, "findings": []}

    @router.get("/desktop/v1/market/extensions/{id}/versions/{version}/download")
    def download_extension_version(
        id: str,
        version: str,
        project_id: str | None = Query(None),
        verify_existing_binding: bool = Query(False),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        user = _optional_account(authorization)
        ver = _find_version(id, version)
        if ver is None:
            raise HTTPException(status_code=404, detail=f"extension_version_not_found: {id}@{version}")
        allow_withdrawn = False
        if verify_existing_binding and project_id:
            b = _INSTALL_BINDINGS.get((user.account_id, project_id, id, version))
            allow_withdrawn = b is not None and b.get("status") == "active"
        ok, reason = _check_transitive_access(
            ver, user.account_id, project_id, allow_withdrawn_root=allow_withdrawn
        )
        if not ok:
            raise HTTPException(status_code=403, detail=reason or "download_forbidden")
        expires = int(time.time()) + 120
        sig = _sign_dl(id, version, ver["package_hash"], user.account_id, expires)
        pkg_url = f"/desktop/v1/market/extensions/{id}/versions/{version}/package?expires={expires}&sig={sig}"
        if project_id:
            pkg_url += f"&project_id={project_id}"
        pkg_b64 = base64.b64encode(ver["raw_bytes"]).decode("ascii") if ver["raw_bytes"] else None
        return {
            "extension_id": ver["extension_id"],
            "extension_version_id": ver["extension_version_id"],
            "version": ver["version"],
            "category": ver["category"],
            "sha256": ver["package_hash"],
            "package_hash": ver["package_hash"],
            "permissions_hash": ver["permissions_hash"],
            "tool_list_hash": ver["tool_list_hash"],
            "signature": ver["signature"],
            "status": ver["status"],
            "visibility_revision": ver["visibility_revision"],
            "visibility_scope": ver["visibility_scope"],
            "dependencies": ver["dependencies"],
            "compatibility": ver["compatibility"],
            "manifest": ver["manifest"],
            "has_package": bool(ver["raw_bytes"]),
            "download_url": pkg_url,
            "package_base64": pkg_b64,
        }

    @router.get("/desktop/v1/market/extensions/{id}/versions/{version}/package")
    def download_extension_package(
        id: str,
        version: str,
        expires: int = Query(...),
        sig: str = Query(...),
        project_id: str | None = Query(None),
        authorization: str | None = Header(default=None),
    ) -> Response:
        user = _optional_account(authorization)
        if expires < int(time.time()):
            raise HTTPException(status_code=403, detail="download_url_expired")
        ver = _find_version(id, version)
        if ver is None:
            raise HTTPException(status_code=404, detail="extension_version_not_found")
        expected_sig = _sign_dl(id, version, ver["package_hash"], user.account_id, expires)
        if not hmac.compare_digest(expected_sig, sig):
            raise HTTPException(status_code=403, detail="invalid_download_signature")
        ok, reason = _check_transitive_access(ver, user.account_id, project_id)
        if not ok:
            raise HTTPException(status_code=403, detail=reason or "download_forbidden")
        raw = ver["raw_bytes"] or _canonical_bytes(ver["manifest"])
        return Response(content=raw, media_type="application/octet-stream")

    @router.post("/desktop/v1/market/bindings")
    def record_installation_binding(
        payload: dict[str, Any],
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        user = _optional_account(authorization)
        project_id = str(payload.get("project_id") or "").strip()
        ext_id = str(payload.get("extension_id") or "").strip()
        version = str(payload.get("version") or "").strip()
        if not project_id or not ext_id or not version:
            raise HTTPException(status_code=400, detail="missing_binding_fields")
        ver = _find_version(ext_id, version)
        if ver is None:
            raise HTTPException(status_code=404, detail="extension_version_not_found")
        ok, reason = _check_transitive_access(ver, user.account_id, project_id)
        if not ok:
            raise HTTPException(status_code=403, detail=reason or "binding_forbidden")
        now_iso = datetime.now(UTC).isoformat()
        key = (user.account_id, project_id, ext_id, version)
        _INSTALL_BINDINGS[key] = {
            "binding_id": f"bind-{uuid4().hex[:8]}",
            "extension_id": ext_id,
            "extension_version_id": ver["extension_version_id"],
            "version": version,
            "project_id": project_id,
            "status": "active",
            "granted_at": now_iso,
        }
        return _INSTALL_BINDINGS[key]

    @router.delete("/desktop/v1/market/bindings/{extension_id}")
    def remove_installation_binding(
        extension_id: str,
        project_id: str = Query(...),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        user = _optional_account(authorization)
        disabled = 0
        for (acct, proj, ext, _ver), val in _INSTALL_BINDINGS.items():
            if acct == user.account_id and proj == project_id and ext == extension_id:
                val["status"] = "disabled"
                disabled += 1
        return {"extension_id": extension_id, "project_id": project_id, "disabled_count": disabled}

    @router.post("/desktop/v1/market/versions/{id}/withdrawal-requests")
    def request_version_withdrawal(id: str) -> dict[str, Any]:
        return {"version_id": id, "status": "withdrawal_requested"}

    @router.get("/desktop/v1/market/revocations")
    def list_revocations(
        cursor: str | None = Query(None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _ = _optional_account(authorization)
        latest_id = _REVOCATION_EVENTS[-1]["event_id"] if _REVOCATION_EVENTS else 0
        min_id = _REVOCATION_EVENTS[0]["event_id"] if _REVOCATION_EVENTS else 0
        full_resync = False
        start_after = 0
        if cursor is not None and cursor.strip() != "":
            try:
                cur_int = int(cursor)
            except ValueError:
                full_resync = True
            else:
                if cur_int < 0 or (_REVOCATION_EVENTS and (cur_int > latest_id or cur_int < (min_id - 1))):
                    full_resync = True
                else:
                    start_after = cur_int
        events = [
            ev
            for ev in _REVOCATION_EVENTS
            if full_resync or ev["event_id"] > start_after
        ]
        snapshot = (
            [
                {
                    "extension_id": v["extension_id"],
                    "extension_version_id": v["extension_version_id"],
                    "version": v["version"],
                    "status": v["status"],
                    "visibility_revision": v["visibility_revision"],
                }
                for v in _VERSIONS.values()
                if v["status"] in {"revoked", "withdrawn"}
            ]
            if full_resync
            else []
        )
        stop_run_ids = sorted({rid for ev in events for rid in ev.get("affected_run_ids", [])})
        return {
            "cursor": cursor or "0",
            "next_cursor": str(latest_id),
            "full_resync_required": full_resync,
            "events": events,
            "revoked_versions_snapshot": snapshot,
            "stop_run_ids": stop_run_ids,
        }

    @router.post("/desktop/v1/tool-leases/sync")
    def sync_tool_leases(
        payload: dict[str, Any],
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        user = _optional_account(authorization)
        project_id = str(payload.get("project_id") or "")
        run_id = str(payload.get("run_id") or "run-1")
        bindings = list(payload.get("bindings") or [])
        ttl_seconds = max(1, min(int(payload.get("ttl_seconds") or _MAX_LEASE_TTL), _MAX_LEASE_TTL))
        expires_at = (datetime.now(UTC) + timedelta(seconds=ttl_seconds)).isoformat()
        granted = []
        revoked = []
        stop_run_recommended = False
        for b in bindings:
            ext_id = str(b.get("extension_id") or "")
            ver_str = str(b.get("version") or "")
            tl_hash = str(b.get("tool_list_hash") or "")
            ver = _find_version(ext_id, ver_str)
            key = (run_id, ext_id, ver_str)
            existing = _TOOL_LEASES.get(key)
            deny_reason: str | None = None
            if ver is None:
                deny_reason = "extension_version_not_found"
            elif existing and existing["status"] == "revoked":
                deny_reason = existing.get("reason") or "lease_revoked"
            else:
                binding_rec = _INSTALL_BINDINGS.get((user.account_id, project_id, ext_id, ver_str))
                allow_withdrawn = binding_rec is not None and binding_rec.get("status") == "active"
                ok, access_reason = _check_transitive_access(
                    ver, user.account_id, project_id, allow_withdrawn_root=allow_withdrawn
                )
                if not ok:
                    deny_reason = access_reason
                elif ver.get("tool_list_hash") and tl_hash != ver["tool_list_hash"]:
                    deny_reason = "tool_list_hash_mismatch"
            if deny_reason:
                if any(tok in deny_reason for tok in ("revok", "scope", "mismatch", "withdrawn")):
                    stop_run_recommended = True
                _TOOL_LEASES[key] = {"status": "revoked", "reason": deny_reason}
                revoked.append({"extension_id": ext_id, "version": ver_str, "reason": deny_reason})
            else:
                assert ver is not None
                if ver["status"] == "published" and (user.account_id, project_id, ext_id, ver_str) not in _INSTALL_BINDINGS:
                    _INSTALL_BINDINGS[(user.account_id, project_id, ext_id, ver_str)] = {
                        "binding_id": f"bind-{uuid4().hex[:8]}",
                        "extension_id": ext_id,
                        "extension_version_id": ver["extension_version_id"],
                        "version": ver_str,
                        "project_id": project_id,
                        "status": "active",
                        "granted_at": datetime.now(UTC).isoformat(),
                    }
                _TOOL_LEASES[key] = {"status": "active", "expires_at": expires_at}
                granted.append(
                    {
                        "lease_id": f"lease-{uuid4().hex[:8]}",
                        "extension_id": ext_id,
                        "extension_version_id": ver["extension_version_id"],
                        "version": ver_str,
                        "expires_at": expires_at,
                    }
                )
        return {
            "run_id": run_id,
            "ttl_seconds": ttl_seconds,
            "expires_at": expires_at,
            "granted": granted,
            "revoked": revoked,
            "stop_run_recommended": stop_run_recommended,
        }

    @router.get("/admin/v1/market/submissions")
    def admin_list_submissions(
        status: str | None = Query(None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        viewer = _optional_account(authorization)
        items = []
        for s in _SUBMISSIONS.values():
            if status and s["status"] != status:
                continue
            item = {k: v for k, v in s.items() if k != "raw_bytes"}
            manifest = s.get("manifest") or {}
            report = s.get("check_report")
            is_author = s.get("author_account_id") == viewer.account_id
            role_nested = manifest.get("role") if isinstance(manifest.get("role"), dict) else {}
            tpl_nested = (
                manifest.get("workflow_template")
                if isinstance(manifest.get("workflow_template"), dict)
                else {}
            )
            item["manifest_summary"] = {
                "role_id": (
                    str(
                        manifest.get("role_id")
                        or role_nested.get("role_id")
                        or role_nested.get("id")
                        or s.get("extension_id")
                        or ""
                    ).strip()
                    or None
                    if s.get("category") == "role"
                    else None
                ),
                "role_version_id": (
                    str(
                        manifest.get("role_version_id")
                        or role_nested.get("role_version_id")
                        or role_nested.get("version_id")
                        or f"extv-{s.get('extension_id')}-{s.get('version')}"
                    ).strip()
                    if s.get("category") == "role"
                    else None
                ),
                "template_id": (
                    str(
                        manifest.get("template_id")
                        or tpl_nested.get("template_id")
                        or tpl_nested.get("id")
                        or s.get("extension_id")
                        or ""
                    ).strip()
                    or None
                    if s.get("category") == "workflow_template"
                    else None
                ),
                "template_version_id": (
                    str(
                        manifest.get("template_version_id")
                        or tpl_nested.get("template_version_id")
                        or tpl_nested.get("version_id")
                        or f"extv-{s.get('extension_id')}-{s.get('version')}"
                    ).strip()
                    if s.get("category") == "workflow_template"
                    else None
                ),
                "permissions": manifest.get("permissions") or {},
                "compatibility": manifest.get("compatibility") or {},
                "external_dependencies": manifest.get("external_dependencies") or [],
                "is_research_class": bool(manifest.get("is_research_class", False)) if s.get("category") == "role" else False,
                "requires_os_sandbox": bool(manifest.get("requires_os_sandbox", False)) if s.get("category") == "role" else False,
                "allowed_clis": manifest.get("allowed_clis") or [],
                "max_capabilities": manifest.get("max_capabilities") or manifest.get("requested_capabilities") or [],
                "transport": manifest.get("transport"),
                "tools": manifest.get("tools") or [],
                "credential_slots": manifest.get("credential_slots") or [],
                "role_refs": manifest.get("role_refs") or [],
                "capability_grant_note": "批准不授予能力：实际运行能力仍受项目权限、角色上限与 06 §8 双层规则约束" if s.get("category") == "role" else None,
            }
            item["check_summary"] = (
                {
                    "passed": bool(report.get("passed", False)),
                    "findings_count": len(report.get("findings") or []),
                    "alerts_count": len(report.get("alerts") or []),
                    "suspicious_urls_count": len(report.get("suspicious_urls") or []),
                }
                if report
                else None
            )
            item["flagged_for_reviewer"] = bool(report.get("flagged_for_reviewer")) if report else False
            item["can_current_admin_approve"] = not is_author
            item["self_approval_blocked_reason"] = (
                "D11 禁止上传者自批，首版无单管理员自批例外；请由具备 market.review 权限的独立审核员审核"
                if is_author
                else None
            )
            item["independent_reviewer_path"] = (
                "由另一位具备 market.review 权限的管理员账号登录 /admin/ 或审核"
                if is_author
                else None
            )
            items.append(item)
        return {"status_filter": status, "submissions": items}

    @router.get("/admin/v1/market/submissions/{id}/check-reports")
    def admin_check_reports(id: str) -> dict[str, Any]:
        sub = _SUBMISSIONS.get(id)
        if sub is None:
            return {"submission_id": id, "passed": True, "findings": []}
        return sub["check_report"] or {"submission_id": id, "passed": False, "findings": []}

    @router.post("/admin/v1/market/submissions/{id}/decision")
    def admin_submission_decision(
        id: str,
        payload: dict[str, Any] | None = None,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        reviewer = _optional_account(authorization)
        sub = _SUBMISSIONS.get(id)
        if sub is None:
            return {"submission_id": id, "status": "published"}
        body = payload or {}
        decision = str(body.get("decision") or "approved")
        # D11: forbid self-approval when authenticated with same account
        if authorization and sub["author_account_id"] == reviewer.account_id and decision == "approved":
            raise HTTPException(status_code=403, detail="self_approval_forbidden_d11")
        if decision == "approved":
            ext_id = sub["extension_id"]
            ver_id = f"extv-{ext_id}-{sub['version']}"
            _EXTENSIONS[ext_id] = {
                "extension_id": ext_id,
                "category": sub["category"],
                "name": sub["name"],
                "description": sub["description"],
                "author_account_id": sub["author_account_id"],
                "origin": sub["origin"],
                "tags": sub["tags"],
            }
            _VERSIONS[ver_id] = {
                "extension_version_id": ver_id,
                "extension_id": ext_id,
                "category": sub["category"],
                "version": sub["version"],
                "package_hash": sub["content_sha256"],
                "permissions_hash": sub["permissions_hash"],
                "tool_list_hash": sub["tool_list_hash"],
                "dependencies": sub["dependencies"],
                "compatibility": sub["compatibility"],
                "manifest": sub["manifest"],
                "raw_bytes": sub["raw_bytes"],
                "signature": _sign({"extension_id": ext_id, "version": sub["version"], "package_hash": sub["content_sha256"]}),
                "status": "published",
                "visibility_scope": sub["target_scope"],
                "visibility_revision": 1,
                "published_at": datetime.now(UTC).isoformat(),
            }
            sub["status"] = "published"
            return {"submission_id": id, "status": "published", "extension_id": ext_id, "extension_version_id": ver_id}
        sub["status"] = decision
        return {"submission_id": id, "status": decision}

    @router.post("/admin/v1/market/submissions/{id}/publish-retry")
    def admin_publish_retry(id: str) -> dict[str, Any]:
        return {"submission_id": id, "status": "published"}

    @router.post("/admin/v1/market/versions/{id}/withdraw")
    def admin_withdraw_version(id: str) -> dict[str, Any]:
        ver = _VERSIONS.get(id)
        if ver is not None:
            ver["status"] = "withdrawn"
        return {"version_id": id, "status": "withdrawn"}

    @router.post("/admin/v1/market/versions/{id}/revoke")
    def admin_revoke_version(id: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        ver = _VERSIONS.get(id)
        affected_runs = list((payload or {}).get("affected_run_ids") or [])
        if ver is not None:
            ver["status"] = "revoked"
            ev_id = len(_REVOCATION_EVENTS) + 1
            _REVOCATION_EVENTS.append(
                {
                    "event_id": ev_id,
                    "event_type": "version_revoked",
                    "extension_id": ver["extension_id"],
                    "extension_version_id": ver["extension_version_id"],
                    "affected_version_ids": [ver["extension_version_id"]],
                    "affected_scope": ver["visibility_scope"],
                    "affected_run_ids": affected_runs,
                    "reason": str((payload or {}).get("reason") or "security_revocation"),
                    "created_at": datetime.now(UTC).isoformat(),
                }
            )
        return {"version_id": id, "status": "revoked"}

    @router.post("/admin/v1/market/versions/{id}/visibility-changes")
    def admin_create_visibility_change(id: str, payload: dict[str, Any]) -> dict[str, Any]:
        if payload.get("mixed"):
            raise HTTPException(status_code=400, detail="mixed_shrink_and_expand_forbidden")
        ver = _VERSIONS.get(id)
        if ver is not None and payload.get("to_scope") is not None:
            action = str(payload.get("action") or "expand")
            if action == "shrink":
                ver["visibility_scope"] = payload["to_scope"]
                ver["visibility_revision"] += 1
                ev_id = len(_REVOCATION_EVENTS) + 1
                _REVOCATION_EVENTS.append(
                    {
                        "event_id": ev_id,
                        "event_type": "visibility_shrunk",
                        "extension_id": ver["extension_id"],
                        "extension_version_id": ver["extension_version_id"],
                        "affected_version_ids": [ver["extension_version_id"]],
                        "affected_scope": payload["to_scope"],
                        "affected_run_ids": list(payload.get("affected_run_ids") or []),
                        "reason": "visibility_shrunk",
                        "created_at": datetime.now(UTC).isoformat(),
                    }
                )
                return {"version_id": id, "status": "applied_immediately", "visibility_revision": ver["visibility_revision"]}
        return {"version_id": id, "status": "pending_review"}

    @router.get("/admin/v1/market/visibility-changes")
    def admin_list_visibility_changes(status: str | None = Query(None)) -> dict[str, Any]:
        return {"status_filter": status, "visibility_changes": list(_VISIBILITY_CHANGES.values())}

    @router.post("/admin/v1/market/visibility-changes/{id}/decision")
    def admin_visibility_decision(id: str) -> dict[str, Any]:
        return {"visibility_change_id": id, "status": "approved"}

    @router.get("/admin/v1/market/versions")
    def admin_list_versions(
        category: str | None = Query(None),
        status: str | None = Query(None),
        q: str | None = Query(None),
    ) -> dict[str, Any]:
        ql = q.strip().lower() if q else ""
        items = []
        for v in _VERSIONS.values():
            if category and v["category"] != category.lower():
                continue
            if status and v["status"] != status:
                continue
            ext = _EXTENSIONS.get(v["extension_id"], {})
            name = ext.get("name", v["extension_id"])
            desc = ext.get("description", "")
            if ql and ql not in f"{v['extension_id']} {v['extension_version_id']} {name} {desc} {v['version']}".lower():
                continue
            manifest = v.get("manifest") or {}
            items.append(
                {
                    "extension_version_id": v["extension_version_id"],
                    "extension_id": v["extension_id"],
                    "category": v["category"],
                    "name": name,
                    "description": desc,
                    "origin": ext.get("origin", "user_submitted"),
                    "author_account_id": ext.get("author_account_id"),
                    "license_spdx": manifest.get("license_spdx", "Apache-2.0"),
                    "version": v["version"],
                    "package_hash": v["package_hash"],
                    "permissions_hash": v["permissions_hash"],
                    "tool_list_hash": v.get("tool_list_hash"),
                    "dependencies": v.get("dependencies", []),
                    "compatibility": v.get("compatibility", {}),
                    "manifest_summary": {
                        "role_id": (
                            str(manifest.get("role_id") or v["extension_id"]).strip()
                            if v["category"] == "role"
                            else None
                        ),
                        "role_version_id": (
                            str(manifest.get("role_version_id") or v["extension_version_id"]).strip()
                            if v["category"] == "role"
                            else None
                        ),
                        "template_id": (
                            str(manifest.get("template_id") or v["extension_id"]).strip()
                            if v["category"] == "workflow_template"
                            else None
                        ),
                        "template_version_id": (
                            str(manifest.get("template_version_id") or v["extension_version_id"]).strip()
                            if v["category"] == "workflow_template"
                            else None
                        ),
                        "permissions": manifest.get("permissions") or {},
                        "compatibility": v.get("compatibility") or {},
                        "external_dependencies": manifest.get("external_dependencies") or [],
                        "is_research_class": bool(manifest.get("is_research_class", False)) if v["category"] == "role" else False,
                        "requires_os_sandbox": bool(manifest.get("requires_os_sandbox", False)) if v["category"] == "role" else False,
                        "allowed_clis": manifest.get("allowed_clis") or [],
                        "max_capabilities": manifest.get("max_capabilities") or manifest.get("requested_capabilities") or [],
                        "transport": manifest.get("transport"),
                        "tools": manifest.get("tools") or [],
                        "credential_slots": manifest.get("credential_slots") or [],
                        "role_refs": manifest.get("role_refs") or [],
                        "capability_grant_note": None,
                    },
                    "visibility_scope": v["visibility_scope"],
                    "visibility_revision": v["visibility_revision"],
                    "status": v["status"],
                    "status_reason": v.get("status_reason"),
                    "pending_withdrawal_requests_count": sum(
                        1 for wr in _WITHDRAWAL_REQUESTS if wr["extension_version_id"] == v["extension_version_id"] and wr["status"] == "pending"
                    ),
                    "published_at": v.get("published_at"),
                }
            )
        return {"versions": items}

    @router.get("/admin/v1/market/withdrawal-requests")
    def admin_list_withdrawal_requests(status: str | None = Query(None)) -> dict[str, Any]:
        items = [r for r in _WITHDRAWAL_REQUESTS if not status or r["status"] == status]
        return {"withdrawal_requests": items}

    @router.get("/admin/v1/market/decisions")
    def admin_list_decisions(limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
        return {"decisions": _DECISIONS[:limit]}
