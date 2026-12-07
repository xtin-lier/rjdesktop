"""Stateful knowledge search, graph query, and 30-day snippet quota ledger for cloud-mock."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException

from app.oidc import MockAccount

SINGLE_MAX_LINES = 80
SINGLE_MAX_BYTES = 8 * 1024
RUN_MAX_LINES = 400
RUN_MAX_BYTES = 40 * 1024
DAILY_MAX_LINES = 2000
DAILY_MAX_BYTES = 200 * 1024
ROLLING_30D_MAX_PERCENT = 20

_ALLOWED_GRAPH_TEMPLATES = {
    "table_relations",
    "module_dependencies",
    "api_endpoints",
    "all_relations",
}


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _today_key() -> str:
    return _now_utc().strftime("%Y-%m-%d")


def _initial_snapshots() -> dict[str, dict[str, Any]]:
    return {
        "proj-demo-1": {
            "project_id": "proj-demo-1",
            "knowledge_snapshot_id": "ks-proj-demo-1-a1c9e2f",
            "index_status": "ready",
            "stale_reason": None,
            "commit": "a1c9e2f",
            "parser_version": "rj-parser-2.1.0",
            "indexed_at": "2026-12-03T08:00:00Z",
            "coverage_note": "Java/SQL/XML 解析覆盖 94.2%，失败率 1.1%（2 个动态代理类）",
            "evidence_items": [
                {
                    "evidence_id": "ev-doc-1",
                    "project_id": "proj-demo-1",
                    "knowledge_snapshot_id": "ks-proj-demo-1-a1c9e2f",
                    "evidence_type": "document",
                    "title": "供应链结算规范 v3.2 · 第 4 章 对账容差",
                    "source": "WeKnora · 结算制度库",
                    "governance_summary": "容差内（±0.5%）差异允许系统自动通过，超出部分进入人工复核；月结锁定期间暂停自动改账。",
                    "repo": None,
                    "commit": None,
                    "file_path": "docs/settlement-spec-v3.2.md",
                    "canonical_file_path": "docs/settlement-spec-v3.2.md",
                    "content_fingerprint": "fp-doc-1",
                    "line_start": None,
                    "line_end": None,
                    "total_lines": None,
                    "parser_version": "weknora-2.4",
                    "indexed_at": "2026-12-03T08:00:00Z",
                    "requires_snippet_capability": False,
                    "snippet_content": None,
                },
                {
                    "evidence_id": "ev-code-1",
                    "project_id": "proj-demo-1",
                    "knowledge_snapshot_id": "ks-proj-demo-1-a1c9e2f",
                    "evidence_type": "code_profile",
                    "title": "recon-service · DiffController",
                    "source": "云端图谱 · commit a1c9e2f",
                    "governance_summary": "对外提供 /recon/diff 与 /recon/confirm 两个 REST 接口；先通过 LockService 获取账单锁，再调用 ReasonRules 分类差异原因码并持久化。",
                    "repo": "rj/demo",
                    "commit": "a1c9e2f",
                    "file_path": "src/recon/DiffController.java",
                    "canonical_file_path": "src/recon/DiffController.java",
                    "content_fingerprint": "fp-diffctrl-v1",
                    "line_start": 10,
                    "line_end": 17,
                    "total_lines": 100,
                    "parser_version": "rj-parser-2.1.0",
                    "indexed_at": "2026-12-03T08:00:00Z",
                    "requires_snippet_capability": True,
                    "snippet_content": '@PostMapping("/recon/diff")\npublic DiffResult diff(@RequestBody DiffReq req) {\n    var lock = lockService.tryAcquire(req.billId());\n    if (!lock.ok()) return DiffResult.locked();\n    var code = reasonRules.classify(req);\n    return repo.saveDiff(req, code);\n}\n// end of diff endpoint',
                },
                {
                    "evidence_id": "ev-code-1b",
                    "project_id": "proj-demo-1",
                    "knowledge_snapshot_id": "ks-proj-demo-1-a1c9e2f",
                    "evidence_type": "code_profile",
                    "title": "recon-service · DiffController (confirm 相邻段)",
                    "source": "云端图谱 · commit a1c9e2f",
                    "governance_summary": "DiffController.confirm 方法摘要：校验复核状态后释放锁并记录审计流水。",
                    "repo": "rj/demo",
                    "commit": "a1c9e2f",
                    "file_path": "src/recon/DiffController.java",
                    "canonical_file_path": "src/recon/DiffController.java",
                    "content_fingerprint": "fp-diffctrl-v1",
                    "line_start": 18,
                    "line_end": 25,
                    "total_lines": 100,
                    "parser_version": "rj-parser-2.1.0",
                    "indexed_at": "2026-12-03T08:00:00Z",
                    "requires_snippet_capability": True,
                    "snippet_content": '@PostMapping("/recon/confirm")\npublic ConfirmResult confirm(@RequestBody ConfirmReq req) {\n    var bill = repo.findBill(req.billId());\n    if (bill.isLocked()) return ConfirmResult.busy();\n    auditLog.record(req.actor(), bill.id());\n    return ConfirmResult.ok(bill.id());\n}\n// end of confirm endpoint',
                },
                {
                    "evidence_id": "ev-code-1c",
                    "project_id": "proj-demo-1",
                    "knowledge_snapshot_id": "ks-proj-demo-1-a1c9e2f",
                    "evidence_type": "code_profile",
                    "title": "recon-service · DiffController (重叠窗口段)",
                    "source": "云端图谱 · commit a1c9e2f",
                    "governance_summary": "DiffController 参数校验与分类调用重叠区域摘要。",
                    "repo": "rj/demo",
                    "commit": "a1c9e2f",
                    "file_path": "src/recon/DiffController.java",
                    "canonical_file_path": "src/recon/DiffController.java",
                    "content_fingerprint": "fp-diffctrl-v1",
                    "line_start": 14,
                    "line_end": 21,
                    "total_lines": 100,
                    "parser_version": "rj-parser-2.1.0",
                    "indexed_at": "2026-12-03T08:00:00Z",
                    "requires_snippet_capability": True,
                    "snippet_content": '    var code = reasonRules.classify(req);\n    return repo.saveDiff(req, code);\n}\n// end of diff endpoint\n@PostMapping("/recon/confirm")\npublic ConfirmResult confirm(@RequestBody ConfirmReq req) {\n    var bill = repo.findBill(req.billId());\n    if (bill.isLocked()) return ConfirmResult.busy();',
                },
                {
                    "evidence_id": "ev-code-1d",
                    "project_id": "proj-demo-1",
                    "knowledge_snapshot_id": "ks-proj-demo-1-a1c9e2f",
                    "evidence_type": "code_profile",
                    "title": "recon-service · DiffController (容差阈值计算)",
                    "source": "云端图谱 · commit a1c9e2f",
                    "governance_summary": "DiffController 内对账容差阈值与月结状态判断辅助逻辑摘要。",
                    "repo": "rj/demo",
                    "commit": "a1c9e2f",
                    "file_path": "src/recon/DiffController.java",
                    "canonical_file_path": "src/recon/DiffController.java",
                    "content_fingerprint": "fp-diffctrl-v1",
                    "line_start": 40,
                    "line_end": 49,
                    "total_lines": 100,
                    "parser_version": "rj-parser-2.1.0",
                    "indexed_at": "2026-12-03T08:00:00Z",
                    "requires_snippet_capability": True,
                    "snippet_content": "\n".join(
                        [f"    // tolerance check line {i}" for i in range(40, 50)]
                    ),
                },
                {
                    "evidence_id": "ev-code-1e",
                    "project_id": "proj-demo-1",
                    "knowledge_snapshot_id": "ks-proj-demo-1-a1c9e2f",
                    "evidence_type": "code_profile",
                    "title": "recon-service · DiffController (尾部批处理映射)",
                    "source": "云端图谱 · commit a1c9e2f",
                    "governance_summary": "DiffController 尾部批处理回调与指标统计摘要。",
                    "repo": "rj/demo",
                    "commit": "a1c9e2f",
                    "file_path": "src/recon/DiffController.java",
                    "canonical_file_path": "src/recon/DiffController.java",
                    "content_fingerprint": "fp-diffctrl-v1",
                    "line_start": 70,
                    "line_end": 79,
                    "total_lines": 100,
                    "parser_version": "rj-parser-2.1.0",
                    "indexed_at": "2026-12-03T08:00:00Z",
                    "requires_snippet_capability": True,
                    "snippet_content": "\n".join(
                        [f"    // batch metrics line {i}" for i in range(70, 80)]
                    ),
                },
                {
                    "evidence_id": "ev-code-tiny",
                    "project_id": "proj-demo-1",
                    "knowledge_snapshot_id": "ks-proj-demo-1-a1c9e2f",
                    "evidence_type": "code_profile",
                    "title": "recon-service · TinyHelper (4 行小文件)",
                    "source": "云端图谱 · commit a1c9e2f",
                    "governance_summary": "极小工具类（仅 4 行），只提供常量定义摘要，按 20% 覆盖上限仅返回摘要。",
                    "repo": "rj/demo",
                    "commit": "a1c9e2f",
                    "file_path": "src/recon/TinyHelper.java",
                    "canonical_file_path": "src/recon/TinyHelper.java",
                    "content_fingerprint": "fp-tiny-v1",
                    "line_start": 1,
                    "line_end": 2,
                    "total_lines": 4,
                    "parser_version": "rj-parser-2.1.0",
                    "indexed_at": "2026-12-03T08:00:00Z",
                    "requires_snippet_capability": True,
                    "snippet_content": "public final class TinyHelper {\n    public static final int MAX_RETRY = 3;",
                },
                {
                    "evidence_id": "ev-code-large",
                    "project_id": "proj-demo-1",
                    "knowledge_snapshot_id": "ks-proj-demo-1-a1c9e2f",
                    "evidence_type": "code_profile",
                    "title": "recon-service · BatchSettler (超 80 行片段测试)",
                    "source": "云端图谱 · commit a1c9e2f",
                    "governance_summary": "大批量结算任务协调器摘要（测试单次 80 行限制）。",
                    "repo": "rj/demo",
                    "commit": "a1c9e2f",
                    "file_path": "src/recon/BatchSettler.java",
                    "canonical_file_path": "src/recon/BatchSettler.java",
                    "content_fingerprint": "fp-batch-v1",
                    "line_start": 1,
                    "line_end": 85,
                    "total_lines": 1000,
                    "parser_version": "rj-parser-2.1.0",
                    "indexed_at": "2026-12-03T08:00:00Z",
                    "requires_snippet_capability": True,
                    "snippet_content": "\n".join([f"// batch line {i}" for i in range(1, 86)]),
                },
                {
                    "evidence_id": "ev-code-bigbytes",
                    "project_id": "proj-demo-1",
                    "knowledge_snapshot_id": "ks-proj-demo-1-a1c9e2f",
                    "evidence_type": "code_profile",
                    "title": "recon-service · PayloadHolder (超 8KiB 片段测试)",
                    "source": "云端图谱 · commit a1c9e2f",
                    "governance_summary": "大载荷序列化配置摘要（测试单次 8 KiB 字节上限）。",
                    "repo": "rj/demo",
                    "commit": "a1c9e2f",
                    "file_path": "src/recon/PayloadHolder.java",
                    "canonical_file_path": "src/recon/PayloadHolder.java",
                    "content_fingerprint": "fp-payload-v1",
                    "line_start": 1,
                    "line_end": 10,
                    "total_lines": 1000,
                    "parser_version": "rj-parser-2.1.0",
                    "indexed_at": "2026-12-03T08:00:00Z",
                    "requires_snippet_capability": True,
                    "snippet_content": "\n".join(["x" * 950 for _ in range(10)]),
                },
                {
                    "evidence_id": "ev-table-1",
                    "project_id": "proj-demo-1",
                    "knowledge_snapshot_id": "ks-proj-demo-1-a1c9e2f",
                    "evidence_type": "table_schema",
                    "title": "recon_bill（对账单表结构）",
                    "source": "migration V27__recon.sql",
                    "governance_summary": "主键 id；外键 po_id -> purchase_order.id（DDL 外键约束）；字段 grn_id 仅存在 ORM 映射至 grn_record，无数据库外键约束。",
                    "repo": "rj/demo",
                    "commit": "a1c9e2f",
                    "file_path": "migrations/V27__recon.sql",
                    "canonical_file_path": "migrations/V27__recon.sql",
                    "content_fingerprint": "fp-v27-v1",
                    "line_start": 1,
                    "line_end": 10,
                    "total_lines": 120,
                    "parser_version": "sql-ddl-2.0",
                    "indexed_at": "2026-12-03T08:00:00Z",
                    "requires_snippet_capability": True,
                    "snippet_content": "CREATE TABLE recon_bill (\n    id BIGINT PRIMARY KEY,\n    po_id BIGINT NOT NULL,\n    grn_id BIGINT,\n    vendor_code VARCHAR(64),\n    diff_amount DECIMAL(18, 2) NOT NULL,\n    status VARCHAR(32) NOT NULL,\n    CONSTRAINT fk_recon_po FOREIGN KEY (po_id) REFERENCES purchase_order(id)\n);\n-- indexed in V27",
                },
                {
                    "evidence_id": "ev-join-1",
                    "project_id": "proj-demo-1",
                    "knowledge_snapshot_id": "ks-proj-demo-1-a1c9e2f",
                    "evidence_type": "inferred_join",
                    "title": "recon_bill.vendor_code ≈ vendor.code（推测关联）",
                    "source": "SQL 读写关系推断 · commit a1c9e2f",
                    "governance_summary": "两字段在 3 处业务查询 JOIN 中同时出现，推测为关联关系；注意：这不是数据库 DDL 外键约束，使用前需人工或源码核实。",
                    "repo": "rj/demo",
                    "commit": "a1c9e2f",
                    "file_path": "src/recon/ReconQueryMapper.xml",
                    "canonical_file_path": "src/recon/ReconQueryMapper.xml",
                    "content_fingerprint": "fp-mapper-v1",
                    "line_start": None,
                    "line_end": None,
                    "total_lines": 80,
                    "parser_version": "sql-join-infer-1.2",
                    "indexed_at": "2026-12-03T08:00:00Z",
                    "requires_snippet_capability": False,
                    "snippet_content": None,
                },
            ],
        },
        "proj-design-2": {
            "project_id": "proj-design-2",
            "knowledge_snapshot_id": "ks-proj-design-2-77a0e3c",
            "index_status": "stale",
            "stale_reason": "最新索引构建失败，已自动保留上一完整快照 ks-proj-design-2-77a0e3c（不混合多 commit）",
            "commit": "77a0e3c",
            "parser_version": "rj-parser-2.1.0",
            "indexed_at": "2026-12-02T19:30:00Z",
            "coverage_note": "无源码仓库项目 · 仅文档与设计画像可用（覆盖 100%）",
            "evidence_items": [
                {
                    "evidence_id": "ev-design-doc-1",
                    "project_id": "proj-design-2",
                    "knowledge_snapshot_id": "ks-proj-design-2-77a0e3c",
                    "evidence_type": "document",
                    "title": "客服知识中台需求基线 v1.4",
                    "source": "WeKnora · 产品文档库",
                    "governance_summary": "定义工单分类、SLA 升级阈值及只读知识摘要输出规范，不依赖本地源码仓库。",
                    "repo": None,
                    "commit": None,
                    "file_path": "docs/cs-hub-baseline.md",
                    "canonical_file_path": "docs/cs-hub-baseline.md",
                    "content_fingerprint": "fp-cs-doc-1",
                    "line_start": None,
                    "line_end": None,
                    "total_lines": None,
                    "parser_version": "weknora-2.4",
                    "indexed_at": "2026-12-02T19:30:00Z",
                    "requires_snippet_capability": False,
                    "snippet_content": None,
                },
                {
                    "evidence_id": "ev-design-table-1",
                    "project_id": "proj-design-2",
                    "knowledge_snapshot_id": "ks-proj-design-2-77a0e3c",
                    "evidence_type": "table_schema",
                    "title": "ticket_sla_rule（工单 SLA 规则表）",
                    "source": "云端表结构画像 · commit 77a0e3c",
                    "governance_summary": "包含 rule_id 主键、category_id（DDL 外键）与 escalation_target（仅 ORM 映射，无数据库约束）。",
                    "repo": "rj/cs-hub",
                    "commit": "77a0e3c",
                    "file_path": "migrations/V04__sla.sql",
                    "canonical_file_path": "migrations/V04__sla.sql",
                    "content_fingerprint": "fp-sla-v1",
                    "line_start": 1,
                    "line_end": 8,
                    "total_lines": 60,
                    "parser_version": "sql-ddl-2.0",
                    "indexed_at": "2026-12-02T19:30:00Z",
                    "requires_snippet_capability": True,
                    "snippet_content": "CREATE TABLE ticket_sla_rule (rule_id BIGINT PRIMARY KEY);",
                },
            ],
        },
        "proj-other-9": {
            "project_id": "proj-other-9",
            "knowledge_snapshot_id": "ks-proj-other-9-99f0011",
            "index_status": "ready",
            "stale_reason": None,
            "commit": "99f0011",
            "parser_version": "rj-parser-2.1.0",
            "indexed_at": "2026-12-03T07:00:00Z",
            "coverage_note": "隔离项目测试知识库",
            "evidence_items": [
                {
                    "evidence_id": "ev-other-1",
                    "project_id": "proj-other-9",
                    "knowledge_snapshot_id": "ks-proj-other-9-99f0011",
                    "evidence_type": "document",
                    "title": "其他账号隔离项目机密设计",
                    "source": "WeKnora",
                    "governance_summary": "仅供 acc-demo-2 访问的隔离项目摘要。",
                    "repo": None,
                    "commit": None,
                    "file_path": "docs/other.md",
                    "canonical_file_path": "docs/other.md",
                    "content_fingerprint": "fp-other-1",
                    "line_start": None,
                    "line_end": None,
                    "total_lines": None,
                    "parser_version": "weknora-2.4",
                    "indexed_at": "2026-12-03T07:00:00Z",
                    "requires_snippet_capability": False,
                    "snippet_content": None,
                }
            ],
        },
    }


def _graph_for_project(project_id: str, snapshot_id: str, commit: str | None) -> tuple[list[dict], list[dict]]:
    if project_id == "proj-demo-1":
        nodes = [
            {
                "node_id": "tbl:recon_bill",
                "label": "recon_bill",
                "subtitle": "对账单（表结构）",
                "kind": "table",
                "evidence_id": "ev-table-1",
                "knowledge_snapshot_id": snapshot_id,
                "commit": commit,
            },
            {
                "node_id": "tbl:purchase_order",
                "label": "purchase_order",
                "subtitle": "采购订单（表结构）",
                "kind": "table",
                "evidence_id": "ev-table-1",
                "knowledge_snapshot_id": snapshot_id,
                "commit": commit,
            },
            {
                "node_id": "tbl:grn_record",
                "label": "grn_record",
                "subtitle": "入库记录（表结构）",
                "kind": "table",
                "evidence_id": "ev-table-1",
                "knowledge_snapshot_id": snapshot_id,
                "commit": commit,
            },
            {
                "node_id": "tbl:vendor",
                "label": "vendor",
                "subtitle": "供应商（表结构）",
                "kind": "table",
                "evidence_id": "ev-join-1",
                "knowledge_snapshot_id": snapshot_id,
                "commit": commit,
            },
            {
                "node_id": "mod:recon-service",
                "label": "recon-service",
                "subtitle": "对账服务 · DiffController",
                "kind": "module",
                "evidence_id": "ev-code-1",
                "knowledge_snapshot_id": snapshot_id,
                "commit": commit,
            },
            {
                "node_id": "mod:settlement-core",
                "label": "settlement-core",
                "subtitle": "结算核心 · LockService",
                "kind": "module",
                "evidence_id": "ev-code-1",
                "knowledge_snapshot_id": snapshot_id,
                "commit": commit,
            },
            {
                "node_id": "api:post-recon-diff",
                "label": "POST /recon/diff",
                "subtitle": "差异计算接口",
                "kind": "api",
                "evidence_id": "ev-code-1",
                "knowledge_snapshot_id": snapshot_id,
                "commit": commit,
            },
        ]
        edges = [
            {
                "edge_id": "edge-fk-po",
                "from_id": "tbl:recon_bill",
                "to_id": "tbl:purchase_order",
                "label": "po_id · DDL 外键",
                "relation_kind": "ddl_fk",
                "is_verified_constraint": True,
                "evidence_id": "ev-table-1",
                "commit": commit,
                "disclaimer": None,
            },
            {
                "edge_id": "edge-orm-grn",
                "from_id": "tbl:recon_bill",
                "to_id": "tbl:grn_record",
                "label": "grn_id · ORM 映射",
                "relation_kind": "orm_mapping",
                "is_verified_constraint": False,
                "evidence_id": "ev-table-1",
                "commit": commit,
                "disclaimer": "仅 ORM 映射，无数据库外键约束",
            },
            {
                "edge_id": "edge-infer-vendor",
                "from_id": "tbl:recon_bill",
                "to_id": "tbl:vendor",
                "label": "vendor_code · 推测关联",
                "relation_kind": "inferred_join",
                "is_verified_constraint": False,
                "evidence_id": "ev-join-1",
                "commit": commit,
                "disclaimer": "由 SQL JOIN 推测，并非真实数据库约束，使用前需核实",
            },
            {
                "edge_id": "edge-mod-lock",
                "from_id": "mod:recon-service",
                "to_id": "mod:settlement-core",
                "label": "依赖 LockService",
                "relation_kind": "module_dep",
                "is_verified_constraint": False,
                "evidence_id": "ev-code-1",
                "commit": commit,
                "disclaimer": None,
            },
            {
                "edge_id": "edge-api-diff",
                "from_id": "api:post-recon-diff",
                "to_id": "mod:recon-service",
                "label": "DiffController.diff",
                "relation_kind": "code_call",
                "is_verified_constraint": False,
                "evidence_id": "ev-code-1",
                "commit": commit,
                "disclaimer": None,
            },
        ]
        return nodes, edges

    if project_id == "proj-design-2":
        nodes = [
            {
                "node_id": "tbl:ticket_sla_rule",
                "label": "ticket_sla_rule",
                "subtitle": "工单 SLA 规则",
                "kind": "table",
                "evidence_id": "ev-design-table-1",
                "knowledge_snapshot_id": snapshot_id,
                "commit": commit,
            },
            {
                "node_id": "tbl:ticket_category",
                "label": "ticket_category",
                "subtitle": "工单分类",
                "kind": "table",
                "evidence_id": "ev-design-table-1",
                "knowledge_snapshot_id": snapshot_id,
                "commit": commit,
            },
        ]
        edges = [
            {
                "edge_id": "edge-sla-cat",
                "from_id": "tbl:ticket_sla_rule",
                "to_id": "tbl:ticket_category",
                "label": "category_id · DDL 外键",
                "relation_kind": "ddl_fk",
                "is_verified_constraint": True,
                "evidence_id": "ev-design-table-1",
                "commit": commit,
                "disclaimer": None,
            }
        ]
        return nodes, edges

    return [], []


class KnowledgeMockStore:
    """In-memory mock knowledge service enforcing ACL, snapshots, and 30-day snippet ledger."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.snapshots: dict[str, dict[str, Any]] = _initial_snapshots()
        # (account_id, project_id) -> revoked capability set
        self.revoked_caps: dict[tuple[str, str], set[str]] = {}
        # (account_id, project_id) -> suspension reason if anomaly detected
        self.suspended_accounts: dict[tuple[str, str], str] = {}
        # (account_id, project_id, run_id) -> {"ranges": set[(ev_id, canonical_path, s, e)], "lines": int, "bytes": int}
        self.run_usage: dict[tuple[str, str, str], dict[str, Any]] = {}
        # (account_id, project_id, date_key) -> {"lines": int, "bytes": int}
        self.daily_usage: dict[tuple[str, str, str], dict[str, int]] = {}
        # (account_id, project_id, repo, canonical_path) -> {"fingerprint": str, "aliases": set[str], "entries": list[dict]}
        self.file_ledger_30d: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        # (project_id, old_path) -> canonical_path
        self.path_aliases: dict[tuple[str, str], str] = {}
        # (project_id, fingerprint) -> canonical_path
        self.fingerprint_paths: dict[tuple[str, str], str] = {}

    def _effective_caps(self, account: MockAccount, project: dict[str, Any]) -> set[str]:
        # Account capabilities intersected with project capabilities, minus revoked caps.
        proj_caps = set(project.get("capabilities", []))
        acc_caps = set(account.capabilities)
        if "knowledge.search" in proj_caps:
            proj_caps.add("knowledge.read")
        if "knowledge.search" in acc_caps:
            acc_caps.add("knowledge.read")
        effective = acc_caps & proj_caps
        revoked = self.revoked_caps.get((account.account_id, project["project_id"]), set())
        return effective - revoked

    def _require_project_access(
        self,
        account: MockAccount,
        project: dict[str, Any] | None,
        project_id: str,
    ) -> set[str]:
        if project is None:
            raise HTTPException(status_code=403, detail=f"project_access_denied: {project_id}")
        caps = self._effective_caps(account, project)
        if "knowledge.read" not in caps and "knowledge.search" not in caps:
            raise HTTPException(
                status_code=403,
                detail=f"knowledge_acl_denied: account {account.account_id} lacks knowledge.read on {project_id}",
            )
        return caps

    def _get_snapshot(self, project_id: str, requested_snapshot_id: str | None) -> dict[str, Any]:
        snap = self.snapshots.get(project_id)
        if snap is None:
            return {
                "project_id": project_id,
                "knowledge_snapshot_id": f"ks-{project_id}-missing",
                "index_status": "missing",
                "stale_reason": "尚未完成首次索引",
                "commit": None,
                "parser_version": "rj-parser-2.1.0",
                "indexed_at": _now_utc().isoformat(),
                "coverage_note": "无可用索引",
                "evidence_items": [],
            }
        if requested_snapshot_id and requested_snapshot_id != snap["knowledge_snapshot_id"]:
            # If pinned snapshot matches an archived snapshot or is unknown, reject mixing commits.
            if snap.get("previous_snapshot_id") == requested_snapshot_id:
                return snap
            raise HTTPException(
                status_code=409,
                detail=(
                    f"knowledge_snapshot_mismatch: pinned={requested_snapshot_id}, "
                    f"active={snap['knowledge_snapshot_id']} (never mix multiple commits)"
                ),
            )
        return snap

    def _quota_snapshot(self, account_id: str, project_id: str, run_id: str | None) -> dict[str, Any]:
        today = _today_key()
        d_rec = self.daily_usage.get((account_id, project_id, today), {"lines": 0, "bytes": 0})
        r_rec = (
            self.run_usage.get((account_id, project_id, run_id), {"lines": 0, "bytes": 0})
            if run_id
            else {"lines": 0, "bytes": 0}
        )
        cutoff = _now_utc() - timedelta(days=30)
        file_ledgers = []
        snap = self.snapshots.get(project_id, {})
        items = snap.get("evidence_items", [])
        total_lines_by_path = {
            it["canonical_file_path"]: it.get("total_lines") or 0
            for it in items
            if it.get("canonical_file_path")
        }
        for (acc, pid, repo, cpath), rec in self.file_ledger_30d.items():
            if acc != account_id or pid != project_id:
                continue
            valid_entries = [e for e in rec["entries"] if e["ts"] >= cutoff]
            covered: set[int] = set()
            for e in valid_entries:
                covered.update(range(e["start"], e["end"] + 1))
            tot = rec.get("total_lines") or total_lines_by_path.get(cpath) or 0
            pct = int((len(covered) * 100) / tot) if tot > 0 else 0
            file_ledgers.append(
                {
                    "repo": repo,
                    "canonical_file_path": cpath,
                    "content_fingerprint": rec["fingerprint"],
                    "covered_lines": len(covered),
                    "total_lines": tot,
                    "coverage_percent": pct,
                    "inherited_from_path": rec.get("inherited_from_path"),
                    "suspended": (acc, pid) in self.suspended_accounts,
                }
            )
        remaining_daily = max(0, DAILY_MAX_LINES - d_rec["lines"])
        return {
            "single_max_lines": SINGLE_MAX_LINES,
            "single_max_bytes": SINGLE_MAX_BYTES,
            "run_max_lines": RUN_MAX_LINES,
            "run_max_bytes": RUN_MAX_BYTES,
            "daily_max_lines": DAILY_MAX_LINES,
            "daily_max_bytes": DAILY_MAX_BYTES,
            "rolling_30d_max_percent": ROLLING_30D_MAX_PERCENT,
            "run_used_lines": r_rec["lines"],
            "run_used_bytes": r_rec["bytes"],
            "daily_used_lines": d_rec["lines"],
            "daily_used_bytes": d_rec["bytes"],
            "remaining_quota": remaining_daily,
            "suspended_reason": self.suspended_accounts.get((account_id, project_id)),
            "file_ledgers": file_ledgers,
        }

    def search(
        self,
        account: MockAccount,
        project: dict[str, Any] | None,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        project_id = str(payload.get("project_id", ""))
        self._require_project_access(account, project, project_id)

        snap = self._get_snapshot(project_id, payload.get("knowledge_snapshot_id"))
        query = str(payload.get("query", "")).strip().lower()
        evidence_types = set(payload.get("evidence_types") or [])
        limit = max(1, min(int(payload.get("limit", 10)), 50))

        hits = []
        for item in snap.get("evidence_items", []):
            if evidence_types and item["evidence_type"] not in evidence_types:
                continue
            haystack = " ".join(
                [
                    item["title"],
                    item["source"],
                    item["governance_summary"],
                    item.get("file_path") or "",
                    item["evidence_type"],
                ]
            ).lower()
            if query and query not in haystack:
                continue
            # 01 §7 & A03/A12: search MUST NEVER expose raw source code, method bodies, or SQL text!
            sanitized = {
                k: v
                for k, v in item.items()
                if k != "snippet_content"
            }
            hits.append(sanitized)
            if len(hits) >= limit:
                break

        return {
            "snapshot": {
                "project_id": snap["project_id"],
                "knowledge_snapshot_id": snap["knowledge_snapshot_id"],
                "index_status": snap["index_status"],
                "stale_reason": snap["stale_reason"],
                "commit": snap["commit"],
                "parser_version": snap["parser_version"],
                "indexed_at": snap["indexed_at"],
                "coverage_note": snap["coverage_note"],
            },
            "hits": hits,
            "quota_summary": self._quota_snapshot(account.account_id, project_id, payload.get("run_id")),
        }

    def graph_query(
        self,
        account: MockAccount,
        project: dict[str, Any] | None,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        project_id = str(payload.get("project_id", ""))
        self._require_project_access(account, project, project_id)

        template_id = str(payload.get("template_id", "")).strip()
        if template_id not in _ALLOWED_GRAPH_TEMPLATES:
            raise HTTPException(
                status_code=400,
                detail=f"unsupported_graph_template: {template_id} (only predefined templates allowed)",
            )
        snap = self._get_snapshot(project_id, payload.get("knowledge_snapshot_id"))
        max_rows = max(1, min(int(payload.get("max_rows", 50)), 200))
        all_nodes, all_edges = _graph_for_project(
            project_id, snap["knowledge_snapshot_id"], snap["commit"]
        )

        if template_id == "table_relations":
            edges = [
                e for e in all_edges if e["relation_kind"] in {"ddl_fk", "orm_mapping", "inferred_join"}
            ]
        elif template_id == "module_dependencies":
            edges = [e for e in all_edges if e["relation_kind"] == "module_dep"]
        elif template_id == "api_endpoints":
            edges = [e for e in all_edges if e["relation_kind"] == "code_call"]
        else:
            edges = list(all_edges)

        edges = edges[:max_rows]
        referenced_ids = {e["from_id"] for e in edges} | {e["to_id"] for e in edges}
        nodes = [n for n in all_nodes if n["node_id"] in referenced_ids] if edges else all_nodes[:max_rows]

        return {
            "snapshot": {
                "project_id": snap["project_id"],
                "knowledge_snapshot_id": snap["knowledge_snapshot_id"],
                "index_status": snap["index_status"],
                "stale_reason": snap["stale_reason"],
                "commit": snap["commit"],
                "parser_version": snap["parser_version"],
                "indexed_at": snap["indexed_at"],
                "coverage_note": snap["coverage_note"],
            },
            "template_id": template_id,
            "nodes": nodes,
            "edges": edges,
        }

    def fetch_snippet(
        self,
        account: MockAccount,
        project: dict[str, Any] | None,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        project_id = str(payload.get("project_id", ""))
        caps = self._require_project_access(account, project, project_id)
        if "knowledge.source_snippet.read" not in caps:
            raise HTTPException(
                status_code=403,
                detail="knowledge_source_snippet_forbidden: caller lacks knowledge.source_snippet.read (403)",
            )

        acc_proj = (account.account_id, project_id)
        if acc_proj in self.suspended_accounts:
            raise HTTPException(
                status_code=403,
                detail=f"snippet_access_suspended: {self.suspended_accounts[acc_proj]}",
            )

        purpose = str(payload.get("purpose", "")).strip()
        if not purpose:
            raise HTTPException(status_code=400, detail="missing_purpose: snippet request must bind a purpose")

        snap = self._get_snapshot(project_id, payload.get("knowledge_snapshot_id"))
        evidence_id = str(payload.get("evidence_id", ""))
        item = next(
            (it for it in snap.get("evidence_items", []) if it["evidence_id"] == evidence_id),
            None,
        )
        if item is None:
            raise HTTPException(status_code=404, detail=f"evidence_not_found: {evidence_id}")

        content = item.get("snippet_content")
        if not content or item.get("line_start") is None or item.get("line_end") is None:
            raise HTTPException(
                status_code=400,
                detail=f"evidence_has_no_source_snippet: {evidence_id} only has governance summary",
            )

        if item.get("unassociable_rewrite"):
            raise HTTPException(
                status_code=403,
                detail="unassociable_file_change_conservative_reject: file changed without mappable lineage",
            )

        line_start = int(item["line_start"])
        line_end = int(item["line_end"])
        line_count = line_end - line_start + 1
        byte_count = len(content.encode("utf-8"))

        # 1. Single-call quota: max 80 lines AND 8 KiB.
        if line_count > SINGLE_MAX_LINES or byte_count > SINGLE_MAX_BYTES:
            raise HTTPException(
                status_code=403,
                detail=(
                    f"single_snippet_quota_exceeded: {line_count} lines / {byte_count} bytes "
                    f"exceeds {SINGLE_MAX_LINES} lines / {SINGLE_MAX_BYTES} bytes"
                ),
            )

        repo = item.get("repo") or "default"
        raw_path = item.get("canonical_file_path") or item.get("file_path") or evidence_id
        fingerprint = item.get("content_fingerprint") or evidence_id
        # Resolve rename / minor commit inheritance to canonical ledger key.
        canonical_key_path = (
            self.path_aliases.get((project_id, raw_path))
            or self.fingerprint_paths.get((project_id, fingerprint))
            or raw_path
        )

        # 2. Rolling 30-day per-file ledger checks (sequential/overlapping + 20% coverage cap).
        cutoff = _now_utc() - timedelta(days=30)
        ledger_key = (account.account_id, project_id, repo, canonical_key_path)
        rec = self.file_ledger_30d.setdefault(
            ledger_key,
            {
                "fingerprint": fingerprint,
                "total_lines": int(item.get("total_lines") or 0),
                "inherited_from_path": None if canonical_key_path == raw_path else canonical_key_path,
                "entries": [],
            },
        )
        rec["entries"] = [e for e in rec["entries"] if e["ts"] >= cutoff]
        if item.get("total_lines"):
            rec["total_lines"] = int(item["total_lines"])

        covered_lines: set[int] = set()
        for existing in rec["entries"]:
            es, ee = existing["start"], existing["end"]
            covered_lines.update(range(es, ee + 1))
            if existing["evidence_id"] != evidence_id:
                # Forbid overlapping windows or sequential adjacent line-by-line traversal.
                overlaps = max(es, line_start) <= min(ee, line_end)
                adjacent = (line_start == ee + 1) or (line_end + 1 == es)
                if overlaps or adjacent:
                    self.suspended_accounts[acc_proj] = (
                        f"检测到对 {raw_path} 的顺序或重叠片段拼接请求（[{es}..{ee}] 与 [{line_start}..{line_end}]），已暂停片段能力"
                    )
                    raise HTTPException(
                        status_code=403,
                        detail=(
                            f"sequential_or_overlapping_traversal_blocked: "
                            f"[{line_start}..{line_end}] adjacent/overlapping with [{es}..{ee}] on {raw_path}"
                        ),
                    )

        projected = set(covered_lines)
        projected.update(range(line_start, line_end + 1))
        total_lines = int(item.get("total_lines") or 0)
        if total_lines > 0 and (len(projected) * 100) > (total_lines * ROLLING_30D_MAX_PERCENT):
            raise HTTPException(
                status_code=403,
                detail=(
                    f"rolling_30d_coverage_cap_exceeded: {len(projected)}/{total_lines} lines "
                    f"exceeds {ROLLING_30D_MAX_PERCENT}% 30-day file limit (summary only)"
                ),
            )

        # 3. Per-Run deduplicated cumulative quota: max 400 lines AND 40 KiB.
        run_id = str(payload.get("run_id") or "interactive-viewer")
        run_key = (account.account_id, project_id, run_id)
        r_rec = self.run_usage.setdefault(
            run_key,
            {"seen": set(), "lines": 0, "bytes": 0},
        )
        dedup_key = (canonical_key_path, line_start, line_end)
        add_run_lines = 0 if dedup_key in r_rec["seen"] else line_count
        add_run_bytes = 0 if dedup_key in r_rec["seen"] else byte_count
        if r_rec["lines"] + add_run_lines > RUN_MAX_LINES or r_rec["bytes"] + add_run_bytes > RUN_MAX_BYTES:
            raise HTTPException(
                status_code=403,
                detail=(
                    f"run_snippet_quota_exceeded: run {run_id} would reach "
                    f"{r_rec['lines'] + add_run_lines} lines / {r_rec['bytes'] + add_run_bytes} bytes"
                ),
            )

        # 4. Daily per-(account, project) cumulative quota: max 2000 lines AND 200 KiB.
        today = _today_key()
        day_key = (account.account_id, project_id, today)
        d_rec = self.daily_usage.setdefault(day_key, {"lines": 0, "bytes": 0})
        if d_rec["lines"] + line_count > DAILY_MAX_LINES or d_rec["bytes"] + byte_count > DAILY_MAX_BYTES:
            raise HTTPException(
                status_code=403,
                detail=(
                    f"daily_snippet_quota_exceeded: daily usage would reach "
                    f"{d_rec['lines'] + line_count} lines / {d_rec['bytes'] + byte_count} bytes"
                ),
            )

        # Commit atomic accounting across 30-day ledger, Run counter, and Daily counter.
        rec["entries"].append(
            {
                "evidence_id": evidence_id,
                "start": line_start,
                "end": line_end,
                "ts": _now_utc(),
            }
        )
        self.fingerprint_paths[(project_id, fingerprint)] = canonical_key_path
        r_rec["seen"].add(dedup_key)
        r_rec["lines"] += add_run_lines
        r_rec["bytes"] += add_run_bytes
        d_rec["lines"] += line_count
        d_rec["bytes"] += byte_count

        quota = self._quota_snapshot(account.account_id, project_id, run_id)
        return {
            "evidence_id": evidence_id,
            "project_id": project_id,
            "knowledge_snapshot_id": snap["knowledge_snapshot_id"],
            "canonical_file_path": canonical_key_path,
            "line_start": line_start,
            "line_end": line_end,
            "line_count": line_count,
            "byte_count": byte_count,
            "content": content,
            "purpose": purpose,
            "accessed_via": str(payload.get("accessed_via") or "snippet_tool"),
            "remaining_quota": quota["remaining_quota"],
            "quota": quota,
        }

    def set_revoked_acl(self, account_id: str, project_id: str, revoked: list[str]) -> dict[str, Any]:
        key = (account_id, project_id)
        if revoked:
            self.revoked_caps[key] = set(revoked)
        else:
            self.revoked_caps.pop(key, None)
        return {"account_id": account_id, "project_id": project_id, "revoked": sorted(revoked)}

    def simulate_index_event(self, payload: dict[str, Any]) -> dict[str, Any]:
        project_id = str(payload.get("project_id", "proj-demo-1"))
        action = str(payload.get("action", "minor_commit"))
        snap = self.snapshots.get(project_id)
        if snap is None:
            raise HTTPException(status_code=404, detail=f"unknown_project: {project_id}")

        if action == "failed_update":
            # 01 §7: failed update preserves previous complete snapshot and marks stale.
            snap["index_status"] = "stale"
            snap["stale_reason"] = "模拟索引更新失败：保留上一完整快照，不混合 commit"
            return {"project_id": project_id, "index_status": snap["index_status"], "snapshot_id": snap["knowledge_snapshot_id"]}

        if action == "minor_commit":
            new_commit = str(payload.get("commit") or "b2d4f01")
            old_snap = snap["knowledge_snapshot_id"]
            new_snap = f"ks-{project_id}-{new_commit}"
            snap["previous_snapshot_id"] = old_snap
            snap["knowledge_snapshot_id"] = new_snap
            snap["commit"] = new_commit
            snap["index_status"] = "ready"
            snap["stale_reason"] = None
            for it in snap["evidence_items"]:
                it["knowledge_snapshot_id"] = new_snap
                if it.get("commit"):
                    it["commit"] = new_commit
            return {"project_id": project_id, "index_status": "ready", "snapshot_id": new_snap}

        if action == "rename_file":
            old_path = str(payload.get("old_path") or "src/recon/DiffController.java")
            new_path = str(payload.get("new_path") or "src/recon/ReconcileDiffController.java")
            canonical_root = self.path_aliases.get((project_id, old_path), old_path)
            self.path_aliases[(project_id, new_path)] = canonical_root
            for it in snap["evidence_items"]:
                if it.get("file_path") == old_path or it.get("canonical_file_path") == old_path:
                    it["file_path"] = new_path
                    it["canonical_file_path"] = new_path
            return {"project_id": project_id, "old_path": old_path, "new_path": new_path, "inherited_canonical": canonical_root}

        if action == "unassociable_rewrite":
            target_ev = str(payload.get("evidence_id") or "ev-code-1d")
            for it in snap["evidence_items"]:
                if it["evidence_id"] == target_ev:
                    it["unassociable_rewrite"] = True
            return {"project_id": project_id, "evidence_id": target_ev, "unassociable_rewrite": True}

        if action == "bump_daily_usage":
            account_id = str(payload.get("account_id") or "acc-demo-1")
            lines = int(payload.get("lines") or 1995)
            bytes_val = int(payload.get("bytes") or 0)
            self.daily_usage[(account_id, project_id, _today_key())] = {"lines": lines, "bytes": bytes_val}
            return {"account_id": account_id, "project_id": project_id, "daily_lines": lines}

        if action == "bump_run_usage":
            account_id = str(payload.get("account_id") or "acc-demo-1")
            run_id = str(payload.get("run_id") or "run-test-quota")
            lines = int(payload.get("lines") or 395)
            bytes_val = int(payload.get("bytes") or 0)
            self.run_usage[(account_id, project_id, run_id)] = {"seen": set(), "lines": lines, "bytes": bytes_val}
            return {"account_id": account_id, "project_id": project_id, "run_id": run_id, "run_lines": lines}

        raise HTTPException(status_code=400, detail=f"unknown_mock_action: {action}")
