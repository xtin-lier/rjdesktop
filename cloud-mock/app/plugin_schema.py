"""Single-source whitelist validator for Pure Declarative Plugins (05 §2 P1-P8).

Loads `contracts/plugin-manifest.schema.json` (with container fallback to
`app/plugin-manifest.schema.json`) and enforces identical validation semantics
to the desktop Rust declarative plugin loader (`plugin_loader.rs`).
"""

from __future__ import annotations

import io
import json
import re
import zipfile
from functools import lru_cache
from pathlib import Path
from typing import Any

_ACTIVE_HTML_OR_SCRIPT_RE = re.compile(
    r"(?i)(<\s*(script|iframe|object|embed|svg|style|img|a|link|meta|base|form)\b"
    r"|on[a-z]+\s*="
    r"|javascript\s*:"
    r"|vbscript\s*:"
    r"|data\s*:\s*text/html"
    r"|dangerouslySetInnerHTML"
    r"|__TAURI__"
    r"|tauri://"
    r")"
)
_DYNAMIC_EXPR_OR_CSS_RE = re.compile(
    r"(?i)(\{\{|\}\}|\$\{|@import\b|\burl\s*\(|\bexpression\s*\(|\beval\s*\(|\bFunction\s*\()"
)
_EXECUTABLE_MAGIC_PREFIXES = (
    b"\x7fELF",  # ELF
    b"MZ",  # PE/DOS
    b"\xfe\xed\xfa\xce",  # Mach-O 32
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",  # Mach-O 64
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",  # Mach-O fat
    b"\x00asm",  # WebAssembly
    b"#!",  # Shebang script
)


@lru_cache(maxsize=1)
def load_plugin_schema() -> dict[str, Any]:
    repo_schema = Path(__file__).resolve().parents[2] / "contracts" / "plugin-manifest.schema.json"
    local_schema = Path(__file__).resolve().parent / "plugin-manifest.schema.json"
    target = repo_schema if repo_schema.is_file() else local_schema
    return json.loads(target.read_text(encoding="utf-8"))


def _type_matches(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    return False


def _validate_node(
    value: Any,
    schema: dict[str, Any],
    path: str,
    forbidden_keys: set[str],
    errors: list[str],
) -> None:
    expected_type = schema.get("type")
    if expected_type and not _type_matches(value, expected_type):
        errors.append(f"{path}: expected type '{expected_type}'")
        return

    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: must equal {schema['const']!r}")
        return

    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: value {value!r} not in allowed enum {schema['enum']}")
        return

    if isinstance(value, str):
        if "minLength" in schema and len(value) < int(schema["minLength"]):
            errors.append(f"{path}: string length < {schema['minLength']}")
        if "maxLength" in schema and len(value) > int(schema["maxLength"]):
            errors.append(f"{path}: string length > {schema['maxLength']}")
        if "pattern" in schema and not re.match(schema["pattern"], value):
            errors.append(f"{path}: value {value!r} does not match pattern {schema['pattern']}")
        if _ACTIVE_HTML_OR_SCRIPT_RE.search(value):
            errors.append(f"{path}: active HTML/script/IPC/protocol payload forbidden (P2)")
        if _DYNAMIC_EXPR_OR_CSS_RE.search(value):
            errors.append(f"{path}: dynamic expression or CSS url()/@import forbidden (P2)")
        return

    if isinstance(value, int) and not isinstance(value, bool):
        if "minimum" in schema and value < int(schema["minimum"]):
            errors.append(f"{path}: integer {value} < {schema['minimum']}")
        if "maximum" in schema and value > int(schema["maximum"]):
            errors.append(f"{path}: integer {value} > {schema['maximum']}")
        return

    if isinstance(value, list):
        if "maxItems" in schema and len(value) > int(schema["maxItems"]):
            errors.append(f"{path}: array length {len(value)} exceeds maxItems {schema['maxItems']}")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(value):
                _validate_node(item, item_schema, f"{path}[{idx}]", forbidden_keys, errors)
        return

    if isinstance(value, dict):
        props = schema.get("properties") or {}
        for req_k in schema.get("required") or []:
            if req_k not in value:
                errors.append(f"{path}: missing required key '{req_k}'")
        for k, v in value.items():
            if k in forbidden_keys or k in {"$ref", "$dynamicRef"}:
                errors.append(f"{path}.{k}: forbidden key rejected by P5/P7")
                continue
            if k not in props:
                if schema.get("additionalProperties", True) is False:
                    errors.append(f"{path}.{k}: unknown field rejected by P7 whitelist schema")
                continue
            _validate_node(v, props[k], f"{path}.{k}", forbidden_keys, errors)


def validate_declarative_plugin(
    manifest: dict[str, Any],
    raw_package_bytes: bytes | None = None,
) -> list[dict[str, str]]:
    """Validate a plugin manifest + optional ZIP archive against `contracts/plugin-manifest.schema.json`.

    Returns a list of structured blocking findings `[{severity, code, message}]`.
    """
    findings: list[dict[str, str]] = []
    if not isinstance(manifest, dict):
        return [
            {
                "severity": "blocking",
                "code": "plugin_manifest_not_object",
                "message": "Plugin manifest must be a JSON object",
            }
        ]

    schema = load_plugin_schema()
    supported_decl_versions = set(schema.get("x-supported-declaration-versions") or ["1.0.0"])
    decl_ver = manifest.get("declaration_format_version")
    if decl_ver not in supported_decl_versions:
        findings.append(
            {
                "severity": "blocking",
                "code": "plugin_unsupported_declaration_version",
                "message": (
                    f"Unsupported declaration_format_version {decl_ver!r}; "
                    f"supported: {sorted(supported_decl_versions)} (P7)"
                ),
            }
        )

    forbidden_top = set(schema.get("x-forbidden-top-level-keys") or [])
    forbidden_perm = set(schema.get("x-forbidden-permission-keys") or [])
    forbidden_caps = set(schema.get("x-forbidden-capability-tokens") or [])
    all_forbidden_keys = forbidden_top | forbidden_perm

    # Explicit P5 check on forbidden permission keys / capability tokens before generic schema walk
    perms = manifest.get("permissions")
    if isinstance(perms, dict):
        for bad_k in forbidden_perm:
            if bad_k in perms:
                findings.append(
                    {
                        "severity": "blocking",
                        "code": "plugin_forbidden_permission_declared",
                        "message": f"Plugin declares forbidden execution/egress permission '{bad_k}' (P5)",
                    }
                )
        for cap_field in ("display_capabilities", "readonly_data_views", "requested_capabilities"):
            vals = perms.get(cap_field)
            if isinstance(vals, list):
                for tok in vals:
                    if str(tok) in forbidden_caps:
                        findings.append(
                            {
                                "severity": "blocking",
                                "code": "plugin_forbidden_capability_token",
                                "message": f"Plugin declares forbidden capability '{tok}' (P5)",
                            }
                        )

    schema_errors: list[str] = []
    _validate_node(manifest, schema, "$", all_forbidden_keys, schema_errors)
    for err in schema_errors:
        code = "plugin_forbidden_field_or_payload" if "(P2)" in err or "(P5" in err else "plugin_schema_violation"
        findings.append({"severity": "blocking", "code": code, "message": err})

    # Cross-field P4/P2 consistency checks: layout data_views & asset_ids must be declared
    declared_views = set((perms or {}).get("readonly_data_views") or []) if isinstance(perms, dict) else set()
    declared_assets: dict[str, dict[str, Any]] = {}
    for asset in manifest.get("static_assets") or []:
        if isinstance(asset, dict) and isinstance(asset.get("id"), str):
            declared_assets[asset["id"]] = asset
            ap = str(asset.get("path") or "")
            if ap.startswith(("/", "\\")) or ".." in Path(ap).parts:
                findings.append(
                    {
                        "severity": "blocking",
                        "code": "plugin_asset_path_traversal",
                        "message": f"Static asset path must be relative without '..': {ap!r}",
                    }
                )
            allowed_exts = tuple(schema.get("x-allowed-asset-extensions") or [])
            if allowed_exts and not ap.lower().endswith(allowed_exts):
                findings.append(
                    {
                        "severity": "blocking",
                        "code": "plugin_asset_disallowed_extension",
                        "message": f"Static asset extension not in whitelist {allowed_exts}: {ap!r}",
                    }
                )

    layout = manifest.get("layout")
    if isinstance(layout, dict):
        for sec in layout.get("sections") or []:
            if not isinstance(sec, dict):
                continue
            dv = sec.get("data_view")
            if dv and dv not in declared_views:
                findings.append(
                    {
                        "severity": "blocking",
                        "code": "plugin_undeclared_data_view",
                        "message": f"Layout section '{sec.get('id')}' references undeclared data_view '{dv}' (P4/P7)",
                    }
                )
            aid = sec.get("asset_id")
            if aid and aid not in declared_assets:
                findings.append(
                    {
                        "severity": "blocking",
                        "code": "plugin_undeclared_static_asset",
                        "message": f"Layout section '{sec.get('id')}' references undeclared static_asset '{aid}' (P2/P7)",
                    }
                )

    # Archive inspection (P5): reject executables, scripts, HTML, SVG, CSS, unknown files
    if raw_package_bytes is not None and raw_package_bytes.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        allowed_exts = tuple(schema.get("x-allowed-asset-extensions") or [])
        forbidden_exts = tuple(schema.get("x-forbidden-archive-extensions") or [])
        try:
            with zipfile.ZipFile(io.BytesIO(raw_package_bytes)) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    fname = info.filename.replace("\\", "/")
                    low = fname.lower()
                    if low.endswith(forbidden_exts):
                        findings.append(
                            {
                                "severity": "blocking",
                                "code": "plugin_forbidden_executable_or_active_file",
                                "message": f"Declarative plugin archive cannot contain '{fname}' (P2/P5)",
                            }
                        )
                        continue
                    if not (low in {"manifest.json", "rj-manifest.json"} or low.endswith(allowed_exts)):
                        findings.append(
                            {
                                "severity": "blocking",
                                "code": "plugin_disallowed_archive_file_type",
                                "message": f"Archive file '{fname}' is not in declarative plugin whitelist (P7)",
                            }
                        )
                        continue
                    with zf.open(info, "r") as zmember:
                        head = zmember.read(65536)
                    if head.startswith(_EXECUTABLE_MAGIC_PREFIXES):
                        findings.append(
                            {
                                "severity": "blocking",
                                "code": "plugin_executable_binary_magic_forbidden",
                                "message": f"Archive file '{fname}' contains executable binary/shebang magic (P5)",
                            }
                        )
                    elif low.endswith(".md"):
                        txt = head.decode("utf-8", errors="ignore")
                        if _ACTIVE_HTML_OR_SCRIPT_RE.search(txt) or _DYNAMIC_EXPR_OR_CSS_RE.search(txt):
                            findings.append(
                                {
                                    "severity": "blocking",
                                    "code": "plugin_active_content_in_archive",
                                    "message": f"Archive file '{fname}' contains forbidden HTML/script/CSS/eval payload (P2)",
                                }
                            )
                    elif low.endswith(".json"):
                        try:
                            parsed_json = json.loads(head.decode("utf-8"))
                        except (UnicodeDecodeError, json.JSONDecodeError):
                            findings.append(
                                {
                                    "severity": "blocking",
                                    "code": "plugin_invalid_json_in_archive",
                                    "message": f"Archive JSON file '{fname}' is malformed",
                                }
                            )
                        else:
                            stack: list[Any] = [parsed_json]
                            bad_payload = False
                            while stack:
                                cur = stack.pop()
                                if isinstance(cur, str):
                                    if _ACTIVE_HTML_OR_SCRIPT_RE.search(cur) or _DYNAMIC_EXPR_OR_CSS_RE.search(cur):
                                        bad_payload = True
                                        break
                                elif isinstance(cur, list):
                                    stack.extend(cur)
                                elif isinstance(cur, dict):
                                    stack.extend(cur.keys())
                                    stack.extend(cur.values())
                            if bad_payload:
                                findings.append(
                                    {
                                        "severity": "blocking",
                                        "code": "plugin_active_content_in_archive",
                                        "message": f"Archive JSON file '{fname}' contains forbidden HTML/script/CSS/eval payload (P2)",
                                    }
                                )
        except zipfile.BadZipFile:
            pass

    return findings
