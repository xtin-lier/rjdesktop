#!/usr/bin/env python3
"""Validate contracts/runtime-manifest.json against contracts/runtime-manifest.schema.json
and optionally verify staged runtime bundle files and SHA-256 integrity on disk.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

REQUIRED_COMPONENTS = (
    "codex",
    "opencode",
    "hermes",
    "python",
    "hermes_closure",
    "node",
    "opencode_plugin_deps",
    "chromium",
    "pdf_font",
    "git",
)
REQUIRED_TARGETS = ("macos-arm64", "macos-x86_64", "windows-x64")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def validate_relative_path(val: str, field: str) -> None:
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"{field} must be a non-empty string")
    if val.startswith("/") or val.startswith("\\") or ".." in Path(val).parts:
        raise ValueError(f"{field} contains forbidden absolute or traversal path: {val!r}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_tree_sha256(files: dict[str, str]) -> str:
    h = hashlib.sha256()
    for rel in sorted(files):
        h.update(f"{rel}:{files[rel]}\n".encode("utf-8"))
    return h.hexdigest()


def validate_manifest_doc(manifest: dict, schema: dict) -> list[str]:
    errors: list[str] = []

    if manifest.get("schema_version") != 1:
        errors.append(f"schema_version must be 1, got {manifest.get('schema_version')!r}")
    if not isinstance(manifest.get("manifest_version"), str) or not manifest["manifest_version"].strip():
        errors.append("manifest_version must be a non-empty string")
    if not isinstance(manifest.get("generated_at"), str) or not manifest["generated_at"].strip():
        errors.append("generated_at must be a non-empty string")

    allowed_top = set(schema.get("properties", {}).keys())
    extra_top = set(manifest.keys()) - allowed_top
    if extra_top:
        errors.append(f"unexpected top-level keys: {sorted(extra_top)}")

    components = manifest.get("components")
    if not isinstance(components, list):
        errors.append("components must be an array")
        return errors

    seen_ids: set[str] = set()
    allowed_spec_keys = set(
        schema["$defs"]["platformSpec"]["properties"].keys()
    )
    required_spec_keys = set(
        schema["$defs"]["platformSpec"]["required"]
    )

    for idx, comp in enumerate(components):
        if not isinstance(comp, dict):
            errors.append(f"components[{idx}] must be an object")
            continue
        cid = comp.get("id")
        if cid not in REQUIRED_COMPONENTS:
            errors.append(f"components[{idx}].id invalid: {cid!r}")
            continue
        if cid in seen_ids:
            errors.append(f"duplicate component id: {cid!r}")
        seen_ids.add(cid)

        if not isinstance(comp.get("display_name"), str) or not comp["display_name"].strip():
            errors.append(f"component {cid} missing display_name")
        if not isinstance(comp.get("required"), bool):
            errors.append(f"component {cid} required must be boolean")

        targets = comp.get("targets")
        if not isinstance(targets, dict):
            errors.append(f"component {cid} targets must be an object")
            continue
        if set(targets.keys()) != set(REQUIRED_TARGETS):
            errors.append(
                f"component {cid} targets must match {REQUIRED_TARGETS}, got {sorted(targets.keys())}"
            )
            continue

        for target_name in REQUIRED_TARGETS:
            spec = targets[target_name]
            if not isinstance(spec, dict):
                errors.append(f"{cid}.{target_name} must be an object")
                continue
            missing = required_spec_keys - set(spec.keys())
            if missing:
                errors.append(f"{cid}.{target_name} missing keys: {sorted(missing)}")
            extra = set(spec.keys()) - allowed_spec_keys
            if extra:
                errors.append(f"{cid}.{target_name} unexpected keys: {sorted(extra)}")
            if not isinstance(spec.get("version"), str) or not spec["version"].strip():
                errors.append(f"{cid}.{target_name}.version empty")
            if not isinstance(spec.get("source_url"), str) or not spec["source_url"].startswith("https://"):
                errors.append(f"{cid}.{target_name}.source_url must start with https://")
            if not isinstance(spec.get("sha256"), str) or not SHA256_RE.match(spec["sha256"]):
                errors.append(f"{cid}.{target_name}.sha256 invalid: {spec.get('sha256')!r}")
            if "wrapper_sha256" in spec and not SHA256_RE.match(str(spec["wrapper_sha256"])):
                errors.append(f"{cid}.{target_name}.wrapper_sha256 invalid")
            if not isinstance(spec.get("license"), str) or not spec["license"].strip():
                errors.append(f"{cid}.{target_name}.license empty")
            if spec.get("verify_mode") not in ("file_sha256", "bundle_tree"):
                errors.append(f"{cid}.{target_name}.verify_mode invalid: {spec.get('verify_mode')!r}")
            try:
                validate_relative_path(spec.get("install_path", ""), f"{cid}.{target_name}.install_path")
                validate_relative_path(spec.get("entrypoint", ""), f"{cid}.{target_name}.entrypoint")
            except ValueError as exc:
                errors.append(str(exc))

    missing_comps = set(REQUIRED_COMPONENTS) - seen_ids
    if missing_comps:
        errors.append(f"missing required components: {sorted(missing_comps)}")

    return errors


def verify_staged_runtime(manifest: dict, runtime_root: Path, target: str) -> list[str]:
    errors: list[str] = []
    if not runtime_root.is_dir():
        return [f"runtime_root does not exist: {runtime_root}"]

    for comp in manifest["components"]:
        cid = comp["id"]
        spec = comp["targets"][target]
        install_abs = runtime_root / spec["install_path"]
        ep_abs = runtime_root / spec["entrypoint"]
        if not ep_abs.exists():
            errors.append(f"{cid}: missing entrypoint {ep_abs}")
            continue
        if spec["verify_mode"] == "file_sha256":
            actual = sha256_file(ep_abs)
            if actual != spec["sha256"]:
                errors.append(f"{cid}: sha256 mismatch ({actual} != {spec['sha256']})")
        else:
            int_path = install_abs / ".rj-bundle-integrity.json"
            if not int_path.is_file():
                errors.append(f"{cid}: missing integrity file {int_path}")
                continue
            rec = json.loads(int_path.read_text(encoding="utf-8"))
            if rec.get("source_archive_sha256") != spec["sha256"]:
                errors.append(f"{cid}: archive sha256 mismatch in {int_path}")
            if sha256_file(ep_abs) != rec.get("entrypoint_sha256"):
                errors.append(f"{cid}: entrypoint sha256 mismatch")
            files = rec.get("files", {})
            for rel, expected_sha in files.items():
                fp = install_abs / rel
                if not fp.is_file() or sha256_file(fp) != expected_sha:
                    errors.append(f"{cid}: file hash check failed for {rel}")
                    break
            else:
                # P2-105: Traverse install_abs on disk and reject any regular file outside `files`.
                for root, _, filenames in os.walk(install_abs, followlinks=False):
                    for fn in filenames:
                        if fn == ".rj-bundle-integrity.json":
                            continue
                        fp = Path(root) / fn
                        if fp.is_symlink():
                            continue
                        rel = fp.relative_to(install_abs).as_posix()
                        if rel not in files:
                            errors.append(f"{cid}: unexpected extra file outside integrity manifest: {rel}")
                            break
            if compute_tree_sha256(files) != rec.get("tree_sha256"):
                errors.append(f"{cid}: tree_sha256 mismatch")
    return errors


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description="Validate runtime-manifest.json and optional staged runtime.")
    parser.add_argument(
        "--manifest",
        default=str(repo_root / "contracts" / "runtime-manifest.json"),
        help="Path to runtime-manifest.json",
    )
    parser.add_argument(
        "--schema",
        default=str(repo_root / "contracts" / "runtime-manifest.schema.json"),
        help="Path to runtime-manifest.schema.json",
    )
    parser.add_argument("--runtime-root", help="Optional staged runtime directory to verify")
    parser.add_argument("--target", help="Target triple for --runtime-root verification")
    args = parser.parse_args()

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    schema = json.loads(Path(args.schema).read_text(encoding="utf-8"))

    errors = validate_manifest_doc(manifest, schema)
    if args.runtime_root:
        if not args.target:
            errors.append("--target is required when --runtime-root is provided")
        else:
            errors.extend(verify_staged_runtime(manifest, Path(args.runtime_root), args.target))

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"OK: {len(manifest['components'])} components x {len(REQUIRED_TARGETS)} targets validated "
        f"(manifest_version={manifest['manifest_version']})"
    )
    if args.runtime_root:
        print(f"OK: staged runtime verified at {args.runtime_root} ({args.target})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
