#!/usr/bin/env python3
"""Build and verify a self-contained bundled runtime closure from contracts/runtime-manifest.json.

All archives/binaries are downloaded to a staging cache (never committed to git), verified
against the pinned SHA-256 checksums in contracts/runtime-manifest.json, staged into
`<out-dir>/` with `.rj-bundle-integrity.json` seals, and tested for isolated execution:
- Hermes relocatable Python closure (`import mcp, anthropic, hermes_cli.gateway_client`)
- OpenCode offline `@opencode-ai/plugin` loading via bundled Node
- Codex CLI & bundled Node
- Chrome for Testing
- SIL OFL-1.1 PDF CJK font
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import probe  # noqa: E402
import validate_manifest  # noqa: E402


def detect_target() -> str:
    return probe.detect_target()


def download_verified(url: str, dest: Path, expected_sha256: str) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file() and validate_manifest.sha256_file(dest) == expected_sha256:
        return dest
    tmp = dest.with_suffix(dest.suffix + ".part")
    tmp.unlink(missing_ok=True)
    subprocess.run(
        [
            "curl",
            "--http1.1",
            "-fSL",
            "--retry",
            "5",
            "--retry-all-errors",
            "--retry-delay",
            "2",
            url,
            "-o",
            str(tmp),
        ],
        check=True,
    )
    actual = validate_manifest.sha256_file(tmp)
    if actual != expected_sha256:
        tmp.unlink(missing_ok=True)
        raise RuntimeError(
            f"SHA-256 mismatch for {url}: expected {expected_sha256}, got {actual}"
        )
    shutil.move(str(tmp), str(dest))
    return dest


def write_bundle_integrity(
    *,
    component_id: str,
    target: str,
    spec: dict[str, Any],
    runtime_root: Path,
) -> dict[str, Any]:
    install_abs = runtime_root / spec["install_path"]
    ep_abs = runtime_root / spec["entrypoint"]
    if not ep_abs.is_file():
        raise RuntimeError(f"{component_id}: entrypoint missing at {ep_abs}")

    files: dict[str, str] = {}
    for root, _, filenames in os.walk(install_abs, followlinks=False):
        for fn in filenames:
            if fn == ".rj-bundle-integrity.json":
                continue
            fp = Path(root) / fn
            if fp.is_symlink():
                continue
            rel = fp.relative_to(install_abs).as_posix()
            files[rel] = validate_manifest.sha256_file(fp)
    if not files:
        raise RuntimeError(f"{component_id}: no regular files found under {install_abs}")

    ep_rel = ep_abs.relative_to(install_abs).as_posix()
    record = {
        "component_id": component_id,
        "target": target,
        "version": spec["version"],
        "source_archive_sha256": spec["sha256"],
        "entrypoint_relpath": ep_rel,
        "entrypoint_sha256": validate_manifest.sha256_file(ep_abs),
        "tree_sha256": validate_manifest.compute_tree_sha256(files),
        "files": dict(sorted(files.items())),
    }
    int_path = install_abs / ".rj-bundle-integrity.json"
    int_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return record


def stage_node(spec: dict[str, Any], archive: Path, runtime_root: Path) -> Path:
    install_abs = runtime_root / spec["install_path"]
    if install_abs.exists():
        shutil.rmtree(install_abs)
    install_abs.mkdir(parents=True, exist_ok=True)
    if archive.name.endswith(".zip"):
        extract_tmp = install_abs.parent / ".node-extract-tmp"
        if extract_tmp.exists():
            shutil.rmtree(extract_tmp)
        with zipfile.ZipFile(archive, "r") as zf:
            zf.extractall(extract_tmp)
        subdirs = [p for p in extract_tmp.iterdir() if p.is_dir()]
        src_root = subdirs[0] if len(subdirs) == 1 else extract_tmp
        for child in src_root.iterdir():
            shutil.move(str(child), str(install_abs / child.name))
        shutil.rmtree(extract_tmp, ignore_errors=True)
    else:
        subprocess.run(
            ["tar", "-xzf", str(archive), "-C", str(install_abs), "--strip-components=1"],
            check=True,
        )
    return runtime_root / spec["entrypoint"]


def stage_npm_cli(
    *,
    component_id: str,
    target: str,
    spec: dict[str, Any],
    wrapper_tgz: Path | None,
    platform_tgz: Path,
    runtime_root: Path,
    node_bin: Path,
) -> Path:
    install_abs = runtime_root / spec["install_path"]
    if install_abs.exists():
        shutil.rmtree(install_abs)
    install_abs.mkdir(parents=True, exist_ok=True)

    if wrapper_tgz is not None:
        node_modules = install_abs / "node_modules"
        bin_dir = node_modules / ".bin"
        bin_dir.mkdir(parents=True, exist_ok=True)

        if component_id == "codex":
            wrapper_dir = node_modules / "@openai" / "codex"
            plat_suffix = {
                "macos-arm64": "darwin-arm64",
                "macos-x86_64": "darwin-x64",
                "windows-x64": "win32-x64",
            }[target]
            plat_dir = node_modules / "@openai" / f"codex-{plat_suffix}"
            wrapper_dir.mkdir(parents=True, exist_ok=True)
            plat_dir.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                ["tar", "-xzf", str(wrapper_tgz), "-C", str(wrapper_dir), "--strip-components=1"],
                check=True,
            )
            subprocess.run(
                ["tar", "-xzf", str(platform_tgz), "-C", str(plat_dir), "--strip-components=1"],
                check=True,
            )
            ep_abs = runtime_root / spec["entrypoint"]
            if target == "windows-x64":
                ep_abs.write_text(
                    "@echo off\r\n"
                    "setlocal\r\n"
                    'set "BIN_DIR=%~dp0"\r\n'
                    '"%BIN_DIR%..\\..\\..\\node\\node.exe" "%BIN_DIR%..\\@openai\\codex\\bin\\codex.js" %*\r\n',
                    encoding="utf-8",
                )
            else:
                ep_abs.write_text(
                    "#!/bin/sh\n"
                    "set -e\n"
                    'BIN_DIR="$(cd "$(dirname "$0")" && pwd)"\n'
                    'exec "$BIN_DIR/../../../node/bin/node" "$BIN_DIR/../@openai/codex/bin/codex.js" "$@"\n',
                    encoding="utf-8",
                )
                ep_abs.chmod(ep_abs.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            return ep_abs

        if component_id == "opencode":
            with tarfile.open(platform_tgz, "r:gz") as tf:
                plat_pkg = json.loads(tf.extractfile("package/package.json").read().decode("utf-8"))
            plat_pkg_name = plat_pkg["name"]
            wrapper_dir = node_modules / "opencode-ai"
            plat_dir = node_modules / plat_pkg_name
            wrapper_dir.mkdir(parents=True, exist_ok=True)
            plat_dir.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                ["tar", "-xzf", str(wrapper_tgz), "-C", str(wrapper_dir), "--strip-components=1"],
                check=True,
            )
            subprocess.run(
                ["tar", "-xzf", str(platform_tgz), "-C", str(plat_dir), "--strip-components=1"],
                check=True,
            )
            ep_abs = runtime_root / spec["entrypoint"]
            if target == "windows-x64":
                ep_abs.write_text(
                    "@echo off\r\n"
                    "setlocal\r\n"
                    'set "BIN_DIR=%~dp0"\r\n'
                    f'"%BIN_DIR%..\\{plat_pkg_name}\\bin\\opencode.exe" %*\r\n',
                    encoding="utf-8",
                )
            else:
                native_bin = plat_dir / "bin" / "opencode"
                if native_bin.exists():
                    native_bin.chmod(native_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                ep_abs.write_text(
                    "#!/bin/sh\n"
                    "set -e\n"
                    'BIN_DIR="$(cd "$(dirname "$0")" && pwd)"\n'
                    f'exec "$BIN_DIR/../{plat_pkg_name}/bin/opencode" "$@"\n',
                    encoding="utf-8",
                )
                ep_abs.chmod(ep_abs.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            return ep_abs

    npm = probe.resolve_npm()
    env = os.environ.copy()
    env["PATH"] = f"{node_bin.parent}{os.pathsep}{env.get('PATH', '')}"
    args = [npm, "install", "--no-audit", "--no-fund", "--prefix", str(install_abs)]
    if wrapper_tgz is not None:
        args.append(str(wrapper_tgz))
    args.append(str(platform_tgz))
    res = probe.run_npm_install_with_retry(args, prefix_dir=install_abs)
    if res.returncode != 0:
        raise RuntimeError(f"npm install failed for {component_id}: {res.stderr}")
    return runtime_root / spec["entrypoint"]


def stage_git(spec: dict[str, Any], archive: Path, runtime_root: Path, target: str) -> Path:
    install_abs = runtime_root / spec["install_path"]
    if install_abs.exists():
        shutil.rmtree(install_abs)
    install_abs.mkdir(parents=True, exist_ok=True)
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive, "r") as zf:
            zf.extractall(install_abs)
    else:
        subprocess.run(
            ["tar", "-xzf", str(archive), "-C", str(install_abs)],
            check=True,
        )
    ep_abs = runtime_root / spec["entrypoint"]
    if not ep_abs.is_file():
        raise RuntimeError(f"git entrypoint missing after extraction: {ep_abs}")
    if target == probe.detect_target():
        res = probe.run_cmd([str(ep_abs), "--version"], env={"PATH": ""}, timeout=30)
        if res.returncode != 0 or "git version" not in res.stdout.lower():
            raise RuntimeError(f"Bundled git --version failed: rc={res.returncode}, err={res.stderr!r}")
    return ep_abs


def stage_chromium(spec: dict[str, Any], archive: Path, runtime_root: Path) -> Path:
    install_abs = runtime_root / spec["install_path"]
    if install_abs.exists():
        shutil.rmtree(install_abs)
    install_abs.mkdir(parents=True, exist_ok=True)
    extract_tmp = install_abs.parent / ".chromium-extract-tmp"
    if extract_tmp.exists():
        shutil.rmtree(extract_tmp)
    # Use system unzip on POSIX to preserve macOS .app symlinks and Mach-O executable bits.
    if sys.platform != "win32":
        subprocess.run(["unzip", "-q", "-o", str(archive), "-d", str(extract_tmp)], check=True)
    else:
        with zipfile.ZipFile(archive, "r") as zf:
            zf.extractall(extract_tmp)
    subdirs = [p for p in extract_tmp.iterdir() if p.is_dir()]
    src_root = subdirs[0] if len(subdirs) == 1 else extract_tmp
    for child in src_root.iterdir():
        shutil.move(str(child), str(install_abs / child.name))
    shutil.rmtree(extract_tmp, ignore_errors=True)
    return runtime_root / spec["entrypoint"]


def stage_hermes_closure(
    *,
    target: str,
    py_spec: dict[str, Any],
    hermes_spec: dict[str, Any],
    closure_spec: dict[str, Any],
    py_archive: Path,
    hermes_archive: Path,
    runtime_root: Path,
) -> Path:
    runtime_root = Path(runtime_root).resolve()
    py_archive = Path(py_archive).resolve()
    hermes_archive = Path(hermes_archive).resolve()
    bundle_build = runtime_root.parent / f".hermes-build-{target}"
    if bundle_build.exists():
        shutil.rmtree(bundle_build)
    python_dir = bundle_build / "python"
    venv_dir = bundle_build / "venv"
    app_dir = bundle_build / "app"
    python_dir.mkdir(parents=True, exist_ok=True)
    app_dir.mkdir(parents=True, exist_ok=True)

    # 1. Extract verified standalone Python tarball into python/
    subprocess.run(
        ["tar", "-xzf", str(py_archive), "-C", str(python_dir), "--strip-components=1"],
        check=True,
    )
    standalone_py = probe.find_standalone_python(python_dir)

    # 2. Extract verified Hermes tarball into app/ and verify uv.lock SHA-256
    subprocess.run(
        ["tar", "-xzf", str(hermes_archive), "-C", str(app_dir), "--strip-components=1"],
        check=True,
    )
    lock_file = app_dir / "uv.lock"
    if not lock_file.is_file():
        raise RuntimeError("hermes uv.lock missing from archive")
    lock_sha = validate_manifest.sha256_file(lock_file)
    if lock_sha != closure_spec["sha256"]:
        raise RuntimeError(
            f"hermes uv.lock sha256 mismatch: {lock_sha} != {closure_spec['sha256']}"
        )

    # 3. Sync locked dependencies (--extra anthropic --extra mcp) into venv/
    uv = probe.resolve_uv()
    sync_env = os.environ.copy()
    sync_env["UV_PYTHON_INSTALL_DIR"] = str(python_dir)
    sync_env["UV_PROJECT_ENVIRONMENT"] = str(venv_dir)
    probe.run_uv_sync_with_retry(
        [
            uv,
            "sync",
            "--locked",
            "--no-dev",
            "--extra",
            "anthropic",
            "--extra",
            "mcp",
            "--python",
            str(standalone_py),
        ],
        cwd=app_dir,
        env=sync_env,
    )

    for trim_dir in ("tests", "website", "contributors", "docs"):
        td = app_dir / trim_dir
        if td.exists():
            shutil.rmtree(td)

    probe.make_venv_relocatable(bundle_build, venv_dir, standalone_py)

    # Precompile Python bytecode (.pyc) inside the closure before sealing `.rj-bundle-integrity.json`
    # so startup stays fast while runtime runs with PYTHONDONTWRITEBYTECODE=1 (P1-53).
    precompile_cmd = [str(standalone_py), "-m", "compileall", "-q", str(app_dir), str(venv_dir)]
    subprocess.run(precompile_cmd, check=False)

    # Move completed bundle to final runtime/hermes location (delete build dir so relocation is proved).
    final_bundle = runtime_root / closure_spec["install_path"]
    if final_bundle.exists():
        shutil.rmtree(final_bundle)
    final_bundle.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(bundle_build), str(final_bundle))

    # Verify isolated execution from relocated final bundle (never write new .pyc after relocation).
    ext = ".cmd" if sys.platform == "win32" else ""
    py_launcher = final_bundle / "bin" / f"hermes-python{ext}"
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k not in {"VIRTUAL_ENV", "PYTHONPATH", "PYTHONHOME", "UV_PYTHON", "UV_PROJECT_ENVIRONMENT"}
    }
    clean_env["PYTHONDONTWRITEBYTECODE"] = "1"
    clean_env["HERMES_HOME"] = str(runtime_root.parent / ".hermes-verify-home")
    imp_res = probe.run_cmd(
        [
            str(py_launcher),
            "-c",
            "import sys, mcp, anthropic, hermes_cli.gateway_client; "
            "print('EXE=' + sys.executable); print('HERMES_BUNDLE_IMPORT_OK')",
        ],
        env=clean_env,
        timeout=120,
    )
    if imp_res.returncode != 0 or "HERMES_BUNDLE_IMPORT_OK" not in imp_res.stdout:
        raise RuntimeError(
            f"Hermes isolated import verification failed: rc={imp_res.returncode}, "
            f"out={imp_res.stdout!r}, err={imp_res.stderr!r}"
        )

    return runtime_root / closure_spec["entrypoint"]


def build_opencode_offline_env(
    node_bin: Path,
    plugin_root: Path,
    *,
    platform_name: str | None = None,
    base_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Construct minimal isolated env for Node offline plugin check.

    On Windows, Node.js `ncrypto::CSPRNG` aborts (rc=134) if SystemRoot/WINDIR/TEMP/TMP are absent.
    """
    plat = sys.platform if platform_name is None else platform_name
    src_env = os.environ if base_env is None else base_env
    env: dict[str, str] = {
        "PATH": str(Path(node_bin).resolve().parent),
        "NODE_PATH": str(Path(plugin_root).resolve()),
    }
    if plat == "win32":
        upper_map = {k.upper(): v for k, v in src_env.items()}
        for key in ("SystemRoot", "WINDIR", "TEMP", "TMP"):
            val = upper_map.get(key.upper())
            if val:
                env[key] = val
    return env


def verify_opencode_plugin_offline(node_bin: Path, runtime_root: Path, plugin_spec: dict[str, Any]) -> None:
    node_bin = Path(node_bin).resolve()
    runtime_root = Path(runtime_root).resolve()
    plugin_root = (runtime_root / plugin_spec["install_path"] / "node_modules").resolve()
    pkg_dir = plugin_root / "@opencode-ai" / "plugin"
    env = build_opencode_offline_env(node_bin, plugin_root)
    script = (
        "import fs from 'fs'; "
        "import path from 'path'; "
        "import { pathToFileURL } from 'url'; "
        f"const pkgDir = {json.dumps(str(pkg_dir))}; "
        "const pkg = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8')); "
        "const mod = await import(pathToFileURL(path.join(pkgDir, 'dist', 'index.js')).href); "
        "if (typeof mod.tool !== 'function') throw new Error('missing tool export'); "
        "console.log('OPENCODE_PLUGIN_OFFLINE_OK:' + pkg.version + ':' + Object.keys(mod).join(','));"
    )
    res = probe.run_cmd(
        [
            str(node_bin),
            "--input-type=module",
            "-e",
            script,
        ],
        env=env,
        timeout=30,
    )
    if res.returncode != 0 or "OPENCODE_PLUGIN_OFFLINE_OK:" not in res.stdout:
        raise RuntimeError(
            f"OpenCode offline plugin check failed: rc={res.returncode}, out={res.stdout!r}, err={res.stderr!r}"
        )


def build_runtime_bundle(
    *,
    manifest_path: Path,
    schema_path: Path,
    target: str,
    runtime_root: Path,
    cache_dir: Path,
    skip_chromium: bool = False,
) -> dict[str, Any]:
    manifest_path = Path(manifest_path).resolve()
    schema_path = Path(schema_path).resolve()
    runtime_root = Path(runtime_root).resolve()
    cache_dir = Path(cache_dir).resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors = validate_manifest.validate_manifest_doc(manifest, schema)
    if errors:
        raise RuntimeError("Manifest validation failed:\n" + "\n".join(errors))

    by_id = {c["id"]: c["targets"][target] for c in manifest["components"]}
    cache_dir.mkdir(parents=True, exist_ok=True)
    runtime_root.mkdir(parents=True, exist_ok=True)

    # Download & SHA-256 verify all needed archives into cache_dir
    downloads: dict[str, Path] = {}
    for cid, spec in by_id.items():
        if cid == "hermes_closure":
            continue
        if skip_chromium and cid == "chromium":
            continue
        url = spec["source_url"]
        fname = f"{cid}-{target}-{Path(url.split('?')[0]).name}"
        downloads[cid] = download_verified(url, cache_dir / fname, spec["sha256"])
        if spec.get("wrapper_source_url") and spec.get("wrapper_sha256"):
            wurl = spec["wrapper_source_url"]
            wname = f"{cid}-wrapper-{Path(wurl.split('?')[0]).name}"
            downloads[f"{cid}__wrapper"] = download_verified(
                wurl, cache_dir / wname, spec["wrapper_sha256"]
            )

    # 1. Node
    node_bin = stage_node(by_id["node"], downloads["node"], runtime_root)
    write_bundle_integrity(component_id="node", target=target, spec=by_id["node"], runtime_root=runtime_root)

    # 2. Codex CLI
    stage_npm_cli(
        component_id="codex",
        target=target,
        spec=by_id["codex"],
        wrapper_tgz=downloads.get("codex__wrapper"),
        platform_tgz=downloads["codex"],
        runtime_root=runtime_root,
        node_bin=node_bin,
    )
    write_bundle_integrity(component_id="codex", target=target, spec=by_id["codex"], runtime_root=runtime_root)

    # 3. OpenCode CLI & offline @opencode-ai/plugin
    stage_npm_cli(
        component_id="opencode",
        target=target,
        spec=by_id["opencode"],
        wrapper_tgz=downloads.get("opencode__wrapper"),
        platform_tgz=downloads["opencode"],
        runtime_root=runtime_root,
        node_bin=node_bin,
    )
    write_bundle_integrity(component_id="opencode", target=target, spec=by_id["opencode"], runtime_root=runtime_root)

    stage_npm_cli(
        component_id="opencode_plugin_deps",
        target=target,
        spec=by_id["opencode_plugin_deps"],
        wrapper_tgz=None,
        platform_tgz=downloads["opencode_plugin_deps"],
        runtime_root=runtime_root,
        node_bin=node_bin,
    )
    verify_opencode_plugin_offline(node_bin, runtime_root, by_id["opencode_plugin_deps"])
    write_bundle_integrity(
        component_id="opencode_plugin_deps",
        target=target,
        spec=by_id["opencode_plugin_deps"],
        runtime_root=runtime_root,
    )

    # 4. Hermes + Python + complete closure
    stage_hermes_closure(
        target=target,
        py_spec=by_id["python"],
        hermes_spec=by_id["hermes"],
        closure_spec=by_id["hermes_closure"],
        py_archive=downloads["python"],
        hermes_archive=downloads["hermes"],
        runtime_root=runtime_root,
    )
    write_bundle_integrity(component_id="python", target=target, spec=by_id["python"], runtime_root=runtime_root)
    write_bundle_integrity(component_id="hermes", target=target, spec=by_id["hermes"], runtime_root=runtime_root)
    write_bundle_integrity(
        component_id="hermes_closure",
        target=target,
        spec=by_id["hermes_closure"],
        runtime_root=runtime_root,
    )

    # 5. Chromium
    if not skip_chromium:
        stage_chromium(by_id["chromium"], downloads["chromium"], runtime_root)
        write_bundle_integrity(component_id="chromium", target=target, spec=by_id["chromium"], runtime_root=runtime_root)

    # 6. PDF Font (SIL OFL-1.1)
    font_dest = runtime_root / by_id["pdf_font"]["entrypoint"]
    font_dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(downloads["pdf_font"], font_dest)

    # 7. Bundled Git (dugite-native on macOS / MinGit on Windows, GPL-2.0-only)
    stage_git(by_id["git"], downloads["git"], runtime_root, target)
    write_bundle_integrity(component_id="git", target=target, spec=by_id["git"], runtime_root=runtime_root)

    # Verify full runtime tree if all components staged
    if not skip_chromium:
        verify_errs = validate_manifest.verify_staged_runtime(manifest, runtime_root, target)
        if verify_errs:
            raise RuntimeError("Staged runtime verification failed:\n" + "\n".join(verify_errs))

    return {
        "target": target,
        "runtime_root": str(runtime_root),
        "manifest_version": manifest["manifest_version"],
        "hermes_import_ok": True,
        "opencode_plugin_offline_ok": True,
        "chromium_staged": not skip_chromium,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build & verify bundled runtime closure from runtime-manifest.json")
    parser.add_argument("--target", default=detect_target())
    parser.add_argument(
        "--manifest",
        default=str(REPO_ROOT / "contracts" / "runtime-manifest.json"),
    )
    parser.add_argument(
        "--schema",
        default=str(REPO_ROOT / "contracts" / "runtime-manifest.schema.json"),
    )
    parser.add_argument(
        "--out-dir",
        help="Output runtime directory (default: target/runtime-bundle/<target>/runtime)",
    )
    parser.add_argument(
        "--cache-dir",
        help="Download cache directory (default: target/runtime-bundle/cache)",
    )
    parser.add_argument("--skip-chromium", action="store_true")
    args = parser.parse_args()

    out_dir = (Path(args.out_dir) if args.out_dir else (REPO_ROOT / "target" / "runtime-bundle" / args.target / "runtime")).resolve()
    cache_dir = (Path(args.cache_dir) if args.cache_dir else (REPO_ROOT / "target" / "runtime-bundle" / "cache")).resolve()

    summary = build_runtime_bundle(
        manifest_path=Path(args.manifest).resolve(),
        schema_path=Path(args.schema).resolve(),
        target=args.target,
        runtime_root=out_dir,
        cache_dir=cache_dir,
        skip_chromium=args.skip_chromium,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
