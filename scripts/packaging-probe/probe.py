#!/usr/bin/env python3
"""Cross-platform lightweight packaging probe for RJDeskTop (Step 9).

Probes:
1. Tauri shell release binary size and architecture.
2. Codex CLI (0.172.0) and OpenCode (1.19.6) sidecar staging + size.
3. OpenCode @opencode-ai/plugin offline pre-staging.
4. Relocatable Hermes (8fc0374447313e276f6b9a2764bfc750190c966a) Python 3.14
   closure with --extra anthropic --extra mcp, relocated to a new path with the
   build tree deleted, and verified for isolated imports.
5. Windows-only: Codex & OpenCode execution without Git Bash / MSYS2 in PATH.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

HERMES_COMMIT = "8fc0374447313e276f6b9a2764bfc750190c966a"
HERMES_URL = (
    f"https://github.com/NousResearch/hermes-agent/archive/{HERMES_COMMIT}.tar.gz"
)
HERMES_SHA256 = "620bf64a63c7fabd995df402e46d5eee0cdab7e5d01a4aeddc3a6fa5dee54cc0"
CODEX_PKG = "@openai/codex@0.172.0"
OPENCODE_PKG = "opencode-ai@1.19.6"
OPENCODE_PLUGIN_PKG = "@opencode-ai/plugin@1.19.6"
PYTHON_VERSION = "3.14.10"
LOCKED_CODEX_SYSTEM_SKILLS_COUNT = 53
LOCKED_CODEX_SYSTEM_SKILLS_MANIFEST_SHA256_UNIX = (
    "7b0a90f3b04a3b67f587c6fefa4a9b3e6f1b28a2329c87fbca3b89eef315b589"
)
LOCKED_CODEX_SYSTEM_SKILLS_MANIFEST_SHA256_WINDOWS = (
    "ce22b7a2c2be5b18cef9862e70b0f66afc539504b76658ec86695460551f4169"
)
LOCKED_CODEX_SYSTEM_SKILLS_MANIFEST_SHA256 = (
    LOCKED_CODEX_SYSTEM_SKILLS_MANIFEST_SHA256_WINDOWS
    if sys.platform == "win32"
    else LOCKED_CODEX_SYSTEM_SKILLS_MANIFEST_SHA256_UNIX
)


def detect_target() -> str:
    sys_name = sys.platform
    machine = platform.machine().lower()
    if sys_name == "darwin":
        if machine in ("arm64", "aarch64"):
            return "macos-arm64"
        return "macos-x86_64"
    if sys_name == "win32":
        return "windows-x64"
    return f"linux-{machine}"


def dir_stats(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"exists": False, "bytes": 0, "mb": 0.0, "files": 0}
    if path.is_file():
        size = path.stat().st_size
        return {
            "exists": True,
            "bytes": size,
            "mb": round(size / (1024 * 1024), 2),
            "files": 1,
        }
    total_bytes = 0
    file_count = 0
    for root, _, files in os.walk(path, followlinks=False):
        for name in files:
            fp = Path(root) / name
            try:
                if not fp.is_symlink():
                    total_bytes += fp.stat().st_size
                file_count += 1
            except OSError:
                pass
    return {
        "exists": True,
        "bytes": total_bytes,
        "mb": round(total_bytes / (1024 * 1024), 2),
        "files": file_count,
    }


def run_cmd(
    cmd: list[str],
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 600,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def inspect_binary_arch(bin_path: Path) -> str:
    if not bin_path.exists():
        return "missing"
    if sys.platform == "darwin":
        res = run_cmd(["file", str(bin_path)])
        return res.stdout.strip() if res.returncode == 0 else "unknown"
    if sys.platform == "win32":
        try:
            with bin_path.open("rb") as f:
                data = f.read(4096)
            if data[:2] != b"MZ":
                return "not-pe"
            pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
            if pe_offset + 6 <= len(data) and data[pe_offset : pe_offset + 4] == b"PE\x00\x00":
                machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
                return f"PE machine=0x{machine:04x}"
        except OSError as exc:
            return f"error: {exc}"
    return platform.machine()


def probe_tauri_shell(repo_root: Path, tauri_bin_arg: str | None) -> dict[str, Any]:
    if tauri_bin_arg:
        bin_path = Path(tauri_bin_arg)
    else:
        exe_name = "rjdesktop-app.exe" if sys.platform == "win32" else "rjdesktop-app"
        candidates = [
            repo_root / "target" / "release" / exe_name,
            repo_root / "target" / "aarch64-apple-darwin" / "release" / exe_name,
            repo_root / "target" / "x86_64-apple-darwin" / "release" / exe_name,
            repo_root / "target" / "x86_64-pc-windows-msvc" / "release" / exe_name,
        ]
        bin_path = next((p for p in candidates if p.exists()), candidates[0])

    stats = dir_stats(bin_path)
    dist_ready = (repo_root / "apps" / "desktop" / "dist" / "index.html").is_file()
    dev_url_embedded = None
    embedded_index_found = None
    custom_protocol_ok = None
    if stats.get("exists") and bin_path.is_file():
        blob = bin_path.read_bytes()
        dev_url_embedded = b"127.0.0.1:1420" in blob
        embedded_index_found = b"/index.html" in blob
        if dist_ready:
            custom_protocol_ok = (not dev_url_embedded) and embedded_index_found
    return {
        "path": str(bin_path),
        "arch": inspect_binary_arch(bin_path),
        "dist_index_exists": dist_ready,
        "dev_url_embedded": dev_url_embedded,
        "embedded_index_found": embedded_index_found,
        "custom_protocol_ok": custom_protocol_ok,
        **stats,
    }


def resolve_npm() -> str:
    npm = shutil.which("npm")
    if not npm:
        raise RuntimeError("npm not found in PATH")
    return npm


def resolve_uv() -> str:
    uv = shutil.which("uv")
    if not uv:
        raise RuntimeError("uv not found in PATH")
    return uv


def probe_node_sidecars(work_dir: Path) -> dict[str, Any]:
    npm = resolve_npm()
    stage_dir = work_dir / "stage"
    codex_dir = stage_dir / "codex-sidecar"
    opencode_dir = stage_dir / "opencode-sidecar"
    plugin_dir = stage_dir / "opencode-plugins"

    for d in (codex_dir, opencode_dir, plugin_dir):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True, exist_ok=True)

    # Install Codex CLI
    codex_res = run_npm_install_with_retry(
        [npm, "install", "--no-audit", "--no-fund", "--prefix", str(codex_dir), CODEX_PKG],
        prefix_dir=codex_dir,
    )
    # Install OpenCode CLI
    oc_res = run_npm_install_with_retry(
        [npm, "install", "--no-audit", "--no-fund", "--prefix", str(opencode_dir), OPENCODE_PKG],
        prefix_dir=opencode_dir,
    )
    # Pre-stage OpenCode plugin dependency (@opencode-ai/plugin)
    plugin_res = run_npm_install_with_retry(
        [npm, "install", "--no-audit", "--no-fund", "--prefix", str(plugin_dir), OPENCODE_PLUGIN_PKG],
        prefix_dir=plugin_dir,
    )

    ext = ".cmd" if sys.platform == "win32" else ""
    codex_bin = codex_dir / "node_modules" / ".bin" / f"codex{ext}"
    opencode_bin = opencode_dir / "node_modules" / ".bin" / f"opencode{ext}"

    codex_ver = run_cmd([str(codex_bin), "--version"]) if codex_bin.exists() else None
    oc_ver = run_cmd([str(opencode_bin), "--version"]) if opencode_bin.exists() else None

    plugin_pkg_json = plugin_dir / "node_modules" / "@opencode-ai" / "plugin" / "package.json"
    plugin_version = None
    if plugin_pkg_json.exists():
        try:
            plugin_version = json.loads(plugin_pkg_json.read_text(encoding="utf-8")).get("version")
        except Exception:
            plugin_version = "unknown"

    return {
        "codex": {
            "package": CODEX_PKG,
            "install_ok": codex_res.returncode == 0,
            "bin": str(codex_bin),
            "version_output": codex_ver.stdout.strip() if codex_ver and codex_ver.returncode == 0 else (codex_ver.stderr.strip() if codex_ver else codex_res.stderr.strip()),
            "stats": dir_stats(codex_dir),
        },
        "opencode": {
            "package": OPENCODE_PKG,
            "install_ok": oc_res.returncode == 0,
            "bin": str(opencode_bin),
            "version_output": oc_ver.stdout.strip() if oc_ver and oc_ver.returncode == 0 else (oc_ver.stderr.strip() if oc_ver else oc_res.stderr.strip()),
            "stats": dir_stats(opencode_dir),
        },
        "opencode_plugin_prestage": {
            "package": OPENCODE_PLUGIN_PKG,
            "install_ok": plugin_res.returncode == 0,
            "resolved_version": plugin_version,
            "package_json_exists": plugin_pkg_json.exists(),
            "stats": dir_stats(plugin_dir),
        },
        "codex_dir": codex_dir,
        "opencode_dir": opencode_dir,
        "codex_bin": codex_bin,
        "opencode_bin": opencode_bin,
    }


def probe_windows_git_bash(codex_bin: Path, opencode_bin: Path) -> dict[str, Any]:
    if sys.platform != "win32":
        return {
            "status": "not_applicable_on_host",
            "reason": f"Host is {sys.platform}; Windows Git Bash probe runs on windows-x64 CI.",
        }

    node_exe = shutil.which("node")
    node_dir = str(Path(node_exe).parent) if node_exe else ""
    win_root = os.environ.get("SystemRoot", r"C:\Windows")
    clean_parts = [
        os.path.join(win_root, "System32"),
        win_root,
        os.path.join(win_root, "System32", "Wbem"),
    ]
    if node_dir:
        clean_parts.append(node_dir)
    clean_parts.append(str(codex_bin.parent))
    clean_parts.append(str(opencode_bin.parent))
    clean_path = os.pathsep.join(clean_parts)

    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k.upper()
        not in {
            "PATH",
            "SHELL",
            "MSYSTEM",
            "MINGW_PREFIX",
            "GIT_BASH",
            "CLAUDE_CODE_GIT_BASH_PATH",
        }
    }
    clean_env["PATH"] = clean_path

    bash_in_clean = shutil.which("bash", path=clean_path)
    sh_in_clean = shutil.which("sh", path=clean_path)

    checks = {}
    for label, cmd in [
        ("codex_version", [str(codex_bin), "--version"]),
        ("codex_app_server_help", [str(codex_bin), "app-server", "--help"]),
        ("opencode_version", [str(opencode_bin), "--version"]),
        ("opencode_serve_help", [str(opencode_bin), "serve", "--help"]),
    ]:
        res = run_cmd(cmd, env=clean_env, timeout=60)
        checks[label] = {
            "returncode": res.returncode,
            "stdout_head": res.stdout[:300],
            "stderr_head": res.stderr[:300],
        }

    codex_ok = checks["codex_version"]["returncode"] == 0 and checks["codex_app_server_help"]["returncode"] == 0
    opencode_ok = checks["opencode_version"]["returncode"] == 0 and checks["opencode_serve_help"]["returncode"] == 0

    return {
        "status": "tested",
        "bash_in_clean_path": bash_in_clean,
        "sh_in_clean_path": sh_in_clean,
        "codex_works_without_git_bash": codex_ok,
        "opencode_works_without_git_bash": opencode_ok,
        "checks": checks,
    }


def download_hermes_source(dest_dir: Path, tarball_override: Path | None) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    tarball = dest_dir / "hermes.tar.gz"
    if tarball_override and tarball_override.exists():
        shutil.copy2(tarball_override, tarball)
    else:
        import urllib.error
        import urllib.request

        last_err: Exception | None = None
        max_attempts = 8
        for attempt in range(max_attempts):
            req = urllib.request.Request(HERMES_URL, headers={"User-Agent": "rjdesktop-probe/1.0"})
            try:
                with urllib.request.urlopen(req, timeout=180) as resp, tarball.open("wb") as out:
                    shutil.copyfileobj(resp, out)
                last_err = None
                break
            except urllib.error.HTTPError as e:
                last_err = e
                if e.code not in (429, 500, 502, 503, 504) or attempt + 1 >= max_attempts:
                    raise
                retry_after = e.headers.get("Retry-After") if e.headers else None
                wait_s = (
                    int(retry_after)
                    if retry_after and retry_after.isdigit()
                    else 15 * (attempt + 1)
                )
                time.sleep(min(wait_s, 120))
            except urllib.error.URLError as e:
                last_err = e
                if attempt + 1 >= max_attempts:
                    raise
                time.sleep(15 * (attempt + 1))
        if last_err is not None:
            raise last_err

    digest = hashlib.sha256(tarball.read_bytes()).hexdigest()
    if digest != HERMES_SHA256:
        raise RuntimeError(f"Hermes tarball SHA256 mismatch: {digest} != {HERMES_SHA256}")

    src_dir = dest_dir / "app"
    if src_dir.exists():
        shutil.rmtree(src_dir)
    src_dir.mkdir(parents=True, exist_ok=True)
    res = run_cmd(["tar", "-xzf", str(tarball), "-C", str(src_dir), "--strip-components=1"])
    if res.returncode != 0:
        raise RuntimeError(f"Failed to extract hermes tarball: {res.stderr}")
    tarball.unlink()
    return src_dir


def find_standalone_python(python_root: Path) -> Path:
    def _is_exec(p: Path) -> bool:
        return p.is_file() and (
            p.name == "python.exe" or sys.platform == "win32" or os.access(p, os.X_OK)
        )

    def _allowed_nested(m: Path) -> bool:
        return (
            "install" in m.parts
            or m.parent.name in ("bin", "Scripts")
            or m.parent.parent == python_root
        )

    if sys.platform != "win32":
        direct_unix = python_root / "bin" / "python3"
        if _is_exec(direct_unix):
            return direct_unix
        for m in sorted(python_root.rglob("python3")):
            if _is_exec(m) and _allowed_nested(m):
                return m

    direct_win = python_root / "python.exe"
    if _is_exec(direct_win):
        return direct_win

    patterns = ["python.exe", "python3", "python"]
    for pat in patterns:
        matches = sorted(python_root.rglob(pat))
        for m in matches:
            if _is_exec(m) and _allowed_nested(m):
                return m
    raise RuntimeError(f"Could not locate standalone python executable under {python_root}")


def make_venv_relocatable(bundle_root: Path, venv_dir: Path, python_exe: Path) -> Path:
    """Create wrapper launchers inside bundle_root/bin so moving bundle_root requires no host paths."""
    bin_dir = bundle_root / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)

    # Rewrite pyvenv.cfg home to relative path inside bundle_root
    pyvenv_cfg = venv_dir / "pyvenv.cfg"
    if pyvenv_cfg.exists():
        lines = pyvenv_cfg.read_text(encoding="utf-8").splitlines()
        rel_py_home = os.path.relpath(python_exe.parent, venv_dir)
        new_lines = [
            f"home = {rel_py_home}" if line.startswith("home =") else line
            for line in lines
        ]
        pyvenv_cfg.write_text("\n".join(new_lines) + "\n", encoding="utf-8")

    # Remove host-absolute __editable__ finder files created by `uv sync`
    for pattern in ("__editable__*", "*hermes_agent*.pth"):
        for p in venv_dir.rglob(pattern):
            if p.is_file() or p.is_symlink():
                p.unlink()

    # On POSIX, replace absolute symlink venv/bin/python* with relative symlinks into bundle_root/python
    if sys.platform != "win32":
        venv_bin = venv_dir / "bin"
        if venv_bin.exists():
            for item in venv_bin.iterdir():
                if item.name.startswith("python") and item.is_symlink():
                    target = Path(os.readlink(item))
                    if target.is_absolute():
                        rel_target = os.path.relpath(python_exe, venv_bin)
                        item.unlink()
                        item.symlink_to(rel_target)

    # Create relocatable wrapper script for `hermes` and `hermes-python`
    if sys.platform == "win32":
        # Process .pth files (e.g. pywin32.pth for mcp on Windows) via sitecustomize.py in app/.
        sitecustomize = bundle_root / "app" / "sitecustomize.py"
        sitecustomize.write_text(
            "import os, site\n"
            "_sp = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'venv', 'Lib', 'site-packages'))\n"
            "if os.path.isdir(_sp):\n"
            "    site.addsitedir(_sp)\n",
            encoding="utf-8",
        )
        # Normalize BUNDLE_ROOT and invoke standalone python.exe directly instead of
        # venv/Scripts/python.exe (uv trampoline embeds the build-time absolute path).
        rel_py_exe = os.path.relpath(python_exe, bundle_root)
        cmd_body = (
            "@echo off\r\n"
            "setlocal\r\n"
            "for %%I in (\"%~dp0..\") do set \"RJ_BUNDLE_ROOT=%%~fI\"\r\n"
            "if not defined PYTHONDONTWRITEBYTECODE set \"PYTHONDONTWRITEBYTECODE=1\"\r\n"
            "set \"PYTHONPATH=%RJ_BUNDLE_ROOT%\\app;%RJ_BUNDLE_ROOT%\\venv\\Lib\\site-packages;%PYTHONPATH%\"\r\n"
            "set \"PATH=%RJ_BUNDLE_ROOT%\\venv\\Lib\\site-packages\\pywin32_system32;%PATH%\"\r\n"
            f"set \"RJ_PY=%RJ_BUNDLE_ROOT%\\{rel_py_exe}\"\r\n"
            "if not exist \"%RJ_PY%\" (\r\n"
            "  for /f \"delims=\" %%P in ('dir /b /s \"%RJ_BUNDLE_ROOT%\\python\\python.exe\" 2^>nul') do (\r\n"
            "    set \"RJ_PY=%%P\"\r\n"
            "    goto :rj_found_py\r\n"
            "  )\r\n"
            ")\r\n"
            ":rj_found_py\r\n"
        )
        hermes_cmd = bin_dir / "hermes.cmd"
        hermes_cmd.write_text(
            cmd_body + "\"%RJ_PY%\" -m hermes_cli.main %*\r\n",
            encoding="utf-8",
        )
        py_cmd = bin_dir / "hermes-python.cmd"
        py_cmd.write_text(
            cmd_body + "\"%RJ_PY%\" %*\r\n",
            encoding="utf-8",
        )
        return hermes_cmd

    hermes_sh = bin_dir / "hermes"
    hermes_sh.write_text(
        "#!/usr/bin/env sh\n"
        "set -eu\n"
        "SCRIPT_DIR=\"$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\"\n"
        "BUNDLE_ROOT=\"$(CDPATH= cd -- \"$SCRIPT_DIR/..\" && pwd)\"\n"
        "export PYTHONDONTWRITEBYTECODE=\"${PYTHONDONTWRITEBYTECODE:-1}\"\n"
        "export PYTHONPATH=\"$BUNDLE_ROOT/app${PYTHONPATH:+:$PYTHONPATH}\"\n"
        "exec \"$BUNDLE_ROOT/venv/bin/python\" -m hermes_cli.main \"$@\"\n",
        encoding="utf-8",
    )
    py_sh = bin_dir / "hermes-python"
    py_sh.write_text(
        "#!/usr/bin/env sh\n"
        "set -eu\n"
        "SCRIPT_DIR=\"$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\"\n"
        "BUNDLE_ROOT=\"$(CDPATH= cd -- \"$SCRIPT_DIR/..\" && pwd)\"\n"
        "export PYTHONDONTWRITEBYTECODE=\"${PYTHONDONTWRITEBYTECODE:-1}\"\n"
        "export PYTHONPATH=\"$BUNDLE_ROOT/app${PYTHONPATH:+:$PYTHONPATH}\"\n"
        "exec \"$BUNDLE_ROOT/venv/bin/python\" \"$@\"\n",
        encoding="utf-8",
    )
    for p in (hermes_sh, py_sh):
        p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hermes_sh


_TRANSIENT_HTTP_RE = re.compile(
    r"(?:status(?:\s*code)?[:=\s]+|http[\s/]+|client error \(|server error \(|returned\s+)(?:429|50[0-4])\b"
    r"|\b(?:429 too many requests|500 internal server error|502 bad gateway|503 service unavailable|504 gateway timeout)\b"
)

_TRANSIENT_NET_PHRASES = (
    "error sending request for url",
    "connection reset",
    "connection refused",
    "connection closed",
    "connection aborted",
    "broken pipe",
    "timed out",
    "operation timed out",
    "request timeout",
    "dns error",
    "failed to lookup address",
    "temporary failure in name resolution",
    "network is unreachable",
    "tls handshake",
    "unexpected eof",
    "stream error",
    "incomplete message",
)


def is_transient_uv_network_error(stdout: str, stderr: str) -> bool:
    """Returns True ONLY for transient HTTP 429/5xx or transport/network failures (P2-57)."""
    combined = f"{stdout}\n{stderr}".lower()
    if _TRANSIENT_HTTP_RE.search(combined):
        return True
    return any(phrase in combined for phrase in _TRANSIENT_NET_PHRASES)


def run_npm_install_with_retry(
    cmd: list[str],
    prefix_dir: Path | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = run_cmd,
    sleep_fn: Callable[[float], None] = time.sleep,
    max_attempts: int = 3,
) -> subprocess.CompletedProcess[str]:
    """Runs `npm install`, retrying ONLY on transient 429/5xx or network/timeout errors."""
    res: subprocess.CompletedProcess[str] | None = None
    for attempt in range(max_attempts):
        if attempt > 0 and prefix_dir is not None and prefix_dir.exists():
            shutil.rmtree(prefix_dir, ignore_errors=True)
            prefix_dir.mkdir(parents=True, exist_ok=True)
        try:
            res = runner(cmd, timeout=600)
        except subprocess.TimeoutExpired as exc:
            res = subprocess.CompletedProcess(
                cmd,
                124,
                stdout=(exc.stdout or "") if isinstance(exc.stdout, str) else "",
                stderr=f"npm install timed out after {exc.timeout}s",
            )
        if res.returncode == 0:
            return res
        combined = f"{res.stdout}\n{res.stderr}".lower()
        is_transient = is_transient_uv_network_error(res.stdout, res.stderr) or any(
            k in combined for k in ("econnreset", "etimedout", "eai_again", "enotfound", "socket hang up", "fetch failed")
        )
        if not is_transient or attempt + 1 >= max_attempts:
            return res
        sleep_fn(10 * (attempt + 1))
    assert res is not None
    return res


def run_uv_sync_with_retry(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str],
    runner: Callable[..., subprocess.CompletedProcess[str]] = run_cmd,
    sleep_fn: Callable[[float], None] = time.sleep,
    max_attempts: int = 3,
) -> subprocess.CompletedProcess[str]:
    """Runs `uv sync`, retrying ONLY on transient 429/5xx or network errors (P2-57)."""
    sync_res: subprocess.CompletedProcess[str] | None = None
    for attempt in range(max_attempts):
        sync_res = runner(cmd, cwd=cwd, env=env, timeout=900)
        if sync_res.returncode == 0:
            return sync_res
        if not is_transient_uv_network_error(sync_res.stdout, sync_res.stderr):
            raise RuntimeError(
                f"uv sync failed (non-transient error on attempt {attempt + 1}):\n"
                f"{sync_res.stdout}\n{sync_res.stderr}"
            )
        if attempt + 1 < max_attempts:
            sleep_fn(10 * (attempt + 1))
    assert sync_res is not None
    raise RuntimeError(f"uv sync failed after {max_attempts} attempts:\n{sync_res.stdout}\n{sync_res.stderr}")


def probe_codex_system_skills(codex_bin: Path, work_dir: Path) -> dict[str, Any]:
    """Verifies extracted `skills/.system` count (53) and manifest SHA-256 on real codex binary (P2-26)."""
    if not codex_bin.exists():
        return {
            "status": "missing_binary",
            "count": 0,
            "expected_count": LOCKED_CODEX_SYSTEM_SKILLS_COUNT,
            "manifest_sha256": None,
            "expected_sha256": LOCKED_CODEX_SYSTEM_SKILLS_MANIFEST_SHA256,
            "manifest_match": False,
        }

    probe_home = work_dir / "codex-skills-probe"
    if probe_home.exists():
        shutil.rmtree(probe_home)
    probe_home.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["CODEX_HOME"] = str(probe_home)
    init_line = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"clientInfo": {"name": "rj-probe", "version": "0.1"}},
        }
    ) + "\n"

    try:
        res = subprocess.run(
            [str(codex_bin), "app-server", "--listen", "stdio://"],
            input=init_line,
            env=env,
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=30,
            check=False,
        )
    except Exception as exc:
        return {
            "status": f"error: {exc}",
            "count": 0,
            "expected_count": LOCKED_CODEX_SYSTEM_SKILLS_COUNT,
            "manifest_sha256": None,
            "expected_sha256": LOCKED_CODEX_SYSTEM_SKILLS_MANIFEST_SHA256,
            "manifest_match": False,
        }

    sys_dir = probe_home / "skills" / ".system"
    if not sys_dir.is_dir():
        return {
            "status": f"missing_skills_dir (rc={res.returncode})",
            "count": 0,
            "expected_count": LOCKED_CODEX_SYSTEM_SKILLS_COUNT,
            "manifest_sha256": None,
            "expected_sha256": LOCKED_CODEX_SYSTEM_SKILLS_MANIFEST_SHA256,
            "manifest_match": False,
            "stderr_head": res.stderr[:300],
        }

    items: list[tuple[str, str]] = []
    for fp in sys_dir.rglob("*"):
        if fp.is_file() and not fp.is_symlink():
            rel = fp.relative_to(sys_dir).as_posix()
            digest = hashlib.sha256(fp.read_bytes()).hexdigest()
            items.append((rel, digest))
    items.sort()
    manifest_input = "\n".join(f"{r}:{h}" for r, h in items)
    manifest_sha256 = hashlib.sha256(manifest_input.encode("utf-8")).hexdigest()
    matched = (
        len(items) == LOCKED_CODEX_SYSTEM_SKILLS_COUNT
        and manifest_sha256 == LOCKED_CODEX_SYSTEM_SKILLS_MANIFEST_SHA256
    )

    shutil.rmtree(probe_home, ignore_errors=True)
    return {
        "status": "verified" if matched else "mismatch",
        "binary": str(codex_bin),
        "count": len(items),
        "expected_count": LOCKED_CODEX_SYSTEM_SKILLS_COUNT,
        "manifest_sha256": manifest_sha256,
        "expected_sha256": LOCKED_CODEX_SYSTEM_SKILLS_MANIFEST_SHA256,
        "manifest_match": matched,
        "rc": res.returncode,
    }


def probe_hermes_relocatable(work_dir: Path, tarball_override: Path | None) -> dict[str, Any]:
    uv = resolve_uv()
    build_dir = work_dir / "build"
    relocated_root = work_dir / "relocated"
    for d in (build_dir, relocated_root):
        if d.exists():
            shutil.rmtree(d)

    bundle_build = build_dir / "hermes-bundle"
    python_dir = bundle_build / "python"
    venv_dir = bundle_build / "venv"
    python_dir.mkdir(parents=True, exist_ok=True)

    # 1. Install standalone Python inside bundle_build/python
    py_install_res = run_cmd(
        [uv, "python", "install", PYTHON_VERSION, "--install-dir", str(python_dir)]
    )
    if py_install_res.returncode != 0:
        raise RuntimeError(f"uv python install failed: {py_install_res.stderr}")

    standalone_py = find_standalone_python(python_dir)

    # 2. Extract locked hermes-agent source into bundle_build/app
    app_dir = download_hermes_source(bundle_build, tarball_override)

    # 3. Sync locked dependencies into bundle_build/venv (retry only on transient 429/5xx/network errors)
    sync_env = os.environ.copy()
    sync_env["UV_PYTHON_INSTALL_DIR"] = str(python_dir)
    sync_env["UV_PROJECT_ENVIRONMENT"] = str(venv_dir)
    run_uv_sync_with_retry(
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

    # Trim non-runtime test/website/contributor directories from app_dir
    for trim_dir in ("tests", "website", "contributors", "docs"):
        td = app_dir / trim_dir
        if td.exists():
            shutil.rmtree(td)

    # 4. Make venv relocatable and generate wrapper launchers
    make_venv_relocatable(bundle_build, venv_dir, standalone_py)

    # 5. Relocate bundle to a completely different path and delete build_dir
    relocated_bundle = relocated_root / "hermes-bundle"
    relocated_root.mkdir(parents=True, exist_ok=True)
    shutil.move(str(bundle_build), str(relocated_bundle))
    shutil.rmtree(build_dir, ignore_errors=True)

    # 6. Verify isolated execution from relocated path
    ext = ".cmd" if sys.platform == "win32" else ""
    hermes_launcher = relocated_bundle / "bin" / f"hermes{ext}"
    py_launcher = relocated_bundle / "bin" / f"hermes-python{ext}"

    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k not in {"VIRTUAL_ENV", "PYTHONPATH", "PYTHONHOME", "UV_PYTHON", "UV_PROJECT_ENVIRONMENT"}
    }
    clean_env["HERMES_HOME"] = str(work_dir / "hermes-verify-home")

    ver_res = run_cmd([str(hermes_launcher), "--version"], env=clean_env, timeout=120)
    import_code = (
        "import sys, mcp, anthropic, hermes_cli.gateway_client; "
        "print('EXE=' + sys.executable); "
        "print('MCP=' + mcp.__file__); "
        "print('HERMES=' + hermes_cli.gateway_client.__file__); "
        "print('HERMES_RELOCATE_OK')"
    )
    imp_res = run_cmd([str(py_launcher), "-c", import_code], env=clean_env, timeout=120)

    relocated_ok = (
        ver_res.returncode == 0
        and imp_res.returncode == 0
        and "HERMES_RELOCATE_OK" in imp_res.stdout
        and str(relocated_bundle.resolve()).lower() in imp_res.stdout.lower()
    )
    if not relocated_ok:
        print(
            f"DEBUG hermes verify: ver_rc={ver_res.returncode} imp_rc={imp_res.returncode} "
            f"imp_out={imp_res.stdout!r} imp_err={imp_res.stderr!r}",
            file=sys.stderr,
        )

    return {
        "commit": HERMES_COMMIT,
        "python_version": PYTHON_VERSION,
        "extras": ["anthropic", "mcp"],
        "relocated_path": str(relocated_bundle),
        "version_rc": ver_res.returncode,
        "version_output": ver_res.stdout.strip() or ver_res.stderr.strip(),
        "import_rc": imp_res.returncode,
        "import_output": imp_res.stdout.strip(),
        "import_stderr": imp_res.stderr.strip(),
        "relocated_verify_ok": relocated_ok,
        "stats_total": dir_stats(relocated_bundle),
        "stats_python": dir_stats(relocated_bundle / "python"),
        "stats_venv": dir_stats(relocated_bundle / "venv"),
        "stats_app": dir_stats(relocated_bundle / "app"),
    }


def render_markdown(manifest: dict[str, Any]) -> str:
    t = manifest["target"]
    tauri = manifest["tauri_shell"]
    ns = manifest["node_sidecars"]
    hermes = manifest.get("hermes_bundle")
    win_bash = manifest["windows_git_bash"]

    lines = [
        f"# Packaging Probe Report ({t})",
        "",
        f"- Platform: `{manifest['platform']}` / Arch: `{manifest['machine']}`",
        f"- Tauri Shell: `{tauri['path']}` — **{tauri['mb']} MB** (`{tauri['arch']}`)",
        "",
        "## Sidecar & Dependency Inventory (Uncompressed)",
        "",
        "| Component | Version / Pin | Status | Size (MB) | Files |",
        "|---|---|---|---:|---:|",
        f"| Tauri Shell (`rjdesktop-app`) | `0.1.0` | {'OK' if tauri['exists'] else 'MISSING'} | {tauri['mb']} | {tauri['files']} |",
        f"| Codex CLI | `{ns['codex']['package']}` | {'OK' if ns['codex']['install_ok'] else 'FAIL'} | {ns['codex']['stats']['mb']} | {ns['codex']['stats']['files']} |",
        f"| OpenCode CLI | `{ns['opencode']['package']}` | {'OK' if ns['opencode']['install_ok'] else 'FAIL'} | {ns['opencode']['stats']['mb']} | {ns['opencode']['stats']['files']} |",
        f"| OpenCode Plugin Pre-stage | `{ns['opencode_plugin_prestage']['package']}` ({ns['opencode_plugin_prestage']['resolved_version']}) | {'OK' if ns['opencode_plugin_prestage']['install_ok'] else 'FAIL'} | {ns['opencode_plugin_prestage']['stats']['mb']} | {ns['opencode_plugin_prestage']['stats']['files']} |",
    ]
    if hermes:
        lines.append(
            f"| Hermes Python Closure (`+anthropic,+mcp`) | `{hermes['commit'][:8]}` / Py {hermes['python_version']} | {'OK' if hermes['relocated_verify_ok'] else 'FAIL'} | {hermes['stats_total']['mb']} | {hermes['stats_total']['files']} |"
        )
        lines.extend(
            [
                "",
                "## Hermes Relocatable Closure Details",
                f"- Version output: `{hermes['version_output']}`",
                f"- Relocated import verified: `{hermes['relocated_verify_ok']}`",
                f"- Breakdown: `python/` = {hermes['stats_python']['mb']} MB, `venv/` = {hermes['stats_venv']['mb']} MB, `app/` = {hermes['stats_app']['mb']} MB",
            ]
        )

    lines.extend(["", "## Windows Git Bash Dependency Probe"])
    if win_bash["status"] == "tested":
        lines.extend(
            [
                f"- `bash` in clean PATH: `{win_bash['bash_in_clean_path']}`",
                f"- Codex works without Git Bash: **{win_bash['codex_works_without_git_bash']}**",
                f"- OpenCode works without Git Bash: **{win_bash['opencode_works_without_git_bash']}**",
            ]
        )
    else:
        lines.append(f"- {win_bash['reason']}")

    codex_skills = manifest.get("codex_system_skills")
    if codex_skills:
        lines.extend(
            [
                "",
                "## Codex System Skills Manifest Probe (P2-26)",
                f"- Status: `{codex_skills['status']}`",
                f"- File count: **{codex_skills['count']}** (expected `{codex_skills['expected_count']}`)",
                f"- Manifest SHA-256: `{codex_skills['manifest_sha256']}`",
                f"- Expected SHA-256: `{codex_skills['expected_sha256']}`",
                f"- Match: **{codex_skills['manifest_match']}**",
            ]
        )

    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", default=detect_target())
    parser.add_argument("--work-dir", default=None)
    parser.add_argument("--tauri-bin", default=None)
    parser.add_argument("--hermes-tarball", default=None)
    parser.add_argument("--skip-hermes", action="store_true")
    parser.add_argument("--report-json", default=None)
    parser.add_argument("--report-md", default=None)
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[2]
    work_dir = (
        Path(args.work_dir)
        if args.work_dir
        else repo_root / "target" / "packaging-probe" / args.target
    ).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)

    tauri = probe_tauri_shell(repo_root, args.tauri_bin)
    node_sidecars = probe_node_sidecars(work_dir)
    win_bash = probe_windows_git_bash(node_sidecars["codex_bin"], node_sidecars["opencode_bin"])
    codex_skills = probe_codex_system_skills(node_sidecars["codex_bin"], work_dir)

    hermes = None
    if not args.skip_hermes:
        tarball = Path(args.hermes_tarball) if args.hermes_tarball else None
        hermes = probe_hermes_relocatable(work_dir, tarball)

    # Strip non-JSON-serializable Path objects
    ns_json = {
        k: v
        for k, v in node_sidecars.items()
        if k not in {"codex_dir", "opencode_dir", "codex_bin", "opencode_bin"}
    }

    manifest = {
        "target": args.target,
        "platform": sys.platform,
        "machine": platform.machine(),
        "tauri_shell": tauri,
        "node_sidecars": ns_json,
        "hermes_bundle": hermes,
        "windows_git_bash": win_bash,
        "codex_system_skills": codex_skills,
    }

    report_json = Path(args.report_json) if args.report_json else work_dir / "probe-manifest.json"
    report_md = Path(args.report_md) if args.report_md else work_dir / "probe-report.md"
    report_json.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    md_text = render_markdown(manifest)
    report_md.write_text(md_text, encoding="utf-8")

    print(md_text)

    if not tauri["exists"]:
        print("ERROR: Tauri shell binary not found", file=sys.stderr)
        return 1
    if tauri.get("dist_index_exists") and not tauri.get("custom_protocol_ok"):
        print(
            "ERROR: Tauri shell binary is missing embedded frontend or retains 127.0.0.1:1420 devUrl (P1-32)",
            file=sys.stderr,
        )
        return 1
    if not node_sidecars["codex"]["install_ok"] or not node_sidecars["opencode"]["install_ok"]:
        print("ERROR: Codex or OpenCode sidecar install failed", file=sys.stderr)
        return 1
    if not codex_skills["manifest_match"]:
        print("ERROR: Codex skills/.system manifest mismatch (P2-26)", file=sys.stderr)
        return 1
    if not node_sidecars["opencode_plugin_prestage"]["package_json_exists"]:
        print("ERROR: OpenCode plugin prestage failed", file=sys.stderr)
        return 1
    if hermes and not hermes["relocated_verify_ok"]:
        print("ERROR: Hermes relocatable closure verification failed", file=sys.stderr)
        return 1
    if win_bash["status"] == "tested" and (
        not win_bash["codex_works_without_git_bash"] or not win_bash["opencode_works_without_git_bash"]
    ):
        print("WARN: Codex or OpenCode failed without Git Bash (recorded in manifest)", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
