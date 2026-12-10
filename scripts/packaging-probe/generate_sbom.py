#!/usr/bin/env python3
"""Generate CycloneDX 1.5 SBOM, Third-Party Notices, and GPL/LGPL Copyleft Obligations
for RJDeskTop target installers (01 §11, 04 D01, 06 §10.1, Step 36).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
REQUIRED_TARGETS = ("macos-arm64", "macos-x86_64", "windows-x64")

STRONG_COPYLEFT_ONLY = ("GPL-2.0-only", "GPL-3.0-only", "GPL-2.0-or-later", "GPL-3.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_rust_dependencies(repo_root: Path) -> list[dict[str, Any]]:
    cmd = ["cargo", "metadata", "--format-version", "1", "--locked"]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        stderr_excerpt = (exc.stderr or "").strip()[:500]
        raise RuntimeError(
            f"command {cmd!r} failed with exit code {exc.returncode}: {stderr_excerpt}"
        ) from exc
    if proc.returncode != 0:
        stderr_excerpt = (proc.stderr or "").strip()[:500]
        raise RuntimeError(
            f"command {cmd!r} failed with exit code {proc.returncode}: {stderr_excerpt}"
        )
    stdout_text = proc.stdout or ""
    if not stdout_text.strip():
        stderr_excerpt = (proc.stderr or "").strip()[:500]
        raise RuntimeError(
            f"command {cmd!r} produced empty stdout (exit code {proc.returncode}): {stderr_excerpt}"
        )
    meta = json.loads(stdout_text)
    items: list[dict[str, Any]] = []
    for pkg in meta.get("packages", []):
        if not pkg.get("source"):
            continue
        lic = pkg.get("license") or pkg.get("license_file") or "UNKNOWN"
        items.append(
            {
                "ecosystem": "cargo",
                "name": pkg["name"],
                "version": pkg["version"],
                "license": lic,
                "purl": f"pkg:cargo/{pkg['name']}@{pkg['version']}",
                "source": pkg.get("repository") or pkg.get("source"),
            }
        )
    items.sort(key=lambda x: (x["name"], x["version"]))
    return items


def collect_npm_dependencies(lock_path: Path, scope: str) -> list[dict[str, Any]]:
    if not lock_path.is_file():
        return []
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    packages = lock.get("packages", {})
    items: list[dict[str, Any]] = []
    for pkg_path, info in packages.items():
        if not pkg_path or not isinstance(info, dict):
            continue
        name = info.get("name")
        if not name:
            if "node_modules/" in pkg_path:
                name = pkg_path.split("node_modules/")[-1]
            else:
                continue
        ver = info.get("version") or "0.0.0"
        lic = info.get("license") or "UNKNOWN"
        if isinstance(lic, list):
            lic = " OR ".join(str(x) for x in lic)
        elif isinstance(lic, dict):
            lic = str(lic.get("type") or "UNKNOWN")
        items.append(
            {
                "ecosystem": "npm",
                "scope": scope,
                "name": name,
                "version": ver,
                "license": str(lic),
                "purl": f"pkg:npm/{name}@{ver}",
                "resolved": info.get("resolved", ""),
                "integrity": info.get("integrity", ""),
            }
        )
    items.sort(key=lambda x: (x["name"], x["version"]))
    return items


def collect_staged_node_modules_licenses(node_modules_dir: Path, scope: str) -> list[dict[str, Any]]:
    if not node_modules_dir.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for pkg_json in sorted(node_modules_dir.rglob("package.json")):
        if "/test/" in pkg_json.as_posix() or "/tests/" in pkg_json.as_posix():
            continue
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8"))
        except Exception:
            continue
        name = data.get("name")
        ver = data.get("version")
        if not name or not ver:
            continue
        lic = data.get("license") or "UNKNOWN"
        if isinstance(lic, dict):
            lic = lic.get("type") or "UNKNOWN"
        elif isinstance(lic, list):
            lic = " OR ".join(str(x.get("type", x) if isinstance(x, dict) else x) for x in lic)
        items.append(
            {
                "ecosystem": "npm",
                "scope": scope,
                "name": str(name),
                "version": str(ver),
                "license": str(lic),
                "purl": f"pkg:npm/{name}@{ver}",
            }
        )
    dedup = {(i["name"], i["version"]): i for i in items}
    return [dedup[k] for k in sorted(dedup)]


def collect_uv_lock_packages(uv_lock_path: Path) -> list[dict[str, Any]]:
    if not uv_lock_path.is_file():
        return []
    text = uv_lock_path.read_text(encoding="utf-8", errors="replace")
    items: list[dict[str, Any]] = []
    cur_name: str | None = None
    cur_ver: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line == "[[package]]":
            if cur_name and cur_ver:
                items.append(
                    {
                        "ecosystem": "pypi",
                        "name": cur_name,
                        "version": cur_ver,
                        "license": "Declared in hermes-agent uv.lock (see dist-info METADATA when staged)",
                        "purl": f"pkg:pypi/{cur_name}@{cur_ver}",
                    }
                )
            cur_name = None
            cur_ver = None
            continue
        m_name = re.match(r'^name\s*=\s*"([^"]+)"$', line)
        if m_name:
            cur_name = m_name.group(1)
            continue
        m_ver = re.match(r'^version\s*=\s*"([^"]+)"$', line)
        if m_ver:
            cur_ver = m_ver.group(1)
            continue
    if cur_name and cur_ver:
        items.append(
            {
                "ecosystem": "pypi",
                "name": cur_name,
                "version": cur_ver,
                "license": "Declared in hermes-agent uv.lock (see dist-info METADATA when staged)",
                "purl": f"pkg:pypi/{cur_name}@{cur_ver}",
            }
        )
    items.sort(key=lambda x: (x["name"], x["version"]))
    return items


def collect_staged_python_dist_info(runtime_root: Path) -> dict[str, str]:
    licenses: dict[str, str] = {}
    hermes_venv = runtime_root / "hermes" / "venv"
    if not hermes_venv.is_dir():
        return licenses
    for meta_file in hermes_venv.rglob("METADATA"):
        if ".dist-info" not in meta_file.as_posix():
            continue
        pkg_name = None
        pkg_lic = None
        pkg_classifiers: list[str] = []
        for line in meta_file.read_text(encoding="utf-8", errors="replace").splitlines():
            if line == "":
                break
            if line.startswith("Name: "):
                pkg_name = line[len("Name: ") :].strip().lower()
            elif line.startswith("License-Expression: "):
                pkg_lic = line[len("License-Expression: ") :].strip()
            elif line.startswith("License: ") and not pkg_lic:
                val = line[len("License: ") :].strip()
                if val and val != "UNKNOWN" and len(val) < 120:
                    pkg_lic = val
            elif line.startswith("Classifier: License :: OSI Approved :: "):
                pkg_classifiers.append(line.split("License :: OSI Approved :: ")[-1].strip())
        if pkg_name:
            licenses[pkg_name] = pkg_lic or ("; ".join(pkg_classifiers) if pkg_classifiers else "UNKNOWN")
    return licenses


def classify_copyleft_findings(components: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    strong_only: list[dict[str, Any]] = []
    dual_or_lgpl: list[dict[str, Any]] = []
    weak_copyleft: list[dict[str, Any]] = []
    for comp in components:
        lic = str(comp.get("license", ""))
        upper = lic.upper()
        if any(tok in upper for tok in ("GPL", "AGPL")):
            if " OR " in upper or "LGPL" in upper:
                dual_or_lgpl.append(comp)
            else:
                strong_only.append(comp)
        elif "MPL-" in upper or "CDDL" in upper or "EPL-" in upper:
            weak_copyleft.append(comp)
    return {
        "strong_copyleft_only": strong_only,
        "dual_or_lgpl": dual_or_lgpl,
        "weak_copyleft": weak_copyleft,
    }


def generate_sbom_for_target(
    *,
    repo_root: Path,
    target: str,
    out_dir: Path,
    runtime_root: Path | None = None,
    uv_lock_path: Path | None = None,
    webview2_installer_path: Path | None = None,
    app_version: str = "0.1.0",
) -> dict[str, Any]:
    manifest = json.loads((repo_root / "contracts" / "runtime-manifest.json").read_text(encoding="utf-8"))
    out_dir.mkdir(parents=True, exist_ok=True)

    rust_deps = collect_rust_dependencies(repo_root)
    npm_desktop_deps = collect_npm_dependencies(repo_root / "apps" / "desktop" / "package-lock.json", "desktop-frontend")

    staged_plugin_deps: list[dict[str, Any]] = []
    staged_py_licenses: dict[str, str] = {}
    resolved_uv_lock = uv_lock_path
    if runtime_root and runtime_root.is_dir():
        staged_plugin_deps = collect_staged_node_modules_licenses(
            runtime_root / "opencode-plugins" / "node_modules", "opencode_plugin_deps"
        )
        staged_py_licenses = collect_staged_python_dist_info(runtime_root)
        cand_uv = runtime_root / "hermes" / "app" / "uv.lock"
        if cand_uv.is_file():
            resolved_uv_lock = cand_uv

    python_deps = collect_uv_lock_packages(resolved_uv_lock) if resolved_uv_lock else []
    for p in python_deps:
        norm = p["name"].lower().replace("_", "-")
        if norm in staged_py_licenses:
            p["license"] = staged_py_licenses[norm]
        elif p["name"].lower() in staged_py_licenses:
            p["license"] = staged_py_licenses[p["name"].lower()]

    bundled_runtime_entries: list[dict[str, Any]] = []
    for comp in manifest["components"]:
        spec = comp["targets"][target]
        bundled_runtime_entries.append(
            {
                "ecosystem": "bundled-runtime",
                "id": comp["id"],
                "name": comp["display_name"],
                "version": spec["version"],
                "license": spec["license"],
                "source_url": spec["source_url"],
                "sha256": spec["sha256"],
                "install_path": spec["install_path"],
                "entrypoint": spec["entrypoint"],
            }
        )

    if target == "windows-x64":
        wv2_sha = sha256_file(webview2_installer_path) if (webview2_installer_path and webview2_installer_path.is_file()) else "resolved-at-installer-build"
        bundled_runtime_entries.append(
            {
                "ecosystem": "windows-redist",
                "id": "webview2_offline_installer",
                "name": "Microsoft Edge WebView2 Evergreen Standalone Installer (x64)",
                "version": "Evergreen",
                "license": "Proprietary (Microsoft Edge WebView2 Redistributable Terms)",
                "source_url": "https://go.microsoft.com/fwlink/?linkid=2124701",
                "sha256": wv2_sha,
                "install_path": "MicrosoftEdgeWebView2RuntimeInstallerX64.exe",
                "entrypoint": "MicrosoftEdgeWebView2RuntimeInstallerX64.exe",
            }
        )

    # Enforce zero strong GPL/AGPL in linked/embedded app dependencies (Rust, npm, PyPI).
    # Bundled `git` is an external standalone GPL-2.0 CLI tool invoked strictly out-of-process
    # via `ManagedGitService` and documented in Section 6 below.
    linked_deps = rust_deps + npm_desktop_deps + staged_plugin_deps + python_deps
    linked_copyleft = classify_copyleft_findings(linked_deps)
    if linked_copyleft["strong_copyleft_only"]:
        names = [f"{c['name']}@{c['version']} ({c['license']})" for c in linked_copyleft["strong_copyleft_only"]]
        raise RuntimeError(f"Unexpected strong GPL-only/AGPL linked dependency detected: {names}")

    all_scanned = linked_deps + bundled_runtime_entries
    copyleft = classify_copyleft_findings(all_scanned)
    strong_non_git = [c for c in copyleft["strong_copyleft_only"] if c.get("id") != "git"]
    if strong_non_git:
        names = [f"{c['name']}@{c['version']} ({c['license']})" for c in strong_non_git]
        raise RuntimeError(f"Unexpected strong GPL-only/AGPL bundled component detected: {names}")

    cdx_components: list[dict[str, Any]] = []
    for item in all_scanned:
        comp_obj: dict[str, Any] = {
            "type": "library" if item["ecosystem"] in ("cargo", "npm", "pypi") else "application",
            "name": item["name"],
            "version": item["version"],
            "licenses": [{"license": {"name": item["license"]}}],
        }
        if item.get("purl"):
            comp_obj["purl"] = item["purl"]
        if item.get("sha256"):
            comp_obj["hashes"] = [{"alg": "SHA-256", "content": item["sha256"]}]
        cdx_components.append(comp_obj)

    sbom_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:rjdesktop-{target}-{app_version}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {
                "type": "application",
                "name": "RJDeskTop",
                "version": app_version,
                "licenses": [{"license": {"name": "PROPRIETARY"}}],
            },
            "properties": [
                {"name": "rjdesktop:target", "value": target},
                {"name": "rjdesktop:manifest_version", "value": manifest["manifest_version"]},
                {"name": "rjdesktop:rust_crates_count", "value": str(len(rust_deps))},
                {"name": "rjdesktop:npm_desktop_count", "value": str(len(npm_desktop_deps))},
                {"name": "rjdesktop:opencode_plugin_deps_count", "value": str(len(staged_plugin_deps))},
                {"name": "rjdesktop:python_uv_lock_count", "value": str(len(python_deps))},
                {"name": "rjdesktop:bundled_runtime_count", "value": str(len(bundled_runtime_entries))},
            ],
        },
        "components": cdx_components,
    }

    sbom_path = out_dir / f"sbom-{target}.cdx.json"
    sbom_path.write_text(json.dumps(sbom_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Write explicit GPL / LGPL / Copyleft Obligations & Third-Party Notice document
    chromium_spec = next(c["targets"][target] for c in manifest["components"] if c["id"] == "chromium")
    font_spec = next(c["targets"][target] for c in manifest["components"] if c["id"] == "pdf_font")
    git_spec = next(c["targets"][target] for c in manifest["components"] if c["id"] == "git")

    dual_lines = "\n".join(
        f"- `{c['ecosystem']}` `{c['name']}@{c['version']}` — declared `{c['license']}` (distributed under permissive election `MIT` / `Apache-2.0` where dual/tri-licensed)"
        for c in copyleft["dual_or_lgpl"]
    ) or "- None detected."
    weak_lines = "\n".join(
        f"- `{c['ecosystem']}` `{c['name']}@{c['version']}` — `{c['license']}` (file-level weak copyleft; source link preserved in Cargo/npm metadata)"
        for c in copyleft["weak_copyleft"]
    ) or "- None detected."

    gpl_md = f"""# RJDeskTop GPL / LGPL & Third-Party Compliance Obligations ({target})

- Generated at: `{sbom_doc['metadata']['timestamp']}`
- Target: `{target}`
- Runtime Manifest Version: `{manifest['manifest_version']}`
- Policy Reference: `docs/01-rjdesktop-proposal.md` §11, `docs/04-delivery-and-decisions.md` D01, `docs/06-v1.0-revision.md` §10.1

## 1. D01 Enterprise Internal-Use Boundary

- Per D01, v0.1.0 is for internal enterprise deployment only and is not distributed to external customers.
- Internal deployment does NOT waive third-party copyright notices, license preservation, or LGPL/copyleft source-access requirements.

## 2. Chromium / Chrome for Testing Multimedia & Codec Obligations

- Component: `chromium` (`Google Chrome for Testing` `{chromium_spec['version']}`)
- License: `{chromium_spec['license']}`
- Source URL: `{chromium_spec['source_url']}`
- Archive SHA-256: `{chromium_spec['sha256']}`
- **LGPL / BSD Codec & Subcomponent Obligations**:
  1. Chrome for Testing includes Chromium BSD-3-Clause code and LGPL-2.1+ multimedia libraries (including FFmpeg / libavcodec / libavformat / libswresample subsets used by Chromium).
  2. Notice & Credits preservation: The bundled Chromium directory (`runtime/chromium/`) MUST retain Chromium's `LICENSES.chromium.html` / `CREDITS.html` / `Credits.html` notice files unmodified inside the installer payload.
  3. Re-linking / Source availability: Chromium is invoked strictly as an external out-of-process child executable via CDP (`--remote-debugging-pipe`), NOT statically linked into `rjdesktop-app`. Corresponding Chromium/FFmpeg source revisions are identified by version `{chromium_spec['version']}` (`https://chromium.googlesource.com/chromium/src.git/+/{chromium_spec['version']}`).
  4. Google Chrome Terms: Chrome for Testing binaries remain subject to Google Chrome Terms of Service; if external customer redistribution is ever requested in the future, replace Chrome for Testing with a self-built Chromium distribution or obtain legal sign-off.

## 3. Windows Git Bash / MSYS2 Evaluation (06 §10.1, A11)

- **Historical Requirement**: v0.9 required Git Bash/MSYS2 (`GPL-2.0` / `GPL-3.0` / `LGPL`) on Windows for Claude Code (`CLAUDE_CODE_GIT_BASH_PATH`).
- **v1.0 Status**: Claude Code was removed in v1.0 (`06 §10.1`). Step 9 Packaging Probe on `windows-latest` confirmed Codex `{manifest['components'][0]['targets']['windows-x64']['version']}` and OpenCode `{manifest['components'][1]['targets']['windows-x64']['version']}` execute `--version`, `app-server --help`, and `serve --help` with `bash_in_clean_path = null` and `sh_in_clean_path = null`.
- **Current Decision**: Windows Git Bash / MSYS2 is **NOT bundled** in v0.1.0 installers, avoiding GPL-2.0/GPL-3.0 toolchain redistribution obligations.
- **Step 38 Contingency**: If Step 38 clean-machine Windows testing reveals any developer/test Shell workflow requiring Git Bash, we will either bind a controlled Git Bash path with full GPL written-offer & source archive mirror or restrict the affected workflow per 06 §10.1.

## 4. Bundled SIL OFL-1.1 Font

- Component: `pdf_font` (`LXGWWenKaiLite-Regular.ttf` v`{font_spec['version']}`)
- License: `OFL-1.1` (`SIL Open Font License 1.1`)
- Obligation: Retain font copyright and `OFL-1.1` notice in `THIRD-PARTY-NOTICES.md`; do not rename the font to claim Reserved Font Name ownership; embedding in exported PDFs is explicitly permitted by OFL-1.1.

## 5. Dual-Licensed / LGPL & Weak-Copyleft Dependency Scan

- **Strong GPL-only / AGPL linked dependencies detected**: `0` (verified across {len(rust_deps)} Rust crates, {len(npm_desktop_deps)} desktop npm packages, {len(staged_plugin_deps)} staged plugin npm packages, and {len(python_deps)} Python uv.lock packages).
- **Standalone GPL-2.0-only out-of-process tool**: `git` (`{git_spec['version']}`, documented in Section 6).

### Dual/Tri-licensed (`LGPL` alternative elected as `MIT`/`Apache-2.0`)
{dual_lines}

### File-level Weak Copyleft (`MPL-2.0` / `CDDL` / `EPL`)
{weak_lines}

## 6. Bundled Git (`GPL-2.0-only`, P1-35)

- Component: `git` (`{"MinGit (Git for Windows)" if target == "windows-x64" else "dugite-native (relocatable Git for macOS)"}` `{git_spec['version']}`)
- License: `{git_spec['license']}`
- Source URL: `{git_spec['source_url']}`
- Archive SHA-256: `{git_spec['sha256']}`
- **GPL-2.0-only Compliance Obligations**:
  1. **Out-of-process execution boundary**: `rjdesktop-app` and `rj-managed-git` NEVER link `libgit2` or Git GPL object code into the application binary; `ManagedGitService` spawns the bundled `git` binary strictly as a separate OS child process via `std::process::Command` with `GIT_ASKPASS` IPC.
  2. **License & notice preservation**: The bundled `runtime/git/` directory retains upstream `COPYING` / `LICENSE` / `etc/package-versions.txt` / `share/doc/` notices unmodified inside the installer payload, and `THIRD-PARTY-NOTICES-{target}.md` lists the exact version and SHA-256.
  3. **Source code availability / written offer**: Under GPL-2.0 §3, internal and enterprise recipients may obtain the exact corresponding Git source code (and MinGit / dugite-native build scripts) for version `{git_spec['version']}` from the pinned upstream release tag (`https://github.com/git-for-windows/git/releases/tag/v{git_spec['version']}` / `https://github.com/desktop/dugite-native/releases/tag/v{git_spec['version']}`) or upon request from the enterprise distribution maintainer for at least three years (`written offer`).
"""
    gpl_path = out_dir / f"GPL-LGPL-OBLIGATIONS-{target}.md"
    gpl_path.write_text(gpl_md, encoding="utf-8")

    # Write concise human-readable THIRD-PARTY-NOTICES.md
    bundled_rows = "\n".join(
        f"| `{b['id']}` | {b['name']} | `{b['version']}` | {b['license']} | `{b['sha256'][:16]}...` |"
        for b in bundled_runtime_entries
    )
    notices_md = f"""# RJDeskTop Third-Party Software Notices ({target})

RJDeskTop v{app_version} ({target}) bundles the following third-party runtimes and libraries.
Full machine-readable CycloneDX 1.5 SBOM: `sbom-{target}.cdx.json`.
Copyleft & GPL/LGPL analysis: `GPL-LGPL-OBLIGATIONS-{target}.md`.

## Bundled Runtimes & Components

| ID | Component | Version | License | SHA-256 (prefix) |
|---|---|---|---|---|
{bundled_rows}

## Dependency Counts

- Rust workspace external crates (`Cargo.lock`): **{len(rust_deps)}**
- Desktop frontend npm packages (`apps/desktop/package-lock.json`): **{len(npm_desktop_deps)}**
- OpenCode pre-staged plugin npm packages: **{len(staged_plugin_deps)}**
- Hermes Python closure packages (`uv.lock`): **{len(python_deps)}**
"""
    notices_path = out_dir / f"THIRD-PARTY-NOTICES-{target}.md"
    notices_path.write_text(notices_md, encoding="utf-8")

    return {
        "target": target,
        "sbom_path": str(sbom_path),
        "gpl_obligations_path": str(gpl_path),
        "notices_path": str(notices_path),
        "counts": {
            "rust": len(rust_deps),
            "npm_desktop": len(npm_desktop_deps),
            "opencode_plugin_deps": len(staged_plugin_deps),
            "python_uv_lock": len(python_deps),
            "bundled_runtime": len(bundled_runtime_entries),
            "strong_copyleft_only": len(linked_copyleft["strong_copyleft_only"]),
            "bundled_gpl_out_of_process": 1,
            "dual_or_lgpl": len(copyleft["dual_or_lgpl"]),
            "weak_copyleft": len(copyleft["weak_copyleft"]),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate RJDeskTop SBOM and GPL/LGPL notices")
    parser.add_argument("--target", choices=REQUIRED_TARGETS, required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--runtime-root", help="Optional staged runtime directory")
    parser.add_argument("--uv-lock", help="Optional path to Hermes uv.lock")
    parser.add_argument("--webview2-installer", help="Optional path to Windows WebView2 offline installer")
    parser.add_argument("--app-version", default="0.1.0")
    args = parser.parse_args()

    res = generate_sbom_for_target(
        repo_root=REPO_ROOT,
        target=args.target,
        out_dir=Path(args.out_dir),
        runtime_root=Path(args.runtime_root) if args.runtime_root else None,
        uv_lock_path=Path(args.uv_lock) if args.uv_lock else None,
        webview2_installer_path=Path(args.webview2_installer) if args.webview2_installer else None,
        app_version=args.app_version,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
