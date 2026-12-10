#!/usr/bin/env python3
"""Build complete self-contained RJDeskTop installers for macOS Intel, macOS ARM64, and Windows x64.

Each installer embeds:
1. Release `rjdesktop-app` + helper binaries (`rj-mcp-shim`, `rj-git-askpass`, `rj-git-deny`).
2. Complete 9-component bundled runtime closure from `contracts/runtime-manifest.json`
   (Codex CLI, OpenCode CLI, Hermes Agent, Python 3.14.10, Hermes relocatable closure w/ MCP+Anthropic,
   Node.js 26.14.0, OpenCode offline plugin deps, Chrome for Testing, SIL OFL-1.1 PDF CJK font).
3. CycloneDX 1.5 SBOM + THIRD-PARTY-NOTICES + GPL-LGPL-OBLIGATIONS (`sbom/`).
4. Platform-native installer:
   - macOS (`macos-arm64`, `macos-x86_64`): `RJDeskTop.app` + `RJDeskTop-<ver>-<target>.dmg`
     (with inside-out U-4 signing/notarization scaffold & post-sign `.rj-bundle-integrity.json` seal).
   - Windows (`windows-x64`): NSIS `RJDeskTop-<ver>-windows-x64-setup.exe` embedding Microsoft Edge
     WebView2 Evergreen Standalone Offline Installer (`MicrosoftEdgeWebView2RuntimeInstallerX64.exe`,
     no internet required) + U-4 Authenticode signing scaffold.
"""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import build_runtime_bundle  # noqa: E402
import generate_sbom  # noqa: E402
import probe  # noqa: E402
import signing_scaffold  # noqa: E402
import validate_manifest  # noqa: E402

TARGET_TO_RUST = {
    "macos-arm64": "aarch64-apple-darwin",
    "macos-x86_64": "x86_64-apple-darwin",
    "windows-x64": "x86_64-pc-windows-msvc",
}

WEBVIEW2_OFFLINE_URL = "https://go.microsoft.com/fwlink/?linkid=2124701"


def read_app_version() -> str:
    conf = json.loads((REPO_ROOT / "apps" / "desktop" / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8"))
    return str(conf.get("version", "0.1.0"))


def validate_deployment_config_inputs(
    *,
    cloud_base_url: str,
    ca_cert_path: Path | None = None,
    ca_cert_pem: str | None = None,
) -> tuple[str, str | None]:
    """Validate release deployment URL (must be HTTPS) and optional PEM CA certificate."""
    raw_url = (cloud_base_url or "").strip().rstrip("/")
    if not raw_url:
        raise RuntimeError(
            "Missing --cloud-base-url (or RJ_DEPLOY_CLOUD_BASE_URL); release installer requires HTTPS deployment config."
        )
    parsed = urlparse(raw_url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise RuntimeError(
            f"Deployment cloud_base_url must use https:// with a valid host, got '{cloud_base_url}'."
        )

    pem_text: str | None = None
    if ca_cert_path is not None:
        resolved_ca = Path(ca_cert_path).resolve()
        if not resolved_ca.is_file():
            raise RuntimeError(f"Deployment CA certificate not found at {resolved_ca}")
        pem_text = resolved_ca.read_text(encoding="utf-8").strip()
    elif ca_cert_pem is not None and ca_cert_pem.strip():
        pem_text = ca_cert_pem.strip()

    if pem_text is not None and "-----BEGIN CERTIFICATE-----" not in pem_text:
        raise RuntimeError("Deployment CA certificate does not look like valid PEM data.")

    return raw_url, (pem_text + "\n" if pem_text else None)


def assert_deployment_config_valid(resource_dir: Path) -> dict[str, Any]:
    """Assert that `deployment-config.json` exists inside the packaged bundle and uses HTTPS."""
    cfg_path = resource_dir / "deployment-config.json"
    if not cfg_path.is_file():
        raise RuntimeError(f"Missing deployment-config.json in packaged bundle: {cfg_path}")
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    if cfg.get("schema_version") != 1:
        raise RuntimeError(f"Invalid deployment-config.json schema_version: {cfg.get('schema_version')!r}")
    url = str(cfg.get("cloud_base_url") or "").strip()
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise RuntimeError(f"Packaged deployment-config.json must have https:// cloud_base_url, got {url!r}")
    ca_rel = cfg.get("ca_cert_relpath")
    ca_embedded = False
    if ca_rel:
        rel_p = Path(str(ca_rel))
        if rel_p.is_absolute() or ".." in rel_p.parts:
            raise RuntimeError(f"Invalid ca_cert_relpath in deployment-config.json: {ca_rel!r}")
        ca_file = resource_dir / rel_p
        if not ca_file.is_file() or "-----BEGIN CERTIFICATE-----" not in ca_file.read_text(encoding="utf-8"):
            raise RuntimeError(f"Bundled CA certificate missing or invalid at {ca_file}")
        ca_embedded = True
    return {
        "config_path": str(cfg_path),
        "cloud_base_url": url,
        "https_verified": True,
        "ca_cert_embedded": ca_embedded,
        "ca_cert_relpath": ca_rel,
    }


def write_and_verify_deployment_config(
    resource_dir: Path,
    *,
    cloud_base_url: str,
    ca_cert_pem: str | None,
) -> dict[str, Any]:
    resource_dir.mkdir(parents=True, exist_ok=True)
    ca_relpath: str | None = None
    if ca_cert_pem:
        ca_relpath = "deployment-ca.crt"
        (resource_dir / ca_relpath).write_text(ca_cert_pem, encoding="utf-8")
    payload: dict[str, Any] = {
        "schema_version": 1,
        "cloud_base_url": cloud_base_url,
    }
    if ca_relpath:
        payload["ca_cert_relpath"] = ca_relpath
    (resource_dir / "deployment-config.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return assert_deployment_config_valid(resource_dir)


def assert_production_binary_embeds_frontend(binary_path: Path, dist_dir: Path) -> dict[str, Any]:
    """Assert `rjdesktop-app` was built with `custom-protocol` (not dev mode `127.0.0.1:1420`)."""
    index_html = dist_dir / "index.html"
    if not index_html.is_file() or index_html.stat().st_size == 0:
        raise RuntimeError(f"Frontend dist missing or empty at {index_html}")
    assets_dir = dist_dir / "assets"
    asset_files = list(assets_dir.iterdir()) if assets_dir.is_dir() else []
    if not asset_files:
        raise RuntimeError(f"Frontend dist/assets missing or empty under {assets_dir}")

    if not binary_path.is_file():
        raise RuntimeError(f"Main binary not found at {binary_path}")

    raw = binary_path.read_bytes()
    if b"127.0.0.1:1420" in raw:
        raise RuntimeError(
            f"Binary {binary_path} contains devUrl '127.0.0.1:1420' (built without custom-protocol!)"
        )

    # Verify Tauri custom-protocol embedded frontend asset paths/content exist in binary.
    asset_markers = [b"/index.html", b"assets/index-"]
    if not any(m in raw for m in asset_markers):
        raise RuntimeError(
            f"Binary {binary_path} does not appear to contain embedded frontend dist markers"
        )
    return {
        "binary_path": str(binary_path),
        "dev_url_absent": True,
        "embedded_frontend_markers_present": True,
        "dist_index_bytes": index_html.stat().st_size,
        "dist_assets_count": len(asset_files),
    }


def build_frontend_and_rust_binaries(*, rust_target: str, skip_frontend: bool, skip_cargo: bool) -> dict[str, Path]:
    dist_dir = REPO_ROOT / "apps" / "desktop" / "dist"
    if not skip_frontend:
        npm = probe.resolve_npm()
        subprocess.run([npm, "run", "build"], cwd=str(REPO_ROOT / "apps" / "desktop"), check=True)
    if not (dist_dir / "index.html").is_file():
        raise RuntimeError(
            f"Missing built frontend at {dist_dir / 'index.html'}; run npm run build before packaging."
        )

    if not skip_cargo:
        cmd = [
            "cargo",
            "build",
            "--release",
            "--features",
            "custom-protocol",
            "--target",
            rust_target,
            "-p",
            "rjdesktop-app",
            "-p",
            "rj-tool-broker",
            "-p",
            "rj-managed-git",
            "--bin",
            "rjdesktop-app",
            "--bin",
            "rj-mcp-shim",
            "--bin",
            "rj-git-askpass",
            "--bin",
            "rj-git-deny",
        ]
        build_env = os.environ.copy()
        build_env["TAURI_CONFIG"] = json.dumps({"build": {"devUrl": None}})
        subprocess.run(cmd, cwd=str(REPO_ROOT), env=build_env, check=True)

    ext = ".exe" if "windows" in rust_target else ""
    bin_dir = REPO_ROOT / "target" / rust_target / "release"
    fallback_dir = REPO_ROOT / "target" / "release"

    resolved: dict[str, Path] = {}
    for name in ("rjdesktop-app", "rj-mcp-shim", "rj-git-askpass", "rj-git-deny"):
        p = bin_dir / f"{name}{ext}"
        if not p.is_file():
            p = fallback_dir / f"{name}{ext}"
        if not p.is_file():
            raise RuntimeError(f"Missing release binary {name}{ext} under {bin_dir} or {fallback_dir}")
        resolved[name] = p

    assert_production_binary_embeds_frontend(resolved["rjdesktop-app"], dist_dir)
    return resolved


def download_webview2_offline_installer(cache_dir: Path) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    dest = cache_dir / "MicrosoftEdgeWebView2RuntimeInstallerX64.exe"
    if dest.is_file() and dest.stat().st_size > 100 * 1024 * 1024:
        return dest
    tmp = dest.with_suffix(".exe.part")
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
            WEBVIEW2_OFFLINE_URL,
            "-o",
            str(tmp),
        ],
        check=True,
    )
    if tmp.stat().st_size < 50 * 1024 * 1024:
        raise RuntimeError(
            f"WebView2 installer looks too small ({tmp.stat().st_size} bytes); expected standalone offline installer, not bootstrapper."
        )
    shutil.move(str(tmp), str(dest))
    return dest


def write_macos_info_plist(contents_dir: Path, version: str, target: str) -> None:
    arch = "arm64" if target == "macos-arm64" else "x86_64"
    plist_data = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleDisplayName": "RJDeskTop",
        "CFBundleExecutable": "rjdesktop-app",
        "CFBundleIconFile": "icon.icns",
        "CFBundleIdentifier": "com.rj.desktop",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "RJDeskTop",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": version,
        "CFBundleVersion": version,
        "LSMinimumSystemVersion": "13.0",
        "LSArchitecturePriority": [arch],
        "NSHighResolutionCapable": True,
        "NSPrincipalClass": "NSApplication",
    }
    with (contents_dir / "Info.plist").open("wb") as f:
        plistlib.dump(plist_data, f)
    (contents_dir / "PkgInfo").write_bytes(b"APPL????")


def package_macos_installer(
    *,
    target: str,
    version: str,
    binaries: dict[str, Path],
    runtime_src: Path,
    out_dir: Path,
    sign_mode: str,
    cloud_base_url: str,
    ca_cert_pem: str | None,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    app_bundle = out_dir / "RJDeskTop.app"
    if app_bundle.exists():
        shutil.rmtree(app_bundle)

    contents = app_bundle / "Contents"
    macos_dir = contents / "MacOS"
    resources_dir = contents / "Resources"
    macos_dir.mkdir(parents=True, exist_ok=True)
    resources_dir.mkdir(parents=True, exist_ok=True)

    write_macos_info_plist(contents, version, target)
    shutil.copy2(REPO_ROOT / "apps" / "desktop" / "src-tauri" / "icons" / "icon.icns", resources_dir / "icon.icns")
    shutil.copy2(REPO_ROOT / "contracts" / "platform-capabilities.json", resources_dir / "platform-capabilities.json")
    write_and_verify_deployment_config(
        resources_dir,
        cloud_base_url=cloud_base_url,
        ca_cert_pem=ca_cert_pem,
    )

    for name, src_bin in binaries.items():
        dst = macos_dir / name
        shutil.copy2(src_bin, dst)
        dst.chmod(0o755)

    runtime_dest = resources_dir / "runtime"
    shutil.copytree(runtime_src, runtime_dest, symlinks=True)

    sbom_dir = resources_dir / "sbom"
    sbom_summary = generate_sbom.generate_sbom_for_target(
        repo_root=REPO_ROOT,
        target=target,
        out_dir=sbom_dir,
        runtime_root=runtime_dest,
        app_version=version,
    )

    manifest_path = REPO_ROOT / "contracts" / "runtime-manifest.json"
    entitlements_path = REPO_ROOT / "apps" / "desktop" / "src-tauri" / "entitlements.plist"

    # Inside-out codesign BEFORE DMG creation (re-seals .rj-bundle-integrity.json inside .app!)
    sign_pre_dmg = signing_scaffold.sign_macos_app_and_dmg(
        app_bundle=app_bundle,
        dmg_path=None,
        target=target,
        manifest_path=manifest_path,
        entitlements_path=entitlements_path,
        mode=sign_mode,
    )

    # Build DMG with /Applications symlink
    dmg_stage = out_dir / ".dmg-stage"
    if dmg_stage.exists():
        shutil.rmtree(dmg_stage)
    dmg_stage.mkdir(parents=True, exist_ok=True)
    subprocess.run(["ditto", str(app_bundle), str(dmg_stage / "RJDeskTop.app")], check=True)
    os.symlink("/Applications", dmg_stage / "Applications")

    dmg_path = out_dir / f"RJDeskTop-{version}-{target}.dmg"
    dmg_path.unlink(missing_ok=True)
    subprocess.run(
        [
            "hdiutil",
            "create",
            "-volname",
            "RJDeskTop",
            "-srcfolder",
            str(dmg_stage),
            "-ov",
            "-format",
            "UDZO",
            str(dmg_path),
        ],
        check=True,
    )
    shutil.rmtree(dmg_stage, ignore_errors=True)

    # Finalize DMG signing / notarization scaffold
    sign_report = signing_scaffold.sign_macos_app_and_dmg(
        app_bundle=app_bundle,
        dmg_path=dmg_path,
        target=target,
        manifest_path=manifest_path,
        entitlements_path=entitlements_path,
        mode=sign_mode,
    )
    dmg_sha = validate_manifest.sha256_file(dmg_path)
    (out_dir / f"{dmg_path.name}.sha256").write_text(f"{dmg_sha}  {dmg_path.name}\n", encoding="utf-8")

    app_arch = probe.inspect_binary_arch(macos_dir / "rjdesktop-app")
    app_prod = probe.probe_tauri_shell(REPO_ROOT, str(macos_dir / "rjdesktop-app"))
    deployment_check = assert_deployment_config_valid(resources_dir)
    return {
        "target": target,
        "version": version,
        "installer_type": "dmg",
        "installer_path": str(dmg_path),
        "installer_size_bytes": dmg_path.stat().st_size,
        "installer_sha256": dmg_sha,
        "app_bundle_path": str(app_bundle),
        "app_binary_arch": app_arch,
        "production_binary_check": app_prod,
        "deployment_config": deployment_check,
        "sbom": sbom_summary,
        "signing": sign_report,
        "pre_dmg_signing_ok": sign_pre_dmg.get("codesign_verify_deep_strict", False),
    }


def build_nsis_script(*, stage_dir: Path, out_exe: Path, version: str, has_webview2: bool) -> Path:
    nsi_path = stage_dir.parent / "rjdesktop-installer.nsi"
    wv2_block = ""
    if has_webview2:
        wv2_block = """
  ; Install Microsoft Edge WebView2 Evergreen Standalone Offline Installer if missing
  ReadRegStr $0 HKLM "SOFTWARE\\WOW6432Node\\Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
  ${If} $0 == ""
    ReadRegStr $0 HKCU "Software\\Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
  ${EndIf}
  ${If} $0 == ""
    DetailPrint "Installing Microsoft Edge WebView2 Runtime (offline)..."
    ExecWait '"$INSTDIR\\MicrosoftEdgeWebView2RuntimeInstallerX64.exe" /silent /install' $1
  ${EndIf}
"""
    script = f"""!include "MUI2.nsh"
!include "LogicLib.nsh"

Name "RJDeskTop {version}"
OutFile "{out_exe}"
InstallDir "$LOCALAPPDATA\\RJDeskTop"
RequestExecutionLevel user
SetCompressor /SOLID lzma

!define MUI_ICON "{stage_dir}\\icon.ico"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

Section "RJDeskTop" SecMain
  SetOutPath "$INSTDIR"
  File /r "{stage_dir}\\*.*"
  {wv2_block}
  WriteUninstaller "$INSTDIR\\Uninstall.exe"
  CreateDirectory "$SMPROGRAMS\\RJDeskTop"
  CreateShortCut "$SMPROGRAMS\\RJDeskTop\\RJDeskTop.lnk" "$INSTDIR\\rjdesktop-app.exe"
  CreateShortCut "$SMPROGRAMS\\RJDeskTop\\Uninstall.lnk" "$INSTDIR\\Uninstall.exe"
  CreateShortCut "$DESKTOP\\RJDeskTop.lnk" "$INSTDIR\\rjdesktop-app.exe"
SectionEnd

Section "Uninstall"
  Delete "$DESKTOP\\RJDeskTop.lnk"
  RMDir /r "$SMPROGRAMS\\RJDeskTop"
  RMDir /r "$INSTDIR"
SectionEnd
"""
    nsi_path.write_text(script, encoding="utf-8")
    return nsi_path


def find_makensis() -> str | None:
    p = shutil.which("makensis")
    if p:
        return p
    for cand in (
        r"C:\Program Files (x86)\NSIS\makensis.exe",
        r"C:\Program Files\NSIS\makensis.exe",
    ):
        if Path(cand).is_file():
            return cand
    return None


def package_windows_installer(
    *,
    version: str,
    binaries: dict[str, Path],
    runtime_src: Path,
    out_dir: Path,
    cache_dir: Path,
    sign_mode: str,
    skip_webview2: bool,
    cloud_base_url: str,
    ca_cert_pem: str | None,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stage_dir = out_dir / "RJDeskTop-windows-x64"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    shutil.copy2(REPO_ROOT / "apps" / "desktop" / "src-tauri" / "icons" / "icon.ico", stage_dir / "icon.ico")
    shutil.copy2(REPO_ROOT / "contracts" / "platform-capabilities.json", stage_dir / "platform-capabilities.json")
    write_and_verify_deployment_config(
        stage_dir,
        cloud_base_url=cloud_base_url,
        ca_cert_pem=ca_cert_pem,
    )
    for name, src_bin in binaries.items():
        shutil.copy2(src_bin, stage_dir / f"{name}.exe")

    runtime_dest = stage_dir / "runtime"
    shutil.copytree(runtime_src, runtime_dest, symlinks=False)

    wv2_dest: Path | None = None
    if not skip_webview2:
        wv2_cached = download_webview2_offline_installer(cache_dir)
        wv2_dest = stage_dir / "MicrosoftEdgeWebView2RuntimeInstallerX64.exe"
        shutil.copy2(wv2_cached, wv2_dest)

    sbom_summary = generate_sbom.generate_sbom_for_target(
        repo_root=REPO_ROOT,
        target="windows-x64",
        out_dir=stage_dir / "sbom",
        runtime_root=runtime_dest,
        webview2_installer_path=wv2_dest,
        app_version=version,
    )

    manifest_path = REPO_ROOT / "contracts" / "runtime-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    errs = validate_manifest.verify_staged_runtime(manifest, runtime_dest, "windows-x64")
    if errs:
        raise RuntimeError("Windows staged runtime verification failed:\n" + "\n".join(errs))

    setup_exe = out_dir / f"RJDeskTop-{version}-windows-x64-setup.exe"
    setup_exe.unlink(missing_ok=True)
    nsi_path = build_nsis_script(
        stage_dir=stage_dir,
        out_exe=setup_exe,
        version=version,
        has_webview2=wv2_dest is not None,
    )

    makensis = find_makensis()
    installer_path: Path
    installer_type: str
    if makensis and sys.platform == "win32":
        subprocess.run([makensis, str(nsi_path)], check=True)
        installer_path = setup_exe
        installer_type = "nsis-offline-exe"
    else:
        # Fallback portable zip if NSIS is unavailable (e.g. non-Windows host dry-run)
        zip_path = out_dir / f"RJDeskTop-{version}-windows-x64-portable.zip"
        zip_path.unlink(missing_ok=True)
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for root, _, files in os.walk(stage_dir):
                for fn in files:
                    fp = Path(root) / fn
                    zf.write(fp, fp.relative_to(stage_dir.parent))
        installer_path = zip_path
        installer_type = "portable-zip-with-nsi-script"

    sign_report = signing_scaffold.sign_windows_stage_and_installer(
        stage_dir=stage_dir,
        installer_path=installer_path,
        manifest_path=manifest_path,
        mode=sign_mode,
    )
    inst_sha = validate_manifest.sha256_file(installer_path)
    (out_dir / f"{installer_path.name}.sha256").write_text(f"{inst_sha}  {installer_path.name}\n", encoding="utf-8")

    win_prod = probe.probe_tauri_shell(REPO_ROOT, str(stage_dir / "rjdesktop-app.exe"))
    deployment_check = assert_deployment_config_valid(stage_dir)
    return {
        "target": "windows-x64",
        "version": version,
        "installer_type": installer_type,
        "installer_path": str(installer_path),
        "installer_size_bytes": installer_path.stat().st_size,
        "installer_sha256": inst_sha,
        "nsi_script": str(nsi_path),
        "webview2_offline_bundled": wv2_dest is not None,
        "app_binary_arch": probe.inspect_binary_arch(stage_dir / "rjdesktop-app.exe"),
        "production_binary_check": win_prod,
        "deployment_config": deployment_check,
        "sbom": sbom_summary,
        "signing": sign_report,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Package RJDeskTop installers for macOS / Windows")
    parser.add_argument("--target", choices=tuple(TARGET_TO_RUST.keys()), required=True)
    parser.add_argument("--out-dir", help="Installer output dir (default: target/installers/<target>)")
    parser.add_argument("--cache-dir", help="Download cache dir (default: target/runtime-bundle/cache)")
    parser.add_argument("--staged-runtime", help="Pre-staged runtime directory (runs build_runtime_bundle if omitted)")
    parser.add_argument(
        "--cloud-base-url",
        default=os.environ.get("RJ_DEPLOY_CLOUD_BASE_URL", ""),
        help="HTTPS enterprise cloud base URL embedded into deployment-config.json",
    )
    parser.add_argument(
        "--ca-cert",
        default=os.environ.get("RJ_DEPLOY_CA_CERT_PATH", ""),
        help="Optional PEM CA certificate file embedded into bundle (e.g. deploy/certs/ca.crt)",
    )
    parser.add_argument(
        "--ca-cert-pem",
        default=os.environ.get("RJ_DEPLOY_CA_CERT_PEM", ""),
        help="Optional inline PEM CA certificate content",
    )
    parser.add_argument("--skip-frontend", action="store_true")
    parser.add_argument("--skip-cargo", action="store_true")
    parser.add_argument("--skip-webview2", action="store_true")
    parser.add_argument("--sign-mode", choices=("auto", "scaffold", "release"), default="auto")
    args = parser.parse_args()

    cloud_base_url, ca_cert_pem = validate_deployment_config_inputs(
        cloud_base_url=args.cloud_base_url,
        ca_cert_path=Path(args.ca_cert) if args.ca_cert.strip() else None,
        ca_cert_pem=args.ca_cert_pem if args.ca_cert_pem.strip() else None,
    )

    version = read_app_version()
    out_dir = (Path(args.out_dir) if args.out_dir else (REPO_ROOT / "target" / "installers" / args.target)).resolve()
    cache_dir = (Path(args.cache_dir) if args.cache_dir else (REPO_ROOT / "target" / "runtime-bundle" / "cache")).resolve()

    binaries = build_frontend_and_rust_binaries(
        rust_target=TARGET_TO_RUST[args.target],
        skip_frontend=args.skip_frontend,
        skip_cargo=args.skip_cargo,
    )

    if args.staged_runtime:
        runtime_src = Path(args.staged_runtime).resolve()
    else:
        runtime_src = (REPO_ROOT / "target" / "runtime-bundle" / args.target / "runtime").resolve()
        build_runtime_bundle.build_runtime_bundle(
            manifest_path=REPO_ROOT / "contracts" / "runtime-manifest.json",
            schema_path=REPO_ROOT / "contracts" / "runtime-manifest.schema.json",
            target=args.target,
            runtime_root=runtime_src,
            cache_dir=cache_dir,
            skip_chromium=False,
        )

    if args.target.startswith("macos-"):
        summary = package_macos_installer(
            target=args.target,
            version=version,
            binaries=binaries,
            runtime_src=runtime_src,
            out_dir=out_dir,
            sign_mode=args.sign_mode,
            cloud_base_url=cloud_base_url,
            ca_cert_pem=ca_cert_pem,
        )
    else:
        summary = package_windows_installer(
            version=version,
            binaries=binaries,
            runtime_src=runtime_src,
            out_dir=out_dir,
            cache_dir=cache_dir,
            sign_mode=args.sign_mode,
            skip_webview2=args.skip_webview2,
            cloud_base_url=cloud_base_url,
            ca_cert_pem=ca_cert_pem,
        )

    manifest_out = out_dir / f"installer-manifest-{args.target}.json"
    manifest_out.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
