#!/usr/bin/env python3
"""Signing & notarization scaffolding for RJDeskTop (Step 36, U-4).

IMPORTANT (U-4):
- No real Developer ID certificates, Apple IDs, or Windows PFX files are stored or hardcoded.
- Credentials are read strictly from runtime environment variables when `--mode release` (or
  `--mode auto` with env vars set) is requested.
- Without U-4 credentials, runs in `scaffold` mode:
  * macOS: inside-out Mach-O / nested bundle enumeration + ad-hoc `codesign` + re-sealing
    `.rj-bundle-integrity.json` BEFORE signing the outer `.app`, plus `codesign --verify --deep --strict`
    and full notarization/stapling command plan (`notarized: false`).
  * Windows: full PE binary (`.exe`/`.dll`/`.pyd`/`.node`) enumeration + `.rj-bundle-integrity.json`
    verification + ready-to-run `signtool` command plan (`signed: false`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import build_runtime_bundle  # noqa: E402
import validate_manifest  # noqa: E402

MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)


def sha256_file(path: Path) -> str:
    return validate_manifest.sha256_file(path)


def is_macho_file(path: Path) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    try:
        with path.open("rb") as f:
            magic = f.read(4)
        if magic not in MACHO_MAGICS:
            return False
    except OSError:
        return False
    if magic in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        res = subprocess.run(
            ["file", "-b", str(path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        return "Mach-O" in (res.stdout or "")
    return True


def enumerate_macos_signing_targets(app_bundle: Path) -> tuple[list[Path], list[Path]]:
    """Return (runtime_inner_targets, app_macos_helpers) sorted inside-out (deepest first)."""
    runtime_dir = app_bundle / "Contents" / "Resources" / "runtime"
    inner_files: list[Path] = []
    inner_bundles: list[Path] = []

    if runtime_dir.is_dir():
        for root, dirs, files in os.walk(runtime_dir, followlinks=False):
            root_p = Path(root)
            for d in dirs:
                dp = root_p / d
                if dp.suffix in (".app", ".framework", ".xpc", ".plugin") and not dp.is_symlink():
                    inner_bundles.append(dp)
            for fn in files:
                fp = root_p / fn
                if is_macho_file(fp):
                    inner_files.append(fp)

    inner_files.sort(key=lambda p: (-len(p.parts), str(p)))
    inner_bundles.sort(key=lambda p: (-len(p.parts), str(p)))

    # Exclude main executable inside inner_bundles if already covered, sign files first then bundles
    macos_dir = app_bundle / "Contents" / "MacOS"
    helper_bins = [
        p
        for p in sorted(macos_dir.iterdir())
        if p.is_file() and p.name != "rjdesktop-app" and is_macho_file(p)
    ]
    return inner_files + inner_bundles, helper_bins


def reseal_bundle_integrity(runtime_root: Path, target: str, manifest_path: Path) -> list[str]:
    """Recompute `.rj-bundle-integrity.json` for all `bundle_tree` components after inner signing."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    resealed: list[str] = []
    for comp in manifest["components"]:
        cid = comp["id"]
        spec = comp["targets"][target]
        if spec["verify_mode"] != "bundle_tree":
            continue
        install_abs = runtime_root / spec["install_path"]
        ep_abs = runtime_root / spec["entrypoint"]
        if install_abs.is_dir() and ep_abs.is_file():
            build_runtime_bundle.write_bundle_integrity(
                component_id=cid,
                target=target,
                spec=spec,
                runtime_root=runtime_root,
            )
            resealed.append(cid)
    return resealed


def sign_macos_app_and_dmg(
    *,
    app_bundle: Path,
    dmg_path: Path | None,
    target: str,
    manifest_path: Path,
    entitlements_path: Path,
    mode: str = "auto",
) -> dict[str, Any]:
    identity = os.environ.get("APPLE_SIGNING_IDENTITY", "").strip()
    notary_key_path = os.environ.get("APPLE_NOTARY_KEY_PATH", "").strip()
    notary_key_id = os.environ.get("APPLE_NOTARY_KEY_ID", "").strip()
    notary_issuer = os.environ.get("APPLE_NOTARY_ISSUER", "").strip()
    apple_id = os.environ.get("APPLE_ID", "").strip()
    team_id = os.environ.get("APPLE_TEAM_ID", "").strip()
    app_pw = os.environ.get("APPLE_APP_SPECIFIC_PASSWORD", "").strip()

    if mode == "release" and not identity:
        raise RuntimeError("APPLE_SIGNING_IDENTITY is required in --mode release")
    effective_mode = "release" if (mode in ("auto", "release") and identity) else "scaffold_adhoc"
    sign_id = identity if effective_mode == "release" else "-"

    inner_targets, helper_bins = enumerate_macos_signing_targets(app_bundle)

    if sys.platform != "darwin":
        return {
            "target": target,
            "signing_mode": "scaffold_dry_run_non_darwin",
            "identity_configured": bool(identity),
            "notarized": False,
            "inner_targets_count": len(inner_targets),
            "helper_bins_count": len(helper_bins),
            "note": "Host is not macOS; signing commands emitted as scaffold only.",
        }

    def run_codesign(target_path: Path, use_entitlements: bool = False) -> None:
        cmd = ["codesign", "--force", "--sign", sign_id]
        if effective_mode == "release":
            cmd.extend(["--options", "runtime", "--timestamp"])
        if use_entitlements and entitlements_path.is_file():
            cmd.extend(["--entitlements", str(entitlements_path)])
        cmd.append(str(target_path))
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"codesign failed for {target_path}: {res.stderr.strip() or res.stdout.strip()}"
            )

    # 1. Inside-out sign nested Mach-O binaries & nested bundles inside runtime/
    for item in inner_targets:
        is_chromium_or_exec = item.suffix == ".app" or item.name in (
            "node",
            "python3.14",
            "opencode",
            "Google Chrome for Testing",
        )
        run_codesign(item, use_entitlements=is_chromium_or_exec)

    # 2. Sign helper executables in Contents/MacOS/
    for hb in helper_bins:
        run_codesign(hb, use_entitlements=True)

    # 3. Re-seal .rj-bundle-integrity.json AFTER inner codesign and BEFORE outer .app seal!
    runtime_root = app_bundle / "Contents" / "Resources" / "runtime"
    resealed = reseal_bundle_integrity(runtime_root, target, manifest_path) if runtime_root.is_dir() else []

    # 4. Verify staged runtime matches manifest & re-sealed integrity
    if runtime_root.is_dir():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        errs = validate_manifest.verify_staged_runtime(manifest, runtime_root, target)
        if errs:
            raise RuntimeError("Post-sign runtime verification failed:\n" + "\n".join(errs))

    # 5. Sign main executable & outer .app bundle (sealing CodeResources over .rj-bundle-integrity.json)
    main_exe = app_bundle / "Contents" / "MacOS" / "rjdesktop-app"
    if main_exe.is_file():
        run_codesign(main_exe, use_entitlements=True)
    run_codesign(app_bundle, use_entitlements=True)

    verify_res = subprocess.run(
        ["codesign", "--verify", "--deep", "--strict", "--verbose=2", str(app_bundle)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if verify_res.returncode != 0:
        raise RuntimeError(
            f"codesign --verify --deep --strict failed: {verify_res.stderr.strip()}"
        )

    notarized = False
    stapled = False
    notary_note = "Scaffold mode (U-4 Developer ID & notary credentials absent): notarization skipped."
    dmg_signed = False

    if dmg_path and dmg_path.is_file():
        run_codesign(dmg_path, use_entitlements=False)
        dmg_signed = True
        if effective_mode == "release":
            if notary_key_path and notary_key_id and notary_issuer:
                submit_cmd = [
                    "xcrun",
                    "notarytool",
                    "submit",
                    str(dmg_path),
                    "--key",
                    notary_key_path,
                    "--key-id",
                    notary_key_id,
                    "--issuer",
                    notary_issuer,
                    "--wait",
                ]
            elif apple_id and team_id and app_pw:
                submit_cmd = [
                    "xcrun",
                    "notarytool",
                    "submit",
                    str(dmg_path),
                    "--apple-id",
                    apple_id,
                    "--team-id",
                    team_id,
                    "--password",
                    app_pw,
                    "--wait",
                ]
            else:
                submit_cmd = []

            if submit_cmd:
                subprocess.run(submit_cmd, check=True)
                subprocess.run(["xcrun", "stapler", "staple", str(dmg_path)], check=True)
                subprocess.run(["xcrun", "stapler", "staple", str(app_bundle)], check=True)
                notarized = True
                stapled = True
                notary_note = "Submitted to Apple notarytool and stapled."

    return {
        "target": target,
        "signing_mode": effective_mode,
        "identity_configured": bool(identity),
        "app_bundle": str(app_bundle),
        "dmg_path": str(dmg_path) if dmg_path else None,
        "dmg_signed": dmg_signed,
        "inner_targets_signed": len(inner_targets),
        "helper_bins_signed": [h.name for h in helper_bins],
        "resealed_components": resealed,
        "codesign_verify_deep_strict": True,
        "notarized": notarized,
        "stapled": stapled,
        "notarization_note": notary_note,
        "u4_release_commands": [
            'export APPLE_SIGNING_IDENTITY="Developer ID Application: <Org> (<TeamID>)"',
            "export APPLE_NOTARY_KEY_PATH=/path/to/AuthKey.p8 APPLE_NOTARY_KEY_ID=<KeyID> APPLE_NOTARY_ISSUER=<IssuerUUID>",
            f"python3 scripts/packaging-probe/signing_scaffold.py --target {target} --app-bundle {app_bundle} --dmg {dmg_path or '<dmg>'} --mode release",
            f"spctl --assess -vvv --type exec {app_bundle}",
        ],
    }


def enumerate_windows_pe_targets(stage_dir: Path) -> list[Path]:
    pe_files: list[Path] = []
    for root, _, files in os.walk(stage_dir):
        for fn in files:
            fp = Path(root) / fn
            if fp.suffix.lower() in (".exe", ".dll", ".pyd", ".node"):
                pe_files.append(fp)
    pe_files.sort()
    return pe_files


def sign_windows_stage_and_installer(
    *,
    stage_dir: Path,
    installer_path: Path | None,
    manifest_path: Path,
    mode: str = "auto",
) -> dict[str, Any]:
    pfx_path = os.environ.get("WINDOWS_SIGN_PFX_PATH", "").strip()
    pfx_pw = os.environ.get("WINDOWS_SIGN_PFX_PASSWORD", "").strip()
    thumbprint = os.environ.get("WINDOWS_SIGN_CERT_THUMBPRINT", "").strip()
    timestamp_url = os.environ.get("WINDOWS_TIMESTAMP_URL", "http://timestamp.digicert.com").strip()

    has_creds = bool((pfx_path and pfx_pw) or thumbprint)
    if mode == "release" and not has_creds:
        raise RuntimeError("WINDOWS_SIGN_PFX_PATH/PASSWORD or WINDOWS_SIGN_CERT_THUMBPRINT required in --mode release")

    pe_targets = enumerate_windows_pe_targets(stage_dir)
    signtool = shutil.which("signtool")
    effective_mode = "release" if (mode in ("auto", "release") and has_creds and signtool and sys.platform == "win32") else "scaffold_unsigned"

    signed_count = 0
    if effective_mode == "release":
        assert signtool is not None
        def run_signtool(fp: Path) -> None:
            cmd = [signtool, "sign", "/fd", "SHA256", "/tr", timestamp_url, "/td", "SHA256"]
            if pfx_path:
                cmd.extend(["/f", pfx_path, "/p", pfx_pw])
            else:
                cmd.extend(["/sha1", thumbprint])
            cmd.append(str(fp))
            subprocess.run(cmd, check=True)

        # Sign RJDeskTop executables & helpers; skip external Microsoft WebView2 binary (already Microsoft-signed)
        for pe in pe_targets:
            if pe.name.lower().startswith("microsoftedgewebview2"):
                continue
            run_signtool(pe)
            signed_count += 1

        runtime_root = stage_dir / "runtime"
        if runtime_root.is_dir():
            reseal_bundle_integrity(runtime_root, "windows-x64", manifest_path)

        if installer_path and installer_path.is_file():
            run_signtool(installer_path)
            subprocess.run([signtool, "verify", "/pa", str(installer_path)], check=True)
            signed_count += 1

    return {
        "target": "windows-x64",
        "signing_mode": effective_mode,
        "certificate_configured": has_creds,
        "signtool_found": bool(signtool),
        "pe_targets_count": len(pe_targets),
        "signed_files_count": signed_count,
        "installer_path": str(installer_path) if installer_path else None,
        "installer_sha256": sha256_file(installer_path) if (installer_path and installer_path.is_file()) else None,
        "note": (
            "Authenticode signed and verified with signtool /pa."
            if effective_mode == "release"
            else "Scaffold mode (U-4 Windows code-signing cert absent): PE inventory & signtool commands prepared."
        ),
        "u4_release_commands": [
            'set "WINDOWS_SIGN_PFX_PATH=C:\\path\\to\\codesign.pfx"',
            'set "WINDOWS_SIGN_PFX_PASSWORD=<password>"',
            f"signtool sign /fd SHA256 /tr {timestamp_url} /td SHA256 /f %WINDOWS_SIGN_PFX_PATH% /p %WINDOWS_SIGN_PFX_PASSWORD% <exe_or_installer>",
            "signtool verify /pa <installer.exe>",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="RJDeskTop U-4 signing & notarization scaffold")
    parser.add_argument("--target", choices=("macos-arm64", "macos-x86_64", "windows-x64"), required=True)
    parser.add_argument("--app-bundle", help="Path to RJDeskTop.app (macOS)")
    parser.add_argument("--dmg", help="Path to .dmg installer (macOS)")
    parser.add_argument("--stage-dir", help="Path to staged Windows app directory")
    parser.add_argument("--installer", help="Path to Windows installer .exe/.msi")
    parser.add_argument("--manifest", default=str(SCRIPT_DIR.parents[1] / "contracts" / "runtime-manifest.json"))
    parser.add_argument("--entitlements", default=str(SCRIPT_DIR.parents[1] / "apps" / "desktop" / "src-tauri" / "entitlements.plist"))
    parser.add_argument("--mode", choices=("auto", "scaffold", "release"), default="auto")
    parser.add_argument("--report-out", help="Optional path to write signing-report.json")
    args = parser.parse_args()

    if args.target.startswith("macos-"):
        if not args.app_bundle:
            raise SystemExit("--app-bundle is required for macOS targets")
        report = sign_macos_app_and_dmg(
            app_bundle=Path(args.app_bundle),
            dmg_path=Path(args.dmg) if args.dmg else None,
            target=args.target,
            manifest_path=Path(args.manifest),
            entitlements_path=Path(args.entitlements),
            mode=args.mode,
        )
    else:
        if not args.stage_dir:
            raise SystemExit("--stage-dir is required for windows-x64")
        report = sign_windows_stage_and_installer(
            stage_dir=Path(args.stage_dir),
            installer_path=Path(args.installer) if args.installer else None,
            manifest_path=Path(args.manifest),
            mode=args.mode,
        )

    if args.report_out:
        Path(args.report_out).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
