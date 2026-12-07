#!/usr/bin/env python3
"""Unit tests for Step 36 SBOM, GPL/LGPL obligations, signing scaffold, and packager helpers."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import generate_sbom  # noqa: E402
import package_installer  # noqa: E402
import signing_scaffold  # noqa: E402


class Step36PackagingTests(unittest.TestCase):
    def test_generate_sbom_produces_cyclonedx_and_gpl_obligations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "sbom"
            summary = generate_sbom.generate_sbom_for_target(
                repo_root=REPO_ROOT,
                target="windows-x64",
                out_dir=out_dir,
            )
            self.assertEqual(summary["counts"]["strong_copyleft_only"], 0)
            self.assertGreater(summary["counts"]["rust"], 100)
            self.assertEqual(summary["counts"]["bundled_runtime"], 11)  # 10 + WebView2

            sbom = json.loads((out_dir / "sbom-windows-x64.cdx.json").read_text(encoding="utf-8"))
            self.assertEqual(sbom["bomFormat"], "CycloneDX")
            self.assertEqual(sbom["specVersion"], "1.5")

            gpl_md = (out_dir / "GPL-LGPL-OBLIGATIONS-windows-x64.md").read_text(encoding="utf-8")
            self.assertIn("LGPL", gpl_md)
            self.assertIn("Git Bash / MSYS2", gpl_md)
            self.assertIn("OFL-1.1", gpl_md)
            self.assertIn("GPL-2.0-only", gpl_md)
            self.assertIn("MinGit", gpl_md)

    def test_production_binary_assertion_rejects_dev_url_and_accepts_embedded_dist(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dist = root / "dist"
            (dist / "assets").mkdir(parents=True)
            (dist / "index.html").write_text("<html><title>RJDeskTop</title></html>", encoding="utf-8")
            (dist / "assets" / "index-abc.js").write_text("console.log('ok');", encoding="utf-8")

            bad_bin = root / "rjdesktop-app-dev"
            bad_bin.write_bytes(b"\x00http://127.0.0.1:1420\x00/index.html")
            with self.assertRaises(RuntimeError):
                package_installer.assert_production_binary_embeds_frontend(bad_bin, dist)

            good_bin = root / "rjdesktop-app-prod"
            good_bin.write_bytes(b"\x00/index.html\x00assets/index-abc.js\x00")
            res = package_installer.assert_production_binary_embeds_frontend(good_bin, dist)
            self.assertTrue(res["dev_url_absent"])
            self.assertTrue(res["embedded_frontend_markers_present"])

    def test_windows_signing_scaffold_requires_no_real_cert_and_produces_plan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            stage = Path(td) / "stage"
            stage.mkdir()
            (stage / "rjdesktop-app.exe").write_bytes(b"MZ-fake-pe")
            (stage / "MicrosoftEdgeWebView2RuntimeInstallerX64.exe").write_bytes(b"MZ-wv2")
            report = signing_scaffold.sign_windows_stage_and_installer(
                stage_dir=stage,
                installer_path=None,
                manifest_path=REPO_ROOT / "contracts" / "runtime-manifest.json",
                mode="scaffold",
            )
            self.assertEqual(report["signing_mode"], "scaffold_unsigned")
            self.assertEqual(report["pe_targets_count"], 2)
            self.assertTrue(any("signtool" in c for c in report["u4_release_commands"]))

    def test_nsis_script_embeds_offline_webview2_and_per_user_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            stage = Path(td) / "RJDeskTop-windows-x64"
            stage.mkdir()
            nsi = package_installer.build_nsis_script(
                stage_dir=stage,
                out_exe=Path(td) / "setup.exe",
                version="0.1.0",
                has_webview2=True,
            )
            text = nsi.read_text(encoding="utf-8")
            self.assertIn("MicrosoftEdgeWebView2RuntimeInstallerX64.exe", text)
            self.assertIn("/silent /install", text)
            self.assertIn("$LOCALAPPDATA\\RJDeskTop", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
