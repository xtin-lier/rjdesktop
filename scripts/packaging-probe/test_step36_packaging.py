#!/usr/bin/env python3
"""Unit tests for Step 36 SBOM, GPL/LGPL obligations, signing scaffold, and packager helpers."""

from __future__ import annotations

import os
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import build_runtime_bundle  # noqa: E402
import generate_sbom  # noqa: E402
import package_installer  # noqa: E402
import probe  # noqa: E402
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

    def test_deployment_config_requires_https_and_embeds_ca_cert(self) -> None:
        with self.assertRaises(RuntimeError):
            package_installer.validate_deployment_config_inputs(cloud_base_url="")
        with self.assertRaises(RuntimeError):
            package_installer.validate_deployment_config_inputs(cloud_base_url="http://127.0.0.1:8787")

        with tempfile.TemporaryDirectory() as td:
            bundle_res = Path(td) / "Resources"
            url, pem = package_installer.validate_deployment_config_inputs(
                cloud_base_url="https://cloud.example.invalid:18443/",
                ca_cert_pem="-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
            )
            self.assertEqual(url, "https://cloud.example.invalid:18443")
            summary = package_installer.write_and_verify_deployment_config(
                bundle_res,
                cloud_base_url=url,
                ca_cert_pem=pem,
            )
            self.assertTrue(summary["https_verified"])
            self.assertTrue(summary["ca_cert_embedded"])
            self.assertTrue((bundle_res / "deployment-config.json").is_file())
            self.assertTrue((bundle_res / "deployment-ca.crt").is_file())

            # Tamper URL to http:// and confirm assertion rejects it
            cfg = json.loads((bundle_res / "deployment-config.json").read_text(encoding="utf-8"))
            cfg["cloud_base_url"] = "http://cloud.example.invalid"
            (bundle_res / "deployment-config.json").write_text(json.dumps(cfg), encoding="utf-8")
            with self.assertRaises(RuntimeError):
                package_installer.assert_deployment_config_valid(bundle_res)

    def test_windows_opencode_offline_env_preserves_csprng_vars(self) -> None:
        env_win = build_runtime_bundle.build_opencode_offline_env(
            Path("C:/runtime/node/node.exe"),
            Path("C:/runtime/opencode_plugin_deps/node_modules"),
            platform_name="win32",
            base_env={
                "SYSTEMROOT": r"C:\Windows",
                "WINDIR": r"C:\Windows",
                "TEMP": r"C:\Temp",
                "TMP": r"C:\Temp",
                "SECRET_TOKEN": "should-be-stripped",
                "HOME": r"C:\Users\dev",
            },
        )
        self.assertEqual(env_win["SystemRoot"], r"C:\Windows")
        self.assertEqual(env_win["WINDIR"], r"C:\Windows")
        self.assertEqual(env_win["TEMP"], r"C:\Temp")
        self.assertEqual(env_win["TMP"], r"C:\Temp")
        self.assertNotIn("SECRET_TOKEN", env_win)
        self.assertNotIn("HOME", env_win)

        env_unix = build_runtime_bundle.build_opencode_offline_env(
            Path("/runtime/node/bin/node"),
            Path("/runtime/opencode_plugin_deps/node_modules"),
            platform_name="darwin",
            base_env={"SystemRoot": "ignored", "HOME": "/Users/dev"},
        )
        self.assertEqual(set(env_unix.keys()), {"PATH", "NODE_PATH"})

    def test_find_standalone_python_windows_flat_root_layout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            py_root = Path(td) / "python"
            py_root.mkdir()
            win_exe = py_root / "python.exe"
            win_exe.write_bytes(b"MZ-python")
            self.assertEqual(probe.find_standalone_python(py_root), win_exe)

    def test_find_standalone_python_unix_bin_layout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            py_root = Path(td) / "python"
            bin_dir = py_root / "bin"
            bin_dir.mkdir(parents=True)
            py_bin = bin_dir / "python3"
            py_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(py_bin, 0o755)
            py_alt = bin_dir / "python"
            py_alt.write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(py_alt, 0o755)
            self.assertEqual(probe.find_standalone_python(py_root), py_bin)

    def test_find_standalone_python_raises_when_missing_or_deeply_nested(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            empty_root = Path(td) / "empty"
            empty_root.mkdir()
            with self.assertRaises(RuntimeError):
                probe.find_standalone_python(empty_root)

            deep_root = Path(td) / "deep"
            nested = deep_root / "a" / "b" / "c" / "python.exe"
            nested.parent.mkdir(parents=True)
            nested.write_bytes(b"MZ-nested")
            with self.assertRaises(RuntimeError):
                probe.find_standalone_python(deep_root)

    def test_collect_rust_dependencies_decodes_utf8_with_non_ascii_bytes_and_handles_errors(self) -> None:
        # Simulate cargo metadata stdout containing UTF-8 bytes including 0x81 (invalid in cp1252)
        payload = {
            "packages": [
                {
                    "name": "utf8-sample-crate",
                    "version": "1.2.3",
                    "source": "registry+https://github.com/rust-lang/crates.io-index",
                    "license": "MIT",
                    "repository": "https://example.com/Ł/丁/测试",
                }
            ]
        }
        raw_utf8 = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.assertIn(0x81, raw_utf8)

        def fake_utf8_run(cmd, **kwargs):
            enc = kwargs.get("encoding") or "cp1252"
            stdout_str = raw_utf8.decode(enc)
            return subprocess.CompletedProcess(cmd, 0, stdout=stdout_str, stderr="")

        with mock.patch.object(generate_sbom.subprocess, "run", side_effect=fake_utf8_run) as m_run:
            deps = generate_sbom.collect_rust_dependencies(REPO_ROOT)
            self.assertEqual(m_run.call_args.kwargs.get("encoding"), "utf-8")
            self.assertEqual(len(deps), 1)
            self.assertEqual(deps[0]["name"], "utf8-sample-crate")
            self.assertEqual(deps[0]["source"], "https://example.com/Ł/丁/测试")

        # Empty stdout or CalledProcessError must raise readable RuntimeError instead of json.loads(None) TypeError
        with mock.patch.object(
            generate_sbom.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["cargo", "metadata"], 0, stdout=None, stderr="decode error"),
        ):
            with self.assertRaises(RuntimeError) as ctx_empty:
                generate_sbom.collect_rust_dependencies(REPO_ROOT)
            self.assertIn("empty stdout", str(ctx_empty.exception))
            self.assertIn("decode error", str(ctx_empty.exception))

        with mock.patch.object(
            generate_sbom.subprocess,
            "run",
            side_effect=subprocess.CalledProcessError(101, ["cargo", "metadata"], output="", stderr="lockfile mismatch"),
        ):
            with self.assertRaises(RuntimeError) as ctx_err:
                generate_sbom.collect_rust_dependencies(REPO_ROOT)
            self.assertIn("exit code 101", str(ctx_err.exception))
            self.assertIn("lockfile mismatch", str(ctx_err.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
