#!/usr/bin/env python3
"""Unit and local verification tests for scripts/packaging-probe/probe.py (P2-57 & P2-26)."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import probe


class ProbeTest(unittest.TestCase):
    def test_p2_57_transient_429_5xx_network_retries_and_control(self) -> None:
        # Control 1: HTTP 429 / 503 / connection reset retries and succeeds on attempt 3
        for transient_err in (
            "HTTP status client error (429 Too Many Requests) for url https://pypi.org/...",
            "error sending request for url (https://files.pythonhosted.org/...): 503 Service Unavailable",
            "Failed to download distribution: connection reset by peer",
            "Request timeout while reading from pypi.org",
        ):
            calls = []
            sleeps = []

            def fake_runner(cmd, cwd=None, env=None, timeout=None):
                calls.append(len(calls) + 1)
                if len(calls) < 3:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=transient_err)
                return subprocess.CompletedProcess(cmd, 0, stdout="Synced", stderr="")

            res = probe.run_uv_sync_with_retry(
                ["uv", "sync"],
                cwd=Path("."),
                env={},
                runner=fake_runner,
                sleep_fn=lambda s: sleeps.append(s),
                max_attempts=3,
            )
            self.assertEqual(res.returncode, 0)
            self.assertEqual(len(calls), 3, f"expected 3 attempts for {transient_err!r}")
            self.assertEqual(sleeps, [10, 20])

    def test_p2_57_non_network_failure_fails_on_first_attempt(self) -> None:
        # Non-network failures MUST fail immediately on attempt 1 (zero retries)
        for non_net_err in (
            "error: The lockfile at `uv.lock` needs to be updated, but `--locked` was provided",
            "No solution found when resolving dependencies (line 500)",
            "error: unexpected argument '--bad-flag' found",
            "Permission denied (os error 13)",
        ):
            calls = []
            sleeps = []

            def fake_runner(cmd, cwd=None, env=None, timeout=None):
                calls.append(len(calls) + 1)
                return subprocess.CompletedProcess(cmd, 2, stdout="", stderr=non_net_err)

                with self.assertRaises(RuntimeError) as ctx:
                    probe.run_uv_sync_with_retry(
                        ["uv", "sync"],
                        cwd=Path("."),
                        env={},
                        runner=fake_runner,
                        sleep_fn=lambda s: sleeps.append(s),
                        max_attempts=3,
                    )
                self.assertIn("non-transient error on attempt 1", str(ctx.exception))
                self.assertEqual(len(calls), 1, f"must NOT retry non-network error: {non_net_err!r}")
                self.assertEqual(sleeps, [])

    def test_npm_install_retries_transient_network_errors(self) -> None:
        calls = []
        sleeps = []

        def fake_runner(cmd, timeout=None):
            calls.append(len(calls) + 1)
            if len(calls) < 3:
                return subprocess.CompletedProcess(
                    cmd, 1, stdout="", stderr="npm error code ETIMEDOUT\nnpm error network request failed"
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="added 10 packages", stderr="")

        with tempfile.TemporaryDirectory() as td:
            res = probe.run_npm_install_with_retry(
                ["npm", "install", "@openai/codex@0.172.0"],
                prefix_dir=Path(td) / "codex-sidecar",
                runner=fake_runner,
                sleep_fn=lambda s: sleeps.append(s),
                max_attempts=3,
            )
        self.assertEqual(res.returncode, 0)
        self.assertEqual(len(calls), 3)
        self.assertEqual(sleeps, [10, 20])

    def test_p2_26_local_codex_system_skills_manifest_if_present(self) -> None:
        codex = shutil.which("codex")
        if not codex:
            self.skipTest("codex not installed")
        with tempfile.TemporaryDirectory() as td:
            res = probe.probe_codex_system_skills(Path(codex), Path(td))
            self.assertEqual(res["count"], 53, f"unexpected count: {res}")
            self.assertEqual(
                res["manifest_sha256"],
                probe.LOCKED_CODEX_SYSTEM_SKILLS_MANIFEST_SHA256,
                f"unexpected sha256: {res}",
            )
            self.assertTrue(res["manifest_match"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
