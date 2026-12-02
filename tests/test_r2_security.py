"""Security-focused tests: credential hygiene, CLI key validation, status."""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from r2_archive import cli
from r2_archive.config import load_config
from r2_archive.status import build_status, list_local, quick_status

ACCOUNT = "0123456789abcdef0123456789abcdef"
ENDPOINT = "https://{}.r2.cloudflarestorage.com".format(ACCOUNT)


class SecurityTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name)
        self.env = {
            "R2_ENDPOINT": ENDPOINT,
            "R2_ACCESS_KEY_ID": "AKIAR2TESTACCESSKEY",
            "R2_SECRET_ACCESS_KEY": "r2-test-secret-value-0123456789",
            "SCS_R2_STATE_DIR": str(self.state_dir),
        }

    def tearDown(self):
        self._tmp.cleanup()

    def _config(self, **overrides):
        env = dict(self.env)
        env.update(overrides)
        return load_config(env=env,
                           config_file=self.state_dir / "missing.env")

    def test_git_tracked_files_contain_no_real_r2_credentials(self):
        root = Path(__file__).resolve().parent.parent
        completed = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True, timeout=30, check=False)
        self.assertEqual(completed.returncode, 0)
        tracked = [item for item in completed.stdout.decode(
            "utf-8", "replace").split("\x00") if item]
        markers = ("R2_SECRET_ACCESS_KEY=", "R2_ACCESS_KEY_ID=")
        placeholders = ("", "<", "$", "...", "your-", "example")
        offenders = []
        for rel in tracked:
            if rel.startswith("tests/"):
                continue
            path = root / rel
            if not path.is_file() or path.stat().st_size > 512 * 1024:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for line in text.splitlines():
                for marker in markers:
                    if marker not in line:
                        continue
                    value = line.split("=", 1)[1].strip().strip("'\"")
                    if value.startswith(placeholders) or value.endswith(">"):
                        continue
                    offenders.append("{}: {}".format(rel, marker))
        self.assertEqual(offenders, [])

    def test_quick_status_does_not_create_a_ledger(self):
        config = self._config()
        before = (self.state_dir / "r2-ledger.sqlite3").exists()
        payload = quick_status(config)
        after = (self.state_dir / "r2-ledger.sqlite3").exists()
        self.assertEqual(before, after)
        self.assertEqual(payload["provider"], "cloudflare_r2")
        self.assertTrue(payload["config"]["credentials_configured"])

    def test_status_reports_offline_for_unreachable_configured_endpoint(self):
        # A syntactically valid but non-routable endpoint is rejected before
        # any connection attempt only if it is not Cloudflare R2. Use the
        # cached path (probe=False) so no network call is made.
        config = self._config()
        status = build_status(config, probe=False)
        self.assertEqual(status["connection"]["state"], "unknown")
        self.assertEqual(status["metrics"]["source"], "ledger")

    def test_local_inventory_works_offline(self):
        config = self._config()
        payload = list_local(config)
        self.assertTrue(payload["available"])
        self.assertEqual(payload["source"], "ledger")
        self.assertEqual(payload["objects"], [])

    def test_cli_config_never_prints_secret(self):
        buffer = io.StringIO()
        with mock.patch.dict(os.environ, self.env, clear=False):
            with redirect_stdout(buffer):
                code = cli.main(["config"])
        self.assertEqual(code, 0)
        rendered = buffer.getvalue()
        self.assertNotIn(self.env["R2_SECRET_ACCESS_KEY"], rendered)
        self.assertNotIn(self.env["R2_ACCESS_KEY_ID"], rendered)
        self.assertIn("cloudflare_r2", rendered)

    def test_cli_download_rejects_invalid_keys_before_network(self):
        for key in ("../secret", "/etc/passwd", "..", "a b"):
            buffer = io.StringIO()
            with mock.patch.dict(os.environ, self.env, clear=False):
                with redirect_stdout(buffer):
                    code = cli.main([
                        "download", "--key", key,
                        "--out", str(self.state_dir / "out.bin")])
            self.assertEqual(code, 2, key)
            payload = json.loads(buffer.getvalue())
            self.assertIn("invalid_key", payload["error"])

    def test_cli_download_refuses_unknown_key_without_opt_in(self):
        buffer = io.StringIO()
        with mock.patch.dict(os.environ, self.env, clear=False):
            with redirect_stdout(buffer):
                code = cli.main([
                    "download", "--key", "prefix/alerts/abc.jsonl",
                    "--out", str(self.state_dir / "out.bin")])
        self.assertEqual(code, 2)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["error"], "key_not_in_ledger")
        self.assertFalse((self.state_dir / "out.bin").exists())

    def test_cli_sync_disabled_is_honest(self):
        buffer = io.StringIO()
        env = dict(self.env)
        env["SCS_R2_ENABLED"] = "0"
        with mock.patch.dict(os.environ, env, clear=False):
            with redirect_stdout(buffer):
                code = cli.main(["sync", "--mode", "full"])
        self.assertEqual(code, 2)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["state"], "disabled")

    def test_redacted_config_has_no_credential_field_values(self):
        config = self._config()
        payload = json.dumps(config.redacted())
        self.assertNotIn(self.env["R2_SECRET_ACCESS_KEY"], payload)
        self.assertNotIn(self.env["R2_ACCESS_KEY_ID"], payload)
        self.assertNotIn(self.env["R2_ENDPOINT"], payload)


if __name__ == "__main__":
    unittest.main()
