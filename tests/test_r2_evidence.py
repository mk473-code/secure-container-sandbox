"""Strict evidence allow-list, sensitive screening and tracked-file tests."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from r2_archive.config import load_config
from r2_archive.evidence import (CATEGORY_NAMES, discover,
                                 scan_bytes_for_sensitive)

ACCOUNT = "0123456789abcdef0123456789abcdef"
ENDPOINT = "https://{}.r2.cloudflarestorage.com".format(ACCOUNT)


def _config(state_dir, **overrides):
    env = {
        "R2_ENDPOINT": ENDPOINT,
        "R2_ACCESS_KEY_ID": "AKIAR2TESTACCESSKEY",
        "R2_SECRET_ACCESS_KEY": "r2-test-secret-value-0123456789",
        "SCS_R2_STATE_DIR": str(state_dir),
        "SCS_R2_SENSITIVE_SCAN": "1",
    }
    env.update(overrides)
    return load_config(env=env, config_file=Path(state_dir) / "missing.env")


def _write(root, relpath, content):
    path = Path(root) / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class EvidenceTestCase(unittest.TestCase):
    def test_only_allow_listed_paths_are_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "monitoring/alerts/alert-log.jsonl", '{"rule": "x"}\n')
            _write(tmp, "app/api.py", "print('not evidence')\n")
            _write(tmp, "monitoring/r2/r2.env", "R2_SECRET_ACCESS_KEY=leak\n")
            _write(tmp, ".env", "TOKEN=leak\n")
            result = discover(_config(tmp), root=tmp, tracked_paths=set())
            relpaths = {c.relpath for c in result.candidates}
            self.assertIn("monitoring/alerts/alert-log.jsonl", relpaths)
            self.assertNotIn("app/api.py", relpaths)
            self.assertNotIn("monitoring/r2/r2.env", relpaths)
            self.assertNotIn(".env", relpaths)

    def test_tracked_evidence_excluded_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "monitoring/alerts/alert-log.jsonl", '{"rule": "x"}\n')
            tracked = {"monitoring/alerts/alert-log.jsonl"}
            result = discover(_config(tmp), root=tmp, tracked_paths=tracked)
            self.assertEqual(result.candidates, [])
            self.assertIn("monitoring/alerts/alert-log.jsonl",
                          result.excluded_tracked)

    def test_tracked_evidence_included_only_with_opt_in(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "monitoring/alerts/alert-log.jsonl", '{"rule": "x"}\n')
            config = _config(tmp, SCS_R2_INCLUDE_TRACKED="alerts")
            result = discover(config, root=tmp,
                              tracked_paths={"monitoring/alerts/alert-log.jsonl"})
            self.assertEqual([c.relpath for c in result.candidates],
                             ["monitoring/alerts/alert-log.jsonl"])

    def test_category_selection_limits_discovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "monitoring/alerts/alert-log.jsonl", '{"rule": "x"}\n')
            _write(tmp, "monitoring/incidents/incident-log.jsonl",
                   '{"incident": "y"}\n')
            config = _config(tmp, SCS_R2_CATEGORIES="alerts")
            result = discover(config, root=tmp, tracked_paths=set())
            self.assertEqual([c.category for c in result.candidates],
                             ["alerts"])

    def test_sensitive_files_are_excluded_and_labelled(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "monitoring/alerts/alert-log.jsonl",
                   '{"token": "AKIAABCDEFGHIJKLMNOP"}\n')
            result = discover(_config(tmp), root=tmp, tracked_paths=set())
            self.assertEqual(result.candidates, [])
            self.assertTrue(any("aws_access_key_id" in item
                                for item in result.excluded_sensitive))

    def test_private_key_and_jwt_detected(self):
        data = (b"-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n"
                b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature")
        labels = scan_bytes_for_sensitive(data)
        self.assertIn("private_key_block", labels)
        self.assertIn("jwt", labels)

    def test_binary_files_are_not_uploaded(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "monitoring" / "alerts" / "alert-log.jsonl"
            path.parent.mkdir(parents=True)
            path.write_bytes(b"\x00\x01\x02binary")
            result = discover(_config(tmp), root=tmp, tracked_paths=set())
            self.assertEqual(result.candidates, [])
            self.assertTrue(any("binary_content" in item
                                for item in result.excluded_sensitive))

    def test_oversize_files_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "monitoring/alerts/alert-log.jsonl", "x" * 5000)
            config = _config(tmp, SCS_R2_MAX_FILE_BYTES="1024")
            result = discover(config, root=tmp, tracked_paths=set())
            self.assertEqual(result.candidates, [])
            self.assertIn("monitoring/alerts/alert-log.jsonl",
                          result.excluded_too_large)

    def test_unknown_paths_are_never_discovered(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "security/reports/random.json", "{}")
            _write(tmp, "docs/random.md", "# not a report")
            result = discover(_config(tmp), root=tmp, tracked_paths=set())
            self.assertEqual(result.candidates, [])

    def test_all_categories_have_unique_names(self):
        self.assertEqual(len(CATEGORY_NAMES), len(set(CATEGORY_NAMES)))


if __name__ == "__main__":
    unittest.main()
