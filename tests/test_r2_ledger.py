"""SQLite synchronization ledger tests."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from r2_archive.ledger import Ledger


class LedgerTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.ledger = Ledger(Path(self._tmp.name) / "ledger.sqlite3")
        self.bucket = "secure-container-evidence"

    def tearDown(self):
        self._tmp.cleanup()

    def _row(self, key="k", sha="a" * 64):
        return self.ledger.begin_attempt(
            self.bucket, key, sha, 10, "alerts", "Runtime alerts",
            "monitoring/alerts/alert-log.jsonl", "application/x-ndjson")

    def test_begin_attempt_is_idempotent(self):
        first = self._row()
        second = self._row()
        self.assertEqual(first["key"], second["key"])
        rows, total = self.ledger.list_objects()
        self.assertEqual(total, 1)

    def test_upload_then_duplicate_skips_new_row(self):
        self._row()
        self.ledger.mark_uploaded(self.bucket, "k", etag="etag1",
                                  verified=True)
        row = self._row()
        self.assertEqual(row["status"], "uploaded")
        self.assertTrue(row["verified_at"])
        self.assertEqual(row["etag"], "etag1")
        _, total = self.ledger.list_objects()
        self.assertEqual(total, 1)

    def test_failed_attempts_retained_until_max(self):
        self._row()
        self.assertEqual(
            self.ledger.mark_failed(self.bucket, "k", "network_error", 3), 1)
        row = self.ledger.get(self.bucket, "k")
        self.assertEqual(row["status"], "pending")
        self.ledger.mark_failed(self.bucket, "k", "network_error", 3)
        self.ledger.mark_failed(self.bucket, "k", "network_error", 3)
        row = self.ledger.get(self.bucket, "k")
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["attempts"], 3)
        self.assertEqual(row["last_error"], "network_error")

    def test_stats_and_categories_are_real(self):
        self._row("a", "a" * 64)
        self.ledger.mark_uploaded(self.bucket, "a", verified=True)
        self._row("b", "b" * 64)
        stats = self.ledger.stats(self.bucket)
        self.assertEqual(stats["total_objects"], 2)
        self.assertEqual(stats["uploaded_objects"], 1)
        self.assertEqual(stats["pending_objects"], 1)
        self.assertEqual(stats["verified_objects"], 1)
        self.assertEqual(stats["uploaded_bytes"], 10)
        self.assertEqual(stats["pending_bytes"], 10)
        self.assertEqual(stats["categories"][0]["category"], "alerts")

    def test_runs_are_recorded(self):
        self.ledger.start_run("run-1", "full")
        self.ledger.finish_run("run-1", "healthy", uploaded=2, skipped=1,
                               failed=0, bytes_uploaded=20,
                               detail={"excluded": {}})
        runs = self.ledger.recent_runs()
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["status"], "healthy")
        self.assertEqual(runs[0]["uploaded"], 2)
        self.assertEqual(runs[0]["bytes"], 20)

    def test_state_roundtrip(self):
        self.ledger.set_state("last_state", "healthy")
        self.ledger.set_state("last_uploaded", 3)
        self.assertEqual(self.ledger.get_state("last_state"), "healthy")
        self.assertEqual(self.ledger.get_state("last_uploaded"), 3)
        self.assertEqual(self.ledger.get_state("missing", "fallback"),
                         "fallback")

    def test_pagination_and_status_filters(self):
        for index in range(5):
            self._row("k{}".format(index), str(index) * 64)
        rows, total = self.ledger.list_objects(limit=2, offset=0)
        self.assertEqual(total, 5)
        self.assertEqual(len(rows), 2)
        pending = self.ledger.pending_objects(limit=10)
        self.assertEqual(len(pending), 5)

    def test_ledger_does_not_delete_rows(self):
        self._row()
        self.ledger.mark_uploaded(self.bucket, "k", verified=True)
        self.ledger.mark_failed(self.bucket, "k", "remote_missing", 3)
        row = self.ledger.get(self.bucket, "k")
        self.assertIsNotNone(row)
        self.assertGreaterEqual(row["attempts"], 1)


if __name__ == "__main__":
    unittest.main()
