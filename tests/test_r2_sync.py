"""Upload, download, dedupe, retry, offline and concurrency tests."""

from __future__ import annotations

import hashlib
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace

from r2_archive.client import R2Error
from r2_archive.config import load_config
from r2_archive.evidence import discover
from r2_archive.ledger import Ledger
from r2_archive.locking import FileLock, is_locked
from r2_archive.sync import (STOP_EVENT, clear_stop, request_stop, run_sync,
                             with_backoff)

ACCOUNT = "0123456789abcdef0123456789abcdef"
ENDPOINT = "https://{}.r2.cloudflarestorage.com".format(ACCOUNT)


class FakeObject:
    def __init__(self, key, data, metadata, etag="etag"):
        self.object_name = key
        self.size = len(data)
        self.metadata = dict(metadata)
        self.etag = etag
        self.data = data
        self.last_modified = None


class FakeClient:
    """In-memory S3-compatible double; no network, no credentials."""

    def __init__(self, online=True):
        self.online = online
        self.objects = {}
        self.put_count = 0
        self.put_attempts = 0
        self.get_count = 0
        self.fail_put_times = 0
        self.corrupt_metadata = False

    def probe(self):
        if not self.online:
            return {"ok": False, "latency_ms": 1.0,
                    "error": "network_error", "retryable": True}
        return {"ok": True, "latency_ms": 1.0, "error": ""}

    def put_file(self, key, path, content_type, sha256, metadata=None):
        self.put_attempts += 1
        if self.fail_put_times > 0:
            self.fail_put_times -= 1
            raise R2Error("ServiceUnavailable", "temporary failure",
                          retryable=True)
        data = Path(path).read_bytes()
        metadata = dict(metadata or {})
        metadata["x-amz-meta-sha256"] = (
            "0" * 64 if self.corrupt_metadata else sha256)
        metadata["x-amz-meta-category"] = metadata.get("category", "")
        metadata["x-amz-meta-source"] = metadata.get("source", "")
        self.objects[key] = FakeObject(key, data, metadata)
        self.put_count += 1
        return {"etag": "etag", "key": key}

    def stat(self, key):
        if key not in self.objects:
            raise R2Error("NoSuchKey", "missing")
        return self.objects[key]

    def read_all(self, key, max_bytes=None):
        if key not in self.objects:
            raise R2Error("NoSuchKey", "missing")
        self.get_count += 1
        return self.objects[key].data

    def list_page(self, prefix=None, start_after=None, limit=100):
        keys = sorted(k for k in self.objects
                      if prefix is None or k.startswith(prefix))
        if start_after:
            keys = [k for k in keys if k > start_after]
        page = keys[:limit]
        cursor = page[-1] if len(keys) > limit else None
        return ([{"key": k, "size": self.objects[k].size,
                  "etag": self.objects[k].etag, "last_modified": ""}
                 for k in page], cursor)


class SyncTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"
        self.state_dir.mkdir()
        alert = self.root / "monitoring" / "alerts" / "alert-log.jsonl"
        alert.parent.mkdir(parents=True)
        alert.write_text(
            '{"rule": "terminal_shell_in_container", "severity": "WARNING"}\n',
            encoding="utf-8")
        self.alert = alert
        self.config = load_config(env={
            "R2_ENDPOINT": ENDPOINT,
            "R2_ACCESS_KEY_ID": "AKIAR2TESTACCESSKEY",
            "R2_SECRET_ACCESS_KEY": "r2-test-secret-value-0123456789",
            "SCS_R2_STATE_DIR": str(self.state_dir),
            "SCS_R2_SENSITIVE_SCAN": "1",
            "SCS_R2_MAX_ATTEMPTS": "3",
        }, config_file=self.root / "missing.env")
        self.ledger = Ledger(self.state_dir / "r2-ledger.sqlite3")
        self.client = FakeClient()

    def tearDown(self):
        clear_stop()
        self._tmp.cleanup()

    def _run(self, **kwargs):
        return run_sync(config=self.config, ledger=self.ledger,
                        root=self.root, client=kwargs.pop("client",
                                                          self.client),
                        sleep=lambda _s: None, **kwargs)

    def test_discovery_finds_allow_listed_evidence(self):
        discovery = discover(self.config, root=self.root, tracked_paths=set())
        self.assertEqual([c.relpath for c in discovery.candidates],
                         ["monitoring/alerts/alert-log.jsonl"])

    def test_real_upload_and_integrity(self):
        result = self._run(mode="full")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["uploaded"], 1)
        self.assertEqual(result["verified"], 1)
        self.assertEqual(self.client.put_count, 1)
        key = list(self.client.objects)[0]
        stored = self.client.objects[key]
        self.assertEqual(
            stored.metadata["x-amz-meta-sha256"],
            hashlib.sha256(stored.data).hexdigest())
        self.assertEqual(stored.metadata["x-amz-meta-category"], "alerts")

    def test_content_addressed_duplicate_prevention(self):
        first = self._run(mode="full")
        second = self._run(mode="full")
        self.assertEqual(first["uploaded"], 1)
        self.assertEqual(second["uploaded"], 0)
        self.assertEqual(second["skipped"], 1)
        self.assertEqual(self.client.put_count, 1)
        rows, total = self.ledger.list_objects()
        self.assertEqual(total, 1)
        self.assertEqual(rows[0]["status"], "uploaded")

    def test_changed_content_creates_new_key_without_overwriting_history(self):
        self._run(mode="full")
        self.alert.write_text(
            '{"rule": "terminal_shell_in_container", "severity": "WARNING"}\n'
            '{"rule": "read_sensitive_file", "severity": "CRITICAL"}\n',
            encoding="utf-8")
        result = self._run(mode="full")
        self.assertEqual(result["uploaded"], 1)
        self.assertEqual(self.client.put_count, 2)
        _, total = self.ledger.list_objects()
        self.assertEqual(total, 2)

    def test_retry_with_backoff_recovers_transient_failure(self):
        self.client.fail_put_times = 2
        result = self._run(mode="full")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["uploaded"], 1)
        self.assertEqual(self.client.put_attempts, 3)
        self.assertEqual(self.client.put_count, 1)

    def test_integrity_mismatch_is_reported_not_hidden(self):
        self.client.corrupt_metadata = True
        result = self._run(mode="full")
        self.assertEqual(result["uploaded"], 0)
        self.assertGreaterEqual(result["failed"], 1)
        self.assertIn("integrity_mismatch", result["errors"])
        row = self.ledger.list_objects()[0][0]
        self.assertNotEqual(row["status"], "uploaded")

    def test_offline_probe_keeps_evidence_local_and_records_run(self):
        offline = FakeClient(online=False)
        result = self._run(mode="full", client=offline)
        self.assertEqual(result["state"], "offline")
        self.assertFalse(result["ok"])
        self.assertEqual(self.ledger.get_state("last_state"), "offline")
        runs = self.ledger.recent_runs()
        self.assertEqual(runs[0]["status"], "offline")
        self.assertEqual(offline.put_count, 0)
        self.assertTrue(self.alert.is_file())

    def test_automatic_recovery_after_reconnection(self):
        offline = FakeClient(online=False)
        self._run(mode="full", client=offline)
        result = self._run(mode="full", client=self.client)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["uploaded"], 1)
        self.assertEqual(self.ledger.get_state("last_state"), "healthy")

    def test_existing_remote_object_is_adopted_not_reuploaded(self):
        discovery = discover(self.config, root=self.root, tracked_paths=set())
        candidate = discovery.candidates[0]
        data = self.alert.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        key = "{}/alerts/{}.jsonl".format(self.config.prefix, digest)
        self.client.objects[key] = FakeObject(
            key, data, {"x-amz-meta-sha256": digest})
        result = self._run(mode="full")
        self.assertEqual(result["uploaded"], 0)
        self.assertEqual(result["skipped"], 1)
        self.assertEqual(result["verified"], 1)

    def test_concurrent_sync_is_refused(self):
        lock = FileLock(self.state_dir / "r2-sync.lock")
        self.assertTrue(lock.acquire())
        try:
            result = self._run(mode="full")
            self.assertEqual(result["state"], "busy")
            self.assertEqual(result["errors"], ["sync_in_progress"])
            self.assertEqual(self.client.put_count, 0)
        finally:
            lock.release()
        result = self._run(mode="full")
        self.assertTrue(result["ok"], result)

    def test_stop_event_stops_cleanly(self):
        request_stop()
        result = self._run(mode="full")
        self.assertEqual(result["state"], "stopped")
        self.assertEqual(self.client.put_count, 0)
        self.assertTrue(self.alert.is_file())

    def test_verify_mode_detects_corrupt_remote_bytes(self):
        self._run(mode="full")
        key = list(self.client.objects)[0]
        self.client.objects[key].data = b"tampered"
        self.config.full_verify = True
        result = self._run(mode="verify")
        self.assertGreaterEqual(result["failed"], 1)
        self.assertIn("integrity_mismatch", result["errors"])

    def test_with_backoff_is_capped_and_stops_on_terminal_error(self):
        delays = []
        attempts = {"n": 0}

        def flaky():
            attempts["n"] += 1
            raise R2Error("ServiceUnavailable", "retry", retryable=True)

        with self.assertRaises(R2Error):
            with_backoff(flaky, attempts=5, sleep=delays.append,
                         base=1.0, cap=2.0)
        self.assertEqual(attempts["n"], 5)
        self.assertEqual(len(delays), 4)
        self.assertLessEqual(max(delays), 2.25)

        terminal = {"n": 0}

        def denied():
            terminal["n"] += 1
            raise R2Error("AccessDenied", "denied", retryable=False)

        with self.assertRaises(R2Error):
            with_backoff(denied, attempts=5, sleep=lambda _s: None)
        self.assertEqual(terminal["n"], 1)


if __name__ == "__main__":
    unittest.main()
