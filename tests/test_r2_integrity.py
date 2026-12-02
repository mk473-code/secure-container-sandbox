"""SHA-256 and consistent-snapshot tests for the R2 mirror."""

from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path

from r2_archive.integrity import (FileTooLarge, UnstableFile, sha256_bytes,
                                  sha256_file, read_stable_snapshot)


class IntegrityTestCase(unittest.TestCase):
    def test_sha256_file_matches_bytes(self):
        data = b"alert record\n" * 100
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "alerts.jsonl"
            path.write_bytes(data)
            self.assertEqual(sha256_file(path), sha256_bytes(data))

    def test_snapshot_is_stable_and_complete(self):
        data = b'{"rule": "terminal_shell"}\n'
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "alerts.jsonl"
            source.write_bytes(data)
            snapshot = read_stable_snapshot(source, Path(tmp) / "tmp", 1024)
            try:
                self.assertEqual(snapshot.sha256, sha256_bytes(data))
                self.assertEqual(snapshot.size, len(data))
                self.assertFalse(snapshot.truncated)
                self.assertEqual(snapshot.path.read_bytes(), data)
            finally:
                snapshot.cleanup()
            self.assertFalse(snapshot.path.exists())

    def test_partial_trailing_record_is_trimmed(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "alerts.jsonl"
            source.write_bytes(b'{"a": 1}\n{"b": ')
            snapshot = read_stable_snapshot(source, Path(tmp) / "tmp", 1024)
            try:
                self.assertTrue(snapshot.truncated)
                self.assertEqual(snapshot.path.read_bytes(), b'{"a": 1}\n')
            finally:
                snapshot.cleanup()

    def test_file_larger_than_limit_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "big.json"
            source.write_bytes(b"x" * 2048)
            with self.assertRaises(FileTooLarge):
                read_stable_snapshot(source, Path(tmp) / "tmp", 1024)

    def test_unstable_source_raises_after_retries(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "changing.jsonl"
            source.write_bytes(b"first\n" * 800000)
            stop = threading.Event()

            def appender():
                try:
                    with open(source, "ab") as handle:
                        while not stop.is_set():
                            handle.write(b'{"appended": true}\n')
                            handle.flush()
                            time.sleep(0.001)
                except OSError:
                    pass

            thread = threading.Thread(target=appender, daemon=True)
            thread.start()
            try:
                with self.assertRaises(UnstableFile):
                    read_stable_snapshot(
                        source, Path(tmp) / "tmp", 64 * 1024 * 1024,
                        retries=1)
            finally:
                stop.set()
                thread.join(timeout=5)

    def test_original_file_is_never_modified(self):
        data = b'{"a": 1}\n{"b": 2}\n'
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "alerts.jsonl"
            source.write_bytes(data)
            snapshot = read_stable_snapshot(source, Path(tmp) / "tmp", 1024)
            try:
                self.assertEqual(source.read_bytes(), data)
            finally:
                snapshot.cleanup()


if __name__ == "__main__":
    unittest.main()
