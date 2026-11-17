import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from phase2.storage import Audit, Claims, StorageLimitError, append_jsonl, read_jsonl
from phase2.reconcile import inspect
from phase2.worker import consume
from phase2.response import Engine


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.path = self.root / 'events.jsonl'

    def test_tail_window_keeps_order(self):
        for i in range(5):
            append_jsonl(self.path, {'i': i})
        self.assertEqual(read_jsonl(self.path, 2), [{'i': 3}, {'i': 4}])

    def test_large_existing_log_rejected_not_empty(self):
        self.path.write_bytes(b'{}\n' * 100)
        with patch('phase2.storage.MAX_LOG_BYTES', 10), self.assertRaises(StorageLimitError):
            read_jsonl(self.path)

    def test_large_line_bounded_even_without_newline(self):
        self.path.write_bytes(b'x' * 100)
        with patch('phase2.storage.MAX_RECORD_BYTES', 10), self.assertRaises(StorageLimitError):
            read_jsonl(self.path)

    def test_corrupt_old_record_not_hidden_by_window(self):
        self.path.write_text('bad\n{}\n')
        with self.assertRaises(ValueError):
            read_jsonl(self.path, 1)

    def test_write_limit_preserves_existing_bytes(self):
        self.path.write_bytes(b'{}\n')
        with patch('phase2.storage.MAX_LOG_BYTES', 4), self.assertRaises(StorageLimitError):
            append_jsonl(self.path, {'long': 'value'})
        self.assertEqual(self.path.read_bytes(), b'{}\n')
        self.assertFalse(Path(str(self.path) + '.lock').exists())

    def test_large_record_not_partially_written(self):
        with patch('phase2.storage.MAX_RECORD_BYTES', 10), self.assertRaises(StorageLimitError):
            append_jsonl(self.path, {'long': 'x' * 100})
        self.assertFalse(self.path.exists())

    def test_audit_large_log_is_not_valid(self):
        audit = Audit(self.root)
        audit.append('test', 'test', {}, 'test', 'ok')
        with patch('phase2.storage.MAX_LOG_BYTES', 1):
            self.assertFalse(audit.verify()['valid'])
            with self.assertRaises(ValueError):
                audit.append('test', 'test', {}, 'test', 'ok')

    def test_audit_nonobject_returns_invalid(self):
        (self.root / 'audit.jsonl').write_text('[]\n')
        self.assertFalse(Audit(self.root).verify()['valid'])

    def test_reconcile_missing_root_has_no_side_effect(self):
        absent = self.root / 'absent'
        result = inspect(absent)
        self.assertTrue(result['read_only'])
        self.assertFalse(absent.exists())
        self.assertEqual(result['status'], 'insufficient_claim_evidence')

    def test_reconcile_processing_claim_never_retried(self):
        claim = Claims(self.root)
        claim.claim('a' * 64)
        original = claim.path.read_bytes()
        result = inspect(self.root)
        self.assertEqual(result['status'], 'review_required')
        self.assertIn('processing_active_or_interrupted', result['issues'][0]['reasons'])
        self.assertEqual(claim.path.read_bytes(), original)
        self.assertFalse(Claims(self.root).claim('a' * 64))

    def test_reconcile_completed_missing_incident(self):
        claim = Claims(self.root)
        claim.claim('b' * 64)
        claim.finish('b' * 64, 'response_complete')
        result = inspect(self.root)
        self.assertIn('missing_incidents_evidence', result['issues'][0]['reasons'])

    def test_reconcile_corruption_is_unavailable_not_missing(self):
        self.path.write_text('bad\n')
        result = inspect(self.root)
        self.assertFalse(result['complete'])
        self.assertFalse(result['evidence']['events']['available'])
        self.assertEqual(result['status'], 'review_required')

    def test_reconcile_intake_and_enforcement_kept_separate(self):
        Claims(self.root / 'intake').claim('a')
        result = inspect(self.root)
        self.assertEqual(result['claims']['intake']['inspected'], 1)
        self.assertEqual(result['claims']['enforcement']['inspected'], 0)

    def test_reconcile_claim_window_explicit(self):
        claims = Claims(self.root)
        with sqlite3.connect(claims.path) as db:
            db.executemany('INSERT INTO claims VALUES (?, ?, ?)', [(str(i), 'processing', 'time') for i in range(1002)])
        result = inspect(self.root)
        self.assertEqual(result['claims']['enforcement']['inspected'], 1000)
        self.assertFalse(result['complete'])

    def test_worker_stops_oversized_stream_without_suffix_parse(self):
        policy = json.loads(Path('policies/phase2.json').read_text())
        stream = io.StringIO('x' * 262150 + '\n{}\n')
        result = consume(stream, Engine(self.root, policy))
        self.assertEqual(result['rejected'], 1)
        self.assertFalse((self.root / 'events.jsonl').exists())

    def test_reconcile_claim_result_mismatch_reported(self):
        claim = Claims(self.root)
        claim.claim('a')
        claim.finish('a', 'response_complete')
        append_jsonl(self.root / 'incidents.jsonl', {'event_id': 'a', 'result': 'response_failed'})
        result = inspect(self.root)
        self.assertIn('incidents_result_disagrees_with_claim', result['issues'][0]['reasons'])
