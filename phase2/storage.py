"""Bounded JSONL reads, crash-safe claims, and hash-chained audit records.

A chain detects internal edits/deletions. Truncating a whole tail requires an
independently retained checkpoint to detect. This is not immutable storage.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import time
import uuid


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def data_root():
    return Path(os.environ.get('SCS_DATA_DIR', 'data/phase2'))


@contextmanager
def file_lock(path, timeout=3):
    """Portable exclusive writer lock. Abandoned locks fail closed, never stolen."""
    path = Path(str(path) + '.lock')
    path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout
    while True:
        try:
            fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            break
        except FileExistsError:
            if time.monotonic() >= deadline:
                raise TimeoutError('storage is locked; investigate abandoned writer')
            time.sleep(.02)
    try:
        yield
    finally:
        path.unlink()


MAX_RECORD_BYTES = 262144
MAX_LOG_BYTES = 16 * 1024 * 1024


class StorageLimitError(OSError):
    """Evidence is unavailable, not empty, when a configured bound is exceeded."""


def bounded_lines(path):
    """Bound allocations and work. Never silently drop corrupt or oversized data."""
    with Path(path).open('rb') as handle:
        if os.fstat(handle.fileno()).st_size > MAX_LOG_BYTES:
            raise StorageLimitError('JSONL size limit exceeded; archive evidence manually before continuing')
        total = 0
        while True:
            line = handle.readline(MAX_RECORD_BYTES + 1)
            if not line:
                break
            total += len(line)
            if len(line) > MAX_RECORD_BYTES:
                raise StorageLimitError('oversized JSONL record')
            if total > MAX_LOG_BYTES:
                raise StorageLimitError('JSONL read budget exceeded')
            yield line.decode('utf-8')


def encoded_record(record):
    if not isinstance(record, dict):
        raise ValueError('JSONL record must be an object')
    encoded = (canonical(record) + '\n').encode('utf-8')
    if len(encoded) > MAX_RECORD_BYTES:
        raise StorageLimitError('oversized JSONL record')
    return encoded


def write_record(path, record):
    """Caller holds writer lock. No rotation/deletion or partial oversized write."""
    encoded = encoded_record(record)
    with Path(path).open('ab') as handle:
        if os.fstat(handle.fileno()).st_size + len(encoded) > MAX_LOG_BYTES:
            raise StorageLimitError('JSONL size limit reached; no evidence deleted')
        handle.write(encoded)
        handle.flush()
        os.fsync(handle.fileno())


def read_jsonl(path, limit=200):
    from collections import deque
    path = Path(path)
    if not path.exists():
        return []
    if not isinstance(limit, int) or not 1 <= limit <= 10000:
        raise ValueError('record limit must be 1 to 10000')
    result = deque(maxlen=limit)
    for line in bounded_lines(path):
        if line.strip():
            value = json.loads(line)
            if not isinstance(value, dict):
                raise ValueError('JSONL record must be an object')
            result.append(value)
    return list(result)


def append_jsonl(path, record):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(path):
        write_record(path, record)


class Audit:
    def __init__(self, root):
        self.path = Path(root) / 'audit.jsonl'

    def verify(self, expected_head=None):
        previous = '0' * 64
        count = 0
        if self.path.exists():
            try:
                for line in bounded_lines(self.path):
                    try:
                        row = json.loads(line)
                        claimed = row.pop('hash')
                        if row['previous_hash'] != previous or digest(row) != claimed:
                            return {'valid': False, 'failed_record': count + 1}
                        previous = claimed
                        count += 1
                    except (ValueError, KeyError, TypeError, AttributeError):
                        return {'valid': False, 'failed_record': count + 1}
            except (StorageLimitError, UnicodeError) as exc:
                return {'valid': False, 'failed_record': count + 1, 'error': str(exc)}
        return {'valid': expected_head is None or previous == expected_head,
                'records': count, 'head': previous,
                'checkpoint_verified': expected_head is not None,
                'limitation': 'Retain the head independently to detect tail truncation.'}

    def append(self, event_type, actor, workload, action, result, event_id=None):
        with file_lock(self.path):
            checked = self.verify()
            if not checked['valid']:
                raise ValueError('audit chain is invalid; refusing append')
            row = {'event_id': event_id or str(uuid.uuid4()), 'time': utcnow(),
                   'event_type': event_type, 'actor': actor, 'workload': workload,
                   'action': action, 'result': result,
                   'previous_hash': checked['head']}
            row['hash'] = digest(row)
            write_record(self.path, row)
            return row


class Claims:
    """SQLite is bundled with Python. Unique durable claims prevent replay.

    An interrupted processing claim is not automatically retried: operator
    reconciliation is needed, since effects may already have occurred.
    """
    def __init__(self, root):
        root = Path(root)
        root.mkdir(parents=True, exist_ok=True)
        self.path = root / 'claims.sqlite3'
        with sqlite3.connect(self.path) as db:
            db.execute('CREATE TABLE IF NOT EXISTS claims (id TEXT PRIMARY KEY, state TEXT NOT NULL, time TEXT NOT NULL)')

    def claim(self, event_id):
        with sqlite3.connect(self.path, timeout=3) as db:
            try:
                db.execute('INSERT INTO claims VALUES (?, ?, ?)', (event_id, 'processing', utcnow()))
                return True
            except sqlite3.IntegrityError:
                return False

    def finish(self, event_id, state):
        with sqlite3.connect(self.path) as db:
            db.execute('UPDATE claims SET state=? WHERE id=?', (state, event_id))
