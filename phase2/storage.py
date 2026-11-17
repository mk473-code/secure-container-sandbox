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


def read_jsonl(path, limit=200):
    from collections import deque
    path = Path(path)
    if not path.exists():
        return []
    result = deque(maxlen=limit)
    with path.open(encoding='utf-8') as handle:
        for line in handle:
            if len(line) > 262144:
                raise ValueError('oversized JSONL record')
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
        with path.open('a', encoding='utf-8') as handle:
            handle.write(canonical(record) + '\n')
            handle.flush()
            os.fsync(handle.fileno())


class Audit:
    def __init__(self, root):
        self.path = Path(root) / 'audit.jsonl'

    def verify(self, expected_head=None):
        previous = '0' * 64
        count = 0
        if self.path.exists():
            with self.path.open(encoding='utf-8') as handle:
                for line in handle:
                    try:
                        row = json.loads(line)
                        claimed = row.pop('hash')
                        if row['previous_hash'] != previous or digest(row) != claimed:
                            return {'valid': False, 'failed_record': count + 1}
                        previous = claimed
                        count += 1
                    except (ValueError, KeyError, TypeError):
                        return {'valid': False, 'failed_record': count + 1}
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
            with self.path.open('a', encoding='utf-8') as handle:
                handle.write(canonical(row) + '\n')
                handle.flush()
                os.fsync(handle.fileno())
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
