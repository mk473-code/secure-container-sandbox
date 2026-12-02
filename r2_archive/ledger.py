"""Persistent SQLite synchronization ledger.

The ledger is the local record of which content-addressed objects have
been uploaded, which are pending/failed, and how many attempts each has
had. It is intentionally additive: no function deletes evidence rows or
local files. Concurrent writers are serialised by SQLite (WAL +
``BEGIN IMMEDIATE``), and object keys are unique per bucket, which makes
duplicate prevention atomic across processes.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS objects (
    bucket       TEXT NOT NULL,
    key          TEXT NOT NULL,
    sha256       TEXT NOT NULL,
    size         INTEGER NOT NULL,
    category     TEXT NOT NULL,
    label        TEXT NOT NULL DEFAULT '',
    local_relpath TEXT NOT NULL DEFAULT '',
    content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    status       TEXT NOT NULL DEFAULT 'pending',
    attempts     INTEGER NOT NULL DEFAULT 0,
    last_error   TEXT NOT NULL DEFAULT '',
    etag         TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL,
    uploaded_at  TEXT NOT NULL DEFAULT '',
    verified_at  TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (bucket, key)
);
CREATE INDEX IF NOT EXISTS idx_objects_sha256 ON objects (sha256);
CREATE INDEX IF NOT EXISTS idx_objects_status ON objects (status);

CREATE TABLE IF NOT EXISTS runs (
    run_id       TEXT PRIMARY KEY,
    started_at   TEXT NOT NULL,
    finished_at  TEXT NOT NULL DEFAULT '',
    mode         TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'running',
    uploaded     INTEGER NOT NULL DEFAULT 0,
    skipped      INTEGER NOT NULL DEFAULT 0,
    failed       INTEGER NOT NULL DEFAULT 0,
    bytes        INTEGER NOT NULL DEFAULT 0,
    detail       TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS state (
    name         TEXT PRIMARY KEY,
    value        TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);
"""


def utc_now():
    return datetime.now(timezone.utc).isoformat()


class Ledger:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.init()

    # -- connection -----------------------------------------------------
    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(str(self.path), timeout=30,
                                     isolation_level=None)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=NORMAL")
            connection.execute("PRAGMA busy_timeout=30000")
            yield connection
        finally:
            connection.close()

    def init(self):
        with self._connect() as connection:
            connection.executescript(SCHEMA)

    # -- object operations ---------------------------------------------
    def get(self, bucket, key):
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM objects WHERE bucket=? AND key=?",
                (bucket, key)).fetchone()
        return dict(row) if row else None

    def begin_attempt(self, bucket, key, sha256, size, category, label,
                      local_relpath, content_type):
        """Insert a pending row if absent and return the current row."""
        now = utc_now()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    "INSERT INTO objects (bucket, key, sha256, size, category,"
                    " label, local_relpath, content_type, status, created_at)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)"
                    " ON CONFLICT(bucket, key) DO NOTHING",
                    (bucket, key, sha256, size, category, label,
                     local_relpath, content_type, now))
                row = connection.execute(
                    "SELECT * FROM objects WHERE bucket=? AND key=?",
                    (bucket, key)).fetchone()
                connection.execute("COMMIT")
            except Exception:
                connection.execute("ROLLBACK")
                raise
        return dict(row)

    def mark_uploaded(self, bucket, key, etag="", verified=False):
        now = utc_now()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    "UPDATE objects SET status='uploaded', etag=?,"
                    " uploaded_at=?, verified_at=CASE WHEN ? THEN ? ELSE"
                    " verified_at END, last_error='' WHERE bucket=? AND key=?",
                    (etag or "", now, 1 if verified else 0, now, bucket, key))
                connection.execute("COMMIT")
            except Exception:
                connection.execute("ROLLBACK")
                raise

    def mark_verified(self, bucket, key):
        with self._connect() as connection:
            connection.execute(
                "UPDATE objects SET verified_at=? WHERE bucket=? AND key=?",
                (utc_now(), bucket, key))

    def mark_failed(self, bucket, key, error_code, max_attempts=3):
        """Record a failed attempt; keep retrying until max_attempts."""
        error_code = (error_code or "unknown_error")[:120]
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT attempts FROM objects WHERE bucket=? AND key=?",
                    (bucket, key)).fetchone()
                attempts = (row["attempts"] if row else 0) + 1
                status = "failed" if attempts >= max_attempts else "pending"
                connection.execute(
                    "UPDATE objects SET attempts=?, status=?, last_error=?"
                    " WHERE bucket=? AND key=?",
                    (attempts, status, error_code, bucket, key))
                connection.execute("COMMIT")
            except Exception:
                connection.execute("ROLLBACK")
                raise
        return attempts

    def mark_pending(self, bucket, key):
        with self._connect() as connection:
            connection.execute(
                "UPDATE objects SET status='pending' WHERE bucket=? AND key=?",
                (bucket, key))

    def list_objects(self, limit=100, offset=0, status=None,
                     bucket=None):
        limit = max(1, min(int(limit), 1000))
        offset = max(0, int(offset))
        clauses = []
        params = []
        if status:
            clauses.append("status=?")
            params.append(status)
        if bucket:
            clauses.append("bucket=?")
            params.append(bucket)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM objects{} ORDER BY created_at DESC, key"
                " LIMIT ? OFFSET ?".format(where),
                params + [limit, offset]).fetchall()
            total = connection.execute(
                "SELECT COUNT(*) AS n FROM objects{}".format(where),
                params).fetchone()["n"]
        return [dict(row) for row in rows], total

    def pending_objects(self, limit=100):
        rows, _total = self.list_objects(limit=limit, status="pending")
        return rows

    def failed_objects(self, limit=100):
        rows, _total = self.list_objects(limit=limit, status="failed")
        return rows

    def stats(self, bucket=None):
        where = " WHERE bucket=?" if bucket else ""
        params = (bucket,) if bucket else ()
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT status, COUNT(*) AS n, COALESCE(SUM(size),0) AS bytes"
                " FROM objects{} GROUP BY status".format(where),
                params).fetchall()
            verified = connection.execute(
                "SELECT COUNT(*) AS n FROM objects WHERE verified_at<>''"
                + (" AND bucket=?" if bucket else ""), params).fetchone()["n"]
            total = connection.execute(
                "SELECT COUNT(*) AS n FROM objects{}".format(where),
                params).fetchone()["n"]
            categories = connection.execute(
                "SELECT category, COUNT(*) AS n,"
                " COALESCE(SUM(size),0) AS bytes FROM objects"
                + (" WHERE bucket=?" if bucket else "")
                + " GROUP BY category ORDER BY category", params).fetchall()
        counts = {"pending": 0, "uploaded": 0, "failed": 0}
        bytes_by_status = {"pending": 0, "uploaded": 0, "failed": 0}
        for row in rows:
            counts[row["status"]] = row["n"]
            bytes_by_status[row["status"]] = row["bytes"]
        return {
            "total_objects": total,
            "uploaded_objects": counts["uploaded"],
            "pending_objects": counts["pending"],
            "failed_objects": counts["failed"],
            "verified_objects": verified,
            "uploaded_bytes": bytes_by_status["uploaded"],
            "pending_bytes": bytes_by_status["pending"],
            "categories": [dict(row) for row in categories],
        }

    # -- run history ----------------------------------------------------
    def start_run(self, run_id, mode):
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO runs (run_id, started_at, mode, status)"
                " VALUES (?, ?, ?, 'running')", (run_id, utc_now(), mode))

    def finish_run(self, run_id, status, uploaded=0, skipped=0, failed=0,
                   bytes_uploaded=0, detail=None):
        with self._connect() as connection:
            connection.execute(
                "UPDATE runs SET finished_at=?, status=?, uploaded=?,"
                " skipped=?, failed=?, bytes=?, detail=? WHERE run_id=?",
                (utc_now(), status, uploaded, skipped, failed, bytes_uploaded,
                 json.dumps(detail or {}, separators=(",", ":")), run_id))

    def recent_runs(self, limit=10):
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM runs ORDER BY started_at DESC LIMIT ?",
                (max(1, min(int(limit), 100)),)).fetchall()
        return [dict(row) for row in rows]

    # -- generic state --------------------------------------------------
    def set_state(self, name, value):
        if not isinstance(value, str):
            value = json.dumps(value, separators=(",", ":"))
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO state (name, value, updated_at) VALUES (?, ?, ?)"
                " ON CONFLICT(name) DO UPDATE SET value=excluded.value,"
                " updated_at=excluded.updated_at",
                (name, value, utc_now()))

    def get_state(self, name, default=None):
        with self._connect() as connection:
            row = connection.execute(
                "SELECT value FROM state WHERE name=?", (name,)).fetchone()
        if row is None:
            return default
        value = row["value"]
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return value

    def get_many(self, names):
        if not names:
            return {}
        placeholders = ",".join("?" for _ in names)
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT name, value FROM state WHERE name IN ({})".format(
                    placeholders), list(names)).fetchall()
        result = {}
        for row in rows:
            try:
                result[row["name"]] = json.loads(row["value"])
            except (TypeError, ValueError):
                result[row["name"]] = row["value"]
        return result
