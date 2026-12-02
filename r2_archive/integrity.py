"""SHA-256 helpers and consistent snapshots of live evidence files.

Evidence files are append-only JSONL logs that are written by other
processes while the mirror runs. Uploading a file that is being appended
to could produce a truncated mid-record object, so this module copies the
file in a stable-read loop and (for line-oriented JSONL) trims the copy to
the last complete newline. The original file is never opened for writing.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

CHUNK_SIZE = 1024 * 1024
_LINE_ORIENTED = {".jsonl", ".log", ".ndjson"}


class SnapshotError(Exception):
    """Base class for snapshot failures (message is safe to display)."""


class FileTooLarge(SnapshotError):
    pass


class UnstableFile(SnapshotError):
    pass


@dataclass
class Snapshot:
    path: Path
    sha256: str
    size: int
    source_size: int
    truncated: bool = False

    def cleanup(self):
        try:
            self.path.unlink()
        except OSError:
            pass


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def read_stable_snapshot(source, dest_dir, max_bytes, retries=5,
                         retry_delay=0.05, sleep=time.sleep):
    """Copy ``source`` to a temporary file that is safe to upload.

    The copy is only accepted when the source's size and nanosecond mtime
    are unchanged for the whole copy. Line-oriented files are trimmed to
    the last complete newline so a partially appended record is never
    uploaded. Raises :class:`FileTooLarge` / :class:`UnstableFile`.
    """
    source = Path(source)
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)

    source_size = source.stat().st_size
    if max_bytes and source_size > max_bytes:
        raise FileTooLarge("file exceeds the configured upload limit")

    last_temp = None
    stable = False
    for _attempt in range(max(1, retries)):
        before = source.stat()
        if max_bytes and before.st_size > max_bytes:
            raise FileTooLarge("file exceeds the configured upload limit")
        fd, temp_name = tempfile.mkstemp(
            prefix=".r2-snapshot-", suffix=source.suffix or ".bin",
            dir=str(dest_dir))
        temp_path = Path(temp_name)
        os.close(fd)
        try:
            with open(source, "rb") as src, open(temp_path, "wb") as dst:
                for chunk in iter(lambda: src.read(CHUNK_SIZE), b""):
                    dst.write(chunk)
            after = source.stat()
        except OSError:
            try:
                temp_path.unlink()
            except OSError:
                pass
            raise
        if (before.st_size == after.st_size
                and before.st_mtime_ns == after.st_mtime_ns):
            last_temp = temp_path
            stable = True
            break
        try:
            temp_path.unlink()
        except OSError:
            pass
        sleep(retry_delay)

    if not stable or last_temp is None:
        raise UnstableFile("file changed while a snapshot was taken")

    truncated = False
    suffix = source.suffix.lower()
    try:
        size = last_temp.stat().st_size
        if suffix in _LINE_ORIENTED and size:
            with open(last_temp, "rb+") as handle:
                handle.seek(-1, os.SEEK_END)
                if handle.read(1) != b"\n":
                    handle.seek(0)
                    data = handle.read()
                    cut = data.rfind(b"\n")
                    if cut < 0:
                        handle.seek(0)
                        handle.truncate(0)
                    else:
                        handle.seek(0)
                        handle.truncate(cut + 1)
                    truncated = True
        size = last_temp.stat().st_size
        digest = sha256_file(last_temp)
    except OSError:
        try:
            last_temp.unlink()
        except OSError:
            pass
        raise

    return Snapshot(path=last_temp, sha256=digest, size=size,
                    source_size=source_size, truncated=truncated)
