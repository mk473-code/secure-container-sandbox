"""Command-line interface for the Cloudflare R2 evidence mirror.

Examples
--------
    python -m r2_archive status --probe
    python -m r2_archive sync --mode full
    python -m r2_archive sync --mode retry
    python -m r2_archive sync --mode verify
    python -m r2_archive list --remote --limit 50
    python -m r2_archive download --key <key> --out evidence.jsonl
    python -m r2_archive smoke

The CLI never prints credentials. ``download`` verifies the SHA-256 from
the SQLite ledger (or the remote metadata for objects not in the ledger
when ``SCS_R2_DOWNLOAD_REMOTE=1``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

from .client import R2Error, build_client
from .config import load_config
from .integrity import sha256_bytes
from .ledger import Ledger
from .status import build_status, list_local, list_remote
from .sync import _remote_matches, run_sync

_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,511}$")


def _print(payload):
    print(json.dumps(payload, indent=2, sort_keys=True, default=str))


def _safe_error(exc):
    if isinstance(exc, R2Error):
        return {"ok": False, "error": exc.code, "detail": str(exc)}
    return {"ok": False, "error": "internal_error",
            "detail": "operation failed; see local logs"}


def cmd_status(args):
    config = load_config()
    status = build_status(config, probe=args.probe,
                          inventory=args.inventory,
                          inventory_limit=args.limit)
    _print(status)
    return 0


def cmd_sync(args):
    config = load_config()
    result = run_sync(config=config, mode=args.mode,
                      dry_run=args.dry_run)
    _print(result)
    if result.get("state") in ("disabled", "unconfigured", "offline"):
        return 2
    return 0 if result.get("ok") else 1


def cmd_list(args):
    config = load_config()
    try:
        if args.remote:
            payload = list_remote(config, limit=args.limit,
                                  cursor=args.cursor)
        else:
            payload = list_local(config, limit=args.limit,
                                 offset=args.offset, status=args.status)
    except R2Error as exc:
        _print(_safe_error(exc))
        return 2
    _print(payload)
    return 0


def cmd_download(args):
    config = load_config()
    key = (args.key or "").strip()
    if not _KEY_RE.match(key) or ".." in key or key.startswith("/"):
        _print({"ok": False, "error": "invalid_key"})
        return 2
    output = Path(args.out).expanduser().resolve()
    if output.exists() and not args.force:
        _print({"ok": False, "error": "output_exists",
                "detail": "pass --force to overwrite"})
        return 2

    ledger = Ledger(Path(config.state_dir) / "r2-ledger.sqlite3")
    row = ledger.get(config.bucket, key)
    if row is None and not config.download_remote:
        _print({"ok": False, "error": "key_not_in_ledger",
                "detail": ("only ledger-known objects can be downloaded; "
                           "set SCS_R2_DOWNLOAD_REMOTE=1 for other "
                           "allow-listed objects")})
        return 2

    try:
        client = build_client(config)
        data = client.read_all(key, max_bytes=config.max_file_bytes)
        digest = sha256_bytes(data)
        expected = row["sha256"] if row else ""
        if not expected:
            stat = client.stat(key)
            expected = (getattr(stat, "metadata", {}) or {}).get(
                "x-amz-meta-sha256", "")
        if args.verify and expected and digest != expected:
            _print({"ok": False, "error": "integrity_mismatch"})
            return 1
        output.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=".r2-download-",
                                         dir=str(output.parent))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            os.replace(temp_name, output)
        except Exception:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise
    except R2Error as exc:
        _print(_safe_error(exc))
        return 2

    _print({"ok": True, "key": key, "out": str(output),
            "bytes": len(data), "sha256": digest,
            "sha256_match": (digest == expected) if expected else None})
    return 0


def cmd_smoke(args):
    """Real, non-destructive R2 smoke test with synthetic safe content."""
    config = load_config()
    if not config.configured:
        _print({"ok": False, "state": "not_configured",
                "problems": list(config.problems)})
        return 2
    # Deterministic synthetic payload: repeated smoke runs use the same
    # content-addressed key, so duplicate prevention can actually be
    # verified. No project evidence or secret is included.
    payload = json.dumps({
        "kind": "secure-container-sandbox-r2-smoke",
        "note": "synthetic test object; contains no project evidence",
    }, sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    key = "{}/_smoke/{}.json".format(config.prefix, digest)
    result = {"ok": False, "key": key, "sha256": digest}
    try:
        client = build_client(config)
        probe = client.probe()
        result["connection"] = probe
        if not probe.get("ok"):
            result["state"] = "offline"
            _print(result)
            return 2
        duplicate = _remote_matches(client, config, key, digest, len(payload))
        result["duplicate_prevented"] = duplicate
        if not duplicate:
            temporary = Path(tempfile.mkstemp(prefix=".r2-smoke-",
                                              suffix=".json")[1])
            try:
                temporary.write_bytes(payload)
                client.put_file(key, temporary, "application/json", digest,
                                metadata={"source": "_smoke",
                                          "category": "_smoke"})
            finally:
                try:
                    temporary.unlink()
                except OSError:
                    pass
        listed, _cursor = client.list_page(prefix="{}/_smoke/".format(
            config.prefix), limit=10)
        result["listed"] = any(obj["key"] == key for obj in listed)
        downloaded = client.read_all(key, max_bytes=config.max_file_bytes)
        result["downloaded"] = True
        result["downloaded_bytes"] = len(downloaded)
        result["sha256_match"] = sha256_bytes(downloaded) == digest
        result["ok"] = bool(result["listed"] and result["sha256_match"])
        result["state"] = "healthy" if result["ok"] else "failed"
        if args.cleanup and result["ok"]:
            client.remove(key)
            result["cleaned_up"] = True
        _print(result)
        return 0 if result["ok"] else 1
    except R2Error as exc:
        result["state"] = "error"
        result.update(_safe_error(exc))
        _print(result)
        return 2


def cmd_config(args):
    config = load_config()
    _print(config.redacted())
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python -m r2_archive",
        description="Cloudflare R2 evidence mirror (local-first).")
    sub = parser.add_subparsers(dest="command", required=True)

    status = sub.add_parser("status", help="show connection and ledger status")
    status.add_argument("--probe", action="store_true",
                        help="perform a live connection check")
    status.add_argument("--inventory", action="store_true",
                        help="include a remote object listing")
    status.add_argument("--limit", type=int, default=50)
    status.set_defaults(func=cmd_status)

    sync = sub.add_parser("sync", help="upload changed evidence")
    sync.add_argument("--mode", choices=("full", "retry", "verify"),
                      default="full")
    sync.add_argument("--dry-run", action="store_true")
    sync.set_defaults(func=cmd_sync)

    listing = sub.add_parser("list", help="list ledger or remote objects")
    listing.add_argument("--remote", action="store_true")
    listing.add_argument("--limit", type=int, default=100)
    listing.add_argument("--offset", type=int, default=0)
    listing.add_argument("--cursor", default=None)
    listing.add_argument("--status", default=None,
                         choices=("pending", "uploaded", "failed"))
    listing.set_defaults(func=cmd_list)

    download = sub.add_parser("download", help="download and verify an object")
    download.add_argument("--key", required=True)
    download.add_argument("--out", required=True)
    download.add_argument("--verify", action="store_true", default=True)
    download.add_argument("--force", action="store_true")
    download.set_defaults(func=cmd_download)

    smoke = sub.add_parser("smoke",
                           help="real R2 smoke test with synthetic content")
    smoke.add_argument("--cleanup", action="store_true",
                       help="remove the synthetic smoke object afterwards")
    smoke.set_defaults(func=cmd_smoke)

    configuration = sub.add_parser("config",
                                   help="print redacted configuration")
    configuration.set_defaults(func=cmd_config)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001 - never print a traceback
        _print(_safe_error(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
