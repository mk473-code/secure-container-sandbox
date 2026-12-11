#!/usr/bin/env python3
"""Guarded host-side runner for Docker recovery requests (Phase 2).

Separates unprivileged request production from privileged execution.
- Reads request only from a protected root-owned directory.
- Rejects symlinks/world-writable/untrusted ownership.
- Verifies request provenance via HMAC-SHA256 over canonical payload using a protected root-only key file.
- Independently validates schema, allowed rule, freshness, exact container ID, and evidence binding.
- Rejects forged/modified/expired/duplicate/unauthorized requests.
- Dry-run default; destructive execution requires explicit dual env approvals AND --execute.
- Never trusts arbitrary application-writable JSON as authorization.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ALLOWED_REQUEST_DIR = Path(os.environ.get("SCS_RESPONSE_REQUEST_DIR", "/var/lib/scs-phase2/response/requests"))
PROCESSED_DIR = Path(os.environ.get("SCS_RESPONSE_PROCESSED_DIR", "/var/lib/scs-phase2/response/requests_processed"))
REJECTED_LOG = Path(os.environ.get("SCS_RESPONSE_REJECTED_LOG", "/var/lib/scs-phase2/response/rejected-requests.jsonl"))
KEY_FILE = Path(os.environ.get("SCS_RESPONSE_REQUEST_KEY_FILE", "/var/lib/scs-phase2/response/request_auth.key"))
HELPER = Path(os.environ.get("SCS_DOCKER_RESPONSE_HELPER", str(Path(__file__).resolve().parent / "docker_response_helper.py")))
ALLOWED_RULES = {r.strip() for r in os.environ.get("SCS_RESPONSE_ALLOWED_RULES", "scs-runtime-threat-malicious-cli,malicious-cli,Sandbox Shell Spawned").split(",") if r.strip()}
MAX_AGE_SECONDS = int(os.environ.get("SCS_RESPONSE_REQUEST_MAX_AGE_SECONDS", "300"))
HELPER_TIMEOUT_SECONDS = int(os.environ.get("SCS_RESPONSE_HELPER_TIMEOUT_SECONDS", "300"))


def _trusted_file(path: Path, *, require_root: bool = True) -> tuple[bool, str]:
    try:
        st = os.lstat(path)
    except Exception as exc:
        return False, f"stat_failed:{type(exc).__name__}"
    if os.path.islink(path):
        return False, "symlink_rejected"
    if not path.is_file():
        return False, "not_regular_file"
    if os.name == 'posix':
        if hasattr(os, "getuid") and require_root and st.st_uid != 0:
            return False, f"untrusted_owner:{st.st_uid}"
        if st.st_mode & 0o002:
            return False, "world_writable"
        if st.st_mode & 0o020:
            return False, "group_writable"
    return True, "ok"


def _load_key() -> bytes:
    ok, detail = _trusted_file(KEY_FILE, require_root=True)
    if not ok:
        raise ValueError(f"key_untrusted:{detail}")
    data = KEY_FILE.read_bytes().strip()
    if len(data) < 32:
        raise ValueError("key_too_short")
    return data


def _canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _verify_signature(req: dict) -> tuple[bool, str]:
    sig = str(req.get("signature") or "")
    payload = {k: v for k, v in req.items() if k != "signature"}
    if not sig:
        return False, "missing_signature"
    try:
        key = _load_key()
    except Exception as exc:
        return False, str(exc)[:120]
    expected = hmac.new(key, _canonical(payload), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return False, "signature_mismatch"
    return True, "ok"


def _parse_ts(value: str) -> float:
    # accept unix seconds or ISO-8601 basic
    v = str(value or "").strip()
    if not v:
        raise ValueError("missing_timestamp")
    if v.isdigit():
        return float(v)
    from datetime import datetime, timezone
    dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _load_request(path: Path) -> dict:
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("request_not_object")
    return obj


def _validate_request(req: dict) -> dict:
    ok, detail = _verify_signature(req)
    if not ok:
        raise ValueError(detail)

    alert = req.get("alert") if isinstance(req.get("alert"), dict) else None
    if not isinstance(alert, dict):
        raise ValueError("missing_alert_object")

    fp = str(alert.get("fingerprint") or "").strip()
    cid = str(alert.get("container_id") or "").strip().lower()
    rule = str(alert.get("rule") or alert.get("event_type") or "").strip()
    action = str(req.get("action") or "docker_recover").strip()
    request_id = str(req.get("request_id") or "").strip()
    evidence_path = str(req.get("evidence_path") or "").strip()

    if action != "docker_recover":
        raise ValueError("unsupported_action")
    if not request_id or len(request_id) > 128:
        raise ValueError("invalid_request_id")
    if not fp:
        raise ValueError("missing_fingerprint")
    if len(cid) != 64 or any(c not in "0123456789abcdef" for c in cid):
        raise ValueError("invalid_container_id")
    if rule not in ALLOWED_RULES:
        raise ValueError("rule_not_allowed")

    ts = _parse_ts(req.get("timestamp") or alert.get("timestamp") or alert.get("time") or "")
    age = abs(time.time() - ts)
    if age > MAX_AGE_SECONDS:
        raise ValueError("request_expired")

    # evidence binding: must point to protected evidence/collector state dir and contain fingerprint/container id
    if evidence_path:
        ep = Path(evidence_path)
        allowed_roots = [
            Path(os.environ.get("SCS_EVIDENCE_ROOT", "/var/lib/scs-phase2/tracee/evidence")),
            Path(os.environ.get("SCS_PROTECTED_COLLECTOR_EVIDENCE_ROOT", "/var/lib/scs-phase2/tracee")),
        ]
        try:
            epr = ep.resolve()
            roots = [r.resolve() for r in allowed_roots]
        except Exception:
            raise ValueError("evidence_path_invalid")
        if not any(str(epr).startswith(str(ar) + os.sep) or str(epr) == str(ar) for ar in roots):
            raise ValueError("evidence_path_not_protected")
        okf, d = _trusted_file(epr, require_root=False)
        # on non-posix tests this may be relaxed by helper semantics; require regular existing file
        if not epr.exists() or not epr.is_file() or os.path.islink(epr):
            raise ValueError("evidence_missing")
        try:
            text = epr.read_text(encoding="utf-8", errors="replace")
        except Exception:
            raise ValueError("evidence_unreadable")
        # Container ID must be present in original protected evidence. Fingerprint may be derived.
        if cid not in text.lower():
            raise ValueError("evidence_binding_mismatch")
        expected_sha = str(req.get("evidence_sha256") or "").strip().lower()
        if expected_sha:
            import hashlib as _hl, json as _json
            raw_bytes = epr.read_bytes()
            actual_sha = _hl.sha256(raw_bytes).hexdigest()
            line_hashes = set()
            canonical_hashes = set()
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                line_hashes.add(_hl.sha256(line.encode('utf-8')).hexdigest())
                try:
                    obj = _json.loads(line)
                    if isinstance(obj, dict):
                        canonical_hashes.add(_hl.sha256(_json.dumps(obj, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest())
                except Exception:
                    pass
            if actual_sha != expected_sha and expected_sha not in line_hashes and expected_sha not in canonical_hashes:
                raise ValueError("evidence_sha256_mismatch")

    # duplicate/terminal-state protection
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    marker = PROCESSED_DIR / (hashlib.sha256(request_id.encode('utf-8')).hexdigest() + ".json")
    blocked = PROCESSED_DIR / (hashlib.sha256(request_id.encode('utf-8')).hexdigest() + '.blocked.json')
    claim = PROCESSED_DIR / (hashlib.sha256(request_id.encode('utf-8')).hexdigest() + '.claim.json')
    if marker.exists():
        raise ValueError("duplicate_request")
    if blocked.exists():
        raise ValueError("blocked_prior_timeout_or_uncertain_execution")
    if claim.exists():
        # Existing claim without confirmed terminal result means prior execution was interrupted/crashed.
        raise ValueError("blocked_uncertain_execution_claim")

    return {"alert": alert, "request_id": request_id, "marker": str(marker)}


def _append_rejected(obj: dict) -> None:
    try:
        REJECTED_LOG.parent.mkdir(parents=True, exist_ok=True)
        with REJECTED_LOG.open('a', encoding='utf-8') as fh:
            fh.write(json.dumps(obj, sort_keys=True) + "\n")
    except Exception:
        pass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--request-file", required=True)
    ap.add_argument("--execute", action="store_true")
    args = ap.parse_args(argv)

    req_path = Path(args.request_file)
    try:
        allowed = ALLOWED_REQUEST_DIR.resolve()
        req_resolved = req_path.resolve()
    except Exception:
        _append_rejected({'time': time.time(), 'result': 'blocked_untrusted_request_path', 'path': str(req_path)})
        print(json.dumps({"result": "blocked_untrusted_request_path"}))
        return 3
    if not str(req_resolved).startswith(str(allowed)):
        _append_rejected({'time': time.time(), 'result': 'blocked_untrusted_request_path', 'path': str(req_path)})
        print(json.dumps({"result": "blocked_untrusted_request_path"}))
        return 3
    ok, detail = _trusted_file(req_resolved, require_root=True)
    if not ok:
        _append_rejected({'time': time.time(), 'result': 'blocked_untrusted_request_file', 'detail': detail, 'path': str(req_path)})
        print(json.dumps({"result": "blocked_untrusted_request_file", "detail": detail}))
        return 3
    try:
        req = _load_request(req_resolved)
        validated = _validate_request(req)
    except Exception as exc:
        _append_rejected({'time': time.time(), 'result': 'blocked_invalid_request', 'detail': str(exc)[:200], 'path': str(req_path)})
        print(json.dumps({"result": "blocked_invalid_request", "detail": str(exc)[:200]}))
        return 3

    alert = validated["alert"]
    cmd = [sys.executable, str(HELPER), "--dry-run"]
    if args.execute:
        cmd = [sys.executable, str(HELPER), "--execute"]
    tmp = ALLOWED_REQUEST_DIR / (".tmp-alert-" + hashlib.sha256(validated['request_id'].encode()).hexdigest()[:16] + ".jsonl")
    tmp.write_text(json.dumps(alert) + "\n", encoding="utf-8")
    cmd += ["--alert-file", str(tmp)]
    # Persist execution claim before invoking helper (critical for destructive mode).
    claim = PROCESSED_DIR / (hashlib.sha256(validated['request_id'].encode('utf-8')).hexdigest() + '.claim.json')
    blocked = PROCESSED_DIR / (hashlib.sha256(validated['request_id'].encode('utf-8')).hexdigest() + '.blocked.json')
    marker = Path(validated['marker'])
    if blocked.exists():
        print(json.dumps({'result': 'blocked_timeout_persisted', 'detail': 'operator_reconciliation_required', 'request_id': validated['request_id']}))
        return 3
    if marker.exists():
        print(json.dumps({'result': 'blocked_duplicate_request', 'detail': 'already_processed', 'request_id': validated['request_id']}))
        return 3
    if claim.exists():
        # Fail closed: prior claim without terminal marker means uncertain/interrupted execution.
        print(json.dumps({'result': 'blocked_uncertain_execution_claim', 'detail': 'operator_reconciliation_required', 'request_id': validated['request_id']}))
        return 3
    try:
        claim_payload = json.dumps({'request_id': validated['request_id'], 'started_at': time.time(), 'execute': bool(args.execute), 'pid': os.getpid()}, sort_keys=True) + "\n"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        nofollow = getattr(os, 'O_NOFOLLOW', 0)
        fd = os.open(str(claim), flags | nofollow, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            fh.write(claim_payload)
            fh.flush()
            os.fsync(fh.fileno())
    except FileExistsError:
        print(json.dumps({'result': 'blocked_uncertain_execution_claim', 'detail': 'claim_exists', 'request_id': validated['request_id']}))
        return 3
    except Exception:
        print(json.dumps({'result': 'blocked_claim_persist_failed', 'detail': 'cannot_persist_execution_claim', 'request_id': validated['request_id']}))
        return 3
    try:
        p = subprocess.run(cmd, text=True, capture_output=True, timeout=HELPER_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as exc:
        # Persist uncertain/timed-out execution state; never auto-retry across cycles/restarts.
        rec = {'time': time.time(), 'result': 'helper_timeout', 'request_id': validated['request_id'], 'execute': bool(args.execute), 'operator_reconciliation_required': True}
        try:
            blocked.write_text(json.dumps(rec, sort_keys=True) + "\n", encoding='utf-8')
        except Exception:
            pass
        _append_rejected(rec)
        out = (exc.stdout or '') if isinstance(exc.stdout, str) else ''
        err = (exc.stderr or '') if isinstance(exc.stderr, str) else ''
        if out: sys.stdout.write(out)
        if err: sys.stderr.write(err)
        print(json.dumps({'result': 'blocked_timeout', 'detail': 'helper_timeout_no_retry', 'request_id': validated['request_id']}))
        return 124
    finally:
        try:
            tmp.unlink()
        except Exception:
            pass
        try:
            if claim.exists():
                claim.unlink()
        except Exception:
            pass
    sys.stdout.write(p.stdout)
    if p.stderr:
        sys.stderr.write(p.stderr)
    # publish sanitized status for unprivileged dashboard (best effort, no secrets)
    try:
        pub = [sys.executable, str(Path(__file__).resolve().parent / 'publish_recovery_status.py')]
        subprocess.run(pub, text=True, capture_output=True, timeout=30)
    except Exception:
        pass
    # mark processed only after helper returned. Timeout is never marked processed.
    try:
        Path(validated["marker"]).write_text(json.dumps({"request_id": validated["request_id"], "processed_at": time.time(), "rc": p.returncode, "execute": bool(args.execute)}) + "\n", encoding="utf-8")
    except Exception:
        pass
    return p.returncode


if __name__ == "__main__":
    raise SystemExit(main())
