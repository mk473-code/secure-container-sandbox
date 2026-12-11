#!/usr/bin/env python3
"""Protected host-side recovery request producer.

Automatically reads original protected Tracee sensor records (collector-owned,
root-private redacted stream), independently validates/matches allowed rules,
signs a recovery request, and writes it to the protected request queue.

Does NOT execute recovery. Destructive execution remains disabled by default.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import time
from pathlib import Path

EVIDENCE_ROOT = Path(os.environ.get('SCS_EVIDENCE_ROOT', '/var/lib/scs-phase2/tracee/evidence'))
# Original protected Tracee sensor records (collector-owned, root-private). Authoritative verification source.
# Default matches operational-v2 protected state dir; override via env for other layouts.
PROTECTED_COLLECTOR_EVIDENCE = Path(os.environ.get('SCS_PROTECTED_COLLECTOR_EVIDENCE_FILE', '/var/lib/scs-phase2/tracee/operational-v2/state/tracee-stream.redacted.jsonl'))
# Optional secondary protected candidate dir (root-owned). Not app-writable alert log.
CANDIDATE_DIR = Path(os.environ.get('SCS_RESPONSE_CANDIDATE_DIR', '/var/lib/scs-phase2/response/candidates'))
REQ_DIR = Path(os.environ.get('SCS_RESPONSE_REQUEST_DIR', '/var/lib/scs-phase2/response/requests'))
PROCESSED_CANDIDATES = Path(os.environ.get('SCS_RESPONSE_PROCESSED_CANDIDATES', '/var/lib/scs-phase2/response/candidates_processed'))
REJECTED_LOG = Path(os.environ.get('SCS_RESPONSE_REJECTED_LOG', '/var/lib/scs-phase2/response/rejected-requests.jsonl'))
KEY_FILE = Path(os.environ.get('SCS_RESPONSE_REQUEST_KEY_FILE', '/var/lib/scs-phase2/response/request_auth.key'))
ALLOWED_RULES = {r.strip() for r in os.environ.get('SCS_RESPONSE_ALLOWED_RULES', 'scs-runtime-threat-malicious-cli,malicious-cli,Sandbox Shell Spawned').split(',') if r.strip()}
MAX_AGE_SECONDS = int(os.environ.get('SCS_RESPONSE_REQUEST_MAX_AGE_SECONDS', '300'))
MAX_CANDIDATES = int(os.environ.get('SCS_RESPONSE_MAX_CANDIDATES', '20'))
SUSPICIOUS_BINS = {'sh','bash','ash','zsh','curl','wget','nc','ncat','netcat','socat','python','python3','perl','ruby','node'}


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode('utf-8')

def now():
    return int(time.time())

def _append_jsonl(path: Path, obj: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    nofollow = getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(str(path), flags | nofollow, 0o640)
    try:
        with os.fdopen(fd, 'a', encoding='utf-8') as fh:
            fh.write(json.dumps(obj, sort_keys=True) + '\n')
    finally:
        try: os.chmod(path, 0o640)
        except Exception: pass

def _reject(reason, source=None, detail=None):
    _append_jsonl(REJECTED_LOG, {'time': now(), 'reason': reason, 'source': str(source) if source else None, 'detail': detail})
    return None

def _load_key():
    data = KEY_FILE.read_bytes().strip()
    if len(data) < 32:
        raise ValueError('key_too_short')
    return data

def _parse_ts(value):
    v = str(value or '').strip()
    if not v:
        raise ValueError('missing_timestamp')
    if v.isdigit():
        return float(v)
    from datetime import datetime, timezone
    dt = datetime.fromisoformat(v.replace('Z', '+00:00'))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()

def _docker_inspect_container(container_id: str) -> dict | None:
    import subprocess
    try:
        p = subprocess.run(['docker', 'inspect', container_id], text=True, capture_output=True, timeout=15)
    except Exception:
        return None
    if p.returncode != 0:
        return None
    try:
        arr = json.loads(p.stdout)
        return arr[0] if isinstance(arr, list) and arr else None
    except Exception:
        return None

def _trusted_protected_evidence_file(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except Exception:
        return False
    if os.path.islink(path) or not path.is_file():
        return False
    if os.name == 'posix':
        if (st.st_mode & 0o022):
            return False
        if st.st_uid != 0:
            return False
    try:
        rp = path.resolve()
        allowed_roots = [Path('/var/lib/scs-phase2/tracee').resolve(), Path('/var/lib/scs-phase2/response').resolve(), EVIDENCE_ROOT.resolve()]
    except Exception:
        return False
    return any(str(rp).startswith(str(ar) + os.sep) or str(rp) == str(ar) for ar in allowed_roots)

def _trusted_source_file(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except Exception:
        return False
    if os.path.islink(path) or not path.is_file():
        return False
    if os.name == 'posix' and (st.st_mode & 0o022):
        return False
    return True

def _extract_container_id(ev: dict) -> str:
    cid = str(ev.get('containerId') or ev.get('container_id') or '').strip().lower()
    if not cid and isinstance(ev.get('container'), dict):
        cid = str(ev['container'].get('id') or ev['container'].get('Id') or '').strip().lower()
    return cid

def _extract_event_name(ev: dict) -> str:
    return str(ev.get('eventName') or ev.get('event_name') or ev.get('event') or '').strip()

def _extract_process_name(ev: dict) -> str:
    return str(ev.get('processName') or ev.get('process_name') or ev.get('comm') or '').strip()

def _extract_pathname(ev: dict) -> str:
    # common tracee arg shapes
    args = ev.get('args')
    if isinstance(args, list):
        for a in args:
            if isinstance(a, dict) and str(a.get('name')) in ('pathname','path','binary','file_path'):
                v = a.get('value')
                if isinstance(v, str): return v
    if isinstance(ev.get('pathname'), str):
        return ev['pathname']
    return ''

def _argv_list(ev: dict) -> list[str]:
    args = ev.get('args')
    if isinstance(args, list):
        for a in args:
            if isinstance(a, dict) and str(a.get('name')) in ('argv', 'cmdline'):
                v = a.get('value')
                if isinstance(v, list):
                    return [str(x) for x in v]
                if isinstance(v, str):
                    return [v]
    return []


def _is_suspicious_exec(ev: dict) -> bool:
    name = _extract_event_name(ev)
    if name != 'sched_process_exec':
        return False
    proc = _extract_process_name(ev).lower()
    base = Path(proc).name if proc else ''
    cmdpath = ''
    args = ev.get('args')
    if isinstance(args, list):
        for a in args:
            if isinstance(a, dict) and str(a.get('name')) == 'cmdpath' and isinstance(a.get('value'), str):
                cmdpath = a['value'].lower()
    cmd_base = Path(cmdpath).name if cmdpath else ''
    argv = _argv_list(ev)
    # Narrow mapping consistent with Sandbox Shell Spawned: shell invocation with -c inside container.
    shell_bins = {'sh', 'bash', 'ash', 'zsh', 'busybox'}
    is_shell = (base in shell_bins) or (cmd_base in shell_bins) or (cmdpath in ('/bin/sh', '/bin/bash', '/bin/ash'))
    if is_shell and ('-c' in argv):
        return True
    # Secondary explicit malicious-cli indicators (conservative): direct suspicious tool exec.
    tool_bins = {'curl', 'wget', 'nc', 'ncat', 'netcat', 'socat'}
    pathname = _extract_pathname(ev).lower()
    path_base = Path(pathname).name if pathname else ''
    if base in tool_bins or cmd_base in tool_bins or path_base in tool_bins:
        return True
    return False

def _map_rule(ev: dict) -> str | None:
    # Conservative mapping from original Tracee sensor records.
    if _is_suspicious_exec(ev):
        name = _extract_event_name(ev)
        argv = _argv_list(ev)
        proc = Path(_extract_process_name(ev).lower()).name
        cmdpath = ''
        args = ev.get('args')
        if isinstance(args, list):
            for a in args:
                if isinstance(a, dict) and str(a.get('name')) == 'cmdpath' and isinstance(a.get('value'), str):
                    cmdpath = a['value'].lower()
        cmd_base = Path(cmdpath).name if cmdpath else ''
        is_shell = proc in {'sh','bash','ash','zsh','busybox'} or cmd_base in {'sh','bash','ash','zsh','busybox'}
        if name == 'sched_process_exec' and is_shell and ('-c' in argv):
            for r in ('Sandbox Shell Spawned', 'malicious-cli', 'scs-runtime-threat-malicious-cli'):
                if r in ALLOWED_RULES:
                    return r
        for r in ('malicious-cli', 'scs-runtime-threat-malicious-cli', 'Sandbox Shell Spawned'):
            if r in ALLOWED_RULES:
                return r
        return next(iter(ALLOWED_RULES), None)
    # allow pre-structured records only when they already carry an allowed rule and required fields
    rule = str(ev.get('rule') or ev.get('event_type') or '').strip()
    if rule in ALLOWED_RULES and str(ev.get('fingerprint') or '').strip():
        return rule
    return None

EVIDENCE_SNAPSHOT_DIR = Path(os.environ.get('SCS_EVIDENCE_SNAPSHOT_DIR', str(Path(os.environ.get('SCS_PROTECTED_COLLECTOR_EVIDENCE_ROOT', '/var/lib/scs-phase2/tracee')) / 'evidence-snapshots')))

def _snapshot_evidence(src: Path) -> Path | None:
    # Create immutable protected snapshot so requests bind to stable evidence (collector may rotate/overwrite stream).
    # Store under protected collector evidence root so runner's allowed-root validation accepts it.
    snap_dir = Path(os.environ.get('SCS_EVIDENCE_SNAPSHOT_DIR', str(EVIDENCE_SNAPSHOT_DIR)))
    base = snap_dir.parent
    try:
        snap_dir.mkdir(parents=True, exist_ok=True)
        st = os.lstat(snap_dir)
        if os.path.islink(snap_dir) or not snap_dir.is_dir():
            return None
        # refuse symlinked parent components by ensuring resolved path stays under expected parent
        try:
            rp = snap_dir.resolve()
            rp_parent = base.resolve()
            if not (str(rp) == str(rp_parent / 'evidence-snapshots')):
                return None
        except Exception:
            return None
        if os.name == 'posix':
            if st.st_uid != 0:
                return None
            # enforce safe dir mode (owner rwx only) then verify
            try:
                os.chmod(snap_dir, 0o700)
            except Exception:
                return None
            st2 = os.lstat(snap_dir)
            if st2.st_uid != 0 or (st2.st_mode & 0o077) or os.path.islink(snap_dir) or (not snap_dir.is_dir()):
                return None
    except Exception:
        return None
    try:
        data = src.read_bytes()
    except Exception:
        return None
    name = hashlib.sha256(data + str(time.time_ns()).encode()).hexdigest()[:24] + '.jsonl'
    snap = snap_dir / name
    if snap.exists() or os.path.islink(snap):
        return None
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    nofollow = getattr(os, 'O_NOFOLLOW', 0)
    try:
        fd = os.open(str(snap), flags | nofollow, 0o640)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(data); f.flush(); os.fsync(f.fileno())
        except Exception:
            try: os.unlink(snap)
            except Exception: pass
            return None
        os.chmod(snap, 0o640)
        return snap
    except Exception:
        return None


def _iter_alert_candidates() -> list[tuple[dict, str]]:
    out = []
    src = PROTECTED_COLLECTOR_EVIDENCE
    if not src.exists() or not _trusted_protected_evidence_file(src):
        return out
    # bind to immutable snapshot
    snap = _snapshot_evidence(src)
    evidence_src = snap if snap and _trusted_protected_evidence_file(snap) else src
    try:
        lines = evidence_src.read_text(encoding='utf-8', errors='replace').splitlines()[-MAX_CANDIDATES:]
    except Exception:
        return out
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict):
            out.append((obj, f'protected_collector:{evidence_src}'))
    return out

def _iter_candidate_files() -> list[tuple[dict, str]]:
    out = []
    if not CANDIDATE_DIR.exists():
        return out
    for p in sorted(CANDIDATE_DIR.glob('*.json'))[:MAX_CANDIDATES]:
        trusted = _trusted_protected_evidence_file(p) if os.name == 'posix' else _trusted_source_file(p)
        if not trusted:
            _reject('candidate_source_untrusted', p)
            continue
        try:
            cand = json.loads(p.read_text(encoding='utf-8'))
        except Exception:
            _reject('candidate_json_invalid', p)
            continue
        if isinstance(cand, dict):
            out.append((cand, str(p)))
    return out

def validate_candidate(candidate: dict, source: str) -> dict | None:
    if not isinstance(candidate, dict):
        return _reject('candidate_not_object', source)
    alert = candidate.get('alert') if isinstance(candidate.get('alert'), dict) else candidate

    rule = _map_rule(alert)
    if not rule:
        return _reject('rule_not_allowed_or_not_mappable', source)
    cid = _extract_container_id(alert)
    if len(cid) != 64 or any(c not in '0123456789abcdef' for c in cid):
        return _reject('invalid_container_id', source)

    # Prefer collector evidence timestamps; raw tracee 'timestamp' may be monotonic ns.
    scs_ev = alert.get('_scs_evidence') if isinstance(alert.get('_scs_evidence'), dict) else {}
    ts_raw = (candidate.get('timestamp') if isinstance(candidate.get('timestamp'), (str, int, float)) and candidate.get('timestamp') not in (True, False) else None) \
        or scs_ev.get('effective_timestamp') or scs_ev.get('capture_timestamp') \
        or alert.get('effective_timestamp') or alert.get('time') or alert.get('event_time') or alert.get('timestamp')
    try:
        ts = _parse_ts(ts_raw)
        # guard: if numeric nanoseconds were passed as epoch-like huge number, reject
        if ts > now() + 86400 * 365:
            # maybe nanoseconds
            if ts > 10**15:
                ts = ts / 1_000_000_000
            elif ts > 10**12:
                ts = ts / 1000
    except Exception as e:
        return _reject('invalid_timestamp', source, str(e)[:120])
    if abs(now() - ts) > MAX_AGE_SECONDS:
        return _reject('expired_candidate', source)

    # Fingerprint: prefer existing; else derive from original protected sensor record fields.
    fp = str(alert.get('fingerprint') or '').strip()
    if not fp:
        base = '|'.join([rule, cid, _extract_event_name(alert), _extract_process_name(alert), _extract_pathname(alert), str(int(ts))])
        fp = hashlib.sha256(base.encode('utf-8', errors='replace')).hexdigest()[:32]

    # Independent verification against original protected sensor record: source must be protected collector evidence.
    if source.startswith('protected_collector:'):
        src_path = Path(source.split(':', 1)[1])
        if not _trusted_protected_evidence_file(src_path):
            return _reject('untrusted_protected_source', source)
        # The candidate came from a protected collector snapshot (immutable). Bind to snapshot bytes.
        try:
            raw = src_path.read_bytes()
        except Exception:
            return _reject('evidence_unreadable', source)
        evidence_digest = hashlib.sha256(raw).hexdigest()
        evidence_path = str(src_path)
    else:
        # secondary protected candidate file: verify it references original protected sensor record by requiring
        # evidence_path to point to protected collector evidence and contain matching container/timestamp marker.
        evidence_path = str(candidate.get('evidence_path') or alert.get('evidence_path') or PROTECTED_COLLECTOR_EVIDENCE)
        ep = Path(evidence_path)
        if not _trusted_protected_evidence_file(ep):
            return _reject('evidence_not_protected_collector_record', source)
        try:
            raw = ep.read_bytes()
            txt = raw.decode('utf-8', errors='replace').lower()
        except Exception:
            return _reject('evidence_unreadable', source)
        if cid not in txt:
            return _reject('evidence_binding_mismatch', source)
        # Create immutable snapshot before signing; bind request to snapshot, never mutable live stream.
        snap = _snapshot_evidence(ep)
        if not snap or not _trusted_protected_evidence_file(snap):
            return _reject('evidence_snapshot_failed', source)
        try:
            snap_raw = snap.read_bytes()
        except Exception:
            return _reject('evidence_snapshot_unreadable', source)
        evidence_digest = hashlib.sha256(snap_raw).hexdigest()
        evidence_path = str(snap)

    insp = _docker_inspect_container(cid)
    if not isinstance(insp, dict):
        return _reject('container_inspect_failed', source)
    insp_id = str(insp.get('Id') or '').lower()
    if insp_id != cid:
        return _reject('container_identity_mismatch', source)

    scs_ev = alert.get('_scs_evidence') if isinstance(alert.get('_scs_evidence'), dict) else {}
    ts_out = scs_ev.get('effective_timestamp') or scs_ev.get('capture_timestamp') or (str(ts_raw) if isinstance(ts_raw, str) else '') or str(int(ts))
    container_name = alert.get('container_name')
    if not container_name and isinstance(alert.get('container'), dict):
        container_name = alert['container'].get('name')
    if not container_name and isinstance(alert.get('container'), str):
        container_name = alert.get('container')
    container_name = str(container_name or 'scs-phase2-sandbox')
    image_digest = str(alert.get('image_digest') or ((alert.get('container') or {}).get('imageDigest') if isinstance(alert.get('container'), dict) else '') or '')
    req = {
        'request_id': 'auto-' + hashlib.sha256((fp + '|' + cid + '|' + str(int(ts)) + '|' + evidence_digest).encode()).hexdigest()[:32],
        'timestamp': int(ts),
        'action': 'docker_recover',
        'evidence_path': evidence_path,
        'evidence_sha256': evidence_digest,
        'alert': {
            'fingerprint': fp,
            'container_id': cid,
            'container_name': container_name,
            'rule': rule,
            'event_type': str(alert.get('event_type') or _extract_event_name(alert) or rule),
            'timestamp': str(ts_out),
            'time': str(ts_out),
            'source_timestamp': str(ts_out),
            'image_digest': image_digest,
            'sensor': 'tracee',
            'source': 'protected_collector_evidence',
        },
    }
    return req

def sign_request(req: dict) -> dict:
    key = _load_key()
    req['signature'] = hmac.new(key, canonical(req), hashlib.sha256).hexdigest()
    return req

def process_once() -> dict:
    REQ_DIR.mkdir(parents=True, exist_ok=True)
    PROCESSED_CANDIDATES.mkdir(parents=True, exist_ok=True)
    stats = {'seen': 0, 'accepted': 0, 'rejected': 0, 'skipped': 0}
    candidates = _iter_alert_candidates() + _iter_candidate_files()
    for cand, source in candidates[:MAX_CANDIDATES]:
        stats['seen'] += 1
        fp = str((cand.get('alert') or cand).get('fingerprint') or _extract_event_name(cand.get('alert') or cand) or '')
        cid = str(_extract_container_id(cand.get('alert') or cand))
        dedupe = PROCESSED_CANDIDATES / (hashlib.sha256((source + '|' + fp + '|' + cid).encode()).hexdigest() + '.done')
        if dedupe.exists():
            stats['skipped'] += 1
            continue
        req = validate_candidate(cand, source)
        if not req:
            stats['rejected'] += 1
            continue
        out = REQ_DIR / (req['request_id'] + '.json')
        if out.exists():
            _reject('request_already_exists', source, req['request_id'])
            stats['rejected'] += 1
            continue
        try:
            signed = sign_request(req)
            data = (json.dumps(signed, indent=2, sort_keys=True) + '\n').encode('utf-8')
            tmp = out.with_suffix('.tmp')
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
            nofollow = getattr(os, 'O_NOFOLLOW', 0)
            fd = os.open(str(tmp), flags | nofollow, 0o640)
            try:
                with os.fdopen(fd, 'wb') as f:
                    f.write(data); f.flush(); os.fsync(f.fileno())
            except Exception:
                try: os.unlink(tmp)
                except Exception: pass
                raise
            os.replace(tmp, out)
            os.chmod(out, 0o640)
            dtmp = dedupe.with_suffix('.tmp')
            dfd = os.open(str(dtmp), flags | nofollow, 0o640)
            try:
                with os.fdopen(dfd, 'w', encoding='utf-8') as f:
                    f.write(json.dumps({'request_id': req['request_id'], 'time': now(), 'source': source}) + '\n')
                    f.flush(); os.fsync(f.fileno())
            except Exception:
                try: os.unlink(dtmp)
                except Exception: pass
                raise
            os.replace(dtmp, dedupe)
            os.chmod(dedupe, 0o640)
            stats['accepted'] += 1
        except Exception as e:
            _reject('request_write_failed', source, str(e)[:120])
            stats['rejected'] += 1
    return stats

def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--once', action='store_true')
    args = ap.parse_args(argv)
    stats = process_once()
    print(json.dumps(stats))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
