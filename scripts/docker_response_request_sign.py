#!/usr/bin/env python3
"""Create a signed Docker recovery request (privileged/operator side).

This does NOT execute recovery. It only creates a signed request file in the protected
request directory for the guarded runner.
"""
from __future__ import annotations
import argparse, hashlib, hmac, json, os, time
from pathlib import Path

KEY_FILE = Path(os.environ.get('SCS_RESPONSE_REQUEST_KEY_FILE', '/var/lib/scs-phase2/response/request_auth.key'))
REQ_DIR = Path(os.environ.get('SCS_RESPONSE_REQUEST_DIR', '/var/lib/scs-phase2/response/requests'))

def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode('utf-8')

def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--alert-file', required=True)
    ap.add_argument('--request-id', required=True)
    ap.add_argument('--evidence-path', default='')
    ap.add_argument('--action', default='docker_recover')
    ap.add_argument('--output', default='')
    args = ap.parse_args(argv)
    key = KEY_FILE.read_bytes().strip()
    if len(key) < 32:
        raise SystemExit('key_too_short')
    alert = json.loads(Path(args.alert_file).read_text(encoding='utf-8'))
    if not isinstance(alert, dict):
        raise SystemExit('alert_not_object')
    req = {
        'request_id': args.request_id,
        'timestamp': int(time.time()),
        'action': args.action,
        'alert': alert,
        'evidence_path': args.evidence_path,
    }
    req['signature'] = hmac.new(key, canonical(req), hashlib.sha256).hexdigest()
    out = Path(args.output) if args.output else (REQ_DIR / (args.request_id + '.json'))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(req, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    print(str(out))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
