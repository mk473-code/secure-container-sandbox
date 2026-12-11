#!/usr/bin/env python3
"""Bounded dispatcher for guarded recovery requests.

Scans protected request directory and invokes runner once per pending request.
Does not execute destructive recovery unless runner is explicitly invoked with --execute
by operator/service configuration. This dispatcher defaults to dry-run.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

REQ_DIR = Path(os.environ.get('SCS_RESPONSE_REQUEST_DIR', '/var/lib/scs-phase2/response/requests'))
PROCESSED_DIR = Path(os.environ.get('SCS_RESPONSE_PROCESSED_DIR', '/var/lib/scs-phase2/response/requests_processed'))
RUNNER = Path(os.environ.get('SCS_DOCKER_RESPONSE_RUNNER', str(Path(__file__).resolve().parent / 'docker_response_request_runner.py')))
MAX_REQUESTS = int(os.environ.get('SCS_RESPONSE_DISPATCH_MAX', '10'))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--execute', action='store_true', help='Pass --execute to runner (still requires env approvals).')
    args = ap.parse_args(argv)
    REQ_DIR.mkdir(parents=True, exist_ok=True)
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    results = []
    for p in sorted(REQ_DIR.glob('*.json'))[:MAX_REQUESTS]:
        name = p.name
        if name.startswith('.tmp-alert-'):
            continue
        # skip if marker exists
        try:
            import hashlib
            req = json.loads(p.read_text(encoding='utf-8'))
            rid = str(req.get('request_id') or '')
        except Exception:
            rid = ''
        if rid:
            h = hashlib.sha256(rid.encode('utf-8')).hexdigest()
            marker = PROCESSED_DIR / (h + '.json')
            blocked = PROCESSED_DIR / (h + '.blocked.json')
            claim = PROCESSED_DIR / (h + '.claim.json')
            # Fail closed: uncertain/interrupted execution (claim without terminal marker) must not be retried.
            if marker.exists() or blocked.exists() or claim.exists():
                continue
        cmd = [sys.executable, str(RUNNER), '--request-file', str(p)]
        if args.execute:
            cmd.append('--execute')
        try:
            proc = subprocess.run(cmd, text=True, capture_output=True, timeout=int(os.environ.get('SCS_RESPONSE_RUNNER_TIMEOUT_SECONDS', '330')))
            results.append({'request': name, 'rc': proc.returncode, 'stdout': (proc.stdout or '')[:500]})
        except subprocess.TimeoutExpired:
            results.append({'request': name, 'rc': 124, 'error': 'timeout_no_retry'})
            # do not retry automatically; operator reconciliation required
            break
    print(json.dumps({'ok': True, 'processed': len(results), 'results': results}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
