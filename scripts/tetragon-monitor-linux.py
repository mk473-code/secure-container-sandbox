#!/usr/bin/env python3
# Native Ubuntu/Linux Tetragon monitor for Phase 2.
# Reads /var/log/tetragon/tetragon.log from kind node via native docker exec.
# Mandatory cutover checkpoint (fail closed).
# Durable byte-offset + inode checkpoint; partial-line carryover; rotation/truncation handling.
# Bounded reads/retries/timeouts.
# Pipes complete JSON lines to monitoring/detector.py, then to monitoring/response.py.
from __future__ import annotations

import json, os, subprocess, sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KIND_CONTEXT = os.environ.get('KIND_CONTEXT', 'kind-scs-phase2')
EXPECTED_API = os.environ.get('EXPECTED_API_SERVER', 'https://127.0.0.1:6443')
NODE = os.environ.get('KIND_NODE', 'scs-phase2-control-plane')
TLOG = os.environ.get('TETRAGON_LOG', '/var/log/tetragon/tetragon.log')
LOG_DIR = ROOT / 'logs'
STATE_FILE = ROOT / 'monitoring' / 'alerts' / 'tetragon-monitor-state.json'
ALERT_LOG = ROOT / 'monitoring' / 'alerts' / 'alert-log.jsonl'
INCIDENT_LOG = ROOT / 'monitoring' / 'incidents' / 'incident-log.jsonl'
STREAM_FILE = ROOT / 'monitoring' / 'alerts' / 'tetragon-stream.log'
CUTOVER_FILE = ROOT / 'monitoring' / 'alerts' / 'tetragon-cutover.json'
RETRY_DIR = LOG_DIR / 'response-retry'
LOCK_FILE = LOG_DIR / 'tetragon-monitor.lock'
LOG_FILE = LOG_DIR / 'tetragon-monitor.log'
MAX_BYTES = int(os.environ.get('TETRAGON_MAX_BYTES', '1048576'))

LOG_DIR.mkdir(parents=True, exist_ok=True)
ALERT_LOG.parent.mkdir(parents=True, exist_ok=True)
INCIDENT_LOG.parent.mkdir(parents=True, exist_ok=True)
RETRY_DIR.mkdir(parents=True, exist_ok=True)

def log(msg):
    line = f"{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} {msg}\n"
    try:
        with open(LOG_FILE, 'a', encoding='utf-8') as f: f.write(line)
    except Exception: pass
    print(line, end='')

def run(cmd, timeout=30, input_text=None):
    try:
        p = subprocess.run(cmd, input=input_text, text=True, capture_output=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        return 124, e.stdout or '', e.stderr or 'timeout'
    except Exception as e:
        return 1, '', str(e)

def load_state():
    if STATE_FILE.exists():
        try: return json.loads(STATE_FILE.read_text(encoding='utf-8'))
        except Exception: pass
    return {'byte_offset': 0, 'last_inode': '', 'last_size': 0, 'partial_line': ''}

def save_state(st):
    tmp = STATE_FILE.with_suffix('.tmp')
    tmp.write_text(json.dumps(st, ensure_ascii=False), encoding='utf-8')
    tmp.replace(STATE_FILE)

def fail(code, outcome, detail):
    log(f'OUTCOME={outcome} exit={code} detail={detail}')
    sys.exit(code)

def acquire_lock():
    if LOCK_FILE.exists():
        try:
            obj = json.loads(LOCK_FILE.read_text(encoding='utf-8'))
            pid = int(obj.get('pid', 0))
            if pid and pid != os.getpid():
                try: os.kill(pid, 0); return False
                except Exception: pass
        except Exception: pass
        try: LOCK_FILE.unlink()
        except Exception: return False
    LOCK_FILE.write_text(json.dumps({'pid': os.getpid(), 'script': 'tetragon-monitor-linux.py', 'at': datetime.now(timezone.utc).isoformat()}), encoding='utf-8')
    return True

def release_lock():
    try:
        if LOCK_FILE.exists():
            obj = json.loads(LOCK_FILE.read_text(encoding='utf-8'))
            if int(obj.get('pid', -1)) == os.getpid(): LOCK_FILE.unlink()
    except Exception: pass

def main():
    if not acquire_lock():
        log('OUTCOME=skipped_lock_active exit=0 detail=lock_active'); return 0
    try:
        log('stage=start')
        log('stage=cutover_check')
        if not CUTOVER_FILE.exists(): fail(1, 'cutover_missing_fail_closed', f'missing {CUTOVER_FILE}')
        try:
            cut = json.loads(CUTOVER_FILE.read_text(encoding='utf-8'))
            cut_val = cut.get('cutover_time') or cut.get('cutover_utc')
            if not cut_val: raise ValueError('cutover_time missing')
            datetime.fromisoformat(str(cut_val).replace('Z','+00:00'))
            log(f'cutover_ok={cut_val}')
        except Exception as e:
            fail(1, 'cutover_invalid_fail_closed', str(e))

        log('stage=kube_identity_check')
        rc, out, err = run(['kubectl','--context',KIND_CONTEXT,'config','view','--minify','--raw','-o','jsonpath={.clusters[0].cluster.server}'], timeout=10)
        server = (out or '').strip()
        if rc != 0 or server != EXPECTED_API:
            fail(1, 'kube_context_mismatch', f'server={server!r} expected={EXPECTED_API!r} err={(err or "").strip()[:200]}')

        log('stage=retry_pending_responses')
        for rf in sorted(RETRY_DIR.glob('*.jsonl')):
            rc, out, err = run([sys.executable, str(ROOT/'monitoring/response.py'), '--alert-file', str(rf), '--incident-log', str(INCIDENT_LOG)], timeout=180)
            if rc == 0:
                try: rf.unlink()
                except Exception: pass
            else:
                log(f'response_retry_failed file={rf.name} rc={rc}')

        log('stage=stat')
        rc, out, err = run(['docker','exec',NODE,'sh','-c',f'test -r {TLOG} && stat -c %s:%i {TLOG}'], timeout=15)
        if rc != 0:
            fail(2, 'skipped_infra_unavailable', f'tetragon_log_unavailable:{(err or out).strip()[:200]}')
        stat = (out or '').strip()
        try:
            size_s, inode = stat.split(':',1); size = int(size_s)
        except Exception:
            fail(2, 'skipped_infra_unavailable', f'bad_stat:{stat[:200]}')

        st = load_state()
        offset = int(st.get('byte_offset') or 0)
        partial = str(st.get('partial_line') or '')
        last_inode = str(st.get('last_inode') or '')
        if last_inode and inode != last_inode:
            log(f'log rotation detected inode {last_inode}->{inode}; resetting offset'); offset = 0; partial = ''
        if size < offset:
            log(f'log truncated size={size} < offset={offset}; resetting offset'); offset = 0; partial = ''
        if size == offset:
            st.update({'byte_offset': offset, 'last_inode': inode, 'last_size': size, 'partial_line': partial}); save_state(st)
            log('OUTCOME=success_no_new_events exit=0 detail=no_new_bytes'); return 0

        to_read = min(MAX_BYTES, size - offset)
        log(f'stage=read offset={offset} bytes={to_read} size={size}')
        rc, out, err = run(['docker','exec',NODE,'sh','-c',f"dd if={TLOG} bs=1 skip={offset} count={to_read} 2>/dev/null"], timeout=30)
        if rc != 0:
            fail(2, 'skipped_infra_unavailable', f'tetragon_log_read_failed:{(err or "").strip()[:200]}')
        chunk = out or ''
        new_offset = offset + len(chunk.encode('utf-8'))

        text = partial + chunk
        lines = text.split('\n')
        if chunk.endswith('\n'):
            complete = lines[:-1]; partial = ''
        else:
            complete = lines[:-1]; partial = lines[-1] if lines else ''
        json_lines = [l.rstrip('\r') for l in complete if l.strip().startswith('{')]
        log(f'stage=parse complete_lines={len(json_lines)} partial_carry={len(partial)}')
        if not json_lines:
            st.update({'byte_offset': new_offset, 'last_inode': inode, 'last_size': size, 'partial_line': partial}); save_state(st)
            log('OUTCOME=success_no_new_events exit=0 detail=no_complete_json_lines'); return 0

        STREAM_FILE.write_text('\n'.join(json_lines) + '\n', encoding='utf-8')
        before = ALERT_LOG.stat().st_size if ALERT_LOG.exists() else 0
        log('stage=detector')
        rc, out, err = run([sys.executable, str(ROOT/'monitoring/detector.py'), '--alert-log', str(ALERT_LOG), '--allow-alerts', '--require-cutover', '--cutover-file', str(CUTOVER_FILE)], timeout=120, input_text=STREAM_FILE.read_text(encoding='utf-8'))
        (LOG_DIR/'detector.out.log').write_text(out or '', encoding='utf-8')
        (LOG_DIR/'detector.err.log').write_text(err or '', encoding='utf-8')
        after = ALERT_LOG.stat().st_size if ALERT_LOG.exists() else 0
        log(f'detector exit={rc} alert_log_growth={after-before}')
        if rc != 0:
            fail(1, 'processing_failed', f'detector_exit_{rc}')

        if after > before:
            log('stage=response')
            delta = ALERT_LOG.read_text(encoding='utf-8', errors='replace')[before:]
            if delta.strip():
                rf = RETRY_DIR / f"alerts-delta-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{os.getpid()}.jsonl"
                rf.write_text(delta, encoding='utf-8')
                rc2, out2, err2 = run([sys.executable, str(ROOT/'monitoring/response.py'), '--alert-file', str(rf), '--incident-log', str(INCIDENT_LOG)], timeout=180)
                if rc2 == 0:
                    try: rf.unlink()
                    except Exception: pass
                else:
                    log(f'response_failed_queued_for_retry file={rf.name} rc={rc2}')

        st.update({'byte_offset': new_offset, 'last_inode': inode, 'last_size': size, 'partial_line': partial}); save_state(st)
        log(f'OUTCOME=success exit=0 detail=processed_lines={len(json_lines)} alert_growth={after-before}')
        return 0
    finally:
        release_lock()

if __name__ == '__main__':
    sys.exit(main())