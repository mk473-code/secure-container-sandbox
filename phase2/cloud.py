"""Optional AWS health and archival. Never called automatically by the UI."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from phase2.storage import utcnow


def status():
    configured = bool(os.environ.get('SCS_AWS_BUCKET') and os.environ.get('AWS_REGION'))
    return {'configured': configured, 'cli_available': bool(shutil.which('aws')),
            'connected': None, 'synchronized': None,
            'note': 'Configuration presence is not connectivity or a successful sync.'}


def aws(args, timeout=30):
    exe = shutil.which('aws')
    if not exe:
        raise RuntimeError('AWS CLI unavailable')
    # Provider chain handles IAM roles, shared profiles, environment credentials.
    result = subprocess.run([exe, '--no-cli-pager', *args], capture_output=True,
                            text=True, timeout=timeout, env=dict(os.environ, AWS_PAGER=''))
    if result.returncode:
        raise RuntimeError('AWS operation failed with exit '+str(result.returncode))
    return result.stdout.strip()


def health():
    if not status()['configured']:
        return dict(status(), connected=False, error='not_configured')
    try:
        aws(['sts', 'get-caller-identity', '--output', 'json'])
        aws(['s3api', 'head-bucket', '--bucket', os.environ['SCS_AWS_BUCKET']])
        return dict(status(), connected=True, checked_at=utcnow())
    except (RuntimeError, OSError, subprocess.SubprocessError):
        return dict(status(), connected=False, checked_at=utcnow(), error='health_check_failed')


def archive(path, key, dry_run=True):
    # Only operator-selected files from the configured local data tree belong here.
    # No path or bucket is taken from an alert or the public API.
    path = Path(path)
    bucket = os.environ.get('SCS_AWS_BUCKET', '')
    if not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', bucket):
        raise ValueError('configure a valid SCS_AWS_BUCKET')
    if not re.fullmatch(r'phase2/[a-zA-Z0-9._/-]{1,160}', key) or '..' in key:
        raise ValueError('invalid archival key')
    checksum = hashlib.sha256(path.read_bytes()).hexdigest()
    if dry_run:
        return {'result': 'dry_run', 'synchronized': False, 'sha256': checksum}
    if os.environ.get('SCS_ALLOW_AWS_WRITES') != '1':
        raise ValueError('AWS writes are disabled')
    # One bounded retry; do not mask a failed operation as synchronized.
    error = None
    for attempt in range(2):
        try:
            aws(['s3api', 'put-object', '--bucket', bucket, '--key', key,
                 '--body', str(path.resolve()), '--server-side-encryption', 'AES256',
                 '--metadata', 'sha256='+checksum], timeout=60)
            meta = json.loads(aws(['s3api', 'head-object', '--bucket', bucket, '--key', key]))
            if meta.get('Metadata', {}).get('sha256') != checksum or meta.get('ContentLength') != path.stat().st_size:
                raise RuntimeError('archival confirmation mismatch')
            return {'result': 'confirmed', 'synchronized': True, 'time': utcnow(), 'sha256': checksum,
                    'verification': 'S3 HEAD metadata and length confirmed; not independent content re-download'}
        except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as exc:
            error = type(exc).__name__
    return {'result': 'failed', 'synchronized': False, 'error': error}
