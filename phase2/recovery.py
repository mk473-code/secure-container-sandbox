"""Bounded configuration backup and verified staged restore, never cluster apply.

Only named project configuration files are eligible. This is not a secret scanner:
review local configuration before backing it up, especially inline environment values.
"""
import hashlib
import io
import json
from pathlib import Path
import re
import stat
import zipfile

ALLOWED_FILES = frozenset((
    'k8s/deployment.yaml', 'k8s/namespace.yaml', 'k8s/rbac.yaml',
    'k8s/service.yaml', 'k8s/phase2-networkpolicy.yaml', 'policies/phase2.json',
))
MAX_FILE_BYTES = 524288
MAX_ARCHIVE_BYTES = 4 * 1024 * 1024


def bounded_file(path, limit):
    with Path(path).open('rb') as handle:
        content = handle.read(limit + 1)
    if len(content) > limit:
        raise ValueError('configuration/archive size limit exceeded')
    return content


def check_config(name, content):
    if name not in ALLOWED_FILES:
        raise ValueError('configuration path not allowlisted')
    text = content.decode('utf-8')
    # Exclude obvious credential documents. This deliberately is not a promise
    # that arbitrary inline strings contain no secrets.
    if re.search(r'(?im)^\s*kind:\s*[\'\"]?Secret\b', text) or '-----BEGIN PRIVATE KEY-----' in text:
        raise ValueError('credential documents must not be backed up here')
    if name.endswith('.json'):
        if not isinstance(json.loads(text), dict):
            raise ValueError('policy configuration must be an object')


def backup(root, destination):
    root, destination = Path(root).resolve(), Path(destination)
    contents = {}
    for name in sorted(ALLOWED_FILES):
        path = root / name
        if not path.exists():
            continue
        relative = Path(name)
        if any((root / Path(*relative.parts[:i])).is_symlink() for i in range(1, len(relative.parts) + 1)):
            raise ValueError('symlinked configuration is not eligible')
        if not path.is_file() or not path.resolve().is_relative_to(root):
            raise ValueError('configuration must be a regular file inside the project')
        content = bounded_file(path, MAX_FILE_BYTES)
        check_config(name, content)
        contents[name] = content
    if not contents:
        raise ValueError('no allowlisted configuration found')
    manifest = {name: hashlib.sha256(content).hexdigest() for name, content in contents.items()}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in contents.items():
            archive.writestr(name, content)
        archive.writestr('manifest.json', json.dumps(manifest, sort_keys=True))
    encoded = buffer.getvalue()
    if len(encoded) > MAX_ARCHIVE_BYTES:
        raise ValueError('archive size limit exceeded')
    # Exclusive creation preserves any existing user archive.
    with destination.open('xb') as handle:
        handle.write(encoded)
    return {'files': len(contents), 'archive_sha256': hashlib.sha256(encoded).hexdigest(),
            'scope': 'named project configuration only; not runtime evidence or a secret-scan guarantee'}


def verified_contents(path, expected_sha256=None):
    encoded = bounded_file(path, MAX_ARCHIVE_BYTES)
    if expected_sha256 is not None:
        if not re.fullmatch('[a-f0-9]{64}', expected_sha256) or hashlib.sha256(encoded).hexdigest() != expected_sha256:
            raise ValueError('archive checksum mismatch')
    with zipfile.ZipFile(io.BytesIO(encoded)) as archive:
        infos = archive.infolist()
        names = [info.filename for info in infos]
        if len(names) != len(set(names)) or not 2 <= len(names) <= len(ALLOWED_FILES) + 1:
            raise ValueError('duplicate or unexpected archive members')
        total = 0
        for info in infos:
            if info.filename not in ALLOWED_FILES | {'manifest.json'} or info.is_dir():
                raise ValueError('archive path not allowlisted')
            if stat.S_ISLNK(info.external_attr >> 16) or info.flag_bits & 1:
                raise ValueError('symlink/encrypted member not supported')
            total += info.file_size
            if info.file_size > MAX_FILE_BYTES or total > MAX_ARCHIVE_BYTES:
                raise ValueError('uncompressed archive size limit exceeded')
        manifest = json.loads(archive.read('manifest.json'))
        if not isinstance(manifest, dict) or set(names) != set(manifest) | {'manifest.json'}:
            raise ValueError('manifest mismatch')
        result = {}
        for name, claimed in manifest.items():
            content = archive.read(name)
            if not isinstance(claimed, str) or hashlib.sha256(content).hexdigest() != claimed:
                raise ValueError('member checksum mismatch')
            check_config(name, content)
            result[name] = content
        return result


def verify(path, expected_sha256=None):
    try:
        verified_contents(path, expected_sha256)
        return True
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, zipfile.BadZipFile, RuntimeError):
        return False


def restore_to_staging(path, destination, expected_sha256):
    if not expected_sha256:
        raise ValueError('independently retained archive checksum required')
    try:
        contents = verified_contents(path, expected_sha256)
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, zipfile.BadZipFile, RuntimeError) as exc:
        raise ValueError('backup verification failed') from exc
    destination = Path(destination)
    try:
        destination.mkdir(exist_ok=False)
    except FileExistsError as exc:
        raise ValueError('restore target must not exist; never overwrite user work') from exc
    # Use exactly the bytes verified above; never reopen a potentially replaced zip.
    for name, content in contents.items():
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as handle:
            handle.write(content)
    return {'restored': True, 'applied_to_cluster': False,
            'next': 'Review staged configuration. Apply only after verifying context and policy.'}
