"""Configuration-only backups. No credentials, logs or runtime state included."""
import hashlib
import json
from pathlib import Path
import zipfile

ALLOWED = ('k8s/', 'policies/')


def backup(root, destination):
    root, destination = Path(root).resolve(), Path(destination)
    files = [p for prefix in ALLOWED for p in (root/prefix).rglob('*')
             if p.is_file() and p.suffix in ('.yaml', '.yml', '.json') and not p.is_symlink()]
    manifest = {}
    with zipfile.ZipFile(destination, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for p in sorted(files):
            relative = p.relative_to(root).as_posix()
            content = p.read_bytes()
            manifest[relative] = hashlib.sha256(content).hexdigest()
            archive.writestr(relative, content)
        archive.writestr('manifest.json', json.dumps(manifest, sort_keys=True))
    return {'files': len(files), 'archive_sha256': hashlib.sha256(destination.read_bytes()).hexdigest()}


def verify(path, expected_sha256=None):
    path = Path(path)
    if expected_sha256 and hashlib.sha256(path.read_bytes()).hexdigest() != expected_sha256:
        return False
    with zipfile.ZipFile(path) as archive:
        manifest = json.loads(archive.read('manifest.json'))
        if set(archive.namelist()) != set(manifest) | {'manifest.json'}:
            return False
        return all(name.startswith(ALLOWED) and '..' not in Path(name).parts
                   and hashlib.sha256(archive.read(name)).hexdigest() == sha
                   for name, sha in manifest.items())


def restore_to_staging(path, destination, expected_sha256):
    if not verify(path, expected_sha256):
        raise ValueError('backup verification failed')
    destination = Path(destination)
    if destination.exists():
        raise ValueError('restore target must not exist; never overwrite user work')
    with zipfile.ZipFile(path) as archive:
        for name in archive.namelist():
            if name == 'manifest.json':
                continue
            target = destination/name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.read(name))
    return {'restored': True, 'applied_to_cluster': False,
            'next': 'Review staged configuration. Apply only after verifying context and policy.'}
