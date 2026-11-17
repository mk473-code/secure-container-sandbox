import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

from phase2.recovery import backup, verify, restore_to_staging


class RecoverySafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'policies').mkdir()
        (self.root / 'policies/phase2.json').write_text('{}')
        self.archive = self.root / 'config.zip'

    def make_archive(self, entries):
        manifest = {name: hashlib.sha256(content).hexdigest() for name, content in entries}
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            with zipfile.ZipFile(self.archive, 'w') as archive:
                for name, content in entries:
                    archive.writestr(name, content)
                archive.writestr('manifest.json', json.dumps(manifest))
        return hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def test_arbitrary_config_and_credentials_not_in_allowlist(self):
        (self.root / 'policies/credentials.json').write_text('{"password":"fixture"}')
        result = backup(self.root, self.archive)
        with zipfile.ZipFile(self.archive) as archive:
            self.assertNotIn('policies/credentials.json', archive.namelist())
        self.assertEqual(result['files'], 1)

    def test_existing_backup_never_overwritten(self):
        self.archive.write_bytes(b'preserve')
        with self.assertRaises(FileExistsError):
            backup(self.root, self.archive)
        self.assertEqual(self.archive.read_bytes(), b'preserve')

    def test_symlinked_ancestor_rejected(self):
        outside = self.root / 'outside'
        outside.mkdir()
        (outside / 'deployment.yaml').write_text('kind: Deployment')
        try:
            (self.root / 'k8s').symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest('OS does not permit symlink creation; symlink regression not executed')
        with self.assertRaisesRegex(ValueError, 'symlink'):
            backup(self.root, self.archive)
        self.assertFalse(self.archive.exists())

    def test_secret_manifest_rejected(self):
        (self.root / 'k8s').mkdir()
        (self.root / 'k8s/deployment.yaml').write_text('kind: Secret\ndata:\n  value: fixture')
        with self.assertRaisesRegex(ValueError, 'credential'):
            backup(self.root, self.archive)

    def test_windows_and_posix_traversal_and_ads_rejected(self):
        for name in ('k8s/../../outside.yaml', 'k8s/..\\outside.yaml', 'k8s/deployment.yaml:stream', '/k8s/deployment.yaml'):
            self.make_archive([(name, b'fixture')])
            self.assertFalse(verify(self.archive))

    def test_duplicate_member_rejected(self):
        self.make_archive([('policies/phase2.json', b'{}'), ('policies/phase2.json', b'{}')])
        self.assertFalse(verify(self.archive))

    def test_corrupt_zip_is_false(self):
        self.archive.write_bytes(b'not zip')
        self.assertFalse(verify(self.archive))

    def test_uncompressed_member_budget(self):
        self.make_archive([('policies/phase2.json', b'{}')])
        with patch('phase2.recovery.MAX_FILE_BYTES', 1):
            self.assertFalse(verify(self.archive))

    def test_archive_read_budget(self):
        self.archive.write_bytes(b'large')
        with patch('phase2.recovery.MAX_ARCHIVE_BYTES', 1):
            self.assertFalse(verify(self.archive))

    def test_malformed_manifest_is_false(self):
        with zipfile.ZipFile(self.archive, 'w') as archive:
            archive.writestr('policies/phase2.json', '{}')
            archive.writestr('manifest.json', '[]')
        self.assertFalse(verify(self.archive))

    def test_restore_requires_independent_checksum(self):
        backup(self.root, self.archive)
        with self.assertRaises(ValueError):
            restore_to_staging(self.archive, self.root / 'staged', '')
        self.assertFalse((self.root / 'staged').exists())

    def test_checksum_failure_creates_no_stage(self):
        backup(self.root, self.archive)
        with self.assertRaises(ValueError):
            restore_to_staging(self.archive, self.root / 'staged', 'a' * 64)
        self.assertFalse((self.root / 'staged').exists())

    def test_restore_uses_verified_bytes_once(self):
        result = backup(self.root, self.archive)
        from phase2 import recovery
        original = recovery.verified_contents
        def replaced(path, checksum):
            contents = original(path, checksum)
            self.archive.write_bytes(b'replaced after verification')
            return contents
        with patch('phase2.recovery.verified_contents', side_effect=replaced):
            restore_to_staging(self.archive, self.root / 'staged', result['archive_sha256'])
        self.assertEqual((self.root / 'staged/policies/phase2.json').read_text(), '{}')
