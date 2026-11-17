"""Stage 20: disaster-recovery backup/restore script tests.

Runs the real shell scripts against a temporary STATE_ROOT so no repo
state is touched. Skipped automatically on platforms without bash/tar.
"""

import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

REPO = Path(__file__).resolve().parents[1]
BACKUP = REPO / "scripts" / "backup-state.sh"
RESTORE = REPO / "scripts" / "restore-state.sh"

HAVE_SHELL = shutil.which("bash") and shutil.which("tar")


def run(script, *args, env_extra=None, cwd=None):
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        ["bash", str(script), *args],
        capture_output=True, text=True, env=env, cwd=cwd,
    )


@unittest.skipUnless(HAVE_SHELL, "needs bash and tar")
class BackupRestoreTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dr-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "repo"
        # fake platform state
        (self.root / "monitoring" / "alerts").mkdir(parents=True)
        (self.root / "monitoring" / "incidents").mkdir(parents=True)
        (self.root / "monitoring" / "alerts" / "alerts.jsonl").write_text(
            json.dumps({"rule": "Sandbox Shell Spawned", "origin": "falco"}) + "\n"
        )
        (self.root / "monitoring" / "incidents" / "inc-1.json").write_text(
            json.dumps({"id": "inc-1", "status": "contained"})
        )
        (self.root / "monitoring" / "collector.watermark").write_text("2026-11-17T00:00:00Z\n")

    def env(self):
        return {"STATE_ROOT": str(self.root)}

    def test_backup_creates_verified_archive_and_manifest(self):
        dest = self.tmp / "backups"
        r = run(BACKUP, "--dest", str(dest), env_extra=self.env())
        self.assertEqual(r.returncode, 0, r.stderr)
        archives = list(dest.glob("sandbox-state-*.tar.gz"))
        self.assertEqual(len(archives), 1)
        manifests = list(dest.glob("sandbox-state-*.manifest.txt"))
        self.assertEqual(len(manifests), 1)
        names = tarfile.open(archives[0]).getnames()
        self.assertIn("monitoring/alerts/alerts.jsonl", names)
        self.assertIn("monitoring/incidents/inc-1.json", names)
        self.assertIn("monitoring/collector.watermark", names)
        manifest = manifests[0].read_text()
        self.assertIn("monitoring/alerts/alerts.jsonl", manifest)
        self.assertIn("verified", r.stdout)

    def test_backup_fails_cleanly_when_no_state(self):
        empty = self.tmp / "empty-repo"
        empty.mkdir()
        r = run(BACKUP, env_extra={"STATE_ROOT": str(empty)})
        self.assertEqual(r.returncode, 1)
        self.assertIn("nothing to back up", r.stderr)

    def test_restore_round_trip(self):
        dest = self.tmp / "backups"
        r = run(BACKUP, "--dest", str(dest), env_extra=self.env())
        self.assertEqual(r.returncode, 0, r.stderr)
        archive = next(dest.glob("sandbox-state-*.tar.gz"))

        into = self.tmp / "restored"
        r = run(RESTORE, str(archive), "--into", str(into), env_extra=self.env())
        self.assertEqual(r.returncode, 0, r.stderr)
        restored = (into / "monitoring" / "alerts" / "alerts.jsonl").read_text()
        self.assertEqual(
            restored,
            (self.root / "monitoring" / "alerts" / "alerts.jsonl").read_text(),
        )
        self.assertTrue((into / "monitoring" / "collector.watermark").exists())

    def test_restore_refuses_overwrite_without_force(self):
        dest = self.tmp / "backups"
        run(BACKUP, "--dest", str(dest), env_extra=self.env())
        archive = next(dest.glob("sandbox-state-*.tar.gz"))
        # restoring into the same root would overwrite live state
        r = run(RESTORE, str(archive), env_extra=self.env())
        self.assertEqual(r.returncode, 1)
        self.assertIn("--force", r.stderr)
        # with --force it proceeds
        r = run(RESTORE, str(archive), "--force", env_extra=self.env())
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_restore_dry_run_writes_nothing(self):
        dest = self.tmp / "backups"
        run(BACKUP, "--dest", str(dest), env_extra=self.env())
        archive = next(dest.glob("sandbox-state-*.tar.gz"))
        into = self.tmp / "dry"
        r = run(RESTORE, str(archive), "--into", str(into), "--dry-run", env_extra=self.env())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("DRY RUN", r.stdout)
        self.assertFalse(into.exists())

    def test_restore_rejects_traversal_archive(self):
        evil = self.tmp / "evil.tar.gz"
        payload = self.tmp / "payload.txt"
        payload.write_text("pwned")
        with tarfile.open(evil, "w:gz") as tf:
            tf.add(payload, arcname="../escape.txt")
        into = self.tmp / "victim"
        r = run(RESTORE, str(evil), "--into", str(into), env_extra=self.env())
        self.assertEqual(r.returncode, 1)
        self.assertIn("unsafe paths", r.stderr)
        self.assertFalse((self.tmp / "escape.txt").exists())

    def test_restore_missing_archive_fails(self):
        r = run(RESTORE, str(self.tmp / "nope.tar.gz"), env_extra=self.env())
        self.assertEqual(r.returncode, 1)
        self.assertIn("not found", r.stderr)


if __name__ == "__main__":
    unittest.main()
