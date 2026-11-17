"""Stage 20: disaster-recovery backup/restore script tests.

Runs the real shell scripts against a temporary STATE_ROOT so no repo
state is touched. Skipped automatically on platforms without a usable
bash and tar.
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


def _path_candidates(name):
    """Every PATH entry matching name (PATHEXT-aware on Windows)."""
    exts = [""]
    if os.name == "nt":
        exts += os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";")
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if not d:
            continue
        for ext in exts:
            p = os.path.join(d, name + ext)
            if os.path.isfile(p):
                yield p


def _bash_works(path):
    try:
        r = subprocess.run([path, "-c", "exit 0"],
                           capture_output=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0


def find_bash():
    """Locate a bash that can actually run the platform's scripts.

    On Windows, PATH usually lists the WSL launcher
    (C:\\Windows\\System32\\bash.exe) ahead of Git Bash. The launcher
    either fails outright (WSL not installed) or drops into a WSL
    filesystem where the Windows paths these tests pass do not exist.
    Prefer a Git for Windows bash and skip the WSL launcher; on
    Linux/macOS the plain PATH lookup is used.
    """
    candidates = []
    if os.name == "nt":
        for var in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
            base = os.environ.get(var)
            if base:
                candidates.append(os.path.join(base, "Git", "bin", "bash.exe"))
        candidates += [p for p in _path_candidates("bash")
                       if "\\system32\\" not in p.lower().replace("/", "\\")]
    else:
        candidates += list(_path_candidates("bash"))
    for cand in candidates:
        if _bash_works(cand):
            return cand
    return None


def _bash_has(cmd):
    if not BASH:
        return False
    try:
        r = subprocess.run([BASH, "-c", "command -v " + cmd],
                           capture_output=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0


def _posix(p):
    """Path -> forward-slash form; backslashes break bash argument parsing."""
    return str(p).replace("\\", "/")


BASH = find_bash()
HAVE_SHELL = BASH is not None and _bash_has("tar")


def run(script, *args, env_extra=None, cwd=None):
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [BASH, _posix(script), *[_posix(a) for a in args]],
        capture_output=True, text=True, env=env, cwd=cwd,
    )


@unittest.skipUnless(HAVE_SHELL, "needs a working bash and tar")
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
        return {"STATE_ROOT": _posix(self.root)}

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
        r = run(BACKUP, env_extra={"STATE_ROOT": _posix(empty)})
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
