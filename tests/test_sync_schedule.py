"""Stage 21: AWS sync schedule wrapper tests.

The wrapper must fail closed (no AWS calls) when unconfigured, validate
its interval, and delegate configured runs to scripts/sync-to-aws.sh.
Tests use a stub SYNC_BIN so no real AWS interaction is possible.
"""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

REPO = Path(__file__).resolve().parents[1]
SCHED = REPO / "scripts" / "sync-schedule.sh"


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


def _posix(p):
    """Path -> forward-slash form; backslashes break bash argument parsing."""
    return str(p).replace("\\", "/")


BASH = find_bash()


def run_sched(root, *args, sync_bin=None):
    env = os.environ.copy()
    env["STATE_ROOT"] = _posix(root)
    if sync_bin:
        env["SYNC_BIN"] = _posix(sync_bin)
    return subprocess.run(
        [BASH, _posix(SCHED), *[_posix(a) for a in args]],
        capture_output=True, text=True, env=env, timeout=30,
    )


def make_root(tmp):
    root = Path(tmp) / "repo"
    (root / "monitoring" / "aws").mkdir(parents=True)
    (root / "scripts").mkdir(parents=True)
    return root


def write_config(root, body):
    (root / "monitoring" / "aws" / ".env").write_text(body)


def write_stub_sync(root, exit_code=0):
    stub = root / "scripts" / "stub-sync.sh"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        "echo \"stub-sync ran args:$*\"\n"
        f"exit {exit_code}\n"
    )
    stub.chmod(0o755)
    return stub


@unittest.skipUnless(BASH is not None, "needs a working bash")
class SyncScheduleGateTestCase(unittest.TestCase):
    def test_missing_config_refuses_without_aws_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp)
            r = run_sched(root, "--once")
            self.assertEqual(r.returncode, 1)
            self.assertIn("not configured", r.stderr)

    def test_config_without_bucket_or_region_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp)
            write_config(root, "AWS_BUCKET=\nAWS_REGION=\n")
            r = run_sched(root, "--once")
            self.assertEqual(r.returncode, 1)
            self.assertIn("AWS_BUCKET and AWS_REGION", r.stderr)

    def test_missing_sync_script_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp)
            write_config(root, "AWS_BUCKET=b\nAWS_REGION=r\n")
            r = run_sched(root, "--once", sync_bin=root / "scripts" / "absent.sh")
            self.assertEqual(r.returncode, 1)
            self.assertIn("sync script missing", r.stderr)


@unittest.skipUnless(BASH is not None, "needs a working bash")
class SyncScheduleRunTestCase(unittest.TestCase):
    def test_once_invokes_sync_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp)
            write_config(root, "AWS_BUCKET=b\nAWS_REGION=r\n")
            stub = write_stub_sync(root)
            r = run_sched(root, "--once", sync_bin=stub)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("stub-sync ran", r.stdout)

    def test_dry_run_forwarded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp)
            write_config(root, "AWS_BUCKET=b\nAWS_REGION=r\n")
            stub = write_stub_sync(root)
            r = run_sched(root, "--once", "--dry-run", sync_bin=stub)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("--dry-run", r.stdout)

    def test_sync_failure_propagates_on_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp)
            write_config(root, "AWS_BUCKET=b\nAWS_REGION=r\n")
            stub = write_stub_sync(root, exit_code=3)
            r = run_sched(root, "--once", sync_bin=stub)
            self.assertEqual(r.returncode, 3)

    def test_interval_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp)
            write_config(root, "AWS_BUCKET=b\nAWS_REGION=r\n")
            for bad in ("0", "1441", "abc", ""):
                r = run_sched(root, "--interval", bad)
                self.assertEqual(r.returncode, 2, f"interval {bad!r} should be rejected")

    def test_unknown_flag_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp)
            r = run_sched(root, "--wat")
            self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
