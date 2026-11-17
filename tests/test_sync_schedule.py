"""Stage 21: AWS sync schedule wrapper tests.

The wrapper must fail closed (no AWS calls) when unconfigured, validate
its interval, and delegate configured runs to scripts/sync-to-aws.sh.
Tests use a stub SYNC_BIN so no real AWS interaction is possible.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

REPO = Path(__file__).resolve().parents[1]
SCHED = REPO / "scripts" / "sync-schedule.sh"

HAVE_BASH = shutil.which("bash")


def run_sched(root, *args, sync_bin=None):
    env = os.environ.copy()
    env["STATE_ROOT"] = str(root)
    if sync_bin:
        env["SYNC_BIN"] = str(sync_bin)
    return subprocess.run(
        ["bash", str(SCHED), *args],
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


@unittest.skipUnless(HAVE_BASH, "needs bash")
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


@unittest.skipUnless(HAVE_BASH, "needs bash")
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
