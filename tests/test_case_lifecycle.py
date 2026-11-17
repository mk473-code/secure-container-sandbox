"""Stage 25: investigation case lifecycle + notes tests."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from monitoring import case_lifecycle as lc  # noqa: E402


class LifecycleTestCase(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="cases-"))
        self.addCleanup(shutil.rmtree, self.dir, True)

    def test_new_case_defaults(self):
        case = lc.get_or_create(self.dir, "fp1")
        self.assertEqual(case["status"], "new")
        self.assertEqual(case["notes"], [])

    def test_forward_transitions(self):
        lc.set_status(self.dir, "fp1", "triaged")
        lc.set_status(self.dir, "fp1", "contained")
        case = lc.set_status(self.dir, "fp1", "resolved")
        self.assertEqual(case["status"], "resolved")
        self.assertEqual([h["to"] for h in case["history"]],
                         ["triaged", "contained", "resolved"])

    def test_illegal_transition_rejected(self):
        with self.assertRaises(ValueError):
            lc.set_status(self.dir, "fp1", "closed")  # new -> closed not allowed
        with self.assertRaises(ValueError):
            lc.set_status(self.dir, "fp1", "bogus")

    def test_reopen_flow(self):
        lc.set_status(self.dir, "fp1", "triaged")
        lc.set_status(self.dir, "fp1", "contained")
        lc.set_status(self.dir, "fp1", "resolved")
        lc.set_status(self.dir, "fp1", "closed")
        case = lc.set_status(self.dir, "fp1", "reopened")
        self.assertEqual(case["status"], "reopened")
        case = lc.set_status(self.dir, "fp1", "triaged")
        self.assertEqual(case["status"], "triaged")

    def test_same_status_rejected(self):
        lc.set_status(self.dir, "fp1", "triaged")
        with self.assertRaises(ValueError):
            lc.set_status(self.dir, "fp1", "triaged")

    def test_notes_append_only(self):
        lc.add_note(self.dir, "fp1", "first")
        case = lc.add_note(self.dir, "fp1", "second", author="mani")
        self.assertEqual([n["text"] for n in case["notes"]], ["first", "second"])
        self.assertEqual(case["notes"][1]["author"], "mani")
        with self.assertRaises(ValueError):
            lc.add_note(self.dir, "fp1", "   ")

    def test_persistence_round_trip(self):
        lc.set_status(self.dir, "fp9", "triaged", note="started")
        lc.add_note(self.dir, "fp9", "looks real")
        raw = json.loads((self.dir / "fp9.json").read_text())
        self.assertEqual(raw["status"], "triaged")
        self.assertEqual(raw["history"][0]["note"], "started")

    def test_fingerprint_sanitized(self):
        with self.assertRaises(ValueError):
            lc.get_or_create(self.dir, "../..")

    def test_list_cases(self):
        lc.set_status(self.dir, "a1", "triaged")
        lc.add_note(self.dir, "b2", "note")
        rows = {c["fingerprint"]: c for c in lc.list_cases(self.dir)}
        self.assertEqual(rows["a1"]["status"], "triaged")
        self.assertEqual(rows["b2"]["notes"], 1)

    def test_attach_lifecycle_annotates_report(self):
        lc.set_status(self.dir, "fp1", "triaged")
        report = {"cases": [{"fingerprint": "fp1"}, {"fingerprint": "unknown"}]}
        out = lc.attach_lifecycle(report, self.dir)
        self.assertEqual(out["cases"][0]["lifecycle"]["status"], "triaged")
        self.assertEqual(out["cases"][1]["lifecycle"]["status"], "new")
        # original report untouched
        self.assertNotIn("lifecycle", report["cases"][0])


class LifecycleCliTestCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cases-cli-")
        self.addCleanup(shutil.rmtree, self.dir, True)

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "monitoring.case_lifecycle",
             "--cases-dir", self.dir, *args],
            capture_output=True, text=True,
            cwd=str(Path(__file__).resolve().parents[1]),
        )

    def test_cli_set_and_show(self):
        r = self.run_cli("set", "fp1", "triaged", "--note", "looking")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.run_cli("show", "fp1")
        self.assertEqual(r.returncode, 0)
        self.assertIn('"status": "triaged"', r.stdout)

    def test_cli_illegal_transition_exit_2(self):
        r = self.run_cli("set", "fp1", "closed")
        self.assertEqual(r.returncode, 2)
        self.assertIn("illegal transition", r.stderr)

    def test_cli_note_and_list(self):
        self.run_cli("note", "fp1", "hello")
        r = self.run_cli("list")
        self.assertIn("fp1", r.stdout)
        self.assertIn("notes=1", r.stdout)


if __name__ == "__main__":
    unittest.main()
