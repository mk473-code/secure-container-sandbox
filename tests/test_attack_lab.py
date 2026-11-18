"""Tests for the attack lab measurement harness.

The lab drives the real detector + response engine (dry-run) end to end;
these tests assert the measured report proves the pipeline behaves.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "monitoring"))

from monitoring import attack_lab  # noqa: E402
import audit  # noqa: E402


class AttackLabTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.report = attack_lab.run_lab(root / "incident-log.jsonl",
                                         root / "alerts.jsonl",
                                         root / "report.json")
        self.report_path = root / "report.json"

    def tearDown(self):
        self._tmp.cleanup()

    def test_all_scenarios_pass(self):
        self.assertEqual(self.report["scenarios_passed"],
                         self.report["scenarios_total"])
        self.assertEqual(self.report["scenarios_total"], 6)

    def test_report_file_written_and_matches(self):
        on_disk = json.loads(self.report_path.read_text(encoding="utf-8"))
        self.assertEqual(on_disk["scenarios_passed"],
                         self.report["scenarios_passed"])
        self.assertIn("dry-run", on_disk["mode"])

    def test_duplicate_burst_deduped(self):
        burst = next(s for s in self.report["scenarios"]
                     if s["scenario"] == "duplicate_burst")
        self.assertEqual(burst["actual"], "1 planned + 4 deduped")

    def test_stale_and_out_of_scope_never_responded(self):
        actuals = {s["scenario"]: s["actual"]
                   for s in self.report["scenarios"]}
        self.assertEqual(actuals["stale_event"], "skipped_stale")
        self.assertEqual(actuals["out_of_scope"], "skipped_out_of_scope")
        self.assertEqual(actuals["warning_observe"], "observed_only")

    def test_incident_log_is_chained_and_intact(self):
        self.assertTrue(self.report["incident_chain_ok"])
        # 1 critical + 5 burst + 1 stale + 1 out-of-scope + 1 warning = 9
        self.assertEqual(self.report["incidents_written"], 9)

    def test_latencies_are_measured_not_invented(self):
        for s in self.report["scenarios"]:
            self.assertGreaterEqual(s["detect_ms"], 0)
        self.assertGreater(self.report["max_respond_ms"], 0)


class PreservationTest(unittest.TestCase):
    """The lab must never destroy live or user-supplied logs."""

    def test_default_logs_are_isolated_from_live_store(self):
        import detector  # noqa: E402
        import response  # noqa: E402
        lab_inc = attack_lab.DEFAULT_LAB_DIR / "incident-log.jsonl"
        lab_al = attack_lab.DEFAULT_LAB_DIR / "alert-log.jsonl"
        self.assertNotEqual(lab_inc, response.DEFAULT_INCIDENT_LOG)
        self.assertNotEqual(lab_al, detector.DEFAULT_ALERT_LOG)
        self.assertEqual(lab_inc.parent.name, "lab")
        self.assertEqual(lab_al.parent.name, "lab")

    def test_existing_logs_are_never_unlinked_silently(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inc = root / "incident-log.jsonl"
            al = root / "alerts.jsonl"
            inc.write_text("sentinel-incident\n", encoding="utf-8")
            al.write_text("sentinel-alert\n", encoding="utf-8")
            code = attack_lab.main([
                "--incident-log", str(inc),
                "--alert-log", str(al),
                "--report", str(root / "report.json")])
            self.assertEqual(code, 2)
            self.assertEqual(inc.read_text(encoding="utf-8"),
                             "sentinel-incident\n")
            self.assertEqual(al.read_text(encoding="utf-8"),
                             "sentinel-alert\n")

    def test_force_allows_rerun_on_lab_logs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            args = ["--incident-log", str(root / "i.jsonl"),
                    "--alert-log", str(root / "a.jsonl"),
                    "--report", str(root / "r.jsonl"), "--force"]
            self.assertEqual(attack_lab.main(args), 0)
            self.assertEqual(attack_lab.main(args), 0)


if __name__ == "__main__":
    unittest.main()

