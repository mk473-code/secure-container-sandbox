"""Tests for analytics over the alert/incident store (monitoring/analytics.py)."""

import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "monitoring"))

from monitoring import analytics  # noqa: E402

NOW = datetime(2026, 11, 17, 12, 0, 0, tzinfo=timezone.utc)


def _alert(fp, rule="Sandbox Shell Spawned", severity="CRITICAL",
           origin="falco", minutes_ago=0):
    return {"fingerprint": fp, "rule": rule, "severity": severity,
            "origin": origin,
            "time": (NOW - timedelta(minutes=minutes_ago)).isoformat()}


class AnalyticsTest(unittest.TestCase):
    def test_counts_and_windows(self):
        alerts = [_alert("a", minutes_ago=5),
                  _alert("b", severity="WARNING", minutes_ago=60 * 30),
                  _alert("c", origin="attack_lab_synthetic", minutes_ago=2)]
        summary = analytics.compute_summary(alerts, [], now=NOW)
        self.assertEqual(summary["alerts_total"], 3)
        self.assertEqual(summary["alerts_24h"], 2)
        self.assertEqual(summary["alerts_by_severity"],
                         {"CRITICAL": 2, "WARNING": 1})
        self.assertEqual(summary["alerts_by_origin"],
                         {"falco": 2, "attack_lab_synthetic": 1})

    def test_response_results_and_latency(self):
        alerts = [_alert("fp1"), _alert("fp2")]
        incidents = [
            {"fingerprint": "fp1", "result": "dry_run_planned",
             "time": (NOW + timedelta(seconds=2)).isoformat()},
            {"fingerprint": "fp2", "result": "skipped_duplicate",
             "time": (NOW + timedelta(seconds=6)).isoformat()},
        ]
        summary = analytics.compute_summary(alerts, incidents, now=NOW)
        self.assertEqual(summary["response_results"],
                         {"dry_run_planned": 1, "skipped_duplicate": 1})
        self.assertEqual(summary["median_detection_to_incident_seconds"],
                         4.0)
        self.assertEqual(summary["latency_samples"], 2)

    def test_empty_logs_are_zero_not_error(self):
        summary = analytics.compute_summary([], [], now=NOW)
        self.assertEqual(summary["alerts_total"], 0)
        self.assertIsNone(summary["median_detection_to_incident_seconds"])

    def test_unparseable_times_are_skipped_not_crashing(self):
        summary = analytics.compute_summary(
            [{"fingerprint": "x", "time": "garbage"}], [], now=NOW)
        self.assertEqual(summary["alerts_total"], 1)
        self.assertEqual(summary["alerts_24h"], 0)

    def test_cli_reads_files(self):
        with tempfile.TemporaryDirectory() as td:
            import json
            log = Path(td) / "a.jsonl"
            log.write_text(json.dumps(_alert("z")) + "\n")
            rc = analytics.main(["--alert-log", str(log),
                                 "--incident-log", str(Path(td) / "i.jsonl")])
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
