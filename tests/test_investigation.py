"""Tests for the Incident Investigation module (monitoring/investigation.py)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from monitoring import investigation


class TestClassifyIncident(unittest.TestCase):
    def test_response_failed_requires_attention(self):
        cls = investigation.classify_incident({"result": "response_failed", "severity": "HIGH"})
        self.assertEqual(cls["category"], "response_failure")
        self.assertTrue(cls["requires_attention"])

    def test_response_complete_contained(self):
        cls = investigation.classify_incident({"result": "response_complete", "severity": "CRITICAL"})
        self.assertEqual(cls["category"], "contained")

    def test_observed_only_informational(self):
        cls = investigation.classify_incident({"result": "observed_only", "severity": "WARNING"})
        self.assertEqual(cls["category"], "informational")

    def test_skipped_out_of_scope(self):
        cls = investigation.classify_incident({"result": "skipped_out_of_scope", "severity": "CRITICAL"})
        self.assertEqual(cls["category"], "out_of_scope")

    def test_critical_severity_without_result(self):
        cls = investigation.classify_incident({"severity": "CRITICAL", "result": "none"})
        self.assertEqual(cls["category"], "critical_detection")
        self.assertTrue(cls["requires_attention"])


class TestExportFunctions(unittest.TestCase):
    def test_export_json(self):
        incidents = [{"time": "2026-01-01", "event_rule": "test", "result": "response_complete"}]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.json"
            investigation.export_json(incidents, out)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["count"], 1)
            self.assertEqual(len(data["incidents"]), 1)

    def test_export_csv(self):
        incidents = [{"time": "2026-01-01", "event_rule": "test",
                      "severity": "CRITICAL", "result": "response_complete"}]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.csv"
            investigation.export_csv(incidents, out)
            content = out.read_text(encoding="utf-8")
            self.assertIn("event_rule", content)
            self.assertIn("test", content)


class TestTimeline(unittest.TestCase):
    @mock.patch.object(investigation, "_read_jsonl", return_value=[])
    def test_empty_timeline(self, mock_read):
        result = investigation.incident_timeline()
        self.assertEqual(result["event_count"], 0)
        self.assertEqual(result["timeline"], [])
        self.assertIn("generated_at", result)


if __name__ == "__main__":
    unittest.main()