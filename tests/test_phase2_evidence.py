"""Tests for bounded, atomic Phase 2 evidence generation."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from monitoring import investigation, threat_intelligence
from monitoring.evidence_store import append_jsonl


class Phase2EvidenceTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_append_jsonl_dedupes_and_bounds(self):
        target = self.root / "cases" / "incident-cases.jsonl"
        records = [
            {"time": "2026-01-01T00:00:00+00:00", "event_rule": "r1",
             "severity": "WARNING"},
            {"time": "2026-01-01T00:00:01+00:00", "event_rule": "r2",
             "severity": "CRITICAL"},
            {"time": "2026-01-01T00:00:02+00:00", "event_rule": "r3",
             "severity": "INFO"},
        ]
        first = append_jsonl(target, records,
                             key_fields=("time", "event_rule"),
                             max_records=10, source="test")
        self.assertTrue(first["ok"])
        self.assertEqual(first["added"], 3)
        self.assertEqual(first["total_records"], 3)

        second = append_jsonl(target, records,
                              key_fields=("time", "event_rule"),
                              max_records=10, source="test")
        self.assertEqual(second["added"], 0)
        lines = target.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 3)
        for line in lines:
            self.assertIn("evidence_sha256", json.loads(line))

        bounded = append_jsonl(target, [],
                               key_fields=("time", "event_rule"),
                               max_records=2, source="test")
        self.assertEqual(bounded["total_records"], 2)
        self.assertEqual(len(target.read_text(encoding="utf-8").splitlines()), 2)

    def test_append_jsonl_excludes_sensitive_content(self):
        target = self.root / "threatintel" / "matches.jsonl"
        result = append_jsonl(
            target,
            [{"event_rule": "safe"},
             {"event_rule": "AKIAABCDEFGHIJKLMNOP"}],
            key_fields=("event_rule",), source="test")
        self.assertEqual(result["added"], 1)
        self.assertEqual(result["excluded_sensitive"], 1)
        self.assertNotIn("AKIA", target.read_text(encoding="utf-8"))

    def test_investigation_persistence_classifies_real_incidents(self):
        incidents = self.root / "incidents.jsonl"
        incidents.parent.mkdir(parents=True, exist_ok=True)
        incidents.write_text(
            json.dumps({"time": "2026-01-01T00:00:00Z",
                        "event_rule": "Sandbox Shell Spawned",
                        "severity": "CRITICAL",
                        "response_action": "isolate",
                        "result": "response_complete"}) + "\n",
            encoding="utf-8")
        target = self.root / "cases" / "incident-cases.jsonl"
        with mock.patch.object(investigation, "INCIDENT_LOG", incidents):
            result = investigation.persist_investigation_evidence(target)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source_incidents"], 1)
        record = json.loads(target.read_text(encoding="utf-8").strip())
        self.assertEqual(record["classification"]["category"], "contained")
        self.assertIn("evidence_sha256", record)

    def test_threat_intel_persistence_uses_genuine_matches(self):
        alerts = self.root / "monitoring" / "alerts" / "alert-log.jsonl"
        alerts.parent.mkdir(parents=True)
        alerts.write_text(
            json.dumps({"rule": "Sandbox Shell Spawned",
                        "output": "connection to 185.220.101.41:443",
                        "namespace": "secure-container-sandbox"}) + "\n",
            encoding="utf-8")
        indicators = self.root / "trusted-indicators.jsonl"
        indicators.write_text(
            json.dumps({"id": "TI-0001", "type": "ip",
                        "value": "185.220.101.41", "match_type": "exact",
                        "severity": "HIGH"}) + "\n",
            encoding="utf-8")
        target = self.root / "threatintel" / "matches.jsonl"
        with mock.patch.object(threat_intelligence, "PROJECT_ROOT", self.root):
            result = threat_intelligence.persist_threat_intel_evidence(
                target, indicators)
        self.assertTrue(result["ok"])
        self.assertEqual(result["added"], 1)
        record = json.loads(target.read_text(encoding="utf-8").strip())
        self.assertEqual(record["indicator_id"], "TI-0001")

    def test_missing_indicators_do_not_fabricate_matches(self):
        target = self.root / "threatintel" / "matches.jsonl"
        result = threat_intelligence.persist_threat_intel_evidence(
            target, self.root / "missing-indicators.jsonl")
        self.assertEqual(result["state"], "indicators_unavailable")
        self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
