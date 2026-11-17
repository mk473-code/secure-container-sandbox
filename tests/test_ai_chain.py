"""Stage 8: the AI advisory layer works on real chained incidents and its
own output log is tamper-evident.

Covers: chained incident records (with prev_hash/record_hash) flow through
the rule-based analyzer unchanged, the analysis log is hash-chained and
verifies, tampering is detected, and legacy unchained lines are tolerated.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "monitoring"))

from ai import schemas  # noqa: E402
from ai.analysis import analyze_one  # noqa: E402
from ai.providers.local_rulebased import RuleBasedProvider  # noqa: E402
import audit  # noqa: E402

INCIDENT = {
    "time": "2026-11-17T10:00:00+00:00",
    "event_rule": "Sandbox Shell Spawned",
    "event_output": "Shell spawned (user=appuser proc=sh)",
    "severity": "CRITICAL",
    "namespace": "secure-container-sandbox",
    "deployment": "secure-container-sandbox",
    "pod": "sandbox-pod-1",
    "response_action": "isolate_and_replace",
    "replacement_status": "ready",
    "verification": "controls intact",
    "result": "success",
}


class ChainedIncidentAnalysisTest(unittest.TestCase):
    def test_chained_incident_analyzes_cleanly(self):
        """A record carrying chain hash fields still produces valid analysis."""
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "incident-log.jsonl"
            chained = audit.append_chained(dict(INCIDENT), log)
            self.assertIn("record_hash", chained)
            loaded = schemas.load_incidents(log)
            self.assertEqual(len(loaded), 1)
            record = analyze_one(loaded[0], RuleBasedProvider())
            self.assertEqual(schemas.validate_analysis_record(record), [])
            self.assertEqual(record["event_rule"], "Sandbox Shell Spawned")

    def test_analysis_log_is_chained_and_verifies(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "analysis-log.jsonl"
            record = analyze_one(dict(INCIDENT), RuleBasedProvider())
            schemas.append_analysis(record, log)
            schemas.append_analysis(analyze_one(dict(INCIDENT),
                                                RuleBasedProvider()), log)
            result = audit.verify_chain(log)
            self.assertTrue(result["ok"], result["detail"])
            self.assertEqual(result["records"], 2)

    def test_tampered_analysis_record_is_detected(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "analysis-log.jsonl"
            schemas.append_analysis(analyze_one(dict(INCIDENT),
                                                RuleBasedProvider()), log)
            schemas.append_analysis(analyze_one(dict(INCIDENT),
                                                RuleBasedProvider()), log)
            lines = log.read_text(encoding="utf-8").splitlines()
            first = json.loads(lines[0])
            first["severity"] = "NOTICE"  # attacker downgrades the record
            lines[0] = json.dumps(first)
            log.write_text("\n".join(lines) + "\n", encoding="utf-8")
            result = audit.verify_chain(log)
            self.assertFalse(result["ok"])
            self.assertEqual(result["first_bad"], 0)

    def test_legacy_unchained_lines_do_not_break_verification(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "analysis-log.jsonl"
            log.write_text(json.dumps({"summary": "old format"}) + "\n",
                           encoding="utf-8")
            schemas.append_analysis(analyze_one(dict(INCIDENT),
                                                RuleBasedProvider()), log)
            result = audit.verify_chain(log)
            self.assertTrue(result["ok"], result["detail"])
            self.assertEqual(result["legacy_records"], 1)


if __name__ == "__main__":
    unittest.main()
