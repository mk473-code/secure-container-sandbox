"""Tests for threat-intel indicator matching (monitoring/threat_intel.py).

Proves operator-supplied indicators match the right alerts with field
scoping, that junk indicator files fail loudly, that match records carry
indicator source and alert provenance, and that the match log appends
honestly.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "monitoring"))

from monitoring import threat_intel  # noqa: E402


def _alert(**over):
    a = {"time": "2026-11-17T10:00:00+00:00",
         "rule": "Sandbox Network Connection Attempt",
         "severity": "CRITICAL",
         "output": "Outbound connection (dest=203.0.113.10 port=4444)",
         "container": "sandbox-app", "image": "secure-container-sandbox",
         "namespace": "secure-container-sandbox",
         "fingerprint": "abc123", "origin": "falco"}
    a.update(over)
    return a


class LoadIndicatorsTest(unittest.TestCase):
    def _write(self, td, data):
        p = Path(td) / "ind.json"
        p.write_text(json.dumps(data), encoding="utf-8")
        return p

    def test_valid_file_loads_normalized(self):
        with tempfile.TemporaryDirectory() as td:
            inds = threat_intel.load_indicators(self._write(td, [
                {"type": "IP", "value": " 203.0.113.10 ",
                 "source": "internal IR"}]))
            self.assertEqual(len(inds), 1)
            self.assertEqual(inds[0]["type"], "ip")
            self.assertEqual(inds[0]["value"], "203.0.113.10")
            self.assertEqual(inds[0]["source"], "internal IR")

    def test_unknown_type_fails_loudly(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                threat_intel.load_indicators(self._write(td, [
                    {"type": "email", "value": "x@y.z"}]))

    def test_invalid_ip_fails_loudly(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                threat_intel.load_indicators(self._write(td, [
                    {"type": "ip", "value": "not-an-ip"}]))

    def test_non_list_file_fails_loudly(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                threat_intel.load_indicators(self._write(td, {"a": 1}))


class MatchTest(unittest.TestCase):
    def test_ip_matches_output_and_record_is_honest(self):
        matches = threat_intel.match_alerts(
            [_alert()], [{"type": "ip", "value": "203.0.113.10",
                          "source": "internal IR", "severity": "CRITICAL",
                          "note": None}])
        self.assertEqual(len(matches), 1)
        m = matches[0]
        self.assertEqual(m["matched_field"], "output")
        self.assertEqual(m["indicator_source"], "internal IR")
        self.assertEqual(m["alert_origin"], "falco")

    def test_image_matches_structured_field(self):
        matches = threat_intel.match_alerts(
            [_alert(image="crypto-miner:latest")],
            [{"type": "image", "value": "crypto-miner", "source": "x",
              "severity": None, "note": None}])
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["matched_field"], "image")

    def test_namespace_requires_exact_match(self):
        inds = [{"type": "namespace", "value": "secure-container-sandbox",
                 "source": "x", "severity": None, "note": None}]
        self.assertEqual(len(threat_intel.match_alerts([_alert()], inds)),
                         1)
        self.assertEqual(threat_intel.match_alerts(
            [_alert(namespace="other")], inds), [])

    def test_no_false_positive_on_unrelated_alert(self):
        matches = threat_intel.match_alerts(
            [_alert(output="nothing suspicious here")],
            [{"type": "ip", "value": "203.0.113.10", "source": "x",
              "severity": None, "note": None}])
        self.assertEqual(matches, [])

    def test_synthetic_alert_match_keeps_its_origin(self):
        matches = threat_intel.match_alerts(
            [_alert(origin="attack_lab_synthetic")],
            [{"type": "ip", "value": "203.0.113.10", "source": "x",
              "severity": None, "note": None}])
        self.assertEqual(matches[0]["alert_origin"], "attack_lab_synthetic")

    def test_summary_aggregates(self):
        matches = threat_intel.match_alerts(
            [_alert(), _alert(origin="attack_lab_synthetic")],
            [{"type": "ip", "value": "203.0.113.10", "source": "x",
              "severity": None, "note": None}])
        s = threat_intel.summarize(matches)
        self.assertEqual(s["matches"], 2)
        self.assertEqual(s["by_alert_origin"],
                         {"falco": 1, "attack_lab_synthetic": 1})


class CliTest(unittest.TestCase):
    def test_main_appends_match_log(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ind = root / "ind.json"
            ind.write_text(json.dumps(
                [{"type": "ip", "value": "203.0.113.10"}]))
            log = root / "alerts.jsonl"
            log.write_text(json.dumps(_alert()) + "\n")
            out = root / "sub" / "matches.jsonl"
            rc = threat_intel.main(["--indicators", str(ind),
                                    "--alert-log", str(log),
                                    "--out", str(out)])
            self.assertEqual(rc, 0)
            lines = out.read_text().splitlines()
            self.assertEqual(len(lines), 1)
            rec = json.loads(lines[0])
            self.assertEqual(rec["indicator_value"], "203.0.113.10")


if __name__ == "__main__":
    unittest.main()
