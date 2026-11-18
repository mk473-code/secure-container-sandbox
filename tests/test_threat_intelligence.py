"""Tests for the Threat Intelligence module (monitoring/threat_intelligence.py)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from monitoring.threat_intelligence import (
    load_indicators,
    match_indicators,
    _match_value,
    create_sample_indicators,
)

INDICATOR_JSONL = '{"id": "TI-001", "type": "ip", "value": "10.0.0.5", "match_type": "exact", "severity": "HIGH", "source": "test", "description": "test IP", "created": "2026-01-01T00:00:00Z"}'


class TestMatchValue(unittest.TestCase):
    def test_exact_match(self):
        self.assertTrue(_match_value("10.0.0.5", {"value": "10.0.0.5", "match_type": "exact"}))
        self.assertFalse(_match_value("10.0.0.6", {"value": "10.0.0.5", "match_type": "exact"}))

    def test_substring_match(self):
        self.assertTrue(_match_value("malicious-c2.example.com", {"value": "malicious-c2", "match_type": "substring"}))
        self.assertFalse(_match_value("good.example.com", {"value": "malicious-c2", "match_type": "substring"}))

    def test_suffix_match(self):
        self.assertTrue(_match_value("evil.com", {"value": "evil.com", "match_type": "suffix"}))
        # A domain name ending in the indicator is a legitimate suffix match.
        self.assertTrue(_match_value("good.evil.com", {"value": "evil.com", "match_type": "suffix"}))
        # A longer string that merely contains the indicator as a substring
        # (and does not end with it) is not a suffix match.
        self.assertFalse(_match_value("evil.com.evil", {"value": "evil.com", "match_type": "suffix"}))

    def test_regex_match(self):
        self.assertTrue(_match_value("abc123", {"value": r"\d+", "match_type": "regex"}))
        self.assertFalse(_match_value("abc", {"value": r"\d+", "match_type": "regex"}))


class TestLoadIndicators(unittest.TestCase):
    def test_loads_from_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "indicators.jsonl"
            path.write_text(INDICATOR_JSONL + "\n", encoding="utf-8")
            inds = load_indicators(path)
            self.assertEqual(len(inds), 1)
            self.assertEqual(inds[0]["id"], "TI-001")

    def test_missing_file_returns_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nonexistent.jsonl"
            inds = load_indicators(path)
            self.assertEqual(inds, [])


class TestMatchIndicators(unittest.TestCase):
    def test_matches_ip_in_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "indicators.jsonl"
            path.write_text(INDICATOR_JSONL + "\n", encoding="utf-8")
            inds = load_indicators(path)
            events = [{"rule": "Sandbox Network Connection Attempt",
                       "output": "connection to 10.0.0.5:443",
                       "container": "sandbox",
                       "namespace": "secure-container-sandbox"}]
            matches = match_indicators(events, inds)
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0]["indicator_id"], "TI-001")

    def test_no_indicators_returns_empty(self):
        matches = match_indicators([{"rule": "test"}], [])
        self.assertEqual(matches, [])


class TestCreateSampleIndicators(unittest.TestCase):
    def test_creates_sample_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "indicators.jsonl"
            result = create_sample_indicators(path)
            self.assertTrue(result["created"])
            self.assertEqual(result["indicators"], 3)
            loaded = load_indicators(path)
            self.assertEqual(len(loaded), 3)

    def test_does_not_overwrite_existing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "indicators.jsonl"
            path.write_text(INDICATOR_JSONL + "\n", encoding="utf-8")
            result = create_sample_indicators(path)
            self.assertFalse(result["created"])


if __name__ == "__main__":
    unittest.main()