"""Tests for the Security Analytics module (monitoring/security_analytics.py)."""

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from monitoring import security_analytics


class TestDetectionTrends(unittest.TestCase):
    @mock.patch.object(security_analytics, "_read_jsonl", return_value=[])
    def test_empty(self, mock_read):
        result = security_analytics.detection_trends()
        self.assertEqual(result["total_detections"], 0)
        self.assertEqual(result["recent_detections"], 0)
        self.assertEqual(result["by_day"], {})

    @mock.patch.object(security_analytics, "_read_jsonl",
                       return_value=[{"detection_time": "2026-01-01T10:00:00+00:00"}])
    def test_one_detection(self, mock_read):
        result = security_analytics.detection_trends()
        self.assertEqual(result["total_detections"], 1)


class TestSeverityDistribution(unittest.TestCase):
    @mock.patch.object(security_analytics, "_read_jsonl", return_value=[])
    def test_empty(self, mock_read):
        result = security_analytics.severity_distribution()
        self.assertEqual(result["total"], 0)
        self.assertEqual(result["distribution"], {})

    @mock.patch.object(security_analytics, "_read_jsonl",
                       return_value=[{"severity": "CRITICAL"}, {"severity": "WARNING"}])
    def test_distribution(self, mock_read):
        result = security_analytics.severity_distribution()
        self.assertEqual(result["distribution"]["CRITICAL"], 1)
        self.assertEqual(result["distribution"]["WARNING"], 1)
        self.assertEqual(result["total"], 2)


class TestResponseSuccessRate(unittest.TestCase):
    @mock.patch.object(security_analytics, "_read_jsonl", return_value=[])
    def test_empty(self, mock_read):
        result = security_analytics.response_success_rate()
        self.assertEqual(result["total"], 0)
        self.assertEqual(result["success_rate"], 0.0)

    @mock.patch.object(security_analytics, "_read_jsonl",
                       return_value=[{"result": "response_complete"},
                                     {"result": "response_failed"},
                                     {"result": "observed_only"}])
    def test_rates(self, mock_read):
        result = security_analytics.response_success_rate()
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["success"], 2)
        self.assertEqual(result["failed"], 1)
        self.assertAlmostEqual(result["success_rate"], 66.67, places=1)


class TestFullAnalytics(unittest.TestCase):
    @mock.patch.object(security_analytics, "detection_trends", return_value={})
    @mock.patch.object(security_analytics, "severity_distribution", return_value={})
    @mock.patch.object(security_analytics, "incident_trends", return_value={})
    @mock.patch.object(security_analytics, "response_success_rate", return_value={})
    @mock.patch.object(security_analytics, "mitre_coverage", return_value={})
    def test_returns_all_sections(self, *mocks):
        result = security_analytics.full_analytics()
        self.assertIn("generated_at", result)
        self.assertIn("detection_trends", result)
        self.assertIn("severity_distribution", result)
        self.assertIn("incident_trends", result)
        self.assertIn("response_success_rate", result)
        self.assertIn("mitre_coverage", result)


if __name__ == "__main__":
    unittest.main()