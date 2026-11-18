"""Tests for the Security Risk Scoring module (monitoring/risk_scoring.py)."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from monitoring.risk_scoring import score_workload, score_all_workloads


class TestScoreWorkload(unittest.TestCase):
    def test_clean_workload_score_zero(self):
        result = score_workload("clean-workload", is_critical_workload=False)
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["risk_level"], "NONE")

    def test_critical_vulnerability_raises_score(self):
        result = score_workload(
            "vuln-workload",
            vuln_findings=[{"severity": "CRITICAL"}],
            is_critical_workload=True,
        )
        self.assertGreater(result["score"], 0)
        self.assertIn("factors", result)
        self.assertIn("vulnerability_severity", result["factors"])

    def test_critical_alert_raises_score(self):
        result = score_workload(
            "alert-workload",
            runtime_alerts=[{"severity": "CRITICAL"}],
        )
        self.assertGreater(result["score"], 0)
        self.assertIn("runtime_alert_severity", result["factors"])

    def test_failed_response_raises_score(self):
        result = score_workload(
            "failed-workload",
            incident_status="response_failed",
        )
        self.assertGreater(result["score"], 0)
        self.assertEqual(result["factors"]["incident_response_status"]["score"], 100)

    def test_risk_levels(self):
        # Critical workload with critical vuln
        r1 = score_workload("w1", vuln_findings=[{"severity": "CRITICAL"}],
                            is_critical_workload=True,
                            incident_status="response_failed")
        self.assertIn(r1["risk_level"], ("HIGH", "CRITICAL"))

        # Clean workload
        r2 = score_workload("w2")
        self.assertEqual(r2["risk_level"], "NONE")

    def test_score_has_factors(self):
        result = score_workload("test", vuln_findings=[{"severity": "HIGH"}])
        for factor_name, weight in {
            "vulnerability_severity": 25,
            "runtime_alert_severity": 25,
            "detection_frequency": 15,
            "workload_importance": 15,
            "policy_violations": 10,
            "incident_response_status": 10,
        }.items():
            self.assertIn(factor_name, result["factors"])
            self.assertEqual(result["factors"][factor_name]["weight"], weight)
            self.assertIn("contribution", result["factors"][factor_name])


class TestScoreAllWorkloads(unittest.TestCase):
    def test_returns_sorted_list(self):
        workloads = [
            {"name": "w-low", "is_critical": False},
            {"name": "w-high", "is_critical": True,
             "vuln_findings": [{"severity": "CRITICAL"}]},
        ]
        results = score_all_workloads(workloads)
        self.assertEqual(len(results), 2)
        self.assertGreaterEqual(results[0]["score"], results[1]["score"])

    def test_empty_list(self):
        self.assertEqual(score_all_workloads([]), [])


if __name__ == "__main__":
    unittest.main()