"""Tests for the central policy file (config/policy.json, stage 26)."""

import json
import tempfile
import unittest
from pathlib import Path

from config import policy
from security import gate


def write_policy(tmpdir, data):
    path = Path(tmpdir) / "policy.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


class PolicyDefaultsTestCase(unittest.TestCase):
    def test_missing_file_returns_defaults(self):
        loaded = policy.load_policy(path="/nonexistent/policy.json")
        self.assertEqual(loaded, policy.DEFAULTS)

    def test_defaults_match_gate_constant(self):
        self.assertEqual(
            policy.DEFAULTS["gate"]["severity_threshold"],
            gate.VULNERABILITY_SEVERITY_THRESHOLD,
        )

    def test_notifications_disabled_by_default(self):
        self.assertFalse(policy.DEFAULTS["notifications"]["enabled"])

    def test_response_dry_run_default(self):
        self.assertTrue(policy.DEFAULTS["response"]["dry_run"])


class PolicyValidationTestCase(unittest.TestCase):
    def test_rejects_unknown_severity(self):
        with self.assertRaises(policy.PolicyError):
            policy.validate_policy(
                {"schema_version": 1, "gate": {"severity_threshold": ["BOGUS"]}}
            )

    def test_rejects_empty_threshold(self):
        with self.assertRaises(policy.PolicyError):
            policy.validate_policy(
                {"schema_version": 1, "gate": {"severity_threshold": []}}
            )

    def test_rejects_non_list_threshold(self):
        with self.assertRaises(policy.PolicyError):
            policy.validate_policy(
                {"schema_version": 1, "gate": {"severity_threshold": "HIGH"}}
            )

    def test_rejects_wrong_schema_version(self):
        with self.assertRaises(policy.PolicyError):
            policy.validate_policy({"schema_version": 99})

    def test_rejects_non_bool_dry_run(self):
        with self.assertRaises(policy.PolicyError):
            policy.validate_policy(
                {"schema_version": 1, "response": {"dry_run": "yes"}}
            )

    def test_accepts_valid_policy(self):
        data = {
            "schema_version": 1,
            "gate": {"severity_threshold": ["CRITICAL"]},
            "notifications": {"enabled": False},
        }
        self.assertIs(policy.validate_policy(data), data)

    def test_rejects_malformed_json_file(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "policy.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(policy.PolicyError):
                policy.load_policy(path=path)


class PolicyMergeTestCase(unittest.TestCase):
    def test_partial_file_merges_over_defaults(self):
        with tempfile.TemporaryDirectory() as td:
            path = write_policy(
                td, {"schema_version": 1, "gate": {"severity_threshold": ["CRITICAL"]}}
            )
            loaded = policy.load_policy(path=path)
        self.assertEqual(loaded["gate"]["severity_threshold"], ["CRITICAL"])
        # untouched sections keep safe defaults
        self.assertTrue(loaded["response"]["dry_run"])
        self.assertFalse(loaded["notifications"]["enabled"])

    def test_env_var_selects_file(self):
        with tempfile.TemporaryDirectory() as td:
            path = write_policy(
                td, {"schema_version": 1, "gate": {"severity_threshold": ["HIGH"]}}
            )
            loaded = policy.load_policy(environ={"SCS_POLICY_FILE": str(path)})
        self.assertEqual(loaded["gate"]["severity_threshold"], ["HIGH"])

    def test_repo_default_file_validates(self):
        # config/policy.json committed at the repo root must always be valid
        loaded = policy.load_policy(path=policy.DEFAULT_POLICY_PATH)
        self.assertEqual(
            loaded["gate"]["severity_threshold"],
            gate.VULNERABILITY_SEVERITY_THRESHOLD,
        )


class GatePolicyWiringTestCase(unittest.TestCase):
    REPORT = {
        "Results": [
            {
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-1", "Severity": "HIGH"},
                    {"VulnerabilityID": "CVE-2", "Severity": "MEDIUM"},
                ]
            }
        ]
    }

    def test_cli_flag_wins(self):
        self.assertEqual(gate.resolve_severity(["LOW"]), ["LOW"])

    def test_gate_uses_policy_file(self):
        with tempfile.TemporaryDirectory() as td:
            path = write_policy(
                td, {"schema_version": 1, "gate": {"severity_threshold": ["CRITICAL"]}}
            )
            loaded = policy.load_policy(path=path)
        self.assertEqual(policy.gate_severity(loaded), ["CRITICAL"])

    def test_evaluate_report_custom_severity(self):
        result = gate.evaluate_report(self.REPORT, severity=["MEDIUM"])
        self.assertFalse(result["pass"])
        self.assertEqual(result["total_vulns"], 1)
        result2 = gate.evaluate_report(self.REPORT, severity=["CRITICAL"])
        self.assertTrue(result2["pass"])

    def test_evaluate_report_default_unchanged(self):
        result = gate.evaluate_report(self.REPORT)
        self.assertFalse(result["pass"])  # HIGH is in the default threshold
        self.assertEqual(result["total_vulns"], 1)

    def test_invalid_policy_file_falls_back_to_constant(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "policy.json"
            path.write_text("{bad", encoding="utf-8")
            import os
            old = os.environ.get("SCS_POLICY_FILE")
            os.environ["SCS_POLICY_FILE"] = str(path)
            try:
                self.assertEqual(
                    gate.resolve_severity(), list(gate.VULNERABILITY_SEVERITY_THRESHOLD)
                )
            finally:
                if old is None:
                    del os.environ["SCS_POLICY_FILE"]
                else:
                    os.environ["SCS_POLICY_FILE"] = old


if __name__ == "__main__":
    unittest.main()
