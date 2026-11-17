"""Tests for multi-workload config (detector/response/collector wiring)."""

import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "monitoring"))

import detector  # noqa: E402
import response  # noqa: E402
from monitoring import workload_config  # noqa: E402


def _config(tmp, extra):
    base = {"workloads": {"secure-container-sandbox": {
        "response": "respond",
        "deployments": ["secure-container-sandbox"]}}}
    base["workloads"].update(extra)
    p = Path(tmp) / "w.json"
    p.write_text(json.dumps(base))
    return workload_config.load_config(p)


def _alert(namespace, rule="Sandbox Shell Spawned"):
    return {"rule": rule, "severity": "CRITICAL",
            "time": datetime.now(timezone.utc).isoformat(),
            "output": "evidence", "namespace": namespace,
            "deployment": "shop-web" if namespace != "secure-container-sandbox"
            else "secure-container-sandbox",
            "pod": "p1"}


class ConfigLoadTest(unittest.TestCase):
    def test_absent_file_is_historical_behavior(self):
        cfg = workload_config.load_config("/nonexistent/w.json")
        spec = workload_config.policy_for(cfg, "secure-container-sandbox")
        self.assertEqual(spec["response"], "respond")

    def test_bad_policy_fails_loudly(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "w.json"
            p.write_text(json.dumps({"workloads": {"ns": {
                "response": "yolo"}}}))
            with self.assertRaises(ValueError):
                workload_config.load_config(p)

    def test_bad_severity_override_fails_loudly(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "w.json"
            p.write_text(json.dumps({"workloads": {"ns": {
                "severity_overrides": {"Sandbox Shell Spawned": "MEH"}}}}))
            with self.assertRaises(ValueError):
                workload_config.load_config(p)


class ScopeTest(unittest.TestCase):
    def test_observe_namespace_scopes_but_never_acts(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _config(td, {"shop-staging": {
                "response": "observe", "deployments": ["shop-web"]}})
            code, incident = response.execute_response(
                _alert("shop-staging"), dry_run=True,
                incident_log=Path(td) / "i.jsonl", config=cfg)
            self.assertEqual(code, 0)
            self.assertEqual(incident["result"], "observed_only")

    def test_unknown_namespace_still_out_of_scope(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _config(td, {})
            _code, incident = response.execute_response(
                _alert("never-heard-of-it"), dry_run=True,
                incident_log=Path(td) / "i.jsonl", config=cfg)
            self.assertEqual(incident["result"], "skipped_out_of_scope")

    def test_respond_namespace_behaves_as_before(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _config(td, {})
            _code, incident = response.execute_response(
                _alert("secure-container-sandbox"), dry_run=True,
                incident_log=Path(td) / "i.jsonl", config=cfg)
            self.assertEqual(incident["result"], "dry_run_planned")


class SeverityOverrideTest(unittest.TestCase):
    def test_namespace_override_changes_classification(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _config(td, {"shop-staging": {
                "response": "observe", "deployments": ["shop-web"],
                "severity_overrides": {
                    "Sandbox Package Manager Execution": "CRITICAL"}}})
            event = detector.parse_falco_event(json.dumps({
                "rule": "Sandbox Package Manager Execution",
                "priority": "WARNING", "output": "apt install",
                "time": datetime.now(timezone.utc).isoformat(),
                "output_fields": {"k8s.ns.name": "shop-staging"}}))
            alert = detector.classify_event(event, config=cfg)
            self.assertEqual(alert["severity"], "CRITICAL")
            alert_default = detector.classify_event(event)
            self.assertEqual(alert_default["severity"], "WARNING")


if __name__ == "__main__":
    unittest.main()
