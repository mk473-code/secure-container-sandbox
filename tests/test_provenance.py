"""Regression tests: test-generated data can never masquerade as a live feed.

Covers the provenance chain end to end: attack-lab alerts and incidents
are stamped, the live-status endpoint separates them from real Falco
traffic, and AI advisory summaries state the actual response outcome.
"""

import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "monitoring"))

from unittest import mock  # noqa: E402

import app.api_phase2 as api_phase2  # noqa: E402
import audit  # noqa: E402
import response  # noqa: E402
from ai import schemas  # noqa: E402
from monitoring import attack_lab  # noqa: E402


class TestAttackLabProvenance(unittest.TestCase):
    def test_lab_alerts_and_incidents_are_stamped(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            attack_lab.run_lab(root / "incidents.jsonl", root / "alerts.jsonl",
                               root / "report.json")
            alerts = [json.loads(x) for x in
                      (root / "alerts.jsonl").read_text().splitlines()]
            incidents = audit.read_chain(root / "incidents.jsonl")
            self.assertTrue(alerts)
            self.assertTrue(incidents)
            for a in alerts:
                self.assertEqual(a.get("origin"), "attack_lab_synthetic")
            for i in incidents:
                self.assertEqual(i.get("origin"), "attack_lab_synthetic")


class TestLiveStatusProvenance(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.alert_log = root / "alerts.jsonl"
        self.incident_log = root / "incidents.jsonl"
        from flask import Flask
        self.flask_app = Flask(__name__)
        api_phase2.register_phase2_api(self.flask_app)
        self.client = self.flask_app.test_client()
        self.heartbeat = root / "collector-heartbeat.json"
        self._patches = [
            mock.patch.object(api_phase2, "ALERT_LOG", self.alert_log),
            mock.patch.object(api_phase2, "INCIDENT_LOG", self.incident_log),
            mock.patch.object(api_phase2, "COLLECTOR_HEARTBEAT",
                              self.heartbeat),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in self._patches:
            p.stop()
        self._tmp.cleanup()

    def _write_alerts(self, alerts):
        self.alert_log.write_text(
            "".join(json.dumps(a) + "\n" for a in alerts), encoding="utf-8")

    def _alert(self, origin=None):
        a = {"time": datetime.now(timezone.utc).isoformat(),
             "rule": "Sandbox Shell Spawned", "severity": "CRITICAL"}
        if origin:
            a["origin"] = origin
        return a

    def _write_heartbeat(self, *, age_seconds=0, dry_run=False,
                         source_state="consuming", configured=True):
        from datetime import timedelta
        self.heartbeat.write_text(json.dumps({
            "source": "falco_stream",
            "updated": (datetime.now(timezone.utc)
                        - timedelta(seconds=age_seconds)).isoformat(),
            "dry_run": dry_run,
            "source_state": source_state,
            "collection_configured": configured,
        }) + "\n", encoding="utf-8")

    def test_synthetic_only_feed_is_not_called_live(self):
        self._write_alerts([self._alert("attack_lab_synthetic")])
        body = self.client.get("/api/phase2/live-status").get_json()
        self.assertEqual(body["alert_feed"], "test_data_only")
        self.assertEqual(body["synthetic_alerts"], 1)
        self.assertIn("no live Falco feed", body["detail"])

    def test_untagged_alerts_without_heartbeat_are_unknown_not_live(self):
        # Fresh-looking timestamps alone are never feed-liveness proof.
        self._write_alerts([self._alert(), self._alert(),
                            self._alert("attack_lab_synthetic")])
        body = self.client.get("/api/phase2/live-status").get_json()
        self.assertEqual(body["alert_feed"], "unknown")
        self.assertEqual(body["unknown_alerts"], 2)
        self.assertEqual(body["synthetic_alerts"], 1)

    def test_fresh_heartbeat_marks_feed_live(self):
        self._write_alerts([self._alert("falco"),
                            self._alert("attack_lab_synthetic")])
        self._write_heartbeat(age_seconds=30)
        body = self.client.get("/api/phase2/live-status").get_json()
        self.assertEqual(body["alert_feed"], "live")
        self.assertEqual(body["fresh_alerts"], 1)
        self.assertEqual(body["synthetic_alerts"], 1)

    def test_dry_run_collector_heartbeat_is_disclosed(self):
        self._write_alerts([self._alert("falco")])
        self._write_heartbeat(age_seconds=10, dry_run=True)
        body = self.client.get("/api/phase2/live-status").get_json()
        self.assertEqual(body["alert_feed"], "live")
        self.assertIn("dry-run", body["detail"])

    def test_reconnecting_source_is_not_called_live(self):
        # Collector process alive but Falco source disconnected.
        self._write_alerts([self._alert("falco")])
        self._write_heartbeat(source_state="reconnecting")
        body = self.client.get("/api/phase2/live-status").get_json()
        self.assertEqual(body["alert_feed"], "reconnecting")
        self.assertNotEqual(body["alert_feed"], "live")

    def test_adhoc_stdin_collector_is_not_a_verified_feed(self):
        # Heartbeat from an unconfigured (stdin) collection path.
        self._write_alerts([self._alert("falco")])
        self._write_heartbeat(configured=False)
        body = self.client.get("/api/phase2/live-status").get_json()
        self.assertEqual(body["alert_feed"], "unknown")

    def test_stale_heartbeat_means_offline_even_with_fresh_alerts(self):
        self._write_alerts([self._alert("falco")])
        self._write_heartbeat(age_seconds=3600)
        body = self.client.get("/api/phase2/live-status").get_json()
        self.assertEqual(body["alert_feed"], "offline")

    def test_empty_feed_is_empty(self):
        body = self.client.get("/api/phase2/live-status").get_json()
        self.assertEqual(body["alert_feed"], "empty")


class TestIncidentProvenance(unittest.TestCase):
    def test_incident_inherits_alert_origin(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "incidents.jsonl"
            alert = {"rule": "Sandbox Shell Spawned", "severity": "CRITICAL",
                     "time": datetime.now(timezone.utc).isoformat(),
                     "output": "sh", "namespace": "secure-container-sandbox",
                     "origin": "attack_lab_synthetic"}
            _code, incident = response.execute_response(alert, dry_run=True,
                                                        incident_log=log)
            self.assertEqual(incident.get("origin"), "attack_lab_synthetic")

    def test_real_alert_leaves_origin_absent(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "incidents.jsonl"
            alert = {"rule": "Sandbox Shell Spawned", "severity": "CRITICAL",
                     "time": datetime.now(timezone.utc).isoformat(),
                     "output": "sh", "namespace": "secure-container-sandbox"}
            _code, incident = response.execute_response(alert, dry_run=True,
                                                        incident_log=log)
            self.assertNotIn("origin", incident)


class TestAdvisoryHonesty(unittest.TestCase):
    def _incident(self, result):
        return {"time": "2026-11-17T10:00:00+00:00",
                "event_rule": "Sandbox Shell Spawned", "severity": "CRITICAL",
                "namespace": "ns", "deployment": "dep", "result": result,
                "response_action": "isolate_and_replace"}

    def test_dry_run_is_never_described_as_applied(self):
        rec = schemas.rule_based_analysis(self._incident("dry_run_planned"))
        self.assertIn("dry-run", rec["summary"])
        self.assertNotIn("already applied", rec["summary"])
        self.assertIn("only planned", rec["likely_impact"])

    def test_completed_response_is_described_as_applied(self):
        rec = schemas.rule_based_analysis(self._incident("response_complete"))
        self.assertIn("applied and verified", rec["summary"])

    def test_skipped_stale_says_no_response(self):
        rec = schemas.rule_based_analysis(self._incident("skipped_stale"))
        self.assertIn("no response", rec["summary"])
        self.assertIn("No containment", rec["likely_impact"])


if __name__ == "__main__":
    unittest.main()
