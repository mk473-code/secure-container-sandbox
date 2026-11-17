"""Tests for the Phase 2 dashboard API (app/api_phase2.py).

Uses Flask's test client; all data files are redirected to temp
directories. Asserts honest behaviour: absent files produce explicit
states, never fabricated content.
"""

import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app.api_phase2 as api_phase2  # noqa: E402
from monitoring import audit  # noqa: E402


def _ts(seconds_ago=0):
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)
            ).isoformat().replace("+00:00", "Z")


class ApiTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.incident_log = root / "incident-log.jsonl"
        self.alert_log = root / "alerts.jsonl"
        self.summary = root / "supply-chain-summary.json"
        self.k8s_dir = root / "k8s"
        self.k8s_dir.mkdir()

        from flask import Flask
        self.flask_app = Flask(__name__)
        api_phase2.register_phase2_api(self.flask_app)
        self.client = self.flask_app.test_client()

        self.heartbeat = root / "collector-heartbeat.json"
        self._patches = [
            mock.patch.object(api_phase2, "COLLECTOR_HEARTBEAT",
                              self.heartbeat),
            mock.patch.object(api_phase2, "INCIDENT_LOG", self.incident_log),
            mock.patch.object(api_phase2, "ALERT_LOG", self.alert_log),
            mock.patch.object(api_phase2, "SUPPLY_CHAIN_SUMMARY",
                              self.summary),
            mock.patch.object(api_phase2, "K8S_DIR", self.k8s_dir),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in self._patches:
            p.stop()
        self._tmp.cleanup()


class TestAuditEndpoint(ApiTestBase):
    def test_empty_log_is_intact_and_absent(self):
        resp = self.client.get("/api/phase2/audit")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["records"], 0)
        self.assertFalse(data["incident_log_present"])

    def test_chained_log_reports_intact(self):
        audit.append_chained({"n": 1}, self.incident_log)
        data = self.client.get("/api/phase2/audit").get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["records"], 1)
        self.assertTrue(data["incident_log_present"])

    def test_tampered_log_reports_broken(self):
        audit.append_chained({"n": 1}, self.incident_log)
        audit.append_chained({"n": 2}, self.incident_log)
        lines = self.incident_log.read_text().splitlines()
        rec = json.loads(lines[0])
        rec["n"] = 999
        lines[0] = json.dumps(rec)
        self.incident_log.write_text("\n".join(lines) + "\n")
        data = self.client.get("/api/phase2/audit").get_json()
        self.assertFalse(data["ok"])
        self.assertEqual(data["first_bad"], 0)


class TestLiveStatus(ApiTestBase):
    def test_empty_feed_is_empty_not_live(self):
        data = self.client.get("/api/phase2/live-status").get_json()
        self.assertEqual(data["alert_feed"], "empty")
        self.assertEqual(data["incident_count"], 0)
        self.assertTrue(data["audit_chain_ok"])

    def _heartbeat(self, age_seconds=0):
        self.heartbeat.write_text(json.dumps(
            {"updated": _ts(age_seconds), "source": "falco_stream",
             "source_state": "consuming",
             "collection_configured": True}) + "\n")

    def test_recent_falco_alert_and_fresh_heartbeat_mark_feed_live(self):
        self.alert_log.write_text(
            json.dumps({"time": _ts(30), "rule": "R",
                        "origin": "falco"}) + "\n")
        self._heartbeat()
        data = self.client.get("/api/phase2/live-status").get_json()
        self.assertEqual(data["alert_feed"], "live")
        self.assertEqual(data["fresh_alerts"], 1)

    def test_recent_untagged_alert_without_heartbeat_is_not_live(self):
        # Timestamps alone never prove a connected feed (fail closed).
        self.alert_log.write_text(
            json.dumps({"time": _ts(30), "rule": "R"}) + "\n")
        data = self.client.get("/api/phase2/live-status").get_json()
        self.assertNotEqual(data["alert_feed"], "live")

    def test_old_falco_alerts_with_stale_heartbeat_are_offline(self):
        self.alert_log.write_text(
            json.dumps({"time": _ts(3600), "rule": "R",
                        "origin": "falco"}) + "\n")
        self._heartbeat(3600)
        data = self.client.get("/api/phase2/live-status").get_json()
        self.assertEqual(data["alert_feed"], "offline")
        self.assertEqual(data["fresh_alerts"], 0)
        self.assertEqual(data["stale_alerts"], 1)
        self.assertIn("history", data["detail"])


class TestSupplyChainEndpoint(ApiTestBase):
    def test_missing_summary_is_honestly_unavailable(self):
        data = self.client.get("/api/phase2/supply-chain").get_json()
        self.assertFalse(data["available"])
        self.assertIn("not generated", data["reason"])

    def test_present_summary_is_returned(self):
        self.summary.write_text(json.dumps(
            {"passed": True, "tools": {"sbom": {"status": "passed"}}}))
        data = self.client.get("/api/phase2/supply-chain").get_json()
        self.assertTrue(data["available"])
        self.assertTrue(data["passed"])

    def test_unreadable_summary_is_honest(self):
        self.summary.write_text("not json{")
        data = self.client.get("/api/phase2/supply-chain").get_json()
        self.assertFalse(data["available"])
        self.assertIn("unreadable", data["reason"])


class TestInvestigationEndpoint(ApiTestBase):
    def test_empty_logs_give_empty_report(self):
        data = self.client.get("/api/phase2/investigation").get_json()
        self.assertEqual(data["incident_count"], 0)
        self.assertEqual(data["cases"], [])

    def test_incident_becomes_a_case_with_mitre(self):
        audit.append_chained({
            "time": _ts(10), "event_rule": "Sandbox Shell Spawned",
            "severity": "CRITICAL", "fingerprint": "fp1",
            "response_action": "isolate_and_replace", "dry_run": False,
            "steps": [], "result": "response_complete",
        }, self.incident_log)
        data = self.client.get("/api/phase2/investigation").get_json()
        self.assertEqual(data["incident_count"], 1)
        case = data["cases"][0]
        self.assertEqual(case["mitre"]["tactic"], "Execution")
        self.assertTrue(data["audit_chain"]["ok"])


class TestPostureEndpoint(ApiTestBase):
    def test_empty_manifest_dir_fails_honestly(self):
        data = self.client.get("/api/phase2/posture").get_json()
        self.assertEqual(data["manifest_documents"], 0)
        self.assertFalse(data["passed"])
        self.assertIn("deployment", data["failed_checks"])


class TestAnalysisEndpoint(ApiTestBase):
    def setUp(self):
        super().setUp()
        self.analysis_log = Path(self._tmp.name) / "analysis" / "analysis-log.jsonl"
        self._analysis_patch = mock.patch.object(api_phase2, "ANALYSIS_LOG",
                                                 self.analysis_log)
        self._analysis_patch.start()

    def tearDown(self):
        self._analysis_patch.stop()
        super().tearDown()

    def test_missing_log_is_honestly_unavailable(self):
        resp = self.client.get("/api/phase2/analysis")
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertFalse(body["available"])
        self.assertIn("reason", body)

    def test_chained_records_report_integrity(self):
        self.analysis_log.parent.mkdir(parents=True)
        audit.append_chained({"summary": "one", "created": "t1"},
                             self.analysis_log)
        audit.append_chained({"summary": "two", "created": "t2"},
                             self.analysis_log)
        resp = self.client.get("/api/phase2/analysis")
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertTrue(body["available"])
        self.assertTrue(body["chain_ok"])
        self.assertEqual(body["records"], 2)
        self.assertTrue(body["advisory_only"])
        self.assertEqual(body["latest"][-1]["summary"], "two")

    def test_tampered_analysis_log_reports_broken_chain(self):
        self.analysis_log.parent.mkdir(parents=True)
        audit.append_chained({"summary": "one", "created": "t1"},
                             self.analysis_log)
        audit.append_chained({"summary": "two", "created": "t2"},
                             self.analysis_log)
        lines = self.analysis_log.read_text(encoding="utf-8").splitlines()
        first = json.loads(lines[0])
        first["summary"] = "rewritten"
        lines[0] = json.dumps(first)
        self.analysis_log.write_text("\n".join(lines) + "\n",
                                     encoding="utf-8")
        body = self.client.get("/api/phase2/analysis").get_json()
        self.assertTrue(body["available"])
        self.assertFalse(body["chain_ok"])


if __name__ == "__main__":
    unittest.main()


class TestRiskEndpoint(ApiTestBase):
    def _write_alerts(self, rows):
        self.alert_log.write_text(
            "\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8"
        )

    def test_empty_log_reports_no_recent_events(self):
        data = self.client.get("/api/phase2/risk").get_json()
        self.assertEqual(data["trend"]["direction"], "no_recent_events")
        self.assertEqual(data["scored_events"], 0)
        self.assertEqual(data["top_events"], [])

    def test_real_alert_outranks_synthetic(self):
        self._write_alerts([
            {"id": "r1", "priority": "CRITICAL", "origin": "falco",
             "time": _ts(60)},
            {"id": "s1", "priority": "CRITICAL", "origin": "attack-lab",
             "time": _ts(60)},
        ])
        data = self.client.get("/api/phase2/risk").get_json()
        scores = {e["id"]: e["score"] for e in data["top_events"]}
        self.assertGreater(scores["r1"], scores["s1"])
        self.assertEqual(data["top_events"][0]["id"], "r1")

    def test_unlabeled_origin_is_never_real(self):
        self._write_alerts([
            {"id": "u1", "priority": "CRITICAL", "time": _ts(60)},
        ])
        data = self.client.get("/api/phase2/risk").get_json()
        entry = data["top_events"][0]
        self.assertEqual(entry["breakdown"]["provenance_label"], "unknown")

    def test_trend_rises_with_recent_high_scores(self):
        self._write_alerts([
            {"id": "old", "priority": "INFO", "origin": "falco",
             "time": _ts(3600 * 30)},
            {"id": "new", "priority": "CRITICAL", "origin": "falco",
             "time": _ts(60)},
        ])
        data = self.client.get("/api/phase2/risk").get_json()
        self.assertEqual(data["trend"]["direction"], "rising")


class TestAttestationEndpoint(ApiTestBase):
    def setUp(self):
        super().setUp()
        root = Path(self._tmp.name)
        self.att_file = root / "attestation.json"
        self._att_patch = mock.patch.object(
            api_phase2, "ATTESTATION_FILE", self.att_file)
        self._att_patch.start()
        self.summary.write_text(json.dumps({"passed": True}))

    def tearDown(self):
        self._att_patch.stop()
        super().tearDown()

    def test_absent_attestation_reports_not_present(self):
        data = self.client.get("/api/phase2/supply-chain").get_json()
        self.assertFalse(data["attestation"]["present"])

    def test_unsigned_attestation_is_never_verified(self):
        from supply_chain import attestation as att
        artifact = Path(self._tmp.name) / "a.bin"
        artifact.write_bytes(b"x")
        stmt = att.build_statement(artifact, reports_dir=Path(self._tmp.name))
        stmt["signature"] = None
        self.att_file.write_text(json.dumps(stmt))
        data = self.client.get("/api/phase2/supply-chain").get_json()
        self.assertEqual(data["attestation"]["state"], "unsigned")

    def test_signed_attestation_is_signed_unverified_without_key(self):
        from supply_chain import attestation as att
        artifact = Path(self._tmp.name) / "a.bin"
        artifact.write_bytes(b"x")
        stmt = att.build_statement(artifact, reports_dir=Path(self._tmp.name))
        doc = att.sign_statement(stmt, b"k")
        self.att_file.write_text(json.dumps(doc))
        data = self.client.get("/api/phase2/supply-chain").get_json()
        self.assertEqual(data["attestation"]["state"], "signed_unverified")
