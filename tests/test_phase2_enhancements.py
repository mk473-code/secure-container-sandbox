"""Tests for phase2/enhancements.py.

All evidence is synthetic but shaped like the project's real files, and all
state lives in temporary directories. No network calls, no real evidence is
modified.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from phase2 import enhancements as e  # noqa: E402


class Phase2EnhancementsTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state = self.root / "state"
        patcher = mock.patch.dict(
            os.environ, {"SCS_PHASE2_STATE_DIR": str(self.state)})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._tmp.cleanup)

    # -- helpers -----------------------------------------------------------
    def write(self, rel: str, content: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def write_json(self, rel: str, obj: dict) -> Path:
        return self.write(rel, json.dumps(obj, indent=2))

    def write_jsonl(self, rel: str, records: list[dict]) -> Path:
        return self.write(rel, "\n".join(json.dumps(r) for r in records) + "\n")

    def make_evidence(self) -> None:
        """Create a complete, real-shaped evidence snapshot."""
        self.write_json("security/reports/vulnerability-report.json", {
            "ArtifactName": "secure-container-sandbox:v1",
            "CreatedAt": "2026-09-01T15:49:50Z",
            "ReportID": "01a05da9-961e-75cc-a00a-63ed16634197",
            "Results": [{
                "Class": "os-pkgs",
                "Target": "test-image",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2026-0001", "PkgName": "gzip",
                     "InstalledVersion": "1.13-1", "Severity": "CRITICAL",
                     "FixedVersion": None,
                     "Description": "secret=ABCDEFGHIJKLMNOPQRSTUVWXYZ012345 "
                                    "reads C:\\secrets\\token.txt"},
                    {"VulnerabilityID": "CVE-2026-0002", "PkgName": "curl",
                     "Severity": "HIGH", "FixedVersion": "8.0"},
                    {"VulnerabilityID": "CVE-2026-0003", "PkgName": "tar",
                     "Severity": "HIGH", "FixedVersion": "1.35"},
                ],
            }],
        })
        self.write_json("security/reports/dependency-scan.json", {
            "findings": [], "passed": True, "total_dependencies": 1,
            "pinned_dependencies": 1, "unpinned_dependencies": 0,
            "scan_time": "2026-11-17T04:58:57+00:00",
        })
        self.write_json("security/reports/secret-scan.json", {
            "findings": [{"file": "ai/prompts.py", "line": 34,
                          "pattern_name": "Bearer token", "severity": "HIGH",
                          "matched": "be*****s+"}],
            "critical_findings": 1, "high_findings": 1, "total_findings": 2,
            "passed": False, "scan_time": "2026-11-17T04:59:05+00:00",
        })
        self.write_json("security/reports/sbom.json", {
            "component_count": 2, "components": [], "generated": "2026-11-17T04:58:41Z",
        })
        self.write_json("security/reports/k8s-policy-validation.json", {
            "scan_time": "2026-11-17T05:03:22+00:00", "all_passed": False,
            "results": [{
                "kind": "Deployment", "name": "secure-container-sandbox",
                "file": "deployment.yaml", "passed": False,
                "checks": {
                    "run_as_non_root": {"passed": True,
                                        "detail": "runAsNonRoot=True", "severity": "HIGH"},
                    "no_privilege_escalation": {"passed": False,
                                                "detail": "allowPrivilegeEscalation=True",
                                                "severity": "CRITICAL"},
                },
            }, {
                "kind": "Service", "name": "secure-container-sandbox",
                "file": "service.yaml", "passed": True,
                "checks": {"unsupported_kind": {"passed": True,
                                                "detail": "No validator for kind Service",
                                                "severity": "INFO"}},
            }],
        })
        self.write_jsonl("monitoring/alerts/alert-log.jsonl", [
            {"time": "2026-09-01T12:00:00Z", "rule": "Sandbox Shell Spawned",
             "severity": "CRITICAL", "output": "shell spawned",
             "container": "sandbox-app", "image": "img:v1",
             "pod": "secure-container-sandbox-abc12-def34",
             "namespace": "secure-container-sandbox", "fingerprint": "fp1"},
            {"time": "2026-09-01T12:00:05Z", "rule": "Sandbox Shell Spawned",
             "severity": "CRITICAL", "output": "shell spawned again",
             "container": "sandbox-app", "fingerprint": "fp1"},
            {"time": "2026-09-01T12:01:00Z", "rule": "Sandbox Package Manager Execution",
             "severity": "WARNING", "output": "apt executed",
             "container": "sandbox-app", "fingerprint": "fp2"},
            {"time": "2026-09-01T12:02:00Z", "rule": "Sandbox Unexpected Binary Execution",
             "severity": "WARNING", "output": "nc executed",
             "container": "sandbox-app", "fingerprint": "fp3"},
        ])
        self.write_jsonl("monitoring/incidents/incident-log.jsonl", [{
            "time": "2026-09-01T12:01:30+00:00", "event_rule": "Sandbox Shell Spawned",
            "severity": "CRITICAL", "namespace": "secure-container-sandbox",
            "deployment": "secure-container-sandbox", "pod": "secure-container-sandbox-abc12-def34",
            "response_action": "isolate_and_replace", "dry_run": False,
            "result": "response_failed",
            "steps": [
                {"step": "isolate", "status": "ok", "detail": "scaled",
                 "time": "2026-09-01T12:01:31+00:00"},
                {"step": "health_check", "status": "failed",
                 "detail": "token=supersecretvalue not accepted",
                 "time": "2026-09-01T12:01:40+00:00"},
            ],
        }])
        self.write_jsonl("monitoring/analysis/analysis-log.jsonl", [{
            "analysis_id": "aaaa-bbbb", "created": "2026-09-01T12:05:00+00:00",
            "incident_time": "2026-09-01T12:01:30+00:00",
            "event_rule": "Sandbox Shell Spawned", "severity": "CRITICAL",
            "deployment": "secure-container-sandbox", "summary": "shell execution reviewed",
            "threat_classification": "unauthorized execution", "degraded": True,
            "model": "offline-advisory",
        }])
        self.write_jsonl("monitoring/audit/audit-log.jsonl", [{
            "event_id": "ev-1", "timestamp": "2026-09-01T12:06:00+00:00",
            "event_type": "verification", "actor": "response-handler",
            "affected_workload": "secure-container-sandbox",
            "action": "health_check", "result": "failed",
        }])
        self.write("monitoring/falco-rules/sandbox-rules.yaml", (
            "- rule: Sandbox Shell Spawned\n"
            "  desc: Detect a shell being spawned inside the sandbox container.\n"
            "  priority: CRITICAL\n"
        ))
        self.write_json("monitoring/r2/scheduler.json", {
            "state": "stopped", "last_state": "unhealthy",
            "last_error": "Authorization: Bearer supersecretvalue",
            "last_exit_code": 1, "last_cycle_at": "2026-11-27T13:27:22Z",
            "updated_at": "2026-11-27T13:28:23Z",
        })
        self.write("k8s/deployment.yaml", (
            "kind: Deployment\nmetadata:\n  name: secure-container-sandbox\n"
            "spec:\n  template:\n    spec:\n      securityContext:\n"
            "        runAsNonRoot: true\n"
        ))
        self.write("k8s/namespace.yaml", (
            "kind: Namespace\nmetadata:\n  name: secure-container-sandbox\n"
        ))
        self.write("k8s/network-policy.yaml", (
            "kind: NetworkPolicy\nspec:\n  ingress: []\n  egress: []\n"
        ))
        self.write("k8s/rbac.yaml", "kind: ServiceAccount\n")
        self.write("k8s/service.yaml", "kind: Service\n")
        # FIM allow-listed files.
        self.write("app/main.py", "print('v1')\n")
        self.write("security/gate.py", "ALLOW = True\n")
        self.write("monitoring/detector.py", "RULES = 8\n")
        self.write("website/index.html", "<html>ok</html>\n")
        self.make_ledger()

    def make_ledger(self) -> None:
        path = self.root / e.R2_LEDGER
        path.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(path)
        try:
            con.execute("CREATE TABLE objects (key TEXT, category TEXT, status TEXT, "
                        "uploaded_at TEXT, created_at TEXT)")
            con.execute("CREATE TABLE runs (run_id TEXT, started_at TEXT, status TEXT)")
            con.execute("INSERT INTO objects VALUES (?, ?, ?, ?, ?)",
                        ("alerts/alert-log.jsonl", "alerts", "failed",
                         "2026-11-27T13:00:00Z", "2026-11-27T13:00:00Z"))
            con.execute("INSERT INTO runs VALUES (?, ?, ?)",
                        ("run-1", "2026-11-27T13:00:00Z", "failed"))
            con.commit()
        finally:
            con.close()

    def dump(self, obj) -> str:
        return json.dumps(obj, ensure_ascii=False, default=str)

    # -- 1. risk score -----------------------------------------------------
    def test_container_risk_score_reports_missing_as_unknown(self):
        result = e.container_risk_score(root=self.root)
        for key in ("score", "factors", "breakdown", "missing_sources", "generated_at"):
            self.assertIn(key, result)
        self.assertGreater(result["score"], 0, "missing evidence must not score zero/safe")
        self.assertGreaterEqual(result["score_floor_applied"], 25)
        sources = {item["source"] for item in result["missing_sources"]}
        self.assertIn(e.VULN_REPORT, sources)
        self.assertIn(e.ALERT_LOG, sources)
        self.assertIn(e.INCIDENT_LOG, sources)
        self.assertTrue(all(item["status"] == "unavailable"
                            for item in result["missing_sources"]))

    def test_container_risk_score_uses_all_evidence(self):
        self.make_evidence()
        result = e.container_risk_score(root=self.root)
        self.assertEqual(result["missing_sources"], [])
        self.assertGreater(result["score"], 25)
        self.assertIn(result["risk_level"], ("MEDIUM", "HIGH", "CRITICAL"))
        total_weight = sum(f["weight"] for f in result["factors"].values())
        self.assertEqual(total_weight, 100)
        self.assertIn("vulnerability_severity", result["factors"])
        self.assertEqual(result["factors"]["vulnerability_severity"]["score"], 100)
        self.assertTrue(result["breakdown"])
        workloads = {item["workload"] for item in result["breakdown"]}
        self.assertIn("secure-container-sandbox", workloads)
        self.assertIn("analysis_confirmation", result["factors"])
        self.assertEqual(result["factors"]["analysis_confirmation"]["score"], 100)

    def test_bounded_reads_report_corrupt_lines(self):
        self.make_evidence()
        path = self.write("monitoring/alerts/alert-log.jsonl",
                          '{"time":"2026-09-01T12:00:00Z","rule":"Sandbox Shell Spawned",'
                          '"severity":"CRITICAL"}\nNOT JSON\n[]\n')
        self.assertGreater(path.stat().st_size, 0)
        result = e.container_risk_score(root=self.root)
        reasons = {(m["source"], m["reason"]) for m in result["missing_sources"]}
        self.assertIn((e.ALERT_LOG, "corrupt_lines"), reasons)

    # -- 2. correlation ----------------------------------------------------
    def test_correlate_events_dedupes_groups_and_escalates(self):
        self.make_evidence()
        result = e.correlate_events(window_seconds=300, root=self.root)
        self.assertEqual(result["events_read"], 5)
        self.assertEqual(result["deduplicated_count"], 1)
        self.assertGreaterEqual(result["group_count"], 2)
        warning_groups = [g for g in result["groups"] if g["severity"] == "WARNING"]
        self.assertTrue(any(g["event_count"] == 2 and
                            g["escalated_severity"] == "ERROR"
                            for g in warning_groups))
        self.assertTrue(any(g["severity"] == "CRITICAL" and
                            g["incident_count"] == 1 for g in result["groups"]))
        self.assertTrue(result["escalations"])
        keys = [key for g in result["groups"] for key in g["dedupe_keys"]]
        self.assertEqual(len(keys), len(set(keys)))

    # -- 3. MITRE ----------------------------------------------------------
    def test_mitre_mappings_come_from_detector(self):
        self.make_evidence()
        result = e.mitre_mappings(root=self.root)
        self.assertEqual(result["mapping_count"], 8)
        self.assertEqual(result["unmapped_rules"], [])
        by_rule = {m["rule"]: m for m in result["mappings"]}
        shell = by_rule["Sandbox Shell Spawned"]
        self.assertEqual(shell["technique_id"], "T1059")
        self.assertEqual(shell["tactic"], "Execution")
        self.assertTrue(shell["explanation"])
        self.assertEqual(shell["confidence"], "high")
        self.assertIn("monitoring/detector.py", shell["sources"])
        # Rule without a Falco definition keeps a lower, honest confidence.
        other = [m for m in result["mappings"]
                 if m["rule"] != "Sandbox Shell Spawned"][0]
        self.assertEqual(other["confidence"], "medium")
        for mapping in result["mappings"]:
            self.assertRegex(mapping["technique_id"], r"^T\d{4}$")
            self.assertTrue(mapping["technique_name"])

    # -- 4. CIS subset -----------------------------------------------------
    def test_cis_subset_statuses_evidence_and_remediation(self):
        self.make_evidence()
        result = e.cis_kubernetes_subset(root=self.root)
        self.assertEqual(result["benchmark"],
                         "CIS Kubernetes Benchmark v1.9 subset (not certified)")
        self.assertFalse(result["certified"])
        statuses = {c["status"] for c in result["checks"]}
        self.assertTrue({"pass", "fail", "unknown", "not-applicable"} <= statuses)
        for check in result["checks"]:
            self.assertTrue(check["id"])
            self.assertTrue(check["evidence"])
            self.assertTrue(check["remediation"])
        non_root = [c for c in result["checks"] if c["id"] == "P2-CIS-001"][0]
        self.assertEqual(non_root["status"], "pass")
        self.assertTrue(any("manifest line" in item for item in non_root["evidence"]))
        fail = [c for c in result["checks"] if c["id"] == "P2-CIS-003"][0]
        self.assertEqual(fail["status"], "fail")
        self.assertEqual(result["summary"]["pass"],
                         sum(1 for c in result["checks"] if c["status"] == "pass"))

    # -- 5. FIM ------------------------------------------------------------
    def test_file_integrity_baseline_and_check_lifecycle(self):
        self.make_evidence()
        baseline = e.file_integrity_baseline(root=self.root)
        self.assertEqual(baseline["status"], "created")
        self.assertEqual(baseline["file_count"], 4)
        target = self.state / e.FIM_BASENAME
        self.assertTrue(target.is_file())
        stored = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(stored["algorithm"], "sha256")
        self.assertEqual(len(stored["files"]), 4)
        self.assertEqual([p.name for p in self.state.glob(".fim-*.tmp")], [])

        clean = e.file_integrity_check(root=self.root)
        self.assertEqual(clean["status"], "clean")

        self.write("app/main.py", "print('v2')\n")
        modified = e.file_integrity_check(root=self.root)
        self.assertEqual(modified["summary"]["modified"], 1)
        self.assertIn("modified", {c["status"] for c in modified["changes"]})

        self.write("app/extra.py", "print('new')\n")
        added = e.file_integrity_check(root=self.root)
        self.assertEqual(added["summary"]["added"], 1)

        (self.root / "security/gate.py").unlink()
        deleted = e.file_integrity_check(root=self.root)
        self.assertEqual(deleted["summary"]["deleted"], 1)

    def test_file_integrity_rejects_paths_outside_allow_list(self):
        self.write("secrets.txt", "token=abcdef\n")
        result = e.file_integrity_baseline(paths=["secrets.txt", "../outside.py"],
                                           root=self.root)
        self.assertEqual(result["file_count"], 0)
        self.assertEqual(result["files"], {})

    def test_file_integrity_check_without_baseline_is_explicit(self):
        result = e.file_integrity_check(root=self.root)
        self.assertEqual(result["status"], "no_baseline")
        self.assertEqual(result["changes"], [])

    # -- 6. notifications --------------------------------------------------
    def test_notification_events_are_deduped_and_sanitized(self):
        self.make_evidence()
        result = e.notification_events(root=self.root)
        kinds = {event["kind"] for event in result["events"]}
        self.assertTrue({"incident", "runtime_alert", "critical_vulnerability",
                         "scheduler", "r2_ledger", "response_failure"} <= kinds)
        keys = [event["dedupe_key"] for event in result["events"]]
        self.assertEqual(len(keys), len(set(keys)))
        for event in result["events"]:
            self.assertEqual(event["delivery_status"], "in_app")
            self.assertTrue(event["dedupe_key"])
        dumped = self.dump(result)
        self.assertNotIn("supersecretvalue", dumped)
        self.assertNotIn("ABCDEFGHIJKLMNOPQRSTUVWXYZ012345", dumped)
        self.assertNotIn("C:\\", dumped)
        self.assertFalse(result["delivery"]["network_delivery_attempted"])

        with mock.patch.dict(os.environ, {
                "SMTP_HOST": "smtp.example.invalid",
                "TELEGRAM_BOT_TOKEN": "telegram-token-value",
                "TELEGRAM_CHAT_ID": "chat-id-value"}):
            configured = e.notification_events(root=self.root)
        self.assertIn("email", configured["delivery"]["channels"])
        self.assertIn("telegram", configured["delivery"]["channels"])
        self.assertNotIn("telegram-token-value", self.dump(configured))

    # -- 7. timeline -------------------------------------------------------
    def test_incident_timeline_combines_sources_chronologically(self):
        self.make_evidence()
        result = e.incident_timeline(root=self.root)
        types = {event["type"] for event in result["events"]}
        self.assertTrue({"detection", "incident", "response_step", "analysis",
                         "investigation", "evidence_upload", "evidence_run"} <= types)
        self.assertEqual(result["event_count"], len(result["events"]))
        times = [e._parse_time(event["time"]) for event in result["events"]]
        times = [t for t in times if t is not None]
        self.assertEqual(times, sorted(times))
        self.assertNotIn("supersecretvalue", self.dump(result))

    # -- 8. reports --------------------------------------------------------
    def test_security_report_json_is_sanitized(self):
        self.make_evidence()
        report = e.security_report_json(root=self.root)
        for key in ("container_risk", "event_correlation", "mitre_attack",
                    "cis_kubernetes", "file_integrity", "notifications",
                    "incident_timeline", "summary"):
            self.assertIn(key, report)
        self.assertFalse(report["cis_kubernetes"]["certified"])
        dumped = self.dump(report)
        for forbidden in ("supersecretvalue", "C:\\", "/home/", "AKIA",
                          "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"):
            self.assertNotIn(forbidden, dumped)
        self.assertEqual(report["summary"]["cis_benchmark"],
                         "CIS Kubernetes Benchmark v1.9 subset (not certified)")

    def test_security_report_pdf_is_a_valid_simple_pdf(self):
        self.make_evidence()
        data = e.security_report_pdf(root=self.root)
        self.assertTrue(data.startswith(b"%PDF-1.4"))
        self.assertTrue(data.endswith(b"%%EOF\n"))
        for marker in (b"/Type /Catalog", b"/Type /Pages", b"/Type /Page",
                       b"/BaseFont /Helvetica", b"stream", b"xref", b"trailer"):
            self.assertIn(marker, data)
        match = re.search(rb"startxref\s+(\d+)", data)
        self.assertIsNotNone(match)
        offset = int(match.group(1))
        self.assertEqual(data[offset:offset + 4], b"xref")
        self.assertIn(b"Phase 2 Security Enhancements Report", data)
        self.assertNotIn(b"supersecretvalue", data)


if __name__ == "__main__":
    unittest.main()
