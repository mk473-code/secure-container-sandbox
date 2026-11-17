"""Tests for the investigation centre (spec 4B/4C/4D):
monitoring/audit.py and monitoring/investigation.py, plus the
hash-chained incident log now written by the responder.
"""

import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from monitoring import audit, investigation, response  # noqa: E402


def _ts(seconds_ago=0):
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)
            ).isoformat().replace("+00:00", "Z")


def _incident(rule="Sandbox Shell Spawned", severity="CRITICAL",
              result="response_complete", seconds_ago=60):
    return {
        "time": _ts(seconds_ago),
        "event_rule": rule,
        "severity": severity,
        "fingerprint": f"fp-{rule}",
        "response_action": "isolate_and_replace",
        "dry_run": False,
        "steps": [
            {"step": "isolate", "status": "ok", "detail": "scaled to 0",
             "time": _ts(seconds_ago - 1)},
            {"step": "replace", "status": "ok", "detail": "scaled to 1",
             "time": _ts(seconds_ago - 2)},
        ],
        "result": result,
    }


class TestAuditChain(unittest.TestCase):
    def test_chain_appends_and_verifies(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "log.jsonl"
            r1 = audit.append_chained({"n": 1}, log)
            r2 = audit.append_chained({"n": 2}, log)
            r3 = audit.append_chained({"n": 3}, log)
            self.assertEqual(r1["prev_hash"], audit.GENESIS)
            self.assertEqual(r2["prev_hash"], r1["record_hash"])
            self.assertEqual(r3["prev_hash"], r2["record_hash"])
            result = audit.verify_chain(log)
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["records"], 3)

    def test_edit_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "log.jsonl"
            for n in range(3):
                audit.append_chained({"n": n}, log)
            lines = log.read_text().splitlines()
            rec = json.loads(lines[1])
            rec["n"] = 999  # tamper with record 1
            lines[1] = json.dumps(rec)
            log.write_text("\n".join(lines) + "\n")
            result = audit.verify_chain(log)
            self.assertFalse(result["ok"])
            self.assertEqual(result["first_bad"], 1)

    def test_delete_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "log.jsonl"
            for n in range(3):
                audit.append_chained({"n": n}, log)
            lines = log.read_text().splitlines()
            log.write_text("\n".join([lines[0], lines[2]]) + "\n")
            result = audit.verify_chain(log)
            self.assertFalse(result["ok"])
            self.assertEqual(result["first_bad"], 1)

    def test_empty_log_verifies(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = audit.verify_chain(Path(tmp) / "missing.jsonl")
            self.assertTrue(result["ok"])
            self.assertEqual(result["records"], 0)

    def test_legacy_unchained_records_do_not_break(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "log.jsonl"
            log.write_text(json.dumps({"old": True}) + "\n")
            audit.append_chained({"n": 1}, log)
            result = audit.verify_chain(log)
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["legacy_records"], 1)


class TestResponseWritesChainedLog(unittest.TestCase):
    ALERT = {
        "time": _ts(5),
        "rule": "Sandbox Shell Spawned",
        "severity": "CRITICAL",
        "output": "Shell spawned (proc=sh)",
        "container": "sandbox-app",
        "namespace": "secure-container-sandbox",
        "deployment": "secure-container-sandbox",
        "pod": "pod-x",
    }

    def _kubectl_ok(self, args, timeout=60):
        joined = " ".join(args)
        for frag, val in {"runAsNonRoot": "true",
                          "allowPrivilegeEscalation": "false",
                          "capabilities.drop[0]": "ALL",
                          "readOnlyRootFilesystem": "true",
                          "seccompProfile.type": "RuntimeDefault"}.items():
            if frag in joined:
                return 0, val
        return 0, "ok"

    def test_incidents_form_a_verifiable_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "incident-log.jsonl"
            with mock.patch.object(response, "kubectl",
                                   side_effect=self._kubectl_ok), \
                    mock.patch.object(response.subprocess, "run") as mrun:
                mrun.return_value = mock.Mock(
                    returncode=0, stdout='{"status":"healthy"}', stderr="")
                code1, inc1 = response.execute_response(self.ALERT, False, log)
                # Distinct second alert (different fingerprint).
                alert2 = {**self.ALERT,
                          "rule": "Sandbox Sensitive File Access",
                          "output": "Sensitive file opened (/etc/shadow)"}
                code2, inc2 = response.execute_response(alert2, False, log)
            self.assertEqual((code1, code2), (1, 1))
            # In-memory incidents carry their chain fields.
            self.assertIn("record_hash", inc1)
            self.assertIn("record_hash", inc2)
            self.assertEqual(inc2["prev_hash"], inc1["record_hash"])
            result = audit.verify_chain(log)
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["records"], 2)


class TestInvestigation(unittest.TestCase):
    def test_mitre_enrichment(self):
        case = investigation.build_case(_incident())
        self.assertIsNotNone(case["mitre"])
        self.assertEqual(case["mitre"]["tactic"], "Execution")
        self.assertIn("T1059", case["mitre"]["technique"])
        unknown = investigation.build_case(_incident(rule="No Such Rule"))
        self.assertIsNone(unknown["mitre"])

    def test_timeline_is_ordered_and_complete(self):
        incident = _incident()
        alert = {"time": _ts(65), "fingerprint": incident["fingerprint"],
                 "rule": incident["event_rule"], "severity": "CRITICAL",
                 "output": "Shell spawned"}
        timeline = investigation.build_timeline(incident, [alert])
        kinds = [e["kind"] for e in timeline]
        self.assertEqual(kinds[0], "alert")
        self.assertEqual(kinds[-1], "result")
        self.assertEqual(kinds.count("response_step"), 2)
        times = [e["time"] for e in timeline]
        self.assertEqual(times, sorted(times))

    def test_report_counts_and_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "incident-log.jsonl"
            incidents = [_incident(), _incident(
                rule="Sandbox Package Manager Execution",
                severity="WARNING", result="observed_only")]
            for inc in incidents:
                audit.append_chained(inc, log)
            report = investigation.build_report(
                audit.read_chain(log), [], log)
            self.assertEqual(report["incident_count"], 2)
            self.assertEqual(report["by_severity"],
                             {"CRITICAL": 1, "WARNING": 1})
            self.assertEqual(report["by_result"],
                             {"response_complete": 1, "observed_only": 1})
            self.assertTrue(report["audit_chain"]["ok"])
            self.assertEqual(report["mitre_tactics"],
                             {"Execution": 1, "Persistence": 1})


class TestExports(unittest.TestCase):
    def _report(self):
        return investigation.build_report([_incident()], [], None)

    def test_json_export_round_trips(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            investigation.export_json(self._report(), out)
            loaded = json.loads(out.read_text())
            self.assertEqual(loaded["incident_count"], 1)

    def test_csv_export_has_header_and_row(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.csv"
            investigation.export_csv(self._report(), out)
            lines = out.read_text().strip().splitlines()
            self.assertEqual(lines[0].split(","),
                             investigation.CSV_FIELDS)
            self.assertEqual(len(lines), 2)
            self.assertIn("Sandbox Shell Spawned", lines[1])
            self.assertIn("T1059", lines[1])

    def test_pdf_export_is_a_real_pdf_with_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.pdf"
            investigation.export_pdf(self._report(), out)
            data = out.read_bytes()
            self.assertTrue(data.startswith(b"%PDF-1.4"))
            self.assertTrue(data.rstrip().endswith(b"%%EOF"))
            self.assertIn(b"Sandbox Shell Spawned", data)
            self.assertIn(b"Investigation Report", data)
            # Structurally: one page object and a font object exist.
            self.assertIn(b"/Type /Page", data)
            self.assertIn(b"/BaseFont /Helvetica", data)

    def test_pdf_export_handles_many_lines(self):
        incidents = [_incident(rule="Sandbox Shell Spawned",
                               seconds_ago=60 + i * 30)
                     for i in range(40)]
        report = investigation.build_report(incidents, [], None)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "big.pdf"
            investigation.export_pdf(report, out)
            data = out.read_bytes()
            self.assertTrue(data.startswith(b"%PDF-1.4"))
            self.assertGreater(data.count(b"/Type /Page "), 1)  # multi-page

    def test_pdf_escapes_special_characters(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "esc.pdf"
            investigation.write_simple_pdf(
                ["parens (and) backslash \\ test"], out)
            data = out.read_bytes()
            self.assertTrue(data.rstrip().endswith(b"%%EOF"))
            self.assertIn(b"\\(and\\)", data)


class TestMainEndToEnd(unittest.TestCase):
    def test_main_writes_all_three_exports(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "incident-log.jsonl"
            audit.append_chained(_incident(), log)
            out_dir = Path(tmp) / "out"
            code = investigation.main([
                "--incident-log", str(log),
                "--alert-log", str(Path(tmp) / "no-alerts.jsonl"),
                "--out-dir", str(out_dir),
            ])
            self.assertEqual(code, 0)
            for ext in ("json", "csv", "pdf"):
                self.assertTrue(
                    (out_dir / f"investigation-report.{ext}").exists())


if __name__ == "__main__":
    unittest.main()
