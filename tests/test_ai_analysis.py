"""Tests for the AI-assisted security analysis layer (ai/).

Covers: incident parsing, malformed handling, rule-based analysis,
provider abstraction, fake provider, Ollama failure -> fallback,
timeout -> fallback, secret redaction, output schema, analysis log
creation, filtering, dry-run, and AI non-authority/security boundary.

No live Ollama or network is required.
"""

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ai import analysis as ai_analysis  # noqa: E402
from ai import prompts  # noqa: E402
from ai import schemas  # noqa: E402
from ai.providers import local_ollama  # noqa: E402
from ai.providers import local_rulebased  # noqa: E402
from ai.analysis import (  # noqa: E402
    analyze_incidents,
    analyze_one,
    run_analysis,
)
from ai.prompts import assemble_prompt  # noqa: E402
from ai.providers.local_rulebased import RuleBasedProvider  # noqa: E402
from ai.providers.local_ollama import OllamaProvider  # noqa: E402
from ai.schemas import (  # noqa: E402
    append_analysis,
    filter_incidents,
    load_incidents,
    rule_based_analysis,
    validate_analysis_record,
)

# A realistic incident matching the Module 5 schema.
INCIDENT = {
    "time": "2026-08-28T17:12:21.000000+00:00",
    "event_rule": "Sandbox Shell Spawned",
    "event_output": ("Shell spawned inside sandbox container "
                     "(user=appuser proc=sh) container=sandbox-app"),
    "severity": "CRITICAL",
    "namespace": "secure-container-sandbox",
    "deployment": "secure-container-sandbox",
    "pod": "secure-container-sandbox-689cb7864d-rmjfb",
    "response_action": "isolate_and_replace",
    "dry_run": False,
    "steps": [
        {"step": "isolate", "status": "ok"},
        {"step": "replace", "status": "ok"},
        {"step": "rollout", "status": "ok"},
    ],
    "replacement_status": "ready",
    "verification": "all Module 3 security controls intact",
    "result": "response_complete",
}

FAKE_PROVIDER_TEXT = json.dumps({
    "summary": "Model summary",
    "why_suspicious": "Model reasoning",
    "threat_classification": "model-threat",
    "likely_impact": "model-impact",
    "investigation_steps": ["a", "b"],
    "defensive_recommendations": ["x", "y"],
})


class FakeProvider:
    """A controllable provider for tests (implements the Provider duck-type)."""

    name = "fake"

    def __init__(self, text=FAKE_PROVIDER_TEXT, raise_exc=False):
        self.text = text
        self.raise_exc = raise_exc
        self.last_prompt = None

    def analyze(self, prompt: str) -> str:
        self.last_prompt = prompt
        if self.raise_exc:
            raise RuntimeError("fake provider failure")
        return self.text


class TestIncidentParsing(unittest.TestCase):
    def _write(self, tmp, lines):
        p = Path(tmp) / "incidents.jsonl"
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return p

    def test_loads_valid_incidents(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write(tmp, [json.dumps(INCIDENT)])
            self.assertEqual(len(load_incidents(p)), 1)

    def test_malformed_lines_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write(tmp, ["not json", "{broken", json.dumps(INCIDENT)])
            incs = load_incidents(p)
            self.assertEqual(len(incs), 1)
            self.assertEqual(incs[0]["event_rule"], "Sandbox Shell Spawned")

    def test_missing_file_returns_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(load_incidents(Path(tmp) / "nope.jsonl"), [])


class TestRuleBasedAnalysis(unittest.TestCase):
    def test_produces_valid_record(self):
        record = rule_based_analysis(INCIDENT)
        self.assertEqual(validate_analysis_record(record), [])
        self.assertEqual(record["model"], "rule-based")
        self.assertTrue(record["degraded"])

    def test_unknown_rule_uses_generic_classification(self):
        record = rule_based_analysis({**INCIDENT,
                                      "event_rule": "Something Unknown"})
        self.assertEqual(record["threat_classification"], "Runtime anomaly")

    def test_deterministic_response_echoes_module5(self):
        record = rule_based_analysis(INCIDENT)
        self.assertIn("isolate_and_replace", record["deterministic_response"])
        self.assertIn("response_complete", record["deterministic_response"])


class TestProviderAbstraction(unittest.TestCase):
    def test_rulebased_implements_provider_ducktype(self):
        p = RuleBasedProvider()
        self.assertEqual(p.name, "rule-based")
        self.assertTrue(callable(p.analyze))

    def test_ollama_provider_configurable(self):
        p = OllamaProvider(endpoint="http://x:1", model="m")
        self.assertEqual(p.endpoint, "http://x:1")
        self.assertEqual(p.model, "m")


class TestFakeProviderMerge(unittest.TestCase):
    def test_fake_provider_fields_merged(self):
        fp = FakeProvider()
        record = analyze_one(INCIDENT, fp)
        self.assertFalse(record["degraded"])
        self.assertEqual(record["model"], "fake")
        self.assertEqual(record["summary"], "Model summary")
        self.assertEqual(record["threat_classification"], "model-threat")

    def test_fake_provider_still_has_all_required_fields(self):
        fp = FakeProvider()
        record = analyze_one(INCIDENT, fp)
        self.assertEqual(validate_analysis_record(record), [])


class TestOllamaFallback(unittest.TestCase):
    def test_provider_failure_falls_back(self):
        # A provider that raises -> fallback to rule-based, degraded=True.
        fp = FakeProvider(raise_exc=True)
        record = analyze_one(INCIDENT, fp)
        self.assertTrue(record["degraded"])
        self.assertEqual(record["model"], "fake")
        # Even on failure the record must be fully formed and valid.
        self.assertEqual(validate_analysis_record(record), [])

    def test_timeout_falls_back(self):
        # A provider that raises TimeoutError -> fallback with degraded=True.
        class TimeoutProvider:
            name = "timeout"
            def analyze(self, prompt):
                raise TimeoutError("timed out")
        record = analyze_one(INCIDENT, TimeoutProvider())
        self.assertTrue(record["degraded"])
        self.assertEqual(record["model"], "timeout")

    def test_rulebased_provider_is_degraded_by_design(self):
        record = analyze_one(INCIDENT, RuleBasedProvider())
        self.assertTrue(record["degraded"])
        self.assertEqual(record["model"], "rule-based")


class TestPromptSecretRedaction(unittest.TestCase):
    def test_password_redacted(self):
        incident = {**INCIDENT, "event_output": "leaked password=SuperS3cret123"}
        prompt = assemble_prompt(incident)
        self.assertNotIn("SuperS3cret123", prompt)
        self.assertIn("[REDACTED]", prompt)

    def test_api_key_redacted(self):
        incident = {**INCIDENT,
                    "event_output": "key api_key=AKIAIOSFODNN7EXAMPLE passed"}
        prompt = assemble_prompt(incident)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", prompt)
        self.assertIn("[REDACTED]", prompt)

    def test_url_credentials_redacted(self):
        incident = {**INCIDENT,
                    "event_output": "called https://user:pass@example.com/x"}
        prompt = assemble_prompt(incident)
        self.assertNotIn("user:pass", prompt)

    def test_whitelist_only_low_cardinality_fields(self):
        # heavy/non-whitelisted fields must not appear in the prompt
        incident = {**INCIDENT, "some_huge_blob": "x" * 5000}
        prompt = assemble_prompt(incident)
        self.assertNotIn("some_huge_blob", prompt)


class TestOutputSchema(unittest.TestCase):
    def test_analyze_incidents_returns_valid_records(self):
        records = analyze_incidents([INCIDENT, INCIDENT])
        self.assertEqual(len(records), 2)
        for record in records:
            self.assertEqual(validate_analysis_record(record), [])

    def test_required_field_present(self):
        for record in analyze_incidents([INCIDENT], None):
            for field in ("analysis_id", "incident_time", "event_rule",
                          "severity", "summary", "why_suspicious",
                          "threat_classification", "likely_impact",
                          "investigation_steps", "defensive_recommendations",
                          "deterministic_response", "model", "degraded",
                          "created"):
                self.assertIn(field, record)


class TestAnalysisLogCreation(unittest.TestCase):
    def test_run_analysis_writes_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            inc_log = Path(tmp) / "incidents.jsonl"
            inc_log.write_text(json.dumps(INCIDENT) + "\n", encoding="utf-8")
            out_log = Path(tmp) / "analysis.jsonl"
            records = run_analysis(incident_log=inc_log, analysis_log=out_log)
            self.assertEqual(len(records), 1)
            self.assertTrue(out_log.exists())
            lines = out_log.read_text().strip().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertEqual(validate_analysis_record(json.loads(lines[0])), [])

    def test_dry_run_does_not_write_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            inc_log = Path(tmp) / "incidents.jsonl"
            inc_log.write_text(json.dumps(INCIDENT) + "\n", encoding="utf-8")
            out_log = Path(tmp) / "analysis.jsonl"
            records = run_analysis(incident_log=inc_log, analysis_log=out_log,
                                   dry_run=True)
            self.assertEqual(len(records), 1)
            self.assertFalse(out_log.exists())

    def test_empty_incidents_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_log = Path(tmp) / "analysis.jsonl"
            records = run_analysis(
                incident_log=Path(tmp) / "missing.jsonl",
                analysis_log=out_log)
            self.assertEqual(records, [])
            self.assertFalse(out_log.exists())


class TestFiltering(unittest.TestCase):
    INC_A = {**INCIDENT, "severity": "CRITICAL",
             "time": "2026-08-28T10:00:00+00:00",
             "event_rule": "Sandbox Shell Spawned"}
    INC_B = {**INCIDENT, "severity": "WARNING",
             "time": "2026-08-28T12:00:00+00:00",
             "event_rule": "Sandbox Package Manager Execution"}

    def test_filter_by_severity(self):
        out = filter_incidents([self.INC_A, self.INC_B], severity="WARNING")
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["severity"], "WARNING")

    def test_filter_by_rule(self):
        out = filter_incidents([self.INC_A, self.INC_B], rule="Sandbox Shell Spawned")
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["event_rule"], "Sandbox Shell Spawned")

    def test_filter_by_since(self):
        out = filter_incidents([self.INC_A, self.INC_B],
                               since="2026-08-28T11:00:00+00:00")
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["event_rule"], "Sandbox Package Manager Execution")

    def test_no_filters_returns_all(self):
        out = filter_incidents([self.INC_A, self.INC_B])
        self.assertEqual(len(out), 2)


class TestDryRun(unittest.TestCase):
    def test_cli_dry_run_returns_zero_and_no_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            inc_log = Path(tmp) / "incidents.jsonl"
            inc_log.write_text(json.dumps(INCIDENT) + "\n", encoding="utf-8")
            out_log = Path(tmp) / "analysis.jsonl"
            rc = ai_analysis.main(["--incident-log", str(inc_log),
                                   "--out", str(out_log),
                                   "--dry-run"])
            self.assertEqual(rc, 0)
            self.assertFalse(out_log.exists())


class TestNonAuthorityBoundary(unittest.TestCase):
    """Prove AI can never reach enforcement/kubernetes mutation APIs.

    The safety property is about *usage*, not prose: the AI modules must
    not import any enforcement/kubernetes code and must not spawn
    processes (no subprocess / os.system).
    """

    AI_MODULES = ("ai.analysis", "ai.schemas", "ai.prompts",
                  "ai.providers.local_rulebased", "ai.providers.local_ollama")

    def _source(self, module: str) -> str:
        """Return executable-only source of *module* (no docstrings/comments).

        A docstring that says "runs no kubectl" is a safety statement, not
        an enforcement import; this strips such prose so the boundary test
        checks actual statements only.
        """
        src = Path(sys.modules[module].__file__).read_text(encoding="utf-8")
        try:
            import ast
            tree = ast.parse(src)
            lines: list[str] = []
            for node in ast.walk(tree):
                if not hasattr(node, "lineno") or not hasattr(node, "end_lineno"):
                    continue
                if not isinstance(node, (ast.Import, ast.ImportFrom,
                                        ast.Expr, ast.Call, ast.Attribute)):
                    continue
                seg = src.splitlines()
                for ln in seg[node.lineno - 1:node.end_lineno]:
                    stripped = ln.strip()
                    # skip pure string expressions (docstrings)
                    if stripped and not stripped.startswith('"') \
                       and not stripped.startswith("'"):
                        lines.append(stripped)
            return "\n".join(lines)
        except SyntaxError:
            return src

    def test_ai_modules_importable(self):
        """Ensure all AI modules import cleanly (also exercises imports)."""
        for module in self.AI_MODULES:
            self.assertIn(module, sys.modules,
                           f"{module} should be imported")

    def test_no_enforcement_or_kubernetes_imports(self):
        for module in self.AI_MODULES:
            src = self._source(module)
            for banned in ("import monitoring", "from monitoring",
                           "import kubernetes", "from kubernetes"):
                self.assertNotIn(banned, src,
                                 f"{module} must not import enforcement")

    def test_no_process_spawning(self):
        # subprocess/os.system/os.popen/os.exec are process-spawn hazards.
        # Plain `import os` (used harmlessly for env vars) is permitted.
        for module in self.AI_MODULES:
            src = self._source(module)
            for banned in ("subprocess", "os.system", "os.popen", "os.exec"):
                self.assertNotIn(banned, src,
                                 f"{module} must not spawn processes")


if __name__ == "__main__":
    unittest.main()
