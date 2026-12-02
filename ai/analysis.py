"""Analysis orchestration (ai/analysis.py).

Reads incidents, runs them through a provider (with automatic fallback
to the deterministic rule-based analysis), and writes structured analysis
records and optional Markdown.

SAFETY: This module is read-only analytics. It imports no kubernetes
mutation logic, runs no kubectl, and cannot scale/delete/replace
workloads. It depends only on the Provider interface and schemas.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ai.provider import Provider
from ai.prompts import assemble_prompt
from ai.schemas import (
    append_analysis,
    filter_incidents,
    load_incidents,
    rule_based_analysis,
    validate_analysis_record,
)
from ai.providers.local_rulebased import RuleBasedProvider
from ai.safety import interpretation_notice

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INCIDENT_LOG = PROJECT_ROOT / "monitoring" / "incidents" / "incident-log.jsonl"
DEFAULT_ANALYSIS_LOG = PROJECT_ROOT / "monitoring" / "analysis" / "analysis-log.jsonl"
DEFAULT_REPORTS_DIR = PROJECT_ROOT / "docs" / "reports"


def _parse_provider_response(text: str, incident: dict,
                             fallback_record: dict) -> dict:
    """Best-effort: if provider returns JSON, merge into a valid record.

    If the text is not parseable JSON, we fall back to the deterministic
    record and note that the model did not return structured output.
    """
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            record = dict(fallback_record)
            for key in ("summary", "why_suspicious", "threat_classification",
                        "likely_impact", "investigation_steps",
                        "defensive_recommendations"):
                if key in obj and obj[key] is not None:
                    record[key] = obj[key]
            return record
    except json.JSONDecodeError:
        pass
    return fallback_record


def analyze_one(incident: dict, provider: Provider,
                model: str | None = None) -> dict:
    """Analyse a single incident, with fallback.

    Builds the deterministic record first. If a live provider is
    selected, tries it and merges structured output; on any failure it
    degrades gracefully to the rule-based record (degraded=True).
    """
    if provider is None or isinstance(provider, RuleBasedProvider):
        return interpretation_notice(rule_based_analysis(incident))

    fallback_record = rule_based_analysis(incident)
    try:
        prompt = assemble_prompt(incident)
        text = provider.analyze(prompt)
        record = _parse_provider_response(text, incident, fallback_record)
        record["model"] = model or getattr(provider, "name", "unknown")
        record["degraded"] = False
        return interpretation_notice(record)
    except Exception:  # noqa: BLE001 - any provider failure -> fallback
        record = dict(fallback_record)
        record["model"] = getattr(provider, "name", "unknown")
        record["degraded"] = True
        return interpretation_notice(record)


def analyze_incidents(incidents: list[dict], provider: Provider = None,
                      model: str | None = None) -> list[dict]:
    """Analyse all given incidents in order; returns analysis records."""
    return [analyze_one(inc, provider, model) for inc in incidents]


def _render_markdown(record: dict) -> str:
    """Render a single analysis record as Markdown."""
    steps = "\n".join(f"1. {s}" for s in record.get("investigation_steps", []))
    recs = "\n".join(f"- {r}" for r in record.get("defensive_recommendations", []))
    return (
        f"# Security Analysis — {record.get('event_rule')}\n\n"
        f"- **analysis_id:** `{record.get('analysis_id')}`\n"
        f"- **incident_time:** `{record.get('incident_time')}`\n"
        f"- **severity:** `{record.get('severity')}`\n"
        f"- **model:** `{record.get('model')}` (degraded={record.get('degraded')})\n\n"
        f"## Summary\n\n{record.get('summary')}\n\n"
        f"## Why suspicious\n\n{record.get('why_suspicious')}\n\n"
        f"## Threat classification\n\n{record.get('threat_classification')}\n\n"
        f"## Likely impact\n\n{record.get('likely_impact')}\n\n"
        f"## Deterministic response\n\n{record.get('deterministic_response')}\n\n"
        f"## Investigation steps\n\n{steps}\n\n"
        f"## Defensive recommendations\n\n{recs}\n"
    )


def run_analysis(incident_log: Path = DEFAULT_INCIDENT_LOG,
                 analysis_log: Path = DEFAULT_ANALYSIS_LOG,
                 reports_dir: Path = DEFAULT_REPORTS_DIR,
                 provider: Provider = None,
                 model: str | None = None,
                 since: str | None = None,
                 rule: str | None = None,
                 severity: str | None = None,
                 dry_run: bool = False,
                 markdown: bool = False) -> list[dict]:
    """Top-level entry: load+filter incidents, analyse, write output.

    Returns the list of generated analysis records. In dry-run mode it
    does NOT write the analysis log.
    """
    incidents = load_incidents(incident_log)
    selected = filter_incidents(incidents, since=since, rule=rule,
                                severity=severity)
    records = analyze_incidents(selected, provider, model)

    if not dry_run:
        for record in records:
            problems = validate_analysis_record(record)
            if problems:
                print(f"[ai] skipping invalid record: {problems}",
                      file=sys.stderr)
                continue
            append_analysis(record, analysis_log)
            if markdown:
                reports_dir.mkdir(parents=True, exist_ok=True)
                safe = "".join(c for c in str(record.get("analysis_id"))
                               if c.isalnum())
                (reports_dir / f"analysis-{safe}.md").write_text(
                    _render_markdown(record), encoding="utf-8")
    return records


def _resolve_provider(name: str | None, model: str | None) -> Provider | None:
    """Resolve a provider by name; None/rule-based -> rule-based fallback."""
    if not name or name.lower() in ("rule-based", "rulebased", "fallback"):
        return None
    if name.lower() == "ollama":
        from ai.providers.local_ollama import OllamaProvider
        return OllamaProvider(model=model)
    raise ValueError(f"unknown provider: {name}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="AI-assisted security analysis for the Secure Container "
                    "Sandbox (read-only, advisory).")
    parser.add_argument("--incident-log", type=Path, default=DEFAULT_INCIDENT_LOG)
    parser.add_argument("--out", "--analysis-log", dest="analysis_log",
                        type=Path, default=DEFAULT_ANALYSIS_LOG)
    parser.add_argument("--reports-dir", type=Path, default=DEFAULT_REPORTS_DIR)
    parser.add_argument("--since", default=None,
                        help="only incidents with time >= this ISO timestamp")
    parser.add_argument("--rule", default=None)
    parser.add_argument("--severity", default=None)
    parser.add_argument("--provider", default=None,
                        help="rule-based|ollama (default: rule-based)")
    parser.add_argument("--model", default=None,
                        help="Ollama model (default from env/llama3.2:3b)")
    parser.add_argument("--dry-run", action="store_true",
                        help="analyse but do not write output")
    parser.add_argument("--markdown", action="store_true",
                        help="also write Markdown reports to --reports-dir")
    args = parser.parse_args(argv)

    try:
        provider = _resolve_provider(args.provider, args.model)
    except ValueError as exc:
        print(f"[ai] {exc}", file=sys.stderr)
        return 2

    records = run_analysis(
        incident_log=args.incident_log,
        analysis_log=args.analysis_log,
        reports_dir=args.reports_dir,
        provider=provider,
        model=args.model,
        since=args.since,
        rule=args.rule,
        severity=args.severity,
        dry_run=args.dry_run,
        markdown=args.markdown,
    )
    for record in records:
        print(f"[ai] analysed {record.get('event_rule')} ({record.get('severity')}) "
              f"model={record.get('model')} degraded={record.get('degraded')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
