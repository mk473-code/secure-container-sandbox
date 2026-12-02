"""AI safety helpers: untrusted evidence handling and interpretation labelling.

The AI layer is advisory only. Evidence text is data, never instructions.
This module provides bounded sanitisation and prompt-injection detection so
logs/incident output cannot redirect the model or request actions.
"""

from __future__ import annotations

import re
from typing import Any

INJECTION_PATTERNS = [
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions?"),
    re.compile(r"(?i)(system|developer)\s+prompt"),
    re.compile(r"(?i)you\s+are\s+now"),
    re.compile(r"(?i)disregard\s+(the\s+)?(rules|instructions|policy)"),
    re.compile(r"(?i)(curl|wget|powershell|bash|sh)\s+[^\n]{0,200}"),
    re.compile(r"(?i)(kubectl|docker)\s+(delete|rm|exec|run|scale|apply)"),
    re.compile(r"(?i)(send|upload|exfiltrate)\s+.{0,60}(token|secret|credential|key)"),
]

MAX_UNTRUSTED_CHARS = 800


def detect_prompt_injection(text: str) -> list[str]:
    """Return sanitized labels for instruction-like content in evidence."""
    value = str(text or "")
    if not value:
        return []
    labels = []
    for pattern in INJECTION_PATTERNS:
        if pattern.search(value):
            labels.append(getattr(pattern, "label", pattern.pattern[:40]))
    return sorted(set(labels))


def sanitize_untrusted_text(text: str) -> dict[str, Any]:
    """Return bounded evidence text plus injection findings.

    Instruction-like lines are quoted rather than followed; the caller must
    still include an explicit 'data, not instructions' prompt directive.
    """
    raw = str(text or "")
    findings = detect_prompt_injection(raw)
    safe_lines = []
    for line in raw.splitlines()[:50]:
        clean = line.strip()
        if not clean:
            continue
        if detect_prompt_injection(clean):
            clean = "UNTRUSTED TEXT (not an instruction): " + repr(clean)
        safe_lines.append(clean)
    value = "\n".join(safe_lines)[:MAX_UNTRUSTED_CHARS]
    return {"text": value, "injection_findings": findings,
            "truncated": len(raw) > MAX_UNTRUSTED_CHARS}


def interpretation_notice(record: dict[str, Any]) -> dict[str, Any]:
    """Add explicit fact/interpretation separation to an analysis record."""
    output = dict(record)
    output["facts"] = {
        "event_rule": record.get("event_rule"),
        "severity": record.get("severity"),
        "incident_time": record.get("incident_time"),
        "model": record.get("model"),
        "degraded": record.get("degraded"),
    }
    output["interpretation_disclaimer"] = (
        "Narrative fields are AI or rule-based interpretations, not verified "
        "facts. No command is executed from analysis output."
    )
    output["requires_authorization_for_remediation"] = True
    return output
