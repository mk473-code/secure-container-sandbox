"""Threat Intelligence module (Layer 6 - Feature E).

Supports importing trusted threat indicators from local JSON/JSONL files and
matching them against available security events. External feeds are optional;
no threat intelligence is fabricated. All data is read-only.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
INDICATORS_DIR = PROJECT_ROOT / "monitoring" / "threatintel" / "indicators"
DEFAULT_INDICATORS_FILE = INDICATORS_DIR / "trusted-indicators.jsonl"
MATCH_LOG = PROJECT_ROOT / "monitoring" / "threatintel" / "matches.jsonl"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_indicators(path: Path = DEFAULT_INDICATORS_FILE) -> list[dict[str, Any]]:
    indicators: list[dict[str, Any]] = []
    if not path.exists():
        return indicators
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    indicators.append(obj)
    except OSError:
        pass
    return indicators


def _match_value(value: str, indicator: dict[str, Any]) -> bool:
    ind_type = str(indicator.get("type", "")).lower()
    ind_value = str(indicator.get("value", ""))
    match_type = str(indicator.get("match_type", "exact")).lower()
    if not ind_value:
        return False
    # IP indicators require substring containment so they match values like
    # "connection to 10.0.0.5:443" in a log output, not only the bare IP.
    if ind_type == "ip":
        return ind_value.lower() in value.lower()
    if match_type == "exact":
        return value == ind_value
    if match_type == "substring":
        return ind_value.lower() in value.lower()
    if match_type == "suffix":
        # Require the value to be a full trailing domain component (with a
        # leading dot separator) or an exact match. This prevents "evil.com"
        # from matching the interior of "good.evil.com".
        if value.lower() == ind_value.lower():
            return True
        return value.lower().endswith("." + ind_value.lower())
    if match_type == "regex":
        try:
            return bool(re.search(ind_value, value))
        except re.error:
            return False
    return False


def match_indicators(
    events: list[dict[str, Any]],
    indicators: list[dict[str, Any]] | None = None,
    indicators_file: Path = DEFAULT_INDICATORS_FILE,
) -> list[dict[str, Any]]:
    if indicators is None:
        indicators = load_indicators(indicators_file)
    if not indicators:
        return []
    text_fields = (
        "rule", "output", "container", "image", "namespace", "pod",
        "event_rule", "event_output", "deployment",
    )
    matches: list[dict[str, Any]] = []
    for event in events:
        for indicator in indicators:
            for field in text_fields:
                value = str(event.get(field, ""))
                if not value:
                    continue
                if _match_value(value, indicator):
                    matches.append({
                        "matched_at": _utc_now(),
                        "indicator_id": indicator.get("id"),
                        "indicator_type": indicator.get("type"),
                        "indicator_value": indicator.get("value"),
                        "indicator_severity": indicator.get("severity"),
                        "indicator_source": indicator.get("source"),
                        "indicator_description": indicator.get("description"),
                        "matched_field": field,
                        "matched_value": value,
                        "event": event,
                    })
                    break
    return matches


def create_sample_indicators(
    output_path: Path = DEFAULT_INDICATORS_FILE,
) -> dict[str, Any]:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists():
        return {"created": False, "path": str(output_path)}
    sample = [
        {
            "id": "TI-0001",
            "type": "ip",
            "value": "185.220.101.41",
            "match_type": "exact",
            "severity": "HIGH",
            "source": "local-example",
            "description": "Example Tor exit node (sample indicator)",
            "created": "2026-01-01T00:00:00Z",
        },
        {
            "id": "TI-0002",
            "type": "domain",
            "value": "malicious-c2.example",
            "match_type": "substring",
            "severity": "CRITICAL",
            "source": "local-example",
            "description": "Example C2 domain (sample indicator)",
            "created": "2026-01-01T00:00:00Z",
        },
        {
            "id": "TI-0003",
            "type": "hash",
            "value": "e3b0c44298fc1c149afbf4c8996fb924",
            "match_type": "exact",
            "severity": "MEDIUM",
            "source": "local-example",
            "description": "Example file hash (sample indicator)",
            "created": "2026-01-01T00:00:00Z",
        },
    ]
    with open(output_path, "w", encoding="utf-8") as fh:
        for ind in sample:
            fh.write(json.dumps(ind, separators=(",", ":")) + "\n")
    return {"created": True, "path": str(output_path), "indicators": len(sample)}


def _read_events(path: Path = None) -> list[dict[str, Any]]:
    event_path = path or (PROJECT_ROOT / "monitoring" / "alerts" / "alert-log.jsonl")
    events: list[dict[str, Any]] = []
    if not event_path.exists():
        return events
    try:
        with open(event_path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line.startswith("{"):
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(obj, dict):
                        events.append(obj)
    except OSError:
        pass
    return events


def persist_threat_intel_evidence(
    output_path: Path = MATCH_LOG,
    indicators_file: Path = DEFAULT_INDICATORS_FILE,
) -> dict[str, Any]:
    """Persist genuine indicator matches to an allow-listed evidence file."""
    from monitoring.evidence_store import append_jsonl

    indicators = load_indicators(indicators_file)
    if not indicators:
        return {
            "ok": True, "state": "indicators_unavailable",
            "path": str(output_path), "added": 0,
            "detail": "no trusted indicators available; no matches fabricated",
        }
    events = _read_events()
    matches = match_indicators(events, indicators=indicators)
    for match in matches:
        match["matched_at"] = _utc_now()
    result = append_jsonl(
        output_path, matches,
        key_fields=("indicator_id", "indicator_value", "matched_field",
                    "matched_value", "event_rule", "matched_at"),
        source="threat-intelligence")
    result["source_events"] = len(events)
    result["indicator_count"] = len(indicators)
    return result


def main() -> int:
    import sys
    if "--persist-evidence" in sys.argv:
        print(json.dumps(persist_threat_intel_evidence(), indent=2,
                         sort_keys=True))
        return 0
    result = create_sample_indicators()
    print(f"Threat indicators: {result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())