"""Threat-intel indicator matching for recorded alerts (Layer 8 support).

Honest scope: this module matches indicators that the OPERATOR supplies
in a local file against the alerts already in the alert log. It ships
with no feeds, downloads nothing, invents no intelligence. An indicator
file is a JSON list such as:

    [
      {"type": "ip", "value": "203.0.113.10", "source": "internal IR",
       "severity": "CRITICAL"},
      {"type": "domain", "value": "evil.example", "source": "isac"},
      {"type": "image", "value": "crypto-miner:latest"},
      {"type": "path", "value": "/etc/shadow"}
    ]

Matching is exact/field-scoped where the alert carries a structured
field (image, namespace, container) and substring over the alert output
otherwise (ip/domain/path/process). Every match record carries the
indicator's source and the alert's provenance (origin), so a match
against test data is never presented as real-world corroboration.

CLI:
    python -m monitoring.threat_intel --indicators indicators.json \
        [--alert-log monitoring/alerts/alert-log.jsonl] \
        [--out monitoring/threatintel/matches.jsonl]
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

DEFAULT_ALERT_LOG = (Path(__file__).resolve().parent / "alerts"
                     / "alert-log.jsonl")
DEFAULT_MATCH_LOG = (Path(__file__).resolve().parent / "threatintel"
                     / "matches.jsonl")

VALID_TYPES = {"ip", "domain", "image", "path", "process", "namespace"}


def load_indicators(path) -> list[dict]:
    """Load and validate the operator-supplied indicator file.

    Every entry needs a known type and a non-empty value; invalid
    entries fail loudly (an intel file that half-loads is worse than
    none). Returns normalized indicator dicts.
    """
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("indicator file must be a JSON list")
    indicators = []
    for i, raw in enumerate(data):
        if not isinstance(raw, dict):
            raise ValueError(f"indicator #{i} is not an object")
        itype = str(raw.get("type", "")).lower()
        value = str(raw.get("value", "")).strip()
        if itype not in VALID_TYPES:
            raise ValueError(
                f"indicator #{i}: unknown type {itype!r} "
                f"(valid: {sorted(VALID_TYPES)})")
        if not value:
            raise ValueError(f"indicator #{i}: empty value")
        if itype == "ip":
            ipaddress.ip_address(value)  # fails loudly on junk
        indicators.append({
            "type": itype,
            "value": value,
            "source": raw.get("source") or "operator file",
            "severity": raw.get("severity"),
            "note": raw.get("note"),
        })
    return indicators


def _match_indicator(alert: dict, ind: dict) -> str | None:
    """Return the matched alert field name, or None."""
    itype, value = ind["type"], ind["value"]
    if itype == "image":
        if alert.get("image") and value in str(alert["image"]):
            return "image"
        return None
    if itype == "namespace":
        return "namespace" if alert.get("namespace") == value else None
    if itype == "process":
        return "container" if alert.get("container") == value else None
    # ip / domain / path: substring over the alert output.
    if value and value in str(alert.get("output") or ""):
        return "output"
    return None


def match_alerts(alerts: list[dict], indicators: list[dict]) -> list[dict]:
    """Match every indicator against every alert; one record per hit."""
    now = datetime.now(timezone.utc).isoformat()
    matches = []
    for alert in alerts:
        for ind in indicators:
            field = _match_indicator(alert, ind)
            if field is None:
                continue
            matches.append({
                "matched_at": now,
                "indicator_type": ind["type"],
                "indicator_value": ind["value"],
                "indicator_source": ind["source"],
                "indicator_severity": ind.get("severity"),
                "alert_rule": alert.get("rule"),
                "alert_time": alert.get("time"),
                "alert_severity": alert.get("severity"),
                "alert_fingerprint": alert.get("fingerprint"),
                "alert_origin": alert.get("origin") or "unknown",
                "matched_field": field,
            })
    return matches


def summarize(matches: list[dict]) -> dict:
    """Aggregate counts for the dashboard/API."""
    by_type: dict[str, int] = {}
    by_origin: dict[str, int] = {}
    for m in matches:
        by_type[m["indicator_type"]] = by_type.get(m["indicator_type"], 0) + 1
        by_origin[m["alert_origin"]] = by_origin.get(m["alert_origin"], 0) + 1
    return {
        "matches": len(matches),
        "by_indicator_type": by_type,
        "by_alert_origin": by_origin,
    }


def load_alerts(alert_log) -> list[dict]:
    path = Path(alert_log)
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out


def write_matches(matches: list[dict], out_path) -> None:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("a", encoding="utf-8") as fh:
        for m in matches:
            fh.write(json.dumps(m) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Match operator-supplied threat-intel indicators "
                    "against recorded alerts.")
    parser.add_argument("--indicators", type=Path, required=True,
                        help="JSON list of indicators (see module docs).")
    parser.add_argument("--alert-log", type=Path, default=DEFAULT_ALERT_LOG)
    parser.add_argument("--out", type=Path, default=DEFAULT_MATCH_LOG,
                        help="JSONL file the matches are appended to.")
    args = parser.parse_args(argv)

    indicators = load_indicators(args.indicators)
    alerts = load_alerts(args.alert_log)
    matches = match_alerts(alerts, indicators)
    write_matches(matches, args.out)
    summary = summarize(matches)
    print(json.dumps({"indicators": len(indicators), "alerts": len(alerts),
                      **summary}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
