"""Investigation centre (spec 4B/4C/4D).

Builds incident case files from the chained incident log and the alert
log: ordered timelines, MITRE ATT&CK enrichment (from the detector's
mapping), evidence references, and exports to JSON, CSV and PDF.

The PDF export is a real, self-contained PDF written with a minimal
pure-Python generator (standard Helvetica, no external dependencies).
Layout is deliberately simple; content is complete.
"""

from __future__ import annotations

import argparse
import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from detector import MITRE_ATTACK_MAP  # noqa: E402
from audit import verify_chain  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INCIDENT_LOG = PROJECT_ROOT / "monitoring" / "incidents" / "incident-log.jsonl"
DEFAULT_ALERT_LOG = PROJECT_ROOT / "monitoring" / "alerts" / "alert-log.jsonl"
DEFAULT_OUT_DIR = PROJECT_ROOT / "security" / "reports" / "investigation"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    path = Path(path)
    if not path.exists():
        return records
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(rec, dict):
                records.append(rec)
    return records


def mitre_for(rule: str | None) -> dict[str, Any] | None:
    """MITRE ATT&CK mapping for a sandbox rule, or None if unmapped."""
    if not rule:
        return None
    mapping = MITRE_ATTACK_MAP.get(rule)
    if mapping is None:
        return None
    return {"tactic": mapping["tactic"], "technique": mapping["technique"],
            "description": mapping["description"]}


def build_timeline(incident: dict[str, Any],
                   alerts: list[dict[str, Any]] | None = None
                   ) -> list[dict[str, Any]]:
    """Ordered timeline for one incident: alert -> response steps -> result."""
    events: list[dict[str, Any]] = []
    alerts = alerts or []
    fingerprint = incident.get("fingerprint")

    for alert in alerts:
        if fingerprint and alert.get("fingerprint") != fingerprint:
            continue
        events.append({
            "time": alert.get("time"),
            "kind": "alert",
            "detail": f"{alert.get('severity', '?')} {alert.get('rule', '?')}: "
                      f"{(alert.get('output') or '')[:120]}",
        })

    for step in incident.get("steps", []):
        events.append({
            "time": step.get("time"),
            "kind": "response_step",
            "detail": f"{step.get('step')}: {step.get('status')}"
                      + (f" ({step.get('detail')})" if step.get("detail")
                         else ""),
        })

    # The incident record's own time is when the response STARTED; the
    # result is reached after the final recorded step.
    steps = incident.get("steps", [])
    result_time = (steps[-1].get("time") if steps else None) \
        or incident.get("time")
    events.append({
        "time": result_time,
        "kind": "result",
        "detail": f"incident result: {incident.get('result')}",
    })

    def _key(ev: dict[str, Any]) -> str:
        return str(ev.get("time") or "")

    events.sort(key=_key)
    return events


def build_case(incident: dict[str, Any],
               alerts: list[dict[str, Any]] | None = None,
               incident_log: Path | None = None) -> dict[str, Any]:
    """One investigation case file for one incident."""
    case = {
        "incident_time": incident.get("time"),
        "rule": incident.get("event_rule"),
        "severity": incident.get("severity"),
        "fingerprint": incident.get("fingerprint"),
        "result": incident.get("result"),
        "response_action": incident.get("response_action"),
        "dry_run": incident.get("dry_run"),
        "mitre": mitre_for(incident.get("event_rule")),
        "timeline": build_timeline(incident, alerts),
        "evidence": {
            "incident_record_hash": incident.get("record_hash"),
            "incident_log": str(incident_log) if incident_log else None,
        },
    }
    return case


def build_report(incidents: list[dict[str, Any]],
                 alerts: list[dict[str, Any]] | None = None,
                 incident_log: Path | None = None) -> dict[str, Any]:
    """Full investigation report over the incident log."""
    alerts = alerts or []
    cases = [build_case(i, alerts, incident_log) for i in incidents]

    by_severity: dict[str, int] = {}
    by_result: dict[str, int] = {}
    tactics: dict[str, int] = {}
    for case in cases:
        sev = str(case.get("severity") or "unknown")
        by_severity[sev] = by_severity.get(sev, 0) + 1
        res = str(case.get("result") or "unknown")
        by_result[res] = by_result.get(res, 0) + 1
        if case.get("mitre"):
            tactic = case["mitre"]["tactic"]
            tactics[tactic] = tactics.get(tactic, 0) + 1

    chain = verify_chain(incident_log) if incident_log else None

    return {
        "generated": _utc_now(),
        "incident_count": len(cases),
        "alert_count": len(alerts),
        "by_severity": by_severity,
        "by_result": by_result,
        "mitre_tactics": tactics,
        "audit_chain": chain,
        "cases": cases,
    }


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------
def export_json(report: dict[str, Any], path: Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")


CSV_FIELDS = ["incident_time", "rule", "severity", "result",
              "response_action", "dry_run", "mitre_tactic",
              "mitre_technique", "fingerprint", "record_hash"]


def export_csv(report: dict[str, Any], path: Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for case in report["cases"]:
            writer.writerow({
                "incident_time": case.get("incident_time"),
                "rule": case.get("rule"),
                "severity": case.get("severity"),
                "result": case.get("result"),
                "response_action": case.get("response_action"),
                "dry_run": case.get("dry_run"),
                "mitre_tactic": (case.get("mitre") or {}).get("tactic"),
                "mitre_technique": (case.get("mitre") or {}).get("technique"),
                "fingerprint": case.get("fingerprint"),
                "record_hash": (case.get("evidence") or {})
                               .get("incident_record_hash"),
            })


def report_lines(report: dict[str, Any]) -> list[str]:
    """Plain-text rendering used by the PDF export."""
    lines = [
        "Secure Container Sandbox - Investigation Report",
        f"Generated: {report['generated']}",
        "",
        f"Incidents: {report['incident_count']}   "
        f"Alerts: {report['alert_count']}",
        "By severity: " + (", ".join(
            f"{k}={v}" for k, v in sorted(
                report["by_severity"].items())) or "none"),
        "By result: " + (", ".join(
            f"{k}={v}" for k, v in sorted(
                report["by_result"].items())) or "none"),
    ]
    chain = report.get("audit_chain")
    if chain:
        lines.append(f"Audit chain: {'INTACT' if chain['ok'] else 'BROKEN'}"
                     f" - {chain['detail']}")
    for case in report["cases"]:
        lines += [
            "",
            f"=== {case.get('rule') or 'unknown'} "
            f"[{case.get('severity')}] -> {case.get('result')}",
            f"    time: {case.get('incident_time')}   "
            f"fingerprint: {case.get('fingerprint')}",
        ]
        if case.get("mitre"):
            lines.append(f"    MITRE: {case['mitre']['tactic']} / "
                         f"{case['mitre']['technique']}")
        for ev in case["timeline"]:
            lines.append(f"    {ev.get('time') or '-':32s} "
                         f"{ev.get('kind'):14s} {ev.get('detail')}")
    return lines


def _pdf_escape(text: str) -> str:
    return text.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")


def write_simple_pdf(lines: list[str], path: Path,
                     title: str = "Investigation Report") -> None:
    """Write a real, minimal multi-page PDF (Helvetica, A4, no deps)."""
    margin, font_size, leading = 50, 10, 14
    page_w, page_h = 595, 842
    lines_per_page = (page_h - 2 * margin) // leading

    pages = [lines[i:i + lines_per_page]
             for i in range(0, max(1, len(lines)), lines_per_page)]
    if not pages:
        pages = [[""]]

    objects: list[bytes] = []

    def add(body: str | bytes) -> int:
        objects.append(body.encode("latin-1", "replace")
                       if isinstance(body, str) else body)
        return len(objects)  # 1-based object id

    catalog_id = add("<< /Type /Catalog /Pages 2 0 R >>")
    pages_placeholder_id = add(b"")  # filled later
    font_id = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

    page_ids = []
    for page_lines in pages:
        stream_lines = ["BT", f"/F1 {font_size} Tf",
                        f"{margin} {page_h - margin} Td",
                        f"{leading} TL"]
        for line in page_lines:
            # Strip characters WinAnsi cannot encode.
            safe = line.encode("latin-1", "replace").decode("latin-1")
            stream_lines.append(f"({_pdf_escape(safe)}) Tj")
            stream_lines.append("T*")
        stream_lines.append("ET")
        stream = "\n".join(stream_lines).encode("latin-1")
        content_id = add(b"<< /Length " + str(len(stream)).encode()
                         + b" >>\nstream\n" + stream + b"\nendstream")
        page_id = add(f"<< /Type /Page /Parent {pages_placeholder_id} 0 R "
                      f"/MediaBox [0 0 {page_w} {page_h}] "
                      f"/Resources << /Font << /F1 {font_id} 0 R >> >> "
                      f"/Contents {content_id} 0 R >>")
        page_ids.append(page_id)

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[pages_placeholder_id - 1] = (
        f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>"
        .encode("latin-1"))

    # Serialize with a correct xref table.
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    out = bytearray()
    out += f"%PDF-1.4\n% {title}\n".encode("latin-1", "replace")
    offsets = [0]
    for i, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref_start = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for off in offsets[1:]:
        out += f"{off:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(objects) + 1} "
            f"/Root {catalog_id} 0 R >>\n"
            f"startxref\n{xref_start}\n%%EOF\n").encode()
    path.write_bytes(bytes(out))


def export_pdf(report: dict[str, Any], path: Path) -> None:
    write_simple_pdf(report_lines(report), path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build the investigation centre report from the "
                    "incident and alert logs.")
    parser.add_argument("--incident-log", type=Path,
                        default=DEFAULT_INCIDENT_LOG)
    parser.add_argument("--alert-log", type=Path, default=DEFAULT_ALERT_LOG)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args(argv)

    incidents = load_jsonl(args.incident_log)
    alerts = load_jsonl(args.alert_log)
    report = build_report(incidents, alerts, args.incident_log)

    export_json(report, args.out_dir / "investigation-report.json")
    export_csv(report, args.out_dir / "investigation-report.csv")
    export_pdf(report, args.out_dir / "investigation-report.pdf")

    print(f"Investigation report: {report['incident_count']} incidents, "
          f"{report['alert_count']} alerts")
    if report.get("audit_chain"):
        chain = report["audit_chain"]
        print(f"Audit chain: {'INTACT' if chain['ok'] else 'BROKEN'} "
              f"- {chain['detail']}")
    print(f"Output: {args.out_dir}/investigation-report.{{json,csv,pdf}}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
