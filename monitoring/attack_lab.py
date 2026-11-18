"""Attack lab + measurement harness (spec: evaluation evidence).

Drives the REAL detector and response engine with synthetic Falco events
in dry-run mode and measures what actually happened. Nothing here fakes a
live cluster: every response is dry-run planned, and the report says so.
Live cluster timings are produced only during the owner's laptop run,
using the same scenarios (see docs/phase2/).

Scenarios:
    1. single_critical      one shell-spawn event -> one planned response
    2. duplicate_burst      the same event 5 times -> 1 planned, 4 deduped
    3. stale_event          old timestamp -> recorded, response skipped
    4. out_of_scope         other namespace -> recorded, never touched
    5. warning_observe      WARNING rule -> observed only, no action
    6. unknown_rule         non-sandbox rule -> ignored by the detector

Outputs a JSON report with per-scenario outcomes and measured decision
latencies (classify + response planning, milliseconds), plus counts that
must hold for the system to be called working.
"""

from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
_MONITORING = Path(__file__).resolve().parent
if str(_MONITORING) not in sys.path:
    sys.path.insert(0, str(_MONITORING))

import audit  # noqa: E402
import detector  # noqa: E402
import response  # noqa: E402

DEFAULT_REPORT = PROJECT_ROOT / "monitoring" / "reports" / "attack-lab-report.json"
# Lab alert/incident logs default to an isolated directory, NEVER the
# live store: the rehearsal must not contaminate the acceptance trail.
DEFAULT_LAB_DIR = PROJECT_ROOT / "monitoring" / "lab"

NAMESPACE = "secure-container-sandbox"
DEPLOYMENT = "secure-container-sandbox"


def _falco_event(rule: str, output: str, *, namespace: str = NAMESPACE,
                 pod: str = "secure-container-sandbox-abc12",
                 event_time: str | None = None,
                 priority: str = "CRITICAL") -> dict:
    """Build a Falco-shaped event the real detector must parse."""
    return {
        "rule": rule,
        "priority": priority,
        "output": output,
        "time": event_time or datetime.now(timezone.utc).isoformat(),
        "output_fields": {
            "k8s.ns.name": namespace,
            "k8s.pod.name": pod,
            "container.name": "sandbox-app",
            "container.image.repository": "secure-container-sandbox",
        },
        "tags": ["sandbox"],
    }


ORIGIN = "attack_lab_synthetic"


def _detect(event: dict) -> tuple[dict | None, float]:
    """Run the real detector on one event; return (alert, ms).

    Every alert this lab produces is stamped with provenance so the log,
    the API and the dashboard can never mistake test traffic for a live
    Falco feed.
    """
    start = time.perf_counter()
    parsed = detector.parse_falco_event(json.dumps(event))
    alert = detector.classify_event(parsed) if parsed else None
    if alert is not None:
        alert["origin"] = ORIGIN
    return alert, (time.perf_counter() - start) * 1000.0


def _respond(alert: dict, incident_log: Path) -> tuple[dict, float]:
    """Run the real response engine in dry-run; return (incident, ms)."""
    start = time.perf_counter()
    _code, incident = response.execute_response(alert, dry_run=True,
                                                incident_log=incident_log)
    return incident, (time.perf_counter() - start) * 1000.0


def run_lab(incident_log: Path, alert_log: Path,
            report_path: Path = DEFAULT_REPORT, *, force: bool = False) -> dict:
    """Execute all scenarios against fresh logs; return the report dict.

    Existing log files are never removed silently: if either target exists
    and force is not set, FileExistsError is raised instead of destroying
    what may be the live alert/incident store.
    """
    incident_log = Path(incident_log)
    alert_log = Path(alert_log)
    report_path = Path(report_path)
    for p in (incident_log, alert_log):
        p.parent.mkdir(parents=True, exist_ok=True)
    existing = [p for p in (incident_log, alert_log) if p.exists()]
    if existing and not force:
        names = ", ".join(str(p) for p in existing)
        raise FileExistsError(
            f"[attack-lab] refusing to overwrite existing log(s): {names}. "
            f"Choose other paths or pass --force to replace them.")
    for p in existing:
        p.unlink()

    scenarios = []
    seen = {}  # detector dedupe map carried across the burst

    def record(name: str, expected: str, incident: dict | None,
               detect_ms: float, respond_ms: float, actual: str):
        scenarios.append({
            "scenario": name,
            "expected": expected,
            "actual": actual,
            "passed": expected == actual,
            "detect_ms": round(detect_ms, 3),
            "respond_ms": round(respond_ms, 3),
            "incident_result": (incident or {}).get("result"),
        })

    # 1. Single CRITICAL attack
    alert, ms = _detect(_falco_event(
        "Sandbox Shell Spawned",
        "Shell spawned inside sandbox container (user=appuser proc=sh)"))
    detector.write_alert(alert, alert_log)
    incident, rms = _respond(alert, incident_log)
    record("single_critical", "dry_run_planned", incident, ms, rms,
           incident["result"])

    # 2. Duplicate burst: identical event 5 times in the dedupe window
    burst_results = []
    dms = rms = 0.0
    for _ in range(5):
        alert, ms = _detect(_falco_event(
            "Sandbox Sensitive File Access",
            "Sensitive file read (path=/etc/shadow user=appuser)"))
        detector.write_alert(alert, alert_log, seen=seen)
        incident, x = _respond(alert, incident_log)
        burst_results.append(incident["result"])
        dms += ms
        rms += x
    planned = burst_results.count("dry_run_planned")
    deduped = burst_results.count("skipped_duplicate")
    record("duplicate_burst", "1 planned + 4 deduped", None, dms, rms,
           f"{planned} planned + {deduped} deduped")

    # 3. Stale event: 1 hour old, must never trigger a response
    old = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    alert, ms = _detect(_falco_event(
        "Sandbox Network Connection Attempt",
        "Outbound connection (dest=203.0.113.9)", event_time=old))
    detector.write_alert(alert, alert_log)
    incident, rms = _respond(alert, incident_log)
    record("stale_event", "skipped_stale", incident, ms, rms,
           incident["result"])

    # 4. Out of scope: same attack, different namespace
    alert, ms = _detect(_falco_event(
        "Sandbox Shell Spawned",
        "Shell spawned (user=root proc=bash)",
        namespace="other-namespace", pod="other-pod-1"))
    detector.write_alert(alert, alert_log)
    incident, rms = _respond(alert, incident_log)
    record("out_of_scope", "skipped_out_of_scope", incident, ms, rms,
           incident["result"])

    # 5. WARNING severity: observe only
    alert, ms = _detect(_falco_event(
        "Sandbox Package Manager Execution",
        "Package manager ran (proc=apk)", priority="WARNING"))
    detector.write_alert(alert, alert_log)
    incident, rms = _respond(alert, incident_log)
    record("warning_observe", "observed_only", incident, ms, rms,
           incident["result"])

    # 6. Unknown rule: the detector ignores it entirely
    alert, ms = _detect({
        "rule": "Some Unrelated Falco Rule", "priority": "NOTICE",
        "output": "unrelated", "time": datetime.now(timezone.utc).isoformat(),
    })
    record("unknown_rule", "ignored", None, ms, 0.0,
           "ignored" if alert is None else "alerted")

    chain = audit.verify_chain(incident_log)
    incidents = audit.read_chain(incident_log)
    passed = sum(1 for s in scenarios if s["passed"])
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "evidence_class": "offline_integration_test",
        "mode": "dry-run on synthetic Falco events (no cluster touched)",
        "live_cluster_note": (
            "Decision logic and pipeline wiring are measured here; live "
            "kubectl timings are collected on the owner's Kind cluster "
            "with the same scenarios during final acceptance."),
        "scenarios": scenarios,
        "scenarios_passed": passed,
        "scenarios_total": len(scenarios),
        "incidents_written": len(incidents),
        "incident_chain_ok": chain["ok"],
        "incident_chain_detail": chain["detail"],
        "max_detect_ms": max(s["detect_ms"] for s in scenarios),
        "max_respond_ms": max(s["respond_ms"] for s in scenarios),
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n",
                           encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--incident-log", type=Path,
                        default=DEFAULT_LAB_DIR / "incident-log.jsonl",
                        help="Lab incident log (default: isolated "
                             "monitoring/lab/, never the live store).")
    parser.add_argument("--alert-log", type=Path,
                        default=DEFAULT_LAB_DIR / "alert-log.jsonl",
                        help="Lab alert log (default: isolated "
                             "monitoring/lab/, never the live store).")
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--force", action="store_true",
                        help="Replace existing lab logs (needed only when "
                             "re-running into the same paths).")
    args = parser.parse_args(argv)
    try:
        report = run_lab(args.incident_log, args.alert_log, args.report,
                         force=args.force)
    except FileExistsError as exc:
        print(exc, file=sys.stderr)
        return 2
    print(f"[attack-lab] {report['scenarios_passed']}/"
          f"{report['scenarios_total']} scenarios passed; chain "
          f"{'intact' if report['incident_chain_ok'] else 'BROKEN'}; "
          f"report: {args.report}")
    return 0 if report["scenarios_passed"] == report["scenarios_total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

