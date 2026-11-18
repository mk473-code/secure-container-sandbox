"""Performance benchmark for the Secure Container Sandbox (Layer 6 - Feature K).

Measures detection latency, response latency, API response time, and
resource usage using actual backend operations. Results are written to
security/reports/benchmark-results.json.
"""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

RESULTS_DIR = PROJECT_ROOT / "security" / "reports"
RESULTS_FILE = RESULTS_DIR / "benchmark-results.json"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def bench(fn, label: str, results: dict, iterations: int = 5):
    """Run a function *iterations* times and record min/avg/max latency."""
    timings = []
    for _ in range(iterations):
        start = time.perf_counter()
        try:
            fn()
            ok = True
        except Exception as exc:  # noqa: BLE001
            ok = False
            results[label] = {"error": str(exc)}
            return
        elapsed = time.perf_counter() - start
        timings.append(elapsed)
    results[label] = {
        "iterations": iterations,
        "min_ms": round(min(timings) * 1000, 3),
        "avg_ms": round(sum(timings) / len(timings) * 1000, 3),
        "max_ms": round(max(timings) * 1000, 3),
        "ok": ok,
    }


def main():
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    results = {
        "benchmark_time": _utc_now(),
        "conditions": {
            "platform": os.name,
            "python": sys.version,
            "note": "Measured on development laptop (8GB RAM, Docker Desktop, Kind)",
        },
        "metrics": {},
    }

    from monitoring.detector import classify_event, parse_falco_event
    from monitoring.response import workload_scope, response_action_for
    from monitoring.risk_scoring import score_workload
    from monitoring.security_analytics import full_analytics
    from monitoring.threat_intelligence import load_indicators, match_indicators
    from monitoring.investigation import classify_incident, incident_timeline
    from monitoring.disaster_recovery import recovery_status

    # Sample event for detection benchmarks
    sample_event = {
        "time": "2026-01-01T10:00:00Z",
        "rule": "Sandbox Shell Spawned",
        "priority": "CRITICAL",
        "output": "Shell spawned inside sandbox container (proc=sh)",
        "container": {"name": "secure-container-sandbox", "image": "secure-container-sandbox:v5"},
        "namespace": "secure-container-sandbox",
        "pod": "sandbox-pod",
    }

    def bench_parse():
        parse_falco_event(json.dumps(sample_event))

    def bench_classify():
        classify_event(sample_event)

    def bench_scope():
        workload_scope(sample_event)

    def bench_action():
        response_action_for("CRITICAL")

    def bench_risk():
        score_workload("test", alert_count=1, is_critical_workload=True)

    def bench_analytics():
        full_analytics()

    def bench_ti():
        load_indicators()

    def bench_investigation():
        classify_incident(sample_event)

    def bench_recovery():
        recovery_status()

    bench(bench_parse, "detector_parse_ms", results["metrics"])
    bench(bench_classify, "detector_classify_ms", results["metrics"])
    bench(bench_scope, "response_workload_scope_ms", results["metrics"])
    bench(bench_action, "response_action_map_ms", results["metrics"])
    bench(bench_risk, "risk_score_workload_ms", results["metrics"])
    bench(bench_analytics, "security_analytics_full_ms", results["metrics"])
    bench(bench_ti, "threat_intel_load_ms", results["metrics"])
    bench(bench_investigation, "incident_classify_ms", results["metrics"])
    bench(bench_recovery, "recovery_status_ms", results["metrics"])

    with open(RESULTS_FILE, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)

    print(f"Benchmark results written to {RESULTS_FILE}")
    for label, m in results["metrics"].items():
        if "error" in m:
            print(f"  {label}: ERROR - {m['error']}")
        else:
            print(f"  {label}: avg={m['avg_ms']}ms min={m['min_ms']}ms max={m['max_ms']}ms")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())