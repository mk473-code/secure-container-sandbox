"""Composite risk scoring and trend engine (Phase 2, stage 27).

Combines the signals the platform already produces into one explainable
0-100 score per event, then aggregates scores over time windows into a
trend (rising / falling / stable). The score is deterministic arithmetic
over named inputs with documented weights - every contribution is
returned in the breakdown so a score can always be explained on the
dashboard and in the report. No ML, no hidden state.

Inputs (all optional, absent = contributes 0):
- severity: falco-style priority string (EMERGENCY..DEBUG)
- threat_intel_hits: number of threat-intel matches for the event's IOCs
- provenance: one of "real", "synthetic", "unknown"
- posture_failures: count of failing k8s posture checks at scoring time
- lifecycle_state: investigation state of the associated case, if any

Design rule (fail-closed provenance): an "unknown" provenance is scored
as suspicious weight, never promoted to "real"; "synthetic" data is
down-weighted so test fixtures cannot drive the trend.
"""

from collections import defaultdict
from datetime import datetime, timedelta, timezone

SEVERITY_POINTS = {
    "EMERGENCY": 40,
    "ALERT": 38,
    "CRITICAL": 35,
    "ERROR": 28,
    "WARNING": 20,
    "NOTICE": 10,
    "INFO": 5,
    "DEBUG": 1,
}

THREAT_INTEL_POINTS_PER_HIT = 15
POSTURE_POINTS_PER_FAILURE = 8
PROVENANCE_POINTS = {"real": 10, "unknown": 5, "synthetic": 0}
LIFECYCLE_OPEN_BONUS = {"new": 5, "triaged": 5, "contained": 2, "reopened": 8}

# A synthetic event's total score is scaled down so drills cannot move
# the operational trend as if they were real attacks.
SYNTHETIC_SCALE = 0.2

SCORE_CAP = 100

# Trend: compare the mean score of the most recent window against the
# window before it. A relative delta beyond this margin is a move.
TREND_MARGIN = 0.10


def composite_risk(event):
    """Score one event. Returns {"score": int, "breakdown": {...}}.

    *event* is a plain dict; every key is optional.
    """
    severity = str(event.get("severity", "")).upper()
    sev_pts = SEVERITY_POINTS.get(severity, 0)

    ti_hits = int(event.get("threat_intel_hits", 0) or 0)
    ti_pts = min(ti_hits, 3) * THREAT_INTEL_POINTS_PER_HIT

    prov = str(event.get("provenance", "unknown")).lower()
    if prov not in PROVENANCE_POINTS:
        prov = "unknown"  # fail-closed: unlabeled provenance is unknown
    prov_pts = PROVENANCE_POINTS[prov]

    posture = int(event.get("posture_failures", 0) or 0)
    posture_pts = min(posture, 5) * POSTURE_POINTS_PER_FAILURE

    state = str(event.get("lifecycle_state", "") or "").lower()
    life_pts = LIFECYCLE_OPEN_BONUS.get(state, 0)

    raw = sev_pts + ti_pts + prov_pts + posture_pts + life_pts
    score = min(raw, SCORE_CAP)
    if prov == "synthetic":
        score = int(round(score * SYNTHETIC_SCALE))

    return {
        "score": score,
        "breakdown": {
            "severity": sev_pts,
            "threat_intel": ti_pts,
            "provenance": prov_pts,
            "posture": posture_pts,
            "lifecycle": life_pts,
            "provenance_label": prov,
            "synthetic_scaled": prov == "synthetic",
        },
    }


def _parse_ts(value):
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).replace("Z", "+00:00")
    dt = datetime.fromisoformat(text)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def trend(scored_events, window=None, now=None):
    """Aggregate scored events into a trend.

    *scored_events*: iterable of {"ts": iso-string|datetime, "score": int}.
    *window*: comparison window (timedelta); default 1 day. The most
    recent window is compared against the window before it.
    Returns {"current_mean", "previous_mean", "delta", "direction",
             "count_current", "count_previous"}.
    """
    window = window or timedelta(days=1)
    now = now or datetime.now(timezone.utc)
    cur_start = now - window
    prev_start = cur_start - window

    cur, prev = [], []
    for item in scored_events:
        try:
            ts = _parse_ts(item["ts"])
        except (KeyError, ValueError, TypeError):
            continue
        score = item.get("score")
        if not isinstance(score, (int, float)):
            continue
        if cur_start <= ts <= now:
            cur.append(score)
        elif prev_start <= ts < cur_start:
            prev.append(score)

    cur_mean = sum(cur) / len(cur) if cur else 0.0
    prev_mean = sum(prev) / len(prev) if prev else 0.0

    if prev and cur:
        delta = (cur_mean - prev_mean) / max(prev_mean, 1.0)
        if delta > TREND_MARGIN:
            direction = "rising"
        elif delta < -TREND_MARGIN:
            direction = "falling"
        else:
            direction = "stable"
    elif cur and not prev:
        delta = None
        direction = "insufficient_history"
    else:
        delta = None
        direction = "no_recent_events"

    return {
        "current_mean": round(cur_mean, 2),
        "previous_mean": round(prev_mean, 2),
        "delta": None if delta is None else round(delta, 3),
        "direction": direction,
        "count_current": len(cur),
        "count_previous": len(prev),
    }


def score_events(events):
    """Score a list of raw events, returning (scored, per_event_results).

    *scored* is ready for trend(); *per_event_results* carries the full
    breakdown alongside each event's id for display.
    """
    scored, detailed = [], []
    for idx, event in enumerate(events):
        result = composite_risk(event)
        ts = event.get("ts") or event.get("timestamp") or event.get("time")
        if ts is not None:
            scored.append({"ts": ts, "score": result["score"]})
        detailed.append(
            {
                "id": event.get("id", idx),
                "score": result["score"],
                "breakdown": result["breakdown"],
            }
        )
    return scored, detailed


def main(argv=None):
    import argparse
    import json
    import sys

    parser = argparse.ArgumentParser(
        description="Score events and print composite risk + trend"
    )
    parser.add_argument("events", help="JSONL file of events to score")
    parser.add_argument("--window-hours", type=float, default=24.0)
    args = parser.parse_args(argv)

    events = []
    with open(args.events, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                events.append(json.loads(line))

    scored, detailed = score_events(events)
    summary = trend(scored, window=timedelta(hours=args.window_hours))
    json.dump(
        {"trend": summary, "events": detailed}, sys.stdout, indent=2, sort_keys=True
    )
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
