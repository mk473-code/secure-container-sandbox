"""Tests for the composite risk score and trend engine (stage 27)."""

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from monitoring import risk_score as r

NOW = datetime(2026, 11, 17, 12, 0, 0, tzinfo=timezone.utc)


class CompositeRiskTestCase(unittest.TestCase):
    def test_full_weight_event(self):
        out = r.composite_risk(
            {
                "severity": "CRITICAL",
                "threat_intel_hits": 2,
                "provenance": "real",
                "posture_failures": 1,
                "lifecycle_state": "triaged",
            }
        )
        self.assertEqual(out["score"], 88)
        self.assertEqual(out["breakdown"]["severity"], 35)
        self.assertEqual(out["breakdown"]["threat_intel"], 30)

    def test_empty_event_scores_only_unknown_provenance(self):
        # absent provenance fails closed to "unknown" (5 pts), never to 0-as-real
        out = r.composite_risk({})
        self.assertEqual(out["score"], r.PROVENANCE_POINTS["unknown"])

    def test_unknown_severity_contributes_nothing(self):
        out = r.composite_risk({"severity": "weird", "provenance": "synthetic"})
        self.assertEqual(out["score"], 0)

    def test_unlabeled_provenance_is_unknown_not_real(self):
        out = r.composite_risk({"provenance": "totally-legit"})
        self.assertEqual(out["breakdown"]["provenance_label"], "unknown")
        self.assertEqual(out["breakdown"]["provenance"], r.PROVENANCE_POINTS["unknown"])

    def test_synthetic_is_down_scaled(self):
        real = r.composite_risk({"severity": "CRITICAL", "provenance": "real"})
        syn = r.composite_risk({"severity": "CRITICAL", "provenance": "synthetic"})
        self.assertLess(syn["score"], real["score"])
        self.assertTrue(syn["breakdown"]["synthetic_scaled"])
        self.assertEqual(syn["score"], int(round(35 * r.SYNTHETIC_SCALE)))

    def test_score_capped_at_100(self):
        out = r.composite_risk(
            {
                "severity": "EMERGENCY",
                "threat_intel_hits": 99,
                "provenance": "real",
                "posture_failures": 99,
                "lifecycle_state": "reopened",
            }
        )
        self.assertEqual(out["score"], 100)

    def test_threat_intel_hits_capped(self):
        one = r.composite_risk({"threat_intel_hits": 1})
        many = r.composite_risk({"threat_intel_hits": 10})
        self.assertEqual(many["breakdown"]["threat_intel"], 3 * r.THREAT_INTEL_POINTS_PER_HIT)
        self.assertEqual(one["breakdown"]["threat_intel"], r.THREAT_INTEL_POINTS_PER_HIT)

    def test_closed_lifecycle_adds_nothing(self):
        out = r.composite_risk({"lifecycle_state": "closed"})
        self.assertEqual(out["breakdown"]["lifecycle"], 0)


class TrendTestCase(unittest.TestCase):
    def _ev(self, hours_ago, score):
        return {"ts": (NOW - timedelta(hours=hours_ago)).isoformat(), "score": score}

    def test_rising(self):
        events = [self._ev(1, 80), self._ev(30, 20)]
        out = r.trend(events, now=NOW)
        self.assertEqual(out["direction"], "rising")
        self.assertEqual(out["current_mean"], 80.0)
        self.assertEqual(out["previous_mean"], 20.0)

    def test_falling(self):
        events = [self._ev(1, 10), self._ev(30, 90)]
        self.assertEqual(r.trend(events, now=NOW)["direction"], "falling")

    def test_stable_within_margin(self):
        events = [self._ev(1, 52), self._ev(30, 50)]
        self.assertEqual(r.trend(events, now=NOW)["direction"], "stable")

    def test_insufficient_history(self):
        events = [self._ev(1, 70)]
        out = r.trend(events, now=NOW)
        self.assertEqual(out["direction"], "insufficient_history")
        self.assertIsNone(out["delta"])

    def test_no_recent_events(self):
        events = [self._ev(200, 70)]
        self.assertEqual(r.trend(events, now=NOW)["direction"], "no_recent_events")

    def test_empty(self):
        out = r.trend([], now=NOW)
        self.assertEqual(out["direction"], "no_recent_events")
        self.assertEqual(out["count_current"], 0)

    def test_malformed_rows_skipped(self):
        events = [
            {"ts": "not a date", "score": 50},
            {"ts": (NOW - timedelta(hours=1)).isoformat(), "score": "high"},
            self._ev(2, 60),
        ]
        out = r.trend(events, now=NOW)
        self.assertEqual(out["count_current"], 1)
        self.assertEqual(out["current_mean"], 60.0)

    def test_naive_datetime_treated_utc(self):
        events = [{"ts": NOW - timedelta(hours=2), "score": 40}]
        out = r.trend(events, now=NOW)
        self.assertEqual(out["count_current"], 1)


class ScoreEventsAndCliTestCase(unittest.TestCase):
    def test_score_events_links_ids(self):
        events = [
            {"id": "e1", "severity": "ERROR", "provenance": "real",
             "ts": NOW.isoformat()},
            {"id": "e2", "severity": "DEBUG"},
        ]
        scored, detailed = r.score_events(events)
        self.assertEqual(len(scored), 1)  # e2 has no timestamp
        self.assertEqual([d["id"] for d in detailed], ["e1", "e2"])
        self.assertEqual(detailed[0]["score"], 38)

    def test_cli_outputs_trend(self):
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "events.jsonl"
            rows = [
                {"id": "a", "severity": "CRITICAL", "provenance": "real",
                 "ts": NOW.isoformat()},
                {"id": "b", "severity": "INFO", "provenance": "synthetic",
                 "ts": (NOW - timedelta(hours=30)).isoformat()},
            ]
            path.write_text("\n".join(json.dumps(x) for x in rows), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-m", "monitoring.risk_score", str(path)],
                capture_output=True, text=True,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertIn("trend", payload)
        self.assertEqual(len(payload["events"]), 2)


if __name__ == "__main__":
    unittest.main()
