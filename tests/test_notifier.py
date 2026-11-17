"""Tests for the notification module: disabled by default, honest delivery."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "monitoring"))

from monitoring import notifier  # noqa: E402


class _Resp:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class NotifierTest(unittest.TestCase):
    def test_absent_config_never_sends(self):
        result = notifier.notify({"event_rule": "R"},
                                 config=notifier.load_config("/nope.json"))
        self.assertEqual(result, {"delivered": False,
                                  "reason": "notifications disabled"})

    def test_non_https_destination_refused(self):
        result = notifier.notify(
            {}, config={"enabled": True,
                        "webhook_url": "http://insecure.example/hook"})
        self.assertFalse(result["delivered"])
        self.assertIn("https", result["reason"])

    def test_delivery_posts_incident_summary(self):
        sent = {}

        def opener(req, timeout=None):
            sent["url"] = req.full_url
            sent["body"] = json.loads(req.data.decode())
            sent["timeout"] = timeout
            return _Resp()

        result = notifier.notify(
            {"event_rule": "Sandbox Shell Spawned", "severity": "CRITICAL",
             "result": "dry_run_planned", "namespace": "ns",
             "origin": "falco"},
            config={"enabled": True,
                    "webhook_url": "https://hooks.example/abc"},
            opener=opener)
        self.assertTrue(result["delivered"])
        self.assertEqual(sent["url"], "https://hooks.example/abc")
        self.assertEqual(sent["body"]["rule"], "Sandbox Shell Spawned")
        self.assertEqual(sent["body"]["origin"], "falco")

    def test_delivery_failure_is_reported_not_raised(self):
        def opener(req, timeout=None):
            raise ConnectionError("down")

        result = notifier.notify(
            {}, config={"enabled": True,
                        "webhook_url": "https://hooks.example/abc"},
            opener=opener)
        self.assertFalse(result["delivered"])
        self.assertIn("delivery failed", result["reason"])

    def test_config_file_parsing(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "n.json"
            p.write_text(json.dumps({"enabled": True,
                                     "webhook_url": "https://x.example"}))
            cfg = notifier.load_config(p)
            self.assertTrue(cfg["enabled"])
            self.assertEqual(cfg["webhook_url"], "https://x.example")


if __name__ == "__main__":
    unittest.main()
