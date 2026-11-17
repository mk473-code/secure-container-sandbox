"""Incident notifications (Layer 8 support).

DISABLED BY DEFAULT. A notification only happens when the operator has
written monitoring/notify-config.json with {"enabled": true, "webhook_url":
"https://..."} - this repo ships no destination and sends nothing without
one. Delivery is a plain HTTPS POST of the incident record via urllib;
failures return an honest result dict, never raise into the pipeline.

The collector calls notify() after each incident when configured.
"""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path

DEFAULT_CONFIG = (Path(__file__).resolve().parent
                  / "notify-config.json")
TIMEOUT_SECONDS = 10


def load_config(path=DEFAULT_CONFIG) -> dict:
    path = Path(path)
    if not path.exists():
        return {"enabled": False}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {"enabled": bool(data.get("enabled")),
            "webhook_url": data.get("webhook_url")}


def notify(incident: dict, config: dict | None = None,
           *, opener=None) -> dict:
    """Deliver one incident to the configured webhook.

    Returns {"delivered": bool, "reason": str}. Never raises: a broken
    notification path must not break detection or response.
    """
    config = config if config is not None else load_config()
    if not config.get("enabled"):
        return {"delivered": False, "reason": "notifications disabled"}
    url = config.get("webhook_url")
    if not url or not str(url).startswith("https://"):
        return {"delivered": False,
                "reason": "no https webhook_url configured"}
    body = json.dumps({
        "type": "incident",
        "rule": incident.get("event_rule"),
        "severity": incident.get("severity"),
        "result": incident.get("result"),
        "namespace": incident.get("namespace"),
        "deployment": incident.get("deployment"),
        "time": incident.get("time"),
        "origin": incident.get("origin") or "unknown",
    }).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"})
    try:
        open_fn = opener or urllib.request.urlopen
        with open_fn(req, timeout=TIMEOUT_SECONDS) as resp:
            return {"delivered": 200 <= resp.status < 300,
                    "reason": f"webhook returned {resp.status}"}
    except Exception as exc:
        return {"delivered": False, "reason": f"delivery failed: {exc}"}
