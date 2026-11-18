"""Security Notifications (Layer 6 - Feature H).

Supports optional email and webhook notifications for critical incidents,
failed responses, and recovery completions. All notification channels are
opt-in and configured via environment variables. No credentials are
hardcoded.
"""

from __future__ import annotations

import json
import os
import smtplib
import urllib.request
from email.message import EmailMessage
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _get_env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def send_email(subject: str, body: str, to: str | None = None) -> dict[str, Any]:
    """Send an email notification via SMTP (optional).

    Configured via:
      - SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM
    Disabled if SMTP_HOST is not set.
    """
    host = _get_env("SMTP_HOST")
    if not host:
        return {"sent": False, "reason": "smtp_not_configured"}

    port = int(_get_env("SMTP_PORT", "587"))
    user = _get_env("SMTP_USER")
    password = _get_env("SMTP_PASSWORD")
    from_addr = _get_env("SMTP_FROM", "secure-sandbox@example.com")
    to_addr = to or _get_env("SMTP_TO")

    if not to_addr:
        return {"sent": False, "reason": "no_recipient"}

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = to_addr
    msg.set_content(body)

    try:
        with smtplib.SMTP(host, port, timeout=10) as smtp:
            smtp.starttls()
            if user and password:
                smtp.login(user, password)
            smtp.send_message(msg)
        return {"sent": True, "channel": "email", "to": to_addr}
    except Exception as exc:  # noqa: BLE001
        return {"sent": False, "channel": "email", "error": str(exc)}


def send_webhook(event: dict[str, Any], url: str | None = None) -> dict[str, Any]:
    """Send a webhook notification (optional).

    Configured via NOTIFICATION_WEBHOOK_URL environment variable or the
    *url* parameter. Sends a JSON payload.
    """
    webhook_url = url or _get_env("NOTIFICATION_WEBHOOK_URL")
    if not webhook_url:
        return {"sent": False, "reason": "webhook_not_configured"}

    payload = {
        "service": "Secure Container Sandbox",
        "timestamp": _utc_now(),
        "event": event,
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return {"sent": True, "channel": "webhook", "status": resp.status}
    except Exception as exc:  # noqa: BLE001
        return {"sent": False, "channel": "webhook", "error": str(exc)}


def notify_critical_incident(incident: dict[str, Any]) -> list[dict[str, Any]]:
    """Send notifications for a critical incident."""
    subject = f"[SECURITY] Critical incident: {incident.get('event_rule', 'unknown')}"
    body = (
        f"Incident: {incident.get('event_rule')}\n"
        f"Severity: {incident.get('severity')}\n"
        f"Namespace: {incident.get('namespace')}\n"
        f"Deployment: {incident.get('deployment')}\n"
        f"Response action: {incident.get('response_action')}\n"
        f"Result: {incident.get('result')}\n"
        f"Time: {incident.get('time')}\n"
    )
    results = []
    results.append(send_email(subject, body))
    results.append(send_webhook({
        "type": "critical_incident",
        "incident": incident,
    }))
    return results


def notify_response_failure(incident: dict[str, Any], error: str) -> list[dict[str, Any]]:
    """Send notifications when an automated response fails."""
    subject = f"[SECURITY] Response failed: {incident.get('event_rule', 'unknown')}"
    body = (
        f"Response FAILED for incident: {incident.get('event_rule')}\n"
        f"Severity: {incident.get('severity')}\n"
        f"Deployment: {incident.get('deployment')}\n"
        f"Error: {error}\n"
        f"Time: {incident.get('time')}\n"
        "Manual intervention required.\n"
    )
    results = []
    results.append(send_email(subject, body))
    results.append(send_webhook({
        "type": "response_failure",
        "incident": incident,
        "error": error,
    }))
    return results


def notify_recovery_complete(incident: dict[str, Any]) -> list[dict[str, Any]]:
    """Send notifications when workload recovery is complete."""
    subject = f"[SECURITY] Recovery complete: {incident.get('event_rule', 'unknown')}"
    body = (
        f"Recovery complete for: {incident.get('event_rule')}\n"
        f"Deployment: {incident.get('deployment')}\n"
        f"Result: {incident.get('result')}\n"
        f"Time: {incident.get('time')}\n"
    )
    results = []
    results.append(send_email(subject, body))
    results.append(send_webhook({
        "type": "recovery_complete",
        "incident": incident,
    }))
    return results


def notification_status() -> dict[str, Any]:
    """Report which notification channels are configured."""
    return {
        "email_configured": bool(_get_env("SMTP_HOST")),
        "webhook_configured": bool(_get_env("NOTIFICATION_WEBHOOK_URL")),
        "smtp_host": _get_env("SMTP_HOST") or None,
        "smtp_port": _get_env("SMTP_PORT", "587"),
        "channels": ["email"] if _get_env("SMTP_HOST") else [] +
                    (["webhook"] if _get_env("NOTIFICATION_WEBHOOK_URL") else []),
    }