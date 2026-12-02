"""Outbound delivery for Phase 2 password recovery.

Supported providers:
- SMTP (STARTTLS by default, implicit TLS optional) - retained as optional provider.
- Brevo Transactional Email HTTPS API (port 443, certificate verification enabled).

Provider selection:
- SCS_EMAIL_PROVIDER=brevo|smtp|auto (default auto)
- auto prefers Brevo when SCS_BREVO_API_KEY is configured, otherwise SMTP.

Delivery is attempted only when required settings are present and valid;
otherwise send_recovery_email fails closed with a code and no recovery token
is issued by the HTTP endpoint.

No credential value, recovery token, message body, or provider response is
logged or returned to a caller. The module exposes only non-secret status.
"""

from __future__ import annotations

import json
import os
import re
import smtplib
import ssl
from email.message import EmailMessage
from typing import Dict, Optional, Tuple
from urllib import error as urlerror
from urllib import request as urlrequest
from urllib.parse import quote, urlsplit

_HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
_BREVO_ENDPOINT = "https://api.brevo.com/v3/smtp/email"

_SMTP_REQUIRED = (
    ("host", "SCS_SMTP_HOST"),
    ("port", "SCS_SMTP_PORT"),
    ("sender", "SCS_SMTP_FROM / SCS_EMAIL_FROM"),
    ("base_url", "SCS_PHASE2_RECOVERY_BASE_URL"),
)
_BREVO_REQUIRED = (
    ("api_key", "SCS_BREVO_API_KEY"),
    ("sender", "SCS_BREVO_SENDER / SCS_SMTP_FROM / SCS_EMAIL_FROM"),
    ("base_url", "SCS_PHASE2_RECOVERY_BASE_URL"),
)


class DeliveryUnavailable(RuntimeError):
    """Raised when delivery cannot be performed safely."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _provider() -> str:
    requested = os.getenv("SCS_EMAIL_PROVIDER", "auto").strip().lower() or "auto"
    if requested in ("smtp", "brevo"):
        return requested
    if requested != "auto":
        return "auto"
    if os.getenv("SCS_BREVO_API_KEY", "").strip():
        return "brevo"
    if os.getenv("SCS_SMTP_HOST", "").strip():
        return "smtp"
    # Default to smtp status shape for backward-compatible fail-closed reporting.
    return "smtp"


def _sender() -> str:
    return (
        os.getenv("SCS_BREVO_SENDER", "").strip()
        or os.getenv("SCS_SMTP_FROM", "").strip()
        or os.getenv("SCS_EMAIL_FROM", "").strip()
    )


def _base_url_raw() -> str:
    return os.getenv("SCS_PHASE2_RECOVERY_BASE_URL", "").strip()


def _smtp_missing() -> list:
    host = os.getenv("SCS_SMTP_HOST", "").strip()
    port = os.getenv("SCS_SMTP_PORT", "").strip()
    sender = _sender()
    base_url = _base_url_raw()
    missing = []
    if not host:
        missing.append("SCS_SMTP_HOST")
    if not port:
        missing.append("SCS_SMTP_PORT")
    if not sender:
        missing.append("SCS_SMTP_FROM / SCS_EMAIL_FROM")
    if not base_url:
        missing.append("SCS_PHASE2_RECOVERY_BASE_URL")
    if not os.getenv("SCS_SMTP_USER", "").strip():
        missing.append("SCS_SMTP_USER / SCS_SMTP_PASSWORD (or explicit no-auth)")
    return missing


def _brevo_missing() -> list:
    missing = []
    if not os.getenv("SCS_BREVO_API_KEY", "").strip():
        missing.append("SCS_BREVO_API_KEY")
    if not _sender():
        missing.append("SCS_BREVO_SENDER / SCS_SMTP_FROM / SCS_EMAIL_FROM")
    if not _base_url_raw():
        missing.append("SCS_PHASE2_RECOVERY_BASE_URL")
    return missing


def delivery_status() -> Dict[str, object]:
    """Return a non-secret description of the configured delivery channel."""
    provider = _provider()
    security = os.getenv("SCS_SMTP_SECURITY", "starttls").strip().lower()
    base_url_present = bool(_base_url_raw())
    if provider == "brevo":
        missing = _brevo_missing()
        return {
            "channel": "brevo_https",
            "provider": "brevo",
            "configured": not missing,
            "missing_settings": missing,
            "security": "https_tls",
            "base_url_present": base_url_present,
        }
    missing = _smtp_missing()
    return {
        "channel": "smtp",
        "provider": "smtp",
        "configured": not missing,
        "missing_settings": missing,
        "security": security,
        "base_url_present": base_url_present,
    }


def _validated_base_url() -> str:
    base_url = _base_url_raw()
    parsed = urlsplit(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise DeliveryUnavailable("delivery_unavailable")
    if parsed.scheme == "http" and parsed.hostname not in (
            "localhost", "127.0.0.1", "::1"):
        raise DeliveryUnavailable("delivery_unavailable")
    if parsed.query or parsed.fragment:
        raise DeliveryUnavailable("delivery_unavailable")
    return base_url.rstrip("/")


def _smtp_settings() -> Dict[str, object]:
    status = delivery_status()
    if status.get("provider") != "smtp" or not status["configured"]:
        raise DeliveryUnavailable("delivery_unavailable")

    host = os.getenv("SCS_SMTP_HOST", "").strip()
    if not _HOST_RE.fullmatch(host):
        raise DeliveryUnavailable("delivery_unavailable")
    try:
        port = int(os.getenv("SCS_SMTP_PORT", "").strip())
    except (TypeError, ValueError):
        raise DeliveryUnavailable("delivery_unavailable")
    if not 1 <= port <= 65535:
        raise DeliveryUnavailable("delivery_unavailable")

    sender = _sender()
    if "@" not in sender or any(ch.isspace() for ch in sender):
        raise DeliveryUnavailable("delivery_unavailable")

    base_url = _validated_base_url()

    security = str(status["security"])
    if security not in ("starttls", "ssl", "none"):
        raise DeliveryUnavailable("delivery_unavailable")
    if security == "none" and os.getenv(
            "SCS_SMTP_ALLOW_INSECURE", "").strip().lower() not in (
                "1", "true", "yes", "on"):
        raise DeliveryUnavailable("delivery_unavailable")

    user = os.getenv("SCS_SMTP_USER", "").strip() or None
    password = os.getenv("SCS_SMTP_PASSWORD", "")
    password = "".join(password.split()) or None
    if bool(user) != bool(password):
        raise DeliveryUnavailable("delivery_unavailable")

    return {
        "host": host, "port": port, "sender": sender,
        "base_url": base_url, "security": security,
        "user": user, "password": password,
    }


def _brevo_settings() -> Dict[str, object]:
    status = delivery_status()
    if status.get("provider") != "brevo" or not status["configured"]:
        raise DeliveryUnavailable("delivery_unavailable")
    api_key = os.getenv("SCS_BREVO_API_KEY", "").strip()
    if not api_key or any(ch.isspace() for ch in api_key):
        raise DeliveryUnavailable("delivery_unavailable")
    sender = _sender()
    if "@" not in sender or any(ch.isspace() for ch in sender):
        raise DeliveryUnavailable("delivery_unavailable")
    sender_name = os.getenv("SCS_BREVO_SENDER_NAME", "Secure Container Sandbox").strip() or "Secure Container Sandbox"
    base_url = _validated_base_url()
    return {
        "api_key": api_key,
        "sender": sender,
        "sender_name": sender_name,
        "base_url": base_url,
        "endpoint": _BREVO_ENDPOINT,
    }


def recovery_link(token: str) -> str:
    """Build the one-time recovery link from an explicitly configured URL."""
    if _provider() == "brevo":
        settings = _brevo_settings()
    else:
        settings = _smtp_settings()
    return "{}/#reset-password?token={}".format(
        settings["base_url"], quote(token, safe=""))


def _message_content(email: str, token: str, username: Optional[str]) -> Tuple[str, str, str]:
    subject = "Secure Container Sandbox - password recovery"
    link = recovery_link(token)
    text = (
        "A password reset was requested for {account}.\n\n"
        "Open the link below once and choose a new password:\n{link}\n\n"
        "The link is single use and expires shortly. If you did not request "
        "this, ignore this message.\n".format(
            account=username or email.strip(), link=link)
    )
    return subject, text, link


def _send_smtp(email: str, token: str, username: Optional[str]) -> Tuple[bool, str]:
    try:
        settings = _smtp_settings()
        subject, text, _ = _message_content(email, token, username)
    except DeliveryUnavailable as exc:
        return False, exc.code

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = str(settings["sender"])
    message["To"] = email.strip()
    message.set_content(text)

    client = None
    try:
        if settings["security"] == "ssl":
            client = smtplib.SMTP_SSL(
                settings["host"], settings["port"], timeout=15,
                context=ssl.create_default_context())
        else:
            client = smtplib.SMTP(settings["host"], settings["port"], timeout=15)
            if settings["security"] == "starttls":
                client.starttls(context=ssl.create_default_context())
        if settings["user"]:
            client.login(settings["user"], settings["password"])
        client.send_message(message)
        return True, ""
    except Exception:  # noqa: BLE001 - never surface transport details/secrets
        return False, "delivery_failed"
    finally:
        if client is not None:
            try:
                client.quit()
            except Exception:  # noqa: BLE001
                pass


def _send_brevo(email: str, token: str, username: Optional[str]) -> Tuple[bool, str]:
    try:
        settings = _brevo_settings()
        subject, text, _ = _message_content(email, token, username)
    except DeliveryUnavailable as exc:
        return False, exc.code

    payload = {
        "sender": {
            "name": str(settings["sender_name"]),
            "email": str(settings["sender"]),
        },
        "to": [{"email": email.strip()}],
        "subject": subject,
        "textContent": text,
    }
    body = json.dumps(payload).encode("utf-8")
    req = urlrequest.Request(
        str(settings["endpoint"]),
        data=body,
        headers={
            "accept": "application/json",
            "content-type": "application/json",
            "api-key": str(settings["api_key"]),
            "user-agent": "SecureContainerSandbox/phase2-recovery",
        },
        method="POST",
    )
    try:
        ctx = ssl.create_default_context()  # certificate verification enabled
        with urlrequest.urlopen(req, timeout=15, context=ctx) as resp:
            status = getattr(resp, "status", 200)
            if 200 <= int(status) < 300:
                return True, ""
        return False, "delivery_failed"
    except (urlerror.URLError, urlerror.HTTPError, TimeoutError, ValueError, OSError):
        return False, "delivery_failed"
    except Exception:  # noqa: BLE001
        return False, "delivery_failed"


def send_recovery_email(email: str, token: str,
                        username: Optional[str] = None) -> Tuple[bool, str]:
    """Deliver a one-time recovery token over the configured provider.

    Returns ``(True, "")`` only after the provider accepted the message.
    Returns ``(False, code)`` on any configuration or transport failure.
    """
    if not isinstance(email, str) or "@" not in email:
        return False, "delivery_failed"
    if not isinstance(token, str) or not token:
        return False, "delivery_failed"
    provider = _provider()
    if provider == "brevo":
        return _send_brevo(email, token, username)
    return _send_smtp(email, token, username)