"""MinIO-based client for the Cloudflare R2 S3-compatible API.

Why MinIO: it is a maintained, pure-Python S3 client that works with R2
(region ``auto``) without any AWS account, AWS SDK, or AWS credential.
TLS verification is always on unless the operator explicitly opts into an
insecure *custom* endpoint for a local test server.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from .config import _endpoint_parts

try:  # pragma: no cover - exercised when the optional SDK is absent
    import certifi
    import urllib3
    from minio import Minio
    from minio.error import S3Error, ServerError, InvalidResponseError
    _MINIO_IMPORT_ERROR = None
except Exception as exc:  # noqa: BLE001 - report a clean, safe error
    Minio = None
    S3Error = ServerError = InvalidResponseError = ()
    certifi = None
    urllib3 = None
    _MINIO_IMPORT_ERROR = exc

_RETRYABLE_S3_CODES = {
    "InternalError",
    "ServiceUnavailable",
    "SlowDown",
    "RequestTimeout",
    "OperationAborted",
    "XMinioServerNotInitialized",
}
_TERMINAL_S3_CODES = {
    "AccessDenied",
    "InvalidAccessKeyId",
    "SignatureDoesNotMatch",
    "NoSuchBucket",
    "NoSuchKey",
    "InvalidBucketName",
    "AuthorizationHeaderMalformed",
    "InvalidArgument",
}
# Redact credential *values*, not explanatory words like "access key" or
# "secret". This preserves sanitized Cloudflare/S3 error details such as
# "Credential access key has length 91, should be 32".
_URL_RE = re.compile(r"https?://\S+")
_ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_CREDENTIAL_ASSIGN_RE = re.compile(
    r"(?i)\b(?:access[_-]?key(?:[_-]?id)?|secret[_-]?access[_-]?key|"
    r"R2_ACCESS_KEY_ID|R2_SECRET_ACCESS_KEY)\s*[:=]\s*[^\s,;&]+")
_SIGNATURE_RE = re.compile(
    r"(?i)(X-Amz-Signature|signature|X-Amz-Security-Token)=[^&\s]+")
_AUTH_RE = re.compile(
    r"(?i)\b(?:Bearer|AWS4-HMAC-SHA256)\s+[A-Za-z0-9._\-=+/]+")


@dataclass
class R2Error(Exception):
    """Sanitised error raised by the R2 client.

    ``code`` is a stable machine label; ``message`` never contains a
    credential, signature, or pre-signed URL. ``retryable`` tells the sync
    engine whether a capped exponential-backoff retry is appropriate.
    """

    code: str
    message: str = ""
    retryable: bool = False
    status: int = 0
    request_id: str = ""

    def __str__(self):
        suffix = " (HTTP {})".format(self.status) if self.status else ""
        return "{}: {}{}".format(self.code, self.message or "R2 operation failed",
                                 suffix)


def _safe_message(exc):
    """Extract a short sanitized message without credentials or signed URLs."""
    text = str(getattr(exc, "message", "") or exc or "")
    text = _URL_RE.sub("<redacted-url>", text)
    text = _ACCESS_KEY_RE.sub("<redacted-key>", text)
    text = _CREDENTIAL_ASSIGN_RE.sub("<redacted-credential>", text)
    text = _SIGNATURE_RE.sub(lambda m: m.group(1) + "=<redacted>", text)
    text = _AUTH_RE.sub("<redacted-auth>", text)
    return text[:500]


def clean_request_id(value):
    """Return a safe Cloudflare/S3 request id or empty string."""
    if not value:
        return ""
    text = str(value)
    if len(text) > 128 or not re.match(r"^[A-Za-z0-9._:\-]+$", text):
        return ""
    return text


def _map_exception(exc):
    if isinstance(exc, R2Error):
        return exc
    if S3Error and isinstance(exc, S3Error):
        code = getattr(exc, "code", "") or "S3Error"
        status = 0
        response = getattr(exc, "response", None)
        try:
            status = int(getattr(response, "status", 0) or 0)
        except (TypeError, ValueError):
            status = 0
        retryable = (code in _RETRYABLE_S3_CODES
                     or (status >= 500 and code not in _TERMINAL_S3_CODES))
        response_headers = getattr(response, "headers", None) or {}
        request_id = (
            getattr(exc, "request_id", "")
            or response_headers.get("x-amz-request-id", "")
            or response_headers.get("CF-RAY", "")
            or response_headers.get("cf-ray", ""))
        return R2Error(code=code, message=_safe_message(exc),
                       retryable=retryable, status=status,
                       request_id=clean_request_id(request_id))
    if ServerError or InvalidResponseError:
        if isinstance(exc, (ServerError, InvalidResponseError)):
            return R2Error(code="invalid_server_response",
                           message="R2 returned an invalid response",
                           retryable=True)
    if isinstance(exc, (OSError, TimeoutError)):
        return R2Error(code="network_error",
                       message="could not reach the R2 endpoint",
                       retryable=True)
    if urllib3 is not None and isinstance(
            exc, (urllib3.exceptions.HTTPError,)):
        return R2Error(code="network_error",
                       message="could not reach the R2 endpoint",
                       retryable=True)
    return R2Error(code="r2_error", message=_safe_message(exc),
                   retryable=False)


def _sdk_available():
    return Minio is not None


class R2Client:
    """Thin, testable wrapper around the MinIO SDK."""

    def __init__(self, config, client=None):
        self.config = config
        self.bucket = config.bucket
        if client is not None:
            self._client = client
            return
        if not _sdk_available():
            raise R2Error("sdk_unavailable",
                          "the MinIO Python SDK is not installed")
        if not config.configured:
            raise R2Error("invalid_configuration",
                          "R2 configuration is incomplete")
        host, scheme, _path = _endpoint_parts(config.endpoint)
        if not host:
            raise R2Error("invalid_endpoint", "R2 endpoint is invalid")
        insecure = scheme != "https"
        if insecure and not (config.allow_custom_endpoint
                             and config.allow_insecure_endpoint):
            raise R2Error("insecure_endpoint",
                          "R2 endpoint must use HTTPS")
        timeout = urllib3.Timeout(connect=config.timeout_seconds,
                                  read=config.timeout_seconds)
        http_client = urllib3.PoolManager(
            timeout=timeout,
            retries=urllib3.Retry(total=0, redirect=0),
            maxsize=10,
            cert_reqs="CERT_REQUIRED",
            ca_certs=certifi.where() if certifi else None,
        )
        self._client = Minio(
            endpoint=host,
            access_key=config.access_key_id,
            secret_key=config.secret_access_key,
            secure=not insecure,
            region=config.region or "auto",
            http_client=http_client,
            cert_check=not insecure,
        )

    # -- health ---------------------------------------------------------
    def probe(self):
        started = time.time()
        try:
            iterator = self._client.list_objects(
                self.bucket, prefix=self.config.prefix, recursive=True)
            next(iterator, None)
            return {
                "ok": True,
                "latency_ms": round((time.time() - started) * 1000, 1),
                "error": "",
            }
        except Exception as exc:  # noqa: BLE001
            error = _map_exception(exc)
            return {
                "ok": False,
                "latency_ms": round((time.time() - started) * 1000, 1),
                "error": error.code,
                "error_detail": error.message,
                "http_status": error.status,
                "request_id": error.request_id,
                "retryable": error.retryable,
            }

    # -- upload ---------------------------------------------------------
    def put_file(self, key, path, content_type, sha256, metadata=None):
        meta = {
            "x-amz-meta-sha256": sha256,
            "x-amz-meta-source": (metadata or {}).get("source", "")[:200],
            "x-amz-meta-category": (metadata or {}).get("category", "")[:80],
        }
        try:
            from pathlib import Path
            path = Path(path)
            with open(path, "rb") as handle:
                result = self._client.put_object(
                    self.bucket, key, handle, path.stat().st_size,
                    content_type=content_type, metadata=meta)
            return {
                "etag": getattr(result, "etag", "") or "",
                "key": key,
            }
        except Exception as exc:  # noqa: BLE001
            raise _map_exception(exc)

    # -- download -------------------------------------------------------
    def get_object(self, key):
        try:
            return self._client.get_object(self.bucket, key)
        except Exception as exc:  # noqa: BLE001
            raise _map_exception(exc)

    def read_all(self, key, max_bytes=None):
        """Download an object, optionally enforcing a hard size limit."""
        response = self.get_object(key)
        try:
            data = response.read(max_bytes + 1 if max_bytes else None)
        finally:
            try:
                response.close()
                response.release_conn()
            except Exception:  # noqa: BLE001 - best effort cleanup
                pass
        if max_bytes is not None and len(data) > max_bytes:
            raise R2Error("object_too_large",
                          "remote object exceeds the configured limit")
        return data

    # -- metadata / listing --------------------------------------------
    def stat(self, key):
        try:
            return self._client.stat_object(self.bucket, key)
        except Exception as exc:  # noqa: BLE001
            raise _map_exception(exc)

    def list_page(self, prefix=None, start_after=None, limit=100):
        """Return (objects, next_cursor) using S3 ListObjectsV2 semantics."""
        prefix = self.config.prefix if prefix is None else prefix
        limit = max(1, min(int(limit), 1000))
        objects = []
        try:
            iterator = self._client.list_objects(
                self.bucket, prefix=prefix, recursive=True,
                start_after=start_after or "")
            for item in iterator:
                objects.append({
                    "key": item.object_name,
                    "size": int(getattr(item, "size", 0) or 0),
                    "etag": (getattr(item, "etag", "") or "").strip('"'),
                    "last_modified": (item.last_modified.isoformat()
                                      if getattr(item, "last_modified", None)
                                      else ""),
                })
                if len(objects) >= limit + 1:
                    break
        except Exception as exc:  # noqa: BLE001
            raise _map_exception(exc)
        next_cursor = None
        if len(objects) > limit:
            objects = objects[:limit]
            next_cursor = objects[-1]["key"]
        return objects, next_cursor

    # -- optional cleanup (used only by the explicit smoke command) -----
    def remove(self, key):
        try:
            self._client.remove_object(self.bucket, key)
            return True
        except Exception as exc:  # noqa: BLE001
            raise _map_exception(exc)


def build_client(config, client=None):
    """Create an :class:`R2Client`, returning ``None`` when not configured."""
    if client is not None:
        return R2Client(config, client=client)
    if not config.configured:
        return None
    return R2Client(config)
