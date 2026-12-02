"""Configuration and validation for the Cloudflare R2 evidence mirror.

Credential precedence
---------------------
1. Process environment (``R2_*`` / ``SCS_R2_*``) wins, which keeps CI and
   container deployments working without writing secrets to disk.
2. The gitignored local file ``monitoring/r2/r2.env`` (KEY=VALUE) is used
   for a developer workstation.

No value from this module is ever embedded in a response, log line, or
exception message. Only booleans and sanitised, non-secret labels are
exposed through :meth:`R2Config.redacted`.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = PROJECT_ROOT / "monitoring" / "r2"
DEFAULT_CONFIG_FILE = CONFIG_DIR / "r2.env"
DEFAULT_STATE_DIR = CONFIG_DIR
DEFAULT_BUCKET = "secure-container-evidence"
DEFAULT_PREFIX = "secure-container-sandbox/evidence"
DEFAULT_REGION = "auto"
DEFAULT_INTERVAL_SECONDS = 60
DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024
DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_TIMEOUT_SECONDS = 15
DEFAULT_PROBE_CACHE_SECONDS = 30

TRUTHY = {"1", "true", "yes", "on"}
FALSY = {"0", "false", "no", "off", ""}

# Environment variable names accepted for each credential. The first name
# is the canonical name documented in the operator guide.
_CREDENTIAL_ENV = {
    "account_id": ("R2_ACCOUNT_ID", "SCS_R2_ACCOUNT_ID"),
    "access_key_id": ("R2_ACCESS_KEY_ID", "SCS_R2_ACCESS_KEY_ID"),
    "secret_access_key": ("R2_SECRET_ACCESS_KEY", "SCS_R2_SECRET_ACCESS_KEY"),
    "bucket": ("R2_BUCKET", "SCS_R2_BUCKET"),
    "endpoint": ("R2_ENDPOINT", "SCS_R2_ENDPOINT"),
    "region": ("R2_REGION", "SCS_R2_REGION"),
}

_SETTING_ENV = {
    "enabled": "SCS_R2_ENABLED",
    "prefix": "SCS_R2_PREFIX",
    "interval_seconds": "SCS_R2_INTERVAL_SECONDS",
    "max_file_bytes": "SCS_R2_MAX_FILE_BYTES",
    "max_attempts": "SCS_R2_MAX_ATTEMPTS",
    "timeout_seconds": "SCS_R2_TIMEOUT_SECONDS",
    "probe_cache_seconds": "SCS_R2_PROBE_CACHE_SECONDS",
    "state_dir": "SCS_R2_STATE_DIR",
    "full_verify": "SCS_R2_FULL_VERIFY",
    "include_tracked": "SCS_R2_INCLUDE_TRACKED",
    "categories": "SCS_R2_CATEGORIES",
    "exclude_categories": "SCS_R2_EXCLUDE_CATEGORIES",
    "sensitive_scan": "SCS_R2_SENSITIVE_SCAN",
    "allow_custom_endpoint": "SCS_R2_ALLOW_CUSTOM_ENDPOINT",
    "allow_insecure_endpoint": "SCS_R2_ALLOW_INSECURE_ENDPOINT",
    "download_remote": "SCS_R2_DOWNLOAD_REMOTE",
    "retention_days": "SCS_R2_RETENTION_DAYS",
    "batch_limit": "SCS_R2_BATCH_LIMIT",
}

_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_ACCOUNT_HOST_RE = re.compile(
    r"^(?P<account>[a-f0-9]{32})\.r2\.cloudflarestorage\.com$")


class ConfigError(ValueError):
    """Raised only for programming errors, never for operator input."""


def load_env_file(path):
    """Parse a KEY=VALUE file without executing or echoing its contents.

    Returns a dict of string values. Missing files yield an empty dict.
    Secrets are never logged by this function (callers must not log them).
    """
    values = {}
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return values
    except OSError:
        return values
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        values[key] = value
    return values


def _file_mode_warning(path):
    """Return a warning code when a credential file is group/world readable."""
    try:
        mode = Path(path).stat().st_mode
    except OSError:
        return None
    if os.name == "nt":
        return None
    if mode & 0o077:
        return "credential_file_permissions_too_open"
    return None


def _endpoint_parts(value):
    """Return (host, scheme, path) for an endpoint string, or (None, ...).

    Accepts ``https://host`` or a bare host. Rejects userinfo, query
    strings, fragments and any path (which would indicate a bucket-scoped
    endpoint that Cloudflare R2 does not use for the S3 API).
    """
    if not value:
        return None, None, None
    candidate = value.strip()
    if "://" not in candidate:
        candidate = "https://" + candidate
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return None, None, None
    if parsed.username or parsed.password:
        return None, None, None
    if parsed.query or parsed.fragment:
        return None, None, None
    return parsed.hostname, parsed.scheme, parsed.path or ""


def _as_bool(value, default=False):
    if value is None:
        return default
    return str(value).strip().lower() not in FALSY


def _as_int(value, default, minimum=None, maximum=None):
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    if minimum is not None and number < minimum:
        return default
    if maximum is not None and number > maximum:
        return default
    return number


def _csv(value):
    if not value:
        return []
    return [item.strip().lower() for item in str(value).split(",")
            if item.strip()]


@dataclass
class R2Config:
    """Validated, redaction-safe view of the R2 configuration."""

    enabled: bool = True
    account_id: str = ""
    access_key_id: str = ""
    secret_access_key: str = ""
    bucket: str = DEFAULT_BUCKET
    endpoint: str = ""
    region: str = DEFAULT_REGION
    prefix: str = DEFAULT_PREFIX
    interval_seconds: int = DEFAULT_INTERVAL_SECONDS
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    probe_cache_seconds: int = DEFAULT_PROBE_CACHE_SECONDS
    state_dir: Path = field(default_factory=lambda: DEFAULT_STATE_DIR)
    full_verify: bool = False
    include_tracked: set = field(default_factory=set)
    categories: set = field(default_factory=set)
    exclude_categories: set = field(default_factory=set)
    sensitive_scan: bool = True
    allow_custom_endpoint: bool = False
    allow_insecure_endpoint: bool = False
    download_remote: bool = False
    retention_days: int = 0
    batch_limit: int = 200
    config_file: Path = field(default_factory=lambda: DEFAULT_CONFIG_FILE)
    config_file_present: bool = False
    warnings: list = field(default_factory=list)
    problems: list = field(default_factory=list)

    # -- derived values -------------------------------------------------
    @property
    def endpoint_host(self):
        return _endpoint_parts(self.endpoint)[0]

    @property
    def endpoint_scheme(self):
        return _endpoint_parts(self.endpoint)[1]

    @property
    def state_path(self):
        return Path(self.state_dir)

    @property
    def configured(self):
        # "Configured" means enabled *and* free of problems. A disabled
        # integration is valid (no problems) but deliberately inert, so
        # callers must check ``enabled`` before making any network call.
        return self.enabled and not self.problems

    def category_enabled(self, name):
        if self.categories and name not in self.categories:
            return False
        if name in self.exclude_categories:
            return False
        return True

    def tracked_allowed(self, category):
        return "*" in self.include_tracked or category in self.include_tracked

    def redacted(self):
        """Safe configuration summary (never contains credential values)."""
        parts = _endpoint_parts(self.endpoint)
        host = parts[0] or ""
        if not host:
            endpoint_kind = "none"
        elif _ACCOUNT_HOST_RE.match(host):
            endpoint_kind = "cloudflare_r2"
        else:
            endpoint_kind = "custom"
        return {
            "enabled": bool(self.enabled),
            "configured": bool(self.configured),
            "bucket": self.bucket,
            "region": self.region,
            "prefix": self.prefix,
            "endpoint_kind": endpoint_kind,
            "account_id_configured": bool(self.account_id),
            "credentials_configured": bool(self.access_key_id
                                           and self.secret_access_key),
            "region_auto": self.region == "auto",
            "interval_seconds": self.interval_seconds,
            "max_file_bytes": self.max_file_bytes,
            "max_attempts": self.max_attempts,
            "timeout_seconds": self.timeout_seconds,
            "probe_cache_seconds": self.probe_cache_seconds,
            "full_verify": bool(self.full_verify),
            "sensitive_scan": bool(self.sensitive_scan),
            "download_remote": bool(self.download_remote),
            "retention_days": self.retention_days,
            "auto_delete": False,
            "batch_limit": self.batch_limit,
            "categories_enabled": sorted(
                c for c in _ALL_CATEGORY_NAMES if self.category_enabled(c)),
            "tracked_categories_allowed": sorted(self.include_tracked),
            "config_file_present": bool(self.config_file_present),
            "state_dir_name": Path(self.state_dir).name,
            "warnings": list(self.warnings),
            "problems": list(self.problems),
        }


# Populated by r2_archive.evidence to avoid a circular import during the
# dataclass definition above. Config validation only needs the names.
_ALL_CATEGORY_NAMES = (
    "alerts",
    "incidents",
    "ai_analysis",
    "vulnerability_reports",
    "supply_chain",
    "audit",
    "assessments",
    "investigations",
    "threat_intel",
)


def load_config(env=None, config_file=None):
    """Build and validate an :class:`R2Config`.

    ``env`` and ``config_file`` are injectable for tests. No network I/O
    and no logging of values occurs here.
    """
    env = dict(os.environ if env is None else env)
    path = Path(config_file) if config_file else DEFAULT_CONFIG_FILE
    file_values = load_env_file(path)

    def pick(names, default=""):
        for name in names:
            if name in env and env[name] != "":
                return env[name]
        for name in names:
            if name in file_values and file_values[name] != "":
                return file_values[name]
        return default

    def setting(name, default=None):
        env_name = _SETTING_ENV[name]
        if env_name in env and env[env_name] != "":
            return env[env_name]
        if env_name in file_values and file_values[env_name] != "":
            return file_values[env_name]
        return default

    cfg = R2Config(
        enabled=_as_bool(setting("enabled", "1"), True),
        account_id=pick(_CREDENTIAL_ENV["account_id"]).strip(),
        access_key_id=pick(_CREDENTIAL_ENV["access_key_id"]).strip(),
        secret_access_key=pick(_CREDENTIAL_ENV["secret_access_key"]).strip(),
        bucket=pick(_CREDENTIAL_ENV["bucket"], DEFAULT_BUCKET).strip(),
        endpoint=pick(_CREDENTIAL_ENV["endpoint"]).strip(),
        region=(pick(_CREDENTIAL_ENV["region"], DEFAULT_REGION).strip()
                or DEFAULT_REGION),
        prefix=(setting("prefix", DEFAULT_PREFIX) or DEFAULT_PREFIX).strip(
            "/ "),
        interval_seconds=_as_int(setting("interval_seconds"),
                                 DEFAULT_INTERVAL_SECONDS, 5, 86400),
        max_file_bytes=_as_int(setting("max_file_bytes"),
                               DEFAULT_MAX_FILE_BYTES, 1, 2 * 1024 * 1024 * 1024),
        max_attempts=_as_int(setting("max_attempts"),
                             DEFAULT_MAX_ATTEMPTS, 1, 10),
        timeout_seconds=_as_int(setting("timeout_seconds"),
                                DEFAULT_TIMEOUT_SECONDS, 1, 300),
        probe_cache_seconds=_as_int(setting("probe_cache_seconds"),
                                    DEFAULT_PROBE_CACHE_SECONDS, 0, 3600),
        state_dir=Path(setting("state_dir", str(DEFAULT_STATE_DIR)) or
                       str(DEFAULT_STATE_DIR)),
        full_verify=_as_bool(setting("full_verify", "0"), False),
        include_tracked=set(_csv(setting("include_tracked", ""))),
        categories=set(_csv(setting("categories", ""))),
        exclude_categories=set(_csv(setting("exclude_categories", ""))),
        sensitive_scan=_as_bool(setting("sensitive_scan", "1"), True),
        allow_custom_endpoint=_as_bool(
            setting("allow_custom_endpoint", "0"), False),
        allow_insecure_endpoint=_as_bool(
            setting("allow_insecure_endpoint", "0"), False),
        download_remote=_as_bool(setting("download_remote", "0"), False),
        retention_days=_as_int(setting("retention_days", "0"), 0, 0, 36500),
        batch_limit=_as_int(setting("batch_limit", "200"), 200, 1, 5000),
        config_file=path,
        config_file_present=path.is_file(),
    )

    if cfg.config_file_present:
        warning = _file_mode_warning(path)
        if warning:
            cfg.warnings.append(warning)
    if not cfg.state_dir.is_absolute():
        cfg.state_dir = PROJECT_ROOT / cfg.state_dir
    _validate(cfg)
    return cfg


def _validate(cfg):
    problems = cfg.problems

    if not cfg.enabled:
        # A disabled integration is valid and does not report configuration
        # problems: the operator explicitly turned it off.
        return

    if not cfg.access_key_id or not cfg.secret_access_key:
        problems.append("credentials_missing")

    auth_bad = [
        ("access_key_id", cfg.access_key_id),
        ("secret_access_key", cfg.secret_access_key),
    ]
    for label, value in auth_bad:
        if value and (len(value) < 8 or any(ch.isspace() for ch in value)):
            problems.append("{}_invalid".format(label))

    if not cfg.account_id and not cfg.endpoint:
        problems.append("endpoint_missing")

    if cfg.endpoint:
        host, scheme, path = _endpoint_parts(cfg.endpoint)
        if not host:
            problems.append("endpoint_invalid")
        else:
            if scheme != "https" and not (
                    cfg.allow_custom_endpoint and cfg.allow_insecure_endpoint):
                problems.append("endpoint_not_https")
            if path not in ("", "/"):
                problems.append("endpoint_has_bucket_path")
            is_r2 = bool(_ACCOUNT_HOST_RE.match(host))
            if not is_r2 and not cfg.allow_custom_endpoint:
                problems.append("endpoint_not_cloudflare_r2")
            if cfg.account_id:
                match = _ACCOUNT_HOST_RE.match(host)
                if match and match.group("account") != cfg.account_id.lower():
                    problems.append("endpoint_account_mismatch")
    elif cfg.account_id:
        # Derive the account-level endpoint from the account id.
        candidate = "https://{}.r2.cloudflarestorage.com".format(
            cfg.account_id.lower())
        host = _endpoint_parts(candidate)[0]
        if not _ACCOUNT_HOST_RE.match(host or ""):
            problems.append("account_id_invalid")
        else:
            cfg.endpoint = candidate

    if not _BUCKET_RE.match(cfg.bucket or ""):
        problems.append("bucket_invalid")
    if not cfg.prefix:
        problems.append("prefix_invalid")
    if cfg.interval_seconds < 5:
        problems.append("interval_invalid")
    if cfg.max_file_bytes <= 0:
        problems.append("max_file_bytes_invalid")

    # De-duplicate while preserving a deterministic order.
    seen = set()
    cfg.problems[:] = [p for p in problems
                       if not (p in seen or seen.add(p))]
