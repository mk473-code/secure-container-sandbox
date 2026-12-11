#!/usr/bin/env python3
"""Phase 2 Tracee runtime event adapter for Secure Container Sandbox.

Designed for Tracee v0.24.1 JSON output (actual observed schema):
- eventName, timestamp, userId
- nested container: {id, imageName, imageDigest, name?}
- nested kubernetes: {podName, podNamespace, podUID}
- matchedPolicies: ["scs-phase2-validation"]
- args/processName/hostProcessId as available

Additive: Falco and Tetragon paths remain intact.
"""

from __future__ import annotations

import hashlib
import os
import ipaddress
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SANDBOX_RULES = {
    "Sandbox Shell Spawned": "CRITICAL",
    "Sandbox Sensitive File Access": "CRITICAL",
    "Sandbox Package Manager Execution": "WARNING",
    "Sandbox Unexpected Binary Execution": "WARNING",
    "Sandbox Network Connection Attempt": "CRITICAL",
    "Sandbox Privilege Escalation Attempt": "CRITICAL",
    "Sandbox Binary from Writable Path": "WARNING",
    "Sandbox Encoded Command Execution": "WARNING",
}
SEVERITY_RANK = {"CRITICAL": 3, "WARNING": 2, "INFO": 1}
STALE_EVENT_TTL_SECONDS = 86400
FUTURE_SKEW_SECONDS = 300
MITRE_ATTACK_MAP = {
    "Sandbox Shell Spawned": {"tactic": "Execution", "technique": "T1059 - Command and Scripting Interpreter", "description": "Adversaries may abuse command and script interpreters to execute commands."},
    "Sandbox Sensitive File Access": {"tactic": "Credential Access", "technique": "T1552 - Unsecured Credentials", "description": "Adversaries may search for unsecured credentials in files."},
    "Sandbox Package Manager Execution": {"tactic": "Persistence", "technique": "T1505 - Server Software Component", "description": "Adversaries may abuse package managers to install malicious software."},
    "Sandbox Unexpected Binary Execution": {"tactic": "Execution", "technique": "T1204 - User Execution", "description": "Adversaries may rely upon user execution to run malicious binaries."},
    "Sandbox Network Connection Attempt": {"tactic": "Command and Control", "technique": "T1071 - Application Layer Protocol", "description": "Adversaries may communicate using application layer protocols."},
    "Sandbox Privilege Escalation Attempt": {"tactic": "Privilege Escalation", "technique": "T1548 - Abuse Elevation Control Mechanism", "description": "Adversaries may attempt to elevate privileges."},
    "Sandbox Binary from Writable Path": {"tactic": "Defense Evasion", "technique": "T1036 - Masquerading", "description": "Adversaries may execute from writable paths to evade detection."},
    "Sandbox Encoded Command Execution": {"tactic": "Defense Evasion", "technique": "T1027 - Obfuscated Files or Information", "description": "Adversaries may encode commands to evade detection."},
}

SENSOR_NAME = "tracee"
RUNTIME_MODE = os.environ.get("SCS_TRACEE_RUNTIME_MODE", "kubernetes").strip().lower()  # kubernetes|docker
PROTECTED_NAMESPACE = "secure-container-sandbox"
PROTECTED_WORKLOAD = "secure-container-sandbox"
PROTECTED_CONTAINER = "sandbox-app"
EXPECTED_POLICY = "scs-phase2-validation"
# Docker mode trusted identity (must be explicit for enforcement-grade attribution)
EXPECTED_DOCKER_CONTAINER_NAME = os.environ.get("SCS_DOCKER_EXPECTED_CONTAINER_NAME", "scs-phase2-sandbox")
EXPECTED_DOCKER_CONTAINER_ID = os.environ.get("SCS_DOCKER_EXPECTED_CONTAINER_ID", "").strip()
EXPECTED_DOCKER_IMAGE_DIGEST = os.environ.get("SCS_DOCKER_EXPECTED_IMAGE_DIGEST", "").strip()
EXPECTED_DOCKER_IMAGE_REPO = os.environ.get("SCS_DOCKER_EXPECTED_IMAGE_REPO", "secure-container-sandbox")

SHELL_BINARIES = {"bash", "sh", "dash", "ash", "zsh", "fish", "ksh", "csh", "tcsh", "hush"}
PACKAGE_MANAGERS = {"apt", "apt-get", "dpkg", "yum", "dnf", "rpm", "apk", "pip", "pip3"}
UNEXPECTED_BINARIES = {"nc", "ncat", "netcat", "socat", "nmap", "tcpdump", "wget", "curl", "perl"}
ESCALATION_BINARIES = {"sudo", "su", "pkexec", "runas"}
BUSYBOX_BINARIES = {"busybox", "busybox-static"}
# Sensitive paths: exact file/dir match or child under dir boundary.
SENSITIVE_PATHS = ("/etc/shadow", "/etc/sudoers", "/root/.ssh", "/root/.bash_history")
WRITABLE_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/")
ENCODED_MARKERS = ("base64 -d", "base64 --decode")
_SENSITIVE_ARG_RE = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|authorization|cookie|credential|session)")
_SECRET_VALUE_RE = re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization|cookie|credential)\b\s*[:=]\s*\S+")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        ts = float(value)
        if ts > 1e12:
            ts = ts / 1e9
        elif ts > 1e10:
            ts = ts / 1e3
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        except Exception:
            return None
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        if s.isdigit():
            try:
                return _parse_time(int(s))
            except Exception:
                return None
        if "T" not in s and " " not in s:
            return None
        m = re.match(r"^(?P<prefix>.*\.)(?P<frac>\d+)(?P<tz>Z|[+-]\d{2}:?\d{2})$", s)
        if m:
            frac6 = (m.group("frac") + "000000")[:6]
            s2 = f"{m.group('prefix')}{frac6}{m.group('tz')}"
        else:
            s2 = s
        try:
            dt = datetime.fromisoformat(s2.replace("Z", "+00:00"))
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    return None


def is_stale_event_time(event_time: str | None, ttl_seconds: int = STALE_EVENT_TTL_SECONDS) -> bool:
    dt = _parse_time(event_time)
    if dt is None:
        return True
    age = (_utcnow() - dt).total_seconds()
    if age < -FUTURE_SKEW_SECONDS:
        return True
    return age > ttl_seconds


def _trusted_capture_metadata(event: dict[str, Any], *, trust_capture_timestamp: bool = False) -> dict[str, Any] | None:
    """Validate and return trusted collector-generated capture metadata.

    Default behavior does NOT trust event-supplied timestamp overrides.
    Only the explicit trusted Docker collector-to-detector path may opt in.
    """
    if not trust_capture_timestamp:
        return None
    meta = event.get("_scs_evidence")
    if not isinstance(meta, dict):
        return None

    allowed_sources = {"docker_capture_timestamp"}
    source = meta.get("timestamp_source")
    if not isinstance(source, str) or source not in allowed_sources:
        return None

    eff_raw = meta.get("effective_timestamp")
    cap_raw = meta.get("capture_timestamp")
    orig_raw = meta.get("original_event_timestamp")
    drift_raw = meta.get("timestamp_drift_seconds")

    if not isinstance(eff_raw, str) or not isinstance(cap_raw, str):
        return None
    eff_dt = _parse_time(eff_raw)
    cap_dt = _parse_time(cap_raw)
    if eff_dt is None or cap_dt is None:
        return None
    # Capture-time path requires effective timestamp to match trusted capture timestamp.
    if eff_dt != cap_dt:
        return None

    orig_dt = None
    if orig_raw is not None:
        if not isinstance(orig_raw, str):
            return None
        orig_dt = _parse_time(orig_raw)
        if orig_dt is None:
            return None

    drift_seconds = None
    if drift_raw is not None:
        if isinstance(drift_raw, bool) or not isinstance(drift_raw, (int, float)):
            return None
        drift_seconds = float(drift_raw)
        if not math.isfinite(drift_seconds) or drift_seconds < 0:
            return None

    # Consistency check: when both timestamps are available, drift must match.
    if orig_dt is not None and drift_seconds is not None:
        expected = abs((cap_dt - orig_dt).total_seconds())
        if abs(drift_seconds - expected) > 5.0:
            return None
    # If original timestamp is present but drift missing, or drift present but original missing, reject.
    if (orig_dt is None) != (drift_seconds is None):
        # allow both missing only; otherwise inconsistent
        return None

    return {
        "original_event_timestamp": orig_dt.isoformat() if orig_dt is not None else None,
        "effective_timestamp": eff_dt.isoformat(),
        "timestamp_source": source,
        "capture_timestamp": cap_dt.isoformat(),
        "timestamp_drift_seconds": drift_seconds,
    }


def _effective_event_time(event: dict[str, Any], *, trust_capture_timestamp: bool = False) -> tuple[datetime | None, str, dict[str, Any] | None]:
    """Return (effective_time, source, trusted_meta) for freshness/cutover validation.

    Default behavior ignores event-supplied _scs_evidence. Trusted capture metadata is
    used only when explicitly opted in by the collector-to-detector execution path.
    """
    trusted = _trusted_capture_metadata(event, trust_capture_timestamp=trust_capture_timestamp)
    if trusted is not None:
        eff = _parse_time(trusted.get("effective_timestamp"))
        if eff is not None:
            return eff, str(trusted.get("timestamp_source") or "docker_capture_timestamp"), trusted

    ts = _parse_time(event.get("timestamp") or event.get("time"))
    if ts is not None:
        return ts, "event_timestamp", None
    return None, "missing", None


def is_before_cutover(event_time: str | None, cutover_time: str | None) -> bool:
    if not cutover_time:
        return False
    et = _parse_time(event_time)
    ct = _parse_time(cutover_time)
    if et is None or ct is None:
        return False
    return et < ct


def parse_tracee_event(line: str) -> dict[str, Any] | None:
    line = (line or "").strip()
    if not line or not line.startswith("{"):
        return None
    try:
        obj = json.loads(line)
    except Exception:
        return None
    if not isinstance(obj, dict):
        return None
    if not isinstance(obj.get("eventName"), str):
        return None
    return obj


def _get(d: Any, *path: str) -> Any:
    cur = d
    for k in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return cur


def _basename(path: str | None) -> str:
    if not path:
        return ""
    return str(path).replace("\\", "/").rstrip("/").split("/")[-1]


def _is_busybox_binary(name: str | None) -> bool:
    n = _basename(name)
    return n in BUSYBOX_BINARIES


def _effective_exec_binary(pathname: str, process_name: str | None, argv: list[str]) -> tuple[str, str | None]:
    """Return (effective_binary, applet) for exec classification.

    Handles BusyBox multi-call binaries: processName/argv0 may indicate the applet
    (e.g. sh/ash) while the executable path is /bin/busybox.
    """
    binary = _basename(pathname) or str(process_name or "")
    proc = _basename(process_name)
    argv0 = _basename(argv[0]) if argv else ""
    argv1 = _basename(argv[1]) if len(argv) > 1 else ""
    if _is_busybox_binary(binary) or _is_busybox_binary(proc):
        # Prefer explicit applet evidence. processName is often the applet (e.g. "sh").
        for candidate in (proc, argv0, argv1):
            if not candidate or _is_busybox_binary(candidate):
                continue
            # Only treat as shell when applet is a shell.
            if candidate in SHELL_BINARIES:
                return candidate, candidate
            # For non-shell applets, expose applet for other exec rules.
            return candidate, candidate
        return binary, None
    # Non-busybox: if argv0 is a shell but path points somewhere odd, keep normal binary.
    return binary, None


def _args_list(event: dict[str, Any]) -> list[dict[str, Any]]:
    args = event.get("args")
    return [a for a in args if isinstance(a, dict)] if isinstance(args, list) else []


def _arg_by_name(event: dict[str, Any], *names: str) -> Any:
    for a in _args_list(event):
        if a.get("name") in names:
            return a.get("value")
    return None


def _argv(event: dict[str, Any]) -> list[str]:
    v = _arg_by_name(event, "argv", "args")
    if isinstance(v, list):
        return [str(x) for x in v]
    if isinstance(v, str) and v:
        return [v]
    return []


def _redact_text(text: str) -> str:
    if not text:
        return text
    redacted = text
    redacted = _SECRET_VALUE_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", redacted)
    # redact obvious inline key=value where key is sensitive
    redacted = re.sub(r"(?i)(--?(?:password|passwd|secret|token|api[_-]?key|authorization|cookie|credential)(?:=|\s+))\S+", r"\1[REDACTED]", redacted)
    return redacted


def _redact_argv(argv: list[str]) -> list[str]:
    out: list[str] = []
    redact_next = False
    sensitive_keys = ("password", "passwd", "secret", "token", "api_key", "apikey", "authorization", "cookie", "credential", "session")
    for item in argv:
        s = str(item)
        if redact_next:
            out.append("[REDACTED]")
            redact_next = False
            continue
        lowered = s.lower()
        if any(k in lowered for k in sensitive_keys):
            if "=" in s:
                key = s.split("=", 1)[0]
                out.append(key + "=[REDACTED]")
            elif ":" in s and not s.startswith("--"):
                # e.g. "Authorization: Bearer secret" as single arg
                key = s.split(":", 1)[0]
                out.append(key + ": [REDACTED]")
            else:
                # flag name like --password or -p; redact next value
                out.append(s)
                redact_next = True
            continue
        out.append(_redact_text(s))
    return out


def _cmdline(event: dict[str, Any]) -> str:
    argv = _redact_argv(_argv(event))
    if argv:
        return " ".join(argv)
    v = _arg_by_name(event, "cmdline", "command")
    return _redact_text(str(v)) if isinstance(v, str) else ""


def _pathname(event: dict[str, Any]) -> str:
    for name in ("pathname", "path", "binary", "file_path", "filename"):
        v = _arg_by_name(event, name)
        if isinstance(v, str) and v:
            return v
    pn = event.get("processName")
    return str(pn) if isinstance(pn, str) else ""


def _container(event: dict[str, Any]) -> dict[str, Any]:
    c = event.get("container")
    if isinstance(c, dict):
        return c
    return {}


def _k8s(event: dict[str, Any]) -> dict[str, Any]:
    k = event.get("kubernetes")
    if isinstance(k, dict):
        return k
    return {}


def _matched_policies(event: dict[str, Any]) -> list[str]:
    mp = event.get("matchedPolicies")
    if isinstance(mp, list):
        return [str(x) for x in mp]
    if isinstance(mp, str) and mp:
        return [mp]
    return []


def _workload_name(k8s: dict[str, Any], pod_name: str) -> str:
    for k in ("workloadName", "workload", "deploymentName", "app"):
        v = k8s.get(k)
        if isinstance(v, str) and v:
            return v
    parts = pod_name.split("-")
    if len(parts) >= 3:
        return "-".join(parts[:-2])
    return pod_name


def _identity(event: dict[str, Any]) -> dict[str, Any]:
    c = _container(event)
    k = _k8s(event)
    pod_name = str(k.get("podName") or k.get("pod_name") or "")
    ns = str(k.get("podNamespace") or k.get("namespace") or "")
    pod_uid = str(k.get("podUID") or k.get("pod_uid") or k.get("uid") or "")
    container_id = str(c.get("id") or c.get("containerId") or event.get("containerId") or "")
    image = str(c.get("imageName") or c.get("image") or "")
    image_digest = str(c.get("imageDigest") or c.get("image_digest") or "")
    container_name = str(c.get("name") or c.get("containerName") or "")
    workload = _workload_name(k, pod_name)
    return {
        "namespace": ns, "pod": pod_name, "pod_uid": pod_uid,
        "container_id": container_id, "image": image, "image_digest": image_digest,
        "container_name": container_name, "workload": workload,
    }


def _is_valid_sha256_digest(digest: str) -> bool:
    return bool(re.match(r"^sha256:[0-9a-fA-F]{64}$", digest or ""))


def _normalize_sha256_digest(value: Any) -> str:
    """Normalize repo-qualified or bare SHA-256 digests. Reject malformed values."""
    if not isinstance(value, str):
        return ""
    s = value.strip()
    if not s:
        return ""
    if "@sha256:" in s:
        hexpart = s.rsplit("@sha256:", 1)[1].strip()
        s = "sha256:" + hexpart.lower()
    elif re.fullmatch(r"[0-9a-fA-F]{64}", s):
        s = "sha256:" + s.lower()
    elif s.lower().startswith("sha256:"):
        hexpart = s.split(":", 1)[1].strip()
        s = "sha256:" + hexpart.lower()
    else:
        return ""
    return s if _is_valid_sha256_digest(s) else ""


def _is_full_container_id(value: Any) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9a-f]{64}", value.strip()))


def _is_protected(event: dict[str, Any], *, runtime_mode: str | None = None) -> tuple[bool, str]:
    mode = (runtime_mode or RUNTIME_MODE or "kubernetes").strip().lower()
    ident = _identity(event)

    if mode == "docker":
        # Native Docker mode: do not require Tracee policy name match (native events may have empty matchedPolicies).
        # Enforce trusted Docker identity/config strictly.
        expected_name = (EXPECTED_DOCKER_CONTAINER_NAME or "").strip()
        expected_id = (EXPECTED_DOCKER_CONTAINER_ID or "").strip().lower()
        expected_digest = _normalize_sha256_digest(EXPECTED_DOCKER_IMAGE_DIGEST)
        expected_repo = (EXPECTED_DOCKER_IMAGE_REPO or "").strip().lower()

        if not expected_name:
            return False, "missing_expected_container_name"
        if not _is_full_container_id(expected_id):
            return False, "missing_or_invalid_expected_container_id"
        if not expected_digest:
            return False, "missing_or_invalid_expected_image_digest"
        if not expected_repo:
            return False, "missing_expected_image_repo"

        if not ident["container_name"]:
            return False, "missing_container_name"
        if ident["container_name"] != expected_name:
            return False, "container_name_mismatch"

        event_id = (ident["container_id"] or "").strip().lower()
        if not _is_full_container_id(event_id):
            return False, "container_id_not_full"
        if event_id != expected_id:
            return False, "container_id_mismatch"

        event_digest = _normalize_sha256_digest(ident["image_digest"])
        if not event_digest:
            return False, "missing_or_invalid_image_digest"
        if event_digest != expected_digest:
            return False, "image_digest_mismatch"

        image_name = str(ident.get("image") or "").strip()
        digest_raw = str(ident.get("image_digest") or "").strip()

        # Exact repository comparison (no substring matching).
        image_repo = ""
        if "@" in image_name:
            repo_part, digest_part = image_name.rsplit("@", 1)
            image_repo = repo_part.strip().lower()
            digest_part_norm = _normalize_sha256_digest(digest_part)
            if not digest_part_norm:
                return False, "malformed_image_digest"
            if digest_part_norm != event_digest:
                return False, "image_digest_mismatch"
        else:
            # Accept common repo[:tag] form; compare repo exactly.
            image_repo = image_name.split(":", 1)[0].strip().lower()

        if image_repo != expected_repo:
            return False, "image_repo_mismatch"

        # Validate any repository prefix attached to the digest field as well.
        if digest_raw:
            if "@" in digest_raw:
                digest_repo, digest_part = digest_raw.rsplit("@", 1)
                if digest_repo.strip().lower() != expected_repo:
                    return False, "image_repo_mismatch"
                digest_part_norm = _normalize_sha256_digest(digest_part)
                if not digest_part_norm or digest_part_norm != event_digest:
                    return False, "malformed_image_digest"
            else:
                # bare digest must normalize to same value
                digest_part_norm = _normalize_sha256_digest(digest_raw)
                if not digest_part_norm or digest_part_norm != event_digest:
                    return False, "missing_or_invalid_image_digest"
        return True, "ok"

    if mode != "kubernetes":
        return False, "unknown_runtime_mode"

    # Kubernetes mode (default, preserved): mandatory named policy validation.
    policies = _matched_policies(event)
    allowed = {EXPECTED_POLICY}
    if not policies:
        return False, "missing_matched_policy"
    if not any(p in allowed for p in policies):
        return False, "matched_policy_mismatch"

    if ident["namespace"] != PROTECTED_NAMESPACE:
        return False, "namespace_mismatch"
    if ident["workload"] != PROTECTED_WORKLOAD:
        return False, "workload_mismatch"
    if ident["container_name"] and ident["container_name"] != PROTECTED_CONTAINER:
        return False, "container_name_mismatch"
    img = (ident["image"] + " " + ident["image_digest"]).lower()
    if ident["image"] and ("secure-container-sandbox" not in img and "phase2-sandbox" not in img):
        return False, "image_mismatch"
    if not ident["pod"]:
        return False, "missing_pod"
    if not ident["pod_uid"]:
        return False, "missing_pod_uid"
    if not ident["container_id"]:
        return False, "missing_container_id"
    return True, "ok"


def _fingerprint(alert: dict[str, Any]) -> str:
    parts = [
        str(alert.get("sensor") or ""), str(alert.get("rule") or ""), str(alert.get("namespace") or ""),
        str(alert.get("pod") or ""), str(alert.get("pod_uid") or ""), str(alert.get("container_id") or ""),
        str(alert.get("eventName") or alert.get("event_type") or ""), str(alert.get("process_binary") or ""),
        str(alert.get("process_arguments") or ""), str(alert.get("time") or ""), str(alert.get("target_path") or ""),
        str(alert.get("dest_addr") or ""), str(alert.get("dest_port") or ""),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


def _return_value(event: dict[str, Any]) -> int | None:
    rv = event.get("returnValue")
    if rv is None:
        rv = event.get("return_value")
    if rv is None:
        rv = _arg_by_name(event, "returnValue", "ret")
    try:
        if rv is None or isinstance(rv, bool):
            return None
        return int(rv)
    except Exception:
        return None


def _is_sensitive_path(path: str) -> bool:
    if not path:
        return False
    norm = path.replace("\\", "/")
    for p in SENSITIVE_PATHS:
        if norm == p:
            return True
        # directory boundary: /root/.ssh matches /root/.ssh/id_rsa but not /root/.ssh2
        if norm.startswith(p + "/"):
            return True
    return False


def _is_valid_ip(addr: Any) -> bool:
    if not isinstance(addr, str):
        return False
    s = addr.strip()
    if not s or s.lower() in {"none", "null", "<nil>", "0.0.0.0", "::", "::1", "127.0.0.1"}:
        # 0.0.0.0/:: are ambiguous bind-like values; localhost excluded. Treat as not alertable destination.
        return False
    try:
        ip = ipaddress.ip_address(s)
    except Exception:
        return False
    if ip.is_unspecified or ip.is_loopback:
        return False
    # Keep private/public routable destinations alertable; missing/malformed excluded.
    return ip.version in (4, 6)


def _port_valid(port: Any) -> bool:
    try:
        p = int(port)
    except Exception:
        return False
    return 0 < p <= 65535


def _extract_sockaddr(value: Any) -> tuple[str | None, int | None]:
    if not isinstance(value, dict):
        return None, None
    # Tracee may use sockaddr_in/sockaddr_in6 wrappers or flat fields.
    for key in ("sin_addr", "sin6_addr", "addr", "sa_addr"):
        addr = value.get(key)
        if isinstance(addr, dict):
            # sometimes nested {"s_addr": "..."} / {"in6_u": ...}
            for nested in ("s_addr", "addr", "address", "sin_addr", "sin6_addr"):
                if isinstance(addr.get(nested), str):
                    addr = addr.get(nested)
                    break
        if isinstance(addr, str) and addr.strip():
            port = value.get("sin_port") or value.get("sin6_port") or value.get("port")
            try:
                port = int(port) if port is not None else None
            except Exception:
                port = None
            return addr.strip(), port
    # fallback direct
    addr = value.get("dst") or value.get("ip")
    port = value.get("dst_port") or value.get("port")
    if isinstance(addr, str):
        try:
            port = int(port) if port is not None else None
        except Exception:
            port = None
        return addr.strip(), port
    return None, None


def _extract_dest(event: dict[str, Any]) -> tuple[str | None, int | None]:
    # Prefer explicit args.
    daddr = _arg_by_name(event, "dst", "dst_addr", "daddr", "remote_addr", "remote_address", "addr")
    dport = _arg_by_name(event, "dst_port", "dport", "port")
    addr = None
    port = None
    if isinstance(daddr, dict):
        addr, port = _extract_sockaddr(daddr)
    elif isinstance(daddr, str):
        addr = daddr.strip()
    if port is None and dport is not None:
        try:
            port = int(dport)
        except Exception:
            port = None
    # sockaddr style arg objects
    if not addr:
        for name in ("sockaddr", "addr", "sa"):
            sv = _arg_by_name(event, name)
            if isinstance(sv, dict):
                addr2, port2 = _extract_sockaddr(sv)
                if addr2:
                    addr, port = addr2, port2
                    break
    return addr, port


def _uid_gid_value(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        s = value.strip().lower()
        if s == "":
            return None
        try:
            return int(s, 16) if s.startswith("0x") else int(s)
        except Exception:
            return None
    if isinstance(value, dict):
        # common shapes: {"uid":0} / {"val":0}
        for k in ("uid", "gid", "val", "value", "id"):
            if k in value:
                return _uid_gid_value(value.get(k))
    return None


def _cred_uid(cred: Any, *keys: str) -> int | None:
    if not isinstance(cred, dict):
        return None
    for k in keys:
        if k in cred:
            v = _uid_gid_value(cred.get(k))
            if v is not None:
                return v
    return None


def _is_privilege_transition(old_cred: Any, new_cred: Any) -> bool:
    if not isinstance(old_cred, dict) or not isinstance(new_cred, dict):
        return False
    old_euid = _cred_uid(old_cred, "euid", "uid", "fsuid", "suid")
    new_euid = _cred_uid(new_cred, "euid", "uid", "fsuid", "suid")
    # explicit evidence only: non-root -> root
    if old_euid is not None and new_euid == 0 and old_euid != 0:
        return True
    # also allow explicit root capability gain pattern if present
    old_caps = old_cred.get("cap_effective") or old_cred.get("capEff")
    new_caps = new_cred.get("cap_effective") or new_cred.get("capEff")
    if old_euid is not None and old_euid != 0 and isinstance(old_caps, (int, str)) and isinstance(new_caps, (int, str)):
        # heuristic: capability value increased to non-zero from zero-like
        try:
            oc = int(old_caps, 16) if isinstance(old_caps, str) and old_caps.startswith("0x") else int(old_caps)
            nc = int(new_caps, 16) if isinstance(new_caps, str) and new_caps.startswith("0x") else int(new_caps)
            if oc == 0 and nc > 0 and new_euid in (0, None):
                return True
        except Exception:
            pass
    return False


def _base_alert(rule: str, event: dict[str, Any], event_time: str, detail: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    ident = _identity(event)
    pathname = _pathname(event)
    cmdline = _cmdline(event)
    mitre = MITRE_ATTACK_MAP[rule]
    detail = _redact_text(str(detail))
    meta = event.get("_scs_evidence") if isinstance(event.get("_scs_evidence"), dict) else {}
    original_ts = meta.get("original_event_timestamp")
    if not original_ts:
        ots = _parse_time(event.get("timestamp") or event.get("time"))
        original_ts = ots.isoformat() if ots is not None else None
    # Default: no trusted metadata -> keep event timestamp as effective/source.
    effective_ts = event_time
    ts_source = "event_timestamp"
    capture_ts = None
    drift_seconds = None
    if meta and meta.get("timestamp_source") == "docker_capture_timestamp":
        effective_ts = meta.get("effective_timestamp") or event_time
        ts_source = "docker_capture_timestamp"
        capture_ts = meta.get("capture_timestamp")
        drift_seconds = meta.get("timestamp_drift_seconds")
    alert = {
        "time": event_time,
        "rule": rule,
        "severity": SANDBOX_RULES[rule],
        "output": detail,
        "container": ident["container_name"] or PROTECTED_CONTAINER,
        "image": ident["image"] or None,
        "namespace": ident["namespace"],
        "pod": ident["pod"],
        "tags": ["sandbox", "runtime", "tracee", str(event.get("eventName") or "")],
        "mitre_tactic": mitre["tactic"],
        "mitre_technique": mitre["technique"],
        "mitre_description": mitre["description"],
        "normalized": True,
        "detection_time": _utcnow().isoformat(),
        "sensor": SENSOR_NAME,
        "event_type": event.get("eventName"),
        "eventName": event.get("eventName"),
        "matched_policies": _matched_policies(event),
        "process_binary": pathname or event.get("processName"),
        "process_arguments": cmdline or None,
        "pod_uid": ident["pod_uid"],
        "container_id": ident["container_id"],
        "workload": ident["workload"],
        "image_identity": ident["image"],
        "image_digest": ident["image_digest"] or None,
        "user_id": event.get("userId"),
        "original_event_timestamp": original_ts,
        "effective_timestamp": effective_ts,
        "timestamp_source": ts_source,
        "capture_timestamp": capture_ts,
        "timestamp_drift_seconds": drift_seconds,
    }
    if extra:
        alert.update(extra)
        # ensure output/process_arguments stay redacted after merge
        if isinstance(alert.get("output"), str):
            alert["output"] = _redact_text(alert["output"])
        if isinstance(alert.get("process_arguments"), str):
            alert["process_arguments"] = _redact_text(alert["process_arguments"])
    alert["fingerprint"] = _fingerprint(alert)
    return alert


def _apply_rule_priority(alert: dict[str, Any], secondary_rules: list[str]) -> dict[str, Any]:
    if not secondary_rules:
        return alert
    # preserve primary (must be CRITICAL when mixed with lower in our usage); retain secondaries
    uniq = []
    for r in secondary_rules:
        if r and r != alert.get("rule") and r not in uniq:
            uniq.append(r)
    if uniq:
        alert["secondary_rules"] = uniq
        # If any secondary is higher severity (unlikely), promote but keep explicit secondary list.
        best = alert.get("rule")
        best_rank = SEVERITY_RANK.get(str(alert.get("severity")), 0)
        for r in uniq:
            sev = SANDBOX_RULES.get(r)
            rank = SEVERITY_RANK.get(str(sev), 0)
            if rank > best_rank and sev:
                # promote by swapping (keep original as secondary)
                demoted = best
                alert["rule"] = r
                alert["severity"] = sev
                alert["secondary_rules"] = [x for x in [demoted] + uniq if x != r]
                best = r
                best_rank = rank
    return alert


def classify_tracee_event(event: dict[str, Any], *, cutover_time: str | None = None, reject_stale: bool = True,
                          stale_ttl_seconds: int = STALE_EVENT_TTL_SECONDS, runtime_mode: str | None = None,
                          trust_capture_timestamp: bool = False) -> dict[str, Any] | None:
    ok, _reason = _is_protected(event, runtime_mode=runtime_mode)
    if not ok:
        return None
    event_name = str(event.get("eventName") or "")
    original_ts = _parse_time(event.get("timestamp") or event.get("time"))
    ts, ts_source, trusted_meta = _effective_event_time(event, trust_capture_timestamp=trust_capture_timestamp)
    if ts is None:
        return None
    event_time = ts.isoformat()
    # Expose only validated/trusted metadata for downstream alert construction.
    if trusted_meta is not None:
        event = dict(event)
        event["_scs_evidence"] = trusted_meta
    elif "_scs_evidence" in event:
        event = dict(event)
        event.pop("_scs_evidence", None)
    if reject_stale and is_stale_event_time(event_time, ttl_seconds=stale_ttl_seconds):
        return None
    if is_before_cutover(event_time, cutover_time):
        return None

    pathname = _pathname(event)
    process_name = str(event.get("processName") or "")
    argv = _argv(event)
    binary = _basename(pathname) or process_name
    effective_binary, busybox_applet = _effective_exec_binary(pathname, process_name, argv)
    cmdline = _cmdline(event)
    full = f"{pathname} {cmdline}".strip().lower()
    rv = _return_value(event)

    if event_name == "sched_process_exec":
        is_encoded = any(m in full for m in ENCODED_MARKERS) or ("echo " in full and "| base64" in full)
        secondary: list[str] = []
        # CRITICAL shell spawn must not be downgraded by overlapping warning rules.
        if effective_binary in SHELL_BINARIES:
            extra = {"operation": "process_exec", "operation_result": "observed"}
            if busybox_applet:
                extra["busybox_applet"] = busybox_applet
            if is_encoded:
                secondary.append("Sandbox Encoded Command Execution")
            alert = _base_alert("Sandbox Shell Spawned", event, event_time,
                f"Shell spawned inside sandbox container (binary={pathname} process={process_name} applet={busybox_applet or effective_binary} cmdline={cmdline})",
                extra)
            return _apply_rule_priority(alert, secondary)
        if is_encoded:
            return _base_alert("Sandbox Encoded Command Execution", event, event_time,
                f"Encoded command execution inside sandbox container (binary={pathname} cmdline={cmdline})",
                {"operation": "process_exec", "operation_result": "observed"})
        if effective_binary in PACKAGE_MANAGERS:
            extra = {"operation": "process_exec", "operation_result": "observed"}
            if busybox_applet: extra["busybox_applet"] = busybox_applet
            return _base_alert("Sandbox Package Manager Execution", event, event_time,
                f"Package manager executed inside sandbox container (binary={pathname} applet={effective_binary} cmdline={cmdline})",
                extra)
        if effective_binary in UNEXPECTED_BINARIES:
            extra = {"operation": "process_exec", "operation_result": "observed"}
            if busybox_applet: extra["busybox_applet"] = busybox_applet
            return _base_alert("Sandbox Unexpected Binary Execution", event, event_time,
                f"Unexpected tooling executed inside sandbox container (binary={pathname} applet={effective_binary} cmdline={cmdline})",
                extra)
        if effective_binary in ESCALATION_BINARIES:
            extra = {"operation": "process_exec", "operation_result": "attempt_observed"}
            if busybox_applet: extra["busybox_applet"] = busybox_applet
            return _base_alert("Sandbox Privilege Escalation Attempt", event, event_time,
                f"Privilege escalation binary executed inside sandbox container (binary={pathname} applet={effective_binary} cmdline={cmdline})",
                extra)
        if pathname.startswith(WRITABLE_PREFIXES) or "/tmp/" in pathname or "/dev/shm/" in pathname or "/var/tmp/" in pathname:
            return _base_alert("Sandbox Binary from Writable Path", event, event_time,
                f"Binary executed from writable path inside sandbox container (binary={pathname} cmdline={cmdline})",
                {"operation": "process_exec", "operation_result": "observed"})
        return None

    if event_name in ("security_file_open", "security_file_openat", "open", "openat", "openat2", "magic_write", "security_inode_rename"):
        path = str(_arg_by_name(event, "pathname", "path", "filename", "name") or pathname or "")
        if not _is_sensitive_path(path):
            return None
        # returnValue: 0 usually success for open* syscalls (fd>=0) or 0 for security_file_open checks; negative means denied/error.
        # For openat/openat2, success is non-negative fd; denied is negative errno.
        result = "attempt_observed"
        if rv is not None:
            if event_name in ("openat", "openat2"):
                result = "success" if rv >= 0 else "denied"
            else:
                # security_file_open/magic_write: 0 can mean allowed; negative denied. Keep conservative.
                result = "denied" if rv < 0 else "observed"
        return _base_alert("Sandbox Sensitive File Access", event, event_time,
            f"Sensitive file access inside sandbox container (event={event_name} path={path} result={result})",
            {"operation": event_name, "operation_result": result, "target_path": path, "return_value": rv})

    if event_name in ("security_socket_connect", "net_tcp_connect", "net_flow_tcp_begin", "net_packet_tcp"):
        daddr, dport = _extract_dest(event)
        if not _is_valid_ip(daddr):
            return None
        if dport is not None and not _port_valid(dport):
            # malformed port -> ignore
            return None
        # Tracee connect/syscall events represent attempts; do not claim success.
        result = "attempt_observed"
        if rv is not None and rv < 0:
            result = "attempt_denied"
        return _base_alert("Sandbox Network Connection Attempt", event, event_time,
            f"Network connection attempt from sandbox container (event={event_name} daddr={daddr} dport={dport} result={result})",
            {"operation": event_name, "operation_result": result, "dest_addr": daddr, "dest_port": dport, "return_value": rv})

    if event_name in ("setuid", "setgid", "setresuid"):
        # Handle attempts targeting root identity only. Avoid routine init noise by requiring root-targeting arg.
        target_uid = None
        if event_name in ("setuid", "setgid"):
            target_uid = _uid_gid_value(_arg_by_name(event, "uid", "gid", "id"))
        else:
            # setresuid: any of ruid/euid/suid set to 0 is root-targeting
            for name in ("ruid", "euid", "suid", "uid"):
                v = _uid_gid_value(_arg_by_name(event, name))
                if v == 0:
                    target_uid = 0
                    break
                if v is not None and target_uid is None:
                    target_uid = v
        if target_uid != 0:
            return None
        # Distinguish denied/success. If unknown, treat as attempt.
        result = "attempt_observed"
        if rv is not None:
            result = "success" if rv == 0 else "denied"
        # Avoid routine initialization false positives:
        # - denied root-targeting attempt is always suspicious
        # - success/unknown only when caller was not already root (explicit escalation evidence)
        caller_uid = _uid_gid_value(event.get("userId"))
        if result != "denied":
            if caller_uid == 0:
                return None
            if caller_uid is None:
                # No caller evidence; fail safe (do not guess escalation).
                return None
        return _base_alert("Sandbox Privilege Escalation Attempt", event, event_time,
            f"Privilege identity change targeting root inside sandbox container (event={event_name} target={target_uid} result={result})",
            {"operation": event_name, "operation_result": result, "target_uid": target_uid, "return_value": rv, "caller_uid": caller_uid})

    if event_name == "commit_creds":
        old_cred = _arg_by_name(event, "old_cred", "old", "old_credentials")
        new_cred = _arg_by_name(event, "new_cred", "new", "new_credentials")
        if not _is_privilege_transition(old_cred, new_cred):
            return None
        old_euid = _cred_uid(old_cred, "euid", "uid", "fsuid", "suid") if isinstance(old_cred, dict) else None
        new_euid = _cred_uid(new_cred, "euid", "uid", "fsuid", "suid") if isinstance(new_cred, dict) else None
        result = "observed"
        if rv is not None:
            result = "success" if rv == 0 else "denied"
        return _base_alert("Sandbox Privilege Escalation Attempt", event, event_time,
            f"Privilege transition detected in commit_creds (old_euid={old_euid} new_euid={new_euid} result={result})",
            {"operation": event_name, "operation_result": result, "old_euid": old_euid, "new_euid": new_euid, "return_value": rv})

    # security_bprm_check: intentionally NOT classified as privilege escalation unconditionally.
    # It is a common execution hook; without explicit privilege-transition evidence it is too noisy.
    return None


def load_cutover_time(path: Path) -> str | None:
    if not path.exists():
        return None
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if isinstance(obj, dict):
        v = obj.get("cutover_time") or obj.get("cutover_utc")
        return str(v) if v else None
    return None
