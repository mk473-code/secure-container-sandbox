#!/usr/bin/env python3
"""Phase 2 Tetragon runtime event adapter for the Secure Container Sandbox.

Parses Tetragon JSON export events and normalizes them into the same alert
schema used by monitoring/detector.py and monitoring/response.py.

This module is additive: Falco parsing/classification remains in detector.py.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Canonical rule names / MITRE map (kept in sync with detector.py).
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
STALE_EVENT_TTL_SECONDS = 86400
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

SENSOR_NAME = "tetragon"
PROTECTED_NAMESPACE = "secure-container-sandbox"
PROTECTED_WORKLOAD = "secure-container-sandbox"
PROTECTED_CONTAINER = "sandbox-app"

SHELL_BINARIES = {"bash", "sh", "dash", "ash", "zsh", "fish", "ksh", "csh", "tcsh"}
PACKAGE_MANAGERS = {"apt", "apt-get", "dpkg", "yum", "dnf", "rpm", "apk", "pip", "pip3"}
UNEXPECTED_BINARIES = {"nc", "ncat", "netcat", "socat", "nmap", "tcpdump", "wget", "curl", "perl"}
ESCALATION_BINARIES = {"sudo", "su", "pkexec", "runas"}
SENSITIVE_PATHS = ("/etc/shadow", "/etc/sudoers", "/root/.ssh", "/root/.bash_history")
WRITABLE_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/")
ENCODED_MARKERS = ("base64 -d", "base64 --decode")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        # Tetragon may emit nanoseconds/seconds; handle conservatively.
        ts = float(value)
        if ts > 1e12:  # nanoseconds
            ts = ts / 1e9
        elif ts > 1e10:  # milliseconds
            ts = ts / 1e3
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        except Exception:
            return None
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        # Strict-ish ISO8601 parse; require date+time.
        if "T" not in s and " " not in s:
            return None
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return None
        if dt.tzinfo is None:
            # Treat naive as UTC only when explicitly parseable; caller may reject.
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    return None


def is_stale_event_time(event_time: str | None, ttl_seconds: int = STALE_EVENT_TTL_SECONDS) -> bool:
    dt = _parse_time(event_time)
    if dt is None:
        return False
    age = (_utcnow() - dt).total_seconds()
    if age < -300:  # far-future clock skew
        return True
    return age > ttl_seconds


def is_before_cutover(event_time: str | None, cutover_time: str | None) -> bool:
    if not cutover_time:
        return False
    et = _parse_time(event_time)
    ct = _parse_time(cutover_time)
    if et is None or ct is None:
        return False
    return et < ct


def parse_tetragon_event(line: str) -> dict[str, Any] | None:
    line = (line or "").strip()
    if not line or not line.startswith("{"):
        return None
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    # Tetragon export lines contain one of these top-level event keys.
    event_keys = {
        "process_exec", "process_exit", "process_kprobe", "process_tracepoint",
        "process_loader", "process_uprobe",
    }
    if not any(k in obj for k in event_keys):
        return None
    return obj


def _get(d: Any, *path: str) -> Any:
    cur = d
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def _basename(path: str | None) -> str:
    if not path:
        return ""
    return path.replace("\\", "/").rstrip("/").split("/")[-1]


def _event_type(event: dict[str, Any]) -> str:
    for k in ("process_exec", "process_exit", "process_kprobe", "process_tracepoint", "process_loader", "process_uprobe"):
        if k in event:
            return k
    return "unknown"


def _event_body(event: dict[str, Any]) -> dict[str, Any]:
    body = event.get(_event_type(event))
    return body if isinstance(body, dict) else {}


def _process_obj(event: dict[str, Any]) -> dict[str, Any]:
    body = _event_body(event)
    proc = body.get("process")
    if isinstance(proc, dict):
        return proc
    # Some events may carry process under different key.
    return {}


def _parent_obj(event: dict[str, Any]) -> dict[str, Any]:
    body = _event_body(event)
    parent = body.get("parent")
    return parent if isinstance(parent, dict) else {}


def _pod_obj(event: dict[str, Any]) -> dict[str, Any]:
    proc = _process_obj(event)
    pod = proc.get("pod")
    return pod if isinstance(pod, dict) else {}


def _binary(proc: dict[str, Any]) -> str:
    return str(proc.get("binary") or "")


def _args(proc: dict[str, Any]) -> str:
    args = proc.get("arguments")
    if isinstance(args, str):
        return args
    if isinstance(args, list):
        return " ".join(str(a) for a in args)
    return ""


def _image_ref(pod: dict[str, Any], proc: dict[str, Any]) -> str:
    # Prefer pod container image fields if present.
    for key in ("image", "image_name", "container_image"):
        v = pod.get(key)
        if isinstance(v, str) and v:
            return v
    # Tetragon process may include docker/container image id/name in some configs.
    v = proc.get("image")
    if isinstance(v, str):
        return v
    return ""


def _workload(pod: dict[str, Any]) -> str:
    # Tetragon pod usually has workload/workload_kind; fallback to pod name prefix.
    wl = pod.get("workload")
    if isinstance(wl, str) and wl:
        return wl
    pod_name = str(pod.get("name") or "")
    # deployment pod name pattern: <deploy>-<rs>-<pod>
    parts = pod_name.split("-")
    if len(parts) >= 3:
        return "-".join(parts[:-2])
    return pod_name


def _container_name(pod: dict[str, Any], proc: dict[str, Any]) -> str | None:
    for src in (pod, proc):
        v = src.get("container_name") or src.get("container")
        if isinstance(v, str) and v:
            return v
        if isinstance(v, dict) and isinstance(v.get("name"), str):
            return v.get("name")
    return None


def _container_id(pod: dict[str, Any], proc: dict[str, Any]) -> str | None:
    for src in (pod, proc):
        v = src.get("container_id") or src.get("containerId")
        if isinstance(v, str) and v:
            return v
        if isinstance(v, dict):
            cid = v.get("id")
            if isinstance(cid, str) and cid:
                return cid
    return None


def _exec_id(proc: dict[str, Any], body: dict[str, Any]) -> str | None:
    for src in (proc, body):
        v = src.get("exec_id")
        if isinstance(v, str) and v:
            return v
    return None


def _pod_uid(pod: dict[str, Any]) -> str | None:
    for key in ("pod_uid", "uid"):
        v = pod.get(key)
        if isinstance(v, str) and v:
            return v
    return None


def _namespace(pod: dict[str, Any]) -> str | None:
    ns = pod.get("namespace")
    return ns if isinstance(ns, str) and ns else None


def _is_protected_workload(event: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    proc = _process_obj(event)
    pod = _pod_obj(event)
    ns = _namespace(pod)
    workload = _workload(pod)
    container = _container_name(pod, proc)
    image = _image_ref(pod, proc)
    # Strict scope: must be in protected namespace and map to protected workload/container.
    if ns != PROTECTED_NAMESPACE:
        return False, {"reason": "namespace_mismatch", "namespace": ns, "workload": workload}
    if workload != PROTECTED_WORKLOAD:
        return False, {"reason": "workload_mismatch", "namespace": ns, "workload": workload}
    if container not in (None, "", PROTECTED_CONTAINER):
        # If container is known and different, ignore.
        return False, {"reason": "container_mismatch", "container": container}
    # Image identity is recorded; do not require exact digest match here but prefer sandbox image markers.
    if image and ("secure-container-sandbox" not in image and "phase2-sandbox" not in image):
        # If image clearly not sandbox, ignore.
        return False, {"reason": "image_mismatch", "image": image}
    return True, {"namespace": ns, "workload": workload, "container": container or PROTECTED_CONTAINER, "image": image}


def _action(event: dict[str, Any]) -> str:
    body = _event_body(event)
    action = body.get("action")
    return str(action) if isinstance(action, str) else ""


def _kprobe_args(event: dict[str, Any]) -> list[dict[str, Any]]:
    body = _event_body(event)
    args = body.get("args")
    return [a for a in args if isinstance(a, dict)] if isinstance(args, list) else []


def _kprobe_function(event: dict[str, Any]) -> str:
    body = _event_body(event)
    fn = body.get("function_name") or body.get("functionName")
    return str(fn) if isinstance(fn, str) else ""


def _arg_value(arg: dict[str, Any]) -> Any:
    # Tetragon args have typed fields like string_arg, int_arg, file_arg etc.
    for k in ("string_arg", "path_arg", "file_arg", "int_arg", "uint_arg", "sock_arg", "linux_binprm_arg"):
        if k in arg:
            return arg[k]
    return None


def _file_path_from_args(event: dict[str, Any]) -> str | None:
    for arg in _kprobe_args(event):
        v = _arg_value(arg)
        if isinstance(v, dict):
            p = v.get("path") or v.get("name")
            if isinstance(p, str) and p:
                return p
        if isinstance(v, str) and v.startswith("/"):
            return v
    return None


def _sock_info(event: dict[str, Any]) -> dict[str, Any] | None:
    for arg in _kprobe_args(event):
        v = arg.get("sock_arg")
        if isinstance(v, dict):
            return v
    return None


def _base_alert(rule: str, event: dict[str, Any], event_time: str, detail: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    proc = _process_obj(event)
    parent = _parent_obj(event)
    pod = _pod_obj(event)
    body = _event_body(event)
    ns = _namespace(pod)
    pod_name = str(pod.get("name") or "") or None
    container = _container_name(pod, proc) or PROTECTED_CONTAINER
    image = _image_ref(pod, proc) or None
    workload = _workload(pod) or None
    binary = _binary(proc) or None
    args = _args(proc)
    exec_id = _exec_id(proc, body)
    parent_exec_id = _exec_id(parent, {})
    pod_uid = _pod_uid(pod)
    container_id = _container_id(pod, proc)
    mitre = MITRE_ATTACK_MAP.get(rule, {"tactic": "Unknown", "technique": "T0000 - Unknown", "description": "No MITRE ATT&CK mapping available."})
    alert = {
        "time": event_time,
        "rule": rule,
        "severity": SANDBOX_RULES.get(rule, "WARNING"),
        "output": detail,
        "container": container,
        "image": image,
        "namespace": ns,
        "pod": pod_name,
        "tags": ["sandbox", "runtime", "tetragon", _event_type(event)],
        "mitre_tactic": mitre["tactic"],
        "mitre_technique": mitre["technique"],
        "mitre_description": mitre["description"],
        "normalized": True,
        "detection_time": _utcnow().isoformat(),
        "sensor": SENSOR_NAME,
        "event_type": _event_type(event),
        "event_action": _action(event) or None,
        "exec_id": exec_id,
        "parent_exec_id": parent_exec_id,
        "process_binary": binary,
        "process_arguments": args or None,
        "pod_uid": pod_uid,
        "container_id": container_id,
        "workload": workload,
        "image_identity": image,
    }
    if extra:
        alert.update(extra)
    alert["fingerprint"] = fingerprint_tetragon_alert(alert)
    return alert


def fingerprint_tetragon_alert(alert: dict[str, Any]) -> str:
    # Prefer stable event identity to avoid duplicate response on re-ingest,
    # but include rule so same exec triggering multiple rules remains distinct.
    # Do NOT include full mutable output; do include exec_id/event_type/time.
    parts = [
        str(alert.get("sensor") or ""),
        str(alert.get("rule") or ""),
        str(alert.get("namespace") or ""),
        str(alert.get("pod") or ""),
        str(alert.get("workload") or ""),
        str(alert.get("exec_id") or ""),
        str(alert.get("event_type") or ""),
        str(alert.get("process_binary") or ""),
        str(alert.get("process_arguments") or ""),
        str(alert.get("time") or ""),
        str(alert.get("event_action") or ""),
    ]
    # If exec_id missing, add container/pod uid and output hash fallback to reduce over-collapse.
    if not alert.get("exec_id"):
        parts.extend([
            str(alert.get("pod_uid") or ""),
            str(alert.get("container_id") or ""),
            hashlib.sha256(str(alert.get("output") or "").encode("utf-8")).hexdigest()[:16],
        ])
    key = "|".join(parts)
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def classify_tetragon_event(event: dict[str, Any], *, cutover_time: str | None = None,
                            reject_stale: bool = True,
                            stale_ttl_seconds: int = STALE_EVENT_TTL_SECONDS) -> dict[str, Any] | None:
    scoped, _scope = _is_protected_workload(event)
    if not scoped:
        return None

    et = _event_type(event)
    body = _event_body(event)
    proc = _process_obj(event)
    binary_path = _binary(proc)
    binary = _basename(binary_path)
    args = _args(proc)
    cmdline = (binary_path + (" " + args if args else "")).strip()

    # Event time: prefer body.time / event.time
    event_time_dt = _parse_time(body.get("time")) or _parse_time(event.get("time")) or _parse_time(proc.get("start_time"))
    if event_time_dt is None:
        # Strict: cannot validate timestamp -> reject for response safety.
        return None
    event_time = event_time_dt.isoformat()

    if reject_stale and is_stale_event_time(event_time, ttl_seconds=stale_ttl_seconds):
        return None
    if is_before_cutover(event_time, cutover_time):
        return None

    # process_exec-based detections
    if et == "process_exec":
        lowered = cmdline.lower()
        is_encoded = any(m in lowered for m in ENCODED_MARKERS) or ("echo " in lowered and "| base64" in lowered)
        # CRITICAL shell spawn must not be downgraded by overlapping warning rules.
        if binary in SHELL_BINARIES:
            extra = {"operation": "process_exec", "operation_result": "observed"}
            if is_encoded:
                extra["also_matches"] = "Sandbox Encoded Command Execution"
            return _base_alert(
                "Sandbox Shell Spawned", event, event_time,
                f"Shell spawned inside sandbox container (binary={binary_path} args={args} exec_id={_exec_id(proc, body)})",
                extra,
            )
        if is_encoded:
            return _base_alert(
                "Sandbox Encoded Command Execution", event, event_time,
                f"Encoded command execution inside sandbox container (binary={binary_path} args={args})",
                {"operation": "process_exec", "operation_result": "observed"},
            )

        if binary in PACKAGE_MANAGERS:
            return _base_alert(
                "Sandbox Package Manager Execution", event, event_time,
                f"Package manager executed inside sandbox container (binary={binary_path} args={args})",
                {"operation": "process_exec", "operation_result": "observed"},
            )

        if binary in UNEXPECTED_BINARIES:
            return _base_alert(
                "Sandbox Unexpected Binary Execution", event, event_time,
                f"Unexpected tooling executed inside sandbox container (binary={binary_path} args={args})",
                {"operation": "process_exec", "operation_result": "observed"},
            )

        if binary in ESCALATION_BINARIES:
            return _base_alert(
                "Sandbox Privilege Escalation Attempt", event, event_time,
                f"Privilege escalation attempted inside sandbox container (binary={binary_path} args={args})",
                {"operation": "process_exec", "operation_result": "attempt_observed"},
            )

        if binary_path.startswith(WRITABLE_PREFIXES) or "/tmp/" in binary_path or "/dev/shm/" in binary_path or "/var/tmp/" in binary_path:
            return _base_alert(
                "Sandbox Binary from Writable Path", event, event_time,
                f"Binary executed from writable path inside sandbox container (binary={binary_path} args={args})",
                {"operation": "process_exec", "operation_result": "observed"},
            )

        return None

    # kprobe/tracepoint detections (policy-driven)
    if et in ("process_kprobe", "process_tracepoint"):
        fn = _kprobe_function(event).lower()
        action = _action(event).lower()
        # Sensitive file access (syscall entry = attempt; include denied attempts)
        path = _file_path_from_args(event)
        if path and any(path == p or path.startswith(p + "/") or p == path for p in SENSITIVE_PATHS):
            is_syscall_entry = fn.startswith("__x64_sys_") or fn.startswith("__arm64_sys_") or et == "process_tracepoint"
            result = "attempt_observed" if (is_syscall_entry or not action or "post" not in action.lower()) else "observed"
            return _base_alert(
                "Sandbox Sensitive File Access", event, event_time,
                f"Sensitive file access attempt inside sandbox container (function={fn} path={path} action={action or 'unknown'} result={result})",
                {"operation": fn or et, "operation_result": result, "target_path": path},
            )

        # Network connect attempt (entry = attempt; do not claim success)
        sock = _sock_info(event)
        if sock or "tcp_connect" in fn or fn.endswith("connect"):
            daddr = None
            dport = None
            family = None
            if isinstance(sock, dict):
                daddr = sock.get("daddr") or sock.get("saddr")
                dport = sock.get("dport") or sock.get("sport")
                family = sock.get("family")
            if str(daddr) in ("127.0.0.1", "::1", "0.0.0.0", "", "None"):
                return None
            return _base_alert(
                "Sandbox Network Connection Attempt", event, event_time,
                f"Network connection attempt from sandbox container (function={fn} daddr={daddr} dport={dport} family={family} action={action or 'unknown'} result=attempt_observed)",
                {"operation": fn or et, "operation_result": "attempt_observed", "dest_addr": daddr, "dest_port": dport},
            )

        # Privilege escalation attempt via syscalls (entry = attempt_observed)
        if any(x in fn for x in ("sys_setuid", "sys_setgid", "sys_setresuid", "sys_setresgid", "sys_capset", "commit_creds")):
            # Policy should pre-filter to uid/gid 0 targets; adapter remains defensive.
            return _base_alert(
                "Sandbox Privilege Escalation Attempt", event, event_time,
                f"Privilege escalation syscall attempt inside sandbox container (function={fn} action={action or 'unknown'} result=attempt_observed)",
                {"operation": fn or et, "operation_result": "attempt_observed"},
            )

        return None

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
