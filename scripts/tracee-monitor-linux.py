#!/usr/bin/env python3
"""Native Linux Tracee collector for Phase 2 (NO automated destructive response by default).

Reads Tracee JSON logs from kubectl (native k8s) with bounded retries, flock lock,
checkpoint, overflow detection, rotation/restart handling, and mandatory cutover validation.
Sensitive runtime files are created with restrictive permissions. Raw unredacted capture is
not persisted by default.

Design:
- Bounded streaming: docker logs / kubectl logs reads are bounded by max_bytes/max_lines
  during subprocess execution (not merely truncated after buffering).
- SQLite dedup: durable shared store with replay; no silent identity eviction.
- Workload identity: every event's container.id and container.imageDigest are validated
  against the protected sandbox identity from live Docker inspection.
- Privilege separation: root performs Docker inspection and bounded collection; evidence
  publication runs as UID 100/GID 101 via the detector.
- Lock: exclusive FileLock held throughout collection.
- Checkpoint: advanced only across fully consumed capture ranges or after confirmed
  publication of eligible events. Never advances past unread records.
- Destructive response: intentionally disabled.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

try:
    import fcntl  # type: ignore
except Exception:  # pragma: no cover (non-Linux dev)
    fcntl = None

ROOT = Path(__file__).resolve().parents[1]
COLLECTION_MODE = os.environ.get("TRACEE_COLLECTION_MODE", "kubernetes").strip().lower()  # kubernetes|docker
KIND_CONTEXT = os.environ.get("KIND_CONTEXT", "kind-scs-phase2")
EXPECTED_API = os.environ.get("EXPECTED_API_SERVER", "https://127.0.0.1:6443")
NAMESPACE = os.environ.get("TRACEE_NAMESPACE", "tracee")
SELECTOR = os.environ.get("TRACEE_SELECTOR", "ds/tracee")
# Docker mode
DOCKER_BIN = os.environ.get("DOCKER_BIN", "docker")
TRACEE_CONTAINER = os.environ.get("TRACEE_CONTAINER", "scs-phase2-tracee")
SANDBOX_CONTAINER = os.environ.get("SCS_DOCKER_SANDBOX_CONTAINER", "scs-phase2-sandbox")
EXPECTED_DOCKER_CONTEXT = os.environ.get("SCS_DOCKER_EXPECTED_CONTEXT", "default")
EXPECTED_DOCKER_ENGINE_ID = os.environ.get("SCS_DOCKER_EXPECTED_ENGINE_ID", "").strip()
EXPECTED_SANDBOX_IMAGE_REPO = os.environ.get("SCS_DOCKER_SANDBOX_IMAGE_REPO", "secure-container-sandbox")


def _default_state_dir() -> Path:
    explicit = os.environ.get("TRACEE_STATE_DIR")
    if explicit:
        return Path(explicit)
    if os.name == "posix":
        # Privileged collector state must live under trusted root-owned host storage.
        return Path("/var/lib/scs-phase2/tracee/state")
    return ROOT / "monitoring" / "alerts"


STATE_DIR = _default_state_dir()
# Collector-specific logs are privileged/private; do not mix with app-writable logs.
LOG_DIR = Path(os.environ.get("TRACEE_LOG_DIR", str(Path("/var/lib/scs-phase2/tracee/logs") if os.name == "posix" else (ROOT / "logs"))))
STATE_FILE = Path(os.environ.get("TRACEE_STATE_FILE", str(STATE_DIR / "tracee-monitor-state.json")))
# Evidence publication targets (RC13-mounted). Must remain the existing mounted paths.
ALERT_LOG = Path(os.environ.get("TRACEE_ALERT_LOG", str(ROOT / "monitoring" / "alerts" / "alert-log.jsonl")))
INCIDENT_LOG = Path(os.environ.get("TRACEE_INCIDENT_LOG", str(ROOT / "monitoring" / "incidents" / "incident-log.jsonl")))
# Cutover must be in protected host-side state storage (separate from app-writable evidence).
CUTOVER_FILE = Path(os.environ.get("TRACEE_CUTOVER_FILE", str(STATE_DIR / "tracee-cutover.json")))
RETRY_DIR = Path(os.environ.get("TRACEE_RETRY_DIR", str(STATE_DIR / "response-retry")))
LOCK_FILE = Path(os.environ.get("TRACEE_LOCK_FILE", str(STATE_DIR / "tracee-monitor.lock")))
LOG_FILE = Path(os.environ.get("TRACEE_MONITOR_LOG", str(LOG_DIR / "tracee-monitor.log")))
REDACTED_STREAM_FILE = Path(os.environ.get("TRACEE_REDACTED_STREAM_FILE", str(STATE_DIR / "tracee-stream.redacted.jsonl")))
# Raw capture is disabled by default to avoid persisting unnecessary sensitive data.
SAVE_RAW_CAPTURE = os.environ.get("TRACEE_SAVE_RAW_CAPTURE", "false").lower() == "true"
RAW_CAPTURE_FILE = Path(os.environ.get("TRACEE_RAW_CAPTURE_FILE", str(STATE_DIR / "tracee-raw-capture.redacted.jsonl")))
DEDUP_DB = Path(os.environ.get("TRACEE_DEDUP_DB", str(STATE_DIR / "tracee-dedup.sqlite3")))

MAX_LINES = int(os.environ.get("TRACEE_MAX_LINES", "2000"))
MAX_LINES_HARD_CAP = int(os.environ.get("TRACEE_MAX_LINES_HARD_CAP", "20000"))
MAX_BYTES = int(os.environ.get("TRACEE_MAX_BYTES", str(2 * 1024 * 1024)))
MAX_BYTES_HARD_CAP = int(os.environ.get("TRACEE_MAX_BYTES_HARD_CAP", str(16 * 1024 * 1024)))
# Dedicated exit code: recoverable collection overflow/backlog progress where no events were skipped
# and state was persisted safely. Distinct from infra failures (2) and unrecoverable failures (1).
EXIT_RECOVERABLE_OVERFLOW = 10
SINCE_SECONDS_DEFAULT = int(os.environ.get("TRACEE_SINCE_SECONDS", "600"))
OVERLAP_SECONDS = int(os.environ.get("TRACEE_OVERLAP_SECONDS", "180"))
FRESHNESS_SECONDS = int(os.environ.get("TRACEE_FRESHNESS_SECONDS", "900"))
FUTURE_SKEW_SECONDS = int(os.environ.get("TRACEE_FUTURE_SKEW_SECONDS", "300"))


RUNTIME_UID = int(os.environ.get("SCS_RUNTIME_UID", "100"))
RUNTIME_GID = int(os.environ.get("SCS_RUNTIME_GID", "101"))


def _apply_private_perms(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except Exception:
        pass
    try:
        if hasattr(os, "chown"):
            os.chown(path, 0, 0)
    except Exception:
        pass


def _ensure_private_dir(path: Path) -> None:
    # Only for collector-controlled private dirs (NOT RC13-mounted evidence dirs).
    path.mkdir(parents=True, exist_ok=True)
    _apply_private_perms(path, 0o750)


def _assert_safe_publish_path(path: Path, allowed_parent: Path) -> Path:
    # Prevent symlink/redirect attacks when root publishes into an app-writable evidence dir.
    allowed = allowed_parent.resolve()
    # Parent must exist and be the expected real directory.
    if not allowed.exists() or not allowed.is_dir() or allowed.is_symlink():
        raise RuntimeError(f"unsafe_publish_parent:{allowed_parent}")
    if path.exists() and path.is_symlink():
        raise RuntimeError(f"unsafe_publish_symlink:{path}")
    # Resolve target path without following a final symlink.
    parent_real = path.parent.resolve()
    if parent_real != allowed:
        raise RuntimeError(f"unsafe_publish_parent_redirect:{path.parent}!= {allowed}")
    real = (parent_real / path.name)
    if real.exists() and real.is_symlink():
        raise RuntimeError(f"unsafe_publish_symlink:{real}")
    return real


def _secure_write_text(path: Path, text: str) -> None:
    _ensure_private_dir(path.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags | nofollow, 0o640)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
    finally:
        _apply_private_perms(path, 0o640)


def _secure_append_text(path: Path, text: str) -> None:
    _ensure_private_dir(path.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags | nofollow, 0o640)
    try:
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(text)
    finally:
        _apply_private_perms(path, 0o640)


def _drop_privileges_permanently(uid: int, gid: int) -> None:
    """Permanently drop privileges in child process before accessing app-writable paths."""
    if os.name != "posix":
        return
    # Drop supplementary groups first.
    if hasattr(os, "setgroups"):
        os.setgroups([])
    # Best-effort clear ambient capabilities via prctl if available.
    try:
        import ctypes
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        PR_CAP_AMBIENT = 47
        PR_CAP_AMBIENT_CLEAR_ALL = 4
        libc.prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)
    except Exception:
        pass
    if hasattr(os, "setgid"):
        os.setgid(gid)
    if hasattr(os, "setuid"):
        os.setuid(uid)
    # Ensure no regaining privileges.
    try:
        if os.getuid() != uid or os.geteuid() != uid:
            raise RuntimeError("uid_drop_failed")
        if os.getgid() != gid or os.getegid() != gid:
            raise RuntimeError("gid_drop_failed")
    except AttributeError:
        pass
    os.umask(0o027)


def _run_unprivileged_writer(cmd: list[str], input_text: str, timeout: int, uid: int, gid: int,
                             extra_env: dict[str, str] | None = None) -> tuple[int, str, str]:
    """Run evidence writer as unprivileged uid/gid with no inherited privileged fds."""
    def _preexec():
        _drop_privileges_permanently(uid, gid)
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    # Explicit opt-in: only this trusted collector->detector path may trust capture timestamp metadata.
    if str(os.environ.get("TRACEE_COLLECTION_MODE", "")).strip().lower() == "docker":
        env["SCS_TRACEE_TRUST_CAPTURE_TIMESTAMP"] = "true"
    else:
        env["SCS_TRACEE_TRUST_CAPTURE_TIMESTAMP"] = env.get("SCS_TRACEE_TRUST_CAPTURE_TIMESTAMP", "false")
    # Force capture timestamp trust false outside trusted Docker collection path.
    if str(os.environ.get("TRACEE_COLLECTION_MODE", "")).strip().lower() != "docker":
        env["SCS_TRACEE_TRUST_CAPTURE_TIMESTAMP"] = "false"
    if extra_env:
        # Trusted path may pass validated Docker identity/digest + explicit trust flag.
        for k, v in extra_env.items():
            if v is None:
                continue
            env[str(k)] = str(v)
        # Enforce trust=false outside docker mode even if caller provided extras.
        if env.get("SCS_TRACEE_RUNTIME_MODE", "").strip().lower() != "docker":
            env["SCS_TRACEE_TRUST_CAPTURE_TIMESTAMP"] = "false"
    try:
        p = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            close_fds=True,
            preexec_fn=_preexec if os.name == "posix" else None,
            env=env,
        )
    except Exception as e:
        return 1, "", str(e)
    try:
        out, err = p.communicate(input=input_text, timeout=timeout)
        return p.returncode or 0, out or "", err or ""
    except subprocess.TimeoutExpired:
        try:
            p.kill()
        except Exception:
            pass
        try:
            out, err = p.communicate(timeout=2)
        except Exception:
            out, err = "", "timeout"
        return 124, out or "", (err or "timeout")
    except Exception as e:
        try:
            p.kill()
        except Exception:
            pass
        return 1, "", str(e)


def log(msg: str) -> None:
    line = f"{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} {msg}\n"
    try:
        _secure_append_text(LOG_FILE, line)
    except Exception:
        pass
    print(line, end="")


def fail(code: int, outcome: str, detail: str) -> None:
    log(f"OUTCOME={outcome} exit={code} detail={detail}")
    raise SystemExit(code)


def _assert_trusted_exec_path() -> None:
    # Privileged collector must not execute from Windows-writable/user-writable mount paths.
    allow = os.environ.get("SCS_ALLOW_WINDOWS_WRITABLE", "0") == "1"
    exec_root = str(Path(__file__).resolve())
    for prefix in ("/mnt/", "/media/"):
        if exec_root.startswith(prefix) and not allow:
            fail(1, "untrusted_exec_path", f"refusing_windows_writable_exec_path:{exec_root}")


def run(cmd: list[str], timeout: int = 30, input_text: str | None = None) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, input=input_text, text=True, capture_output=True, timeout=timeout)
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired as e:
        out = e.stdout if isinstance(e.stdout, str) else (e.stdout.decode("utf-8", errors="replace") if e.stdout else "")
        return 124, out or "", "timeout"
    except Exception as e:
        return 1, "", str(e)


def run_bounded(cmd: list[str], timeout: int = 45, max_bytes: int = MAX_BYTES) -> tuple[int, str, str, bool]:
    """Run command with bounded in-memory capture during execution.
    Stops reading/kills process once max_bytes captured to avoid unbounded buffering.
    Returns (rc, stdout, stderr, truncated).
    """
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=False)
    except Exception as e:
        return 1, "", str(e), False
    truncated = False
    out_parts: list[bytes] = []
    err_parts: list[bytes] = []
    total = 0
    done = False
    lock = __import__("threading").Lock()

    def _reader(stream, target: list[bytes]):
        nonlocal total, truncated, done
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                with lock:
                    if done:
                        break
                    if total < max_bytes:
                        take = chunk[: max(0, max_bytes - total)]
                        target.append(take)
                        total += len(take)
                        if len(take) < len(chunk):
                            truncated = True
                    else:
                        truncated = True
                    if truncated:
                        done = True
                        try:
                            p.kill()
                        except Exception:
                            pass
                        break
        except Exception:
            pass

    threads = []
    for stream, target in ((p.stdout, out_parts), (p.stderr, err_parts)):
        if stream is None:
            continue
        t = __import__("threading").Thread(target=_reader, args=(stream, target), daemon=True)
        t.start()
        threads.append(t)
    try:
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                p.kill()
            except Exception:
                pass
            p.wait(timeout=2)
            return 124, b"".join(out_parts).decode("utf-8", errors="replace"), "timeout", truncated
        for t in threads:
            t.join(timeout=2)
        return (p.returncode or 0), b"".join(out_parts).decode("utf-8", errors="replace"), b"".join(err_parts).decode("utf-8", errors="replace"), truncated
    finally:
        try:
            if p.stdout:
                p.stdout.close()
        except Exception:
            pass
        try:
            if p.stderr:
                p.stderr.close()
        except Exception:
            pass


def parse_event_time(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        ts = float(value)
        # Tracee may emit ns/us/ms/s numeric epochs.
        if ts > 1e18:
            ts = ts / 1e9
        elif ts > 1e15:
            ts = ts / 1e6
        elif ts > 1e12:
            ts = ts / 1e3
        elif ts > 1e10:
            # ambiguous; treat as milliseconds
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
                return parse_event_time(int(s))
            except Exception:
                return None
        if "T" not in s and " " not in s:
            return None
        # Handle nanosecond fractional precision by truncating to microseconds for fromisoformat.
        m = re_match_iso_frac(s)
        if m:
            prefix, frac, tz = m
            frac6 = (frac + "000000")[:6]
            s2 = f"{prefix}.{frac6}{tz}"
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


def re_match_iso_frac(s: str):
    # returns (prefix, frac_digits, tz) or None
    import re
    m = re.match(r"^(?P<prefix>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\.(?P<frac>\d+)(?P<tz>Z|[+-]\d{2}:\d{2})?$", s)
    if not m:
        return None
    return m.group("prefix"), m.group("frac"), m.group("tz") or ""


def event_time_issues(dt: datetime | None, *, now: datetime | None = None, cutover: datetime | None = None) -> list[str]:
    now = now or datetime.now(timezone.utc)
    issues: list[str] = []
    if dt is None:
        issues.append("missing_or_invalid_timestamp")
        return issues
    age = (now - dt).total_seconds()
    if age < -FUTURE_SKEW_SECONDS:
        issues.append("future_timestamp")
    if age > FRESHNESS_SECONDS:
        issues.append("stale_timestamp")
    if cutover is not None and dt < cutover:
        issues.append("before_cutover")
    return issues


def load_cutover_dt() -> datetime:
    if not CUTOVER_FILE.exists():
        fail(1, "cutover_missing_fail_closed", f"missing {CUTOVER_FILE}")
    try:
        cut = json.loads(CUTOVER_FILE.read_text(encoding="utf-8"))
        cut_val = cut.get("cutover_time") or cut.get("cutover_utc")
        if not cut_val:
            raise ValueError("missing cutover_time")
        dt = parse_event_time(cut_val)
        if dt is None:
            dt = datetime.fromisoformat(str(cut_val).replace("Z", "+00:00")).astimezone(timezone.utc)
        if dt is None:
            raise ValueError("invalid cutover_time")
        return dt
    except Exception as e:
        fail(1, "cutover_invalid_fail_closed", str(e))
        raise AssertionError("unreachable")


def load_state() -> dict[str, Any]:
    if STATE_FILE.exists():
        try:
            obj = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(obj, dict):
                obj.setdefault("last_checkpoint_utc", "")
                obj.setdefault("last_processed_event_utc", "")
                obj.setdefault("docker_cursor_utc", "")
                obj.setdefault("seen_hashes", [])
                obj.setdefault("last_pod", "")
                return obj
        except Exception:
            pass
    return {"last_checkpoint_utc": "", "last_processed_event_utc": "", "docker_cursor_utc": "", "seen_hashes": [], "last_pod": ""}


def save_state(st: dict[str, Any]) -> None:
    tmp = STATE_FILE.with_suffix(".tmp")
    _secure_write_text(tmp, json.dumps(st, ensure_ascii=False))
    os.replace(str(tmp), str(STATE_FILE))
    try:
        os.chmod(STATE_FILE, 0o600)
    except Exception:
        pass


class FileLock:
    def __init__(self, path: Path):
        self.path = path
        self.fd: int | None = None

    def acquire(self) -> bool:
        _ensure_private_dir(self.path.parent)
        flags = os.O_RDWR | os.O_CREAT
        fd = os.open(str(self.path), flags, 0o600)
        self.fd = fd
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
        except Exception:
            pass
        if fcntl is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd)
                self.fd = None
                return False
            except Exception:
                os.close(fd)
                self.fd = None
                return False
            try:
                os.ftruncate(fd, 0)
                os.write(fd, json.dumps({"pid": os.getpid(), "start": datetime.now(timezone.utc).isoformat()}).encode("utf-8"))
                os.fsync(fd)
            except Exception:
                pass
            return True
        # Non-Linux fallback (dev/tests only): best-effort lock.
        try:
            import msvcrt  # type: ignore
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except Exception:
            try:
                os.close(fd)
            except Exception:
                pass
            self.fd = None
            return False

    def release(self) -> None:
        if self.fd is None:
            return
        try:
            if fcntl is not None:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
        except Exception:
            pass
        try:
            os.close(self.fd)
        except Exception:
            pass
        self.fd = None


def sha_line(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def _is_valid_sha256_digest(digest: str) -> bool:
    """Check if a string is a valid SHA-256 digest with exactly 64 hexadecimal
    characters after the 'sha256:' prefix."""
    return bool(re.match(r"^sha256:[0-9a-fA-F]{64}$", digest))


def _normalize_image_digest(img: str) -> str:
    """Normalize a repository-prefixed image digest, retaining the sha256: prefix.
    e.g. 'secure-container-sandbox@sha256:953c0b7612bede7bec3574841636afa61792f097ef8aefc28ec5fa7fb458db5e'
    -> 'sha256:953c0b7612bede7bec3574841636afa61792f097ef8aefc28ec5fa7fb458db5e'
    """
    if not img:
        return img
    if "@sha256:" in img:
        # Repository-prefixed format: repo@sha256:digest -> sha256:digest
        hex_part = img.split("@sha256:", 1)[1]
        return "sha256:" + hex_part
    # If already in sha256: format, return as-is (validation is separate)
    if img.startswith("sha256:"):
        return img
    # Unknown format
    return ""


def event_identity(obj: dict[str, Any]) -> str:
    k = obj.get("kubernetes") if isinstance(obj.get("kubernetes"), dict) else {}
    c = obj.get("container") if isinstance(obj.get("container"), dict) else {}
    args = obj.get("args")
    parts = [
        str(obj.get("timestamp") or obj.get("time") or ""),
        str(obj.get("eventName") or ""),
        str(k.get("podUID") or k.get("pod_uid") or ""),
        str(c.get("id") or ""),
        str(obj.get("hostPid") or obj.get("pid") or ""),
        str(obj.get("processName") or ""),
        json.dumps(args, sort_keys=True, ensure_ascii=False) if isinstance(args, (list, dict)) else str(args or ""),
        str(obj.get("returnValue") if obj.get("returnValue") is not None else ""),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def redact_event_line(line: str) -> str:
    try:
        obj = json.loads(line)
    except Exception:
        return "[UNPARSEABLE_REDACTED]"
    sens = ("password", "secret", "token", "apikey", "api_key", "authorization", "cookie", "credential", "session")
    args = obj.get("args")
    if isinstance(args, list):
        for a in args:
            if isinstance(a, dict):
                name = str(a.get("name", "")).lower()
                if any(s in name for s in sens):
                    a["value"] = "[REDACTED]"
                if name in ("argv", "cmdline") and isinstance(a.get("value"), (str, list)):
                    v = a.get("value")
                    if isinstance(v, list):
                        a["value"] = [("[REDACTED]" if any(s in str(x).lower() for s in sens) else x) for x in v]
                    elif isinstance(v, str):
                        sv = v.lower()
                        a["value"] = "[REDACTED]" if any(s in sv for s in sens) else v
    return json.dumps(obj, ensure_ascii=False)


def _json_lines(raw: str) -> list[str]:
    return [line.strip() for line in raw.splitlines() if line.strip().startswith("{")]


def _docker_json(cmd: list[str], timeout: int = 20) -> tuple[int, Any, str]:
    rc, out, err = run(cmd, timeout=timeout)
    if rc != 0:
        return rc, None, (err or out or "docker command failed").strip()
    try:
        return 0, json.loads(out), ""
    except Exception as e:
        return 1, None, f"json_parse_error:{e}"


def verify_docker_engine() -> dict[str, Any]:
    rc, out, err = run([DOCKER_BIN, "context", "show"], timeout=10)
    context = (out or "").strip() if rc == 0 else ""
    rc2, info, err2 = _docker_json([DOCKER_BIN, "info", "--format", "{{json .}}"], timeout=15)
    engine_id = info.get("ID") if isinstance(info, dict) else None
    server_name = info.get("Name") if isinstance(info, dict) else None
    if rc != 0:
        fail(2, "skipped_infra_unavailable", f"docker_context_unavailable:{(err or out).strip()[:200]}")
    if EXPECTED_DOCKER_CONTEXT and context != EXPECTED_DOCKER_CONTEXT:
        fail(1, "docker_context_mismatch", f"context={context!r} expected={EXPECTED_DOCKER_CONTEXT!r}")
    if rc2 != 0 or not isinstance(info, dict):
        fail(2, "skipped_infra_unavailable", f"docker_info_unavailable:{err2[:200]}")
    if not EXPECTED_DOCKER_ENGINE_ID:
        fail(1, "docker_engine_id_required", "SCS_DOCKER_EXPECTED_ENGINE_ID is required")
    if str(engine_id or "") != EXPECTED_DOCKER_ENGINE_ID:
        fail(1, "docker_engine_mismatch", f"engine_id={engine_id!r} expected={EXPECTED_DOCKER_ENGINE_ID!r}")
    return {"context": context, "engine_id": engine_id, "server_name": server_name}


def docker_inspect_container(name: str) -> dict[str, Any]:
    rc, arr, err = _docker_json([DOCKER_BIN, "inspect", name], timeout=15)
    if rc != 0 or not isinstance(arr, list) or not arr or not isinstance(arr[0], dict):
        fail(2, "skipped_infra_unavailable", f"docker_inspect_failed:{name}:{err[:200]}")
    return arr[0]


def resolve_protected_sandbox_identity(st: dict[str, Any]) -> dict[str, str]:
    obj = docker_inspect_container(SANDBOX_CONTAINER)
    state = obj.get("State") or {}
    cfg = obj.get("Config") or {}
    if not state.get("Running"):
        fail(1, "protected_workload_not_running", f"container={SANDBOX_CONTAINER} status={state.get('Status')!r}")
    name = str(obj.get("Name") or "").lstrip("/") or SANDBOX_CONTAINER
    cid = str(obj.get("Id") or "")
    image = str(cfg.get("Image") or "")
    image_id = str(obj.get("Image") or "")
    labels = cfg.get("Labels") or {}
    # image digest: prefer RepoDigests lookup
    image_digest = ""
    rc, img_arr, _ = _docker_json([DOCKER_BIN, "image", "inspect", image_id or image], timeout=15)
    if rc == 0 and isinstance(img_arr, list) and img_arr and isinstance(img_arr[0], dict):
        repo_digests = img_arr[0].get("RepoDigests") or []
        if isinstance(repo_digests, list) and repo_digests:
            # take first digest-looking value
            for rd in repo_digests:
                if isinstance(rd, str) and "@sha256:" in rd:
                    image_digest = rd.split("@", 1)[1].strip()
                    break
        if not image_digest:
            own_id = str(img_arr[0].get("Id") or "")
            if own_id.startswith("sha256:"):
                image_digest = own_id
    if not image_digest and image_id.startswith("sha256:"):
        image_digest = image_id
    if name != SANDBOX_CONTAINER:
        fail(1, "protected_identity_mismatch", f"name={name!r} expected={SANDBOX_CONTAINER!r}")
    if len(cid) < 64:
        fail(1, "protected_identity_mismatch", "sandbox_container_id_not_full")
    if EXPECTED_SANDBOX_IMAGE_REPO and EXPECTED_SANDBOX_IMAGE_REPO.lower() not in image.lower() and EXPECTED_SANDBOX_IMAGE_REPO.lower() not in str((img_arr[0].get("RepoTags") if (rc==0 and isinstance(img_arr, list) and img_arr) else [])).lower():
        # allow repo in image_id digests/tags context; if not found, fail closed
        repo_tags = img_arr[0].get("RepoTags") if (rc == 0 and isinstance(img_arr, list) and img_arr) else []
        repo_digests = img_arr[0].get("RepoDigests") if (rc == 0 and isinstance(img_arr, list) and img_arr) else []
        blob = " ".join([image] + [str(x) for x in (repo_tags or [])] + [str(x) for x in (repo_digests or [])]).lower()
        if EXPECTED_SANDBOX_IMAGE_REPO.lower() not in blob:
            fail(1, "protected_identity_mismatch", f"image_repo_mismatch image={image!r}")
    if not image_digest.startswith("sha256:"):
        fail(1, "protected_identity_mismatch", "missing_sandbox_image_digest")

    prev = st.get("protected_container_id")
    if prev and prev != cid:
        # Safe target refresh: container replaced; reset seen hashes/checkpoint
        # context conservatively.
        log(f"protected_target_refresh old={prev[:12]} new={cid[:12]}")
        st["seen_hashes"] = []
        st["last_checkpoint_utc"] = ""
        st["last_processed_event_utc"] = ""
        st["overflow_pending"] = False
    st["protected_container_id"] = cid
    st["protected_image_digest"] = image_digest
    st["protected_container_name"] = name
    return {
        "container_name": name,
        "container_id": cid,
        "image_digest": image_digest,
        "image": image,
    }


def verify_tracee_sensor() -> dict[str, Any]:
    obj = docker_inspect_container(TRACEE_CONTAINER)
    state = obj.get("State") or {}
    cfg = obj.get("Config") or {}
    if not state.get("Running"):
        fail(2, "skipped_infra_unavailable", f"tracee_container_not_running status={state.get('Status')!r}")
    return {
        "name": str(obj.get("Name") or "").lstrip("/"),
        "id": str(obj.get("Id") or ""),
        "image": str(cfg.get("Image") or ""),
    }


def _bounded_log_text(out: str, err: str, max_bytes: int, max_lines: int) -> tuple[str, bool]:
    # Docker logs may emit JSON to stderr; combine both streams deterministically.
    chunks = []
    if out:
        chunks.append(out)
    if err:
        chunks.append(err)
    raw = "\n".join(c.rstrip("\n") for c in chunks if c)
    if raw and not raw.endswith("\n"):
        raw += "\n"
    overflow = False
    if len(raw.encode("utf-8", errors="replace")) > max_bytes:
        lines = raw.splitlines()
        kept: list[str] = []
        size = 0
        for line in lines:
            b = (line + "\n").encode("utf-8", errors="replace")
            if size + len(b) > max_bytes or len(kept) >= max_lines:
                overflow = True
                break
            kept.append(line)
            size += len(b)
        raw = "\n".join(kept) + ("\n" if kept else "")
    else:
        lines = raw.splitlines()
        if len(lines) > max_lines:
            overflow = True
            raw = "\n".join(lines[:max_lines]) + "\n"
    return raw, overflow


def collect_logs_docker(since_seconds: int, window_start: datetime | None = None, window_end: datetime | None = None, max_lines: int | None = None, max_bytes: int | None = None) -> tuple[str, bool, str, datetime | None]:
    # Bounded during subprocess execution: stop/kill process when byte cap is reached.
    # Use --timestamps to capture Docker log capture timestamps separately from embedded Tracee event timestamps.
    # Docker --since/--until filter by Docker's log capture timestamp (prefix), NOT the embedded Tracee event timestamp.
    # Docker --since is inclusive at the boundary: records AT the cursor timestamp are re-returned.
    # Those re-returned records are deduplicated via SQLite dedup, so they are not reprocessed.
    # Nanosecond precision is preserved in parse_event_time (fractional seconds truncated to microseconds).
    # Boundary safety: if >max_lines records share the exact same Docker capture timestamp, --since cannot
    # paginate past them (timestamp filter, not line cursor). In that pathological case the cursor can stall at
    # that timestamp. The collector uses a bounded line/byte limit increase (persisted in state) to drain the
    # same-timestamp backlog without skipping or duplicating published events.
    # Use explicit chronological bounds when provided to prevent pre-cutover/skip-ahead collection.
    effective_max_lines = max(1, int(max_lines or MAX_LINES))
    effective_max_bytes = max(1, int(max_bytes or MAX_BYTES))
    cmd = [DOCKER_BIN, "logs", "--timestamps"]
    if window_start is not None:
        cmd.extend(["--since", window_start.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")])
    else:
        cmd.extend([f"--since={max(1, int(since_seconds))}s"])
    if window_end is not None:
        cmd.extend(["--until", window_end.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")])
    cmd.append(TRACEE_CONTAINER)
    rc, out, err, truncated = run_bounded(cmd, timeout=45, max_bytes=effective_max_bytes)
    if rc != 0 and not truncated:
        return "", False, (err or out or "docker logs failed").strip(), None
    raw, overflow = _bounded_log_text(out or "", err or "", effective_max_bytes, effective_max_lines)
    if truncated:
        overflow = True
    # Extract max Docker capture timestamp from timestamped output (complete lines only).
    # Partial final line (from process kill at byte cap) has no valid timestamp or JSON and is skipped;
    # overflow=True ensures it is re-fetched next run.
    max_docker_ts: datetime | None = None
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(" ", 1)
        if len(parts) > 1:
            try:
                ts = parse_event_time(parts[0])
                if ts and (max_docker_ts is None or ts > max_docker_ts):
                    max_docker_ts = ts
            except Exception:
                pass
    return raw, overflow, "", max_docker_ts


def collect_logs(since_seconds: int, window_start: datetime | None = None, window_end: datetime | None = None, max_lines: int | None = None, max_bytes: int | None = None) -> tuple[str, bool, str, datetime | None]:
    # Bounded during subprocess execution: stop/kill process when byte cap is reached.
    # kubectl logs doesn't support --timestamps or --until; use --since-time when start is provided.
    # No per-line Docker capture timestamp available; cursor tracked via window boundaries.
    effective_max_lines = max(1, int(max_lines or MAX_LINES))
    effective_max_bytes = max(1, int(max_bytes or MAX_BYTES))
    cmd = ["kubectl", "--context", KIND_CONTEXT, "logs"]
    if window_start is not None:
        cmd.extend(["--since-time", window_start.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")])
    else:
        cmd.extend([f"--since={max(1, int(since_seconds))}s"])
    cmd.extend(["-n", NAMESPACE, SELECTOR])
    rc, out, err, truncated = run_bounded(cmd, timeout=45, max_bytes=effective_max_bytes)
    if rc != 0 and not truncated:
        return "", False, (err or out or "kubectl logs failed").strip(), None
    raw, overflow = _bounded_log_text(out or "", err or "", effective_max_bytes, effective_max_lines)
    if truncated:
        overflow = True
    return raw, overflow, "", None


def extract_alert_delta(alert_log: Path, before_offset: int) -> str:
    if not alert_log.exists():
        return ""
    with open(alert_log, "rb") as f:
        f.seek(max(0, before_offset))
        data = f.read()
    return data.decode("utf-8", errors="replace")


def _safe_checkpoint(previous: str, candidates: list[datetime], *, overflow: bool, now: datetime) -> str:
    if overflow:
        # Explicit overflow: do NOT advance checkpoint to now (would skip truncated events).
        # Keep previous checkpoint so next run refetches with overlap; caller may reduce window.
        return previous or (min(candidates).astimezone(timezone.utc).isoformat() if candidates else "")
    return now.astimezone(timezone.utc).isoformat()


def compute_collection_window(*, now: datetime, cutover_dt: datetime, docker_cursor_utc: str | None, last_checkpoint_utc: str | None, overflow_pending: bool, overflow_window_seconds: int | None = None, overflow_window_start_utc: str | None = None, default_seconds: int = SINCE_SECONDS_DEFAULT, overlap_seconds: int = OVERLAP_SECONDS) -> tuple[datetime, datetime, int]:
    """Return (window_start, window_end, window_seconds).

    Safety invariants:
    - window_start never precedes cutover.
    - Collection cursor (docker_cursor_utc) tracks Docker log capture progress; never before cutover, never moves backward.
    - Checkpoint (last_checkpoint_utc) tracks eligible event processing; never advances past unread records.
    - overflow reduction preserves earliest unprocessed boundary (start fixed) and shrinks end only.
    """
    docker_cursor = parse_event_time(docker_cursor_utc)
    last_cp = parse_event_time(last_checkpoint_utc)
    # Collection cursor: how far we've READ in Docker's log stream.
    # Never before cutover; never moves backward.
    baseline = cutover_dt
    if docker_cursor and docker_cursor > baseline:
        baseline = docker_cursor
    # Eligibility floor: checkpoint + overlap, but never before cutover.
    # Ensures eligible events near the boundary are not missed after a crash/restart.
    if last_cp:
        eligibility_floor = max(cutover_dt, last_cp - timedelta(seconds=overlap_seconds))
        if eligibility_floor > baseline:
            baseline = eligibility_floor
    if baseline < cutover_dt:
        baseline = cutover_dt

    # Earliest unprocessed boundary is baseline (>=cutover, never moved forward on overflow).
    window_start = baseline
    window_end = now
    if window_end <= window_start:
        window_end = window_start + timedelta(seconds=120)

    max_seconds = 7200
    full_seconds = int((window_end - window_start).total_seconds())
    if not last_cp:
        full_seconds = min(full_seconds, default_seconds + overlap_seconds)
    else:
        # checkpoint window already includes overlap; cap by configured max/default guard
        full_seconds = min(full_seconds, max_seconds)
    full_seconds = max(120, min(max_seconds, full_seconds))
    window_end = min(window_end, window_start + timedelta(seconds=full_seconds))

    if overflow_pending:
        try:
            hinted = int(overflow_window_seconds or 0)
        except Exception:
            hinted = 0
        if hinted > 0:
            hinted = max(120, min(max_seconds, hinted))
        else:
            current = max(120, int((window_end - window_start).total_seconds()))
            hinted = max(120, current // 2)
        # Shrink END only; keep START fixed at earliest unprocessed boundary.
        window_end = window_start + timedelta(seconds=hinted)
        if window_end > now:
            window_end = now
        if window_end <= window_start:
            window_end = min(now, window_start + timedelta(seconds=120))

    if window_start < cutover_dt:
        window_start = cutover_dt
    if window_end <= window_start:
        window_end = min(now, window_start + timedelta(seconds=120))
        if window_end <= window_start:
            window_end = window_start + timedelta(seconds=120)
    seconds = max(1, int((window_end - window_start).total_seconds()))
    return window_start, window_end, seconds


# --- SQLite dedup (durable, shared with replay, no silent eviction) ---
def _init_dedup_db() -> sqlite3.Connection:
    _ensure_private_dir(DEDUP_DB.parent)
    conn = sqlite3.connect(str(DEDUP_DB))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS tracee_events (
            event_hash TEXT PRIMARY KEY,
            record_offset INTEGER NOT NULL DEFAULT 0,
            first_seen TEXT NOT NULL,
            published INTEGER NOT NULL DEFAULT 0,
            published_at TEXT,
            source TEXT NOT NULL DEFAULT 'live',
            container_id TEXT,
            event_name TEXT,
            status TEXT NOT NULL DEFAULT '',
            reject_reason TEXT NOT NULL DEFAULT ''
        )
    """)
    # Backward-compatible schema migration for existing DBs.
    cols = {row[1] for row in conn.execute("PRAGMA table_info(tracee_events)").fetchall()}
    if "status" not in cols:
        conn.execute("ALTER TABLE tracee_events ADD COLUMN status TEXT NOT NULL DEFAULT ''")
    if "reject_reason" not in cols:
        conn.execute("ALTER TABLE tracee_events ADD COLUMN reject_reason TEXT NOT NULL DEFAULT ''")
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_tracee_events_published ON tracee_events(published)
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_tracee_events_status ON tracee_events(status)
    """)
    conn.commit()
    return conn


def _dedup_lookup(conn: sqlite3.Connection, event_hash: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT published, status, reject_reason FROM tracee_events WHERE event_hash = ?",
        (event_hash,),
    ).fetchone()
    if row is None:
        return None
    return {
        "published": bool(row[0]),
        "status": str(row[1] or ""),
        "reject_reason": str(row[2] or ""),
    }


def _dedup_insert_pending(conn: sqlite3.Connection, event_hash: str, record_offset: int,
                          container_id: str | None, event_name: str | None) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO tracee_events "
        "(event_hash, record_offset, first_seen, source, container_id, event_name, published, status, reject_reason) "
        "VALUES (?, ?, ?, ?, ?, ?, 0, 'pending', '')",
        (event_hash, record_offset, datetime.now(timezone.utc).isoformat(), "live",
         container_id, event_name),
    )
    conn.commit()


def _dedup_mark_published(conn: sqlite3.Connection, event_hash: str) -> None:
    conn.execute(
        "UPDATE tracee_events SET published = 1, published_at = ?, status = 'published_live', reject_reason = '' WHERE event_hash = ?",
        (datetime.now(timezone.utc).isoformat(), event_hash),
    )
    conn.commit()


def _dedup_mark_rejected(conn: sqlite3.Connection, event_hash: str, record_offset: int,
                         container_id: str | None, event_name: str | None, reason: str) -> None:
    # Rejected/expired events are never marked as successfully published live alerts.
    # Keep published=0 for backward-compatible schemas/queries; use status for explicit accounting.
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO tracee_events
            (event_hash, record_offset, first_seen, source, container_id, event_name, published, published_at, status, reject_reason)
        VALUES (?, ?, ?, 'live', ?, ?, 0, NULL, 'rejected_expired', ?)
        ON CONFLICT(event_hash) DO UPDATE SET
            status = CASE
                WHEN tracee_events.published = 1 THEN tracee_events.status
                ELSE 'rejected_expired'
            END,
            reject_reason = CASE
                WHEN tracee_events.published = 1 THEN tracee_events.reject_reason
                ELSE excluded.reject_reason
            END
        """,
        (event_hash, record_offset, now_iso, container_id, event_name, reason),
    )
    conn.commit()


def _dedup_get_pending(conn: sqlite3.Connection) -> list[str]:
    """Return event hashes that are pending publication (published=0) for retry."""
    rows = conn.execute(
        "SELECT event_hash FROM tracee_events WHERE published = 0 AND (status = '' OR status = 'pending' OR status IS NULL)"
    ).fetchall()
    return [row[0] for row in rows]


def _validate_workload_identity(obj: dict[str, Any],
                                expected_container_id: str,
                                expected_image_digest: str) -> bool:
    """Verify each event's container identity matches the protected sandbox.
    Event hashing alone is not workload identity validation."""
    c = obj.get("container")
    if not isinstance(c, dict):
        return False
    cid = c.get("id")
    img_digest = c.get("imageDigest")

    # Normalize both digests before comparison
    normalized_img_digest = _normalize_image_digest(img_digest) if img_digest else ""
    normalized_expected = _normalize_image_digest(expected_image_digest) if expected_image_digest else ""

    # Strict full container ID matching (64 characters)
    if cid != expected_container_id:
        return False

    # Both must be valid SHA-256 digests after normalization
    if not _is_valid_sha256_digest(normalized_img_digest):
        return False
    if not _is_valid_sha256_digest(normalized_expected):
        return False

    # Compare normalized digests
    if normalized_img_digest != normalized_expected:
        return False

    return True





def main() -> int:
    lock = FileLock(LOCK_FILE)
    if not lock.acquire():
        log("OUTCOME=skipped_lock_active exit=0 detail=lock_active")
        return 0
    try:
        return _main_locked(lock)
    finally:
        lock.release()


def _main_locked(lock: FileLock) -> int:
    # Initialize durable deduplication database (shared with replay, no silent eviction).
    # Done AFTER lock acquisition, not at import time.
    dedup_conn = _init_dedup_db()

    log("stage=start")
    cutover_dt = load_cutover_dt()
    log(f"cutover_ok={cutover_dt.isoformat()}")

    st = load_state()
    if COLLECTION_MODE == "docker":
        engine = verify_docker_engine()
        log(f"docker_engine_ok context={engine.get('context')} engine_id={(engine.get('engine_id') or '')[:12]}")
        sensor = verify_tracee_sensor()
        log(f"tracee_sensor_ok name={sensor.get('name')} id={(sensor.get('id') or '')[:12]}")
        sandbox = resolve_protected_sandbox_identity(st)
        log(f"protected_sandbox_ok name={sandbox['container_name']} id={sandbox['container_id'][:12]} digest={sandbox['image_digest'][:19]}")
        expected_container_id = sandbox["container_id"]
        expected_image_digest = sandbox["image_digest"]
        os.environ["SCS_TRACEE_RUNTIME_MODE"] = "docker"
        os.environ["SCS_DOCKER_SANDBOX_CONTAINER"] = sandbox["container_name"]
        os.environ["SCS_DOCKER_SANDBOX_CONTAINER_ID"] = sandbox["container_id"]
        os.environ["SCS_DOCKER_SANDBOX_IMAGE_DIGEST"] = sandbox["image_digest"]
    else:
        rc, out, err = run(["kubectl", "--context", KIND_CONTEXT, "config", "view", "--minify", "--raw", "-o", "jsonpath={.clusters[0].cluster.server}"], timeout=10)
        server = (out or "").strip()
        if rc != 0 or server != EXPECTED_API:
            fail(1, "kube_context_mismatch", f"server={server!r} expected={EXPECTED_API!r}")
        sandbox = None
        expected_container_id = ""
        expected_image_digest = ""
    now = datetime.now(timezone.utc)
    window_start, window_end, since = compute_collection_window(
        now=now,
        cutover_dt=cutover_dt,
        docker_cursor_utc=st.get("docker_cursor_utc"),
        last_checkpoint_utc=st.get("last_checkpoint_utc"),
        overflow_pending=bool(st.get("overflow_pending")),
        overflow_window_seconds=st.get("overflow_since_seconds"),
        overflow_window_start_utc=st.get("overflow_window_start_utc"),
        default_seconds=SINCE_SECONDS_DEFAULT,
        overlap_seconds=OVERLAP_SECONDS,
    )
    configured_max_lines = max(1, MAX_LINES)
    hard_max_lines = max(configured_max_lines, MAX_LINES_HARD_CAP)
    configured_max_bytes = max(1, MAX_BYTES)
    hard_max_bytes = max(configured_max_bytes, MAX_BYTES_HARD_CAP)
    effective_max_lines = configured_max_lines
    effective_max_bytes = configured_max_bytes
    if bool(st.get("overflow_pending")):
        try:
            hinted_lines = int(st.get("overflow_max_lines") or configured_max_lines)
        except Exception:
            hinted_lines = configured_max_lines
        try:
            hinted_bytes = int(st.get("overflow_max_bytes") or configured_max_bytes)
        except Exception:
            hinted_bytes = configured_max_bytes
        effective_max_lines = max(configured_max_lines, min(hard_max_lines, hinted_lines))
        effective_max_bytes = max(configured_max_bytes, min(hard_max_bytes, hinted_bytes))

    log(
        f"collection_window start={window_start.isoformat()} end={window_end.isoformat()} seconds={since} "
        f"max_lines={effective_max_lines} hard_max_lines={hard_max_lines} max_bytes={effective_max_bytes} hard_max_bytes={hard_max_bytes}"
    )

    raw = ""
    overflow = False
    fetch_err = ""
    max_docker_ts: datetime | None = None
    for attempt in range(3):
        if COLLECTION_MODE == "docker":
            raw, overflow, fetch_err, max_docker_ts = collect_logs_docker(since, window_start=window_start, window_end=window_end, max_lines=effective_max_lines, max_bytes=effective_max_bytes)
        else:
            raw, overflow, fetch_err, max_docker_ts = collect_logs(since, window_start=window_start, window_end=window_end, max_lines=effective_max_lines, max_bytes=effective_max_bytes)
        if not fetch_err:
            break
        log(f"stage=fetch_retry attempt={attempt+1} err={fetch_err[:200]}")
        time.sleep(min(2 * (attempt + 1), 5))
    else:
        fail(2, "skipped_infra_unavailable", "tracee_logs_unavailable")

    if overflow:
        log(f"OUTCOME_WARNING=overflow_detected detail=max_lines={effective_max_lines} max_bytes={effective_max_bytes} hard_max_lines={hard_max_lines} hard_max_bytes={hard_max_bytes}")

    # Parse Docker-timestamped log lines: separate Docker capture cursor from embedded Tracee event timestamp.
    # Docker --timestamps prefix: <RFC3339> <stream> <flags> <log_content>
    parsed_lines: list[tuple[str, datetime | None]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(" ", 1)
        if len(parts) > 1:
            docker_ts: datetime | None = None
            try:
                docker_ts = parse_event_time(parts[0])
            except Exception:
                docker_ts = None
            content = parts[1]
            json_start = content.find("{")
            if json_start != -1:
                parsed_lines.append((content[json_start:], docker_ts))
        elif line.startswith("{"):
            # Fallback for non-timestamped output (kubectl mode or legacy format).
            parsed_lines.append((line, None))

    json_lines = [pl[0] for pl in parsed_lines]
    docker_timestamps = [pl[1] for pl in parsed_lines]
    redacted_lines_all = [redact_event_line(line) for line in json_lines]
    if SAVE_RAW_CAPTURE:
        _secure_write_text(RAW_CAPTURE_FILE, "\n".join(redacted_lines_all) + ("\n" if redacted_lines_all else ""))

    new_lines: list[str] = []
    new_hashes: list[str] = []
    processed_event_times: list[datetime] = []
    ineligible_count = 0
    records_submitted = 0
    records_rejected = 0
    records_duplicate = 0
    records_timestamp_rejected = 0
    records_expired_historical = 0
    records_identity_rejected = 0
    records_capture_timestamp_missing = 0
    records_capture_timestamp_invalid = 0
    records_timestamp_drift_observed = 0
    for line, redacted, docker_ts in zip(json_lines, redacted_lines_all, docker_timestamps):
        try:
            obj = json.loads(line)
        except Exception:
            ineligible_count += 1
            continue
        if not isinstance(obj, dict):
            ineligible_count += 1
            continue
        records_submitted += 1
        et = parse_event_time(obj.get("timestamp") or obj.get("time"))

        # Determine effective timestamp for eligibility checks.
        # In Docker mode, use capture timestamp for freshness/cutover when trusted,
        # preserving original Tracee event timestamp in metadata.
        effective_et = et
        timestamp_source = "event_timestamp"
        capture_ts_iso = None
        drift_seconds = None
        if COLLECTION_MODE == "docker":
            if docker_ts is None:
                # Docker mode requires a trusted capture timestamp; missing = reject
                records_capture_timestamp_missing += 1
                ineligible_count += 1
                continue
            capture_ts_iso = docker_ts.astimezone(timezone.utc).isoformat()
            # Validate capture timestamp itself is trusted (not missing/invalid/future/stale/before-cutover)
            capture_issues = event_time_issues(docker_ts, now=now, cutover=cutover_dt)
            if any(i in ("future_timestamp", "missing_or_invalid_timestamp", "stale_timestamp", "before_cutover") for i in capture_issues):
                reason = next((i for i in capture_issues if i in ("before_cutover", "stale_timestamp", "future_timestamp", "missing_or_invalid_timestamp")), "invalid_capture_timestamp")
                if reason in ("before_cutover", "stale_timestamp"):
                    records_expired_historical += 1
                records_timestamp_rejected += 1
                records_capture_timestamp_invalid += 1
                records_rejected += 1
                ineligible_count += 1
                h = event_identity(obj)
                existing = _dedup_lookup(dedup_conn, h)
                if existing is None or not existing.get("published"):
                    _dedup_mark_rejected(dedup_conn, h, 0,
                                         obj.get("container", {}).get("id") if isinstance(obj.get("container"), dict) else None,
                                         obj.get("eventName"),
                                         f"capture_{reason}")
                continue
            # Use capture time for freshness/cutover eligibility (trusted Docker capture time)
            effective_et = docker_ts
            timestamp_source = "docker_capture_timestamp"
            # Compute drift between original Tracee event time and capture time
            if et is not None:
                drift = abs((docker_ts - et).total_seconds())
                drift_seconds = round(drift, 6)
                if drift > 30:  # drift threshold: >30s is notable (e.g. WSL suspension)
                    records_timestamp_drift_observed += 1
                    log(f"timestamp_drift_observed capture_ts={capture_ts_iso} original_event_ts={et.astimezone(timezone.utc).isoformat()} drift_seconds={drift_seconds} event_hash={event_identity(obj)[:16]}")

        issues = event_time_issues(effective_et, now=now, cutover=cutover_dt)
        is_current = effective_et is not None and not any(
            i in issues
            for i in ("future_timestamp", "stale_timestamp", "before_cutover", "missing_or_invalid_timestamp")
        )
        if is_current:
            processed_event_times.append(effective_et)
        if any(i in ("future_timestamp",) for i in issues):
            # Future timestamps are untrusted for live publication; never mark published.
            records_timestamp_rejected += 1
            records_rejected += 1
            h = event_identity(obj)
            _dedup_mark_rejected(dedup_conn, h, 0,
                                 obj.get("container", {}).get("id") if isinstance(obj.get("container"), dict) else None,
                                 obj.get("eventName"),
                                 "future_timestamp")
            ineligible_count += 1
            continue
        expired_reasons = [i for i in issues if i in ("stale_timestamp", "before_cutover", "missing_or_invalid_timestamp")]
        if expired_reasons:
            # Expired historical / invalid-timestamp events must never be marked as successfully
            # published live alerts. Account explicitly and keep them out of detector publish set.
            reason = expired_reasons[0]
            records_timestamp_rejected += 1
            if reason in ("stale_timestamp", "before_cutover"):
                records_expired_historical += 1
            records_rejected += 1
            h = event_identity(obj)
            existing = _dedup_lookup(dedup_conn, h)
            if existing is None or not existing.get("published"):
                _dedup_mark_rejected(dedup_conn, h, 0,
                                     obj.get("container", {}).get("id") if isinstance(obj.get("container"), dict) else None,
                                     obj.get("eventName"),
                                     reason)
            # If already published live (should not happen for stale/before_cutover), do not downgrade.
            ineligible_count += 1
            continue

        # Attach evidence metadata (never rewrite original timestamp).
        # Replace any incoming _scs_evidence entirely with a fresh collector-generated dict.
        obj["_scs_evidence"] = {
            "original_event_timestamp": (et.astimezone(timezone.utc).isoformat() if et is not None else None),
            "effective_timestamp": (effective_et.astimezone(timezone.utc).isoformat() if effective_et is not None else None),
            "timestamp_source": timestamp_source,
            "capture_timestamp": capture_ts_iso,
            "timestamp_drift_seconds": drift_seconds,
        }
        # Re-serialize to preserve original event timestamp but include evidence metadata
        line = json.dumps(obj, ensure_ascii=False)
        redacted = redact_event_line(line)
        # Workload identity validation (requirement 12)
        if COLLECTION_MODE == "docker" and not _validate_workload_identity(obj, expected_container_id, expected_image_digest):
            records_identity_rejected += 1
            ineligible_count += 1
            continue
        h = event_identity(obj)
        dedup_state = _dedup_lookup(dedup_conn, h)
        if dedup_state is not None:
            if dedup_state.get("status") == "rejected_expired":
                # Explicitly rejected/expired historical event; never publish as live alert.
                records_expired_historical += 1
                records_rejected += 1
                ineligible_count += 1
                continue
            if dedup_state["published"]:
                records_duplicate += 1
                continue
            # Pending (not yet published) - re-attempt publication below
        else:
            _dedup_insert_pending(dedup_conn, h, 0,
                                  obj.get("container", {}).get("id") if isinstance(obj.get("container"), dict) else None,
                                  obj.get("eventName"))
        new_hashes.append(h)
        new_lines.append(redacted)

    log(
        f"stage=dedup total_json={len(json_lines)} new_lines={len(new_lines)} "
        f"ineligible={ineligible_count} duplicate={records_duplicate} overflow={str(overflow).lower()} "
        f"ts_rejected={records_timestamp_rejected} expired_historical={records_expired_historical} "
        f"identity_rejected={records_identity_rejected} "
        f"capture_ts_missing={records_capture_timestamp_missing} capture_ts_invalid={records_capture_timestamp_invalid} "
        f"timestamp_drift_observed={records_timestamp_drift_observed}"
    )
    after = 0
    before = 0
    rc = 0
    # Publish eligible events via unprivileged writer; root never writes to app-writable paths.
    if new_lines:
        _secure_write_text(REDACTED_STREAM_FILE, "\n".join(new_lines) + "\n")
        # Evidence publication safety: read-only preflight (no root writes/chown/chmod to app-writable dirs).
        if not ALERT_LOG.parent.exists() or not ALERT_LOG.parent.is_dir():
            fail(1, "alert_dir_missing", f"missing_alert_dir:{ALERT_LOG.parent}")
        _assert_safe_publish_path(ALERT_LOG, ALERT_LOG.parent)
        before = ALERT_LOG.stat().st_size if ALERT_LOG.exists() else 0

        # Privilege separation: unprivileged writer (100:101) publishes evidence; root never writes there.
        detector_cmd = [
            sys.executable, str(ROOT / "monitoring" / "detector.py"),
            "--alert-log", str(ALERT_LOG),
            "--allow-alerts",
            "--require-cutover",
            "--cutover-time", cutover_dt.isoformat(),
        ]
        # Pass independently validated Docker identity/digest to detector subprocess (trusted path only).
        detector_env = None
        if COLLECTION_MODE == "docker":
            detector_env = {
                "SCS_TRACEE_RUNTIME_MODE": "docker",
                "SCS_DOCKER_EXPECTED_CONTAINER_NAME": sandbox["container_name"],
                "SCS_DOCKER_EXPECTED_CONTAINER_ID": sandbox["container_id"],
                "SCS_DOCKER_EXPECTED_IMAGE_DIGEST": sandbox["image_digest"],
                "SCS_DOCKER_EXPECTED_IMAGE_REPO": EXPECTED_SANDBOX_IMAGE_REPO,
                "SCS_TRACEE_TRUST_CAPTURE_TIMESTAMP": "true",
            }
        before_alert_size = ALERT_LOG.stat().st_size if ALERT_LOG.exists() else 0
        rc, out, err = _run_unprivileged_writer(
            detector_cmd,
            input_text="\n".join(new_lines) + "\n",
            timeout=120,
            uid=RUNTIME_UID,
            gid=RUNTIME_GID,
            extra_env=detector_env,
        )
        _secure_write_text(LOG_DIR / "tracee-detector.out.log", out or "")
        _secure_write_text(LOG_DIR / "tracee-detector.err.log", err or "")
        after = ALERT_LOG.stat().st_size if ALERT_LOG.exists() else 0
        log(f"detector exit={rc} alert_growth_bytes={max(0, after-before_alert_size)}")
        # Since --allow-alerts is used, detector returns 0 on successful processing
        # (even when alerts are found). Only a non-zero exit indicates failure.
        if rc != 0:
            fail(1, "processing_failed", f"detector_exit_{rc}")

        # Detector confirmed processing (rc=0). Mark all batch events
        # as published in the durable dedup DB.
        for h in new_hashes:
            _dedup_mark_published(dedup_conn, h)

        # Destructive automated response is intentionally disabled for this collector.
        # The collector only detects and writes alerts for RC13 consumption.
        if os.environ.get("TRACEE_ENABLE_RESPONSE", "false").lower() == "true":
            fail(1, "response_blocked", "automated_response_not_allowed_in_collector")

    # Advance collection cursor (docker_cursor) only across fully consumed capture ranges.
    # Advance eligibility cursor (checkpoint) only when eligible events are published.
    cursor_advanced = False
    previous_cursor = st.get("docker_cursor_utc", "")
    prev_cursor_dt = parse_event_time(previous_cursor)
    if overflow:
        # Overflow: capture was truncated. Do NOT advance docker_cursor past truncation point.
        # max_docker_ts is from complete lines only; truncation boundary unknown.
        # Next run re-fetches from docker_cursor, re-reading any truncated lines.
        if max_docker_ts is not None:
            candidate_dt = max_docker_ts.astimezone(timezone.utc)
            # Strictly monotonic: never move cursor backward.
            if prev_cursor_dt is not None and candidate_dt < prev_cursor_dt:
                log(f"OUTCOME_WARNING=cursor_regression_blocked previous={previous_cursor} candidate={candidate_dt.isoformat()}")
            else:
                new_cursor = candidate_dt.isoformat()
                st["docker_cursor_utc"] = new_cursor
                if prev_cursor_dt is None or candidate_dt > prev_cursor_dt:
                    cursor_advanced = True
                # Equal timestamp means no forward progress (same-ts boundary); cursor_advanced stays False.
        # Report potential evidence loss for truncated unread records.
        log(f"OUTCOME_WARNING=evidence_loss_potential detail=truncated_capture max_docker_ts={max_docker_ts.isoformat() if max_docker_ts else 'none'}")
    else:
        # Fully consumed capture range: advance docker_cursor to end of fetched range.
        candidate_dt = window_end.astimezone(timezone.utc)
        if prev_cursor_dt is not None and candidate_dt < prev_cursor_dt:
            log(f"OUTCOME_WARNING=cursor_regression_blocked previous={previous_cursor} candidate={candidate_dt.isoformat()}")
        else:
            new_cursor = candidate_dt.isoformat()
            st["docker_cursor_utc"] = new_cursor
            if prev_cursor_dt is None or candidate_dt > prev_cursor_dt:
                cursor_advanced = True
        # Report evidence loss if we advanced past ineligible events without publishing eligible ones.
        if ineligible_count > 0 and not new_lines:
            log(f"OUTCOME_WARNING=evidence_loss_potential detail=ineligible_batch count={ineligible_count} cursor={window_end.isoformat()}")

    # Evidence gap detection: no records returned but docker_cursor is behind now.
    # Distinguish:
    #   - Normal inactivity: cursor is at or near now (within one collection window),
    #     meaning no new events have occurred. Not an evidence gap.
    #   - Suspected evidence loss: cursor is meaningfully behind now (more than
    #     two collection windows), suggesting Docker log rotation or unavailable
    #     historical records between cursor and now.
    #   - Confirmed evidence loss: overflow=true with eligible events truncated
    #     (logged above as evidence_loss_potential).
    if not json_lines and max_docker_ts is None:
        st_dc = parse_event_time(st.get("docker_cursor_utc", "")) or cutover_dt
        gap_seconds = (now - st_dc).total_seconds()
        # Only flag when cursor is more than two windows behind now.
        # One window accounts for normal collection cadence; the second for
        # transient delays. Below that threshold, an empty window is routine.
        gap_threshold = max(300, since * 2)
        if gap_seconds > gap_threshold:
            log(f"OUTCOME_WARNING=evidence_gap_suspected detail=no_records_returned cursor={st_dc.isoformat()} now={now.isoformat()} gap_seconds={int(gap_seconds)}")

    # Advance checkpoint only after successful publication of eligible events.
    # If no eligible events were published, checkpoint is unchanged;
    # docker_cursor advanced past ineligible events prevents the re-fetch loop.
    if new_lines:
        new_checkpoint = max(dt.isoformat() for dt in processed_event_times)
        prev_cp = parse_event_time(st.get("last_checkpoint_utc"))
        new_cp_dt = parse_event_time(new_checkpoint)
        if prev_cp is not None and new_cp_dt is not None and new_cp_dt < prev_cp:
            log(f"OUTCOME_WARNING=checkpoint_regression_blocked previous={st.get('last_checkpoint_utc')} candidate={new_checkpoint}")
        else:
            st["last_checkpoint_utc"] = new_checkpoint
    elif overflow and max_docker_ts is not None and not new_lines:
        # Overflow with only ineligible records: docker_cursor already advanced past
        # all complete (ineligible) lines. This is recoverable progress, not a failure.
        # Truncated records (if any) will be re-fetched from docker_cursor on next run.
        pass

    st["last_processed_event_utc"] = max([dt.isoformat() for dt in processed_event_times], default=st.get("last_processed_event_utc", ""))

    # Overflow bookkeeping.
    # - If overflow cleared, reset bounded overflow knobs.
    # - If overflow persists, keep earliest boundary (start fixed) and shrink end window.
    # - If cursor did not advance under overflow (same-timestamp boundary / truncation stall),
    #   increase line/byte caps for next run (bounded) so backlog can drain without skipping records.
    overflow_max_lines_next = 0
    overflow_max_bytes_next = 0
    stalled_same_cursor = bool(overflow and (not cursor_advanced))
    if overflow:
        overflow_max_lines_next = effective_max_lines
        overflow_max_bytes_next = effective_max_bytes
        if stalled_same_cursor:
            if effective_max_lines < hard_max_lines:
                overflow_max_lines_next = min(hard_max_lines, max(effective_max_lines + 1, effective_max_lines * 2))
            if effective_max_bytes < hard_max_bytes:
                overflow_max_bytes_next = min(hard_max_bytes, max(effective_max_bytes + 1, effective_max_bytes * 2))
    st["overflow_pending"] = bool(overflow)
    st["overflow_window_start_utc"] = window_start.astimezone(timezone.utc).isoformat() if overflow else ""
    st["overflow_since_seconds"] = max(120, since // 2) if overflow else 0
    st["overflow_max_lines"] = int(overflow_max_lines_next) if overflow else 0
    st["overflow_max_bytes"] = int(overflow_max_bytes_next) if overflow else 0

    save_state(st)
    dedup_conn.close()

    if not new_lines:
        if overflow:
            if cursor_advanced:
                # Recoverable backlog progress: cursor advanced past all complete
                # ineligible lines. Truncated records (if any) will be re-fetched
                # from docker_cursor on next run. This is not a collector failure.
                outcome = "overflow_detected_no_new_events"
                log(f"OUTCOME={outcome} exit=0 detail=no_new_lines cursor={st.get('docker_cursor_utc','')}")
                return 0
            # Cursor could not advance safely (max_docker_ts None or unchanged).
            # If we still have room to grow bounded line/byte caps, signal recoverable overflow
            # (next run will read more). Only fail hard when already at hard caps.
            if overflow_max_lines_next > effective_max_lines or overflow_max_bytes_next > effective_max_bytes:
                outcome = "overflow_detected_no_new_events_cap_increased"
                log(
                    f"OUTCOME={outcome} exit={EXIT_RECOVERABLE_OVERFLOW} detail=cursor_stalled_but_cap_increased "
                    f"cursor={st.get('docker_cursor_utc','')} max_docker_ts={max_docker_ts.isoformat() if max_docker_ts else 'none'} "
                    f"next_max_lines={overflow_max_lines_next} hard_max_lines={hard_max_lines} "
                    f"next_max_bytes={overflow_max_bytes_next} hard_max_bytes={hard_max_bytes}"
                )
                return EXIT_RECOVERABLE_OVERFLOW
            outcome = "stalled_backlog_cursor_not_advanced"
            log(f"OUTCOME={outcome} exit=1 detail=cursor_stalled_at_hard_cap cursor={st.get('docker_cursor_utc','')} max_docker_ts={max_docker_ts.isoformat() if max_docker_ts else 'none'} max_lines={effective_max_lines} max_bytes={effective_max_bytes}")
            return 1
        outcome = "success_no_new_events"
        log(f"OUTCOME={outcome} exit=0 detail=no_new_lines")
        return 0

    outcome = "success_with_overflow" if overflow else "success"
    exit_code = EXIT_RECOVERABLE_OVERFLOW if overflow else 0
    log(f"OUTCOME={outcome} exit={exit_code} detail=processed_lines={len(new_lines)} alert_growth_bytes={max(0, after-before)}")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())